//! Authenticated `noq` Multipath QUIC connection, path, stream, and
//! datagram wrappers.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bytes::Bytes;
use hodion_core::{CloseReason, ObservedPathMetrics, PathId, PeerId, TransportCapabilities};
use noq::{Connection, ConnectionError, FourTuple, PathError, RecvStream, SendStream, VarInt};
use rustls_pki_types::CertificateDer;

use crate::TransportKind;
use crate::error::TransportError;
use crate::metrics::PathMetricsTracker;
use crate::multipath::config::{MultipathAffinity, MultipathPathStats, MultipathPathStatus};
use crate::quic::tls::decode_ed25519_spki;

const MAX_CID_RETRIES: usize = 20;
const CID_RETRY_DELAY: Duration = Duration::from_millis(25);

/// An authenticated Multipath QUIC connection backed by `noq`.
#[derive(Debug, Clone)]
pub struct MultipathConnection {
    inner: Connection,
    remote_peer: PeerId,
    known_paths: Arc<RwLock<Vec<PathId>>>,
    path_remotes: Arc<RwLock<BTreeMap<PathId, SocketAddr>>>,
    path_activity: Arc<RwLock<BTreeMap<PathId, (u64, Duration)>>>,
    path_metrics: Arc<RwLock<BTreeMap<PathId, PathMetricsTracker>>>,
}

impl MultipathConnection {
    pub(crate) fn from_noq(inner: Connection) -> Result<Self, TransportError> {
        let remote_peer = extract_remote_peer(&inner)?;
        let mut remotes = BTreeMap::new();
        let path0 = noq::PathId::from(0_u32);
        if let Some(addr) = inner.path(path0).and_then(|p| p.remote_address().ok()) {
            remotes.insert(PathId::new(0), addr);
        }
        let mut metrics = BTreeMap::new();
        if let Some(stats) = inner.path_stats(path0) {
            metrics.insert(
                PathId::new(0),
                PathMetricsTracker::new(
                    stats.sent_packets,
                    stats.lost_packets,
                    stats.udp_rx.datagrams,
                ),
            );
        }
        Ok(Self {
            inner,
            remote_peer,
            known_paths: Arc::new(RwLock::new(vec![PathId::new(0)])),
            path_remotes: Arc::new(RwLock::new(remotes)),
            path_activity: Arc::new(RwLock::new(BTreeMap::new())),
            path_metrics: Arc::new(RwLock::new(metrics)),
        })
    }

    /// Returns the cryptographically authenticated remote [`PeerId`].
    #[must_use]
    pub const fn remote_peer(&self) -> PeerId {
        self.remote_peer
    }

    /// Returns the primary remote socket address of this connection.
    #[must_use]
    pub fn remote_addr(&self) -> SocketAddr {
        self.inner
            .path(noq::PathId::from(0_u32))
            .and_then(|p| p.remote_address().ok())
            .or_else(|| self.path_remote_addr(PathId::new(0)))
            .or_else(|| {
                self.path_remotes
                    .read()
                    .ok()
                    .and_then(|g| g.values().next().copied())
            })
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)))
    }

    /// Returns the recorded remote socket address for `path_id`, if known.
    #[must_use]
    pub fn path_remote_addr(&self, path_id: PathId) -> Option<SocketAddr> {
        self.path_remotes
            .read()
            .ok()
            .and_then(|guard| guard.get(&path_id).copied())
    }

    /// Returns the largest unreliable datagram payload currently permitted,
    /// if supported by the negotiated peer transport parameters.
    #[must_use]
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.inner.max_datagram_size()
    }

    /// Returns the honest capability contract for Multipath QUIC.
    #[must_use]
    pub const fn capabilities(&self) -> TransportCapabilities {
        TransportKind::MultipathQuic.capabilities()
    }

    /// Returns `true` if `draft-ietf-quic-multipath` was negotiated with the
    /// remote peer.
    #[must_use]
    pub fn is_multipath_enabled(&self) -> bool {
        self.inner.is_multipath_enabled()
    }

    /// Returns the list of path IDs currently known to this connection handle
    /// (always initialized with path `0`).
    #[must_use]
    pub fn path_ids(&self) -> Vec<PathId> {
        self.known_paths
            .read()
            .map_or_else(|_| vec![PathId::new(0)], |guard| guard.clone())
    }

    /// Opens an additional concurrent path toward `(remote_addr, local_ip)`.
    ///
    /// Retries briefly if `noq` reports `RemoteCidsExhausted` while the peer
    /// is still issuing initial connection IDs right after handshake.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Connect`] if the path cannot be opened.
    pub async fn open_path(
        &self,
        remote_addr: SocketAddr,
        local_ip: Option<IpAddr>,
        status: MultipathPathStatus,
    ) -> Result<PathId, TransportError> {
        let tuple = FourTuple::new(remote_addr, local_ip);
        let noq_status = status.to_noq();

        for attempt in 0..MAX_CID_RETRIES {
            match self.inner.open_path(tuple, noq_status).await {
                Ok(path) => {
                    let id = from_noq_path_id(path.id())?;
                    if let Ok(mut guard) = self.known_paths.write()
                        && !guard.contains(&id)
                    {
                        guard.push(id);
                    }
                    if let Ok(mut remotes) = self.path_remotes.write() {
                        remotes.insert(id, remote_addr);
                    }
                    if let Ok(mut metrics) = self.path_metrics.write() {
                        let tracker = self.inner.path_stats(path.id()).map_or_else(
                            PathMetricsTracker::default,
                            |stats| {
                                PathMetricsTracker::new(
                                    stats.sent_packets,
                                    stats.lost_packets,
                                    stats.udp_rx.datagrams,
                                )
                            },
                        );
                        metrics.insert(id, tracker);
                    }
                    return Ok(id);
                }
                Err(PathError::RemoteCidsExhausted) if attempt + 1 < MAX_CID_RETRIES => {
                    tokio::time::sleep(CID_RETRY_DELAY).await;
                }
                Err(err) => {
                    return Err(TransportError::Connect(format!(
                        "failed to open multipath path to {remote_addr}: {err}"
                    )));
                }
            }
        }

        Err(TransportError::Connect(format!(
            "timed out waiting for remote CIDs to open path to {remote_addr}"
        )))
    }

    /// Updates the advertised [`MultipathPathStatus`] for `path_id`.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Stream`] if the path does not exist or is
    /// closed.
    pub fn set_path_status(
        &self,
        path_id: PathId,
        status: MultipathPathStatus,
    ) -> Result<(), TransportError> {
        let noq_id = to_noq_path_id(path_id)?;
        let path = self
            .inner
            .path(noq_id)
            .ok_or_else(|| TransportError::Stream(format!("unknown path {path_id}")))?;
        path.set_status(status.to_noq())
            .map_err(|err| TransportError::Stream(format!("set_status failed: {err}")))?;
        Ok(())
    }

    /// Closes an individual path without tearing down the multipath connection.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Stream`] if closing fails.
    pub fn close_path(&self, path_id: PathId) -> Result<(), TransportError> {
        let noq_id = to_noq_path_id(path_id)?;
        let path = self
            .inner
            .path(noq_id)
            .ok_or_else(|| TransportError::Stream(format!("unknown path {path_id}")))?;
        path.close()
            .map_err(|err| TransportError::Stream(format!("close_path failed: {err}")))?;
        if let Ok(mut guard) = self.known_paths.write() {
            guard.retain(|&id| id != path_id);
        }
        if let Ok(mut remotes) = self.path_remotes.write() {
            remotes.remove(&path_id);
        }
        if let Ok(mut activity) = self.path_activity.write() {
            activity.remove(&path_id);
        }
        if let Ok(mut metrics) = self.path_metrics.write() {
            metrics.remove(&path_id);
        }
        Ok(())
    }

    /// Emits a ping probe on `path_id` to refresh RTT measurements.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Stream`] if the path is unavailable or closed.
    pub fn ping_path(&self, path_id: PathId) -> Result<(), TransportError> {
        let noq_id = to_noq_path_id(path_id)?;
        let path = self
            .inner
            .path(noq_id)
            .ok_or_else(|| TransportError::Stream(format!("unknown path {path_id}")))?;
        path.ping()
            .map_err(|err| TransportError::Stream(format!("ping_path failed: {err}")))
    }

    /// Returns per-path transport counters observed directly from `noq`.
    #[must_use]
    pub fn path_stats(&self, path_id: PathId, now: Duration) -> Option<MultipathPathStats> {
        let noq_id = to_noq_path_id(path_id).ok()?;
        let stats = self.inner.path_stats(noq_id)?;
        let sent = stats.sent_packets;
        let lost = stats.lost_packets;
        let (loss_rate, rtt_var) = self.path_metrics.write().map_or((0.0, None), |mut guard| {
            guard.entry(path_id).or_default().observe(
                sent,
                lost,
                stats.rtt,
                stats.udp_rx.datagrams,
            )
        });
        let last_activity_at =
            record_rx_activity(&self.path_activity, path_id, stats.udp_rx.datagrams, now);

        Some(MultipathPathStats {
            path_id,
            observed: ObservedPathMetrics {
                srtt: (stats.udp_rx.datagrams > 0).then_some(stats.rtt),
                rtt_var,
                loss_rate,
                bytes_in_flight: 0,
                cwnd: stats.cwnd,
                packets_sent: sent,
                packets_lost: lost,
                last_activity_at,
            },
            stream_frames_tx: stats.frame_tx.stream,
            stream_frames_rx: stats.frame_rx.stream,
            udp_tx_datagrams: stats.udp_tx.datagrams,
            udp_rx_datagrams: stats.udp_rx.datagrams,
            bandwidth_estimate_bps: stats.bandwidth_estimate,
            congestion_events: stats.congestion_events,
        })
    }

    /// Opens a bidirectional stream with an explicit [`MultipathAffinity`].
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Stream`] if opening or setting affinity fails.
    pub async fn open_bi_with_affinity(
        &self,
        affinity: MultipathAffinity,
    ) -> Result<(MultipathSendStream, MultipathRecvStream), TransportError> {
        let (send, recv) = self
            .inner
            .open_bi()
            .await
            .map_err(|err| TransportError::Stream(err.to_string()))?;
        let send = MultipathSendStream(send);
        send.set_affinity(affinity)?;
        Ok((send, MultipathRecvStream(recv)))
    }

    /// Accepts the next bidirectional stream initiated by the remote peer.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Stream`] if accepting fails or the connection
    /// closes.
    pub async fn accept_bi(
        &self,
    ) -> Result<(MultipathSendStream, MultipathRecvStream), TransportError> {
        let (send, recv) = self
            .inner
            .accept_bi()
            .await
            .map_err(|err| TransportError::Stream(err.to_string()))?;
        Ok((MultipathSendStream(send), MultipathRecvStream(recv)))
    }

    /// Sends an unreliable, unordered datagram over the multipath connection.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Datagram`] if sending fails.
    pub fn send_datagram(&self, data: Bytes) -> Result<(), TransportError> {
        self.inner
            .send_datagram(data)
            .map_err(|err| TransportError::Datagram(err.to_string()))
    }

    /// Receives the next unreliable datagram from the remote peer.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Datagram`] if the connection closes.
    pub async fn recv_datagram(&self) -> Result<Bytes, TransportError> {
        self.inner
            .read_datagram()
            .await
            .map_err(|err| TransportError::Datagram(err.to_string()))
    }

    /// Waits until the connection closes and maps the cause to [`CloseReason`].
    pub async fn closed(&self) -> CloseReason {
        map_connection_error(&self.inner.closed().await)
    }

    /// Gracefully closes the multipath connection.
    pub fn close(&self, code: u32, reason: &[u8]) {
        self.inner.close(VarInt::from_u32(code), reason);
    }
}

/// Sending half of a bidirectional Multipath QUIC stream.
#[derive(Debug)]
pub struct MultipathSendStream(SendStream);

impl MultipathSendStream {
    /// Updates the path affinity for this stream's `STREAM` frames.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Stream`] if the stream is closed or the
    /// affinity path ID is invalid.
    pub fn set_affinity(&self, affinity: MultipathAffinity) -> Result<(), TransportError> {
        let noq_aff = affinity.to_noq()?;
        self.0
            .set_affinity(noq_aff)
            .map_err(|err| TransportError::Stream(err.to_string()))
    }

    /// Writes all bytes in `data` into the stream.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Stream`] if writing fails.
    pub async fn write_all(&mut self, data: &[u8]) -> Result<(), TransportError> {
        self.0
            .write_all(data)
            .await
            .map_err(|err| TransportError::Stream(err.to_string()))
    }

    /// Gracefully finishes the sending half.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Stream`] if the stream is already closed.
    pub fn finish(&mut self) -> Result<(), TransportError> {
        self.0
            .finish()
            .map_err(|err| TransportError::Stream(err.to_string()))
    }

    /// Resets the sending half with an application error code.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Stream`] if the stream is already closed.
    pub fn reset(&mut self, code: u32) -> Result<(), TransportError> {
        self.0
            .reset(VarInt::from_u32(code))
            .map_err(|err| TransportError::Stream(err.to_string()))
    }
}

/// Receiving half of a bidirectional Multipath QUIC stream.
#[derive(Debug)]
pub struct MultipathRecvStream(RecvStream);

impl MultipathRecvStream {
    /// Reads up to `buf.len()` bytes, returning `Ok(None)` at clean EOF.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Stream`] if reading fails.
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<Option<usize>, TransportError> {
        self.0
            .read(buf)
            .await
            .map_err(|err| TransportError::Stream(err.to_string()))
    }

    /// Reads all remaining bytes up to `max_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Stream`] if reading fails or exceeds
    /// `max_bytes`.
    pub async fn read_to_end(&mut self, max_bytes: usize) -> Result<Vec<u8>, TransportError> {
        self.0
            .read_to_end(max_bytes)
            .await
            .map_err(|err| TransportError::Stream(err.to_string()))
    }

    /// Requests that the remote peer stop sending on this stream.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Stream`] if the stream is already closed.
    pub fn stop(&mut self, code: u32) -> Result<(), TransportError> {
        self.0
            .stop(VarInt::from_u32(code))
            .map_err(|err| TransportError::Stream(err.to_string()))
    }
}

fn to_noq_path_id(path_id: PathId) -> Result<noq::PathId, TransportError> {
    let raw = u32::try_from(path_id.as_u64())
        .map_err(|_| TransportError::Stream(format!("invalid path id: {path_id}")))?;
    Ok(noq::PathId::from(raw))
}

fn from_noq_path_id(path_id: noq::PathId) -> Result<PathId, TransportError> {
    let raw = path_id
        .to_string()
        .parse::<u64>()
        .map_err(|_| TransportError::Stream(format!("unparseable noq path id: {path_id}")))?;
    Ok(PathId::new(raw))
}

fn extract_remote_peer(conn: &Connection) -> Result<PeerId, TransportError> {
    let identity = conn
        .peer_identity()
        .ok_or(TransportError::MissingPeerIdentity)?;
    let certs = identity
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| TransportError::MissingPeerIdentity)?;
    let leaf = certs.first().ok_or(TransportError::MissingPeerIdentity)?;
    decode_ed25519_spki(leaf.as_ref())
}

fn record_rx_activity(
    table: &RwLock<BTreeMap<PathId, (u64, Duration)>>,
    path_id: PathId,
    udp_rx_datagrams: u64,
    now: Duration,
) -> Option<Duration> {
    let mut guard = table.write().ok()?;
    match guard.get(&path_id).copied() {
        Some((prev_rx, _)) if udp_rx_datagrams > prev_rx => {
            guard.insert(path_id, (udp_rx_datagrams, now));
            Some(now)
        }
        Some((_, prev_time)) => Some(prev_time),
        None if udp_rx_datagrams > 0 => {
            guard.insert(path_id, (udp_rx_datagrams, now));
            Some(now)
        }
        None => None,
    }
}

fn map_connection_error(err: &ConnectionError) -> CloseReason {
    match err {
        ConnectionError::ApplicationClosed(close) => CloseReason::RemoteClose {
            code: u32::try_from(close.error_code.into_inner()).unwrap_or(u32::MAX),
            reason: String::from_utf8_lossy(&close.reason).into_owned(),
        },
        ConnectionError::LocallyClosed => CloseReason::LocalClose {
            reason: String::from("locally closed"),
        },
        ConnectionError::TimedOut => CloseReason::IdleTimeout,
        other => CloseReason::TransportError(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_rx_activity_advances_only_when_rx_increases() {
        let table = RwLock::new(BTreeMap::new());
        let p0 = PathId::new(0);

        assert_eq!(
            record_rx_activity(&table, p0, 0, Duration::from_secs(1)),
            None
        );
        assert_eq!(
            record_rx_activity(&table, p0, 5, Duration::from_secs(2)),
            Some(Duration::from_secs(2))
        );
        // Silence: counter unchanged -> timestamp stays frozen at 2s.
        assert_eq!(
            record_rx_activity(&table, p0, 5, Duration::from_secs(10)),
            Some(Duration::from_secs(2))
        );
        // New datagram arrives -> timestamp advances to 11s.
        assert_eq!(
            record_rx_activity(&table, p0, 6, Duration::from_secs(11)),
            Some(Duration::from_secs(11))
        );
    }
}
