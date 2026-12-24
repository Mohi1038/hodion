//! Authenticated `quinn` connection, stream, and datagram wrappers.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bytes::Bytes;
use hodion_core::{CloseReason, ObservedPathMetrics, PeerId, TransportCapabilities};
use quinn::{Connection, ConnectionError, RecvStream, SendStream, VarInt};
use rustls_pki_types::CertificateDer;

use crate::TransportKind;
use crate::error::TransportError;
use crate::metrics::PathMetricsTracker;
use crate::quic::tls::decode_ed25519_spki;

/// An authenticated single-path QUIC connection carrying HODION traffic.
#[derive(Debug, Clone)]
pub struct QuicConnection {
    inner: Connection,
    remote_peer: PeerId,
    metrics: Arc<RwLock<PathMetricsTracker>>,
}

impl QuicConnection {
    pub(crate) fn from_quinn(inner: Connection) -> Result<Self, TransportError> {
        let remote_peer = extract_remote_peer(&inner)?;
        let stats = inner.stats();
        let metrics = PathMetricsTracker::new(
            stats.path.sent_packets,
            stats.path.lost_packets,
            stats.udp_rx.datagrams,
        );
        Ok(Self {
            inner,
            remote_peer,
            metrics: Arc::new(RwLock::new(metrics)),
        })
    }

    /// Returns the cryptographically authenticated remote [`PeerId`].
    #[must_use]
    pub const fn remote_peer(&self) -> PeerId {
        self.remote_peer
    }

    /// Returns the remote socket address currently associated with this path.
    #[must_use]
    pub fn remote_addr(&self) -> SocketAddr {
        self.inner.remote_address()
    }

    /// Returns the local IP address observed on inbound packets, if available.
    #[must_use]
    pub fn local_ip(&self) -> Option<IpAddr> {
        self.inner.local_ip()
    }

    /// Returns the honest capability contract for single-path QUIC.
    #[must_use]
    pub const fn capabilities(&self) -> TransportCapabilities {
        TransportKind::Quic.capabilities()
    }

    /// Returns the current smoothed round-trip time estimate reported by QUIC.
    #[must_use]
    pub fn rtt(&self) -> Duration {
        self.inner.rtt()
    }

    /// Reads live observed transport metrics directly from QUIC ACK/loss
    /// counters without emitting extra probe traffic.
    ///
    /// `now` is a monotonic timestamp relative to the caller's epoch and is
    /// recorded in `last_activity_at` once inbound UDP datagrams have been
    /// observed on the connection.
    #[must_use]
    pub fn observed_metrics(&self, now: Duration) -> ObservedPathMetrics {
        let stats = self.inner.stats();
        let sent = stats.path.sent_packets;
        let lost = stats.path.lost_packets;
        let (loss_rate, rtt_var) = self.metrics.write().map_or((0.0, None), |mut tracker| {
            tracker.observe(sent, lost, stats.path.rtt, stats.udp_rx.datagrams)
        });
        let last_activity_at = (stats.udp_rx.datagrams > 0).then_some(now);

        ObservedPathMetrics {
            srtt: Some(stats.path.rtt),
            rtt_var,
            loss_rate,
            bytes_in_flight: 0,
            cwnd: stats.path.cwnd,
            packets_sent: sent,
            packets_lost: lost,
            last_activity_at,
        }
    }

    /// Opens a new bidirectional stream to the remote peer.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Stream`] if the stream cannot be opened.
    pub async fn open_bi(&self) -> Result<(QuicSendStream, QuicRecvStream), TransportError> {
        let (send, recv) = self
            .inner
            .open_bi()
            .await
            .map_err(|err| TransportError::Stream(err.to_string()))?;
        Ok((QuicSendStream(send), QuicRecvStream(recv)))
    }

    /// Accepts the next bidirectional stream opened by the remote peer.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Stream`] if accepting fails or the
    /// connection closes.
    pub async fn accept_bi(&self) -> Result<(QuicSendStream, QuicRecvStream), TransportError> {
        let (send, recv) = self
            .inner
            .accept_bi()
            .await
            .map_err(|err| TransportError::Stream(err.to_string()))?;
        Ok((QuicSendStream(send), QuicRecvStream(recv)))
    }

    /// Sends an unreliable, unordered datagram over the connection.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Datagram`] if the datagram exceeds the path
    /// MTU limit or the connection is closed.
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

    /// Returns the largest datagram payload currently permitted, if supported.
    #[must_use]
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.inner.max_datagram_size()
    }

    /// Waits until the underlying QUIC connection closes and maps the cause to
    /// [`CloseReason`].
    pub async fn closed(&self) -> CloseReason {
        map_connection_error(&self.inner.closed().await)
    }

    /// Initiates a graceful close of the underlying QUIC connection.
    pub fn close(&self, code: u32, reason: &[u8]) {
        self.inner.close(VarInt::from_u32(code), reason);
    }
}

/// Sending half of a bidirectional QUIC stream.
#[derive(Debug)]
pub struct QuicSendStream(SendStream);

impl QuicSendStream {
    /// Writes all bytes in `data` into the stream.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Stream`] if the stream or connection fails.
    pub async fn write_all(&mut self, data: &[u8]) -> Result<(), TransportError> {
        self.0
            .write_all(data)
            .await
            .map_err(|err| TransportError::Stream(err.to_string()))
    }

    /// Gracefully finishes the sending half of the stream.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Stream`] if the stream was already closed or
    /// reset.
    pub fn finish(&mut self) -> Result<(), TransportError> {
        self.0
            .finish()
            .map_err(|err| TransportError::Stream(err.to_string()))
    }

    /// Abruptly resets the sending half with an application error code.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Stream`] if the stream was already closed.
    pub fn reset(&mut self, code: u32) -> Result<(), TransportError> {
        self.0
            .reset(VarInt::from_u32(code))
            .map_err(|err| TransportError::Stream(err.to_string()))
    }
}

/// Receiving half of a bidirectional QUIC stream.
#[derive(Debug)]
pub struct QuicRecvStream(RecvStream);

impl QuicRecvStream {
    /// Reads up to `buf.len()` bytes from the stream, returning `Ok(None)` at
    /// clean end-of-stream.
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

    /// Reads the remainder of the stream up to `max_bytes`.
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
    /// Returns [`TransportError::Stream`] if the stream was already closed.
    pub fn stop(&mut self, code: u32) -> Result<(), TransportError> {
        self.0
            .stop(VarInt::from_u32(code))
            .map_err(|err| TransportError::Stream(err.to_string()))
    }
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
