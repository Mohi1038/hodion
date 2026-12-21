//! Configuration, affinity, and per-path statistics for the `noq` Multipath
//! QUIC backend.

use std::sync::Arc;
use std::time::Duration;

use hodion_core::{DynamicAuthPolicy, ObservedPathMetrics, PathId, PeerAuthPolicy};
use noq::{IdleTimeout, PathStatus, StreamAffinity, TransportConfig};

use crate::error::TransportError;

/// Preference hint advertised for a path in Multipath QUIC.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Default)]
pub enum MultipathPathStatus {
    /// Path may carry packets concurrently with other available paths.
    #[default]
    Available,
    /// Path is kept warm and used only when no `Available` path exists (or a
    /// stream is explicitly pinned to it).
    Backup,
}

impl MultipathPathStatus {
    pub(crate) const fn to_noq(self) -> PathStatus {
        match self {
            Self::Available => PathStatus::Available,
            Self::Backup => PathStatus::Backup,
        }
    }
}

/// Path-pinning directive forwarded to `noq`'s per-stream scheduler.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Default)]
pub enum MultipathAffinity {
    /// Allow `noq` to transmit stream frames across available paths.
    #[default]
    Any,
    /// Pin stream frames strictly to the given [`PathId`].
    Sticky(PathId),
    /// Temporarily block transmission of stream frames on this stream.
    Block,
}

impl MultipathAffinity {
    pub(crate) fn to_noq(self) -> Result<StreamAffinity, TransportError> {
        match self {
            Self::Any => Ok(StreamAffinity::Any),
            Self::Sticky(path_id) => {
                let raw = u32::try_from(path_id.as_u64())
                    .map_err(|_| TransportError::Stream(format!("invalid path id: {path_id}")))?;
                Ok(StreamAffinity::Sticky(noq::PathId::from(raw)))
            }
            Self::Block => Ok(StreamAffinity::Block),
        }
    }
}

/// Per-path transport counters observed directly from `noq::PathStats`.
#[derive(Debug, Clone, PartialEq)]
pub struct MultipathPathStats {
    /// Session-scoped identifier of the path.
    pub path_id: PathId,
    /// Normalized observed metrics compatible with `hodion-core` health and
    /// scheduling policies.
    pub observed: ObservedPathMetrics,
    /// Total QUIC `STREAM` frames transmitted on this path.
    pub stream_frames_tx: u64,
    /// Total QUIC `STREAM` frames received on this path.
    pub stream_frames_rx: u64,
    /// Total UDP datagrams transmitted on this path.
    pub udp_tx_datagrams: u64,
    /// Total UDP datagrams received on this path.
    pub udp_rx_datagrams: u64,
    /// Congestion controller bandwidth estimate (bits/s), if available.
    pub bandwidth_estimate_bps: Option<u64>,
    /// Cumulative congestion events recorded on this path.
    pub congestion_events: u64,
}

/// Bounded defaults for a `noq` Multipath QUIC endpoint.
#[derive(Debug, Clone)]
pub struct MultipathConfig {
    /// Maximum concurrent paths negotiated via `draft-ietf-quic-multipath`.
    pub max_concurrent_paths: u32,
    /// Maximum idle duration before an inactive connection closes.
    pub max_idle_timeout: Duration,
    /// Optional keep-alive interval.
    pub keep_alive_interval: Option<Duration>,
    /// Maximum concurrent bidirectional streams accepted per connection.
    pub max_concurrent_bidi_streams: u32,
    /// Maximum concurrent unidirectional streams accepted per connection.
    pub max_concurrent_uni_streams: u32,
    /// Receive buffer bound (bytes) for unreliable datagrams.
    pub datagram_receive_buffer_size: Option<usize>,
    /// Authorization policy applied to incoming authenticated clients.
    pub auth_policy: PeerAuthPolicy,
    /// Optional shared hot-reloadable authorization policy overriding
    /// `auth_policy` when set.
    pub dynamic_auth_policy: Option<DynamicAuthPolicy>,
}

impl Default for MultipathConfig {
    fn default() -> Self {
        Self {
            max_concurrent_paths: 4,
            max_idle_timeout: Duration::from_secs(30),
            keep_alive_interval: Some(Duration::from_secs(10)),
            max_concurrent_bidi_streams: 100,
            max_concurrent_uni_streams: 100,
            datagram_receive_buffer_size: Some(65_536),
            auth_policy: PeerAuthPolicy::AllowAnyAuthenticated,
            dynamic_auth_policy: None,
        }
    }
}

impl MultipathConfig {
    /// Resolves the shared hot-reloadable policy handle for this endpoint.
    pub(crate) fn resolved_auth_policy(&self) -> DynamicAuthPolicy {
        self.dynamic_auth_policy
            .clone()
            .unwrap_or_else(|| DynamicAuthPolicy::new(self.auth_policy.clone()))
    }
    /// Converts this configuration into a `noq::TransportConfig`.
    pub(crate) fn to_noq_transport(&self) -> Result<Arc<TransportConfig>, TransportError> {
        let mut transport = TransportConfig::default();
        let idle = IdleTimeout::try_from(self.max_idle_timeout)
            .map_err(|err| TransportError::TlsConfig(format!("invalid idle timeout: {err}")))?;
        transport.max_idle_timeout(Some(idle));
        transport.keep_alive_interval(self.keep_alive_interval);
        transport.max_concurrent_bidi_streams(self.max_concurrent_bidi_streams.into());
        transport.max_concurrent_uni_streams(self.max_concurrent_uni_streams.into());
        transport.datagram_receive_buffer_size(self.datagram_receive_buffer_size);
        transport.max_concurrent_multipath_paths(self.max_concurrent_paths);
        Ok(Arc::new(transport))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_and_conversions_succeed() {
        let cfg = MultipathConfig::default();
        assert_eq!(cfg.max_concurrent_paths, 4);
        assert!(cfg.to_noq_transport().is_ok());
        assert_eq!(
            MultipathPathStatus::Available.to_noq(),
            PathStatus::Available
        );
        assert_eq!(MultipathPathStatus::Backup.to_noq(), PathStatus::Backup);
        assert_eq!(
            MultipathAffinity::Sticky(PathId::new(2)).to_noq().ok(),
            Some(StreamAffinity::Sticky(noq::PathId::from(2_u32)))
        );
        assert_eq!(
            MultipathAffinity::Any.to_noq().ok(),
            Some(StreamAffinity::Any)
        );
        assert_eq!(
            MultipathAffinity::Block.to_noq().ok(),
            Some(StreamAffinity::Block)
        );
    }
}
