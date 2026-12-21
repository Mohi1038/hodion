//! Configuration for the `quinn` single-path QUIC adapter.

use std::sync::Arc;
use std::time::Duration;

use hodion_core::{DynamicAuthPolicy, PeerAuthPolicy};
use quinn::{IdleTimeout, TransportConfig};

use crate::error::TransportError;

/// Bounded defaults for a single-path QUIC endpoint.
#[derive(Debug, Clone)]
pub struct QuicConfig {
    /// Maximum idle duration before an inactive connection is terminated.
    pub max_idle_timeout: Duration,
    /// Optional keep-alive probe interval to keep NAT mappings and idle
    /// connections alive.
    pub keep_alive_interval: Option<Duration>,
    /// Maximum concurrent bidirectional streams accepted per connection.
    pub max_concurrent_bidi_streams: u32,
    /// Maximum concurrent unidirectional streams accepted per connection.
    pub max_concurrent_uni_streams: u32,
    /// Receive buffer bound (bytes) for unreliable datagrams.
    pub datagram_receive_buffer_size: Option<usize>,
    /// Permits peer-initiated RFC 9000 single-path connection migration.
    pub allow_migration: bool,
    /// Authorization policy applied to incoming authenticated clients.
    pub auth_policy: PeerAuthPolicy,
    /// Optional shared hot-reloadable authorization policy overriding
    /// `auth_policy` when set.
    pub dynamic_auth_policy: Option<DynamicAuthPolicy>,
}

impl Default for QuicConfig {
    fn default() -> Self {
        Self {
            max_idle_timeout: Duration::from_secs(30),
            keep_alive_interval: Some(Duration::from_secs(10)),
            max_concurrent_bidi_streams: 100,
            max_concurrent_uni_streams: 100,
            datagram_receive_buffer_size: Some(65_536),
            allow_migration: true,
            auth_policy: PeerAuthPolicy::AllowAnyAuthenticated,
            dynamic_auth_policy: None,
        }
    }
}

impl QuicConfig {
    /// Resolves the shared hot-reloadable policy handle for this endpoint.
    pub(crate) fn resolved_auth_policy(&self) -> DynamicAuthPolicy {
        self.dynamic_auth_policy
            .clone()
            .unwrap_or_else(|| DynamicAuthPolicy::new(self.auth_policy.clone()))
    }
    /// Converts this configuration into a `quinn::TransportConfig`.
    pub(crate) fn to_quinn_transport(&self) -> Result<Arc<TransportConfig>, TransportError> {
        let mut transport = TransportConfig::default();
        let idle = IdleTimeout::try_from(self.max_idle_timeout)
            .map_err(|err| TransportError::TlsConfig(format!("invalid idle timeout: {err}")))?;
        transport.max_idle_timeout(Some(idle));
        transport.keep_alive_interval(self.keep_alive_interval);
        transport.max_concurrent_bidi_streams(self.max_concurrent_bidi_streams.into());
        transport.max_concurrent_uni_streams(self.max_concurrent_uni_streams.into());
        transport.datagram_receive_buffer_size(self.datagram_receive_buffer_size);
        Ok(Arc::new(transport))
    }
}
