//! Error types returned by `hodion-net` operations.

use thiserror::Error;

/// Errors produced by OS interface discovery and per-interface socket binding.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum NetError {
    /// Failed to query local network interfaces from the OS.
    #[error("failed to discover network interfaces: {0}")]
    Discovery(#[source] std::io::Error),
    /// Failed to create or bind a UDP socket to a specific interface.
    #[error("failed to bind UDP socket to interface '{interface}': {source}")]
    SocketBind {
        /// OS interface name targeted for binding.
        interface: String,
        /// Underlying OS socket error.
        #[source]
        source: std::io::Error,
    },
    /// Required interface metadata (such as index on macOS/Windows) is missing
    /// or the named interface could not be found.
    #[error("interface not available for binding: {0}")]
    InterfaceNotFound(String),
    /// Per-interface binding is not implemented for the current OS target.
    #[error("per-interface UDP binding is unsupported on platform '{0}'")]
    UnsupportedPlatform(&'static str),
    /// Failed to configure or bind a LAN discovery multicast UDP socket.
    #[error("multicast socket error: {0}")]
    Multicast(#[source] std::io::Error),
}
