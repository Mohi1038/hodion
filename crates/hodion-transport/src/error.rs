//! Transport error types for `hodion-transport`.

use hodion_core::{CloseReason, PeerId};
use thiserror::Error;

/// Errors produced by transport backends.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum TransportError {
    /// Failed to build the TLS 1.3 or QUIC transport configuration.
    #[error("TLS configuration error: {0}")]
    TlsConfig(String),
    /// Failed to bind the underlying local socket.
    #[error("failed to bind socket: {0}")]
    Bind(#[from] std::io::Error),
    /// Failed to initiate an outbound transport connection.
    #[error("connection attempt failed: {0}")]
    Connect(String),
    /// Handshake failed before establishing a mutually authenticated session.
    #[error("handshake failed: {0}")]
    HandshakeFailed(String),
    /// The remote peer authenticated with a different [`PeerId`] than expected.
    #[error("peer identity mismatch: expected {expected}, got {actual}")]
    PeerIdentityMismatch {
        /// The pinned [`PeerId`] the initiator required.
        expected: PeerId,
        /// The authenticated [`PeerId`] presented by the responder.
        actual: PeerId,
    },
    /// The transport did not expose an authenticated remote peer identity.
    #[error("missing authenticated peer identity")]
    MissingPeerIdentity,
    /// The remote peer's raw public key SPKI encoding was invalid.
    #[error("invalid peer Ed25519 SubjectPublicKeyInfo encoding")]
    InvalidPeerPublicKey,
    /// A stream operation failed.
    #[error("stream error: {0}")]
    Stream(String),
    /// A datagram send or receive operation failed.
    #[error("datagram error: {0}")]
    Datagram(String),
    /// The transport connection closed.
    #[error("transport connection closed: {0:?}")]
    Closed(CloseReason),
    /// The local endpoint was closed and can no longer accept or connect.
    #[error("transport endpoint is closed")]
    EndpointClosed,
}
