//! Public error types for the `hodion` crate.

use hodion_core::{
    IdentityError, InvalidStateTransition, LanBeaconError, PeerId, PunchProbeError,
    RelayFrameError, SessionState, StreamIntent, StunError,
};
use hodion_net::NetError;
use hodion_transport::TransportError;
use thiserror::Error;

use crate::config::ConfigError;

/// Unified error type returned by HODION runtime operations.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum HodionError {
    /// Configuration validation, environment override, or keyfile error.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// Cryptographic identity or randomness error.
    #[error(transparent)]
    Identity(#[from] IdentityError),
    /// Local network interface discovery or binding error.
    #[error(transparent)]
    Net(#[from] NetError),
    /// Underlying transport error.
    #[error(transparent)]
    Transport(#[from] TransportError),
    /// Illegal logical session state transition.
    #[error(transparent)]
    InvalidState(#[from] InvalidStateTransition<SessionState>),
    /// Operation attempted on a closed logical session.
    #[error("session is closed")]
    SessionClosed,
    /// No permitted candidate endpoint succeeded when dialing a peer.
    #[error("no reachable permitted endpoints for peer {0}")]
    NoReachableEndpoints(PeerId),
    /// Live migration was requested on a transport that does not support it.
    #[error("underlying transport does not support live path migration")]
    MigrationUnsupported,
    /// Automatic session recovery exhausted all attempts or its timeout.
    #[error("session recovery exhausted for peer {peer_id} after {attempts} attempts")]
    RecoveryExhausted {
        /// Remote peer identity being recovered.
        peer_id: PeerId,
        /// Number of dial attempts performed.
        attempts: u32,
    },
    /// Scheduler deferred a stream because no policy-compliant path exists.
    #[error("no policy-compliant path available for stream intent {0:?}")]
    NoPermittedPathForIntent(StreamIntent),
    /// Incoming redundant message frame was truncated or malformed.
    #[error("malformed redundant message frame")]
    InvalidRedundantFrame,
    /// LAN discovery beacon framing or signature error.
    #[error(transparent)]
    LanBeacon(#[from] LanBeaconError),
    /// RFC 5389 STUN encoding or decoding error.
    #[error(transparent)]
    Stun(#[from] StunError),
    /// Signed UDP hole-punch probe error.
    #[error(transparent)]
    PunchProbe(#[from] PunchProbeError),
    /// STUN discovery or UDP hole punching timed out.
    #[error("NAT traversal operation timed out: {0}")]
    NatTimeout(&'static str),
    /// Opaque UDP relay frame encoding or decoding error.
    #[error(transparent)]
    Relay(#[from] RelayFrameError),
}
