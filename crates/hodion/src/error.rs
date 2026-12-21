//! Public error types for the `hodion` crate.

use hodion_core::{IdentityError, InvalidStateTransition, PeerId, SessionState};
use hodion_net::NetError;
use hodion_transport::TransportError;
use thiserror::Error;

/// Unified error type returned by HODION runtime operations.
#[derive(Debug, Error)]
pub enum HodionError {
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
}
