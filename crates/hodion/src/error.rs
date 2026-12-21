//! Public error types for the `hodion` crate.

use hodion_core::{IdentityError, InvalidStateTransition, SessionState};
use hodion_transport::TransportError;
use thiserror::Error;

/// Unified error type returned by HODION runtime operations.
#[derive(Debug, Error)]
pub enum HodionError {
    /// Cryptographic identity or randomness error.
    #[error(transparent)]
    Identity(#[from] IdentityError),
    /// Underlying transport error.
    #[error(transparent)]
    Transport(#[from] TransportError),
    /// Illegal logical session state transition.
    #[error(transparent)]
    InvalidState(#[from] InvalidStateTransition<SessionState>),
    /// Operation attempted on a closed logical session.
    #[error("session is closed")]
    SessionClosed,
}
