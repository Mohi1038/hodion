//! Error types shared across `hodion-core`.

use core::fmt;

use thiserror::Error;

/// Returned when a state machine rejects an illegal transition.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Error)]
#[error("invalid state transition from {from} to {to}")]
pub struct InvalidStateTransition<S>
where
    S: fmt::Display,
{
    /// State before the rejected transition.
    pub from: S,
    /// Requested target state that is not permitted from `from`.
    pub to: S,
}

impl<S> InvalidStateTransition<S>
where
    S: fmt::Display,
{
    /// Constructs a new invalid-transition error.
    #[must_use]
    pub const fn new(from: S, to: S) -> Self {
        Self { from, to }
    }
}
