//! Network path identifier and explicit lifecycle state machine.

use core::fmt;

use crate::error::InvalidStateTransition;

/// Session-scoped identifier for a candidate or active network path.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct PathId(u64);

impl PathId {
    /// Creates a new `PathId` from a numeric value.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Returns the underlying numeric identifier.
    #[must_use]
    pub const fn as_u64(&self) -> u64 {
        self.0
    }
}

impl fmt::Display for PathId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "path-{}", self.0)
    }
}

/// Lifecycle state of a single network path within a session.
///
/// Transitions are explicit and validated by [`Self::can_transition_to`] and
/// [`Self::transition`]. Self-transitions (e.g., `Active -> Active`) are
/// rejected so state updates correspond strictly to state changes.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
pub enum PathState {
    /// Discovered local/remote endpoint tuple not yet cryptographically probed.
    Candidate,
    /// Active path validation (e.g., QUIC `PATH_CHALLENGE`/`PATH_RESPONSE`) is
    /// in progress under anti-amplification limits.
    Validating,
    /// Validated and healthy for carrying application traffic.
    Active,
    /// Validated and reachable, but experiencing elevated RTT, jitter, or loss.
    Degraded,
    /// Showing silence or repeated loss; candidate for failover if unrecovered.
    Suspect,
    /// Determined unusable. May re-enter `Validating` if the underlying
    /// interface or route recovers.
    Failed,
    /// Terminal state after explicit teardown or session closure.
    Closed,
}

impl PathState {
    /// Returns `true` if transitioning directly from `self` to `next` is valid.
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (
                Self::Candidate | Self::Failed,
                Self::Validating | Self::Closed
            ) | (Self::Validating, Self::Active | Self::Failed | Self::Closed)
                | (
                    Self::Active,
                    Self::Degraded | Self::Suspect | Self::Failed | Self::Closed
                )
                | (
                    Self::Degraded,
                    Self::Active | Self::Suspect | Self::Failed | Self::Closed
                )
                | (
                    Self::Suspect,
                    Self::Active | Self::Degraded | Self::Failed | Self::Closed
                )
        )
    }

    /// Transitions `self` to `next` if permitted, or returns an error leaving
    /// `self` unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidStateTransition`] if `self.can_transition_to(next)` is
    /// `false`.
    pub fn transition(&mut self, next: Self) -> Result<(), InvalidStateTransition<Self>> {
        if !self.can_transition_to(next) {
            return Err(InvalidStateTransition::new(*self, next));
        }
        *self = next;
        Ok(())
    }

    /// Returns `true` if no further transitions are possible from this state.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Closed)
    }
}

impl fmt::Display for PathState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Candidate => "Candidate",
            Self::Validating => "Validating",
            Self::Active => "Active",
            Self::Degraded => "Degraded",
            Self::Suspect => "Suspect",
            Self::Failed => "Failed",
            Self::Closed => "Closed",
        };
        f.write_str(label)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_STATES: [PathState; 7] = [
        PathState::Candidate,
        PathState::Validating,
        PathState::Active,
        PathState::Degraded,
        PathState::Suspect,
        PathState::Failed,
        PathState::Closed,
    ];

    fn expected_allowed(from: PathState, to: PathState) -> bool {
        use PathState::{Active, Candidate, Closed, Degraded, Failed, Suspect, Validating};
        matches!(
            (from, to),
            (Candidate | Failed, Validating | Closed)
                | (Validating, Active | Failed | Closed)
                | (Active, Degraded | Suspect | Failed | Closed)
                | (Degraded, Active | Suspect | Failed | Closed)
                | (Suspect, Active | Degraded | Failed | Closed)
        )
    }

    #[test]
    fn path_id_formatting() {
        let id = PathId::new(7);
        assert_eq!(id.as_u64(), 7);
        assert_eq!(id.to_string(), "path-7");
    }

    #[test]
    fn path_state_exhaustive_transition_matrix() {
        for from in ALL_STATES {
            for to in ALL_STATES {
                let allowed = expected_allowed(from, to);
                assert_eq!(
                    from.can_transition_to(to),
                    allowed,
                    "mismatch for {from} -> {to}"
                );
                let mut state = from;
                let res = state.transition(to);
                if allowed {
                    assert_eq!(res, Ok(()));
                    assert_eq!(state, to);
                } else {
                    assert_eq!(res, Err(InvalidStateTransition::new(from, to)));
                    assert_eq!(state, from);
                }
            }
            assert_eq!(from.is_terminal(), from == PathState::Closed);
        }
    }
}
