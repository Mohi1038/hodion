//! Logical session identifier, events, and explicit lifecycle state machine.

use core::fmt;
use std::net::SocketAddr;

use crate::error::InvalidStateTransition;
use crate::identity::{IdentityError, encode_hex};
use crate::path::{PathId, PathState};

const SESSION_ID_LEN: usize = 16;

/// Opaque identifier for a logical HODION session between two peers.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
pub struct SessionId([u8; SESSION_ID_LEN]);

impl SessionId {
    /// Generates a new cryptographically random `SessionId`.
    ///
    /// # Errors
    ///
    /// Returns [`IdentityError::Randomness`] if the OS CSPRNG fails.
    pub fn generate() -> Result<Self, IdentityError> {
        let mut bytes = [0_u8; SESSION_ID_LEN];
        getrandom::fill(&mut bytes).map_err(|err| IdentityError::Randomness(err.to_string()))?;
        Ok(Self(bytes))
    }

    /// Constructs a `SessionId` from 16 raw bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; SESSION_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the underlying 16-byte identifier.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SESSION_ID_LEN] {
        &self.0
    }

    /// Encodes the identifier as 32 lowercase hexadecimal characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }
}

impl From<[u8; SESSION_ID_LEN]> for SessionId {
    fn from(bytes: [u8; SESSION_ID_LEN]) -> Self {
        Self::from_bytes(bytes)
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SessionId({})", self.to_hex())
    }
}

/// Reason a logical session transitioned to [`SessionState::Closed`].
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum CloseReason {
    /// Closed intentionally by the local application.
    LocalClose {
        /// Human-readable application close reason.
        reason: String,
    },
    /// Closed explicitly by the remote peer.
    RemoteClose {
        /// Application error code sent by the remote peer.
        code: u32,
        /// Human-readable reason string supplied by the remote peer.
        reason: String,
    },
    /// Terminated because no valid packets arrived before the idle timeout.
    IdleTimeout,
    /// Terminated due to an underlying transport or protocol error.
    TransportError(String),
}

/// Observable lifecycle event emitted by a logical session.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum SessionEvent {
    /// The session transitioned between two distinct lifecycle states.
    StateChanged {
        /// Previous lifecycle state.
        from: SessionState,
        /// New lifecycle state.
        to: SessionState,
    },
    /// The active transport connection migrated in place to a new local
    /// socket address without tearing down open streams.
    PathMigrated {
        /// Previous local socket address.
        from_local: SocketAddr,
        /// New local socket address after rebinding.
        to_local: SocketAddr,
        /// Remote peer address associated with the connection.
        remote_addr: SocketAddr,
    },
    /// The logical session re-established an authenticated transport
    /// connection after a total path outage.
    ///
    /// Streams created on the dead transport before recovery fail explicitly;
    /// new streams can be opened immediately on the same logical session.
    Recovered {
        /// 1-indexed recovery attempt that succeeded.
        attempt: u32,
        /// Remote endpoint address of the recovered transport connection.
        remote_addr: SocketAddr,
    },
    /// The session reached [`SessionState::Closed`] with the given reason.
    Closed {
        /// Cause of session termination.
        reason: CloseReason,
    },
    /// A new network path was opened on a multipath session.
    PathOpened {
        /// Session-scoped identifier of the newly opened path.
        path_id: PathId,
        /// Remote endpoint address associated with the path.
        remote_addr: SocketAddr,
    },
    /// An individual network path was closed without tearing down the session.
    PathClosed {
        /// Session-scoped identifier of the closed path.
        path_id: PathId,
    },
    /// A tracked path transitioned between two distinct lifecycle states.
    PathStateChanged {
        /// Session-scoped identifier of the path.
        path_id: PathId,
        /// Previous path lifecycle state.
        from: PathState,
        /// New path lifecycle state.
        to: PathState,
    },
}

/// Lifecycle state of a logical session between two peers.
///
/// Transitions are explicit and validated by [`Self::can_transition_to`] and
/// [`Self::transition`]. Self-transitions (e.g., `Active -> Active`) are
/// rejected so every transition represents a distinct lifecycle change.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
pub enum SessionState {
    /// Session record created; no connection attempt has started.
    Idle,
    /// Mutual peer authentication and initial transport handshake in progress.
    Connecting,
    /// At least one healthy validated path is carrying the logical session.
    Active,
    /// Session remains usable, but available paths are impaired or reduced.
    Degraded,
    /// No healthy path is currently usable; migration or resumption is active.
    Recovering,
    /// Terminal state after graceful close, fatal error, or timeout.
    Closed,
}

impl SessionState {
    /// Returns `true` if transitioning directly from `self` to `next` is valid.
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Idle, Self::Connecting | Self::Closed)
                | (Self::Connecting, Self::Active | Self::Closed)
                | (
                    Self::Active,
                    Self::Degraded | Self::Recovering | Self::Closed
                )
                | (
                    Self::Degraded,
                    Self::Active | Self::Recovering | Self::Closed
                )
                | (
                    Self::Recovering,
                    Self::Active | Self::Degraded | Self::Closed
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

impl fmt::Display for SessionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Idle => "Idle",
            Self::Connecting => "Connecting",
            Self::Active => "Active",
            Self::Degraded => "Degraded",
            Self::Recovering => "Recovering",
            Self::Closed => "Closed",
        };
        f.write_str(label)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_STATES: [SessionState; 6] = [
        SessionState::Idle,
        SessionState::Connecting,
        SessionState::Active,
        SessionState::Degraded,
        SessionState::Recovering,
        SessionState::Closed,
    ];

    fn expected_allowed(from: SessionState, to: SessionState) -> bool {
        use SessionState::{Active, Closed, Connecting, Degraded, Idle, Recovering};
        matches!(
            (from, to),
            (Idle, Connecting | Closed)
                | (Connecting, Active | Closed)
                | (Active, Degraded | Recovering | Closed)
                | (Degraded, Active | Recovering | Closed)
                | (Recovering, Active | Degraded | Closed)
        )
    }

    #[test]
    fn session_id_formatting() {
        let raw = [0xab_u8; 16];
        let id = SessionId::from_bytes(raw);
        let expected_hex = "ab".repeat(16);
        assert_eq!(id.as_bytes(), &raw);
        assert_eq!(id.to_hex(), expected_hex);
        assert_eq!(id.to_string(), expected_hex);
        assert_eq!(format!("{id:?}"), format!("SessionId({expected_hex})"));
    }

    #[test]
    fn session_id_generate_produces_distinct_non_zero_ids() {
        let a = match SessionId::generate() {
            Ok(id) => id,
            Err(err) => panic!("session id generation failed: {err}"),
        };
        let b = match SessionId::generate() {
            Ok(id) => id,
            Err(err) => panic!("session id generation failed: {err}"),
        };
        assert_ne!(a, b);
        assert_ne!(a.as_bytes(), &[0_u8; 16]);
        assert_ne!(b.as_bytes(), &[0_u8; 16]);
    }

    #[test]
    fn recovery_state_transitions_and_events() {
        let mut s = SessionState::Active;
        assert_eq!(s.transition(SessionState::Recovering), Ok(()));
        assert_eq!(s.transition(SessionState::Active), Ok(()));
        assert_eq!(s.transition(SessionState::Degraded), Ok(()));
        assert_eq!(s.transition(SessionState::Recovering), Ok(()));
        assert_eq!(s.transition(SessionState::Closed), Ok(()));
        assert!(s.is_terminal());

        let from = SocketAddr::from(([127, 0, 0, 1], 4000));
        let to = SocketAddr::from(([127, 0, 0, 1], 4001));
        let remote = SocketAddr::from(([127, 0, 0, 1], 5000));
        let migrated = SessionEvent::PathMigrated {
            from_local: from,
            to_local: to,
            remote_addr: remote,
        };
        assert_eq!(
            migrated,
            SessionEvent::PathMigrated {
                from_local: from,
                to_local: to,
                remote_addr: remote,
            }
        );
        let recovered = SessionEvent::Recovered {
            attempt: 2,
            remote_addr: remote,
        };
        assert_ne!(migrated, recovered);
    }

    #[test]
    fn session_state_exhaustive_transition_matrix() {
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
            assert_eq!(from.is_terminal(), from == SessionState::Closed);
        }
    }
}
