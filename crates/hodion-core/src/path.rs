//! Network path identifier, explicit lifecycle state machine, and bounded
//! path registry.

use core::fmt;
use core::time::Duration;
use std::collections::BTreeMap;
use std::net::SocketAddr;

use thiserror::Error;

use crate::error::InvalidStateTransition;
use crate::metrics::{
    EstimatedPathMetrics, ObservedPathMetrics, PathHealthConfig, evaluate_path_health,
};
use crate::probe::ProbeBudget;

/// Default maximum number of candidate/active paths tracked per session.
pub const DEFAULT_MAX_PATHS_PER_SESSION: usize = 16;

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

/// Concrete local-to-remote network path tuple.
#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub struct PathEndpoint {
    /// Optional OS interface name (e.g., `en0`, `eth0`, `lo0`).
    pub local_interface: Option<String>,
    /// Local bound socket address.
    pub local_addr: SocketAddr,
    /// Remote peer socket address.
    pub remote_addr: SocketAddr,
}

/// Error returned by [`PathRegistry`] operations.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Error)]
pub enum PathRegistryError {
    /// Registering another distinct path would exceed the bounded session cap.
    #[error("path registry capacity exceeded (max {max_paths})")]
    CapacityExceeded {
        /// Configured upper bound on tracked paths.
        max_paths: usize,
    },
    /// Requested [`PathId`] is not present in the registry.
    #[error("unknown path id: {0}")]
    NotFound(PathId),
    /// Requested lifecycle state transition is invalid for the path's state.
    #[error(transparent)]
    InvalidTransition(#[from] InvalidStateTransition<PathState>),
}

/// Tracked state, endpoint tuple, metrics, and anti-amplification budget for
/// a single network path within a session.
#[derive(Debug, Clone, PartialEq)]
pub struct PathRecord {
    /// Unique session-scoped identifier of this path.
    pub id: PathId,
    /// Network interface and socket tuple carrying this path.
    pub endpoint: PathEndpoint,
    /// Explicit lifecycle state.
    pub state: PathState,
    /// Latest raw measurements observed directly from the transport.
    pub observed: ObservedPathMetrics,
    /// Derived health indicators and probe counters.
    pub estimated: EstimatedPathMetrics,
    /// Anti-amplification budget prior to validation.
    pub probe_budget: ProbeBudget,
}

/// Bounded per-session table of candidate and active network paths.
#[derive(Debug, Clone)]
pub struct PathRegistry {
    max_paths: usize,
    next_id: u64,
    paths: BTreeMap<PathId, PathRecord>,
}

impl Default for PathRegistry {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_PATHS_PER_SESSION)
    }
}

impl PathRegistry {
    /// Creates an empty registry holding at most `max_paths` distinct paths.
    #[must_use]
    pub const fn new(max_paths: usize) -> Self {
        Self {
            max_paths,
            next_id: 1,
            paths: BTreeMap::new(),
        }
    }

    /// Returns the number of tracked paths.
    #[must_use]
    pub fn len(&self) -> usize {
        self.paths.len()
    }

    /// Returns `true` if no paths are tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    /// Registers a candidate path, deduplicating by `(local_addr, remote_addr)`.
    ///
    /// If a path with the exact same local and remote socket addresses already
    /// exists, returns its existing [`PathId`] without consuming capacity.
    ///
    /// # Errors
    ///
    /// Returns [`PathRegistryError::CapacityExceeded`] if the registry is full
    /// and the tuple is new.
    pub fn register_candidate(
        &mut self,
        endpoint: PathEndpoint,
    ) -> Result<PathId, PathRegistryError> {
        if let Some(existing) = self.paths.values().find(|rec| {
            rec.endpoint.local_addr == endpoint.local_addr
                && rec.endpoint.remote_addr == endpoint.remote_addr
        }) {
            return Ok(existing.id);
        }

        if self.paths.len() >= self.max_paths {
            return Err(PathRegistryError::CapacityExceeded {
                max_paths: self.max_paths,
            });
        }

        let id = PathId::new(self.next_id);
        self.next_id = self.next_id.saturating_add(1);
        let record = PathRecord {
            id,
            endpoint,
            state: PathState::Candidate,
            observed: ObservedPathMetrics::default(),
            estimated: EstimatedPathMetrics::default(),
            probe_budget: ProbeBudget::new_unvalidated(),
        };
        self.paths.insert(id, record);
        Ok(id)
    }

    /// Returns the record for `id`, if present.
    #[must_use]
    pub fn get(&self, id: PathId) -> Option<&PathRecord> {
        self.paths.get(&id)
    }

    /// Iterates over all tracked path records ordered by [`PathId`].
    pub fn paths(&self) -> impl Iterator<Item = &PathRecord> {
        self.paths.values()
    }

    /// Iterates over all paths currently in [`PathState::Active`].
    pub fn active_paths(&self) -> impl Iterator<Item = &PathRecord> {
        self.paths
            .values()
            .filter(|rec| rec.state == PathState::Active)
    }

    /// Applies an explicit lifecycle state transition to `id`.
    ///
    /// Transitioning to [`PathState::Active`] automatically marks the path's
    /// [`ProbeBudget`] validated.
    ///
    /// # Errors
    ///
    /// Returns [`PathRegistryError::NotFound`] or
    /// [`PathRegistryError::InvalidTransition`].
    pub fn transition(&mut self, id: PathId, next: PathState) -> Result<(), PathRegistryError> {
        let record = self
            .paths
            .get_mut(&id)
            .ok_or(PathRegistryError::NotFound(id))?;
        record.state.transition(next)?;
        if next == PathState::Active {
            record.probe_budget.mark_validated();
            record.estimated.consecutive_probe_failures = 0;
        }
        Ok(())
    }

    /// Updates observed transport metrics for `id`, recomputes estimated
    /// metrics, and evaluates whether the path should transition state.
    ///
    /// Returns `Ok(Some((from, to)))` if a transition occurred.
    ///
    /// # Errors
    ///
    /// Returns [`PathRegistryError::NotFound`] if `id` is unknown.
    pub fn update_observed(
        &mut self,
        id: PathId,
        observed: ObservedPathMetrics,
        now: Duration,
        config: &PathHealthConfig,
    ) -> Result<Option<(PathState, PathState)>, PathRegistryError> {
        let record = self
            .paths
            .get_mut(&id)
            .ok_or(PathRegistryError::NotFound(id))?;

        let silent = observed
            .last_activity_at
            .is_some_and(|last| now.saturating_sub(last) >= config.suspect_silence);
        let loss = if observed.loss_rate.is_finite() {
            observed.loss_rate.clamp(0.0, 1.0)
        } else {
            1.0
        };
        let impaired = loss >= config.degraded_loss_rate
            || observed.srtt.is_some_and(|rtt| rtt >= config.degraded_rtt);

        let recovery_streak = if !silent && !impaired && observed.last_activity_at.is_some() {
            record.estimated.recovery_streak.saturating_add(1)
        } else {
            0
        };

        let estimated = EstimatedPathMetrics::derive(
            &observed,
            record.estimated.consecutive_probe_failures,
            recovery_streak,
        );
        let next = evaluate_path_health(record.state, &observed, &estimated, now, config);
        record.observed = observed;
        record.estimated = estimated;

        if next != record.state {
            let from = record.state;
            record.state.transition(next)?;
            if next == PathState::Active {
                record.probe_budget.mark_validated();
            }
            return Ok(Some((from, next)));
        }
        Ok(None)
    }

    /// Records a successful active probe response on `id` with measured `rtt`.
    ///
    /// Returns `Ok(Some((from, to)))` if a state transition occurred.
    ///
    /// # Errors
    ///
    /// Returns [`PathRegistryError::NotFound`] if `id` is unknown.
    pub fn record_probe_success(
        &mut self,
        id: PathId,
        rtt: Duration,
        now: Duration,
        config: &PathHealthConfig,
    ) -> Result<Option<(PathState, PathState)>, PathRegistryError> {
        let record = self
            .paths
            .get_mut(&id)
            .ok_or(PathRegistryError::NotFound(id))?;

        record.observed.srtt = Some(rtt);
        record.observed.last_activity_at = Some(now);
        record.probe_budget.mark_validated();

        let from = record.state;
        if from == PathState::Validating {
            record.estimated = EstimatedPathMetrics::derive(&record.observed, 0, 1);
            record.state.transition(PathState::Active)?;
            return Ok(Some((from, PathState::Active)));
        }

        let recovery_streak = record.estimated.recovery_streak.saturating_add(1);
        record.estimated = EstimatedPathMetrics::derive(&record.observed, 0, recovery_streak);
        let next = evaluate_path_health(
            record.state,
            &record.observed,
            &record.estimated,
            now,
            config,
        );
        if next != from {
            record.state.transition(next)?;
            return Ok(Some((from, next)));
        }
        Ok(None)
    }

    /// Records an unanswered active probe on `id` and evaluates degradation.
    ///
    /// Returns `Ok(Some((from, to)))` if a state transition occurred.
    ///
    /// # Errors
    ///
    /// Returns [`PathRegistryError::NotFound`] if `id` is unknown.
    pub fn record_probe_failure(
        &mut self,
        id: PathId,
        now: Duration,
        config: &PathHealthConfig,
    ) -> Result<Option<(PathState, PathState)>, PathRegistryError> {
        let record = self
            .paths
            .get_mut(&id)
            .ok_or(PathRegistryError::NotFound(id))?;

        let failures = record
            .estimated
            .consecutive_probe_failures
            .saturating_add(1);
        record.estimated = EstimatedPathMetrics::derive(&record.observed, failures, 0);

        let from = record.state;
        if from == PathState::Validating && failures >= config.failed_probe_failures {
            record.state.transition(PathState::Failed)?;
            return Ok(Some((from, PathState::Failed)));
        }

        let next = evaluate_path_health(
            record.state,
            &record.observed,
            &record.estimated,
            now,
            config,
        );
        if next != from {
            record.state.transition(next)?;
            return Ok(Some((from, next)));
        }
        Ok(None)
    }

    /// Marks all non-failed, non-closed paths bound to `interface_name` as
    /// [`PathState::Failed`] and returns the transitions emitted.
    pub fn mark_interface_down(
        &mut self,
        interface_name: &str,
    ) -> Vec<(PathId, PathState, PathState)> {
        let mut transitions = Vec::new();
        for record in self.paths.values_mut() {
            if record.endpoint.local_interface.as_deref() == Some(interface_name)
                && record.state.can_transition_to(PathState::Failed)
            {
                let from = record.state;
                if record.state.transition(PathState::Failed).is_ok() {
                    transitions.push((record.id, from, PathState::Failed));
                }
            }
        }
        transitions
    }

    /// Removes and returns the path record for `id`, if present.
    pub fn remove(&mut self, id: PathId) -> Option<PathRecord> {
        self.paths.remove(&id)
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
    use core::str::FromStr;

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

    fn addr(s: &str) -> SocketAddr {
        match SocketAddr::from_str(s) {
            Ok(addr) => addr,
            Err(err) => panic!("invalid test addr {s}: {err}"),
        }
    }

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

    #[test]
    fn registry_deduplicates_and_enforces_capacity() {
        let mut reg = PathRegistry::new(2);
        let ep1 = PathEndpoint {
            local_interface: Some(String::from("en0")),
            local_addr: addr("10.0.0.2:4000"),
            remote_addr: addr("10.0.0.1:5000"),
        };
        let ep2 = PathEndpoint {
            local_interface: Some(String::from("en1")),
            local_addr: addr("10.0.1.2:4001"),
            remote_addr: addr("10.0.0.1:5000"),
        };
        let ep3 = PathEndpoint {
            local_interface: Some(String::from("pdp_ip0")),
            local_addr: addr("10.0.2.2:4002"),
            remote_addr: addr("10.0.0.1:5000"),
        };

        let id1 = match reg.register_candidate(ep1.clone()) {
            Ok(id) => id,
            Err(err) => panic!("register ep1: {err}"),
        };
        let id1_dup = match reg.register_candidate(ep1) {
            Ok(id) => id,
            Err(err) => panic!("register ep1 dup: {err}"),
        };
        assert_eq!(id1, id1_dup);
        assert_eq!(reg.len(), 1);

        assert!(reg.register_candidate(ep2).is_ok());
        assert_eq!(
            reg.register_candidate(ep3),
            Err(PathRegistryError::CapacityExceeded { max_paths: 2 })
        );
    }

    #[test]
    fn registry_probe_lifecycle_and_interface_down() {
        let cfg = PathHealthConfig::default();
        let mut reg = PathRegistry::default();
        let id = match reg.register_candidate(PathEndpoint {
            local_interface: Some(String::from("wlan0")),
            local_addr: addr("192.168.1.5:4000"),
            remote_addr: addr("192.168.1.1:5000"),
        }) {
            Ok(id) => id,
            Err(err) => panic!("register: {err}"),
        };
        assert!(reg.transition(id, PathState::Validating).is_ok());
        assert_eq!(
            reg.record_probe_success(id, Duration::from_millis(12), Duration::from_secs(1), &cfg),
            Ok(Some((PathState::Validating, PathState::Active)))
        );
        assert_eq!(reg.active_paths().count(), 1);

        // Two failures -> Suspect, five total -> Failed.
        assert_eq!(
            reg.record_probe_failure(id, Duration::from_secs(2), &cfg),
            Ok(None)
        );
        assert_eq!(
            reg.record_probe_failure(id, Duration::from_secs(4), &cfg),
            Ok(Some((PathState::Active, PathState::Suspect)))
        );
        assert_eq!(
            reg.record_probe_failure(id, Duration::from_secs(8), &cfg),
            Ok(None)
        );
        assert_eq!(
            reg.record_probe_failure(id, Duration::from_secs(12), &cfg),
            Ok(None)
        );
        assert_eq!(
            reg.record_probe_failure(id, Duration::from_secs(16), &cfg),
            Ok(Some((PathState::Suspect, PathState::Failed)))
        );

        // Re-validate and trigger interface down.
        assert!(reg.transition(id, PathState::Validating).is_ok());
        assert!(reg.transition(id, PathState::Active).is_ok());
        let dropped = reg.mark_interface_down("wlan0");
        assert_eq!(dropped, vec![(id, PathState::Active, PathState::Failed)]);
        assert_eq!(reg.active_paths().count(), 0);
        assert!(reg.remove(id).is_some());
        assert!(reg.is_empty());
    }
}
