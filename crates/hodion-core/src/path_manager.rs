//! Pure sans-I/O autonomous multipath path-manager planner.
//!
//! Computes explicit [`PathAction`]s from current path snapshots, candidate
//! endpoints, and [`PathManagerConfig`] without performing any I/O or owning
//! runtime tasks.

use core::time::Duration;
use std::collections::BTreeSet;
use std::net::SocketAddr;

use crate::failover::FailoverConfig;
use crate::locator::CandidateEndpoint;
use crate::metrics::PathHealthConfig;
use crate::path::{PathId, PathState};
use crate::probe::{ProbePolicy, next_probe_delay};
use crate::scheduler::PathSnapshot;

/// Transport-agnostic advertised path preference hint.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Default)]
pub enum MultipathStatusHint {
    /// Path may carry traffic concurrently with other available paths.
    #[default]
    Available,
    /// Path is kept warm and avoided when an `Available` path exists.
    Backup,
}

/// Configuration controlling autonomous path management for sessions.
#[derive(Debug, Clone, PartialEq)]
pub struct PathManagerConfig {
    /// Interval between background path health and reconciliation passes.
    pub health_poll_interval: Duration,
    /// Interval between OS interface watcher polling ticks.
    pub interface_poll_interval: Duration,
    /// Maximum number of concurrent paths maintained by the manager.
    pub max_managed_paths: usize,
    /// Cooldown before retrying a candidate endpoint that failed to open.
    pub candidate_retry_cooldown: Duration,
    /// Automatically open newly discovered candidate endpoints up to
    /// `max_managed_paths`.
    pub auto_open_candidates: bool,
    /// Automatically demote degraded/suspect paths to `Backup` while at least
    /// one healthy `Active` path exists, and restore them upon recovery.
    pub auto_demote_degraded: bool,
    /// Automatically close `Failed` paths when at least one other usable path
    /// remains open.
    pub auto_close_failed: bool,
    /// Health evaluation thresholds with hysteresis.
    pub health: PathHealthConfig,
    /// Rate-limited active probing policy.
    pub probe: ProbePolicy,
    /// Deterministic failover policy.
    pub failover: FailoverConfig,
}

impl Default for PathManagerConfig {
    fn default() -> Self {
        Self {
            health_poll_interval: Duration::from_millis(500),
            interface_poll_interval: Duration::from_secs(1),
            max_managed_paths: 4,
            candidate_retry_cooldown: Duration::from_secs(5),
            auto_open_candidates: true,
            auto_demote_degraded: true,
            auto_close_failed: true,
            health: PathHealthConfig::default(),
            probe: ProbePolicy::default(),
            failover: FailoverConfig::default(),
        }
    }
}

/// Runtime snapshot of a single managed path passed into
/// [`plan_multipath_actions`].
#[derive(Debug, Clone, PartialEq)]
pub struct ManagedPathInfo {
    /// Observed and estimated metrics snapshot plus current state/cost.
    pub snapshot: PathSnapshot,
    /// Remote peer socket address for this path, if known.
    pub remote_addr: Option<SocketAddr>,
    /// Currently advertised multipath status hint.
    pub advertised_status: MultipathStatusHint,
    /// Whether the path carried new outbound traffic since the last tick.
    pub is_carrying_traffic: bool,
    /// Elapsed time since the manager last sent an active probe on this path
    /// (`None` if never probed).
    pub since_last_probe: Option<Duration>,
}

/// Concrete control-plane action emitted by [`plan_multipath_actions`].
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum PathAction {
    /// Open a new concurrent path toward `remote_addr`.
    OpenCandidate {
        /// Candidate remote endpoint address to dial.
        remote_addr: SocketAddr,
        /// Initial advertised preference status.
        status: MultipathStatusHint,
    },
    /// Update the advertised preference status for an existing path.
    SetStatus {
        /// Target path identifier.
        path_id: PathId,
        /// New advertised status hint.
        status: MultipathStatusHint,
    },
    /// Emit a lightweight probe/ping frame on `path_id`.
    Ping {
        /// Target path identifier.
        path_id: PathId,
    },
    /// Close an individual failed path without tearing down the session.
    ClosePath {
        /// Target path identifier.
        path_id: PathId,
    },
}

/// Computes deterministic autonomous path-management actions for a multipath
/// session.
///
/// Guarantees:
/// - Never closes the sole remaining non-closed, non-failed path.
/// - Suppresses active probes on healthy `Active` paths already carrying
///   traffic.
/// - Deduplicates candidate endpoints against already-open remote addresses
///   and respects `config.max_managed_paths`.
#[must_use]
pub fn plan_multipath_actions(
    paths: &[ManagedPathInfo],
    candidates: &[CandidateEndpoint],
    config: &PathManagerConfig,
) -> Vec<PathAction> {
    let mut actions = Vec::new();
    let mut closing = BTreeSet::new();

    let mut open_count = paths
        .iter()
        .filter(|p| p.snapshot.state != PathState::Closed)
        .count();
    let usable_non_failed = paths
        .iter()
        .filter(|p| !matches!(p.snapshot.state, PathState::Closed | PathState::Failed))
        .count();
    let healthy_active_count = paths
        .iter()
        .filter(|p| p.snapshot.state == PathState::Active)
        .count();

    if config.auto_close_failed {
        for path in paths {
            if path.snapshot.state == PathState::Failed && usable_non_failed >= 1 && open_count > 1
            {
                actions.push(PathAction::ClosePath {
                    path_id: path.snapshot.id,
                });
                closing.insert(path.snapshot.id);
                open_count = open_count.saturating_sub(1);
            }
        }
    }

    if config.auto_demote_degraded {
        for path in paths {
            if closing.contains(&path.snapshot.id) {
                continue;
            }
            match path.snapshot.state {
                PathState::Degraded | PathState::Suspect
                    if healthy_active_count >= 1
                        && path.advertised_status == MultipathStatusHint::Available =>
                {
                    actions.push(PathAction::SetStatus {
                        path_id: path.snapshot.id,
                        status: MultipathStatusHint::Backup,
                    });
                }
                PathState::Active if path.advertised_status == MultipathStatusHint::Backup => {
                    actions.push(PathAction::SetStatus {
                        path_id: path.snapshot.id,
                        status: MultipathStatusHint::Available,
                    });
                }
                _ => {}
            }
        }
    }

    for path in paths {
        if closing.contains(&path.snapshot.id) {
            continue;
        }
        let delay = next_probe_delay(
            path.snapshot.state,
            path.snapshot.estimated.consecutive_probe_failures,
            path.is_carrying_traffic,
            &config.probe,
        );
        if let Some(required_delay) = delay
            && path
                .since_last_probe
                .is_none_or(|elapsed| elapsed >= required_delay)
        {
            actions.push(PathAction::Ping {
                path_id: path.snapshot.id,
            });
        }
    }

    if config.auto_open_candidates {
        let mut open_remotes = BTreeSet::new();
        for path in paths {
            if path.snapshot.state != PathState::Closed
                && !closing.contains(&path.snapshot.id)
                && let Some(addr) = path.remote_addr
            {
                open_remotes.insert(addr);
            }
        }

        for candidate in candidates {
            if open_count >= config.max_managed_paths {
                break;
            }
            if open_remotes.insert(candidate.addr) {
                actions.push(PathAction::OpenCandidate {
                    remote_addr: candidate.addr,
                    status: MultipathStatusHint::Available,
                });
                open_count += 1;
            }
        }
    }

    actions
}

#[cfg(test)]
mod tests {
    use core::str::FromStr;

    use super::*;
    use crate::locator::EndpointSource;
    use crate::metrics::{EstimatedPathMetrics, ObservedPathMetrics};
    use crate::scheduler::PathCost;

    fn addr(s: &str) -> SocketAddr {
        match SocketAddr::from_str(s) {
            Ok(a) => a,
            Err(err) => panic!("invalid addr {s}: {err}"),
        }
    }

    fn make_path(
        id: u64,
        state: PathState,
        remote: &str,
        status: MultipathStatusHint,
        carrying_traffic: bool,
        since_last_probe: Option<Duration>,
    ) -> ManagedPathInfo {
        ManagedPathInfo {
            snapshot: PathSnapshot {
                id: PathId::new(id),
                state,
                cost: PathCost::Unmetered,
                observed: ObservedPathMetrics::default(),
                estimated: EstimatedPathMetrics::default(),
            },
            remote_addr: Some(addr(remote)),
            advertised_status: status,
            is_carrying_traffic: carrying_traffic,
            since_last_probe,
        }
    }

    #[test]
    fn opens_missing_candidates_up_to_cap_and_deduplicates() {
        let paths = vec![make_path(
            0,
            PathState::Active,
            "127.0.0.1:4000",
            MultipathStatusHint::Available,
            true,
            None,
        )];
        let candidates = vec![
            CandidateEndpoint::new(addr("127.0.0.1:4000"), EndpointSource::Static),
            CandidateEndpoint::new(addr("127.0.0.1:4001"), EndpointSource::Static),
            CandidateEndpoint::new(addr("127.0.0.1:4002"), EndpointSource::Static),
            CandidateEndpoint::new(addr("127.0.0.1:4003"), EndpointSource::Static),
        ];
        let cfg = PathManagerConfig {
            max_managed_paths: 2,
            ..PathManagerConfig::default()
        };

        let actions = plan_multipath_actions(&paths, &candidates, &cfg);
        assert_eq!(
            actions,
            vec![PathAction::OpenCandidate {
                remote_addr: addr("127.0.0.1:4001"),
                status: MultipathStatusHint::Available,
            }]
        );
    }

    #[test]
    fn suppresses_active_traffic_probes_and_pings_idle_or_degraded() {
        let cfg = PathManagerConfig::default();
        let paths = vec![
            make_path(
                0,
                PathState::Active,
                "127.0.0.1:4000",
                MultipathStatusHint::Available,
                true,
                None,
            ),
            make_path(
                1,
                PathState::Active,
                "127.0.0.1:4001",
                MultipathStatusHint::Available,
                false,
                Some(Duration::from_secs(3)),
            ),
            make_path(
                2,
                PathState::Suspect,
                "127.0.0.1:4002",
                MultipathStatusHint::Backup,
                false,
                Some(Duration::from_millis(200)),
            ),
        ];

        let actions = plan_multipath_actions(&paths, &[], &cfg);
        assert_eq!(
            actions,
            vec![PathAction::Ping {
                path_id: PathId::new(1),
            }]
        );
    }

    #[test]
    fn demotes_degraded_and_restores_recovered_status() {
        let cfg = PathManagerConfig::default();
        let paths = vec![
            make_path(
                0,
                PathState::Active,
                "127.0.0.1:4000",
                MultipathStatusHint::Backup,
                true,
                None,
            ),
            make_path(
                1,
                PathState::Degraded,
                "127.0.0.1:4001",
                MultipathStatusHint::Available,
                true,
                Some(Duration::ZERO),
            ),
        ];

        let actions = plan_multipath_actions(&paths, &[], &cfg);
        assert_eq!(
            actions,
            vec![
                PathAction::SetStatus {
                    path_id: PathId::new(0),
                    status: MultipathStatusHint::Available,
                },
                PathAction::SetStatus {
                    path_id: PathId::new(1),
                    status: MultipathStatusHint::Backup,
                },
            ]
        );
    }

    #[test]
    fn closes_failed_path_only_when_another_usable_path_exists() {
        let cfg = PathManagerConfig::default();

        let two_paths = vec![
            make_path(
                0,
                PathState::Failed,
                "127.0.0.1:4000",
                MultipathStatusHint::Available,
                false,
                None,
            ),
            make_path(
                1,
                PathState::Active,
                "127.0.0.1:4001",
                MultipathStatusHint::Available,
                true,
                None,
            ),
        ];
        assert_eq!(
            plan_multipath_actions(&two_paths, &[], &cfg),
            vec![PathAction::ClosePath {
                path_id: PathId::new(0),
            }]
        );

        let only_failed = vec![make_path(
            0,
            PathState::Failed,
            "127.0.0.1:4000",
            MultipathStatusHint::Available,
            false,
            None,
        )];
        let actions = plan_multipath_actions(&only_failed, &[], &cfg);
        assert!(
            !actions
                .iter()
                .any(|a| matches!(a, PathAction::ClosePath { .. })),
            "must never close the sole remaining path: {actions:?}"
        );
        assert!(
            actions
                .iter()
                .any(|a| matches!(a, PathAction::Ping { path_id } if *path_id == PathId::new(0)))
        );
    }
}
