//! Deterministic path failover selection and candidate ranking.

use core::time::Duration;

use crate::path::{PathId, PathRecord, PathRegistry, PathState};

/// Policy governing fallback path selection when the current path degrades
/// or fails.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct FailoverConfig {
    /// If `true`, falls back to the best [`PathState::Degraded`] path when no
    /// [`PathState::Active`] backup exists. If `false`, triggers session
    /// recovery instead of using a degraded alternative.
    pub allow_degraded_fallback: bool,
}

impl Default for FailoverConfig {
    fn default() -> Self {
        Self {
            allow_degraded_fallback: true,
        }
    }
}

/// Action recommended by [`select_failover_action`].
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum FailoverDecision {
    /// Keep using the current path without switching (prevents oscillation).
    KeepCurrent(PathId),
    /// Migrate or fail over from `from` to the higher-ranked candidate `to`.
    SwitchTo {
        /// Previously selected path, if any.
        from: Option<PathId>,
        /// Target validated path chosen as replacement.
        to: PathId,
    },
    /// No usable validated path remains; enter session recovery.
    TriggerSessionRecovery,
    /// Registry has no paths at all and no current path is assigned.
    NoViablePath,
}

/// Selects the next failover action deterministically from a [`PathRegistry`].
///
/// Ranking rule (lower is better):
/// 1. Smoothed RTT (`observed.srtt`, treating `None` as `Duration::MAX`).
/// 2. Higher stability score (inverted and quantized to integer basis points).
/// 3. Lower [`PathId`] for deterministic tie-breaking.
#[must_use]
pub fn select_failover_action(
    registry: &PathRegistry,
    current: Option<PathId>,
    config: &FailoverConfig,
) -> FailoverDecision {
    let current_state = current.and_then(|id| registry.get(id)).map(|rec| rec.state);

    if let (Some(id), Some(PathState::Active)) = (current, current_state) {
        return FailoverDecision::KeepCurrent(id);
    }

    if let Some(best_active) = best_candidate(registry, current, PathState::Active) {
        return FailoverDecision::SwitchTo {
            from: current,
            to: best_active,
        };
    }

    if let (Some(id), Some(PathState::Degraded)) = (current, current_state) {
        return FailoverDecision::KeepCurrent(id);
    }

    if config.allow_degraded_fallback
        && let Some(best_degraded) = best_candidate(registry, current, PathState::Degraded)
    {
        return FailoverDecision::SwitchTo {
            from: current,
            to: best_degraded,
        };
    }

    if current.is_some() || !registry.is_empty() {
        FailoverDecision::TriggerSessionRecovery
    } else {
        FailoverDecision::NoViablePath
    }
}

fn best_candidate(
    registry: &PathRegistry,
    exclude: Option<PathId>,
    desired_state: PathState,
) -> Option<PathId> {
    registry
        .paths()
        .filter(|rec| rec.state == desired_state && Some(rec.id) != exclude)
        .min_by_key(|rec| rank_key(rec))
        .map(|rec| rec.id)
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn rank_key(rec: &PathRecord) -> (Duration, u32, PathId) {
    let rtt = rec.observed.srtt.unwrap_or(Duration::MAX);
    let score = if rec.estimated.stability_score.is_finite() {
        rec.estimated.stability_score.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let instability_bps = ((1.0 - score) * 10_000.0).round() as u32;
    (rtt, instability_bps, rec.id)
}

#[cfg(test)]
mod tests {
    use core::str::FromStr;
    use std::net::SocketAddr;

    use super::*;
    use crate::metrics::{ObservedPathMetrics, PathHealthConfig};
    use crate::path::PathEndpoint;

    fn add_path(reg: &mut PathRegistry, port: u16, state: PathState, rtt_ms: u64) -> PathId {
        let addr = match SocketAddr::from_str(&format!("10.0.0.2:{port}")) {
            Ok(a) => a,
            Err(err) => panic!("addr parse: {err}"),
        };
        let remote = match SocketAddr::from_str("10.0.0.1:5000") {
            Ok(a) => a,
            Err(err) => panic!("remote parse: {err}"),
        };
        let id = match reg.register_candidate(PathEndpoint {
            local_interface: Some(format!("eth{port}")),
            local_addr: addr,
            remote_addr: remote,
        }) {
            Ok(id) => id,
            Err(err) => panic!("register: {err}"),
        };
        assert!(reg.transition(id, PathState::Validating).is_ok());
        assert!(reg.transition(id, PathState::Active).is_ok());
        let cfg = PathHealthConfig::default();
        let obs = ObservedPathMetrics {
            srtt: Some(Duration::from_millis(rtt_ms)),
            last_activity_at: Some(Duration::from_secs(1)),
            ..ObservedPathMetrics::default()
        };
        let _ = reg.update_observed(id, obs, Duration::from_secs(1), &cfg);
        if reg.get(id).map(|r| r.state) != Some(state) {
            assert!(reg.transition(id, state).is_ok());
        }
        id
    }

    #[test]
    fn empty_registry_reports_no_viable_path() {
        let reg = PathRegistry::default();
        assert_eq!(
            select_failover_action(&reg, None, &FailoverConfig::default()),
            FailoverDecision::NoViablePath
        );
    }

    #[test]
    fn keeps_healthy_current_even_if_faster_backup_exists() {
        let mut reg = PathRegistry::default();
        let current = add_path(&mut reg, 1, PathState::Active, 40);
        let _faster = add_path(&mut reg, 2, PathState::Active, 10);
        assert_eq!(
            select_failover_action(&reg, Some(current), &FailoverConfig::default()),
            FailoverDecision::KeepCurrent(current)
        );
    }

    #[test]
    fn switches_to_lowest_rtt_active_backup_on_failure_or_degradation() {
        let mut reg = PathRegistry::default();
        let failing = add_path(&mut reg, 1, PathState::Suspect, 15);
        let _slow = add_path(&mut reg, 2, PathState::Active, 80);
        let fast = add_path(&mut reg, 3, PathState::Active, 20);
        let tie = add_path(&mut reg, 4, PathState::Active, 20);
        assert!(fast < tie);

        assert_eq!(
            select_failover_action(&reg, Some(failing), &FailoverConfig::default()),
            FailoverDecision::SwitchTo {
                from: Some(failing),
                to: fast,
            }
        );
    }

    #[test]
    fn degraded_current_kept_when_no_active_backup_exists() {
        let mut reg = PathRegistry::default();
        let degraded = add_path(&mut reg, 1, PathState::Degraded, 250);
        let _other_degraded = add_path(&mut reg, 2, PathState::Degraded, 210);
        assert_eq!(
            select_failover_action(&reg, Some(degraded), &FailoverConfig::default()),
            FailoverDecision::KeepCurrent(degraded)
        );
    }

    #[test]
    fn degraded_fallback_respects_config_and_triggers_recovery_when_exhausted() {
        let mut reg = PathRegistry::default();
        let failed = add_path(&mut reg, 1, PathState::Failed, 10);
        let degraded = add_path(&mut reg, 2, PathState::Degraded, 250);

        assert_eq!(
            select_failover_action(
                &reg,
                Some(failed),
                &FailoverConfig {
                    allow_degraded_fallback: true,
                }
            ),
            FailoverDecision::SwitchTo {
                from: Some(failed),
                to: degraded,
            }
        );

        assert_eq!(
            select_failover_action(
                &reg,
                Some(failed),
                &FailoverConfig {
                    allow_degraded_fallback: false,
                }
            ),
            FailoverDecision::TriggerSessionRecovery
        );
    }
}
