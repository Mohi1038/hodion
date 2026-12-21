//! Observed vs. estimated path metrics and deterministic health evaluation.
//!
//! HODION deliberately separates **observed** metrics (reported directly by
//! transport ACK/RTT/loss counters) from **estimated** metrics (derived scores,
//! jitter ratios, headroom, and probe failure streaks) to prevent feedback
//! loops and make health decisions testable without I/O.

use core::time::Duration;

use crate::path::PathState;

/// Raw transport measurements observed directly from ACKs and counters.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ObservedPathMetrics {
    /// Smoothed round-trip time estimate, if at least one sample exists.
    pub srtt: Option<Duration>,
    /// Round-trip time variation (mean deviation), if measured.
    pub rtt_var: Option<Duration>,
    /// Packet loss ratio clamped to `[0.0, 1.0]`.
    pub loss_rate: f64,
    /// Bytes currently in flight awaiting acknowledgment.
    pub bytes_in_flight: u64,
    /// Current congestion window in bytes.
    pub cwnd: u64,
    /// Cumulative packets or datagrams sent on this path.
    pub packets_sent: u64,
    /// Cumulative packets declared lost on this path.
    pub packets_lost: u64,
    /// Monotonic timestamp (relative to node/session start) of last inbound
    /// packet or probe response observed on this path.
    pub last_activity_at: Option<Duration>,
}

/// Metrics derived from [`ObservedPathMetrics`] and probing counters.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct EstimatedPathMetrics {
    /// Estimated jitter (currently derived directly from `rtt_var`).
    pub jitter: Duration,
    /// Available congestion-window headroom (`cwnd.saturating_sub(bytes_in_flight)`).
    pub send_headroom: u64,
    /// Deterministic stability score in `[0.0, 1.0]` (`1.0` = most stable).
    pub stability_score: f64,
    /// Consecutive unanswered active probes observed on this path.
    pub consecutive_probe_failures: u32,
    /// Consecutive healthy observations/probes used for recovery hysteresis.
    pub recovery_streak: u32,
}

impl EstimatedPathMetrics {
    /// Derives estimated metrics deterministically from observed measurements
    /// and probe counters.
    #[must_use]
    pub fn derive(
        observed: &ObservedPathMetrics,
        consecutive_probe_failures: u32,
        recovery_streak: u32,
    ) -> Self {
        let jitter = observed.rtt_var.unwrap_or(Duration::ZERO);
        let send_headroom = observed.cwnd.saturating_sub(observed.bytes_in_flight);

        let loss = if observed.loss_rate.is_finite() {
            observed.loss_rate.clamp(0.0, 1.0)
        } else {
            1.0
        };

        let jitter_penalty = observed
            .srtt
            .filter(|srtt| !srtt.is_zero())
            .map_or(0.0, |srtt| {
                (jitter.as_secs_f64() / srtt.as_secs_f64()).min(1.0) * 0.25
            });

        let failure_penalty = (f64::from(consecutive_probe_failures) * 0.2).min(1.0);
        let stability_score = (1.0 - loss - jitter_penalty - failure_penalty).clamp(0.0, 1.0);

        Self {
            jitter,
            send_headroom,
            stability_score,
            consecutive_probe_failures,
            recovery_streak,
        }
    }
}

/// Thresholds controlling path health classification and hysteresis.
#[derive(Debug, Clone, PartialEq)]
pub struct PathHealthConfig {
    /// Smoothed RTT at or above which a path is considered degraded.
    pub degraded_rtt: Duration,
    /// Loss ratio in `[0.0, 1.0]` at or above which a path is degraded.
    pub degraded_loss_rate: f64,
    /// Duration of silence since `last_activity_at` before marking suspect.
    pub suspect_silence: Duration,
    /// Consecutive probe failures before transitioning to [`PathState::Suspect`].
    pub suspect_probe_failures: u32,
    /// Consecutive probe failures before transitioning to [`PathState::Failed`].
    pub failed_probe_failures: u32,
    /// Consecutive healthy observations/probes required before recovering
    /// from `Degraded` or `Suspect` back to `Active`.
    pub recovery_successes_required: u32,
}

impl Default for PathHealthConfig {
    fn default() -> Self {
        Self {
            degraded_rtt: Duration::from_millis(200),
            degraded_loss_rate: 0.05,
            suspect_silence: Duration::from_secs(3),
            suspect_probe_failures: 2,
            failed_probe_failures: 5,
            recovery_successes_required: 2,
        }
    }
}

/// Evaluates the next [`PathState`] from observed and estimated metrics.
///
/// Only returns `current` or a target state permitted by
/// [`PathState::can_transition_to`]. Unvalidated states (`Candidate`,
/// `Validating`, `Failed`) and terminal `Closed` are never auto-promoted to
/// `Active` by passive telemetry alone.
#[must_use]
pub fn evaluate_path_health(
    current: PathState,
    observed: &ObservedPathMetrics,
    estimated: &EstimatedPathMetrics,
    now: Duration,
    config: &PathHealthConfig,
) -> PathState {
    if !matches!(
        current,
        PathState::Active | PathState::Degraded | PathState::Suspect
    ) {
        return current;
    }

    if estimated.consecutive_probe_failures >= config.failed_probe_failures {
        return PathState::Failed;
    }

    let silent = observed
        .last_activity_at
        .is_some_and(|last| now.saturating_sub(last) >= config.suspect_silence);
    if silent || estimated.consecutive_probe_failures >= config.suspect_probe_failures {
        return PathState::Suspect;
    }

    let loss = if observed.loss_rate.is_finite() {
        observed.loss_rate.clamp(0.0, 1.0)
    } else {
        1.0
    };
    let impaired = loss >= config.degraded_loss_rate
        || observed.srtt.is_some_and(|rtt| rtt >= config.degraded_rtt);

    if impaired {
        return PathState::Degraded;
    }

    match current {
        PathState::Active => PathState::Active,
        PathState::Degraded | PathState::Suspect => {
            if estimated.recovery_streak >= config.recovery_successes_required {
                PathState::Active
            } else {
                current
            }
        }
        _ => current,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy_observed(now: Duration) -> ObservedPathMetrics {
        ObservedPathMetrics {
            srtt: Some(Duration::from_millis(20)),
            rtt_var: Some(Duration::from_millis(4)),
            loss_rate: 0.0,
            bytes_in_flight: 1200,
            cwnd: 12_000,
            packets_sent: 100,
            packets_lost: 0,
            last_activity_at: Some(now),
        }
    }

    #[test]
    fn derived_metrics_compute_headroom_jitter_and_bounded_score() {
        let obs = healthy_observed(Duration::from_secs(5));
        let est = EstimatedPathMetrics::derive(&obs, 0, 1);
        assert_eq!(est.jitter, Duration::from_millis(4));
        assert_eq!(est.send_headroom, 10_800);
        assert!((est.stability_score - 0.95).abs() < 1e-9);

        let awful = ObservedPathMetrics {
            loss_rate: f64::NAN,
            bytes_in_flight: 20_000,
            cwnd: 12_000,
            ..ObservedPathMetrics::default()
        };
        let awful_est = EstimatedPathMetrics::derive(&awful, 10, 0);
        assert_eq!(awful_est.send_headroom, 0);
        assert!(awful_est.stability_score.abs() < f64::EPSILON);
    }

    #[test]
    fn evaluate_transitions_through_degraded_suspect_failed_and_hysteresis_recovery() {
        let cfg = PathHealthConfig::default();
        let now = Duration::from_secs(10);

        let ok = healthy_observed(now);
        let ok_est = EstimatedPathMetrics::derive(&ok, 0, 0);
        assert_eq!(
            evaluate_path_health(PathState::Active, &ok, &ok_est, now, &cfg),
            PathState::Active
        );

        let high_rtt = ObservedPathMetrics {
            srtt: Some(Duration::from_millis(250)),
            ..ok.clone()
        };
        assert_eq!(
            evaluate_path_health(PathState::Active, &high_rtt, &ok_est, now, &cfg),
            PathState::Degraded
        );

        let high_loss = ObservedPathMetrics {
            loss_rate: 0.10,
            ..ok.clone()
        };
        assert_eq!(
            evaluate_path_health(PathState::Active, &high_loss, &ok_est, now, &cfg),
            PathState::Degraded
        );

        let silent = ObservedPathMetrics {
            last_activity_at: Some(Duration::from_secs(6)),
            ..ok.clone()
        };
        assert_eq!(
            evaluate_path_health(PathState::Active, &silent, &ok_est, now, &cfg),
            PathState::Suspect
        );

        let suspect_est = EstimatedPathMetrics::derive(&ok, cfg.suspect_probe_failures, 0);
        assert_eq!(
            evaluate_path_health(PathState::Active, &ok, &suspect_est, now, &cfg),
            PathState::Suspect
        );

        let failed_est = EstimatedPathMetrics::derive(&ok, cfg.failed_probe_failures, 0);
        assert_eq!(
            evaluate_path_health(PathState::Suspect, &ok, &failed_est, now, &cfg),
            PathState::Failed
        );

        // Recovery requires reaching recovery_successes_required.
        let one_ok = EstimatedPathMetrics::derive(&ok, 0, 1);
        assert_eq!(
            evaluate_path_health(PathState::Degraded, &ok, &one_ok, now, &cfg),
            PathState::Degraded
        );
        let two_ok = EstimatedPathMetrics::derive(&ok, 0, 2);
        assert_eq!(
            evaluate_path_health(PathState::Degraded, &ok, &two_ok, now, &cfg),
            PathState::Active
        );
        assert_eq!(
            evaluate_path_health(PathState::Suspect, &ok, &two_ok, now, &cfg),
            PathState::Active
        );
    }

    #[test]
    fn unvalidated_and_terminal_states_are_not_auto_promoted() {
        let cfg = PathHealthConfig::default();
        let now = Duration::from_secs(10);
        let ok = healthy_observed(now);
        let est = EstimatedPathMetrics::derive(&ok, 0, 10);

        for state in [
            PathState::Candidate,
            PathState::Validating,
            PathState::Failed,
            PathState::Closed,
        ] {
            assert_eq!(evaluate_path_health(state, &ok, &est, now, &cfg), state);
        }
    }
}
