//! Pure sans-I/O multipath scheduling policies and intent-driven directives.
//!
//! Schedulers consume read-only [`PathSnapshot`]s and a stream's
//! [`StreamIntent`] to produce an explicit [`PathDirective`]. Because this
//! module has zero async runtime or transport dependencies, scheduling logic
//! is deterministic and directly testable under synthetic path topologies.

use core::time::Duration;

use crate::intent::StreamIntent;
use crate::metrics::{EstimatedPathMetrics, ObservedPathMetrics};
use crate::path::{PathId, PathState};

/// Cost hint associated with a candidate path for scheduler policy decisions.
///
/// Mirrors `hodion_net::InterfaceCost` so `hodion-core` stays decoupled from
/// OS discovery crates.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Default)]
pub enum PathCost {
    /// No per-byte usage restriction.
    Unmetered,
    /// Usage-limited or billed link (e.g., cellular tether).
    Metered,
    /// Cost characteristics are unknown.
    #[default]
    Unknown,
}

/// Read-only snapshot of a single path fed into a [`MultipathScheduler`].
#[derive(Debug, Clone, PartialEq)]
pub struct PathSnapshot {
    /// Session-scoped identifier of the path.
    pub id: PathId,
    /// Current lifecycle state.
    pub state: PathState,
    /// Cost classification of the interface carrying this path.
    pub cost: PathCost,
    /// Raw metrics observed from the transport.
    pub observed: ObservedPathMetrics,
    /// Derived health indicators.
    pub estimated: EstimatedPathMetrics,
}

/// Scheduling directive emitted for an application stream or redundant message.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum PathDirective {
    /// Pin the stream strictly to a single path (`StreamAffinity::Sticky`).
    Pin(PathId),
    /// Allow the transport to aggregate across multiple compatible paths
    /// (`StreamAffinity::Any`).
    Aggregate(Vec<PathId>),
    /// Replicate critical small payloads across distinct active paths.
    Duplicate(Vec<PathId>),
    /// No policy-compliant path is currently available.
    Defer,
}

/// Configuration for [`SchedulerPolicy::IntentAware`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct IntentSchedulerConfig {
    /// When `true`, [`StreamIntent::Background`] returns
    /// [`PathDirective::Defer`] if only [`PathCost::Metered`] paths exist.
    /// When `false`, metered paths are avoided whenever any non-metered usable
    /// path exists, and used only as a last resort.
    pub strict_metered_guard: bool,
    /// BLEST-inspired head-of-line avoidance gate: [`StreamIntent::Bulk`]
    /// aggregates only paths whose smoothed RTT is at most
    /// `fastest_srtt * max_asymmetry_ratio`.
    pub max_asymmetry_ratio: f64,
    /// Paths whose observed loss rate meets or exceeds this threshold are
    /// excluded from multi-path bulk aggregation.
    pub max_aggregate_loss_rate: f64,
    /// Maximum number of distinct paths used for [`StreamIntent::Redundant`].
    pub redundant_replicas: usize,
}

impl Default for IntentSchedulerConfig {
    fn default() -> Self {
        Self {
            strict_metered_guard: false,
            max_asymmetry_ratio: 2.5,
            max_aggregate_loss_rate: 0.05,
            redundant_replicas: 2,
        }
    }
}

/// Built-in deterministic multipath scheduling policies.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SchedulerPolicy {
    /// Keeps the lowest-[`PathId`] active path; falls back to the best
    /// degraded path only when no active path exists.
    PrimaryBackup,
    /// Always selects the active path with the lowest observed RTT
    /// (tie-breaking by stability score, then [`PathId`]).
    MinRtt,
    /// Replicates traffic across up to `max_replicas` distinct usable paths
    /// ranked by lowest RTT.
    Redundant {
        /// Maximum number of replicas to emit per message.
        max_replicas: usize,
    },
    /// Applies per-stream [`StreamIntent`] policies combining RTT, loss,
    /// asymmetry gating, redundancy, and metered-link cost awareness.
    IntentAware(IntentSchedulerConfig),
}

impl Default for SchedulerPolicy {
    fn default() -> Self {
        Self::IntentAware(IntentSchedulerConfig::default())
    }
}

/// Trait implemented by pluggable sans-I/O multipath schedulers.
pub trait MultipathScheduler: Send + Sync {
    /// Selects a [`PathDirective`] for a stream with `intent` given `paths`.
    fn schedule(&self, paths: &[PathSnapshot], intent: StreamIntent) -> PathDirective;
}

impl MultipathScheduler for SchedulerPolicy {
    fn schedule(&self, paths: &[PathSnapshot], intent: StreamIntent) -> PathDirective {
        match *self {
            Self::PrimaryBackup => schedule_primary_backup(paths),
            Self::MinRtt => schedule_min_rtt(paths),
            Self::Redundant { max_replicas } => schedule_redundant(paths, max_replicas),
            Self::IntentAware(cfg) => schedule_intent_aware(paths, intent, &cfg),
        }
    }
}

fn schedule_primary_backup(paths: &[PathSnapshot]) -> PathDirective {
    if let Some(primary) = paths
        .iter()
        .filter(|p| p.state == PathState::Active)
        .min_by_key(|p| p.id)
    {
        return PathDirective::Pin(primary.id);
    }
    best_by_rtt(paths, PathState::Degraded)
        .map_or(PathDirective::Defer, |p| PathDirective::Pin(p.id))
}

fn schedule_min_rtt(paths: &[PathSnapshot]) -> PathDirective {
    if let Some(best) = best_by_rtt(paths, PathState::Active) {
        return PathDirective::Pin(best.id);
    }
    best_by_rtt(paths, PathState::Degraded)
        .map_or(PathDirective::Defer, |p| PathDirective::Pin(p.id))
}

fn schedule_redundant(paths: &[PathSnapshot], max_replicas: usize) -> PathDirective {
    let limit = max_replicas.max(1);
    let mut ranked = ranked_usable(paths);
    if ranked.is_empty() {
        return PathDirective::Defer;
    }
    ranked.truncate(limit);
    if ranked.len() == 1 {
        PathDirective::Pin(ranked[0].id)
    } else {
        PathDirective::Duplicate(ranked.into_iter().map(|p| p.id).collect())
    }
}

fn schedule_intent_aware(
    paths: &[PathSnapshot],
    intent: StreamIntent,
    cfg: &IntentSchedulerConfig,
) -> PathDirective {
    match intent {
        StreamIntent::Interactive => schedule_min_rtt(paths),
        StreamIntent::Redundant => schedule_redundant(paths, cfg.redundant_replicas),
        StreamIntent::Bulk => schedule_bulk(paths, cfg),
        StreamIntent::Background => {
            let non_metered: Vec<PathSnapshot> = paths
                .iter()
                .filter(|p| p.cost != PathCost::Metered)
                .cloned()
                .collect();
            let non_metered_directive = schedule_bulk(&non_metered, cfg);
            if non_metered_directive != PathDirective::Defer {
                return non_metered_directive;
            }
            if cfg.strict_metered_guard {
                PathDirective::Defer
            } else {
                schedule_min_rtt(paths)
            }
        }
    }
}

fn schedule_bulk(paths: &[PathSnapshot], cfg: &IntentSchedulerConfig) -> PathDirective {
    let mut active: Vec<&PathSnapshot> = paths
        .iter()
        .filter(|p| p.state == PathState::Active)
        .collect();
    if active.is_empty() {
        return best_by_rtt(paths, PathState::Degraded)
            .map_or(PathDirective::Defer, |p| PathDirective::Pin(p.id));
    }

    active.sort_by_key(|p| rank_key(p));
    let fastest = active[0];
    let ratio = if cfg.max_asymmetry_ratio.is_finite() && cfg.max_asymmetry_ratio >= 1.0 {
        cfg.max_asymmetry_ratio
    } else {
        1.0
    };

    let Some(fastest_rtt) = fastest.observed.srtt.filter(|r| !r.is_zero()) else {
        return PathDirective::Pin(fastest.id);
    };
    let scaled_secs = fastest_rtt.as_secs_f64() * ratio;
    let max_allowed_rtt = Duration::try_from_secs_f64(scaled_secs).unwrap_or(Duration::MAX);

    let compatible: Vec<PathId> = active
        .into_iter()
        .filter(|p| {
            let loss_ok = p.observed.loss_rate.is_finite()
                && p.observed.loss_rate < cfg.max_aggregate_loss_rate;
            let rtt_ok = p.observed.srtt.is_some_and(|r| r <= max_allowed_rtt);
            p.id == fastest.id || (loss_ok && rtt_ok)
        })
        .map(|p| p.id)
        .collect();

    if compatible.len() >= 2 {
        PathDirective::Aggregate(compatible)
    } else {
        PathDirective::Pin(fastest.id)
    }
}

fn ranked_usable(paths: &[PathSnapshot]) -> Vec<&PathSnapshot> {
    let mut active: Vec<&PathSnapshot> = paths
        .iter()
        .filter(|p| p.state == PathState::Active)
        .collect();
    active.sort_by_key(|p| rank_key(p));
    if !active.is_empty() {
        return active;
    }

    let mut degraded: Vec<&PathSnapshot> = paths
        .iter()
        .filter(|p| p.state == PathState::Degraded)
        .collect();
    degraded.sort_by_key(|p| rank_key(p));
    degraded
}

fn best_by_rtt(paths: &[PathSnapshot], state: PathState) -> Option<&PathSnapshot> {
    paths
        .iter()
        .filter(|p| p.state == state)
        .min_by_key(|p| rank_key(p))
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn rank_key(p: &PathSnapshot) -> (Duration, u32, PathId) {
    let rtt = p.observed.srtt.unwrap_or(Duration::MAX);
    let score = if p.estimated.stability_score.is_finite() {
        p.estimated.stability_score.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let instability_bps = ((1.0 - score) * 10_000.0).round() as u32;
    (rtt, instability_bps, p.id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(id: u64, state: PathState, cost: PathCost, rtt_ms: u64, loss: f64) -> PathSnapshot {
        let obs = ObservedPathMetrics {
            srtt: Some(Duration::from_millis(rtt_ms)),
            loss_rate: loss,
            ..ObservedPathMetrics::default()
        };
        let est = EstimatedPathMetrics::derive(&obs, 0, 0);
        PathSnapshot {
            id: PathId::new(id),
            state,
            cost,
            observed: obs,
            estimated: est,
        }
    }

    #[test]
    fn primary_backup_and_min_rtt_behave_deterministically() {
        let paths = vec![
            snap(1, PathState::Active, PathCost::Unmetered, 60, 0.0),
            snap(2, PathState::Active, PathCost::Unmetered, 12, 0.0),
            snap(3, PathState::Failed, PathCost::Unmetered, 5, 0.0),
        ];

        assert_eq!(
            SchedulerPolicy::PrimaryBackup.schedule(&paths, StreamIntent::Interactive),
            PathDirective::Pin(PathId::new(1))
        );
        assert_eq!(
            SchedulerPolicy::MinRtt.schedule(&paths, StreamIntent::Interactive),
            PathDirective::Pin(PathId::new(2))
        );
        assert_eq!(
            SchedulerPolicy::MinRtt.schedule(&[], StreamIntent::Interactive),
            PathDirective::Defer
        );
    }

    #[test]
    fn redundant_duplicates_across_top_k_or_pins_single() {
        let two = vec![
            snap(1, PathState::Active, PathCost::Unmetered, 40, 0.0),
            snap(2, PathState::Active, PathCost::Unmetered, 10, 0.0),
            snap(3, PathState::Active, PathCost::Unmetered, 25, 0.0),
        ];
        assert_eq!(
            SchedulerPolicy::Redundant { max_replicas: 2 }.schedule(&two, StreamIntent::Redundant),
            PathDirective::Duplicate(vec![PathId::new(2), PathId::new(3)])
        );

        let one = vec![snap(7, PathState::Active, PathCost::Unmetered, 15, 0.0)];
        assert_eq!(
            SchedulerPolicy::Redundant { max_replicas: 2 }.schedule(&one, StreamIntent::Redundant),
            PathDirective::Pin(PathId::new(7))
        );
    }

    #[test]
    fn intent_aware_bulk_aggregates_symmetric_and_pins_asymmetric() {
        let policy = SchedulerPolicy::default();

        let symmetric = vec![
            snap(1, PathState::Active, PathCost::Unmetered, 10, 0.0),
            snap(2, PathState::Active, PathCost::Unmetered, 20, 0.01),
        ];
        assert_eq!(
            policy.schedule(&symmetric, StreamIntent::Bulk),
            PathDirective::Aggregate(vec![PathId::new(1), PathId::new(2)])
        );

        let asymmetric = vec![
            snap(1, PathState::Active, PathCost::Unmetered, 10, 0.0),
            snap(2, PathState::Active, PathCost::Unmetered, 80, 0.0),
        ];
        assert_eq!(
            policy.schedule(&asymmetric, StreamIntent::Bulk),
            PathDirective::Pin(PathId::new(1))
        );

        let lossy_peer = vec![
            snap(1, PathState::Active, PathCost::Unmetered, 10, 0.0),
            snap(2, PathState::Active, PathCost::Unmetered, 12, 0.20),
        ];
        assert_eq!(
            policy.schedule(&lossy_peer, StreamIntent::Bulk),
            PathDirective::Pin(PathId::new(1))
        );
    }

    #[test]
    fn intent_aware_background_avoids_metered_and_respects_strict_guard() {
        let mixed = vec![
            snap(1, PathState::Active, PathCost::Metered, 5, 0.0),
            snap(2, PathState::Active, PathCost::Unmetered, 45, 0.0),
        ];
        let lenient = SchedulerPolicy::default();
        assert_eq!(
            lenient.schedule(&mixed, StreamIntent::Interactive),
            PathDirective::Pin(PathId::new(1))
        );
        assert_eq!(
            lenient.schedule(&mixed, StreamIntent::Background),
            PathDirective::Pin(PathId::new(2))
        );

        let metered_only = vec![snap(1, PathState::Active, PathCost::Metered, 5, 0.0)];
        assert_eq!(
            lenient.schedule(&metered_only, StreamIntent::Background),
            PathDirective::Pin(PathId::new(1))
        );

        let strict = SchedulerPolicy::IntentAware(IntentSchedulerConfig {
            strict_metered_guard: true,
            ..IntentSchedulerConfig::default()
        });
        assert_eq!(
            strict.schedule(&metered_only, StreamIntent::Background),
            PathDirective::Defer
        );
    }
}
