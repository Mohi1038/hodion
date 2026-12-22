//! **JAHR** — Jitter-Aware Hedged & HoL-Guarded Multipath Scheduler.
//!
//! Standard `MinRtt` selects whichever path currently reports the lowest
//! smoothed RTT (`SRTT`). On wireless and cellular links, mean `SRTT` lags
//! behind sudden jitter bursts, correlated packet loss, and handoff cliffs —
//! causing severe `p99` tail-latency spikes. Conversely, unconditional
//! replication (`Redundant`) cuts tail latency at the cost of ~100% duplicate
//! traffic on metered cellular links.
//!
//! [`AdaptiveHedgedScheduler`] addresses this trade-off deterministically and
//! without async I/O by combining three lightweight online mechanisms:
//!
//! 1. **Tail-aware completion estimator ($\hat{T}_p$):** ranks paths by
//!    estimated upper-tail completion time combining `SRTT`, observed or
//!    EWMA-derived jitter (`RTTVAR`), EWMA instantaneous loss weighted by
//!    effective `RTO`, and consecutive probe failures.
//! 2. **Multi-signal path risk score ($R(p) \in [0, 1]$):** detects fading
//!    links early from jitter ratio, instantaneous counter-delta loss,
//!    upward `SRTT` surge relative to a slowly relaxing baseline, probe
//!    failures, and `Degraded`/`Suspect` FSM state.
//! 3. **Token-bucket metered hedge budget:** selectively emits
//!    [`PathDirective::Duplicate`] across the best backup path only when
//!    $R(p^*) \ge \tau_{\text{hedge}}$ and the backup is competitive. When the
//!    backup is [`PathCost::Metered`], replication is strictly bounded by an
//!    asymptotic `max_metered_hedge_ratio` plus a finite `metered_burst_credits`
//!    bucket sized to ride out handoff cliffs.
//!
//! Because `noq 1.7` exposes `srtt` and cumulative packet counters without
//! `rtt_var`, this scheduler derives an RFC 6298-style `RTTVAR` estimate and
//! counter-delta EWMA loss rate directly from consecutive [`PathSnapshot`]s.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use crate::intent::StreamIntent;
use crate::path::{PathId, PathState};
use crate::scheduler::{MultipathScheduler, PathCost, PathDirective, PathSnapshot};

const MAX_TRACKED_PATHS: usize = 64;
const MIN_RTO_SECS: f64 = 0.200;
const MIN_SRTT_FLOOR_SECS: f64 = 0.001;
const RTT_VAR_BETA: f64 = 0.25;
const BASELINE_UP_ALPHA: f64 = 0.02;
const LOSS_ATTACK_ALPHA: f64 = 0.50;
const LOSS_DECAY_ALPHA: f64 = 0.15;
const EMERGENCY_MIN_CREDITS: f64 = 0.25;
const BACKUP_MAX_RISK: f64 = 0.85;
const BULK_MAX_RISK: f64 = 0.65;

/// Tuning parameters for [`AdaptiveHedgedScheduler`] (JAHR).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AdaptiveHedgedConfig {
    /// When `true`, [`StreamIntent::Background`] returns
    /// [`PathDirective::Defer`] if only [`PathCost::Metered`] paths exist.
    pub strict_metered_guard: bool,
    /// Tail-aware head-of-line avoidance gate: [`StreamIntent::Bulk`]
    /// aggregates only paths whose $\hat{T}_p$ is at most
    /// `fastest_t_hat * max_asymmetry_ratio`.
    pub max_asymmetry_ratio: f64,
    /// Effective loss threshold above which a path is excluded from bulk
    /// aggregation.
    pub max_aggregate_loss_rate: f64,
    /// Maximum distinct paths returned for [`StreamIntent::Redundant`].
    pub redundant_replicas: usize,
    /// Multiplier ($k_\sigma$) applied to jitter (`RTTVAR`) in $\hat{T}_p$.
    pub jitter_sigma_weight: f64,
    /// Weight ($\alpha_{\text{loss}}$) applied to `loss * rto` in $\hat{T}_p$.
    pub loss_rto_weight: f64,
    /// Weight ($\beta_{\text{probe}}$) applied to `probe_failures * srtt` in $\hat{T}_p$.
    pub probe_failure_weight: f64,
    /// Extra hysteresis margin (ms) added to [`PathCost::Metered`] paths when
    /// ranking the primary path to prevent noise-driven flapping onto billed links.
    pub metered_switch_hysteresis_ms: u64,
    /// Primary risk score $R(p^*) \in [0, 1]$ above which selective hedging activates.
    pub hedge_risk_threshold: f64,
    /// Critical risk threshold allowing an emergency metered hedge with
    /// reduced token credits (`>= 0.25`).
    pub emergency_risk_threshold: f64,
    /// Backup competitiveness gate: do not duplicate onto a backup path whose
    /// `t_hat` exceeds `primary_t_hat * max_hedge_backup_ratio`.
    pub max_hedge_backup_ratio: f64,
    /// Strict asymptotic cap on metered-path replication ratio (`[0.0, 1.0]`).
    pub max_metered_hedge_ratio: f64,
    /// Maximum token-bucket credits accumulated to absorb bursty handoff cliffs.
    pub metered_burst_credits: f64,
    /// Normalized jitter ratio (`jitter / srtt`) corresponding to full jitter risk.
    pub jitter_risk_ratio: f64,
    /// Instantaneous/observed loss rate corresponding to full loss risk.
    pub loss_risk_threshold: f64,
    /// Relative `SRTT` surge (`srtt / baseline - 1.0`) corresponding to full surge risk.
    pub rtt_surge_threshold: f64,
}

impl Default for AdaptiveHedgedConfig {
    fn default() -> Self {
        Self {
            strict_metered_guard: false,
            max_asymmetry_ratio: 2.5,
            max_aggregate_loss_rate: 0.05,
            redundant_replicas: 2,
            jitter_sigma_weight: 2.0,
            loss_rto_weight: 1.5,
            probe_failure_weight: 1.0,
            metered_switch_hysteresis_ms: 10,
            hedge_risk_threshold: 0.35,
            emergency_risk_threshold: 0.85,
            max_hedge_backup_ratio: 3.0,
            max_metered_hedge_ratio: 0.15,
            metered_burst_credits: 8.0,
            jitter_risk_ratio: 0.25,
            loss_risk_threshold: 0.03,
            rtt_surge_threshold: 0.60,
        }
    }
}

/// Cumulative runtime counters recorded by [`AdaptiveHedgedScheduler`].
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
pub struct AdaptiveSchedulerStats {
    /// Total `schedule` invocations across all intents.
    pub total_decisions: u64,
    /// Total `StreamIntent::Interactive` invocations.
    pub interactive_decisions: u64,
    /// Interactive invocations that emitted [`PathDirective::Duplicate`].
    pub hedged_decisions: u64,
    /// Hedges transmitted onto a non-metered backup path.
    pub unmetered_hedges: u64,
    /// Hedges transmitted onto a [`PathCost::Metered`] backup path.
    pub metered_hedges: u64,
    /// High-risk interactive hedges suppressed by the metered token bucket.
    pub budget_suppressed_hedges: u64,
    /// Secondary active paths excluded from bulk aggregation by tail-risk or headroom gating.
    pub hol_clamped_bulk: u64,
}

impl AdaptiveSchedulerStats {
    /// Returns the observed fraction of interactive decisions hedged onto a
    /// [`PathCost::Metered`] backup path.
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn observed_metered_hedge_ratio(&self) -> f64 {
        let denom = self.interactive_decisions.max(1) as f64;
        self.metered_hedges as f64 / denom
    }
}

#[derive(Debug, Clone, Copy)]
struct PathTracker {
    last_seen_seq: u64,
    last_srtt_secs: f64,
    baseline_srtt_secs: f64,
    derived_rtt_var_secs: f64,
    last_packets_sent: u64,
    last_packets_lost: u64,
    ewma_loss: f64,
    initialized: bool,
}

impl PathTracker {
    fn new(seq: u64) -> Self {
        Self {
            last_seen_seq: seq,
            last_srtt_secs: 0.0,
            baseline_srtt_secs: 0.0,
            derived_rtt_var_secs: 0.0,
            last_packets_sent: 0,
            last_packets_lost: 0,
            ewma_loss: 0.0,
            initialized: false,
        }
    }

    #[allow(clippy::cast_precision_loss)]
    fn update(&mut self, seq: u64, snap: &PathSnapshot) {
        self.last_seen_seq = seq;

        if let Some(srtt_dur) = snap.observed.srtt {
            let srtt = sanitize_non_neg(srtt_dur.as_secs_f64());
            if srtt > 0.0 {
                if self.initialized {
                    let sample_var = (srtt - self.last_srtt_secs).abs();
                    self.derived_rtt_var_secs = (1.0 - RTT_VAR_BETA) * self.derived_rtt_var_secs
                        + RTT_VAR_BETA * sample_var;
                    if srtt < self.baseline_srtt_secs {
                        // Track improvements immediately so recovery resets surge risk quickly.
                        self.baseline_srtt_secs = srtt;
                    } else {
                        self.baseline_srtt_secs = (1.0 - BASELINE_UP_ALPHA)
                            * self.baseline_srtt_secs
                            + BASELINE_UP_ALPHA * srtt;
                    }
                    self.last_srtt_secs = srtt;
                } else {
                    self.last_srtt_secs = srtt;
                    self.baseline_srtt_secs = srtt;
                    self.derived_rtt_var_secs = snap
                        .observed
                        .rtt_var
                        .map_or(0.0, |v| sanitize_non_neg(v.as_secs_f64()));
                    self.initialized = true;
                }
            }
        }

        let obs_loss = sanitize_unit(snap.observed.loss_rate);
        let sent = snap.observed.packets_sent;
        let lost = snap.observed.packets_lost;

        if sent > self.last_packets_sent && lost >= self.last_packets_lost {
            let d_sent = sent.saturating_sub(self.last_packets_sent);
            let d_lost = lost.saturating_sub(self.last_packets_lost).min(d_sent);
            let instant_loss = (d_lost as f64) / (d_sent as f64);
            let alpha = if instant_loss > self.ewma_loss {
                LOSS_ATTACK_ALPHA
            } else {
                LOSS_DECAY_ALPHA
            };
            self.ewma_loss =
                ((1.0 - alpha) * self.ewma_loss + alpha * instant_loss).clamp(0.0, 1.0);
        } else if sent < self.last_packets_sent || lost < self.last_packets_lost {
            // Counters reset (e.g., socket rebind or synthetic trace restart).
            self.ewma_loss = obs_loss;
        } else if sent == 0 {
            self.ewma_loss = obs_loss;
        }

        self.last_packets_sent = sent;
        self.last_packets_lost = lost;
    }
}

#[derive(Debug)]
struct AdaptiveState {
    seq: u64,
    trackers: BTreeMap<PathId, PathTracker>,
    metered_credits: f64,
    stats: AdaptiveSchedulerStats,
}

impl AdaptiveState {
    fn new(burst_credits: f64) -> Self {
        Self {
            seq: 0,
            trackers: BTreeMap::new(),
            metered_credits: sanitize_non_neg(burst_credits),
            stats: AdaptiveSchedulerStats::default(),
        }
    }

    fn update_trackers(&mut self, paths: &[PathSnapshot]) {
        self.seq = self.seq.saturating_add(1);
        let seq = self.seq;
        for snap in paths {
            let entry = self
                .trackers
                .entry(snap.id)
                .or_insert_with(|| PathTracker::new(seq));
            entry.update(seq, snap);
        }
        while self.trackers.len() > MAX_TRACKED_PATHS {
            let oldest = self
                .trackers
                .iter()
                .min_by_key(|(_, tr)| tr.last_seen_seq)
                .map(|(id, _)| *id);
            let Some(evict_id) = oldest else {
                break;
            };
            self.trackers.remove(&evict_id);
        }
    }

    fn refill_credits(&mut self, cfg: &AdaptiveHedgedConfig) {
        let rate = sanitize_unit(cfg.max_metered_hedge_ratio);
        let cap = sanitize_non_neg(cfg.metered_burst_credits);
        self.metered_credits = (self.metered_credits + rate).min(cap);
    }

    fn try_spend_metered_credit(&mut self, cfg: &AdaptiveHedgedConfig, emergency: bool) -> bool {
        let rate = sanitize_unit(cfg.max_metered_hedge_ratio);
        let allowed = self.metered_credits >= 1.0
            || (emergency && rate > 0.0 && self.metered_credits >= EMERGENCY_MIN_CREDITS);
        if allowed {
            // Preserve exact debt so emergency hedges cannot exceed the asymptotic rate.
            self.metered_credits -= 1.0 - rate;
            self.stats.hedged_decisions = self.stats.hedged_decisions.saturating_add(1);
            self.stats.metered_hedges = self.stats.metered_hedges.saturating_add(1);
            true
        } else {
            self.refill_credits(cfg);
            self.stats.budget_suppressed_hedges =
                self.stats.budget_suppressed_hedges.saturating_add(1);
            false
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ScoredPath {
    id: PathId,
    state: PathState,
    cost: PathCost,
    srtt_secs: f64,
    t_hat_secs: f64,
    rank_secs: f64,
    risk: f64,
    eff_loss: f64,
    probe_failures: u32,
    has_headroom: bool,
}

/// Sans-I/O **JAHR** (Jitter-Aware Hedged & HoL-Guarded) multipath scheduler.
///
/// Implements [`MultipathScheduler`] and can be plugged into
/// `hodion::MultipathNodeBuilder` or any standalone simulation harness.
#[derive(Debug)]
pub struct AdaptiveHedgedScheduler {
    config: AdaptiveHedgedConfig,
    state: Mutex<AdaptiveState>,
}

impl Default for AdaptiveHedgedScheduler {
    fn default() -> Self {
        Self::with_default_config()
    }
}

impl AdaptiveHedgedScheduler {
    /// Creates a new [`AdaptiveHedgedScheduler`] with explicit configuration.
    #[must_use]
    pub fn new(config: AdaptiveHedgedConfig) -> Self {
        let burst = sanitize_non_neg(config.metered_burst_credits);
        Self {
            config,
            state: Mutex::new(AdaptiveState::new(burst)),
        }
    }

    /// Creates a new [`AdaptiveHedgedScheduler`] using
    /// [`AdaptiveHedgedConfig::default`].
    #[must_use]
    pub fn with_default_config() -> Self {
        Self::new(AdaptiveHedgedConfig::default())
    }

    /// Returns a copy of the scheduler's static configuration.
    #[must_use]
    pub const fn config(&self) -> AdaptiveHedgedConfig {
        self.config
    }

    /// Returns a snapshot of cumulative scheduling counters.
    #[must_use]
    pub fn stats(&self) -> AdaptiveSchedulerStats {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.stats
    }

    /// Clears counters, per-path trackers, and refills metered burst credits.
    pub fn reset_stats(&self) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        *guard = AdaptiveState::new(self.config.metered_burst_credits);
    }

    fn score_path(&self, snap: &PathSnapshot, tracker: Option<&PathTracker>) -> ScoredPath {
        let cfg = &self.config;
        let srtt = snap.observed.srtt.map_or(f64::MAX / 8.0, |d| {
            let s = sanitize_non_neg(d.as_secs_f64());
            if s > 0.0 { s } else { MIN_SRTT_FLOOR_SECS }
        });
        let obs_var = snap
            .observed
            .rtt_var
            .map_or(0.0, |v| sanitize_non_neg(v.as_secs_f64()));
        let derived_var = tracker.map_or(0.0, |tr| tr.derived_rtt_var_secs);
        let eff_jitter = obs_var.max(derived_var);

        let obs_loss = sanitize_unit(snap.observed.loss_rate);
        let ewma_loss = tracker.map_or(0.0, |tr| tr.ewma_loss);
        let eff_loss = obs_loss.max(ewma_loss).clamp(0.0, 1.0);

        let rto = if srtt < f64::MAX / 16.0 {
            (srtt + 4.0 * eff_jitter).max(MIN_RTO_SECS)
        } else {
            MIN_RTO_SECS
        };

        let probe_failures = f64::from(snap.estimated.consecutive_probe_failures);
        let k_sigma = sanitize_non_neg(cfg.jitter_sigma_weight);
        let alpha_loss = sanitize_non_neg(cfg.loss_rto_weight);
        let beta_probe = sanitize_non_neg(cfg.probe_failure_weight);

        let t_hat_secs = if srtt < f64::MAX / 16.0 {
            srtt + k_sigma * eff_jitter
                + alpha_loss * eff_loss * rto
                + beta_probe * probe_failures * srtt
        } else {
            f64::MAX / 8.0
        };

        #[allow(clippy::cast_precision_loss)]
        let metered_hysteresis = if snap.cost == PathCost::Metered {
            (cfg.metered_switch_hysteresis_ms as f64) / 1000.0
        } else {
            0.0
        };
        let rank_secs = t_hat_secs + metered_hysteresis;

        let baseline = tracker
            .filter(|tr| tr.initialized && tr.baseline_srtt_secs > 0.0)
            .map_or(srtt, |tr| tr.baseline_srtt_secs)
            .max(MIN_SRTT_FLOOR_SECS);
        let denom_srtt = srtt.max(MIN_SRTT_FLOOR_SECS);

        let jit_thresh = sanitize_positive(cfg.jitter_risk_ratio, 0.25);
        let loss_thresh = sanitize_positive(cfg.loss_risk_threshold, 0.03);
        let surge_thresh = sanitize_positive(cfg.rtt_surge_threshold, 0.60);

        let r_jit = if srtt < f64::MAX / 16.0 {
            ((eff_jitter / denom_srtt) / jit_thresh).clamp(0.0, 1.0)
        } else {
            1.0
        };
        let r_loss = (eff_loss / loss_thresh).clamp(0.0, 1.0);
        let r_surge = if srtt < f64::MAX / 16.0 {
            (((srtt / baseline) - 1.0) / surge_thresh).clamp(0.0, 1.0)
        } else {
            1.0
        };
        let r_probe = (0.5 * probe_failures).min(1.0);
        let state_floor = match snap.state {
            PathState::Degraded => 0.65,
            PathState::Suspect => 1.0,
            _ => 0.0,
        };
        let risk = r_loss
            .max(r_probe)
            .max(state_floor)
            .max((0.55 * r_jit + 0.45 * r_surge).clamp(0.0, 1.0));

        let has_headroom = snap.observed.cwnd == 0 || snap.estimated.send_headroom > 0;

        ScoredPath {
            id: snap.id,
            state: snap.state,
            cost: snap.cost,
            srtt_secs: srtt,
            t_hat_secs,
            rank_secs,
            risk,
            eff_loss,
            probe_failures: snap.estimated.consecutive_probe_failures,
            has_headroom,
        }
    }

    fn collect_usable(&self, paths: &[PathSnapshot], state: &AdaptiveState) -> Vec<ScoredPath> {
        let mut active: Vec<ScoredPath> = paths
            .iter()
            .filter(|p| p.state == PathState::Active)
            .map(|p| self.score_path(p, state.trackers.get(&p.id)))
            .collect();
        if !active.is_empty() {
            active.sort_by(compare_rank);
            return active;
        }
        let mut degraded: Vec<ScoredPath> = paths
            .iter()
            .filter(|p| p.state == PathState::Degraded)
            .map(|p| self.score_path(p, state.trackers.get(&p.id)))
            .collect();
        degraded.sort_by(compare_rank);
        degraded
    }

    fn schedule_interactive(
        &self,
        usable: &[ScoredPath],
        state: &mut AdaptiveState,
    ) -> PathDirective {
        state.stats.interactive_decisions = state.stats.interactive_decisions.saturating_add(1);
        let Some(best_ranked) = usable.first().copied() else {
            state.refill_credits(&self.config);
            return PathDirective::Defer;
        };

        let hedge_thresh = sanitize_unit(self.config.hedge_risk_threshold);
        let backup_ratio = sanitize_positive(self.config.max_hedge_backup_ratio, 3.0);

        // If a metered path outranks an active unmetered path only because of a transient
        // jitter/loss spike (unmetered SRTT is still faster and probes still succeed),
        // treat the unmetered link as the fast primary and hedge onto the metered link
        // rather than silently shifting 100% of traffic onto billed cellular data.
        let fast_risky_unmetered = (best_ranked.cost == PathCost::Metered)
            .then(|| {
                usable.iter().skip(1).copied().find(|cand| {
                    cand.cost != PathCost::Metered
                        && cand.state == PathState::Active
                        && cand.probe_failures == 0
                        && cand.srtt_secs < best_ranked.srtt_secs
                        && cand.risk >= hedge_thresh
                        && best_ranked.t_hat_secs <= cand.t_hat_secs * backup_ratio
                })
            })
            .flatten();

        if let Some(unmetered_primary) = fast_risky_unmetered {
            let emergency =
                unmetered_primary.risk >= sanitize_unit(self.config.emergency_risk_threshold);
            if best_ranked.risk < BACKUP_MAX_RISK
                && state.try_spend_metered_credit(&self.config, emergency)
            {
                return PathDirective::Duplicate(vec![unmetered_primary.id, best_ranked.id]);
            }
            if best_ranked.risk >= BACKUP_MAX_RISK {
                state.refill_credits(&self.config);
            }
            // Under severe risk/loss (exceeding emergency threshold), fail over cleanly to metered.
            if emergency || best_ranked.risk < BACKUP_MAX_RISK && unmetered_primary.eff_loss >= 0.15
            {
                return PathDirective::Pin(best_ranked.id);
            }
            return PathDirective::Pin(unmetered_primary.id);
        }

        let primary = best_ranked;
        if primary.risk < hedge_thresh {
            state.refill_credits(&self.config);
            return PathDirective::Pin(primary.id);
        }

        let backup = usable
            .iter()
            .skip(1)
            .copied()
            .filter(|cand| {
                cand.risk < BACKUP_MAX_RISK && cand.t_hat_secs <= primary.t_hat_secs * backup_ratio
            })
            .min_by(|a, b| a.t_hat_secs.total_cmp(&b.t_hat_secs));

        let Some(backup) = backup else {
            state.refill_credits(&self.config);
            return PathDirective::Pin(primary.id);
        };

        if backup.cost != PathCost::Metered {
            state.stats.hedged_decisions = state.stats.hedged_decisions.saturating_add(1);
            state.stats.unmetered_hedges = state.stats.unmetered_hedges.saturating_add(1);
            return PathDirective::Duplicate(vec![primary.id, backup.id]);
        }

        let emergency = primary.risk >= sanitize_unit(self.config.emergency_risk_threshold);
        if state.try_spend_metered_credit(&self.config, emergency) {
            PathDirective::Duplicate(vec![primary.id, backup.id])
        } else if backup.t_hat_secs < primary.t_hat_secs {
            // Without replication credit, still switch primary if backup has lower raw tail time.
            PathDirective::Pin(backup.id)
        } else {
            PathDirective::Pin(primary.id)
        }
    }

    fn schedule_bulk(&self, usable: &[ScoredPath], state: &mut AdaptiveState) -> PathDirective {
        let Some(fastest) = usable
            .iter()
            .copied()
            .min_by(|a, b| a.t_hat_secs.total_cmp(&b.t_hat_secs))
        else {
            return PathDirective::Defer;
        };

        let ratio = sanitize_positive(self.config.max_asymmetry_ratio, 1.0).max(1.0);
        let loss_cap = sanitize_unit(self.config.max_aggregate_loss_rate);
        let max_t_hat = fastest.t_hat_secs * ratio;

        let mut compatible = vec![fastest.id];
        for cand in usable {
            if cand.id == fastest.id {
                continue;
            }
            let ok = cand.t_hat_secs <= max_t_hat
                && cand.eff_loss < loss_cap
                && cand.risk < BULK_MAX_RISK
                && cand.has_headroom;
            if ok {
                compatible.push(cand.id);
            } else {
                state.stats.hol_clamped_bulk = state.stats.hol_clamped_bulk.saturating_add(1);
            }
        }

        if compatible.len() >= 2 {
            PathDirective::Aggregate(compatible)
        } else {
            PathDirective::Pin(fastest.id)
        }
    }

    fn schedule_redundant(&self, usable: &[ScoredPath]) -> PathDirective {
        let limit = self.config.redundant_replicas.max(1);
        let mut ranked = usable.to_vec();
        ranked.sort_by(|a, b| {
            a.t_hat_secs
                .total_cmp(&b.t_hat_secs)
                .then_with(|| a.id.cmp(&b.id))
        });
        ranked.truncate(limit);
        match ranked.len() {
            0 => PathDirective::Defer,
            1 => PathDirective::Pin(ranked[0].id),
            _ => PathDirective::Duplicate(ranked.into_iter().map(|p| p.id).collect()),
        }
    }
}

impl MultipathScheduler for AdaptiveHedgedScheduler {
    fn schedule(&self, paths: &[PathSnapshot], intent: StreamIntent) -> PathDirective {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.stats.total_decisions = state.stats.total_decisions.saturating_add(1);
        state.update_trackers(paths);

        let usable = self.collect_usable(paths, &state);
        match intent {
            StreamIntent::Interactive => self.schedule_interactive(&usable, &mut state),
            StreamIntent::Redundant => self.schedule_redundant(&usable),
            StreamIntent::Bulk => self.schedule_bulk(&usable, &mut state),
            StreamIntent::Background => {
                let non_metered: Vec<ScoredPath> = usable
                    .iter()
                    .copied()
                    .filter(|p| p.cost != PathCost::Metered)
                    .collect();
                let directive = self.schedule_bulk(&non_metered, &mut state);
                if directive != PathDirective::Defer {
                    return directive;
                }
                if self.config.strict_metered_guard {
                    PathDirective::Defer
                } else {
                    usable
                        .first()
                        .map_or(PathDirective::Defer, |p| PathDirective::Pin(p.id))
                }
            }
        }
    }
}

fn compare_rank(a: &ScoredPath, b: &ScoredPath) -> core::cmp::Ordering {
    a.rank_secs
        .total_cmp(&b.rank_secs)
        .then_with(|| a.id.cmp(&b.id))
}

fn sanitize_non_neg(v: f64) -> f64 {
    if v.is_finite() && v > 0.0 { v } else { 0.0 }
}

fn sanitize_unit(v: f64) -> f64 {
    if v.is_finite() {
        v.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

fn sanitize_positive(v: f64, fallback: f64) -> f64 {
    if v.is_finite() && v > 0.0 {
        v
    } else {
        fallback
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::{EstimatedPathMetrics, ObservedPathMetrics};

    use core::time::Duration;

    fn make_snap(
        id: u64,
        cost: PathCost,
        srtt_ms: u64,
        rtt_var_ms: Option<u64>,
        loss: f64,
        packets_sent: u64,
        packets_lost: u64,
    ) -> PathSnapshot {
        let obs = ObservedPathMetrics {
            srtt: Some(Duration::from_millis(srtt_ms)),
            rtt_var: rtt_var_ms.map(Duration::from_millis),
            loss_rate: loss,
            packets_sent,
            packets_lost,
            cwnd: 65_536,
            ..ObservedPathMetrics::default()
        };
        let est = EstimatedPathMetrics::derive(&obs, 0, 0);
        PathSnapshot {
            id: PathId::new(id),
            state: PathState::Active,
            cost,
            observed: obs,
            estimated: est,
        }
    }

    #[test]
    fn calm_wifi_uses_zero_metered_hedges() {
        let sched = AdaptiveHedgedScheduler::with_default_config();
        let paths = [
            make_snap(0, PathCost::Unmetered, 15, Some(2), 0.0, 100, 0),
            make_snap(1, PathCost::Metered, 38, Some(4), 0.0, 100, 0),
        ];

        for _ in 0..200 {
            assert_eq!(
                sched.schedule(&paths, StreamIntent::Interactive),
                PathDirective::Pin(PathId::new(0))
            );
        }
        let stats = sched.stats();
        assert_eq!(stats.interactive_decisions, 200);
        assert_eq!(stats.metered_hedges, 0);
        assert_eq!(stats.hedged_decisions, 0);
        assert!(stats.observed_metered_hedge_ratio().abs() < f64::EPSILON);
    }

    #[test]
    fn jitter_and_loss_spike_triggers_hedging_even_when_srtt_stays_lowest() {
        let sched = AdaptiveHedgedScheduler::with_default_config();
        let impaired_wifi = [
            // SRTT is still 18ms < 38ms (MinRtt stays blindly pinned to 0!), but jitter & loss spiked.
            make_snap(0, PathCost::Unmetered, 18, Some(16), 0.06, 0, 0),
            make_snap(1, PathCost::Metered, 38, Some(3), 0.0, 0, 0),
        ];

        assert_eq!(
            sched.schedule(&impaired_wifi, StreamIntent::Interactive),
            PathDirective::Duplicate(vec![PathId::new(0), PathId::new(1)])
        );
        let stats = sched.stats();
        assert_eq!(stats.hedged_decisions, 1);
        assert_eq!(stats.metered_hedges, 1);
    }

    #[test]
    fn metered_token_bucket_strictly_bounds_asymptotic_replication_ratio() {
        let cfg = AdaptiveHedgedConfig {
            max_metered_hedge_ratio: 0.15,
            metered_burst_credits: 8.0,
            ..AdaptiveHedgedConfig::default()
        };
        let sched = AdaptiveHedgedScheduler::new(cfg);
        let stormy = [
            make_snap(0, PathCost::Unmetered, 18, Some(12), 0.05, 0, 0),
            make_snap(1, PathCost::Metered, 38, Some(3), 0.0, 0, 0),
        ];

        let n = 2_000;
        for _ in 0..n {
            let _ = sched.schedule(&stormy, StreamIntent::Interactive);
        }
        let stats = sched.stats();
        let observed = stats.observed_metered_hedge_ratio();
        let theoretical_bound =
            cfg.max_metered_hedge_ratio + cfg.metered_burst_credits / f64::from(n) + 0.005;
        assert!(
            observed <= theoretical_bound,
            "metered hedge ratio {observed:.4} exceeded bound {theoretical_bound:.4}"
        );
        assert!(stats.budget_suppressed_hedges > 0);
        assert!(stats.metered_hedges > 0);
    }

    #[test]
    fn bulk_hol_gate_clamps_high_jitter_equal_srtt_peer() {
        let sched = AdaptiveHedgedScheduler::with_default_config();
        let equal_srtt_diff_jitter = [
            make_snap(0, PathCost::Unmetered, 20, Some(2), 0.0, 0, 0),
            make_snap(1, PathCost::Unmetered, 20, Some(35), 0.0, 0, 0),
        ];

        assert_eq!(
            sched.schedule(&equal_srtt_diff_jitter, StreamIntent::Bulk),
            PathDirective::Pin(PathId::new(0))
        );
        assert_eq!(sched.stats().hol_clamped_bulk, 1);
    }

    #[test]
    fn derives_rtt_var_and_instantaneous_delta_loss_without_transport_rtt_var() {
        let sched = AdaptiveHedgedScheduler::with_default_config();
        // Warm baseline with calm noq-style samples (rtt_var: None).
        for i in 1..=5_u64 {
            let calm = [
                make_snap(0, PathCost::Unmetered, 16, None, 0.0, i * 100, 0),
                make_snap(1, PathCost::Metered, 35, None, 0.0, i * 100, 0),
            ];
            let _ = sched.schedule(&calm, StreamIntent::Interactive);
        }
        assert_eq!(sched.stats().metered_hedges, 0);

        // Cumulative loss rate is tiny (4 / 600 = 0.67%), but the latest window dropped 4 / 100 = 4%.
        let burst = [
            make_snap(0, PathCost::Unmetered, 34, None, 4.0 / 600.0, 600, 4),
            make_snap(1, PathCost::Metered, 35, None, 0.0, 600, 0),
        ];
        assert!(matches!(
            sched.schedule(&burst, StreamIntent::Interactive),
            PathDirective::Duplicate(_)
        ));
        assert_eq!(sched.stats().metered_hedges, 1);
    }

    #[test]
    fn adversarial_nan_inf_and_empty_inputs_never_panic() {
        let sched = AdaptiveHedgedScheduler::new(AdaptiveHedgedConfig {
            jitter_sigma_weight: f64::NAN,
            max_metered_hedge_ratio: f64::INFINITY,
            metered_burst_credits: -5.0,
            ..AdaptiveHedgedConfig::default()
        });
        assert_eq!(
            sched.schedule(&[], StreamIntent::Interactive),
            PathDirective::Defer
        );

        let weird = [PathSnapshot {
            id: PathId::new(9),
            state: PathState::Active,
            cost: PathCost::Unmetered,
            observed: ObservedPathMetrics {
                srtt: Some(Duration::ZERO),
                rtt_var: Some(Duration::from_secs(9_999)),
                loss_rate: f64::NAN,
                ..ObservedPathMetrics::default()
            },
            estimated: EstimatedPathMetrics::default(),
        }];
        assert_eq!(
            sched.schedule(&weird, StreamIntent::Interactive),
            PathDirective::Pin(PathId::new(9))
        );
    }
}
