//! Windowed per-path loss EWMA and RFC 6298 RTT variance tracking.
//!
//! Transport stacks (`quinn` and `noq`) report lifetime cumulative packet
//! counters (`sent_packets`, `lost_packets`). Dividing lifetime totals causes
//! two distinct failure modes:
//!
//! 1. Handshake or path-validation PTO losses permanently latch a brand-new
//!    path into `loss_rate >= 0.05` (`Degraded`).
//! 2. After thousands of clean packets, a sudden 30% loss burst is diluted
//!    below the degradation threshold for minutes.
//!
//! [`PathMetricsTracker`] replaces the naive ratio with an asymmetric
//! counter-delta EWMA (`Δlost / Δsent`) and derives RFC 6298-style `rtt_var`
//! whenever inbound datagram counters advance.

use std::time::Duration;

/// Fast-attack smoothing factor applied when fresh window loss worsens.
const LOSS_ALPHA_UP: f64 = 0.45;

/// Recovery smoothing factor applied when fresh window loss improves.
const LOSS_ALPHA_DOWN: f64 = 0.30;

/// Residual EWMA floor below which a clean sample snaps directly to `0.0`.
const LOSS_ZERO_EPSILON: f64 = 1e-4;

/// Stateful per-path tracker deriving windowed loss rate and RTT variance
/// from monotonic transport counters.
#[derive(Debug, Clone)]
pub(crate) struct PathMetricsTracker {
    prev_sent: u64,
    prev_lost: u64,
    prev_rx_datagrams: u64,
    ewma_loss: f64,
    last_rtt: Option<Duration>,
    rtt_var: Option<Duration>,
}

impl Default for PathMetricsTracker {
    fn default() -> Self {
        Self::new(0, 0, 0)
    }
}

impl PathMetricsTracker {
    /// Seeds baseline transport counters so pre-establishment handshake or
    /// validation PTO artifacts do not latch `loss_rate` on a freshly opened
    /// path.
    #[must_use]
    pub(crate) const fn new(
        initial_sent: u64,
        initial_lost: u64,
        initial_rx_datagrams: u64,
    ) -> Self {
        Self {
            prev_sent: initial_sent,
            prev_lost: initial_lost,
            prev_rx_datagrams: initial_rx_datagrams,
            ewma_loss: 0.0,
            last_rtt: None,
            rtt_var: None,
        }
    }

    /// Incorporates a new transport counter snapshot and returns the updated
    /// `(windowed_loss_rate, rtt_var)` pair.
    #[allow(clippy::cast_precision_loss)]
    pub(crate) fn observe(
        &mut self,
        sent: u64,
        lost: u64,
        rtt: Duration,
        rx_datagrams: u64,
    ) -> (f64, Option<Duration>) {
        if sent < self.prev_sent || lost < self.prev_lost {
            // Handle counter reset cleanly without underflow.
            self.prev_sent = sent;
            self.prev_lost = lost;
            self.ewma_loss = 0.0;
        } else {
            let delta_sent = sent - self.prev_sent;
            let delta_lost = lost - self.prev_lost;
            if delta_sent > 0 || delta_lost > 0 {
                let denom = delta_sent.max(delta_lost).max(1) as f64;
                let sample_loss = (delta_lost as f64 / denom).clamp(0.0, 1.0);
                let alpha = if sample_loss > self.ewma_loss {
                    LOSS_ALPHA_UP
                } else {
                    LOSS_ALPHA_DOWN
                };
                self.ewma_loss = (self.ewma_loss + alpha * (sample_loss - self.ewma_loss))
                    .clamp(0.0, 1.0);
                if sample_loss == 0.0 && self.ewma_loss < LOSS_ZERO_EPSILON {
                    self.ewma_loss = 0.0;
                }
                self.prev_sent = sent;
                self.prev_lost = lost;
            }
        }

        if rx_datagrams > self.prev_rx_datagrams {
            if let Some(prev_rtt) = self.last_rtt {
                let diff = rtt.abs_diff(prev_rtt);
                let next_var = match self.rtt_var {
                    Some(prev_var) => prev_var.mul_f64(0.75) + diff.mul_f64(0.25),
                    None => diff,
                };
                self.rtt_var = Some(next_var);
            }
            self.last_rtt = Some(rtt);
            self.prev_rx_datagrams = rx_datagrams;
        }

        (self.ewma_loss, self.rtt_var)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_burst_after_long_clean_run_triggers_high_loss() {
        let mut tracker = PathMetricsTracker::new(0, 0, 0);
        let rtt = Duration::from_millis(20);

        let (loss, _) = tracker.observe(10_000, 0, rtt, 10_000);
        assert!(loss.abs() < f64::EPSILON);

        // 30% burst (15/50 dropped) — lifetime cumulative would be 0.15%.
        let (burst_loss, _) = tracker.observe(10_050, 15, rtt, 10_035);
        assert!(
            burst_loss > 0.05,
            "expected windowed loss > 0.05 on fresh 30% burst, got {burst_loss}"
        );
        assert!(
            (burst_loss - 0.135).abs() < 1e-6,
            "expected 0.45 * 0.30 = 0.135, got {burst_loss}"
        );
    }

    #[test]
    fn baseline_seeded_handshake_pto_losses_stay_zero_on_clean_traffic() {
        let mut tracker = PathMetricsTracker::new(22, 3, 20);
        let rtt = Duration::from_millis(18);

        let (loss0, _) = tracker.observe(22, 3, rtt, 20);
        assert!(loss0.abs() < f64::EPSILON);

        let (loss1, _) = tracker.observe(42, 3, rtt, 40);
        assert!(loss1.abs() < f64::EPSILON);
    }

    #[test]
    fn burst_loss_decays_cleanly_back_below_threshold_and_to_zero() {
        let mut tracker = PathMetricsTracker::new(0, 0, 0);
        let rtt = Duration::from_millis(18);

        let (peak, _) = tracker.observe(50, 15, rtt, 35);
        assert!(peak > 0.10);

        let mut current = peak;
        let mut sent = 50;
        let mut rx = 35;
        let mut steps_below_5pct = None;
        for step in 1..=40 {
            sent += 20;
            rx += 20;
            let (loss, _) = tracker.observe(sent, 15, rtt, rx);
            current = loss;
            if steps_below_5pct.is_none() && loss < 0.05 {
                steps_below_5pct = Some(step);
            }
        }

        assert!(
            steps_below_5pct.is_some_and(|s| s <= 4),
            "expected recovery below 0.05 within 4 clean windows, got {steps_below_5pct:?}"
        );
        assert!(
            current.abs() < f64::EPSILON,
            "expected eventual snap to 0.0, got {current}"
        );
    }

    #[test]
    fn counter_reset_clears_state_without_underflow() {
        let mut tracker = PathMetricsTracker::new(0, 0, 0);
        let rtt = Duration::from_millis(25);

        let (burst, _) = tracker.observe(100, 30, rtt, 70);
        assert!(burst > 0.05);

        let (reset_loss, _) = tracker.observe(10, 0, rtt, 80);
        assert!(reset_loss.abs() < f64::EPSILON);

        let (after_reset, _) = tracker.observe(20, 0, rtt, 90);
        assert!(after_reset.abs() < f64::EPSILON);
    }

    #[test]
    fn rtt_var_tracks_rfc6298_ewma_only_on_rx_progress() {
        let mut tracker = PathMetricsTracker::new(0, 0, 0);

        let (_, v1) = tracker.observe(10, 0, Duration::from_millis(20), 1);
        assert_eq!(v1, None);

        // No new RX datagram -> no RTT variance update.
        let (_, v_idle) = tracker.observe(11, 0, Duration::from_millis(80), 1);
        assert_eq!(v_idle, None);

        // Second RX sample establishes initial diff = |30 - 20| = 10ms.
        let (_, v2) = tracker.observe(12, 0, Duration::from_millis(30), 2);
        assert_eq!(v2, Some(Duration::from_millis(10)));

        // Third RX sample: |50 - 30| = 20ms -> 0.75 * 10 + 0.25 * 20 = 12.5ms.
        let (_, v3) = tracker.observe(13, 0, Duration::from_millis(50), 3);
        assert_eq!(v3, Some(Duration::from_micros(12_500)));

        // Stale RX counter leaves rtt_var unchanged.
        let (_, v_stale) = tracker.observe(14, 0, Duration::from_millis(100), 3);
        assert_eq!(v_stale, Some(Duration::from_micros(12_500)));
    }
}
