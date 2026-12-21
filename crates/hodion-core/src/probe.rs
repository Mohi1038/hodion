//! Rate-limited active probing schedule and anti-amplification budgeting.
//!
//! Active probes are intentionally avoided on healthy paths that are already
//! carrying traffic (transport ACKs supply telemetry for free). Unvalidated
//! paths are strictly constrained by the QUIC 3× anti-amplification rule.

use core::time::Duration;

use crate::path::PathState;

/// Configuration for rate-limited active probing across path states.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct ProbePolicy {
    /// Base probe interval for warm standby, degraded, suspect, or failed paths.
    pub base_interval: Duration,
    /// Upper bound on exponentially backed-off probe intervals.
    pub max_interval: Duration,
    /// Initial probe interval while validating a newly discovered path.
    pub validation_interval: Duration,
    /// Maximum `sent / received` byte multiplier allowed on unvalidated paths.
    pub anti_amplification_factor: u64,
}

impl Default for ProbePolicy {
    fn default() -> Self {
        Self {
            base_interval: Duration::from_secs(2),
            max_interval: Duration::from_secs(30),
            validation_interval: Duration::from_millis(250),
            anti_amplification_factor: 3,
        }
    }
}

/// Anti-amplification byte budget tracker for a single path.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
pub struct ProbeBudget {
    /// Total authenticated/inbound bytes observed prior to validation.
    pub bytes_received_unvalidated: u64,
    /// Total outbound bytes sent prior to validation.
    pub bytes_sent_unvalidated: u64,
    /// True once cryptographic path validation succeeded.
    pub validated: bool,
}

impl ProbeBudget {
    /// Creates an unvalidated budget with zero recorded bytes.
    #[must_use]
    pub const fn new_unvalidated() -> Self {
        Self {
            bytes_received_unvalidated: 0,
            bytes_sent_unvalidated: 0,
            validated: false,
        }
    }

    /// Creates an already-validated budget with no amplification cap.
    #[must_use]
    pub const fn new_validated() -> Self {
        Self {
            bytes_received_unvalidated: 0,
            bytes_sent_unvalidated: 0,
            validated: true,
        }
    }

    /// Records inbound bytes received on this path before validation.
    pub const fn record_received(&mut self, bytes: u64) {
        if !self.validated {
            self.bytes_received_unvalidated = self.bytes_received_unvalidated.saturating_add(bytes);
        }
    }

    /// Records outbound bytes transmitted on this path before validation.
    pub const fn record_sent(&mut self, bytes: u64) {
        if !self.validated {
            self.bytes_sent_unvalidated = self.bytes_sent_unvalidated.saturating_add(bytes);
        }
    }

    /// Marks the path validated, lifting the unvalidated amplification cap.
    pub const fn mark_validated(&mut self) {
        self.validated = true;
    }

    /// Returns `true` if the path has completed validation.
    #[must_use]
    pub const fn is_validated(&self) -> bool {
        self.validated
    }

    /// Returns remaining bytes that may be sent prior to validation.
    ///
    /// Validated paths return `u64::MAX`.
    #[must_use]
    pub const fn remaining_unvalidated_budget(&self, factor: u64) -> u64 {
        if self.validated {
            return u64::MAX;
        }
        let max_allowed = self.bytes_received_unvalidated.saturating_mul(factor);
        max_allowed.saturating_sub(self.bytes_sent_unvalidated)
    }

    /// Returns `true` if sending `bytes` obeys the anti-amplification budget.
    #[must_use]
    pub const fn can_send(&self, bytes: u64, factor: u64) -> bool {
        self.validated || bytes <= self.remaining_unvalidated_budget(factor)
    }
}

/// Computes the delay until the next active probe should be sent, or `None`
/// when no probe should be emitted.
#[must_use]
pub fn next_probe_delay(
    state: PathState,
    consecutive_failures: u32,
    is_carrying_traffic: bool,
    policy: &ProbePolicy,
) -> Option<Duration> {
    match state {
        PathState::Closed => None,
        PathState::Active if is_carrying_traffic => None,
        PathState::Active => Some(policy.base_interval),
        PathState::Candidate => Some(Duration::ZERO),
        PathState::Validating => Some(backoff(
            policy.validation_interval,
            consecutive_failures,
            policy.max_interval,
        )),
        PathState::Degraded | PathState::Suspect | PathState::Failed => Some(backoff(
            policy.base_interval,
            consecutive_failures,
            policy.max_interval,
        )),
    }
}

fn backoff(base: Duration, failures: u32, max_interval: Duration) -> Duration {
    let shift = failures.min(16);
    let multiplier = 1_u32 << shift;
    let scaled = base.saturating_mul(multiplier);
    if scaled > max_interval {
        max_interval
    } else {
        scaled
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_traffic_suppresses_redundant_probes() {
        let policy = ProbePolicy::default();
        assert_eq!(next_probe_delay(PathState::Active, 0, true, &policy), None);
        assert_eq!(
            next_probe_delay(PathState::Active, 0, false, &policy),
            Some(policy.base_interval)
        );
        assert_eq!(next_probe_delay(PathState::Closed, 0, false, &policy), None);
        assert_eq!(
            next_probe_delay(PathState::Candidate, 0, false, &policy),
            Some(Duration::ZERO)
        );
    }

    #[test]
    fn exponential_backoff_caps_at_max_interval() {
        let policy = ProbePolicy::default();
        assert_eq!(
            next_probe_delay(PathState::Validating, 0, false, &policy),
            Some(Duration::from_millis(250))
        );
        assert_eq!(
            next_probe_delay(PathState::Validating, 1, false, &policy),
            Some(Duration::from_millis(500))
        );
        assert_eq!(
            next_probe_delay(PathState::Validating, 20, false, &policy),
            Some(policy.max_interval)
        );
        assert_eq!(
            next_probe_delay(PathState::Suspect, 3, false, &policy),
            Some(Duration::from_secs(16))
        );
        assert_eq!(
            next_probe_delay(PathState::Failed, 10, false, &policy),
            Some(policy.max_interval)
        );
    }

    #[test]
    fn anti_amplification_budget_enforces_factor_until_validated() {
        let mut budget = ProbeBudget::new_unvalidated();
        assert!(!budget.is_validated());
        assert_eq!(budget.remaining_unvalidated_budget(3), 0);
        assert!(!budget.can_send(1, 3));

        budget.record_received(100);
        assert_eq!(budget.remaining_unvalidated_budget(3), 300);
        assert!(budget.can_send(300, 3));
        assert!(!budget.can_send(301, 3));

        budget.record_sent(250);
        assert_eq!(budget.remaining_unvalidated_budget(3), 50);
        assert!(budget.can_send(50, 3));
        assert!(!budget.can_send(51, 3));

        budget.mark_validated();
        assert!(budget.is_validated());
        assert_eq!(budget.remaining_unvalidated_budget(3), u64::MAX);
        assert!(budget.can_send(1_000_000, 3));
    }
}
