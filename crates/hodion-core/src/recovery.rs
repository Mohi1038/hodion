//! Exponential-backoff recovery policy for total transport outage handling.

use core::time::Duration;

/// Controls whether and how aggressively a logical session attempts to
/// re-establish an authenticated transport connection after all paths fail.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct RecoveryPolicy {
    /// Enables automatic session recovery after `IdleTimeout` or
    /// `TransportError` closures. Explicit local/remote closes never trigger
    /// recovery.
    pub enabled: bool,
    /// Maximum number of recovery dial attempts before closing the session.
    pub max_attempts: u32,
    /// Backoff duration for attempt 1 (scaled exponentially for later tries).
    pub initial_backoff: Duration,
    /// Upper bound on any single recovery backoff sleep.
    pub max_backoff: Duration,
    /// Maximum wall-clock elapsed duration across all recovery attempts.
    pub total_timeout: Duration,
}

impl Default for RecoveryPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            max_attempts: 5,
            initial_backoff: Duration::from_millis(200),
            max_backoff: Duration::from_secs(10),
            total_timeout: Duration::from_secs(30),
        }
    }
}

impl RecoveryPolicy {
    /// Returns a policy that disables automatic session recovery.
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            max_attempts: 0,
            initial_backoff: Duration::ZERO,
            max_backoff: Duration::ZERO,
            total_timeout: Duration::ZERO,
        }
    }

    /// Computes the capped exponential backoff for a 1-indexed `attempt`, or
    /// `None` if recovery is disabled or `attempt` is out of bounds.
    #[must_use]
    pub fn backoff_for_attempt(&self, attempt: u32) -> Option<Duration> {
        if !self.enabled || attempt == 0 || attempt > self.max_attempts {
            return None;
        }
        let shift = attempt.saturating_sub(1).min(16);
        let multiplier = 1_u32 << shift;
        let scaled = self.initial_backoff.saturating_mul(multiplier);
        Some(scaled.min(self.max_backoff))
    }

    /// Returns `true` if `attempt` is permitted given `elapsed` recovery time.
    #[must_use]
    pub fn can_retry(&self, attempt: u32, elapsed: Duration) -> bool {
        self.backoff_for_attempt(attempt).is_some() && elapsed < self.total_timeout
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_policy_never_retries() {
        let policy = RecoveryPolicy::disabled();
        assert!(!policy.enabled);
        assert_eq!(policy.backoff_for_attempt(1), None);
        assert!(!policy.can_retry(1, Duration::ZERO));
    }

    #[test]
    fn exponential_backoff_bounds_attempts_and_caps_duration() {
        let policy = RecoveryPolicy {
            enabled: true,
            max_attempts: 4,
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_millis(350),
            total_timeout: Duration::from_secs(2),
        };

        assert_eq!(policy.backoff_for_attempt(0), None);
        assert_eq!(
            policy.backoff_for_attempt(1),
            Some(Duration::from_millis(100))
        );
        assert_eq!(
            policy.backoff_for_attempt(2),
            Some(Duration::from_millis(200))
        );
        assert_eq!(
            policy.backoff_for_attempt(3),
            Some(Duration::from_millis(350))
        );
        assert_eq!(
            policy.backoff_for_attempt(4),
            Some(Duration::from_millis(350))
        );
        assert_eq!(policy.backoff_for_attempt(5), None);

        assert!(policy.can_retry(1, Duration::ZERO));
        assert!(policy.can_retry(4, Duration::from_millis(1999)));
        assert!(!policy.can_retry(1, Duration::from_secs(2)));
        assert!(!policy.can_retry(5, Duration::ZERO));
    }
}
