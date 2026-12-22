//! Bounded, sans-I/O replay cache for signed, nonce-carrying datagrams.
//!
//! Signed frames such as `LanBeacon` and relay `Register` carry a Unix
//! timestamp and a random 64-bit nonce. A timestamp window alone does not stop
//! an attacker from re-sending a captured frame from a different network
//! address *within* that window. [`ReplayCache`] remembers every accepted
//! `(PeerId, nonce)` pair until it can no longer pass the freshness check, so a
//! second arrival of the same signed frame is rejected.
//!
//! # Security properties
//!
//! - **Bounded memory:** at most `max_entries` pairs are retained.
//! - **Fail closed:** when the cache is full of still-live entries, new frames
//!   are rejected ([`ReplayVerdict::CacheFull`]) instead of evicting an entry
//!   that could still be replayed. Evicting would let an attacker flush the
//!   cache with their own validly-signed frames and then replay a victim's.
//! - **Monotonic expiry:** entries expire a fixed `retention_secs` after
//!   *insertion* (not after the attacker-influenced frame timestamp), so
//!   pruning is amortised O(1) from the front of a FIFO queue.
//!
//! The cache does not defeat an attacker who delivers the original frame
//! *before* the legitimate receiver sees it (a race); see `THREAT_MODEL.md`.

use std::collections::{BTreeSet, VecDeque};

use crate::identity::PeerId;

/// Outcome of presenting a frame to [`ReplayCache::check_and_insert`].
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum ReplayVerdict {
    /// First sighting of this `(peer, nonce)` pair; it has been recorded.
    Fresh,
    /// This exact `(peer, nonce)` pair was already accepted inside the window.
    Replay,
    /// The cache holds `max_entries` live entries; the frame was not recorded
    /// and must be rejected (fail closed).
    CacheFull,
}

/// Bounded, fail-closed `(PeerId, nonce)` replay detector with monotonic expiry.
///
/// Retains accepted pairs for `retention_secs` after insertion up to
/// `max_entries`, returning [`ReplayVerdict::CacheFull`] when saturated so an
/// attacker cannot evict live victim entries.
#[derive(Debug, Clone)]
pub struct ReplayCache {
    retention_secs: u64,
    max_entries: usize,
    seen: BTreeSet<(PeerId, [u8; 8])>,
    expiry_queue: VecDeque<(u64, PeerId, [u8; 8])>,
}

impl ReplayCache {
    /// Creates a cache retaining each accepted pair for `retention_secs` after
    /// insertion, holding at most `max_entries` pairs (minimum `1`).
    ///
    /// `retention_secs` must be at least `max_age_secs + max_future_skew_secs`
    /// of the freshness check it complements, otherwise a frame could outlive
    /// its cache entry and be replayed.
    #[must_use]
    pub fn new(retention_secs: u64, max_entries: usize) -> Self {
        Self {
            retention_secs,
            max_entries: max_entries.max(1),
            seen: BTreeSet::new(),
            expiry_queue: VecDeque::new(),
        }
    }

    /// Records `(peer, nonce)` if unseen at wall-clock time `now_secs` and
    /// reports whether the frame should be accepted.
    pub fn check_and_insert(
        &mut self,
        peer: PeerId,
        nonce: [u8; 8],
        now_secs: u64,
    ) -> ReplayVerdict {
        self.prune(now_secs);
        if self.seen.contains(&(peer, nonce)) {
            return ReplayVerdict::Replay;
        }
        if self.seen.len() >= self.max_entries {
            return ReplayVerdict::CacheFull;
        }
        self.seen.insert((peer, nonce));
        self.expiry_queue
            .push_back((now_secs.saturating_add(self.retention_secs), peer, nonce));
        ReplayVerdict::Fresh
    }

    /// Returns the number of live entries currently retained.
    #[must_use]
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Returns `true` if no entries are retained.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    fn prune(&mut self, now_secs: u64) {
        while let Some(&(expires_at, peer, nonce)) = self.expiry_queue.front() {
            if expires_at > now_secs {
                break;
            }
            self.expiry_queue.pop_front();
            self.seen.remove(&(peer, nonce));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(b: u8) -> PeerId {
        PeerId::from_bytes([b; 32])
    }

    #[test]
    fn rejects_replay_until_retention_elapses_then_accepts_again() {
        let mut cache = ReplayCache::new(10, 8);
        let n = [1_u8; 8];
        assert_eq!(
            cache.check_and_insert(peer(1), n, 100),
            ReplayVerdict::Fresh
        );
        assert_eq!(
            cache.check_and_insert(peer(1), n, 105),
            ReplayVerdict::Replay
        );
        assert_eq!(
            cache.check_and_insert(peer(1), n, 109),
            ReplayVerdict::Replay
        );
        // Expired at 110: the original frame is stale by then, so re-acceptance
        // is the caller's freshness check's job, not the cache's.
        assert_eq!(
            cache.check_and_insert(peer(1), n, 110),
            ReplayVerdict::Fresh
        );
    }

    #[test]
    fn distinguishes_peer_and_nonce() {
        let mut cache = ReplayCache::new(60, 8);
        assert_eq!(
            cache.check_and_insert(peer(1), [1; 8], 0),
            ReplayVerdict::Fresh
        );
        assert_eq!(
            cache.check_and_insert(peer(2), [1; 8], 0),
            ReplayVerdict::Fresh
        );
        assert_eq!(
            cache.check_and_insert(peer(1), [2; 8], 0),
            ReplayVerdict::Fresh
        );
        assert_eq!(cache.len(), 3);
    }

    #[test]
    fn fails_closed_when_full_and_never_evicts_live_entries() {
        let mut cache = ReplayCache::new(60, 2);
        assert_eq!(
            cache.check_and_insert(peer(1), [1; 8], 0),
            ReplayVerdict::Fresh
        );
        assert_eq!(
            cache.check_and_insert(peer(2), [2; 8], 0),
            ReplayVerdict::Fresh
        );
        // Attacker floods with their own frames: rejected, not evicting.
        assert_eq!(
            cache.check_and_insert(peer(9), [9; 8], 1),
            ReplayVerdict::CacheFull
        );
        // The victim's original entry is still protected against replay.
        assert_eq!(
            cache.check_and_insert(peer(1), [1; 8], 2),
            ReplayVerdict::Replay
        );
        // Capacity frees up only once entries genuinely expire.
        assert_eq!(
            cache.check_and_insert(peer(9), [9; 8], 61),
            ReplayVerdict::Fresh
        );
    }

    #[test]
    fn memory_stays_bounded_under_sustained_churn() {
        let mut cache = ReplayCache::new(5, 64);
        for t in 0..10_000_u64 {
            let mut nonce = [0_u8; 8];
            nonce.copy_from_slice(&t.to_be_bytes());
            let _ = cache.check_and_insert(peer(1), nonce, t);
            assert!(cache.len() <= 64);
        }
    }
}
