//! Bounded sliding-window deduplicator for redundant multi-path messages.

use std::collections::{HashSet, VecDeque};

/// Default maximum number of sequence IDs retained by [`RedundantDeduplicator`].
pub const DEFAULT_DEDUP_WINDOW: usize = 1024;

/// Bounded FIFO deduplicator ensuring replicated messages sent over multiple
/// paths are delivered at most once within the retention window.
#[derive(Debug, Clone)]
pub struct RedundantDeduplicator {
    max_entries: usize,
    order: VecDeque<u64>,
    seen: HashSet<u64>,
}

impl Default for RedundantDeduplicator {
    fn default() -> Self {
        Self::new(DEFAULT_DEDUP_WINDOW)
    }
}

impl RedundantDeduplicator {
    /// Creates a new deduplicator retaining at most `max_entries` sequence IDs.
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            order: VecDeque::with_capacity(max_entries.min(DEFAULT_DEDUP_WINDOW)),
            seen: HashSet::with_capacity(max_entries.min(DEFAULT_DEDUP_WINDOW)),
        }
    }

    /// Returns `true` if `seq` has not been seen inside the current window
    /// (recording it and evicting the oldest entry if full), or `false` if it
    /// is a duplicate.
    pub fn check_and_insert(&mut self, seq: u64) -> bool {
        if !self.seen.insert(seq) {
            return false;
        }
        if self.order.len() >= self.max_entries
            && let Some(oldest) = self.order.pop_front()
        {
            self.seen.remove(&oldest);
        }
        self.order.push_back(seq);
        true
    }

    /// Returns the number of sequence IDs currently tracked.
    #[must_use]
    pub fn len(&self) -> usize {
        self.order.len()
    }

    /// Returns `true` if no sequence IDs are currently tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_first_arrival_rejects_duplicate_and_evicts_bounded_fifo() {
        let mut dedup = RedundantDeduplicator::new(2);
        assert!(dedup.is_empty());

        assert!(dedup.check_and_insert(10));
        assert!(!dedup.check_and_insert(10));
        assert!(dedup.check_and_insert(20));
        assert_eq!(dedup.len(), 2);

        // Inserting a third evicts 10 (oldest), keeping 20 and 30.
        assert!(dedup.check_and_insert(30));
        assert_eq!(dedup.len(), 2);
        assert!(!dedup.check_and_insert(20));
        assert!(dedup.check_and_insert(10));
    }
}
