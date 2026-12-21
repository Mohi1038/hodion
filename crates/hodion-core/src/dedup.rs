//! Bounded sliding-window deduplicator for redundant multi-path messages.

use std::collections::{HashSet, VecDeque};

/// Default maximum number of sequence IDs retained by [`RedundantDeduplicator`].
pub const DEFAULT_DEDUP_WINDOW: usize = 1024;

/// Magic prefix for versioned HODION redundant message frames.
pub const REDUNDANT_FRAME_MAGIC: [u8; 4] = *b"HXR1";

/// Current wire version for redundant message frames.
pub const REDUNDANT_FRAME_VERSION: u8 = 1;

/// Exact header byte length for versioned redundant message frames:
/// `magic(4) | version(1) | flags(1) | seq(8 BE)`.
pub const REDUNDANT_FRAME_HEADER_LEN: usize = 14;

/// Encodes a redundant message with the versioned `HXR1` header.
#[must_use]
pub fn encode_redundant_frame(seq: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(REDUNDANT_FRAME_HEADER_LEN + payload.len());
    out.extend_from_slice(&REDUNDANT_FRAME_MAGIC);
    out.push(REDUNDANT_FRAME_VERSION);
    out.push(0);
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Decodes and validates a versioned `HXR1` redundant message frame.
///
/// Returns `Some((seq, payload))`, or `None` if truncated or carrying an
/// unknown magic prefix or unsupported version byte.
#[must_use]
pub fn decode_redundant_frame(frame: &[u8]) -> Option<(u64, &[u8])> {
    if frame.len() < REDUNDANT_FRAME_HEADER_LEN {
        return None;
    }
    if frame[..4] != REDUNDANT_FRAME_MAGIC || frame[4] != REDUNDANT_FRAME_VERSION {
        return None;
    }
    let seq_bytes: [u8; 8] = frame[6..REDUNDANT_FRAME_HEADER_LEN].try_into().ok()?;
    Some((
        u64::from_be_bytes(seq_bytes),
        &frame[REDUNDANT_FRAME_HEADER_LEN..],
    ))
}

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

    #[test]
    fn redundant_frame_codec_roundtrip_and_rejection() {
        let encoded = encode_redundant_frame(42, b"emergency-stop");
        assert_eq!(encoded.len(), REDUNDANT_FRAME_HEADER_LEN + 14);
        assert_eq!(
            decode_redundant_frame(&encoded),
            Some((42, &b"emergency-stop"[..]))
        );

        let empty = encode_redundant_frame(0, b"");
        assert_eq!(decode_redundant_frame(&empty), Some((0, &b""[..])));

        assert_eq!(decode_redundant_frame(&encoded[..13]), None);
        assert_eq!(decode_redundant_frame(b""), None);

        let mut bad_magic = encoded.clone();
        bad_magic[0] = b'Z';
        assert_eq!(decode_redundant_frame(&bad_magic), None);

        let mut bad_version = encoded;
        bad_version[4] = 2;
        assert_eq!(decode_redundant_frame(&bad_version), None);
    }
}
