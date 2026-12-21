#![no_main]

use hodion_core::{RedundantDeduplicator, decode_redundant_frame};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some((seq, payload)) = decode_redundant_frame(data) {
        let mut dedup = RedundantDeduplicator::new(64);
        assert!(dedup.check_and_insert(seq));
        assert!(!dedup.check_and_insert(seq));
        assert_eq!(dedup.len(), 1);
        assert!(payload.len() <= data.len());
    }
});
