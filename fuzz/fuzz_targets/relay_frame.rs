#![no_main]

use hodion_core::decode_relay_frame;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = decode_relay_frame(data, 1_700_000_000, 300, 60);
});
