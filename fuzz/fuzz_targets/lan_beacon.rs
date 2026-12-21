#![no_main]

use hodion_core::LanBeacon;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = LanBeacon::decode_and_verify(data, 1_700_000_000, 300, 60);
});
