#![no_main]

use hodion_core::{PeerId, PunchProbe};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let sender = PeerId::from_bytes([0x11_u8; 32]);
    let target = PeerId::from_bytes([0x22_u8; 32]);
    let _ = PunchProbe::decode_and_verify(data, sender, target);
});
