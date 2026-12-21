#![no_main]

use hodion_core::PeerId;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(peer_id) = PeerId::from_hex(s) {
            let roundtrip = peer_id.to_hex();
            assert_eq!(PeerId::from_hex(&roundtrip), Ok(peer_id));
        }
    }
});
