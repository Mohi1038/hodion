#![no_main]

use hodion_core::{StunTransactionId, decode_binding_request, decode_binding_response};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = decode_binding_request(data);
    let tx_id = StunTransactionId::from_bytes([0x11_u8; 12]);
    let _ = decode_binding_response(data, tx_id);
});
