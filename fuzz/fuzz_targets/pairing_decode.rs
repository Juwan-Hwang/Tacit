//! Fuzz the pairing QR payload parser and responder bootstrap: hostile QR
//! codes must be rejected without panicking.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tacit_crypto::pairing::{PairingPayload, PairingSession};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(p) = PairingPayload::from_qr_json(text) {
        let json = p.to_qr_json().expect("re-encode");
        PairingPayload::from_qr_json(&json).expect("round-trip");
    }
    let _ = PairingSession::responder_from_qr(text, &[7u8; 32]);
});
