//! Fuzz the relay v2 binary protocol and admission-proof decoders.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tacit_transport_relay::{verify_proof, AdmissionProof, RelayMessage};

fuzz_target!(|data: &[u8]| {
    if let Ok(msg) = RelayMessage::decode(data) {
        if let Ok(bytes) = msg.encode() {
            let again = RelayMessage::decode(&bytes).expect("relay message round-trip");
            assert_eq!(again.encode().ok(), Some(bytes));
        }
    }
    if let Ok(proof) = AdmissionProof::from_bytes(data) {
        assert_eq!(&proof.to_bytes()[..], data);
        // Random bytes must never verify (and must never panic).
        assert!(verify_proof(&proof, b"fuzz-group-secret-0123456789", 60).is_err());
    }
});
