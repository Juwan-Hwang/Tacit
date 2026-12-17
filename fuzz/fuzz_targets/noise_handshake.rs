//! Hybrid (X25519 + ML-KEM-768) Noise handshake with hostile peers: arbitrary
//! message 1 at a responder, arbitrary message 2 at an initiator and arbitrary
//! message 3 at a responder that answered a genuine message 1. Nothing may panic,
//! and no forged input may complete a handshake.
#![no_main]

use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;
use tacit_crypto::{DeviceIdentity, NoiseHandshake, NonceCache};

fn ids() -> &'static (DeviceIdentity, DeviceIdentity) {
    static I: OnceLock<(DeviceIdentity, DeviceIdentity)> = OnceLock::new();
    I.get_or_init(|| {
        (
            DeviceIdentity::generate().expect("identity"),
            DeviceIdentity::generate().expect("identity"),
        )
    })
}

fn responder(id: &DeviceIdentity) -> NoiseHandshake {
    NoiseHandshake::responder(
        id.static_keypair().private.as_slice(),
        b"fuzz",
        Arc::new(NonceCache::new()),
        (id.public_key(), *id.binding_proof()),
    )
    .expect("responder")
}

fn initiator(id: &DeviceIdentity) -> NoiseHandshake {
    NoiseHandshake::initiator(
        id.static_keypair().private.as_slice(),
        b"fuzz",
        Arc::new(NonceCache::new()),
        (id.public_key(), *id.binding_proof()),
    )
    .expect("initiator")
}

fuzz_target!(|data: &[u8]| {
    let (a, b) = ids();
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 3 {
        0 => {
            let mut r = responder(b);
            let _ = r.step(Some(rest));
            assert!(!r.is_finished());
        }
        1 => {
            let mut i = initiator(a);
            let _ = i.step(None).expect("msg1");
            if i.step(Some(rest)).is_ok() {
                panic!("forged message 2 was accepted");
            }
        }
        _ => {
            let mut i = initiator(a);
            let mut r = responder(b);
            let m1 = i.step(None).expect("msg1");
            r.step(Some(&m1)).expect("msg2");
            if r.step(Some(rest)).is_ok() {
                panic!("forged message 3 completed the handshake");
            }
        }
    }
});
