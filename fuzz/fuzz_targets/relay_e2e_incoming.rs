//! Feed arbitrary bytes into the device-to-device E2E layer that runs on top
//! of the relay. Unauthenticated input must never panic or yield plaintext.
#![no_main]

use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;
use tacit_core::PeerId;
use tacit_crypto::DeviceIdentity;
use tacit_transport_quic::PeerAuthorizer;
use tacit_transport_relay::E2eManager;

struct DenyAll;
impl PeerAuthorizer for DenyAll {
    fn authorize(&self, _ed25519_pubkey: &[u8; 32]) -> Option<PeerId> {
        None
    }
}

fn manager() -> &'static E2eManager {
    static M: OnceLock<E2eManager> = OnceLock::new();
    M.get_or_init(|| {
        let id = Arc::new(DeviceIdentity::generate().expect("identity"));
        E2eManager::new(id, Arc::new(DenyAll), "fuzz-group").expect("manager")
    })
}

fuzz_target!(|data: &[u8]| {
    let m = manager();
    let from = PeerId::new("fuzz-remote");
    let out = m.on_incoming(&from, data);
    assert!(
        out.delivered.is_empty(),
        "unauthenticated input produced plaintext"
    );
    assert!(
        !out.established,
        "unauthenticated input established a session"
    );
    m.drop_peer(&from);
});
