//! Authenticated relay end-to-end session: whatever an authenticated peer sends
//! (any length, fragmented and padded) arrives byte-identical, exactly once, and
//! hostile bytes injected into the established session never yield plaintext.
#![no_main]

use std::sync::{Arc, Mutex, OnceLock};

use libfuzzer_sys::fuzz_target;
use tacit_core::PeerId;
use tacit_crypto::{DeviceIdentity, PeerPubkey};
use tacit_transport_quic::PeerAuthorizer;
use tacit_transport_relay::E2eManager;

struct Allow(Vec<[u8; 32]>);
impl PeerAuthorizer for Allow {
    fn authorize(&self, k: &[u8; 32]) -> Option<PeerId> {
        self.0.contains(k).then(|| PeerPubkey(*k).to_peer_id())
    }
}

struct Pair {
    a: E2eManager,
    b: E2eManager,
    pa: PeerId,
    pb: PeerId,
}

fn fresh() -> Pair {
    {
        let ia = Arc::new(DeviceIdentity::generate().expect("id"));
        let ib = Arc::new(DeviceIdentity::generate().expect("id"));
        let (pa, pb) = (ia.peer_id(), ib.peer_id());
        let a = E2eManager::new(ia.clone(), Arc::new(Allow(vec![ib.public_key()])), "g")
            .expect("a");
        let b = E2eManager::new(ib, Arc::new(Allow(vec![ia.public_key()])), "g").expect("b");
        // Handshake.
        let mut to_b = vec![a.start_handshake(&pb).expect("hs").expect("hs1")];
        let mut to_a: Vec<Vec<u8>> = Vec::new();
        while !to_a.is_empty() || !to_b.is_empty() {
            for m in std::mem::take(&mut to_b) {
                to_a.extend(b.on_incoming(&pa, &m).replies);
            }
            for m in std::mem::take(&mut to_a) {
                to_b.extend(a.on_incoming(&pb, &m).replies);
            }
        }
        assert!(a.is_established(&pb) && b.is_established(&pa));
        Pair { a, b, pa, pb }
    }
}

fn slot() -> &'static Mutex<Option<Pair>> {
    static P: OnceLock<Mutex<Option<Pair>>> = OnceLock::new();
    P.get_or_init(|| Mutex::new(None))
}

fuzz_target!(|data: &[u8]| {
    let mut guard = slot().lock().expect("lock");
    // Hostile input may legitimately reset the session (RESET / new handshake);
    // start from a healthy one every time.
    let healthy = guard
        .as_ref()
        .is_some_and(|p| p.a.is_established(&p.pb) && p.b.is_established(&p.pa));
    if !healthy {
        *guard = Some(fresh());
    }
    let p = guard.as_ref().expect("pair");
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    if mode & 1 == 0 {
        // Genuine message: must round-trip exactly (empty messages are not delivered).
        if rest.len() > tacit_transport_relay::e2e::MAX_MESSAGE {
            return;
        }
        let wires = p.a.seal(&p.pb, rest).expect("seal");
        let mut got = Vec::new();
        for w in &wires {
            got.extend(p.b.on_incoming(&p.pa, w).delivered);
        }
        if rest.is_empty() {
            assert!(got.is_empty());
        } else {
            assert_eq!(got, vec![rest.to_vec()]);
        }
        // Replays deliver nothing.
        for w in &wires {
            assert!(p.b.on_incoming(&p.pa, w).delivered.is_empty());
        }
    } else {
        // Hostile bytes inside the established session.
        let out = p.b.on_incoming(&p.pa, rest);
        assert!(out.delivered.is_empty(), "forged data produced plaintext");
    }
});
