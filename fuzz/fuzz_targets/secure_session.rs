//! Link-layer secure session (`tacit_link::secure`): genuine sealed messages
//! arrive exactly once (replays deliver nothing), hostile bytes inside an
//! established session never yield plaintext, and no input can complete a
//! handshake or produce plaintext on a fresh session (interactive or
//! timestamped binding).
#![no_main]

use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use tacit_core::PeerId;
use tacit_crypto::{DeviceIdentity, NonceCache, PeerAuthorizer, PeerPubkey};
use tacit_link::{Binding, PadPolicy, SecureSession, SessionConfig, SessionRole};

struct Allow(Vec<[u8; 32]>);
impl PeerAuthorizer for Allow {
    fn authorize(&self, k: &[u8; 32]) -> Option<PeerId> {
        self.0.contains(k).then(|| PeerPubkey(*k).to_peer_id())
    }
}

const MAX_BODY: usize = 4096;

fn cfg(binding: Binding) -> SessionConfig {
    SessionConfig {
        label: b"tacit-fuzz-link",
        group_id: "g".into(),
        binding,
        handshake_timeout: Duration::from_secs(60),
        max_body: MAX_BODY,
        pad: PadPolicy::Buckets(vec![64, 256, 1024]),
        previous_key_grace: Duration::from_secs(5),
        resets: false,
    }
}

struct World {
    ia: Arc<DeviceIdentity>,
    ib: Arc<DeviceIdentity>,
    pair: Option<(SecureSession, SecureSession)>,
}

fn establish(w: &World) -> (SecureSession, SecureSession) {
    let mut a = SecureSession::new(
        w.ia.clone(),
        Arc::new(Allow(vec![w.ib.public_key()])),
        cfg(Binding::Interactive),
        SessionRole::Initiator,
        Some(w.ib.peer_id()),
    )
    .expect("a");
    let mut b = SecureSession::new(
        w.ib.clone(),
        Arc::new(Allow(vec![w.ia.public_key()])),
        cfg(Binding::Interactive),
        SessionRole::Responder,
        None,
    )
    .expect("b");
    let now = Instant::now();
    let mut to_b = a.initiate(now).expect("initiate");
    let mut to_a: Vec<Vec<u8>> = Vec::new();
    for _ in 0..10 {
        for m in std::mem::take(&mut to_b) {
            to_a.extend(b.handle(&m, now).replies);
        }
        for m in std::mem::take(&mut to_a) {
            to_b.extend(a.handle(&m, now).replies);
        }
    }
    assert!(a.is_established() && b.is_established());
    (a, b)
}

fn world() -> &'static Mutex<World> {
    static W: OnceLock<Mutex<World>> = OnceLock::new();
    W.get_or_init(|| {
        Mutex::new(World {
            ia: Arc::new(DeviceIdentity::generate().expect("id")),
            ib: Arc::new(DeviceIdentity::generate().expect("id")),
            pair: None,
        })
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let mut w = world().lock().expect("lock");
    let now = Instant::now();
    match mode % 4 {
        0 | 1 => {
            let healthy = w
                .pair
                .as_ref()
                .is_some_and(|(a, b)| a.is_established() && b.is_established());
            if !healthy {
                let p = establish(&w);
                w.pair = Some(p);
            }
            let Some((a, b)) = w.pair.as_mut() else {
                return;
            };
            if mode % 4 == 0 {
                if rest.is_empty() || rest.len() > MAX_BODY {
                    return;
                }
                let sealed = a.seal(rest).expect("seal");
                assert_eq!(b.handle(&sealed, now).delivered, vec![rest.to_vec()]);
                assert!(
                    b.handle(&sealed, now).delivered.is_empty(),
                    "replay delivered"
                );
            } else {
                let out = b.handle(rest, now);
                assert!(out.delivered.is_empty(), "forged data produced plaintext");
            }
        }
        m => {
            let binding = if m == 2 {
                Binding::Interactive
            } else {
                Binding::Timestamped(Arc::new(NonceCache::with_window(Duration::from_secs(600))))
            };
            let role = if m == 2 {
                SessionRole::Responder
            } else {
                SessionRole::Either
            };
            let mut s = SecureSession::new(
                w.ib.clone(),
                Arc::new(Allow(vec![w.ia.public_key()])),
                cfg(binding),
                role,
                None,
            )
            .expect("session");
            // The input as a sequence of length-prefixed messages.
            let mut i = 0;
            while i < rest.len() {
                let n = usize::from(rest[i]) * 8 + 1;
                let end = (i + 1 + n).min(rest.len());
                let out = s.handle(&rest[i + 1..end], now);
                assert!(
                    out.delivered.is_empty(),
                    "plaintext from an unauthenticated peer"
                );
                assert!(
                    !s.is_established(),
                    "handshake completed without the peer's key"
                );
                i = end;
            }
        }
    }
});
