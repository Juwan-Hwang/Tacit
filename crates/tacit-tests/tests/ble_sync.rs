//! End-to-end sync between `TacitEngine`s whose `SyncNode`s talk over the
//! simulated BLE medium (no radio involved): BLE-only sync, failover from direct
//! QUIC to BLE, a lossy and reordering medium, revocation, and unpaired devices.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tacit_crypto::InMemoryStorage;
use tacit_ffi::{KeyStorage, NetworkConfig, TacitEngine};
use tacit_link::ArqConfig;
use tacit_session::{BleNodeConfig, NodeConfig, PathKind};
use tacit_transport_ble::{BleConfig, LinkConditions, LoopbackMedium};

const WAIT: Duration = Duration::from_secs(40);

fn init_tracing() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_test_writer()
            .try_init();
    });
}

fn mem_engine() -> TacitEngine {
    init_tracing();
    TacitEngine::open_with_storage("", KeyStorage::Secure(Arc::new(InMemoryStorage::new())))
        .unwrap()
}

fn pubkey(e: &TacitEngine) -> Vec<u8> {
    e.ffi_get_device_public_info().unwrap().verifying_key
}

fn pair(a: &TacitEngine, b: &TacitEngine) {
    a.add_trusted_device(&pubkey(b)).unwrap();
    b.add_trusted_device(&pubkey(a)).unwrap();
}

fn fast_ble() -> BleConfig {
    BleConfig {
        scan_window: Duration::from_millis(400),
        scan_interval_min: Duration::from_millis(50),
        scan_interval_max: Duration::from_millis(400),
        connect_timeout: Duration::from_secs(2),
        reconnect_min: Duration::from_millis(50),
        reconnect_max: Duration::from_millis(500),
        yield_delay: Duration::from_millis(150),
        keepalive: Duration::from_millis(400),
        idle_timeout: Duration::from_secs(3),
        handshake_timeout: Duration::from_secs(5),
        arq: ArqConfig {
            min_rto: Duration::from_millis(30),
            initial_rto: Duration::from_millis(100),
            max_rto: Duration::from_millis(400),
            max_retransmits: 30,
            ..ArqConfig::default()
        },
        ..BleConfig::default()
    }
}

fn start(e: &TacitEngine, medium: &LoopbackMedium, name: &str) -> std::net::SocketAddr {
    let node = NodeConfig {
        ble: Some(BleNodeConfig {
            backend: Arc::new(medium.backend(name)),
            config: fast_ble(),
        }),
        ..NodeConfig::default()
    };
    e.start_network(NetworkConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        group_id: "ble-group".into(),
        relay: None,
        node: Some(node),
    })
    .unwrap()
}

fn text(e: &TacitEngine, doc: &str, block: &str) -> Option<String> {
    e.get_block_content(doc.into(), block.into())
        .ok()
        .map(|b| String::from_utf8(b).unwrap())
}

fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + WAIT;
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out: {what}");
}

fn ble_linked(a: &TacitEngine, b: &TacitEngine) -> bool {
    let sa = a.network_status().unwrap().unwrap();
    let sb = b.network_status().unwrap().unwrap();
    sa.ble_peers.contains(b.peer_id()) && sb.ble_peers.contains(a.peer_id())
}

#[test]
fn two_devices_sync_over_ble_only() {
    let medium = LoopbackMedium::new(LinkConditions::default());
    let a = mem_engine();
    let b = mem_engine();
    pair(&a, &b);
    start(&a, &medium, "a");
    start(&b, &medium, "b");
    // No QUIC address is ever given: BLE is the only path.
    wait_until("BLE link in both directions", || ble_linked(&a, &b));
    let sa = a.network_status().unwrap().unwrap();
    assert!(sa.connected_peers.contains(b.peer_id()));
    assert!(sa.relay_peers.is_empty());

    a.create_document("notes".into(), "note".into()).unwrap();
    a.create_block("notes".into(), "intro".into(), "text".into())
        .unwrap();
    a.apply_user_edit("notes".into(), "intro".into(), b"hello".to_vec())
        .unwrap();
    wait_until("B receives A's edit over BLE", || {
        text(&b, "notes", "intro").as_deref() == Some("hello")
    });
    b.apply_user_edit("notes".into(), "intro".into(), b" over ble".to_vec())
        .unwrap();
    wait_until("A receives B's edit over BLE", || {
        text(&a, "notes", "intro").as_deref() == Some("hello over ble")
    });

    a.stop_network().unwrap();
    b.stop_network().unwrap();
    medium.shutdown();
}

#[test]
fn ble_takes_over_when_the_direct_path_goes_away() {
    let medium = LoopbackMedium::new(LinkConditions::default());
    let a = mem_engine();
    let b = mem_engine();
    pair(&a, &b);
    start(&a, &medium, "a");
    let addr_b = start(&b, &medium, "b");
    a.connect_peer(b.peer_id(), addr_b).unwrap();
    wait_until("direct QUIC connection", || {
        let sa = a.network_status().unwrap().unwrap();
        sa.connected_peers.contains(b.peer_id())
    });
    a.create_document("d".into(), "note".into()).unwrap();
    a.create_block("d".into(), "x".into(), "text".into())
        .unwrap();
    a.apply_user_edit("d".into(), "x".into(), b"one".to_vec())
        .unwrap();
    wait_until("B has the first edit", || {
        text(&b, "d", "x").as_deref() == Some("one")
    });

    // Cut the direct path on both sides: BLE (wanted only while there is no
    // direct connection) must take over and carry the next edits.
    a.forget_peer_address(b.peer_id()).unwrap();
    b.forget_peer_address(a.peer_id()).unwrap();
    wait_until("BLE link after losing QUIC", || ble_linked(&a, &b));
    a.apply_user_edit("d".into(), "x".into(), b" two".to_vec())
        .unwrap();
    b.apply_user_edit("d".into(), "x".into(), b"!".to_vec())
        .unwrap();
    wait_until("both converge over BLE", || {
        let ta = text(&a, "d", "x");
        ta.is_some() && ta == text(&b, "d", "x") && ta.as_deref().unwrap_or("").len() == 8
    });

    a.stop_network().unwrap();
    b.stop_network().unwrap();
    medium.shutdown();
}

#[test]
fn lossy_reordering_ble_medium_converges() {
    let medium = LoopbackMedium::new(LinkConditions {
        mtu: 64,
        loss: 0.05,
        latency: Duration::from_millis(3),
        jitter: Duration::from_millis(6),
        ..LinkConditions::default()
    });
    let a = mem_engine();
    let b = mem_engine();
    pair(&a, &b);
    start(&a, &medium, "a");
    start(&b, &medium, "b");
    wait_until("BLE link", || ble_linked(&a, &b));

    a.create_document("big".into(), "note".into()).unwrap();
    a.create_block("big".into(), "body".into(), "text".into())
        .unwrap();
    // ~24 KB of text in many edits, while B edits another block concurrently.
    b.create_document("other".into(), "note".into()).unwrap();
    b.create_block("other".into(), "b".into(), "text".into())
        .unwrap();
    let mut expected = String::new();
    for i in 0..60 {
        let chunk = format!("{i:03}:{}\n", "x".repeat(400));
        expected.push_str(&chunk);
        a.apply_user_edit("big".into(), "body".into(), chunk.into_bytes())
            .unwrap();
        if i % 10 == 0 {
            b.apply_user_edit("other".into(), "b".into(), format!("{i};").into_bytes())
                .unwrap();
        }
    }
    wait_until("B has all of A's text", || {
        text(&b, "big", "body").as_deref() == Some(expected.as_str())
    });
    wait_until("A has B's block", || {
        text(&a, "other", "b").as_deref() == Some("0;10;20;30;40;50;")
    });

    a.stop_network().unwrap();
    b.stop_network().unwrap();
    medium.shutdown();
}

#[test]
fn revoked_device_is_disconnected_and_never_relinked_over_ble() {
    let medium = LoopbackMedium::new(LinkConditions::default());
    let a = mem_engine();
    let b = mem_engine();
    let c = mem_engine();
    pair(&a, &b);
    pair(&a, &c);
    pair(&b, &c);
    start(&a, &medium, "a");
    start(&b, &medium, "b");
    start(&c, &medium, "c");
    wait_until("A-B linked", || ble_linked(&a, &b));
    wait_until("A-C linked", || ble_linked(&a, &c));

    a.create_document("d".into(), "note".into()).unwrap();
    a.create_block("d".into(), "x".into(), "text".into())
        .unwrap();
    a.apply_user_edit("d".into(), "x".into(), b"before".to_vec())
        .unwrap();
    wait_until("C has the edit", || {
        text(&c, "d", "x").as_deref() == Some("before")
    });

    // A revokes C; the signed revocation reaches B too.
    a.revoke_device(c.peer_id()).unwrap();
    wait_until("B learns about the revocation", || {
        !b.trusted_devices().unwrap().contains(c.peer_id())
    });
    wait_until("C has no BLE link to A or B", || {
        let sa = a.network_status().unwrap().unwrap();
        let sb = b.network_status().unwrap().unwrap();
        !sa.ble_peers.contains(c.peer_id()) && !sb.ble_peers.contains(c.peer_id())
    });

    a.apply_user_edit("d".into(), "x".into(), b" after".to_vec())
        .unwrap();
    wait_until("B still syncs with A", || {
        text(&b, "d", "x").as_deref() == Some("before after")
    });
    // Give C ample time to relink: it must not, and must not get the new edit.
    std::thread::sleep(Duration::from_secs(3));
    let sa = a.network_status().unwrap().unwrap();
    assert!(!sa.connected_peers.contains(c.peer_id()));
    assert_eq!(text(&c, "d", "x").as_deref(), Some("before"));

    for e in [&a, &b, &c] {
        e.stop_network().unwrap();
    }
    medium.shutdown();
}

#[test]
fn unpaired_device_gets_nothing_over_ble() {
    let medium = LoopbackMedium::new(LinkConditions::default());
    let a = mem_engine();
    let b = mem_engine();
    let stranger = mem_engine();
    pair(&a, &b);
    start(&a, &medium, "a");
    start(&b, &medium, "b");
    start(&stranger, &medium, "s");
    wait_until("A-B linked", || ble_linked(&a, &b));
    a.create_document("secret".into(), "note".into()).unwrap();
    a.create_block("secret".into(), "x".into(), "text".into())
        .unwrap();
    a.apply_user_edit("secret".into(), "x".into(), b"private".to_vec())
        .unwrap();
    wait_until("B has it", || {
        text(&b, "secret", "x").as_deref() == Some("private")
    });
    std::thread::sleep(Duration::from_secs(1));
    let ss = stranger.network_status().unwrap().unwrap();
    assert!(ss.connected_peers.is_empty());
    assert!(text(&stranger, "secret", "x").is_none());
    assert_eq!(medium.attempts("s", "a") + medium.attempts("s", "b"), 0);

    for e in [&a, &b, &stranger] {
        e.stop_network().unwrap();
    }
    medium.shutdown();
}

#[test]
fn node_reports_paths_per_peer() {
    let medium = LoopbackMedium::new(LinkConditions::default());
    let a = mem_engine();
    let b = mem_engine();
    pair(&a, &b);
    start(&a, &medium, "a");
    let addr_b = start(&b, &medium, "b");
    wait_until("BLE link", || ble_linked(&a, &b));
    a.connect_peer(b.peer_id(), addr_b).unwrap();
    wait_until("direct QUIC connection too", || {
        a.peer_paths()
            .unwrap()
            .iter()
            .any(|(p, k)| p == b.peer_id() && k.contains(&PathKind::Direct))
    });
    let paths = a.peer_paths().unwrap();
    let (_, kinds) = paths.iter().find(|(p, _)| p == b.peer_id()).unwrap();
    assert_eq!(kinds.first(), Some(&PathKind::Direct));
    a.stop_network().unwrap();
    b.stop_network().unwrap();
    medium.shutdown();
}
