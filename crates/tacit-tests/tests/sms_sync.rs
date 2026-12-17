//! End-to-end sync between `TacitEngine`s whose only path is SMS over the
//! simulated carrier (no modem or SIM involved): last-resort escalation, sync
//! under loss/duplication/reordering, SMS left unused while a better path is up,
//! and SMS off by default.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tacit_crypto::InMemoryStorage;
use tacit_ffi::{KeyStorage, NetworkConfig, TacitEngine};
use tacit_session::{NodeConfig, SmsNodeConfig};
use tacit_transport_sms::{CarrierConditions, SmsConfig, SmsNetwork, SmsPayload};

const WAIT: Duration = Duration::from_secs(60);

fn init_tracing() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_test_writer()
            .try_init();
    });
}

fn mem_engine() -> Arc<TacitEngine> {
    init_tracing();
    Arc::new(
        TacitEngine::open_with_storage("", KeyStorage::Secure(Arc::new(InMemoryStorage::new())))
            .unwrap(),
    )
}

fn pubkey(e: &TacitEngine) -> Vec<u8> {
    e.ffi_get_device_public_info().unwrap().verifying_key
}

fn pair(a: &TacitEngine, b: &TacitEngine) {
    a.add_trusted_device(&pubkey(b)).unwrap();
    b.add_trusted_device(&pubkey(a)).unwrap();
}

fn fast_sms() -> SmsConfig {
    SmsConfig {
        max_per_hour: 3000,
        max_per_day: 5000,
        max_per_peer_per_hour: 3000,
        inbound_per_sender_per_hour: 10_000,
        handshakes_per_sender_per_hour: 20,
        handshake_min_interval: Duration::from_secs(2),
        probe_min_interval: Duration::from_millis(500),
        retransmit_timeout: Duration::from_millis(500),
        max_retransmits: 8,
        ack_delay: Duration::from_millis(30),
        nack_after: Duration::from_millis(300),
        max_nacks: 4,
        send_interval: Duration::ZERO,
        reorder_timeout: Duration::from_secs(5),
        tick: Duration::from_millis(20),
        max_in_flight_per_peer: 64,
        ..SmsConfig::default()
    }
}

/// Start `e` with the SMS path on `number`, knowing `peer`'s number; route the
/// carrier's deliveries for `number` into the engine's FFI entry point.
fn start_sms(
    e: &Arc<TacitEngine>,
    net: &SmsNetwork,
    number: &str,
    peer: &TacitEngine,
    peer_number: &str,
) -> std::net::SocketAddr {
    let node = NodeConfig {
        sms: Some(SmsNodeConfig {
            host: net.host(number),
            config: fast_sms(),
            peer_numbers: vec![(peer.peer_id().clone(), peer_number.to_string())],
            offline_after: Duration::from_millis(300),
            check_interval: Duration::from_millis(50),
        }),
        ..NodeConfig::default()
    };
    let addr = e
        .start_network(NetworkConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            group_id: "sms-group".into(),
            relay: None,
            node: Some(node),
        })
        .unwrap();
    let weak = Arc::downgrade(e);
    net.attach_sink(
        number,
        Arc::new(move |from: &str, p: SmsPayload| {
            weak.upgrade().is_some_and(|e| e.sms_received(from, p))
        }),
    );
    addr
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

fn carrier(c: CarrierConditions) -> (tokio::runtime::Runtime, SmsNetwork) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let net = {
        let _g = rt.enter();
        SmsNetwork::new(c)
    };
    (rt, net)
}

#[test]
fn sms_is_the_last_resort_and_syncs_both_ways() {
    let (_rt, net) = carrier(CarrierConditions::default());
    let a = mem_engine();
    let b = mem_engine();
    pair(&a, &b);
    start_sms(&a, &net, "+15550101", &b, "+15550102");
    start_sms(&b, &net, "+15550102", &a, "+15550101");

    // Nothing is sent while there is nothing to sync.
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(net.sent_by("+15550101") + net.sent_by("+15550102"), 0);

    // A local change during the outage escalates to SMS.
    a.create_document("n".into(), "note".into()).unwrap();
    a.create_block("n".into(), "b".into(), "text".into())
        .unwrap();
    a.apply_user_edit("n".into(), "b".into(), b"by sms".to_vec())
        .unwrap();
    wait_until("B receives A's edit over SMS", || {
        text(&b, "n", "b").as_deref() == Some("by sms")
    });
    let sa = a.network_status().unwrap().unwrap();
    assert!(sa.sms_peers.contains(b.peer_id()));
    assert!(sa.connected_peers.contains(b.peer_id()));

    b.apply_user_edit("n".into(), "b".into(), b", answered".to_vec())
        .unwrap();
    wait_until("A receives B's edit over SMS", || {
        text(&a, "n", "b").as_deref() == Some("by sms, answered")
    });
    a.stop_network().unwrap();
    b.stop_network().unwrap();
}

#[test]
fn sms_sync_survives_loss_duplication_and_reordering() {
    let (_rt, net) = carrier(CarrierConditions {
        loss: 0.1,
        duplicate: 0.15,
        latency: Duration::from_millis(5),
        jitter: Duration::from_millis(80),
        ..CarrierConditions::default()
    });
    let a = mem_engine();
    let b = mem_engine();
    pair(&a, &b);
    start_sms(&a, &net, "+15550201", &b, "+15550202");
    start_sms(&b, &net, "+15550202", &a, "+15550201");
    std::thread::sleep(Duration::from_millis(500));
    a.create_document("d".into(), "note".into()).unwrap();
    a.create_block("d".into(), "t".into(), "text".into())
        .unwrap();
    let mut expected = String::new();
    for i in 0..8 {
        let s = format!("line {i};");
        expected.push_str(&s);
        a.apply_user_edit("d".into(), "t".into(), s.into_bytes())
            .unwrap();
    }
    wait_until("B converges over a lossy carrier", || {
        text(&b, "d", "t").as_deref() == Some(expected.as_str())
    });
    a.stop_network().unwrap();
    b.stop_network().unwrap();
}

#[test]
fn sms_stays_unused_while_a_direct_path_is_up() {
    let (_rt, net) = carrier(CarrierConditions::default());
    let a = mem_engine();
    let b = mem_engine();
    pair(&a, &b);
    start_sms(&a, &net, "+15550301", &b, "+15550302");
    let addr_b = start_sms(&b, &net, "+15550302", &a, "+15550301");
    a.connect_peer(b.peer_id(), addr_b).unwrap();
    wait_until("direct connection", || {
        a.network_status()
            .unwrap()
            .unwrap()
            .connected_peers
            .contains(b.peer_id())
    });
    a.create_document("q".into(), "note".into()).unwrap();
    a.create_block("q".into(), "x".into(), "text".into())
        .unwrap();
    a.apply_user_edit("q".into(), "x".into(), b"quic".to_vec())
        .unwrap();
    wait_until("B has it over QUIC", || {
        text(&b, "q", "x").as_deref() == Some("quic")
    });
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(net.sent_by("+15550301") + net.sent_by("+15550302"), 0);
    a.stop_network().unwrap();
    b.stop_network().unwrap();
}

#[test]
fn sms_is_off_by_default() {
    let a = mem_engine();
    a.start_network(NetworkConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        group_id: "g".into(),
        relay: None,
        node: None,
    })
    .unwrap();
    assert!(!a.sms_received(
        "+15550000",
        SmsPayload::Text(format!("{}AAAA", tacit_transport_sms::codec::TEXT_PREFIX))
    ));
    assert!(a
        .set_peer_phone(&tacit_core::PeerId::new("x"), "+15550000")
        .is_err());
    assert!(a.network_status().unwrap().unwrap().sms_peers.is_empty());
    a.stop_network().unwrap();
}
