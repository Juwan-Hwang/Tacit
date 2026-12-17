//! BleTransport end to end over the simulated medium: discovery, authentication,
//! large frames, loss/reordering, disconnects, duplicates, unpaired devices.

use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tacit_core::{DataFrame, DataFrameKind, DocId, PeerId, Priority, SessionId};
use tacit_crypto::{DeviceIdentity, PeerAuthorizer};
use tacit_link::ArqConfig;
use tacit_transport::{PathPreference, SyncTransport, TransportEvent};
use tacit_transport_ble::{BleConfig, BlePeers, BleTransport, LinkConditions, LoopbackMedium};
use tokio::sync::mpsc;

struct Trust {
    keys: Mutex<Vec<[u8; 32]>>,
    wants: Mutex<bool>,
}

impl Trust {
    fn new(keys: Vec<[u8; 32]>) -> Arc<Self> {
        Arc::new(Self {
            keys: Mutex::new(keys),
            wants: Mutex::new(true),
        })
    }
}

impl PeerAuthorizer for Trust {
    fn authorize(&self, k: &[u8; 32]) -> Option<PeerId> {
        self.keys
            .lock()
            .contains(k)
            .then(|| tacit_crypto::PeerPubkey(*k).to_peer_id())
    }
    fn is_trusted_peer(&self, p: &PeerId) -> bool {
        self.keys
            .lock()
            .iter()
            .any(|k| tacit_crypto::PeerPubkey(*k).to_peer_id() == *p)
    }
}

impl BlePeers for Trust {
    fn trusted_keys(&self) -> Vec<(PeerId, [u8; 32])> {
        self.keys
            .lock()
            .iter()
            .map(|k| (tacit_crypto::PeerPubkey(*k).to_peer_id(), *k))
            .collect()
    }
    fn wants_link(&self, _p: &PeerId) -> bool {
        *self.wants.lock()
    }
}

fn fast_cfg() -> BleConfig {
    BleConfig {
        group_id: "g".into(),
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
            max_retransmits: 20,
            ..ArqConfig::default()
        },
        ..BleConfig::default()
    }
}

struct Node {
    id: Arc<DeviceIdentity>,
    t: BleTransport,
    rx: mpsc::Receiver<TransportEvent>,
    trust: Arc<Trust>,
}

impl Node {
    fn peer(&self) -> PeerId {
        self.id.peer_id()
    }
}

async fn node(m: &LoopbackMedium, name: &str, id: Arc<DeviceIdentity>, trust: Arc<Trust>) -> Node {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let (t, rx) = BleTransport::start(
        fast_cfg(),
        Arc::new(m.backend(name)),
        id.clone(),
        trust.clone(),
        trust.clone(),
    )
    .await
    .unwrap();
    Node { id, t, rx, trust }
}

async fn pair(m: &LoopbackMedium) -> (Node, Node) {
    let ia = Arc::new(DeviceIdentity::generate().unwrap());
    let ib = Arc::new(DeviceIdentity::generate().unwrap());
    let a = node(m, "a", ia.clone(), Trust::new(vec![ib.public_key()])).await;
    let b = node(m, "b", ib, Trust::new(vec![ia.public_key()])).await;
    (a, b)
}

async fn wait_online(n: &mut Node, peer: &PeerId, secs: u64) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    loop {
        match tokio::time::timeout_at(deadline, n.rx.recv()).await {
            Ok(Some(TransportEvent::PeerOnline { peer_id })) if peer_id == *peer => return,
            Ok(Some(_)) => {}
            Ok(None) => panic!("event channel closed"),
            Err(_) => panic!("{} did not come online", peer),
        }
    }
}

async fn wait_offline(n: &mut Node, peer: &PeerId, secs: u64) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    loop {
        match tokio::time::timeout_at(deadline, n.rx.recv()).await {
            Ok(Some(TransportEvent::PeerOffline { peer_id })) if peer_id == *peer => return,
            Ok(Some(_)) => {}
            Ok(None) => panic!("event channel closed"),
            Err(_) => panic!("{} did not go offline", peer),
        }
    }
}

fn frame(n: usize, seq: u32, from: &PeerId) -> DataFrame {
    DataFrame {
        doc_id: DocId::new("doc"),
        actor_id: from.clone(),
        seq,
        kind: DataFrameKind::Delta,
        payload: (0..n)
            .map(|i| (i as u32 ^ seq) as u8)
            .collect::<Vec<u8>>()
            .into(),
        session_id: SessionId(0),
    }
}

/// Receive data frames until `count` arrived; returns their (seq, payload len).
async fn recv_frames(n: &mut Node, count: usize, secs: u64) -> Vec<DataFrame> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    let mut got = Vec::new();
    while got.len() < count {
        match tokio::time::timeout_at(deadline, n.rx.recv()).await {
            Ok(Some(TransportEvent::Data { frame, .. })) => got.push(frame),
            Ok(Some(_)) => {}
            Ok(None) => panic!("closed"),
            Err(_) => panic!("only {} of {count} frames arrived", got.len()),
        }
    }
    got
}

async fn send_retrying(t: &BleTransport, to: &PeerId, f: DataFrame) {
    for _ in 0..200 {
        if t.send_data(to, f.clone(), Priority::High, PathPreference::Ble)
            .await
            .is_ok()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("could not send");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discover_authenticate_and_exchange_large_frames() {
    let m = LoopbackMedium::new(LinkConditions::default());
    let (mut a, mut b) = pair(&m).await;
    let (pa, pb) = (a.peer(), b.peer());
    wait_online(&mut a, &pb, 10).await;
    wait_online(&mut b, &pa, 10).await;
    assert!(a.t.is_connected(&pb) && b.t.is_connected(&pa));
    // One small and one multi-chunk frame (> 16 KiB chunks), both directions.
    a.t.send_data(&pb, frame(10, 1, &pa), Priority::High, PathPreference::Ble)
        .await
        .unwrap();
    a.t.send_data(
        &pb,
        frame(200_000, 2, &pa),
        Priority::High,
        PathPreference::Ble,
    )
    .await
    .unwrap();
    let got = recv_frames(&mut b, 2, 30).await;
    assert_eq!(got[0], {
        let mut f = frame(10, 1, &pa);
        f.actor_id = pa.clone();
        f
    });
    assert_eq!(got[1].payload.len(), 200_000);
    assert_eq!(got[1].payload, frame(200_000, 2, &pa).payload);
    b.t.send_data(
        &pa,
        frame(5000, 3, &pb),
        Priority::High,
        PathPreference::Ble,
    )
    .await
    .unwrap();
    let got = recv_frames(&mut a, 1, 10).await;
    assert_eq!(got[0].payload, frame(5000, 3, &pb).payload);
    assert_eq!(got[0].actor_id, pb, "sender is the authenticated identity");
    // Exactly one connection survives duplicate resolution.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(m.open_links(), 2);
    let s = a.t.stats();
    assert!(s.frames_out >= 2 && s.connected == 1 && s.powered);
    a.t.shutdown().await;
    wait_offline(&mut b, &pa, 10).await;
    b.t.shutdown().await;
    m.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lossy_reordering_small_mtu_link_delivers_in_order() {
    let m = LoopbackMedium::new(LinkConditions {
        mtu: 20,
        loss: 0.1,
        jitter: Duration::from_millis(15),
        ..LinkConditions::default()
    });
    let (mut a, mut b) = pair(&m).await;
    let (pa, pb) = (a.peer(), b.peer());
    wait_online(&mut a, &pb, 20).await;
    wait_online(&mut b, &pa, 20).await;
    for seq in 0..20u32 {
        let len = [1usize, 100, 3000, 17_000][seq as usize % 4];
        send_retrying(&a.t, &pb, frame(len, seq, &pa)).await;
    }
    let got = recv_frames(&mut b, 20, 120).await;
    for (i, f) in got.iter().enumerate() {
        assert_eq!(f.seq, i as u32, "in order");
        let len = [1usize, 100, 3000, 17_000][i % 4];
        assert_eq!(f.payload, frame(len, i as u32, &pa).payload);
    }
    a.t.shutdown().await;
    b.t.shutdown().await;
    m.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnects_after_disconnects() {
    let m = LoopbackMedium::new(LinkConditions::default());
    let (mut a, mut b) = pair(&m).await;
    let (pa, pb) = (a.peer(), b.peer());
    wait_online(&mut a, &pb, 10).await;
    for round in 0..3u32 {
        m.disconnect_all();
        wait_offline(&mut a, &pb, 10).await;
        wait_online(&mut a, &pb, 15).await;
        send_retrying(&a.t, &pb, frame(64, round, &pa)).await;
        let got = recv_frames(&mut b, 1, 15).await;
        assert_eq!(got[0].seq, round);
    }
    a.t.shutdown().await;
    b.t.shutdown().await;
    m.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn survives_links_dropping_mid_transfer() {
    let m = LoopbackMedium::new(LinkConditions {
        disconnect_after: Some(400),
        ..LinkConditions::default()
    });
    let (mut a, mut b) = pair(&m).await;
    let (pa, pb) = (a.peer(), b.peer());
    wait_online(&mut a, &pb, 10).await;
    // Frames may be lost when a link drops under them; each is retried until the
    // receiver has it (what anti-entropy does for the engine).
    for seq in 0..6u32 {
        loop {
            send_retrying(&a.t, &pb, frame(8000, seq, &pa)).await;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            let mut ok = false;
            while let Ok(Some(ev)) = tokio::time::timeout_at(deadline, b.rx.recv()).await {
                if let TransportEvent::Data { frame: f, .. } = ev {
                    if f.seq == seq {
                        assert_eq!(f.payload, frame(8000, seq, &pa).payload);
                        ok = true;
                        break;
                    }
                }
            }
            if ok {
                break;
            }
        }
    }
    assert!(
        a.t.stats().links_authenticated >= 2,
        "links were re-established"
    );
    a.t.shutdown().await;
    b.t.shutdown().await;
    m.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unpaired_devices_are_never_connected_and_rejected() {
    let m = LoopbackMedium::new(LinkConditions::default());
    let ia = Arc::new(DeviceIdentity::generate().unwrap());
    let ic = Arc::new(DeviceIdentity::generate().unwrap());
    // a trusts only d (so it advertises); c (an attacker that learnt a's public
    // key) recognises a's tag and connects, but a rejects it at authentication.
    let id = DeviceIdentity::generate().unwrap();
    let mut a = node(&m, "a", ia.clone(), Trust::new(vec![id.public_key()])).await;
    let mut c = node(&m, "c", ic.clone(), Trust::new(vec![ia.public_key()])).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(m.attempts("a", "c"), 0, "a never dials an unpaired device");
    assert!(m.attempts("c", "a") >= 1);
    assert!(a.t.connected_peers().is_empty());
    assert!(c.t.connected_peers().is_empty());
    assert!(a.t.stats().auth_failures >= 1);
    while let Ok(ev) = a.rx.try_recv() {
        assert!(!matches!(ev, TransportEvent::PeerOnline { .. }));
    }
    while let Ok(ev) = c.rx.try_recv() {
        assert!(!matches!(ev, TransportEvent::PeerOnline { .. }));
    }
    a.t.shutdown().await;
    c.t.shutdown().await;
    m.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revocation_closes_and_rekey_keeps_links() {
    let m = LoopbackMedium::new(LinkConditions::default());
    let (mut a, mut b) = pair(&m).await;
    let (pa, pb) = (a.peer(), b.peer());
    wait_online(&mut a, &pb, 10).await;
    wait_online(&mut b, &pa, 10).await;
    assert_eq!(a.t.rekey_all(), 1);
    assert_eq!(b.t.rekey_all(), 1);
    tokio::time::sleep(Duration::from_millis(500)).await;
    send_retrying(&a.t, &pb, frame(100, 9, &pa)).await;
    assert_eq!(recv_frames(&mut b, 1, 10).await[0].seq, 9);
    // a revokes b (a still trusts another device, so it keeps advertising):
    // drop the key, close the link; b reconnects but is rejected.
    let other = DeviceIdentity::generate().unwrap();
    *a.trust.keys.lock() = vec![other.public_key()];
    a.t.close_peer(&pb);
    wait_offline(&mut a, &pb, 10).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(!a.t.is_connected(&pb));
    assert!(
        a.t.stats().auth_failures >= 1,
        "b tried again and was rejected"
    );
    while let Ok(ev) = a.rx.try_recv() {
        assert!(!matches!(ev, TransportEvent::PeerOnline { .. }));
    }
    a.t.shutdown().await;
    b.t.shutdown().await;
    m.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_links_when_not_wanted_and_scanning_stops() {
    let m = LoopbackMedium::new(LinkConditions::default());
    let ia = Arc::new(DeviceIdentity::generate().unwrap());
    let ib = Arc::new(DeviceIdentity::generate().unwrap());
    let ta = Trust::new(vec![ib.public_key()]);
    let tb = Trust::new(vec![ia.public_key()]);
    *ta.wants.lock() = false;
    *tb.wants.lock() = false;
    let mut a = node(&m, "a", ia, ta).await;
    let b = node(&m, "b", ib, tb).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(m.attempts("a", "b") + m.attempts("b", "a"), 0);
    assert!(!a.t.stats().scanning, "no scanning when no link is wanted");
    // Wanting a link again + a kick connects promptly.
    *a.trust.wants.lock() = true;
    a.t.kick();
    wait_online(&mut a, &b.peer(), 10).await;
    a.t.shutdown().await;
    b.t.shutdown().await;
    m.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adapter_power_cycle() {
    let m = LoopbackMedium::new(LinkConditions::default());
    let (mut a, b) = pair(&m).await;
    let pb = b.peer();
    wait_online(&mut a, &pb, 10).await;
    m.set_powered("a", false);
    wait_offline(&mut a, &pb, 10).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!a.t.stats().powered);
    m.set_powered("a", true);
    wait_online(&mut a, &pb, 15).await;
    a.t.shutdown().await;
    b.t.shutdown().await;
    m.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn throughput_probe() {
    let loss: f64 = std::env::var("P_LOSS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0.0);
    let jit: u64 = std::env::var("P_JIT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mtu: usize = std::env::var("P_MTU")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20);
    let m = LoopbackMedium::new(LinkConditions {
        mtu,
        loss,
        jitter: Duration::from_millis(jit),
        ..LinkConditions::default()
    });
    let (mut a, mut b) = pair(&m).await;
    let (pa, pb) = (a.peer(), b.peer());
    wait_online(&mut a, &pb, 20).await;
    wait_online(&mut b, &pa, 20).await;
    let t0 = std::time::Instant::now();
    for seq in 0..10u32 {
        send_retrying(&a.t, &pb, frame(10_000, seq, &pa)).await;
    }
    recv_frames(&mut b, 10, 300).await;
    eprintln!("PROBE 100KB in {:?} stats={:?}", t0.elapsed(), a.t.stats());
}
