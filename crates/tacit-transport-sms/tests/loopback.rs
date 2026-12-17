//! SmsTransport end to end over the simulated carrier: handshake, frames both
//! ways, text fallback, loss/duplication/reordering, cost caps, abuse limits,
//! replay, presence.

use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tacit_core::{DataFrame, DataFrameKind, DocId, PeerId, Priority, SessionId};
use tacit_crypto::{DeviceIdentity, PeerAuthorizer};
use tacit_transport::{PathPreference, SyncTransport, TransportEvent};
use tacit_transport_sms::{
    codec, CarrierConditions, SmsConfig, SmsEncoding, SmsNetwork, SmsPayload, SmsTransport,
};
use tokio::sync::mpsc;

struct Trust(Mutex<Vec<[u8; 32]>>);

impl PeerAuthorizer for Trust {
    fn authorize(&self, k: &[u8; 32]) -> Option<PeerId> {
        self.0
            .lock()
            .contains(k)
            .then(|| tacit_crypto::PeerPubkey(*k).to_peer_id())
    }
    fn is_trusted_peer(&self, p: &PeerId) -> bool {
        self.0
            .lock()
            .iter()
            .any(|k| tacit_crypto::PeerPubkey(*k).to_peer_id() == *p)
    }
}

fn fast_cfg() -> SmsConfig {
    SmsConfig {
        group_id: "g".into(),
        max_per_hour: 5000,
        max_per_day: 10_000,
        max_per_peer_per_hour: 5000,
        inbound_per_sender_per_hour: 10_000,
        handshakes_per_sender_per_hour: 20,
        handshake_min_interval: Duration::from_millis(500),
        probe_min_interval: Duration::from_millis(200),
        retransmit_timeout: Duration::from_millis(400),
        max_retransmits: 8,
        ack_delay: Duration::from_millis(30),
        nack_after: Duration::from_millis(250),
        max_nacks: 4,
        send_interval: Duration::ZERO,
        reorder_timeout: Duration::from_secs(5),
        tick: Duration::from_millis(20),
        max_in_flight_per_peer: 64,
        ..SmsConfig::default()
    }
}

struct Phone {
    id: Arc<DeviceIdentity>,
    t: SmsTransport,
    rx: mpsc::Receiver<TransportEvent>,
    trust: Arc<Trust>,
    number: &'static str,
}

impl Phone {
    fn peer(&self) -> PeerId {
        self.id.peer_id()
    }
}

fn init_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
}

fn phone(
    net: &SmsNetwork,
    number: &'static str,
    cfg: SmsConfig,
    id: Arc<DeviceIdentity>,
    trusted: Vec<[u8; 32]>,
) -> Phone {
    init_tracing();
    let trust = Arc::new(Trust(Mutex::new(trusted)));
    let (t, rx) = SmsTransport::start(cfg, net.host(number), id.clone(), trust.clone()).unwrap();
    net.attach(number, &t);
    Phone {
        id,
        t,
        rx,
        trust,
        number,
    }
}

fn pair_with(net: &SmsNetwork, cfg: SmsConfig) -> (Phone, Phone) {
    let ia = Arc::new(DeviceIdentity::generate().unwrap());
    let ib = Arc::new(DeviceIdentity::generate().unwrap());
    let a = phone(
        net,
        "+15550001",
        cfg.clone(),
        ia.clone(),
        vec![ib.public_key()],
    );
    let b = phone(net, "+15550002", cfg, ib, vec![ia.public_key()]);
    a.t.set_peer_number(b.peer(), b.number).unwrap();
    b.t.set_peer_number(a.peer(), a.number).unwrap();
    (a, b)
}

async fn wait_online(p: &mut Phone, peer: &PeerId, secs: u64) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    loop {
        match tokio::time::timeout_at(deadline, p.rx.recv()).await {
            Ok(Some(TransportEvent::PeerOnline { peer_id })) if peer_id == *peer => return,
            Ok(Some(_)) => {}
            Ok(None) => panic!("event channel closed"),
            Err(_) => panic!("{peer} did not come online"),
        }
    }
}

async fn wait_offline(p: &mut Phone, peer: &PeerId, secs: u64) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    loop {
        match tokio::time::timeout_at(deadline, p.rx.recv()).await {
            Ok(Some(TransportEvent::PeerOffline { peer_id })) if peer_id == *peer => return,
            Ok(Some(_)) => {}
            Ok(None) => panic!("event channel closed"),
            Err(_) => panic!("{peer} did not go offline"),
        }
    }
}

async fn connect(a: &mut Phone, b: &mut Phone) {
    a.t.probe(&b.peer()).unwrap();
    let (pa, pb) = (a.peer(), b.peer());
    let (ra, rb) = tokio::join!(wait_online(a, &pb, 20), wait_online(b, &pa, 20));
    let _ = (ra, rb);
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

async fn recv_frames(p: &mut Phone, count: usize, secs: u64) -> Vec<DataFrame> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    let mut got = Vec::new();
    while got.len() < count {
        match tokio::time::timeout_at(deadline, p.rx.recv()).await {
            Ok(Some(TransportEvent::Data { frame, .. })) => got.push(frame),
            Ok(Some(_)) => {}
            Ok(None) => panic!("event channel closed"),
            Err(_) => panic!("only {} of {count} frames arrived", got.len()),
        }
    }
    got
}

async fn send(p: &Phone, to: &PeerId, f: DataFrame) {
    p.t.send_data(to, f, Priority::High, PathPreference::Any)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handshake_and_frames_both_ways() {
    let net = SmsNetwork::new(CarrierConditions::default());
    let (mut a, mut b) = pair_with(&net, fast_cfg());
    assert!(!a.t.is_online(&b.peer()));
    connect(&mut a, &mut b).await;
    assert_eq!(a.t.online_peers(), vec![b.peer()]);

    let (pa, pb) = (a.peer(), b.peer());
    send(&a, &pb, frame(500, 1, &pa)).await;
    send(&b, &pa, frame(80, 2, &pb)).await;
    let got_b = recv_frames(&mut b, 1, 10).await;
    let got_a = recv_frames(&mut a, 1, 10).await;
    assert_eq!(got_b[0], frame(500, 1, &pa));
    assert_eq!(got_a[0], frame(80, 2, &pb));
    let s = a.t.stats();
    assert_eq!(s.sessions_established, 1);
    assert!(s.sms_sent > 0 && s.malformed == 0);
    a.t.shutdown().await;
    b.t.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn text_fallback_carries_frames() {
    let net = SmsNetwork::new(CarrierConditions {
        data: false,
        ..CarrierConditions::default()
    });
    let cfg = SmsConfig {
        encoding: SmsEncoding::Text,
        ..fast_cfg()
    };
    let (mut a, mut b) = pair_with(&net, cfg);
    connect(&mut a, &mut b).await;
    let (pa, pb) = (a.peer(), b.peer());
    send(&a, &pb, frame(300, 7, &pa)).await;
    assert_eq!(recv_frames(&mut b, 1, 10).await[0], frame(300, 7, &pa));
    for (_, _, p) in net.captured() {
        match p {
            SmsPayload::Text(t) => {
                assert!(t.starts_with(codec::TEXT_PREFIX));
                assert!(t.len() <= codec::TEXT_SMS_CHARS);
            }
            SmsPayload::Data { .. } => panic!("data SMS sent in text mode"),
        }
    }
    // A data-only configuration on a text-only host is refused up front.
    let ic = Arc::new(DeviceIdentity::generate().unwrap());
    assert!(SmsTransport::start(
        fast_cfg(),
        net.host("+15550009"),
        ic,
        Arc::new(Trust(Mutex::new(vec![])))
    )
    .is_err());
    a.t.shutdown().await;
    b.t.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loss_duplication_and_reordering_deliver_exactly_once_in_order() {
    let net = SmsNetwork::new(CarrierConditions {
        loss: 0.15,
        duplicate: 0.2,
        latency: Duration::from_millis(5),
        jitter: Duration::from_millis(60),
        ..CarrierConditions::default()
    });
    let (mut a, mut b) = pair_with(&net, fast_cfg());
    connect(&mut a, &mut b).await;
    let (pa, pb) = (a.peer(), b.peer());
    let n = 30u32;
    for i in 0..n {
        let len = 40 + (i as usize * 37) % 700;
        send(&a, &pb, frame(len, i, &pa)).await;
    }
    let got = recv_frames(&mut b, n as usize, 60).await;
    let seqs: Vec<u32> = got.iter().map(|f| f.seq).collect();
    assert_eq!(seqs, (0..n).collect::<Vec<_>>(), "in order, no duplicates");
    for f in &got {
        let len = 40 + (f.seq as usize * 37) % 700;
        assert_eq!(*f, frame(len, f.seq, &pa));
    }
    // Nothing extra trickles in afterwards.
    tokio::time::sleep(Duration::from_millis(800)).await;
    while let Ok(ev) = b.rx.try_recv() {
        assert!(
            !matches!(ev, TransportEvent::Data { .. }),
            "duplicate frame delivered"
        );
    }
    let sb = b.t.stats();
    assert!(
        sb.duplicates > 0,
        "the carrier duplicated something: {sb:?}"
    );
    assert!(a.t.stats().retransmits > 0);
    a.t.shutdown().await;
    b.t.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cost_caps_hold() {
    let net = SmsNetwork::new(CarrierConditions::default());
    let cfg = SmsConfig {
        max_per_hour: 120,
        max_per_peer_per_hour: 100,
        ..fast_cfg()
    };
    let (mut a, mut b) = pair_with(&net, cfg);
    connect(&mut a, &mut b).await;
    let (pa, pb) = (a.peer(), b.peer());
    let mut refused = 0;
    for i in 0..60 {
        if a.t
            .send_data(
                &pb,
                frame(1000, i, &pa),
                Priority::High,
                PathPreference::Any,
            )
            .await
            .is_err()
        {
            refused += 1;
        }
    }
    assert!(refused > 0, "the peer budget must refuse sends");
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        net.sent_by(a.number) <= 100,
        "per-peer hourly cap: {}",
        net.sent_by(a.number)
    );
    assert!(a.t.stats().budget_refusals > 0);
    // Oversized and low-priority frames are refused without sending anything.
    let before = net.sent_by(a.number);
    assert!(a
        .t
        .send_data(
            &pb,
            frame(a.t.max_frame() + 1, 1, &pa),
            Priority::High,
            PathPreference::Any
        )
        .await
        .is_err());
    assert!(a
        .t
        .send_data(&pb, frame(10, 1, &pa), Priority::Low, PathPreference::Any)
        .await
        .is_err());
    assert_eq!(net.sent_by(a.number), before);
    let _ = recv_frames(&mut b, 1, 10).await;
    a.t.shutdown().await;
    b.t.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strangers_garbage_and_replays_cost_nothing() {
    let net = SmsNetwork::new(CarrierConditions::default());
    let (mut a, mut b) = pair_with(&net, fast_cfg());
    connect(&mut a, &mut b).await;
    let (pa, pb) = (a.peer(), b.peer());
    send(&a, &pb, frame(200, 1, &pa)).await;
    recv_frames(&mut b, 1, 10).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let sent_before = net.sent_by(b.number);

    // Unmapped number, garbage from the right number, wrong port, plain texts.
    net.inject(
        "+19990000",
        b.number,
        SmsPayload::Data {
            port: tacit_transport_sms::DEFAULT_DATA_PORT,
            bytes: vec![0x10, 1, 2, 3, 4, 0, 1, 9],
        },
    );
    net.inject(
        a.number,
        b.number,
        SmsPayload::Data {
            port: tacit_transport_sms::DEFAULT_DATA_PORT,
            bytes: vec![0x10, 0, 0, 0, 9, 0, 1, 0xde, 0xad],
        },
    );
    net.inject(
        a.number,
        b.number,
        SmsPayload::Data {
            port: 1,
            bytes: vec![1, 2, 3],
        },
    );
    net.inject(a.number, b.number, SmsPayload::Text("TC1:!!!!".into()));
    net.inject(a.number, b.number, SmsPayload::Text("see you at 8".into()));
    // Replay everything A ever sent to B (handshake and data).
    for (from, to, p) in net.captured() {
        if from == a.number {
            net.inject(&from, &to, p);
        }
    }
    tokio::time::sleep(Duration::from_millis(800)).await;
    while let Ok(ev) = b.rx.try_recv() {
        assert!(
            !matches!(ev, TransportEvent::Data { .. }),
            "replayed frame delivered"
        );
    }
    let s = b.t.stats();
    assert!(s.unknown_sender >= 1);
    assert!(s.malformed + s.duplicates >= 2, "{s:?}");
    // Replayed complete messages are re-ACKed at most; garbage gets no reply.
    assert!(
        net.sent_by(b.number) - sent_before <= 3,
        "B answered garbage: {} SMS",
        net.sent_by(b.number) - sent_before
    );
    // The session still works.
    send(&a, &pb, frame(10, 2, &pa)).await;
    assert_eq!(recv_frames(&mut b, 1, 10).await[0].seq, 2);
    a.t.shutdown().await;
    b.t.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn untrusted_device_is_ignored() {
    let net = SmsNetwork::new(CarrierConditions::default());
    let (mut a, mut b) = pair_with(&net, fast_cfg());
    // B stops trusting A (revocation): A's SMS are dropped unread.
    b.trust.0.lock().clear();
    a.t.probe(&b.peer()).unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!a.t.is_online(&b.peer()));
    assert!(!b.t.is_online(&a.peer()));
    assert_eq!(
        net.sent_by(b.number),
        0,
        "B must not answer an untrusted device"
    );
    assert!(b.t.stats().unknown_sender > 0);
    while let Ok(ev) = a.rx.try_recv() {
        assert!(!matches!(ev, TransportEvent::PeerOnline { .. }));
    }
    let _ = &mut b;
    a.t.shutdown().await;
    b.t.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn presence_idles_out_and_a_ping_restores_it_without_a_handshake() {
    let net = SmsNetwork::new(CarrierConditions::default());
    let cfg = SmsConfig {
        idle_timeout: Duration::from_millis(700),
        ..fast_cfg()
    };
    let (mut a, mut b) = pair_with(&net, cfg);
    connect(&mut a, &mut b).await;
    let (pa, pb) = (a.peer(), b.peer());
    wait_offline(&mut a, &pb, 5).await;
    assert!(!a.t.is_online(&pb));
    let hs = a.t.stats().handshakes_started;
    a.t.probe(&pb).unwrap();
    wait_online(&mut a, &pb, 5).await;
    assert_eq!(a.t.stats().handshakes_started, hs, "the session was reused");
    send(&a, &pb, frame(20, 3, &pa)).await;
    assert_eq!(recv_frames(&mut b, 1, 10).await[0].seq, 3);
    // Forgetting the session (revocation elsewhere) takes the peer offline.
    a.t.forget_session(&pb);
    assert!(!a.t.is_online(&pb));
    assert_eq!(a.t.rekey_all(), 0);
    a.t.shutdown().await;
    b.t.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_recovers_with_a_new_handshake() {
    let net = SmsNetwork::new(CarrierConditions::default());
    let (mut a, mut b) = pair_with(&net, fast_cfg());
    connect(&mut a, &mut b).await;
    let (pa, pb) = (a.peer(), b.peer());
    // B restarts and loses its session; A still has one.
    b.t.shutdown().await;
    let mut b2 = phone(
        &net,
        "+15550002",
        fast_cfg(),
        b.id.clone(),
        vec![a.id.public_key()],
    );
    b2.t.set_peer_number(pa.clone(), a.number).unwrap();
    send(&a, &pb, frame(30, 1, &pa)).await;
    // B2 sees DATA for an unknown session and starts a new handshake.
    wait_online(&mut b2, &pa, 20).await;
    send(&a, &pb, frame(30, 2, &pa)).await;
    let got = recv_frames(&mut b2, 1, 20).await;
    assert!(got.iter().any(|f| f.seq == 2 || f.seq == 1));
    a.t.shutdown().await;
    b2.t.shutdown().await;
}
