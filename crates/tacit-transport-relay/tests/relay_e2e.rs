//! Relay 端到端测试：真实 QUIC socket 上的 relay 服务端 + 两个 `RelayTransport`。

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tacit_core::{DataFrame, DataFrameKind, DocId, PeerId, Priority};
use tacit_crypto::{DeviceIdentity, PeerPubkey};
use tacit_transport::{PathPreference, SyncTransport, TransportEvent};
use tacit_transport_quic::PeerAuthorizer;
use tacit_transport_relay::{
    generate_proof, RelayClientConfig, RelayMessage, RelayServer, RelayServerConfig, RelayTransport,
};
use tokio::sync::mpsc;

const SECRET: &[u8] = b"relay-test-secret-0123456789";

struct Allow(Vec<[u8; 32]>);
impl PeerAuthorizer for Allow {
    fn authorize(&self, k: &[u8; 32]) -> Option<PeerId> {
        self.0.contains(k).then(|| PeerPubkey(*k).to_peer_id())
    }
    fn is_trusted_peer(&self, p: &PeerId) -> bool {
        self.0.iter().any(|k| PeerPubkey(*k).to_peer_id() == *p)
    }
}

async fn start_relay() -> (Arc<RelayServer>, SocketAddr) {
    let cfg = RelayServerConfig::new("127.0.0.1:0".parse().unwrap(), SECRET.to_vec());
    let server = Arc::new(RelayServer::bind_ephemeral(cfg).unwrap());
    let addr = server.local_addr().unwrap();
    let s = server.clone();
    tokio::spawn(async move { s.run().await });
    (server, addr)
}

fn client(
    server: &RelayServer,
    addr: SocketAddr,
    id: Arc<DeviceIdentity>,
    trust: Vec<[u8; 32]>,
    secret: &[u8],
) -> (RelayTransport, mpsc::Receiver<TransportEvent>) {
    let cfg = RelayClientConfig::new(addr, server.certificate(), secret.to_vec(), "g");
    RelayTransport::start(cfg, id, Arc::new(Allow(trust))).unwrap()
}

fn frame(peer: &PeerId, payload: Vec<u8>) -> DataFrame {
    DataFrame {
        doc_id: DocId::new("doc-1"),
        actor_id: peer.clone(),
        seq: 1,
        kind: DataFrameKind::Delta,
        payload: payload.into(),
        session_id: tacit_core::SessionId(0),
    }
}

async fn next_data(rx: &mut mpsc::Receiver<TransportEvent>) -> (PeerId, DataFrame) {
    loop {
        let ev = tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("等待事件超时")
            .expect("事件通道关闭");
        if let TransportEvent::Data { peer_id, frame } = ev {
            return (peer_id, frame);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_peers_exchange_frames_through_relay() {
    let (server, addr) = start_relay().await;
    let a = Arc::new(DeviceIdentity::generate().unwrap());
    let b = Arc::new(DeviceIdentity::generate().unwrap());
    let (ta, mut ra) = client(&server, addr, a.clone(), vec![b.public_key()], SECRET);
    let (tb, mut rb) = client(&server, addr, b.clone(), vec![a.public_key()], SECRET);
    ta.wait_relay_connected(Duration::from_secs(10))
        .await
        .unwrap();
    tb.wait_relay_connected(Duration::from_secs(10))
        .await
        .unwrap();

    // 小帧
    ta.send_data(
        &b.peer_id(),
        frame(&a.peer_id(), b"hi".to_vec()),
        Priority::High,
        PathPreference::Any,
    )
    .await
    .unwrap();
    let (from, f) = next_data(&mut rb).await;
    assert_eq!(from, a.peer_id());
    assert_eq!(f.actor_id, a.peer_id(), "actor_id 以认证身份为准");
    assert_eq!(&f.payload[..], b"hi");

    // 需要分片的大帧（~300 KiB），反方向
    let big: Vec<u8> = (0..300 * 1024).map(|i| (i % 251) as u8).collect();
    tb.send_data(
        &a.peer_id(),
        frame(&b.peer_id(), big.clone()),
        Priority::Low,
        PathPreference::Any,
    )
    .await
    .unwrap();
    let (from, f) = next_data(&mut ra).await;
    assert_eq!(from, b.peer_id());
    assert_eq!(&f.payload[..], &big[..]);
    assert!(ta.is_peer_reachable(&b.peer_id()) && tb.is_peer_reachable(&a.peer_id()));
    assert_eq!(server.online_count(), 2);
    ta.shutdown().await;
    tb.shutdown().await;
    server.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn untrusted_device_cannot_establish_session() {
    let (server, addr) = start_relay().await;
    let a = Arc::new(DeviceIdentity::generate().unwrap());
    let b = Arc::new(DeviceIdentity::generate().unwrap());
    let mallory = Arc::new(DeviceIdentity::generate().unwrap());
    // a 只信任 b；mallory 声称信任 a（单向信任不够）。
    let (_ta, mut ra) = client(&server, addr, a.clone(), vec![b.public_key()], SECRET);
    let (tm, _rm) = client(&server, addr, mallory.clone(), vec![a.public_key()], SECRET);
    tm.wait_relay_connected(Duration::from_secs(10))
        .await
        .unwrap();
    let err = tm
        .send_data(
            &a.peer_id(),
            frame(&mallory.peer_id(), b"evil".to_vec()),
            Priority::High,
            PathPreference::Any,
        )
        .await;
    assert!(err.is_err(), "未配对设备不能建立会话");
    assert!(tokio::time::timeout(Duration::from_millis(500), async {
        loop {
            if let Some(TransportEvent::Data { .. }) = ra.recv().await {
                return;
            }
        }
    })
    .await
    .is_err());
    server.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_secret_cannot_register() {
    let (server, addr) = start_relay().await;
    let a = Arc::new(DeviceIdentity::generate().unwrap());
    let (ta, _ra) = client(&server, addr, a, vec![], b"wrong-secret-wrong-secret");
    assert!(ta
        .wait_relay_connected(Duration::from_secs(2))
        .await
        .is_err());
    assert_eq!(server.online_count(), 0);
    ta.shutdown().await;
    server.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replayed_registration_is_rejected() {
    use tacit_transport_relay::protocol::{read_message, write_message};
    let (server, addr) = start_relay().await;
    let id = DeviceIdentity::generate().unwrap();
    let proof = generate_proof(&id, SECRET).unwrap();

    let mut roots = rustls::RootCertStore::empty();
    roots.add(server.certificate()).unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(tacit_transport_quic::tls_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![tacit_transport_relay::ALPN_RELAY.to_vec()];
    let cc = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
    ));
    let ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut results = Vec::new();
    for _ in 0..2 {
        let conn = ep
            .connect_with(cc.clone(), addr, "tacit")
            .unwrap()
            .await
            .unwrap();
        let (mut s, mut r) = conn.open_bi().await.unwrap();
        write_message(&mut s, &RelayMessage::Register(proof.clone()))
            .await
            .unwrap();
        results.push(read_message(&mut r).await.ok().flatten());
    }
    assert_eq!(results[0], Some(RelayMessage::RegisterOk));
    assert!(matches!(
        results[1],
        Some(RelayMessage::RegisterDenied { .. }) | None
    ));
    server.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnects_after_relay_restart_and_reports_offline() {
    let cfg = RelayServerConfig::new("127.0.0.1:0".parse().unwrap(), SECRET.to_vec());
    let (cert, key) = tacit_transport_quic::generate_self_signed_cert().unwrap();
    let server = Arc::new(RelayServer::bind(cfg.clone(), cert.clone(), key.clone_key()).unwrap());
    let addr = server.local_addr().unwrap();
    let s = server.clone();
    tokio::spawn(async move { s.run().await });

    let a = Arc::new(DeviceIdentity::generate().unwrap());
    let b = Arc::new(DeviceIdentity::generate().unwrap());
    let (ta, mut ra) = client(&server, addr, a.clone(), vec![b.public_key()], SECRET);
    let (tb, _rb) = client(&server, addr, b.clone(), vec![a.public_key()], SECRET);
    tb.wait_relay_connected(Duration::from_secs(10))
        .await
        .unwrap();
    ta.ensure_session(&b.peer_id()).await.unwrap();

    server.close();
    drop(server);
    // a 应收到 b 的 PeerOffline。
    let offline = tokio::time::timeout(Duration::from_secs(90), async {
        loop {
            if let Some(TransportEvent::PeerOffline { peer_id }) = ra.recv().await {
                return peer_id;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(offline, b.peer_id());

    // 同一地址、同一证书重启 relay，客户端自动重连并可再次建立会话。
    let mut cfg2 = cfg;
    cfg2.listen_addr = addr;
    // 旧 endpoint 的 socket 在连接排空后才释放：重试绑定。
    let mut server2 = None;
    for _ in 0..100 {
        match RelayServer::bind(cfg2.clone(), cert.clone(), key.clone_key()) {
            Ok(s) => {
                server2 = Some(Arc::new(s));
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
    let server2 = server2.expect("重新绑定 relay 端口");
    let s2 = server2.clone();
    tokio::spawn(async move { s2.run().await });
    ta.wait_relay_connected(Duration::from_secs(60))
        .await
        .unwrap();
    tb.wait_relay_connected(Duration::from_secs(60))
        .await
        .unwrap();
    ta.ensure_session(&b.peer_id()).await.unwrap();
    server2.close();
}

async fn register_raw(
    cert: rustls::pki_types::CertificateDer<'static>,
    addr: SocketAddr,
    proof: &tacit_transport_relay::AdmissionProof,
) -> Option<RelayMessage> {
    use tacit_transport_relay::protocol::{read_message, write_message};
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(tacit_transport_quic::tls_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![tacit_transport_relay::ALPN_RELAY.to_vec()];
    let cc = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
    ));
    let ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let conn = ep.connect_with(cc, addr, "tacit").unwrap().await.unwrap();
    let (mut s, mut r) = conn.open_bi().await.unwrap();
    write_message(&mut s, &RelayMessage::Register(proof.clone()))
        .await
        .unwrap();
    read_message(&mut r).await.ok().flatten()
}

/// The nonce cache is in memory; a proof captured before a relay restart must not
/// be replayable against the restarted relay (it is still inside its 60 s window).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn registration_captured_before_restart_is_rejected_after_restart() {
    let (cert, key) = tacit_transport_quic::generate_self_signed_cert().unwrap();
    let cfg = RelayServerConfig::new("127.0.0.1:0".parse().unwrap(), SECRET.to_vec());
    let first = Arc::new(RelayServer::bind(cfg.clone(), cert.clone(), key.clone_key()).unwrap());
    let addr1 = first.local_addr().unwrap();
    let s = first.clone();
    tokio::spawn(async move { s.run().await });

    let id = DeviceIdentity::generate().unwrap();
    let proof = generate_proof(&id, SECRET).unwrap();
    assert_eq!(
        register_raw(cert.clone(), addr1, &proof).await,
        Some(RelayMessage::RegisterOk)
    );
    first.close();
    drop(first);
    tokio::time::sleep(Duration::from_millis(20)).await;

    // "Restarted" relay: fresh process state, same certificate and secret.
    let second = Arc::new(RelayServer::bind(cfg.clone(), cert.clone(), key.clone_key()).unwrap());
    let addr2 = second.local_addr().unwrap();
    let s = second.clone();
    tokio::spawn(async move { s.run().await });
    assert!(matches!(
        register_raw(cert.clone(), addr2, &proof).await,
        Some(RelayMessage::RegisterDenied { .. }) | None
    ));
    // A fresh proof is fine.
    let fresh = generate_proof(&id, SECRET).unwrap();
    assert_eq!(
        register_raw(cert.clone(), addr2, &fresh).await,
        Some(RelayMessage::RegisterOk)
    );
    second.close();

    // Control: with the floor disabled, the captured proof is accepted again — this
    // is the window the floor closes.
    let mut open = cfg.clone();
    open.reject_proofs_before_start = false;
    let third = Arc::new(RelayServer::bind(open, cert.clone(), key.clone_key()).unwrap());
    let addr3 = third.local_addr().unwrap();
    let s = third.clone();
    tokio::spawn(async move { s.run().await });
    assert_eq!(
        register_raw(cert.clone(), addr3, &proof).await,
        Some(RelayMessage::RegisterOk)
    );
    third.close();
}

/// Group key rotation at the relay: a device that only holds the retired secret is
/// evicted and cannot register again, while devices that moved to the new secret
/// keep exchanging frames.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotated_admission_secret_evicts_and_excludes_old_key_holders() {
    const NEW: &[u8] = b"relay-rotated-secret-abcdefghij";
    let (server, addr) = start_relay().await;
    let a = Arc::new(DeviceIdentity::generate().unwrap());
    let b = Arc::new(DeviceIdentity::generate().unwrap());
    let revoked = Arc::new(DeviceIdentity::generate().unwrap());
    let (ta, mut ra) = client(&server, addr, a.clone(), vec![b.public_key()], SECRET);
    let (tb, mut rb) = client(&server, addr, b.clone(), vec![a.public_key()], SECRET);
    let (tr, _rr) = client(&server, addr, revoked.clone(), vec![], SECRET);
    for t in [&ta, &tb, &tr] {
        t.wait_relay_connected(Duration::from_secs(10))
            .await
            .unwrap();
    }
    assert_eq!(server.online_count(), 3);

    // Remaining devices learn the new key (their client tries it first, the old one
    // as fallback) and the operator installs it while still accepting the old one.
    server
        .set_admission_secrets(vec![NEW.to_vec(), SECRET.to_vec()])
        .unwrap();
    ta.set_admission_secrets(vec![NEW.to_vec(), SECRET.to_vec()])
        .unwrap();
    tb.set_admission_secrets(vec![NEW.to_vec(), SECRET.to_vec()])
        .unwrap();
    // Wait until both re-registered (with the new key, which the relay accepts).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while server.admission_secret_usage() != vec![2, 1] {
        assert!(
            tokio::time::Instant::now() < deadline,
            "re-registration timed out"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // The operator retires the old key: only the revoked device is evicted.
    let evicted = server.set_admission_secrets(vec![NEW.to_vec()]).unwrap();
    assert_eq!(evicted, 1, "exactly the old-key holder is evicted");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tr.is_relay_connected() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "revoked device still connected"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // ...and it cannot come back with the old key.
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(!tr.is_relay_connected());
    assert_eq!(server.online_count(), 2);

    // The remaining devices still exchange frames end to end.
    ta.send_data(
        &b.peer_id(),
        frame(&a.peer_id(), b"after rotation".to_vec()),
        Priority::High,
        PathPreference::Any,
    )
    .await
    .unwrap();
    let (from, f) = next_data(&mut rb).await;
    assert_eq!(from, a.peer_id());
    assert_eq!(&f.payload[..], b"after rotation");
    tb.send_data(
        &a.peer_id(),
        frame(&b.peer_id(), b"ack".to_vec()),
        Priority::High,
        PathPreference::Any,
    )
    .await
    .unwrap();
    let (from, _) = next_data(&mut ra).await;
    assert_eq!(from, b.peer_id());
}

/// A client whose current key the relay does not know yet falls back to the older
/// one instead of losing relay connectivity.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_falls_back_to_older_secret_until_relay_has_the_new_one() {
    let (server, addr) = start_relay().await;
    let a = Arc::new(DeviceIdentity::generate().unwrap());
    let (ta, _ra) = client(&server, addr, a.clone(), vec![], SECRET);
    ta.wait_relay_connected(Duration::from_secs(10))
        .await
        .unwrap();
    ta.set_admission_secrets(vec![
        b"not-yet-installed-key-0000".to_vec(),
        SECRET.to_vec(),
    ])
    .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    ta.wait_relay_connected(Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(server.online_count(), 1);
}

/// Cover traffic flows between established peers without surfacing as data.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cover_traffic_is_invisible_to_the_application() {
    let (server, addr) = start_relay().await;
    let a = Arc::new(DeviceIdentity::generate().unwrap());
    let b = Arc::new(DeviceIdentity::generate().unwrap());
    let mut ca = RelayClientConfig::new(addr, server.certificate(), SECRET.to_vec(), "g");
    ca.cover_traffic = Some(Duration::from_millis(100));
    let (ta, _ra) =
        RelayTransport::start(ca, a.clone(), Arc::new(Allow(vec![b.public_key()]))).unwrap();
    let (tb, mut rb) = client(&server, addr, b.clone(), vec![a.public_key()], SECRET);
    ta.wait_relay_connected(Duration::from_secs(10))
        .await
        .unwrap();
    tb.wait_relay_connected(Duration::from_secs(10))
        .await
        .unwrap();
    ta.ensure_session(&b.peer_id()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    // Only connectivity events so far: no Data from cover frames.
    while let Ok(ev) = rb.try_recv() {
        assert!(
            !matches!(ev, TransportEvent::Data { .. }),
            "cover frame leaked: {ev:?}"
        );
    }
    ta.send_data(
        &b.peer_id(),
        frame(&a.peer_id(), b"real".to_vec()),
        Priority::High,
        PathPreference::Any,
    )
    .await
    .unwrap();
    let (_, f) = next_data(&mut rb).await;
    assert_eq!(&f.payload[..], b"real");
}
