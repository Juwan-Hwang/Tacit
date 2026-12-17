//! 端到端网络同步测试：多个 `TacitEngine` 经真实 localhost QUIC socket 同步。
//!
//! 与 `integration.rs`（在 DocStore 之间直接搬字节）不同，这里走完整链路：
//! FFI `TacitEngine` → `SyncEngine` → `SyncSession` → 经设备认证的 `QuicTransport`
//! → UDP socket → 对端同样的链路。
//!
//! 覆盖：基本同步、双向编辑、并发编辑收敛、离线后追赶、重启后凭持久化地址自动重连、
//! 三节点全互联、未配对设备拿不到数据、撤销设备后停止同步。

use std::sync::Arc;
use std::time::{Duration, Instant};

use tacit_core::PeerId;
use tacit_crypto::{InMemoryStorage, SecretStorage};
use tacit_ffi::{KeyStorage, NetworkConfig, RelayEndpoint, TacitEngine};

const WAIT: Duration = Duration::from_secs(20);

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

fn start(e: &TacitEngine) -> std::net::SocketAddr {
    e.start_network(NetworkConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        group_id: "test-group".into(),
        relay: None,
        node: None,
    })
    .unwrap()
}

/// 双向配对（相当于扫码 + SAS 确认之后的结果）。
fn pair(a: &TacitEngine, b: &TacitEngine) {
    assert_eq!(a.add_trusted_device(&pubkey(b)).unwrap(), *b.peer_id());
    assert_eq!(b.add_trusted_device(&pubkey(a)).unwrap(), *a.peer_id());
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
    panic!("超时：{what}");
}

fn wait_connected(a: &TacitEngine, b: &TacitEngine) {
    wait_until("两端建立认证连接", || {
        let sa = a.network_status().unwrap().unwrap();
        let sb = b.network_status().unwrap().unwrap();
        sa.connected_peers.contains(b.peer_id()) && sb.connected_peers.contains(a.peer_id())
    });
}

#[test]
fn two_devices_sync_text_over_quic() {
    let a = mem_engine();
    let b = mem_engine();
    pair(&a, &b);
    let _addr_a = start(&a);
    let addr_b = start(&b);
    a.connect_peer(b.peer_id(), addr_b).unwrap();
    wait_connected(&a, &b);

    a.create_document("notes".into(), "note".into()).unwrap();
    a.create_block("notes".into(), "intro".into(), "text".into())
        .unwrap();
    a.apply_user_edit("notes".into(), "intro".into(), b"hello".to_vec())
        .unwrap();

    wait_until("B 收到 A 的文档与内容", || {
        text(&b, "notes", "intro").as_deref() == Some("hello")
    });
    // 文档类型随 MetaDoc 同步
    assert_eq!(b.open_document("notes".into()).unwrap().kind, "note");

    // 反方向：B 的编辑回到 A
    b.apply_user_edit("notes".into(), "intro".into(), b" world".to_vec())
        .unwrap();
    wait_until("A 收到 B 的编辑", || {
        text(&a, "notes", "intro").as_deref() == Some("hello world")
    });

    a.stop_network().unwrap();
    b.stop_network().unwrap();
}

#[test]
fn concurrent_edits_converge() {
    let a = mem_engine();
    let b = mem_engine();
    pair(&a, &b);
    start(&a);
    let addr_b = start(&b);
    a.connect_peer(b.peer_id(), addr_b).unwrap();
    wait_connected(&a, &b);

    a.create_document("d".into(), "note".into()).unwrap();
    a.create_block("d".into(), "todo".into(), "todo".into())
        .unwrap();
    wait_until("B 看到 block", || text(&b, "d", "todo").is_some());

    // 两端同时追加 20 个条目
    std::thread::scope(|s| {
        let h1 = s.spawn(|| {
            for i in 0..20 {
                a.apply_user_edit("d".into(), "todo".into(), format!("\"a{i}\"").into_bytes())
                    .unwrap();
            }
        });
        let h2 = s.spawn(|| {
            for i in 0..20 {
                b.apply_user_edit("d".into(), "todo".into(), format!("\"b{i}\"").into_bytes())
                    .unwrap();
            }
        });
        h1.join().unwrap();
        h2.join().unwrap();
    });

    wait_until("两端收敛到同一内容且包含全部 40 项", || match (
        text(&a, "d", "todo"),
        text(&b, "d", "todo"),
    ) {
        (Some(x), Some(y)) => {
            let items: Vec<String> = serde_json_list(&x);
            x == y && items.len() == 40
        }
        _ => false,
    });
    let items = serde_json_list(&text(&a, "d", "todo").unwrap());
    for i in 0..20 {
        assert!(items.contains(&format!("a{i}")));
        assert!(items.contains(&format!("b{i}")));
    }
}

fn serde_json_list(s: &str) -> Vec<String> {
    // render bytes 是 JSON 数组；这里只做最小解析，避免为测试引入额外依赖
    s.trim_matches(|c| c == '[' || c == ']')
        .split(',')
        .map(|x| x.trim().trim_matches('"').to_string())
        .filter(|x| !x.is_empty())
        .collect()
}

#[test]
fn offline_device_catches_up_and_reconnects_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path_b = dir.path().join("b.db");
    let path_b = path_b.to_str().unwrap().to_string();
    // B 的“钥匙串”在两次打开之间保持（模拟系统钥匙串）
    let keychain_b: Arc<dyn SecretStorage> = Arc::new(InMemoryStorage::new());

    let a = mem_engine();
    let b =
        TacitEngine::open_with_storage(&path_b, KeyStorage::Secure(keychain_b.clone())).unwrap();
    pair(&a, &b);
    let addr_a = start(&a);
    start(&b);
    // 由 B 记住 A 的地址（持久化到 B 的数据库）
    b.connect_peer(a.peer_id(), addr_a).unwrap();
    wait_connected(&a, &b);
    a.create_document("d".into(), "note".into()).unwrap();
    a.create_block("d".into(), "t".into(), "text".into())
        .unwrap();
    a.apply_user_edit("d".into(), "t".into(), b"v1".to_vec())
        .unwrap();
    wait_until("B 同步到 v1", || {
        text(&b, "d", "t").as_deref() == Some("v1")
    });

    // B 下线：网络停止且进程“重启”（drop 引擎）
    let b_peer = b.peer_id().clone();
    b.stop_network().unwrap();
    drop(b);

    // A 在 B 离线期间继续编辑
    a.apply_user_edit("d".into(), "t".into(), b"+v2".to_vec())
        .unwrap();
    a.create_block("d".into(), "t2".into(), "text".into())
        .unwrap();
    a.apply_user_edit("d".into(), "t2".into(), b"new block".to_vec())
        .unwrap();

    // B 重启：同一数据库 + 同一钥匙串 → 同一身份；凭持久化的地址自动重连 A
    let b = TacitEngine::open_with_storage(&path_b, KeyStorage::Secure(keychain_b)).unwrap();
    assert_eq!(*b.peer_id(), b_peer, "重启后身份必须不变");
    assert_eq!(
        text(&b, "d", "t").as_deref(),
        Some("v1"),
        "离线数据已持久化"
    );
    start(&b);
    wait_until("B 自动重连并追上离线期间的所有变更", || {
        text(&b, "d", "t").as_deref() == Some("v1+v2")
            && text(&b, "d", "t2").as_deref() == Some("new block")
    });
}

#[test]
fn three_devices_full_mesh_converge() {
    let nodes: Vec<TacitEngine> = (0..3).map(|_| mem_engine()).collect();
    for i in 0..3 {
        for j in (i + 1)..3 {
            pair(&nodes[i], &nodes[j]);
        }
    }
    let addrs: Vec<_> = nodes.iter().map(start).collect();
    for i in 0..3 {
        for j in (i + 1)..3 {
            nodes[i].connect_peer(nodes[j].peer_id(), addrs[j]).unwrap();
        }
    }
    for (i, n) in nodes.iter().enumerate() {
        let doc = format!("doc-{i}");
        n.create_document(doc.clone(), "note".into()).unwrap();
        n.create_block(doc.clone(), "b".into(), "text".into())
            .unwrap();
        n.apply_user_edit(doc, "b".into(), format!("from {i}").into_bytes())
            .unwrap();
    }
    wait_until("每台设备都拥有三份文档", || {
        nodes.iter().all(|n| {
            (0..3).all(|i| {
                text(n, &format!("doc-{i}"), "b").as_deref() == Some(&*format!("from {i}"))
            })
        })
    });
}

#[test]
fn unpaired_device_receives_nothing() {
    let a = mem_engine();
    let mallory = mem_engine();
    // Mallory 单方面信任 A，但 A 没有配对 Mallory
    mallory.add_trusted_device(&pubkey(&a)).unwrap();
    let addr_a = start(&a);
    start(&mallory);
    a.create_document("secret".into(), "note".into()).unwrap();
    a.create_block("secret".into(), "b".into(), "text".into())
        .unwrap();
    a.apply_user_edit("secret".into(), "b".into(), b"top secret".to_vec())
        .unwrap();
    mallory.connect_peer(a.peer_id(), addr_a).unwrap();
    std::thread::sleep(Duration::from_secs(2));
    assert!(
        mallory.open_document("secret".into()).is_err(),
        "未配对设备不得获得任何数据"
    );
    let st = a.network_status().unwrap().unwrap();
    assert!(st.connected_peers.is_empty());
}

#[test]
fn revoked_device_stops_syncing() {
    let a = mem_engine();
    let b = mem_engine();
    pair(&a, &b);
    start(&a);
    let addr_b = start(&b);
    a.connect_peer(b.peer_id(), addr_b).unwrap();
    wait_connected(&a, &b);
    a.create_document("d".into(), "note".into()).unwrap();
    wait_until("B 收到文档", || b.open_document("d".into()).is_ok());

    b.revoke_device(a.peer_id()).unwrap();
    wait_until("撤销后连接断开", || {
        !a.network_status()
            .unwrap()
            .unwrap()
            .connected_peers
            .contains(b.peer_id())
    });
    a.create_block("d".into(), "after".into(), "text".into())
        .unwrap();
    a.apply_user_edit("d".into(), "after".into(), b"x".to_vec())
        .unwrap();
    std::thread::sleep(Duration::from_secs(2));
    assert!(text(&b, "d", "after").is_none(), "撤销后不得再收到数据");
    assert!(!b
        .network_status()
        .unwrap()
        .unwrap()
        .connected_peers
        .contains(&PeerId::new(a.peer_id().as_str())));
}

#[test]
fn engine_without_identity_cannot_start_network() {
    let e = TacitEngine::new_memory("1").unwrap();
    assert!(e
        .start_network(NetworkConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            group_id: "g".into(),
            relay: None,
            node: None,
        })
        .is_err());
}

// ===== relay 回退 =====

const RELAY_SECRET: &[u8] = b"network-sync-relay-secret";

fn start_relay() -> (RelayEndpoint, tokio::runtime::Runtime) {
    let (e, rt, _server) = start_relay_server();
    (e, rt)
}

/// 在独立线程的 runtime 上运行 relay 服务端，返回 (endpoint 信息, runtime 守卫, server)。
fn start_relay_server() -> (
    RelayEndpoint,
    tokio::runtime::Runtime,
    Arc<tacit_transport_relay::RelayServer>,
) {
    use tacit_transport_relay::{RelayServer, RelayServerConfig};
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let (cert, addr, server) = rt.block_on(async {
        let cfg = RelayServerConfig::new("127.0.0.1:0".parse().unwrap(), RELAY_SECRET.to_vec());
        let server = Arc::new(RelayServer::bind_ephemeral(cfg).unwrap());
        let cert = server.certificate();
        let addr = server.local_addr().unwrap();
        let s = server.clone();
        tokio::spawn(async move { s.run().await });
        (cert, addr, server)
    });
    (
        RelayEndpoint {
            addr,
            cert_der: cert.to_vec(),
            secret: RELAY_SECRET.to_vec(),
        },
        rt,
        server,
    )
}

fn start_with_relay(e: &TacitEngine, relay: &RelayEndpoint) {
    e.start_network(NetworkConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        group_id: "test-group".into(),
        relay: Some(relay.clone()),
        node: None,
    })
    .unwrap();
}

/// 两台设备互不知道对方地址（模拟不同 NAT 后），只能经 relay 同步；relay 只转发密文。
#[test]
fn devices_without_direct_path_sync_via_relay() {
    let (relay, _rt) = start_relay();
    let a = mem_engine();
    let b = mem_engine();
    pair(&a, &b);
    start_with_relay(&a, &relay);
    start_with_relay(&b, &relay);
    wait_connected(&a, &b);
    let st = a.network_status().unwrap().unwrap();
    assert!(st.relay_connected);
    assert!(st.relay_peers.contains(b.peer_id()), "只能经 relay 可达");

    a.create_document("r".into(), "note".into()).unwrap();
    a.create_block("r".into(), "t".into(), "text".into())
        .unwrap();
    a.apply_user_edit("r".into(), "t".into(), b"via relay".to_vec())
        .unwrap();
    wait_until("B 经 relay 收到内容", || {
        text(&b, "r", "t").as_deref() == Some("via relay")
    });
    b.apply_user_edit("r".into(), "t".into(), b"!".to_vec())
        .unwrap();
    wait_until("A 经 relay 收到 B 的编辑", || {
        text(&a, "r", "t").as_deref() == Some("via relay!")
    });
    a.stop_network().unwrap();
    b.stop_network().unwrap();
}

fn relay_connected(e: &TacitEngine) -> bool {
    e.network_status()
        .unwrap()
        .is_some_and(|s| s.relay_connected)
}

/// Revocation over the relay: the revoking device rotates the group key, the other
/// device receives it end to end, the operator installs the derived admission secret
/// and retires the old one, and the revoked device is evicted from the relay for
/// good while the remaining devices keep syncing through it.
#[test]
fn revoked_device_is_excluded_from_the_relay_after_key_rotation() {
    let (relay, _rt, server) = start_relay_server();
    let a = mem_engine();
    let b = mem_engine();
    let x = mem_engine();
    pair(&a, &b);
    pair(&a, &x);
    pair(&b, &x);
    for e in [&a, &b, &x] {
        start_with_relay(e, &relay);
    }
    wait_connected(&a, &b);
    wait_connected(&a, &x);
    wait_connected(&b, &x);
    assert_eq!(server.online_count(), 3);

    a.revoke_device(x.peer_id()).unwrap();
    wait_until("B revokes X", || !trusts(&b, &x));
    wait_until("B receives the rotated group key", || {
        b.group_key_epoch().unwrap() == 1
            && b.relay_admission_secret().unwrap() == a.relay_admission_secret().unwrap()
    });
    assert_eq!(x.group_key_epoch().unwrap(), 0);

    // The operator installs the new admission secret and retires the old one.
    let new_secret = a.relay_admission_secret().unwrap().unwrap();
    server.set_admission_secrets(vec![new_secret]).unwrap();
    wait_until("X is evicted from the relay", || !relay_connected(&x));
    wait_until("A and B re-register with the new secret", || {
        relay_connected(&a) && relay_connected(&b)
    });
    wait_connected(&a, &b);

    a.create_document("r".into(), "note".into()).unwrap();
    a.create_block("r".into(), "t".into(), "text".into())
        .unwrap();
    a.apply_user_edit("r".into(), "t".into(), b"after rotation".to_vec())
        .unwrap();
    wait_until("B still syncs through the relay", || {
        text(&b, "r", "t").as_deref() == Some("after rotation")
    });
    std::thread::sleep(Duration::from_secs(2));
    assert!(!relay_connected(&x), "X must not get back onto the relay");
    assert!(x.open_document("r".into()).is_err());
    for e in [&a, &b, &x] {
        e.stop_network().unwrap();
    }
}

/// 未配对设备即使注册到同一 relay（持有 relay 密钥）也拿不到任何数据。
#[test]
fn unpaired_device_on_same_relay_receives_nothing() {
    let (relay, _rt) = start_relay();
    let a = mem_engine();
    let mallory = mem_engine();
    mallory.add_trusted_device(&pubkey(&a)).unwrap();
    start_with_relay(&a, &relay);
    start_with_relay(&mallory, &relay);
    a.create_document("secret".into(), "note".into()).unwrap();
    a.create_block("secret".into(), "b".into(), "text".into())
        .unwrap();
    a.apply_user_edit("secret".into(), "b".into(), b"top secret".to_vec())
        .unwrap();
    std::thread::sleep(Duration::from_secs(3));
    assert!(mallory.open_document("secret".into()).is_err());
    assert!(a
        .network_status()
        .unwrap()
        .unwrap()
        .connected_peers
        .is_empty());
}

/// 直连断开后自动切换到 relay，同步不中断。
#[test]
fn falls_back_to_relay_when_direct_path_is_lost() {
    let (relay, _rt) = start_relay();
    let a = mem_engine();
    let b = mem_engine();
    pair(&a, &b);
    start_with_relay(&a, &relay);
    start_with_relay(&b, &relay);
    let addr_b = b.network_status().unwrap().unwrap().local_addr;
    a.connect_peer(b.peer_id(), addr_b).unwrap();
    wait_until("直连建立", || {
        let s = a.network_status().unwrap().unwrap();
        s.connected_peers.contains(b.peer_id()) && s.known_peers.contains(b.peer_id())
    });
    a.create_document("f".into(), "note".into()).unwrap();
    a.create_block("f".into(), "t".into(), "text".into())
        .unwrap();
    a.apply_user_edit("f".into(), "t".into(), b"1".to_vec())
        .unwrap();
    wait_until("直连同步", || {
        text(&b, "f", "t").as_deref() == Some("1")
    });
    // 撤掉直连地址并断开：之后只能经 relay。
    a.forget_peer_address(b.peer_id()).unwrap();
    wait_until("仍经 relay 在线", || {
        a.network_status()
            .unwrap()
            .unwrap()
            .relay_peers
            .contains(b.peer_id())
    });
    a.apply_user_edit("f".into(), "t".into(), b"2".to_vec())
        .unwrap();
    wait_until("经 relay 同步", || {
        text(&b, "f", "t").as_deref() == Some("12")
    });
}

// ===== 网络配对（扫码 + SAS）=====

/// 完整配对流程：二维码 → QUIC 上认证 + 证明 → 双方 SAS 一致 → 双方确认 → 自动开始同步。
#[test]
fn qr_sas_pairing_over_network_then_sync() {
    let a = mem_engine();
    let b = mem_engine();
    start(&a);
    start(&b);
    let qr = a
        .begin_pairing("test-group", "127.0.0.1:0".parse().unwrap(), None)
        .unwrap();
    let (sas_a, sas_b) = std::thread::scope(|s| {
        let ha = s.spawn(|| a.wait_pairing_peer(Duration::from_secs(10)).unwrap());
        let hb = s.spawn(|| b.join_pairing(&qr, Duration::from_secs(10)).unwrap());
        (ha.join().unwrap(), hb.join().unwrap())
    });
    assert_eq!(sas_a.len(), 6);
    assert_eq!(sas_a, sas_b, "两端 SAS 必须一致");
    assert_eq!(b.pairing_group_id().as_deref(), Some("test-group"));
    let (pa, pb) = std::thread::scope(|s| {
        let ha = s.spawn(|| a.finish_pairing(true).unwrap());
        let hb = s.spawn(|| b.finish_pairing(true).unwrap());
        (ha.join().unwrap(), hb.join().unwrap())
    });
    assert_eq!(pa.as_ref(), Some(b.peer_id()));
    assert_eq!(pb.as_ref(), Some(a.peer_id()));
    // 配对时交换了同步地址：无需手动 connect_peer 即可同步。
    wait_connected(&a, &b);
    a.create_document("p".into(), "note".into()).unwrap();
    a.create_block("p".into(), "t".into(), "text".into())
        .unwrap();
    a.apply_user_edit("p".into(), "t".into(), b"paired".to_vec())
        .unwrap();
    wait_until("配对后同步", || {
        text(&b, "p", "t").as_deref() == Some("paired")
    });
}

/// 任一方拒绝（SAS 不一致）则双方都不建立信任。
#[test]
fn pairing_rejected_by_one_side_trusts_nobody() {
    let a = mem_engine();
    let b = mem_engine();
    let qr = a
        .begin_pairing("test-group", "127.0.0.1:0".parse().unwrap(), None)
        .unwrap();
    std::thread::scope(|s| {
        let ha = s.spawn(|| a.wait_pairing_peer(Duration::from_secs(10)).unwrap());
        let hb = s.spawn(|| b.join_pairing(&qr, Duration::from_secs(10)).unwrap());
        ha.join().unwrap();
        hb.join().unwrap();
    });
    let (pa, pb) = std::thread::scope(|s| {
        let ha = s.spawn(|| a.finish_pairing(true).unwrap());
        let hb = s.spawn(|| b.finish_pairing(false).unwrap());
        (ha.join().unwrap(), hb.join().unwrap())
    });
    assert!(pa.is_none() && pb.is_none());
    start(&a);
    let addr_b = start(&b);
    assert!(
        a.connect_peer(b.peer_id(), addr_b).is_err(),
        "未受信任的设备不能被拨号"
    );
}

/// LAN discovery: two paired devices that were never given each other's address
/// find each other over mDNS and sync; an unpaired device on the same network is
/// never dialled. Uses a private mDNS port so the host's responder is not involved.
#[test]
fn paired_devices_discover_each_other_on_the_lan() {
    use tacit_session::{LanDiscoveryConfig, NodeConfig};
    let mdns_port = 30_000 + (std::process::id() % 20_000) as u16;
    let start_lan = |e: &TacitEngine| {
        e.start_network(NetworkConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            group_id: "test-group".into(),
            relay: None,
            node: Some(NodeConfig {
                lan_discovery: Some(LanDiscoveryConfig {
                    mdns_port,
                    epoch: Duration::from_secs(600),
                }),
                ..Default::default()
            }),
        })
        .unwrap()
    };
    let a = mem_engine();
    let b = mem_engine();
    let stranger = mem_engine();
    pair(&a, &b);
    start_lan(&a);
    start_lan(&b);
    start_lan(&stranger);
    wait_connected(&a, &b);

    a.create_document("lan".into(), "note".into()).unwrap();
    a.create_block("lan".into(), "x".into(), "text".into())
        .unwrap();
    a.apply_user_edit("lan".into(), "x".into(), b"found you".to_vec())
        .unwrap();
    wait_until("B receives A's edit over the discovered path", || {
        text(&b, "lan", "x").as_deref() == Some("found you")
    });
    // The unpaired device advertised on the same network but was never dialled
    // and never connected to anybody.
    std::thread::sleep(Duration::from_millis(500));
    let sa = a.network_status().unwrap().unwrap();
    assert!(!sa.known_peers.contains(stranger.peer_id()));
    assert!(!sa.connected_peers.contains(stranger.peer_id()));
    let ss = stranger.network_status().unwrap().unwrap();
    assert!(ss.connected_peers.is_empty(), "{ss:?}");
    assert!(ss.known_peers.is_empty(), "{ss:?}");
    assert!(text(&stranger, "lan", "x").is_none());
    for e in [&a, &b, &stranger] {
        e.stop_network().unwrap();
    }
}

fn trusts(e: &TacitEngine, other: &TacitEngine) -> bool {
    e.trusted_devices().unwrap().contains(other.peer_id())
}

fn connected(e: &TacitEngine, other: &TacitEngine) -> bool {
    e.network_status()
        .unwrap()
        .unwrap()
        .connected_peers
        .contains(other.peer_id())
}

/// Revocation sync: A revokes X; the signed record travels A -> B -> C (C has no
/// connection to A), C disconnects X and stops accepting its edits, and D, offline
/// at the time, learns it when it later connects to C.
#[test]
fn signed_revocation_propagates_across_hops_and_to_late_devices() {
    let devs: Vec<TacitEngine> = (0..5).map(|_| mem_engine()).collect();
    for i in 0..devs.len() {
        for j in (i + 1)..devs.len() {
            pair(&devs[i], &devs[j]);
        }
    }
    let (a, b, c, x, d) = (&devs[0], &devs[1], &devs[2], &devs[3], &devs[4]);
    start(a);
    let addr_b = start(b);
    let addr_c = start(c);
    let addr_x = start(x);
    a.connect_peer(b.peer_id(), addr_b).unwrap();
    b.connect_peer(c.peer_id(), addr_c).unwrap();
    c.connect_peer(x.peer_id(), addr_x).unwrap();
    wait_connected(a, b);
    wait_connected(b, c);
    wait_connected(c, x);
    assert!(!connected(a, c));

    // Shared document so that X's later edit would normally reach C.
    x.create_document("r".into(), "note".into()).unwrap();
    wait_until("C has X's document", || c.open_document("r".into()).is_ok());

    a.revoke_device(x.peer_id()).unwrap();
    assert!(!trusts(a, x));
    wait_until("B revokes X", || !trusts(b, x));
    wait_until("C revokes X (two hops from A)", || !trusts(c, x));
    wait_until("C disconnects X", || !connected(c, x));
    assert!(trusts(c, a) && trusts(c, b) && trusts(b, a));

    x.create_block("r".into(), "late".into(), "text".into())
        .unwrap();
    x.apply_user_edit("r".into(), "late".into(), b"from x".to_vec())
        .unwrap();
    std::thread::sleep(Duration::from_secs(2));
    assert!(
        text(c, "r", "late").is_none(),
        "revoked device's edits must not arrive"
    );
    assert!(!connected(c, x), "revoked device must not reconnect");

    // D was offline; it learns the revocation from C's re-announcement.
    assert!(trusts(d, x));
    start(d);
    d.connect_peer(c.peer_id(), addr_c).unwrap();
    wait_connected(c, d);
    wait_until("late device D revokes X", || !trusts(d, x));
    assert!(trusts(d, a) && trusts(d, c));

    // Forward exclusion: A rotated the group key; every remaining device (including
    // the late one) converged on it, X never received it.
    wait_until("group key reaches every remaining device", || {
        [b, c, d].iter().all(|e| {
            e.group_key_epoch().unwrap() == 1
                && e.relay_admission_secret().unwrap() == a.relay_admission_secret().unwrap()
        })
    });
    assert_eq!(a.group_key_epoch().unwrap(), 1);
    assert_eq!(x.group_key_epoch().unwrap(), 0);
    assert!(x.relay_admission_secret().unwrap().is_none());

    for e in &devs {
        e.stop_network().unwrap();
    }
}

/// Mutual revocation: A revokes B while B revokes A. C, connected to both, ends up
/// trusting neither (each record arrives from a peer the other record revoked).
#[test]
fn mutual_revocation_revokes_both_on_third_devices() {
    let a = mem_engine();
    let b = mem_engine();
    let c = mem_engine();
    pair(&a, &b);
    pair(&a, &c);
    pair(&b, &c);
    let addr_a = start(&a);
    let addr_b = start(&b);
    start(&c);
    c.connect_peer(a.peer_id(), addr_a).unwrap();
    c.connect_peer(b.peer_id(), addr_b).unwrap();
    wait_connected(&a, &c);
    wait_connected(&b, &c);
    std::thread::scope(|s| {
        s.spawn(|| a.revoke_device(b.peer_id()).unwrap());
        s.spawn(|| b.revoke_device(a.peer_id()).unwrap());
    });
    wait_until("C revokes both A and B", || {
        !trusts(&c, &a) && !trusts(&c, &b)
    });
    wait_until("C disconnects both", || {
        !connected(&c, &a) && !connected(&c, &b)
    });
    // A and B each still trust C (nobody revoked C).
    assert!(trusts(&a, &c) && trusts(&b, &c));
    for e in [&a, &b, &c] {
        e.stop_network().unwrap();
    }
}

/// Re-pairing a revoked device restores it: the old record is void on the device
/// that re-paired, even though it keeps being gossiped.
#[test]
fn re_pairing_after_revocation_restores_sync() {
    let a = mem_engine();
    let b = mem_engine();
    let x = mem_engine();
    pair(&a, &b);
    pair(&a, &x);
    pair(&b, &x);
    start(&a);
    let addr_b = start(&b);
    let addr_x = start(&x);
    a.connect_peer(b.peer_id(), addr_b).unwrap();
    wait_connected(&a, &b);
    a.revoke_device(x.peer_id()).unwrap();
    wait_until("B revokes X", || !trusts(&b, &x));
    std::thread::sleep(Duration::from_millis(20));
    // The user re-pairs X with B.
    b.add_trusted_device(&pubkey(&x)).unwrap();
    assert!(trusts(&b, &x));
    b.connect_peer(x.peer_id(), addr_x).unwrap();
    wait_connected(&b, &x);
    // A re-announces its (older) record to B on every connection: still void.
    b.stop_network().unwrap();
    let addr_b = start(&b);
    a.connect_peer(b.peer_id(), addr_b).unwrap();
    b.connect_peer(x.peer_id(), addr_x).unwrap();
    wait_connected(&a, &b);
    std::thread::sleep(Duration::from_secs(1));
    assert!(trusts(&b, &x));
    assert!(!trusts(&a, &x));
    x.create_document("back".into(), "note".into()).unwrap();
    wait_until("B syncs with re-paired X", || {
        b.open_document("back".into()).is_ok()
    });
    for e in [&a, &b, &x] {
        e.stop_network().unwrap();
    }
}
