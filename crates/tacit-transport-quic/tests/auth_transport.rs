//! QuicTransport 真实 socket 测试：设备双向认证、正/负路径、去重、关闭。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use tacit_core::{DataFrame, DataFrameKind, DocId, PeerId, Priority, SessionId};
use tacit_crypto::DeviceIdentity;
use tacit_transport::{ControlMsg, PathPreference, SyncTransport, TransportEvent};
use tacit_transport_quic::{InboundEvent, PeerAuthorizer, QuicTransport, QuicTransportConfig};
use tokio::sync::mpsc;
use tokio::time::timeout;

/// 可在测试中动态修改的“已配对设备表”。
#[derive(Default, Clone)]
struct Allowlist(Arc<Mutex<HashMap<[u8; 32], PeerId>>>);

impl Allowlist {
    fn allow(&self, id: &DeviceIdentity) {
        self.0.lock().insert(id.public_key(), id.peer_id());
    }
    fn revoke(&self, id: &DeviceIdentity) {
        self.0.lock().remove(&id.public_key());
    }
}

impl PeerAuthorizer for Allowlist {
    fn authorize(&self, k: &[u8; 32]) -> Option<PeerId> {
        self.0.lock().get(k).cloned()
    }
}

struct Node {
    id: Arc<DeviceIdentity>,
    allow: Allowlist,
    t: QuicTransport,
    rx: mpsc::Receiver<InboundEvent>,
}

fn cfg(group: &str) -> QuicTransportConfig {
    QuicTransportConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        group_id: group.into(),
        connect_timeout_secs: 3,
        auth_timeout_secs: 3,
        ..Default::default()
    }
}

async fn node(group: &str) -> Node {
    let id = Arc::new(DeviceIdentity::generate().unwrap());
    let allow = Allowlist::default();
    let (t, rx) = QuicTransport::bind(cfg(group), id.clone(), Arc::new(allow.clone()))
        .await
        .unwrap();
    Node { id, allow, t, rx }
}

fn addr(n: &Node) -> SocketAddr {
    n.t.local_addr().unwrap()
}

async fn next_event(rx: &mut mpsc::Receiver<InboundEvent>) -> TransportEvent {
    timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("等待事件超时")
        .expect("事件通道关闭")
        .event
}

async fn expect_no_event(rx: &mut mpsc::Receiver<InboundEvent>, d: Duration) {
    if let Ok(Some(ev)) = timeout(d, rx.recv()).await {
        panic!("不应收到事件: {:?}", ev.event);
    }
}

fn frame(doc: &str, payload: &'static [u8], claimed_actor: &str) -> DataFrame {
    DataFrame {
        doc_id: DocId::new(doc),
        actor_id: PeerId::new(claimed_actor),
        seq: 1,
        kind: DataFrameKind::Delta,
        payload: Bytes::from_static(payload),
        session_id: SessionId::new(0),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paired_devices_connect_and_exchange_frames_both_ways() {
    let mut a = node("g").await;
    let mut b = node("g").await;
    a.allow.allow(&b.id);
    b.allow.allow(&a.id);

    a.t.connect(&b.id.peer_id(), addr(&b)).await.unwrap();
    assert!(
        matches!(next_event(&mut a.rx).await, TransportEvent::PeerOnline { peer_id } if peer_id == b.id.peer_id())
    );
    assert!(
        matches!(next_event(&mut b.rx).await, TransportEvent::PeerOnline { peer_id } if peer_id == a.id.peer_id())
    );

    // A -> B 数据帧：actor_id 自述为伪造值，接收端必须替换为认证出的 PeerId。
    a.t.send_data(
        &b.id.peer_id(),
        frame("doc-1", b"hello", "999"),
        Priority::High,
        PathPreference::Any,
    )
    .await
    .unwrap();
    match next_event(&mut b.rx).await {
        TransportEvent::Data { peer_id, frame } => {
            assert_eq!(peer_id, a.id.peer_id());
            assert_eq!(frame.actor_id, a.id.peer_id(), "actor_id 必须来自认证身份");
            assert_eq!(
                frame.doc_id,
                DocId::new("doc-1"),
                "doc_id 必须原样还原（v2 帧）"
            );
            assert_eq!(&frame.payload[..], b"hello");
        }
        other => panic!("意外事件 {other:?}"),
    }

    // B -> A 控制消息走同一条连接（B 没有拨号）。
    let msg = ControlMsg::SyncIntent {
        peer_id: b.id.peer_id(),
        doc_id: DocId::new("doc-1"),
    };
    b.t.send_control(&a.id.peer_id(), msg.clone(), Priority::Medium)
        .await
        .unwrap();
    match next_event(&mut a.rx).await {
        TransportEvent::Control { peer_id, msg: got } => {
            assert_eq!(peer_id, b.id.peer_id());
            assert_eq!(got, msg);
        }
        other => panic!("意外事件 {other:?}"),
    }

    a.t.shutdown(Duration::from_secs(1)).await;
    assert!(
        matches!(next_event(&mut b.rx).await, TransportEvent::PeerOffline { peer_id } if peer_id == a.id.peer_id())
    );
    b.t.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unpaired_device_is_rejected_by_listener() {
    let mut server = node("g").await;
    let client = node("g").await;
    // 客户端信任服务端，但服务端没有配对客户端。
    client.allow.allow(&server.id);

    let err = client
        .t
        .connect(&server.id.peer_id(), addr(&server))
        .await
        .expect_err("未配对设备必须被拒绝");
    let _ = err;
    assert!(!client.t.is_connected(&server.id.peer_id()));
    expect_no_event(&mut server.rx, Duration::from_millis(500)).await;
    assert!(server.t.connected_peers().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dialer_rejects_unpaired_listener() {
    let server = node("g").await;
    let mut client = node("g").await;
    // 服务端信任客户端，但客户端没有配对服务端。
    server.allow.allow(&client.id);
    assert!(client.t.connect_addr(addr(&server)).await.is_err());
    expect_no_event(&mut client.rx, Duration::from_millis(300)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_key_at_expected_address_is_rejected() {
    // C 冒充 B：C 是 A 的已配对设备，但 A 期望在该地址上见到的是 B。
    let a = node("g").await;
    let b = node("g").await;
    let c = node("g").await;
    a.allow.allow(&b.id);
    a.allow.allow(&c.id);
    c.allow.allow(&a.id);
    let err =
        a.t.connect(&b.id.peer_id(), addr(&c))
            .await
            .expect_err("身份与期望不符必须失败");
    assert!(err.to_string().contains("不是期望的"), "{err}");
    assert!(!a.t.is_connected(&b.id.peer_id()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn different_group_cannot_authenticate() {
    let a = node("group-A").await;
    let mut b = node("group-B").await;
    a.allow.allow(&b.id);
    b.allow.allow(&a.id);
    assert!(a.t.connect(&b.id.peer_id(), addr(&b)).await.is_err());
    expect_no_event(&mut b.rx, Duration::from_millis(300)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoked_device_cannot_reconnect() {
    let mut a = node("g").await;
    let b = node("g").await;
    a.allow.allow(&b.id);
    b.allow.allow(&a.id);
    b.t.connect(&a.id.peer_id(), addr(&a)).await.unwrap();
    assert!(matches!(
        next_event(&mut a.rx).await,
        TransportEvent::PeerOnline { .. }
    ));
    a.allow.revoke(&b.id);
    a.t.close_peer(&b.id.peer_id());
    assert!(matches!(
        next_event(&mut a.rx).await,
        TransportEvent::PeerOffline { .. }
    ));
    // 等 B 侧感知断开后重拨
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(b.t.connect(&a.id.peer_id(), addr(&a)).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sending_to_unconnected_peer_fails_fast() {
    let a = node("g").await;
    let started = std::time::Instant::now();
    let res =
        a.t.send_data(
            &PeerId::new("42"),
            frame("d", b"x", "1"),
            Priority::High,
            PathPreference::Any,
        )
        .await;
    assert!(res.is_err());
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "发送路径不能隐式拨号阻塞"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn simultaneous_dial_converges_to_one_connection() {
    let mut a = node("g").await;
    let mut b = node("g").await;
    a.allow.allow(&b.id);
    b.allow.allow(&a.id);
    let (pa, pb) = (a.id.peer_id(), b.id.peer_id());
    let (aa, ab) = (addr(&a), addr(&b));
    let (ra, rb) = tokio::join!(a.t.connect(&pb, ab), b.t.connect(&pa, aa));
    // 两个方向至少一个成功；最终两端都认为对方在线，且只上报一次 PeerOnline。
    assert!(ra.is_ok() || rb.is_ok());
    assert!(matches!(
        next_event(&mut a.rx).await,
        TransportEvent::PeerOnline { .. }
    ));
    assert!(matches!(
        next_event(&mut b.rx).await,
        TransportEvent::PeerOnline { .. }
    ));
    // 等待重复连接的宽限期结束
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(a.t.is_connected(&b.id.peer_id()));
    assert!(b.t.is_connected(&a.id.peer_id()));
    // 收敛后的连接仍可双向收发
    a.t.send_data(
        &b.id.peer_id(),
        frame("d", b"after", "x"),
        Priority::High,
        PathPreference::Any,
    )
    .await
    .unwrap();
    loop {
        match next_event(&mut b.rx).await {
            TransportEvent::Data { frame, .. } => {
                assert_eq!(&frame.payload[..], b"after");
                break;
            }
            TransportEvent::PeerOffline { .. } => panic!("去重不应导致对端下线"),
            _ => {}
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connecting_to_self_is_rejected() {
    let a = node("g").await;
    a.allow.allow(&a.id);
    assert!(a.t.connect_addr(addr(&a)).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_config_is_rejected() {
    let id = Arc::new(DeviceIdentity::generate().unwrap());
    let bad = QuicTransportConfig {
        keep_alive_interval_secs: 60,
        idle_timeout_secs: 30,
        ..cfg("g")
    };
    assert!(
        QuicTransport::bind(bad, id.clone(), Arc::new(Allowlist::default()))
            .await
            .is_err()
    );
    let bad = QuicTransportConfig {
        group_id: String::new(),
        ..cfg("g")
    };
    assert!(QuicTransport::bind(bad, id, Arc::new(Allowlist::default()))
        .await
        .is_err());
}
