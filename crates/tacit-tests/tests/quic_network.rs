//! 真实网络 QUIC 集成测试（localhost + 真实端口，经设备认证的 0.2 传输 API）。
//!
//! - 连接建立与数据/控制帧双向传输
//! - 网络变化后连接关闭、显式重连恢复
//! - 连接状态查询（取代 0.1 的 health_check/health_probe）
//! - 多帧全部送达（注意：每帧独立 QUIC 流，**不保证帧间顺序**；CRDT 导入与顺序无关）

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tacit_core::{DataFrame, DataFrameKind, DocId, NetworkType, PeerId, Priority, SessionId};
use tacit_crypto::DeviceIdentity;
use tacit_transport::{ControlMsg, PathPreference, SyncTransport, TransportEvent};
use tacit_transport_quic::{InboundEvent, PeerAuthorizer, QuicTransport, QuicTransportConfig};
use tokio::sync::mpsc;

#[derive(Default, Clone)]
struct Allow(Arc<Mutex<HashMap<[u8; 32], PeerId>>>);
impl PeerAuthorizer for Allow {
    fn authorize(&self, k: &[u8; 32]) -> Option<PeerId> {
        self.0.lock().get(k).cloned()
    }
}

struct Side {
    t: QuicTransport,
    rx: mpsc::Receiver<InboundEvent>,
    peer: PeerId,
}

/// 创建一对互相配对的传输，client 已连接到 server。
async fn make_pair() -> (Side, Side) {
    let sid = Arc::new(DeviceIdentity::generate().unwrap());
    let cid = Arc::new(DeviceIdentity::generate().unwrap());
    let allow_s = Allow::default();
    let allow_c = Allow::default();
    allow_s.0.lock().insert(cid.public_key(), cid.peer_id());
    allow_c.0.lock().insert(sid.public_key(), sid.peer_id());
    let cfg = QuicTransportConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        group_id: "it".into(),
        ..Default::default()
    };
    let (st, srx) = QuicTransport::bind(cfg.clone(), sid.clone(), Arc::new(allow_s))
        .await
        .unwrap();
    let (ct, crx) = QuicTransport::bind(cfg, cid.clone(), Arc::new(allow_c))
        .await
        .unwrap();
    ct.connect(&sid.peer_id(), st.local_addr().unwrap())
        .await
        .unwrap();
    let mut server = Side {
        t: st,
        rx: srx,
        peer: cid.peer_id(),
    };
    let mut client = Side {
        t: ct,
        rx: crx,
        peer: sid.peer_id(),
    };
    assert!(matches!(
        recv(&mut server).await,
        TransportEvent::PeerOnline { .. }
    ));
    assert!(matches!(
        recv(&mut client).await,
        TransportEvent::PeerOnline { .. }
    ));
    (server, client)
}

async fn recv(side: &mut Side) -> TransportEvent {
    tokio::time::timeout(Duration::from_secs(5), side.rx.recv())
        .await
        .expect("等待事件超时")
        .expect("事件通道关闭")
        .event
}

fn data(seq: u32, payload: Vec<u8>) -> DataFrame {
    DataFrame {
        doc_id: DocId::new("doc1"),
        actor_id: PeerId::new("client"),
        seq,
        kind: DataFrameKind::Delta,
        payload: payload.into(),
        session_id: SessionId::new(u64::from(seq)),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_quic_send_data_and_receive() {
    let (mut server, client) = make_pair().await;
    client
        .t
        .send_data(
            &client.peer,
            data(1, b"hello real quic".to_vec()),
            Priority::High,
            PathPreference::Any,
        )
        .await
        .unwrap();
    match recv(&mut server).await {
        TransportEvent::Data { peer_id, frame } => {
            assert_eq!(peer_id, server.peer);
            assert_eq!(frame.doc_id, DocId::new("doc1"));
            assert_eq!(&frame.payload[..], b"hello real quic");
            assert_eq!(frame.seq, 1);
        }
        other => panic!("意外事件 {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_quic_send_control_and_receive() {
    let (mut server, client) = make_pair().await;
    let msg = ControlMsg::SyncIntent {
        peer_id: server.peer.clone(),
        doc_id: DocId::new("doc1"),
    };
    client
        .t
        .send_control(&client.peer, msg.clone(), Priority::High)
        .await
        .unwrap();
    match recv(&mut server).await {
        TransportEvent::Control { msg: got, .. } => assert_eq!(got, msg),
        other => panic!("意外事件 {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_quic_network_change_then_reconnect() {
    let (mut server, mut client) = make_pair().await;
    // 网络切换：关闭全部连接，双方都会上报下线
    client
        .t
        .notify_network_changed(true, NetworkType::Wan)
        .await
        .unwrap();
    assert!(matches!(
        recv(&mut client).await,
        TransportEvent::PeerOffline { .. }
    ));
    assert!(matches!(
        recv(&mut server).await,
        TransportEvent::PeerOffline { .. }
    ));
    // 地址被保留，显式重连即可恢复（SyncNode 会自动做这件事，带退避）
    client.t.reconnect_peer(&client.peer).await.unwrap();
    assert!(matches!(
        recv(&mut client).await,
        TransportEvent::PeerOnline { .. }
    ));
    assert!(matches!(
        recv(&mut server).await,
        TransportEvent::PeerOnline { .. }
    ));
    client
        .t
        .send_data(
            &client.peer,
            data(9, b"after resume".to_vec()),
            Priority::High,
            PathPreference::Any,
        )
        .await
        .unwrap();
    assert!(matches!(
        recv(&mut server).await,
        TransportEvent::Data { .. }
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_quic_connection_state_tracking() {
    let (mut server, client) = make_pair().await;
    assert!(client.t.is_connected(&client.peer));
    assert_eq!(client.t.connected_peers(), vec![client.peer.clone()]);
    client.t.close_peer(&client.peer);
    assert!(matches!(
        recv(&mut server).await,
        TransportEvent::PeerOffline { .. }
    ));
    assert!(!client.t.is_connected(&client.peer));
    // 关闭后发送立即失败（不会隐式阻塞重连）
    assert!(client
        .t
        .send_data(
            &client.peer,
            data(1, vec![1]),
            Priority::Low,
            PathPreference::Any
        )
        .await
        .is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_quic_multiple_frames_all_delivered() {
    let (mut server, client) = make_pair().await;
    for i in 0..20u8 {
        client
            .t
            .send_data(
                &client.peer,
                data(u32::from(i), vec![i; 10]),
                Priority::High,
                PathPreference::Any,
            )
            .await
            .unwrap();
    }
    let mut got = BTreeSet::new();
    while got.len() < 20 {
        if let TransportEvent::Data { frame, .. } = recv(&mut server).await {
            assert_eq!(frame.payload.len(), 10);
            got.insert(frame.payload[0]);
        }
    }
    assert_eq!(got, (0..20u8).collect::<BTreeSet<_>>());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_quic_large_frame_roundtrip() {
    let (mut server, client) = make_pair().await;
    let big: Vec<u8> = (0..(4 * 1024 * 1024u32)).map(|i| (i % 251) as u8).collect();
    client
        .t
        .send_data(
            &client.peer,
            data(1, big.clone()),
            Priority::Low,
            PathPreference::Any,
        )
        .await
        .unwrap();
    match recv(&mut server).await {
        TransportEvent::Data { frame, .. } => assert_eq!(frame.payload.to_vec(), big),
        other => panic!("意外事件 {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_quic_oversized_frame_is_rejected_by_sender() {
    let (_server, client) = make_pair().await;
    let too_big = vec![0u8; tacit_transport::MAX_FRAME_SIZE + 1];
    assert!(client
        .t
        .send_data(
            &client.peer,
            data(1, too_big),
            Priority::Low,
            PathPreference::Any
        )
        .await
        .is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_quic_local_addr_bound() {
    let id = Arc::new(DeviceIdentity::generate().unwrap());
    let cfg = QuicTransportConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        ..Default::default()
    };
    let (t, _rx) = QuicTransport::bind(cfg, id, Arc::new(Allow::default()))
        .await
        .unwrap();
    let addr = t.local_addr().unwrap();
    assert_eq!(addr.ip().to_string(), "127.0.0.1");
    assert!(addr.port() > 0, "OS 应分配非零端口");
    t.shutdown(Duration::from_millis(200)).await;
}
