//! Relay 压力测试（真实 QUIC socket）。
//!
//! - 多个客户端并发注册到同一 relay；
//! - 每个客户端向环上的下一个客户端并发发送多帧（经 E2E 加密）；
//! - 验证：全部送达、发送方身份正确（不串话）、服务端在线计数正确；
//! - 同一设备反复重连不会泄漏在线计数。

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use tacit_core::{DataFrame, DataFrameKind, DocId, PeerId, Priority};
use tacit_crypto::{DeviceIdentity, PeerPubkey};
use tacit_transport::{PathPreference, SyncTransport, TransportEvent};
use tacit_transport_quic::PeerAuthorizer;
use tacit_transport_relay::{RelayClientConfig, RelayServer, RelayServerConfig, RelayTransport};

const SECRET: &[u8] = b"stress-relay-secret-0123456789";

struct Allow(Vec<[u8; 32]>);
impl PeerAuthorizer for Allow {
    fn authorize(&self, k: &[u8; 32]) -> Option<PeerId> {
        self.0.contains(k).then(|| PeerPubkey(*k).to_peer_id())
    }
}

async fn relay() -> Arc<RelayServer> {
    let cfg = RelayServerConfig::new("127.0.0.1:0".parse().unwrap(), SECRET.to_vec());
    let s = Arc::new(RelayServer::bind_ephemeral(cfg).unwrap());
    let r = s.clone();
    tokio::spawn(async move { r.run().await });
    s
}

fn frame(actor: &PeerId, i: u32) -> DataFrame {
    DataFrame {
        doc_id: DocId::new("stress"),
        actor_id: actor.clone(),
        seq: i,
        kind: DataFrameKind::Delta,
        payload: i.to_be_bytes().to_vec().into(),
        session_id: tacit_core::SessionId(0),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ring_of_clients_no_loss_no_crosstalk() {
    const N: usize = 8;
    const MSGS: u32 = 40;
    let server = relay().await;
    let addr = server.local_addr().unwrap();
    let ids: Vec<Arc<DeviceIdentity>> = (0..N)
        .map(|_| Arc::new(DeviceIdentity::generate().unwrap()))
        .collect();
    let all_keys: Vec<[u8; 32]> = ids.iter().map(|i| i.public_key()).collect();
    let mut clients = Vec::new();
    for id in &ids {
        let cfg = RelayClientConfig::new(addr, server.certificate(), SECRET.to_vec(), "g");
        clients.push(
            RelayTransport::start(cfg, id.clone(), Arc::new(Allow(all_keys.clone()))).unwrap(),
        );
    }
    for (c, _) in &clients {
        c.wait_relay_connected(Duration::from_secs(20))
            .await
            .unwrap();
    }
    assert_eq!(server.online_count(), N);

    let mut sends = Vec::new();
    for i in 0..N {
        let t = clients[i].0.clone();
        let me = ids[i].peer_id();
        let to = ids[(i + 1) % N].peer_id();
        sends.push(tokio::spawn(async move {
            for m in 0..MSGS {
                t.send_data(&to, frame(&me, m), Priority::Medium, PathPreference::Any)
                    .await
                    .unwrap();
            }
        }));
    }
    for s in sends {
        s.await.unwrap();
    }
    for (i, (_, rx)) in clients.iter_mut().enumerate() {
        let expected_from = ids[(i + N - 1) % N].peer_id();
        let mut got: HashMap<PeerId, u32> = HashMap::new();
        while got.values().sum::<u32>() < MSGS {
            let ev = tokio::time::timeout(Duration::from_secs(20), rx.recv())
                .await
                .expect("接收超时")
                .unwrap();
            if let TransportEvent::Data { peer_id, frame } = ev {
                assert_eq!(peer_id, expected_from, "不得串话");
                assert_eq!(frame.actor_id, expected_from);
                *got.entry(peer_id).or_default() += 1;
            }
        }
    }
    server.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_reconnect_same_device_does_not_leak() {
    let server = relay().await;
    let addr = server.local_addr().unwrap();
    let id = Arc::new(DeviceIdentity::generate().unwrap());
    for _ in 0..5 {
        let cfg = RelayClientConfig::new(addr, server.certificate(), SECRET.to_vec(), "g");
        let (t, _rx) = RelayTransport::start(cfg, id.clone(), Arc::new(Allow(vec![]))).unwrap();
        t.wait_relay_connected(Duration::from_secs(10))
            .await
            .unwrap();
        assert_eq!(server.online_count(), 1);
        t.shutdown().await;
    }
    // 最后一次断开后在线数归零。
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while server.online_count() != 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(server.online_count(), 0);
    server.close();
}
