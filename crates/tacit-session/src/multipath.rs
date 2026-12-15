//! 多路径传输：QUIC 直连优先，relay 回退。
//!
//! [`MultiPathTransport`] 把经设备认证的 QUIC 直连与经 relay 的端到端加密通道合成
//! 一个 [`SyncTransport`]：
//!
//! - 发送：与 peer 有活跃 QUIC 连接时走直连；否则（或直连发送失败）走 relay。
//! - 在线状态：[`PathTracker`] 按 peer 聚合各路径的上下线，只有**第一条**路径
//!   上线时向引擎报告 `PeerOnline`，**最后一条**路径下线时才报告 `PeerOffline`，
//!   因此路径切换（例如 Wi-Fi → 蜂窝时直连断开、relay 仍在）对引擎透明。

use std::collections::HashMap;

use async_trait::async_trait;
use parking_lot::Mutex;
use tacit_core::{CoreError, CoreResult, DataFrame, NetworkType, PeerId, Priority};
use tacit_transport::{ControlMsg, PathPreference, SyncTransport, TransportEvent};
use tacit_transport_quic::QuicTransport;
use tacit_transport_relay::RelayTransport;
use tracing::debug;

/// 路径类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PathKind {
    /// QUIC 直连。
    Direct,
    /// 经 relay。
    Relay,
}

/// 按 peer 聚合各路径的在线状态。
#[derive(Debug, Default)]
pub struct PathTracker {
    paths: Mutex<HashMap<PeerId, (bool, bool)>>,
}

impl PathTracker {
    /// 处理某条路径上的事件，返回应交给引擎的事件（上下线事件可能被吸收）。
    pub fn on_event(&self, path: PathKind, ev: TransportEvent) -> Option<TransportEvent> {
        match &ev {
            TransportEvent::PeerOnline { peer_id } => {
                let mut g = self.paths.lock();
                let e = g.entry(peer_id.clone()).or_insert((false, false));
                let was_online = e.0 || e.1;
                match path {
                    PathKind::Direct => e.0 = true,
                    PathKind::Relay => e.1 = true,
                }
                (!was_online).then_some(ev)
            }
            TransportEvent::PeerOffline { peer_id } => {
                let mut g = self.paths.lock();
                let e = g.get_mut(peer_id)?;
                let was_online = e.0 || e.1;
                match path {
                    PathKind::Direct => e.0 = false,
                    PathKind::Relay => e.1 = false,
                }
                let now_online = e.0 || e.1;
                if !now_online {
                    g.remove(peer_id);
                }
                (was_online && !now_online).then_some(ev)
            }
            _ => Some(ev),
        }
    }

    /// 当前在线的 peer 及其路径。
    pub fn snapshot(&self) -> Vec<(PeerId, bool, bool)> {
        self.paths
            .lock()
            .iter()
            .map(|(p, (d, r))| (p.clone(), *d, *r))
            .collect()
    }
}

/// QUIC 直连 + 可选 relay 回退。
pub struct MultiPathTransport {
    quic: QuicTransport,
    relay: Option<RelayTransport>,
}

impl MultiPathTransport {
    /// 组合两条路径。
    pub fn new(quic: QuicTransport, relay: Option<RelayTransport>) -> Self {
        Self { quic, relay }
    }

    /// QUIC 路径。
    pub fn quic(&self) -> &QuicTransport {
        &self.quic
    }

    /// relay 路径。
    pub fn relay(&self) -> Option<&RelayTransport> {
        self.relay.as_ref()
    }

    /// 与 peer 是否有任一可用路径。
    pub fn is_reachable(&self, peer: &PeerId) -> bool {
        self.quic.is_connected(peer)
            || self
                .relay
                .as_ref()
                .is_some_and(|r| r.is_peer_reachable(peer))
    }

    fn relay_or(&self, err: CoreError) -> CoreResult<&RelayTransport> {
        self.relay.as_ref().ok_or(err)
    }
}

#[async_trait]
impl SyncTransport for MultiPathTransport {
    async fn send_data(
        &self,
        peer_id: &PeerId,
        frame: DataFrame,
        priority: Priority,
        path: PathPreference,
    ) -> CoreResult<()> {
        if self.quic.is_connected(peer_id) {
            match self
                .quic
                .send_data(peer_id, frame.clone(), priority, path)
                .await
            {
                Ok(()) => return Ok(()),
                Err(e) => {
                    debug!(peer = %peer_id, error = %e, "直连发送失败，尝试 relay");
                    return self
                        .relay_or(e)?
                        .send_data(peer_id, frame, priority, path)
                        .await;
                }
            }
        }
        let relay = self.relay_or(CoreError::Transport(format!("peer {peer_id} 未连接")))?;
        relay.send_data(peer_id, frame, priority, path).await
    }

    async fn send_control(
        &self,
        peer_id: &PeerId,
        msg: ControlMsg,
        priority: Priority,
    ) -> CoreResult<()> {
        if self.quic.is_connected(peer_id) {
            match self.quic.send_control(peer_id, msg.clone(), priority).await {
                Ok(()) => return Ok(()),
                Err(e) => {
                    debug!(peer = %peer_id, error = %e, "直连发送失败，尝试 relay");
                    return self.relay_or(e)?.send_control(peer_id, msg, priority).await;
                }
            }
        }
        let relay = self.relay_or(CoreError::Transport(format!("peer {peer_id} 未连接")))?;
        relay.send_control(peer_id, msg, priority).await
    }

    async fn reconnect_peer(&self, peer_id: &PeerId) -> CoreResult<()> {
        match self.quic.reconnect_peer(peer_id).await {
            Ok(()) => Ok(()),
            Err(e) => match &self.relay {
                Some(r) => r.reconnect_peer(peer_id).await,
                None => Err(e),
            },
        }
    }

    async fn notify_network_changed(&self, online: bool, net: NetworkType) -> CoreResult<()> {
        self.quic.notify_network_changed(online, net).await?;
        if let Some(r) = &self.relay {
            r.notify_network_changed(online, net).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on(p: &str) -> TransportEvent {
        TransportEvent::PeerOnline {
            peer_id: PeerId::new(p),
        }
    }
    fn off(p: &str) -> TransportEvent {
        TransportEvent::PeerOffline {
            peer_id: PeerId::new(p),
        }
    }

    #[test]
    fn aggregates_paths() {
        let t = PathTracker::default();
        assert!(t.on_event(PathKind::Direct, on("a")).is_some());
        assert!(
            t.on_event(PathKind::Relay, on("a")).is_none(),
            "第二条路径不重复上报"
        );
        assert!(
            t.on_event(PathKind::Direct, off("a")).is_none(),
            "仍有 relay 路径"
        );
        assert!(
            t.on_event(PathKind::Relay, off("a")).is_some(),
            "最后一条路径下线"
        );
        assert!(
            t.on_event(PathKind::Relay, off("a")).is_none(),
            "重复下线被吸收"
        );
        assert!(t.on_event(PathKind::Relay, on("a")).is_some());
        assert!(t.on_event(PathKind::Relay, on("a")).is_none());
        assert!(t
            .on_event(
                PathKind::Direct,
                TransportEvent::NetworkChanged { online: true }
            )
            .is_some());
    }
}
