//! Multipath: N transports to the same paired devices, presented to the engine
//! as one [`SyncTransport`].
//!
//! Paths, in order of preference ([`PathKind`]'s `Ord`):
//!
//! 1. [`PathKind::Direct`]: device-authenticated QUIC (LAN or WAN);
//! 2. [`PathKind::Ble`]: Bluetooth LE GATT link (no infrastructure, free, local);
//! 3. [`PathKind::Relay`]: end-to-end encrypted session through a relay;
//! 4. [`PathKind::Sms`]: SMS, the **last resort**: used only while no other path
//!    reaches the peer (it costs money and is slow), never as a failover after a
//!    send error on a better path that is still up.
//!
//! - **Sending** walks the paths in order (a matching [`PathPreference`] moves its
//!   path to the front) and uses the first one that reaches the peer; when a send
//!   fails, the next reachable path is tried.
//! - **Presence**: [`PathTracker`] aggregates per-path online/offline events per
//!   peer. The engine sees `PeerOnline` when the *first* path comes up and
//!   `PeerOffline` when the *last* one goes down, so path changes (Wi-Fi lost
//!   while BLE stays up, a relay reconnect) are invisible to it.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use parking_lot::Mutex;
use tacit_core::{CoreError, CoreResult, DataFrame, NetworkType, PeerId, Priority};
use tacit_transport::{ControlMsg, PathPreference, SyncTransport, TransportEvent};
use tacit_transport_ble::BleTransport;
use tacit_transport_quic::QuicTransport;
use tacit_transport_relay::RelayTransport;
use tracing::debug;

/// A transport path. The order of the variants is the order of preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PathKind {
    /// Device-authenticated QUIC.
    Direct,
    /// Bluetooth LE.
    Ble,
    /// End-to-end encrypted session through a relay.
    Relay,
    /// SMS (last resort).
    Sms,
}

impl PathKind {
    /// Every path, in order of preference.
    pub const ALL: [PathKind; 4] = [Self::Direct, Self::Ble, Self::Relay, Self::Sms];

    fn bit(self) -> u8 {
        1 << (self as u8)
    }

    /// Short name for logs and status.
    pub fn name(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Ble => "ble",
            Self::Relay => "relay",
            Self::Sms => "sms",
        }
    }

    fn from_preference(p: PathPreference) -> Option<Self> {
        match p {
            PathPreference::Any => None,
            PathPreference::Ble => Some(Self::Ble),
            PathPreference::LanQuic | PathPreference::WanQuic => Some(Self::Direct),
            PathPreference::Relay => Some(Self::Relay),
        }
    }
}

/// What the multipath layer needs from one path besides sending.
#[async_trait]
pub trait PathTransport: SyncTransport {
    /// Which path this is.
    fn kind(&self) -> PathKind;
    /// Whether the peer can be reached on this path now.
    fn is_reachable(&self, peer: &PeerId) -> bool;
    /// Every peer reachable on this path now.
    fn reachable_peers(&self) -> Vec<PeerId>;
    /// Tear down whatever this path holds for `peer` (revocation, user request).
    fn close_peer(&self, peer: &PeerId);
    /// Replace the keys of every session on this path (after a revocation).
    /// Returns the number of sessions affected.
    fn rekey_all(&self) -> usize;
    /// Close gracefully within `grace`.
    async fn shutdown(&self, grace: Duration);
}

#[async_trait]
impl PathTransport for QuicTransport {
    fn kind(&self) -> PathKind {
        PathKind::Direct
    }
    fn is_reachable(&self, peer: &PeerId) -> bool {
        self.is_connected(peer)
    }
    fn reachable_peers(&self) -> Vec<PeerId> {
        self.connected_peers()
    }
    fn close_peer(&self, peer: &PeerId) {
        QuicTransport::close_peer(self, peer);
    }
    fn rekey_all(&self) -> usize {
        QuicTransport::rekey_all(self)
    }
    async fn shutdown(&self, grace: Duration) {
        QuicTransport::shutdown(self, grace).await;
    }
}

#[async_trait]
impl PathTransport for RelayTransport {
    fn kind(&self) -> PathKind {
        PathKind::Relay
    }
    fn is_reachable(&self, peer: &PeerId) -> bool {
        self.is_peer_reachable(peer)
    }
    fn reachable_peers(&self) -> Vec<PeerId> {
        RelayTransport::reachable_peers(self)
    }
    fn close_peer(&self, peer: &PeerId) {
        RelayTransport::close_peer(self, peer);
    }
    fn rekey_all(&self) -> usize {
        let n = RelayTransport::reachable_peers(self).len();
        self.rekey_sessions();
        n
    }
    async fn shutdown(&self, _grace: Duration) {
        RelayTransport::shutdown(self).await;
    }
}

#[async_trait]
impl PathTransport for BleTransport {
    fn kind(&self) -> PathKind {
        PathKind::Ble
    }
    fn is_reachable(&self, peer: &PeerId) -> bool {
        self.is_connected(peer)
    }
    fn reachable_peers(&self) -> Vec<PeerId> {
        self.connected_peers()
    }
    fn close_peer(&self, peer: &PeerId) {
        BleTransport::close_peer(self, peer);
    }
    fn rekey_all(&self) -> usize {
        BleTransport::rekey_all(self)
    }
    async fn shutdown(&self, _grace: Duration) {
        BleTransport::shutdown(self).await;
    }
}

#[cfg(feature = "sms")]
#[async_trait]
impl PathTransport for tacit_transport_sms::SmsTransport {
    fn kind(&self) -> PathKind {
        PathKind::Sms
    }
    fn is_reachable(&self, peer: &PeerId) -> bool {
        self.is_online(peer)
    }
    fn reachable_peers(&self) -> Vec<PeerId> {
        self.online_peers()
    }
    fn close_peer(&self, peer: &PeerId) {
        self.forget_session(peer);
    }
    fn rekey_all(&self) -> usize {
        self.rekey_all()
    }
    async fn shutdown(&self, _grace: Duration) {
        tacit_transport_sms::SmsTransport::shutdown(self).await;
    }
}

#[derive(Debug, Clone, Copy)]
struct PeerPaths {
    /// One bit per [`PathKind`] that is up.
    up: u8,
    /// When the peer was last reachable on a non-SMS path (or when tracking
    /// started, for a peer never seen).
    last_non_sms: Instant,
}

/// Aggregates per-path presence per peer.
#[derive(Debug, Default)]
pub struct PathTracker {
    paths: Mutex<HashMap<PeerId, PeerPaths>>,
}

impl PathTracker {
    /// Process an event of one path; returns the event to hand to the engine
    /// (presence events that do not change the aggregate are absorbed).
    pub fn on_event(&self, path: PathKind, ev: TransportEvent) -> Option<TransportEvent> {
        let now = Instant::now();
        match &ev {
            TransportEvent::PeerOnline { peer_id } => {
                let mut g = self.paths.lock();
                let e = g.entry(peer_id.clone()).or_insert(PeerPaths {
                    up: 0,
                    last_non_sms: now,
                });
                let was_online = e.up != 0;
                e.up |= path.bit();
                if path != PathKind::Sms {
                    e.last_non_sms = now;
                }
                (!was_online).then_some(ev)
            }
            TransportEvent::PeerOffline { peer_id } => {
                let mut g = self.paths.lock();
                let e = g.get_mut(peer_id)?;
                let was_online = e.up != 0;
                if e.up & !PathKind::Sms.bit() != 0 {
                    e.last_non_sms = now;
                }
                e.up &= !path.bit();
                let now_online = e.up != 0;
                (was_online && !now_online).then_some(ev)
            }
            _ => Some(ev),
        }
    }

    /// Paths up for `peer`, in order of preference.
    pub fn paths_of(&self, peer: &PeerId) -> Vec<PathKind> {
        let up = self.paths.lock().get(peer).map_or(0, |p| p.up);
        PathKind::ALL
            .into_iter()
            .filter(|k| up & k.bit() != 0)
            .collect()
    }

    /// Whether any path is up for `peer`.
    pub fn is_online(&self, peer: &PeerId) -> bool {
        self.paths.lock().get(peer).is_some_and(|p| p.up != 0)
    }

    /// How long `peer` has been without a non-SMS path (`None` while it has
    /// one). A peer never seen counts from `since`.
    pub fn non_sms_offline_for(
        &self,
        peer: &PeerId,
        since: Instant,
        now: Instant,
    ) -> Option<Duration> {
        match self.paths.lock().get(peer) {
            Some(p) if p.up & !PathKind::Sms.bit() != 0 => None,
            Some(p) => Some(now.saturating_duration_since(p.last_non_sms)),
            None => Some(now.saturating_duration_since(since)),
        }
    }

    /// Forget a peer entirely (revocation).
    pub fn forget(&self, peer: &PeerId) {
        self.paths.lock().remove(peer);
    }

    /// Online peers and the paths each is reachable on.
    pub fn snapshot(&self) -> Vec<(PeerId, Vec<PathKind>)> {
        let g = self.paths.lock();
        let mut v: Vec<(PeerId, Vec<PathKind>)> = g
            .iter()
            .filter(|(_, p)| p.up != 0)
            .map(|(peer, p)| {
                (
                    peer.clone(),
                    PathKind::ALL
                        .into_iter()
                        .filter(|k| p.up & k.bit() != 0)
                        .collect(),
                )
            })
            .collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    }
}

/// N paths as one [`SyncTransport`]. See the [module docs](self).
pub struct MultiPathTransport {
    paths: Vec<Arc<dyn PathTransport>>,
}

impl MultiPathTransport {
    /// Combine paths (at most one per kind; they are sorted by preference).
    pub fn new(mut paths: Vec<Arc<dyn PathTransport>>) -> CoreResult<Self> {
        paths.sort_by_key(|p| p.kind());
        if paths.windows(2).any(|w| w[0].kind() == w[1].kind()) {
            return Err(CoreError::Config("multipath: duplicate path kind".into()));
        }
        Ok(Self { paths })
    }

    /// The configured paths, in order of preference.
    pub fn paths(&self) -> &[Arc<dyn PathTransport>] {
        &self.paths
    }

    /// The path of the given kind, if configured.
    pub fn path(&self, kind: PathKind) -> Option<&Arc<dyn PathTransport>> {
        self.paths.iter().find(|p| p.kind() == kind)
    }

    /// Whether any path reaches `peer`.
    pub fn is_reachable(&self, peer: &PeerId) -> bool {
        self.paths.iter().any(|p| p.is_reachable(peer))
    }

    /// Paths that reach `peer` now, in the order sends should try them. SMS is
    /// included only when nothing else reaches the peer.
    pub fn route(&self, peer: &PeerId, pref: PathPreference) -> Vec<Arc<dyn PathTransport>> {
        let mut up: Vec<Arc<dyn PathTransport>> = self
            .paths
            .iter()
            .filter(|p| p.is_reachable(peer))
            .cloned()
            .collect();
        if up.iter().any(|p| p.kind() != PathKind::Sms) {
            up.retain(|p| p.kind() != PathKind::Sms);
        }
        if let Some(k) = PathKind::from_preference(pref) {
            if let Some(i) = up.iter().position(|p| p.kind() == k) {
                let p = up.remove(i);
                up.insert(0, p);
            }
        }
        up
    }

    /// Close every path's hold on `peer`.
    pub fn close_peer(&self, peer: &PeerId) {
        for p in &self.paths {
            p.close_peer(peer);
        }
    }

    /// Re-key every session on every path; returns `(kind, sessions)` per path.
    pub fn rekey_all(&self) -> Vec<(PathKind, usize)> {
        self.paths
            .iter()
            .map(|p| (p.kind(), p.rekey_all()))
            .collect()
    }

    /// Shut every path down, each within `grace`.
    pub async fn shutdown(&self, grace: Duration) {
        for p in &self.paths {
            p.shutdown(grace).await;
        }
    }

    fn unreachable(peer: &PeerId) -> CoreError {
        CoreError::Transport(format!("peer {peer} is not reachable on any path"))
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
        let mut last = None;
        for p in self.route(peer_id, path) {
            match p.send_data(peer_id, frame.clone(), priority, path).await {
                Ok(()) => return Ok(()),
                Err(e) => {
                    debug!(peer = %peer_id, path = p.kind().name(), error = %e, "send failed, trying the next path");
                    last = Some(e);
                }
            }
        }
        Err(last.unwrap_or_else(|| Self::unreachable(peer_id)))
    }

    async fn send_control(
        &self,
        peer_id: &PeerId,
        msg: ControlMsg,
        priority: Priority,
    ) -> CoreResult<()> {
        let mut last = None;
        for p in self.route(peer_id, PathPreference::Any) {
            match p.send_control(peer_id, msg.clone(), priority).await {
                Ok(()) => return Ok(()),
                Err(e) => {
                    debug!(peer = %peer_id, path = p.kind().name(), error = %e, "send failed, trying the next path");
                    last = Some(e);
                }
            }
        }
        Err(last.unwrap_or_else(|| Self::unreachable(peer_id)))
    }

    async fn reconnect_peer(&self, peer_id: &PeerId) -> CoreResult<()> {
        let mut last = None;
        let mut any = false;
        for p in self.paths.iter().filter(|p| p.kind() != PathKind::Sms) {
            match p.reconnect_peer(peer_id).await {
                Ok(()) => any = true,
                Err(e) => last = Some(e),
            }
        }
        match (any, last) {
            (true, _) | (false, None) => Ok(()),
            (false, Some(e)) => Err(e),
        }
    }

    async fn notify_network_changed(&self, online: bool, net: NetworkType) -> CoreResult<()> {
        let mut first_err = None;
        for p in &self.paths {
            if let Err(e) = p.notify_network_changed(online, net).await {
                first_err.get_or_insert(e);
            }
        }
        first_err.map_or(Ok(()), Err)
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
    fn aggregates_two_paths() {
        let t = PathTracker::default();
        assert!(t.on_event(PathKind::Direct, on("a")).is_some());
        assert!(
            t.on_event(PathKind::Relay, on("a")).is_none(),
            "second path is absorbed"
        );
        assert!(
            t.on_event(PathKind::Direct, off("a")).is_none(),
            "relay still up"
        );
        assert!(
            t.on_event(PathKind::Relay, off("a")).is_some(),
            "last path down"
        );
        assert!(
            t.on_event(PathKind::Relay, off("a")).is_none(),
            "duplicate offline"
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

    #[test]
    fn aggregates_n_paths() {
        let t = PathTracker::default();
        let a = PeerId::new("a");
        assert!(t.on_event(PathKind::Ble, on("a")).is_some());
        for k in [PathKind::Direct, PathKind::Relay, PathKind::Sms] {
            assert!(t.on_event(k, on("a")).is_none());
        }
        assert_eq!(t.paths_of(&a), PathKind::ALL.to_vec());
        for k in [PathKind::Sms, PathKind::Direct, PathKind::Ble] {
            assert!(t.on_event(k, off("a")).is_none());
        }
        assert_eq!(t.paths_of(&a), vec![PathKind::Relay]);
        assert!(t.on_event(PathKind::Relay, off("a")).is_some());
        assert!(!t.is_online(&a));
        assert!(t.snapshot().is_empty());
    }

    #[test]
    fn tracks_time_without_a_non_sms_path() {
        let t = PathTracker::default();
        let a = PeerId::new("a");
        let start = Instant::now();
        assert!(t.non_sms_offline_for(&a, start, start).is_some());
        t.on_event(PathKind::Ble, on("a"));
        assert_eq!(t.non_sms_offline_for(&a, start, Instant::now()), None);
        t.on_event(PathKind::Sms, on("a"));
        t.on_event(PathKind::Ble, off("a"));
        assert!(t.non_sms_offline_for(&a, start, Instant::now()).is_some());
        t.forget(&a);
        assert!(!t.is_online(&a));
    }
}
