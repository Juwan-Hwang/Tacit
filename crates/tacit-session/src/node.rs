//! SyncNode：把 [`SyncSession`]（引擎 ↔ 传输接线）跑在真实网络上。
//!
//! 一个 `SyncNode` 拥有：
//!
//! - 一个经设备认证的 [`QuicTransport`]（单 UDP socket，同时监听与拨号）；
//! - 可选的 [`RelayTransport`]：直连不可达时经 relay 端到端加密回退；
//! - 可选的 [`BleTransport`]（[`NodeConfig::ble`]，默认关闭）：无网络时经蓝牙 LE
//!   与附近的已配对设备同步；
//! - 可选的 SMS 路径（cargo feature `sms` 且 `NodeConfig::sms`，默认均关闭）：只在
//!   其他路径长时间不可达且本地有新变更时作为最后手段；
//! - 所有路径由 [`MultiPathTransport`] 合成一个传输（见 [`crate::multipath`]：按
//!   直连 → BLE → relay → SMS 的优先级发送，路径切换对引擎透明）；
//! - **入站处理线程**：按到达顺序把传输事件交给 `SyncSession::handle_transport_event`
//!   （引擎调用是同步、可能触达 SQLite 的，因此放在专用阻塞线程而非 async worker 上）；
//! - **出站循环**：本地变更 / 入站事件 / 定时器唤醒后调用 `drive_outbound`；
//! - **拨号调度**：对每个已知地址、未连接的受信任 peer 做带抖动的指数退避重连；
//! - **优雅关闭**：[`SyncNode::shutdown`] 先尽量冲刷出站队列，再关闭 QUIC endpoint
//!   并等待对端确认，最后把脏 block 落盘。
//!
//! 节点只与引擎中 `Trusted` 的设备通信：授权由 [`DefaultSyncEngine::authorize_device_key`]
//! 完成，比对的是完整 Ed25519 公钥。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tacit_core::{CoreError, CoreEvent, CoreResult, NetworkType, PeerId};
use tacit_crypto::DeviceIdentity;
use tacit_sync::{DefaultSyncEngine, SyncAction};
use tacit_transport::{SyncTransport, TransportEvent};
use tacit_transport_ble::{BleBackend, BleConfig, BlePeers, BleTransport};
use tacit_transport_quic::{InboundEvent, PeerAuthorizer, QuicTransport, QuicTransportConfig};
use tacit_transport_relay::{RelayClientConfig, RelayTransport};
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::multipath::{MultiPathTransport, PathKind, PathTracker, PathTransport};
use crate::SyncSession;

/// While the network runs, dirty blocks are written at least this often.
const FLUSH_INTERVAL: Duration = Duration::from_secs(2);

/// 事件回调（在节点内部线程上调用，实现必须快速返回）。
pub type EventCallback = Arc<dyn Fn(CoreEvent) + Send + Sync>;

/// SyncNode 配置。
#[derive(Debug, Clone)]
pub struct NodeConfig {
    /// QUIC 传输配置（含监听地址与 group_id）。
    pub quic: QuicTransportConfig,
    /// 出站队列的兜底轮询间隔（事件驱动之外的定时冲刷，也驱动依赖等待重试）。
    pub tick_interval: Duration,
    /// 重连退避下限。
    pub reconnect_min: Duration,
    /// 重连退避上限。
    pub reconnect_max: Duration,
    /// 关闭时冲刷出站队列与等待对端确认的总宽限期。
    pub shutdown_grace: Duration,
    /// relay 回退配置（`None` 表示只用直连）。其 `group_id` 会被覆盖为
    /// `quic.group_id`，保证两条路径属于同一设备群组。
    pub relay: Option<RelayClientConfig>,
    /// LAN discovery over mDNS (`None` = off). Only already-paired devices are
    /// ever dialled; see [`crate::discovery`].
    pub lan_discovery: Option<crate::discovery::LanDiscoveryConfig>,
    /// How long the connection of a device revoked by a *gossiped* revocation stays
    /// open after the revocation. Everything it sends is already rejected except
    /// signed revocation records, so a concurrent (mutual) revocation it had in
    /// flight still arrives. Local revocations (`remove_peer`) disconnect at once.
    pub revocation_grace: Duration,
    /// Bluetooth LE path (`None` = off, the default). Its `group_id` is
    /// replaced by `quic.group_id`.
    pub ble: Option<BleNodeConfig>,
    /// SMS path (`None` = off, the default). Its `group_id` is replaced by
    /// `quic.group_id`.
    #[cfg(feature = "sms")]
    pub sms: Option<SmsNodeConfig>,
}

/// The SMS path of a node (last resort).
#[cfg(feature = "sms")]
#[derive(Clone)]
pub struct SmsNodeConfig {
    /// The host app's SMS stack.
    pub host: Arc<dyn tacit_transport_sms::SmsHost>,
    /// Transport settings (cost caps, timers).
    pub config: tacit_transport_sms::SmsConfig,
    /// Phone numbers of trusted devices (more can be added with
    /// [`SyncNode::set_peer_phone`]).
    pub peer_numbers: Vec<(PeerId, String)>,
    /// SMS is tried for a device only after it has had no direct, BLE or relay
    /// path for this long **and** a local change was made in that time.
    pub offline_after: Duration,
    /// How often that condition is checked.
    pub check_interval: Duration,
}

#[cfg(feature = "sms")]
impl std::fmt::Debug for SmsNodeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmsNodeConfig")
            .field("config", &self.config)
            .field("peers", &self.peer_numbers.len())
            .field("offline_after", &self.offline_after)
            .finish_non_exhaustive()
    }
}

/// The BLE path of a node: the platform backend and the transport settings.
#[derive(Clone)]
pub struct BleNodeConfig {
    /// The platform BLE stack ([`tacit_transport_ble::HostBleBackend`] on
    /// Android, the `bluez` / `corebluetooth` / `winrt` backends, or the
    /// simulated [`tacit_transport_ble::LoopbackBackend`] in tests).
    pub backend: Arc<dyn BleBackend>,
    /// Discovery, connection and link settings.
    pub config: BleConfig,
}

impl std::fmt::Debug for BleNodeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BleNodeConfig")
            .field("backend", &self.backend.name())
            .field("config", &self.config)
            .finish()
    }
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            quic: QuicTransportConfig::default(),
            tick_interval: Duration::from_millis(200),
            reconnect_min: Duration::from_millis(250),
            reconnect_max: Duration::from_secs(30),
            shutdown_grace: Duration::from_secs(3),
            relay: None,
            lan_discovery: None,
            revocation_grace: Duration::from_secs(2),
            ble: None,
            #[cfg(feature = "sms")]
            sms: None,
        }
    }
}

/// 某个 peer 的拨号状态。
#[derive(Debug, Clone)]
struct DialState {
    addr: SocketAddr,
    backoff: Duration,
    next_attempt: Instant,
    in_flight: bool,
}

/// 节点运行状态快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeStatus {
    /// 本地监听地址。
    pub local_addr: SocketAddr,
    /// 已建立认证连接的 peer（直连或 relay 任一路径）。
    pub connected_peers: Vec<PeerId>,
    /// 经 relay 可达的 peer。
    pub relay_peers: Vec<PeerId>,
    /// Peers with an authenticated BLE link.
    pub ble_peers: Vec<PeerId>,
    /// Peers online over SMS (always empty without the SMS path).
    pub sms_peers: Vec<PeerId>,
    /// 是否已注册到 relay（未配置 relay 时为 false）。
    pub relay_connected: bool,
    /// 有拨号地址的 peer。
    pub known_peers: Vec<PeerId>,
    /// 引擎中待发送的动作数。
    pub pending_actions: usize,
}

struct NodeInner {
    session: SyncSession,
    transport: QuicTransport,
    relay: Option<RelayTransport>,
    ble: Option<BleTransport>,
    #[cfg(feature = "sms")]
    sms: Option<tacit_transport_sms::SmsTransport>,
    multipath: Arc<MultiPathTransport>,
    #[cfg(feature = "sms")]
    started_at: Instant,
    #[cfg(feature = "sms")]
    last_local_change: Mutex<Option<Instant>>,
    paths: PathTracker,
    dial: Mutex<HashMap<PeerId, DialState>>,
    /// Revoked peers whose connections close at the given instant.
    pending_disconnect: Mutex<HashMap<PeerId, Instant>>,
    wake_outbound: Notify,
    wake_dialer: Notify,
    cancel: CancellationToken,
    on_event: Option<EventCallback>,
    config: NodeConfig,
}

/// 运行中的同步节点。
pub struct SyncNode {
    inner: Arc<NodeInner>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    inbound_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

struct EngineAuthorizer(Arc<DefaultSyncEngine>);

/// Which devices BLE looks for: the engine's trusted devices; a link is wanted
/// only while no direct QUIC connection exists.
struct EnginePeers {
    engine: Arc<DefaultSyncEngine>,
    quic: QuicTransport,
}

impl BlePeers for EnginePeers {
    fn trusted_keys(&self) -> Vec<(PeerId, [u8; 32])> {
        trusted_keys(&self.engine)
    }

    fn wants_link(&self, peer: &PeerId) -> bool {
        !self.quic.is_connected(peer)
    }
}

/// The engine's trusted devices and their Ed25519 keys.
fn trusted_keys(engine: &DefaultSyncEngine) -> Vec<(PeerId, [u8; 32])> {
    match engine.trusted_peers() {
        Ok(peers) => peers
            .into_iter()
            .filter_map(|p| {
                let raw = hex::decode(&p.device_pubkey).ok()?;
                let key: [u8; 32] = raw.try_into().ok()?;
                Some((p.peer_id, key))
            })
            .collect(),
        Err(e) => {
            warn!(error = %e, "failed to read the trusted devices");
            Vec::new()
        }
    }
}

impl PeerAuthorizer for EngineAuthorizer {
    fn authorize(&self, ed25519_pubkey: &[u8; 32]) -> Option<PeerId> {
        self.0.authorize_device_key(ed25519_pubkey)
    }

    fn is_trusted_peer(&self, peer_id: &PeerId) -> bool {
        self.0.is_peer_trusted(peer_id)
    }
}

impl SyncNode {
    /// 启动节点：绑定 QUIC 端点、启动入站/出站/拨号任务，并为引擎中已记录
    /// 地址的受信任 peer 安排连接。
    ///
    /// 必须在 multi-thread 或 current-thread tokio runtime 内调用。
    /// `identity` 必须是 `engine` 本机 PeerId 对应的设备身份。
    pub async fn start(
        engine: Arc<DefaultSyncEngine>,
        identity: Arc<DeviceIdentity>,
        config: NodeConfig,
        on_event: Option<EventCallback>,
    ) -> CoreResult<Self> {
        if identity.peer_id() != *engine.peer_id() {
            return Err(CoreError::Config(format!(
                "设备身份派生的 PeerId {} 与引擎 PeerId {} 不一致",
                identity.peer_id(),
                engine.peer_id()
            )));
        }
        if config.reconnect_min.is_zero() || config.reconnect_min > config.reconnect_max {
            return Err(CoreError::Config(
                "reconnect_min 必须 > 0 且 ≤ reconnect_max".into(),
            ));
        }
        let identity_pubkey = identity.public_key();
        engine.set_local_pubkey(&identity_pubkey);
        let authorizer = Arc::new(EngineAuthorizer(engine.clone()));
        let (transport, events) =
            QuicTransport::bind(config.quic.clone(), identity.clone(), authorizer.clone()).await?;
        let mut path_events: Vec<(PathKind, mpsc::Receiver<TransportEvent>)> = Vec::new();
        let mut paths: Vec<Arc<dyn PathTransport>> = vec![Arc::new(transport.clone())];
        let relay = match &config.relay {
            Some(rc) => {
                let mut rc = rc.clone();
                rc.group_id = config.quic.group_id.clone();
                let (r, rx) = RelayTransport::start(rc, identity.clone(), authorizer.clone())?;
                path_events.push((PathKind::Relay, rx));
                paths.push(Arc::new(r.clone()));
                Some(r)
            }
            None => None,
        };
        let ble = match &config.ble {
            Some(bc) => {
                let mut cfg = bc.config.clone();
                cfg.group_id = config.quic.group_id.clone();
                let peers = Arc::new(EnginePeers {
                    engine: engine.clone(),
                    quic: transport.clone(),
                });
                let started = BleTransport::start(
                    cfg,
                    bc.backend.clone(),
                    identity.clone(),
                    authorizer.clone(),
                    peers,
                )
                .await;
                let (b, rx) = match started {
                    Ok(v) => v,
                    Err(e) => {
                        // Nothing else has started tasks yet except these two paths.
                        if let Some(r) = &relay {
                            r.shutdown().await;
                        }
                        transport.shutdown(Duration::from_millis(100)).await;
                        return Err(e);
                    }
                };
                path_events.push((PathKind::Ble, rx));
                paths.push(Arc::new(b.clone()));
                Some(b)
            }
            None => None,
        };
        #[cfg(feature = "sms")]
        let sms = match &config.sms {
            Some(sc) => {
                let mut cfg = sc.config.clone();
                cfg.group_id = config.quic.group_id.clone();
                let started = tacit_transport_sms::SmsTransport::start(
                    cfg,
                    sc.host.clone(),
                    identity.clone(),
                    authorizer.clone(),
                );
                let (t, rx) = match started {
                    Ok(v) => v,
                    Err(e) => {
                        if let Some(b) = &ble {
                            b.shutdown().await;
                        }
                        if let Some(r) = &relay {
                            r.shutdown().await;
                        }
                        transport.shutdown(Duration::from_millis(100)).await;
                        return Err(e);
                    }
                };
                for (peer, number) in &sc.peer_numbers {
                    if let Err(e) = t.set_peer_number(peer.clone(), number) {
                        warn!(peer = %peer, error = %e, "ignoring an SMS number");
                    }
                }
                path_events.push((PathKind::Sms, rx));
                paths.push(Arc::new(t.clone()));
                Some(t)
            }
            None => None,
        };
        let multipath = Arc::new(MultiPathTransport::new(paths)?);
        let session = SyncSession::new(engine.clone(), multipath.clone());
        let inner = Arc::new(NodeInner {
            session,
            transport,
            relay,
            ble,
            #[cfg(feature = "sms")]
            sms,
            multipath,
            #[cfg(feature = "sms")]
            started_at: Instant::now(),
            #[cfg(feature = "sms")]
            last_local_change: Mutex::new(None),
            paths: PathTracker::default(),
            dial: Mutex::new(HashMap::new()),
            pending_disconnect: Mutex::new(HashMap::new()),
            wake_outbound: Notify::new(),
            wake_dialer: Notify::new(),
            cancel: CancellationToken::new(),
            on_event,
            config,
        });

        // A group key rotated earlier replaces the configured relay secret.
        inner.apply_group_key();

        // 引擎里记录过地址的受信任 peer：自动加入拨号表（重启后自动重连）。
        for peer in engine.trusted_peers()? {
            if let Some(ep) = &peer.last_endpoint {
                if let Ok(addr) = format!("{}:{}", bracket_host(&ep.host), ep.port).parse() {
                    inner.add_dial_target(peer.peer_id.clone(), addr);
                }
            }
        }

        // Events of every non-QUIC path are merged into one bounded channel (the
        // forwarders wait when it is full, so backpressure reaches each path).
        let (merged_tx, merged_rx) = mpsc::channel::<(PathKind, TransportEvent)>(256);
        let mut tasks = Vec::new();
        for (kind, mut rx) in path_events {
            let tx = merged_tx.clone();
            let cancel = inner.cancel.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    let ev = tokio::select! {
                        _ = cancel.cancelled() => break,
                        ev = rx.recv() => ev,
                    };
                    let Some(ev) = ev else { break };
                    if tx.send((kind, ev)).await.is_err() {
                        break;
                    }
                }
                debug!(path = kind.name(), "path event forwarder stopped");
            }));
        }
        drop(merged_tx);
        let handle = tokio::runtime::Handle::current();
        let inbound = {
            let inner = inner.clone();
            std::thread::Builder::new()
                .name("tacit-inbound".into())
                .spawn(move || inbound_loop(inner, events, merged_rx, handle))
                .map_err(|e| CoreError::Internal(format!("启动入站线程失败: {e}")))?
        };
        tasks.push(tokio::spawn(outbound_loop(inner.clone())));
        tasks.push(tokio::spawn(dialer_loop(inner.clone())));
        #[cfg(feature = "sms")]
        if let Some(sc) = inner.config.sms.clone() {
            if inner.sms.is_some() {
                tasks.push(tokio::spawn(sms_escalation_loop(inner.clone(), sc)));
            }
        }
        if let Some(cfg) = inner.config.lan_discovery.clone() {
            tasks.push(tokio::spawn(lan_discovery_loop(
                inner.clone(),
                identity_pubkey,
                cfg,
            )));
        }
        info!(
            peer = %engine.peer_id(),
            addr = ?inner.transport.local_addr().ok(),
            "SyncNode 已启动"
        );
        Ok(Self {
            inner,
            tasks: Mutex::new(tasks),
            inbound_thread: Mutex::new(Some(inbound)),
        })
    }

    /// 本地监听地址。
    pub fn local_addr(&self) -> CoreResult<SocketAddr> {
        self.inner.transport.local_addr()
    }

    /// 底层 SyncSession。
    pub fn session(&self) -> &SyncSession {
        &self.inner.session
    }

    /// 底层 QUIC 传输。
    pub fn transport(&self) -> &QuicTransport {
        &self.inner.transport
    }

    /// relay 传输（若已配置）。
    pub fn relay(&self) -> Option<&RelayTransport> {
        self.inner.relay.as_ref()
    }

    /// BLE transport (if configured).
    pub fn ble(&self) -> Option<&BleTransport> {
        self.inner.ble.as_ref()
    }

    /// SMS transport (if configured).
    #[cfg(feature = "sms")]
    pub fn sms(&self) -> Option<&tacit_transport_sms::SmsTransport> {
        self.inner.sms.as_ref()
    }

    /// Set the phone number of a trusted device for the SMS path.
    #[cfg(feature = "sms")]
    pub fn set_peer_phone(&self, peer_id: PeerId, number: &str) -> CoreResult<()> {
        let sms = self
            .inner
            .sms
            .as_ref()
            .ok_or_else(|| CoreError::Config("the SMS path is not enabled".into()))?;
        if !self.inner.session.engine().is_peer_trusted(&peer_id) {
            return Err(CoreError::PeerNotFound(format!(
                "{peer_id} is not a trusted device"
            )));
        }
        sms.set_peer_number(peer_id, number)
    }

    /// The paths each online peer is reachable on, in order of preference.
    pub fn peer_paths(&self) -> Vec<(PeerId, Vec<PathKind>)> {
        self.inner.paths.snapshot()
    }

    /// 为受信任 peer 设置拨号地址，并立即尝试连接（失败则按退避重试）。
    ///
    /// peer 必须已在引擎中被标记为 Trusted，否则返回错误。地址会持久化，
    /// 节点重启后自动重连。
    pub fn add_peer_address(&self, peer_id: PeerId, addr: SocketAddr) -> CoreResult<()> {
        let engine = self.inner.session.engine();
        if !engine.trusted_peers()?.iter().any(|p| p.peer_id == peer_id) {
            return Err(CoreError::PeerNotFound(format!(
                "{peer_id} 不是受信任设备，先完成配对"
            )));
        }
        engine.record_peer_endpoint(
            &peer_id,
            tacit_core::Endpoint::new(addr.ip().to_string(), addr.port()),
        )?;
        self.inner.add_dial_target(peer_id, addr);
        Ok(())
    }

    /// 停止直连拨号某 peer 并断开直连（relay 路径不受影响）。
    pub fn forget_peer_address(&self, peer_id: &PeerId) {
        self.inner.dial.lock().remove(peer_id);
        self.inner.transport.remove_peer_addr(peer_id);
        self.inner.transport.close_peer(peer_id);
    }

    /// 停止拨号某 peer 并断开所有路径。
    pub fn remove_peer(&self, peer_id: &PeerId) {
        self.inner.disconnect_peer(peer_id);
        if !self.inner.session.engine().is_peer_trusted(peer_id) {
            self.inner.rekey_after_revocation();
        }
    }

    /// 通知节点有本地变更待发送（低延迟路径；不调用也会在下个 tick 发送）。
    pub fn notify_local_change(&self) {
        #[cfg(feature = "sms")]
        {
            *self.inner.last_local_change.lock() = Some(Instant::now());
        }
        self.inner.wake_outbound.notify_one();
    }

    /// 网络状态变化（例如 Wi-Fi ↔ 蜂窝）：断开旧连接并立即重拨所有 peer。
    pub async fn notify_network_changed(&self, online: bool, net: NetworkType) -> CoreResult<()> {
        self.inner
            .multipath
            .notify_network_changed(online, net)
            .await?;
        if online {
            let now = Instant::now();
            for st in self.inner.dial.lock().values_mut() {
                st.backoff = self.inner.config.reconnect_min;
                st.next_attempt = now;
            }
            self.inner.wake_dialer.notify_one();
        }
        Ok(())
    }

    /// 当前状态。
    pub fn status(&self) -> CoreResult<NodeStatus> {
        let mut relay_peers = self
            .inner
            .relay
            .as_ref()
            .map(|r| r.reachable_peers())
            .unwrap_or_default();
        relay_peers.sort();
        let mut ble_peers = self
            .inner
            .ble
            .as_ref()
            .map(|b| b.connected_peers())
            .unwrap_or_default();
        ble_peers.sort();
        let mut sms_peers = self
            .inner
            .multipath
            .path(PathKind::Sms)
            .map(|p| p.reachable_peers())
            .unwrap_or_default();
        sms_peers.sort();
        let mut connected: Vec<PeerId> = Vec::new();
        for p in self.inner.multipath.paths() {
            connected.extend(p.reachable_peers());
        }
        connected.sort();
        connected.dedup();
        let mut known: Vec<PeerId> = self.inner.dial.lock().keys().cloned().collect();
        known.sort();
        Ok(NodeStatus {
            local_addr: self.inner.transport.local_addr()?,
            connected_peers: connected,
            relay_peers,
            ble_peers,
            sms_peers,
            relay_connected: self
                .inner
                .relay
                .as_ref()
                .is_some_and(|r| r.is_relay_connected()),
            known_peers: known,
            pending_actions: self.inner.session.engine().pending_actions(),
        })
    }

    /// 是否已与 peer 建立认证连接（直连或 relay）。
    pub fn is_connected(&self, peer_id: &PeerId) -> bool {
        self.inner.multipath.is_reachable(peer_id)
    }

    /// 优雅关闭。幂等。
    pub async fn shutdown(&self) {
        if self.inner.cancel.is_cancelled() {
            return;
        }
        let grace = self.inner.config.shutdown_grace;
        // 1. 尽量把已排队的出站动作发出去（受宽限期一半约束）。
        let flush = async {
            for _ in 0..4 {
                if self.inner.session.engine().pending_actions() == 0 {
                    break;
                }
                if let Err(e) = self.inner.session.drive_outbound().await {
                    warn!(error = %e, "关闭前冲刷出站队列失败");
                    break;
                }
            }
        };
        let _ = tokio::time::timeout(grace / 2, flush).await;
        // 2. 停止后台任务。
        self.inner.cancel.cancel();
        self.inner.wake_outbound.notify_waiters();
        self.inner.wake_dialer.notify_waiters();
        // 3. 关闭各路径（QUIC endpoint 等待对端确认；BLE 链路发送 Close）。
        self.inner.multipath.shutdown(grace / 2).await;
        let tasks: Vec<_> = self.tasks.lock().drain(..).collect();
        for t in tasks {
            let _ = tokio::time::timeout(grace, t).await;
        }
        // 4. 入站线程在事件通道关闭（所有发送端随连接任务结束而释放）或取消后退出。
        let thread = self.inbound_thread.lock().take();
        if let Some(t) = thread {
            let _ = tokio::task::spawn_blocking(move || t.join()).await;
        }
        // 5. 落盘。
        if let Err(e) = self.inner.session.engine().doc_store().flush_dirty_blocks() {
            warn!(error = %e, "关闭时落盘脏 block 失败");
        }
        info!("SyncNode 已关闭");
    }
}

impl Drop for SyncNode {
    fn drop(&mut self) {
        // 未调用 shutdown 就 drop：至少停止后台任务，避免泄漏。
        self.inner.cancel.cancel();
        self.inner.wake_outbound.notify_waiters();
        self.inner.wake_dialer.notify_waiters();
        for t in self.tasks.lock().drain(..) {
            t.abort();
        }
    }
}

impl NodeInner {
    fn add_dial_target(&self, peer_id: PeerId, addr: SocketAddr) {
        self.transport.set_peer_addr(peer_id.clone(), addr);
        let mut dial = self.dial.lock();
        let entry = dial.entry(peer_id).or_insert(DialState {
            addr,
            backoff: self.config.reconnect_min,
            next_attempt: Instant::now(),
            in_flight: false,
        });
        entry.addr = addr;
        entry.backoff = self.config.reconnect_min;
        entry.next_attempt = Instant::now();
        drop(dial);
        self.wake_dialer.notify_one();
    }

    fn emit_events(&self) {
        let events = self.session.drain_events();
        for action in events {
            if let SyncAction::EmitEvent(ev) = action {
                // A revoked device is no longer dialled and auth already rejects new
                // connections; its open connections close after the grace period.
                if let CoreEvent::PeerRevoked { peer_id } = &ev {
                    self.dial.lock().remove(peer_id);
                    self.transport.remove_peer_addr(peer_id);
                    self.pending_disconnect
                        .lock()
                        .entry(peer_id.clone())
                        .or_insert_with(|| Instant::now() + self.config.revocation_grace);
                }
                if let CoreEvent::GroupKeyRotated { epoch } = &ev {
                    info!(epoch, "group key rotated: re-registering with the relay");
                    self.apply_group_key();
                }
                if let Some(cb) = &self.on_event {
                    cb(ev);
                }
            }
        }
    }

    /// Close the connections of revoked peers whose grace period is over.
    fn close_revoked_due(&self) {
        let now = Instant::now();
        let due: Vec<PeerId> = {
            let mut p = self.pending_disconnect.lock();
            let due: Vec<PeerId> = p
                .iter()
                .filter(|(_, at)| **at <= now)
                .map(|(k, _)| k.clone())
                .collect();
            for k in &due {
                p.remove(k);
            }
            due
        };
        let mut closed = 0;
        for peer in due {
            // Re-trusted in the meantime (re-pairing, void revocation): keep it.
            if !self.session.engine().is_peer_trusted(&peer) {
                self.disconnect_peer(&peer);
                closed += 1;
            }
        }
        if closed > 0 {
            self.rekey_after_revocation();
        }
    }

    /// After a revocation: fresh keys on every remaining link. QUIC connections
    /// perform a TLS key update; relay end-to-end sessions are torn down and
    /// re-established with new Noise handshakes; BLE links run a new hybrid
    /// Noise handshake, and BLE rebuilds its tag matcher at once so the revoked
    /// device's advertisements are ignored from now on.
    fn rekey_after_revocation(&self) {
        let counts = self.multipath.rekey_all();
        if let Some(b) = &self.ble {
            b.kick();
        }
        debug!(?counts, "re-keyed sessions after revocation");
    }

    /// Point the relay client at the admission secrets derived from the current
    /// group key (newest first), keeping the configured secret as the last fallback.
    fn apply_group_key(&self) {
        let (Some(relay), Some(rc)) = (&self.relay, &self.config.relay) else {
            return;
        };
        match self.session.engine().group_key() {
            Ok(Some(g)) => {
                let mut secrets = g.admission_secrets();
                if !secrets.contains(&rc.secret) {
                    secrets.push(rc.secret.clone());
                }
                if let Err(e) = relay.set_admission_secrets(secrets) {
                    warn!(error = %e, "failed to apply the rotated relay admission secret");
                }
            }
            Ok(None) => {}
            Err(e) => warn!(error = %e, "failed to read the group key"),
        }
    }

    fn disconnect_peer(&self, peer_id: &PeerId) {
        self.pending_disconnect.lock().remove(peer_id);
        self.dial.lock().remove(peer_id);
        self.transport.remove_peer_addr(peer_id);
        self.multipath.close_peer(peer_id);
    }
}

fn bracket_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

/// 入站处理：专用线程按顺序处理事件，保证同一 peer 的事件不乱序、不并发进入引擎。
fn inbound_loop(
    inner: Arc<NodeInner>,
    mut events: mpsc::Receiver<InboundEvent>,
    mut others: mpsc::Receiver<(PathKind, TransportEvent)>,
    rt: tokio::runtime::Handle,
) {
    let mut others_open = true;
    loop {
        let next = rt.block_on(async {
            let other_next = async {
                if others_open {
                    others.recv().await
                } else {
                    std::future::pending().await
                }
            };
            tokio::select! {
                _ = inner.cancel.cancelled() => None,
                ev = events.recv() => ev.map(|e| (PathKind::Direct, Some(e), None)),
                ev = other_next => Some(match ev {
                    Some((kind, ev)) => (kind, None, Some(ev)),
                    None => (PathKind::Relay, None, None),
                }),
            }
        });
        let Some((path, quic_ev, other_ev)) = next else {
            break;
        };
        let raw = match (&quic_ev, other_ev) {
            (Some(q), _) => q.event.clone(),
            (None, Some(r)) => r,
            (None, None) => {
                // Every non-QUIC path stopped: stop polling them.
                others_open = false;
                continue;
            }
        };
        if let TransportEvent::PeerOffline { peer_id } = &raw {
            if path == PathKind::Direct {
                // 直连断开：立即安排重连（如果知道地址），并让 BLE 立刻扫描附近设备。
                if let Some(st) = inner.dial.lock().get_mut(peer_id) {
                    st.next_attempt = Instant::now() + st.backoff;
                }
                inner.wake_dialer.notify_one();
                if let Some(b) = &inner.ble {
                    b.kick();
                }
            }
        }
        if let (PathKind::Direct, TransportEvent::PeerOnline { peer_id }) = (path, &raw) {
            if let Some(st) = inner.dial.lock().get_mut(peer_id) {
                st.backoff = inner.config.reconnect_min;
            }
        }
        let Some(event) = inner.paths.on_event(path, raw) else {
            continue;
        };
        let peer_for_log = match &event {
            TransportEvent::PeerOnline { peer_id }
            | TransportEvent::PeerOffline { peer_id }
            | TransportEvent::Data { peer_id, .. }
            | TransportEvent::Control { peer_id, .. }
            | TransportEvent::DocSynced { peer_id, .. } => Some(peer_id.clone()),
            TransportEvent::NetworkChanged { .. } => None,
        };
        let res = inner.session.handle_transport_event(event);
        // 入站缓冲额度在引擎处理完后才释放。
        drop(quic_ev);
        if let Err(e) = res {
            // 只有存储/内部错误会到这里（协议级错误已在 session 内吞掉并记录）。
            warn!(peer = ?peer_for_log, error = %e, "处理入站事件失败");
            if let Some(peer) = peer_for_log {
                if let Some(p) = inner.multipath.path(path) {
                    p.close_peer(&peer);
                }
            }
        }
        inner.emit_events();
        inner.wake_outbound.notify_one();
    }
    debug!("入站处理线程退出");
}

/// SMS as the last resort: probe a device over SMS once it has had no other
/// path for `offline_after` and a local change was made during that outage.
#[cfg(feature = "sms")]
async fn sms_escalation_loop(inner: Arc<NodeInner>, cfg: SmsNodeConfig) {
    let Some(sms) = inner.sms.clone() else { return };
    let mut tick = tokio::time::interval(cfg.check_interval.max(Duration::from_millis(50)));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = inner.cancel.cancelled() => break,
            _ = tick.tick() => {}
        }
        let Some(changed) = *inner.last_local_change.lock() else {
            continue;
        };
        let now = Instant::now();
        for (peer, _) in trusted_keys(inner.session.engine()) {
            if !sms.has_number(&peer) || sms.is_online(&peer) {
                continue;
            }
            let Some(offline) = inner
                .paths
                .non_sms_offline_for(&peer, inner.started_at, now)
            else {
                continue;
            };
            let changed_during_outage = now.saturating_duration_since(changed) < offline;
            if offline >= cfg.offline_after && changed_during_outage {
                if let Err(e) = sms.probe(&peer) {
                    debug!(peer = %peer, error = %e, "SMS probe failed");
                }
            }
        }
    }
    debug!("SMS escalation stopped");
}

async fn outbound_loop(inner: Arc<NodeInner>) {
    let mut tick = tokio::time::interval(inner.config.tick_interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_flush = Instant::now();
    loop {
        tokio::select! {
            _ = inner.cancel.cancelled() => break,
            _ = inner.wake_outbound.notified() => {},
            _ = tick.tick() => {},
        }
        inner.emit_events();
        if let Err(e) = inner.session.drive_outbound().await {
            warn!(error = %e, "驱动出站队列失败");
        }
        inner.emit_events();
        inner.close_revoked_due();
        // Bound the window of write-behind local edits that a crash could lose.
        let ds = inner.session.engine().doc_store();
        if last_flush.elapsed() >= FLUSH_INTERVAL && ds.has_dirty_blocks() {
            if let Err(e) = ds.flush_dirty_blocks() {
                warn!(error = %e, "periodic flush of local edits failed");
            }
            last_flush = Instant::now();
        }
    }
    debug!("出站循环退出");
}

/// 退避时间加 ±20% 随机抖动，避免多台设备同时重连形成惊群。
fn jitter(d: Duration) -> Duration {
    let pct: u32 = rand::random::<u32>() % 41 + 80; // 80..=120
    d * pct / 100
}

async fn dialer_loop(inner: Arc<NodeInner>) {
    let poll = Duration::from_millis(250);
    loop {
        tokio::select! {
            _ = inner.cancel.cancelled() => break,
            _ = inner.wake_dialer.notified() => {},
            _ = tokio::time::sleep(poll) => {},
        }
        let now = Instant::now();
        let due: Vec<(PeerId, SocketAddr)> = {
            let mut dial = inner.dial.lock();
            dial.iter_mut()
                .filter(|(p, st)| {
                    !st.in_flight && st.next_attempt <= now && !inner.transport.is_connected(p)
                })
                .map(|(p, st)| {
                    st.in_flight = true;
                    (p.clone(), st.addr)
                })
                .collect()
        };
        for (peer, addr) in due {
            let inner = inner.clone();
            tokio::spawn(async move {
                let res = inner.transport.connect(&peer, addr).await;
                let mut dial = inner.dial.lock();
                if let Some(st) = dial.get_mut(&peer) {
                    st.in_flight = false;
                    match res {
                        Ok(()) => {
                            st.backoff = inner.config.reconnect_min;
                        }
                        Err(e) => {
                            let wait = jitter(st.backoff);
                            debug!(peer = %peer, %addr, error = %e, retry_in = ?wait, "拨号失败");
                            st.next_attempt = Instant::now() + wait;
                            st.backoff = (st.backoff * 2).min(inner.config.reconnect_max);
                        }
                    }
                }
            });
        }
    }
    debug!("拨号循环退出");
}

/// LAN discovery: advertise a rotating keyed tag over mDNS and dial trusted peers
/// whose tag we recognise. Best effort: if the mDNS daemon cannot start (no
/// multicast on this network), the node keeps working without it.
async fn lan_discovery_loop(
    inner: Arc<NodeInner>,
    my_key: [u8; 32],
    cfg: crate::discovery::LanDiscoveryConfig,
) {
    use crate::discovery::{
        epoch_at, match_tag, pick_address, random_label, tag, SERVICE_TYPE, TAG_KEY,
    };
    use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};

    let daemon = match ServiceDaemon::new_with_port(cfg.mdns_port) {
        Ok(d) => d,
        Err(e) => {
            warn!(error = %e, "LAN discovery unavailable (mDNS daemon failed to start)");
            return;
        }
    };
    let local = match inner.transport.local_addr() {
        Ok(a) => a,
        Err(_) => return,
    };
    let events = match daemon.browse(SERVICE_TYPE) {
        Ok(rx) => rx,
        Err(e) => {
            warn!(error = %e, "LAN discovery: browse failed");
            let _ = daemon.shutdown();
            return;
        }
    };
    let register = |epoch: u64| -> Option<String> {
        let label = random_label();
        let props = [("v", "1".to_string()), (TAG_KEY, tag(&my_key, epoch))];
        let host = format!("{label}.local.");
        let info = if local.ip().is_unspecified() {
            ServiceInfo::new(SERVICE_TYPE, &label, &host, (), local.port(), &props[..])
                .map(|i| i.enable_addr_auto())
        } else {
            ServiceInfo::new(
                SERVICE_TYPE,
                &label,
                &host,
                local.ip(),
                local.port(),
                &props[..],
            )
        };
        match info.and_then(|i| {
            let name = i.get_fullname().to_string();
            daemon.register(i).map(|_| name)
        }) {
            Ok(name) => Some(name),
            Err(e) => {
                warn!(error = %e, "LAN discovery: register failed");
                None
            }
        }
    };
    let mut current_epoch = epoch_at(std::time::SystemTime::now(), cfg.epoch);
    let mut registered = register(current_epoch);
    let mut tick = tokio::time::interval(
        (cfg.epoch / 4).clamp(Duration::from_secs(1), Duration::from_secs(30)),
    );
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = inner.cancel.cancelled() => break,
            _ = tick.tick() => {
                let e = epoch_at(std::time::SystemTime::now(), cfg.epoch);
                if e != current_epoch {
                    // Rotate tag and instance name together.
                    if let Some(old) = registered.take() {
                        let _ = daemon.unregister(&old);
                    }
                    current_epoch = e;
                    registered = register(e);
                }
            }
            ev = events.recv_async() => {
                let Ok(ev) = ev else { break };
                let ServiceEvent::ServiceResolved(info) = ev else { continue };
                if registered.as_deref() == Some(info.get_fullname()) {
                    continue;
                }
                let Some(advertised) = info.get_property_val_str(TAG_KEY) else { continue };
                let trusted = trusted_keys(inner.session.engine());
                let epoch = epoch_at(std::time::SystemTime::now(), cfg.epoch);
                let Some(peer) = match_tag(advertised, &trusted, epoch).cloned() else {
                    continue;
                };
                if inner.transport.is_connected(&peer) {
                    continue;
                }
                let ips = info.get_addresses().iter().map(|a| a.to_ip_addr());
                let Some(addr) = pick_address(ips, info.get_port()) else { continue };
                let known = inner.dial.lock().get(&peer).map(|d| d.addr);
                if known == Some(addr) {
                    continue; // already dialling it; let the backoff do its job
                }
                info!(peer = %peer, %addr, "LAN discovery found a paired device");
                inner.add_dial_target(peer, addr);
            }
        }
    }
    if let Some(name) = registered {
        let _ = daemon.unregister(&name);
    }
    let _ = daemon.shutdown();
    debug!("LAN discovery stopped");
}
