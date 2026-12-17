//! QuicTransport：经过设备双向认证的 QUIC 传输。
//!
//! # 连接模型
//!
//! - 每个节点只有一个 QUIC endpoint（一个 UDP socket），同时用于监听与拨号。
//!   因此对端看到的源地址就是本端的监听地址，可直接用于回拨。
//! - 连接建立后先在第一条双向流上做 Noise_XX 认证（见 [`crate::auth`]），
//!   **认证通过前不读取任何数据流**，也不上报 `PeerOnline`。
//! - 同一对设备同时互相拨号时会出现两条连接；双方按确定性规则
//!   （保留 PeerId 较小一方发起的连接）收敛到同一条，另一条以
//!   [`CLOSE_DUPLICATE`] 关闭。
//! - 每个帧占用一条单向流：`u32 BE 长度 || frame`，帧为
//!   [`tacit_transport::frame_codec`] 定义的 Data/Control 帧。
//!
//! # 资源边界（入站方向，均在认证之后生效）
//!
//! | 资源 | 上限 |
//! |------|------|
//! | 并发入站连接（含握手中） | `max_concurrent_inbound` |
//! | 未验证源地址 | 一律先发 QUIC Retry（防伪造源地址放大） |
//! | 认证握手时长 | `auth_timeout` |
//! | 单连接并发单向流 | `max_concurrent_streams` |
//! | 单帧大小 | [`tacit_transport::MAX_FRAME_SIZE`] |
//! | 全部在途入站帧字节 | `inbound_buffer_bytes`（字节级信号量，处理完才归还） |
//! | 单帧读取时长 | `stream_op_timeout_secs` |
//!
//! 入站事件经有界通道交给上层；上层处理慢时，读取任务在 `send().await` 处阻塞，
//! QUIC 流控随之反压对端，内存不会无界增长。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use quinn::{Connection, Endpoint};
use tacit_core::{CoreError, CoreResult, DataFrame, NetworkType, PeerId, Priority};
use tacit_crypto::DeviceIdentity;
use tacit_transport::{
    encode_control, encode_data, ControlMsg, PathPreference, SyncTransport, TransportEvent,
    MAX_FRAME_SIZE,
};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::auth::{
    authenticate_inbound, authenticate_outbound, LocalAuth, PeerAuthorizer, CLOSE_DUPLICATE,
    CLOSE_NORMAL, CLOSE_PROTOCOL, CLOSE_SHUTDOWN, CLOSE_UNAUTHORIZED,
};
use crate::config::{build_transport_config, make_peer_client_config, make_peer_server_config};

/// QuicTransport 配置。
#[derive(Debug, Clone)]
pub struct QuicTransportConfig {
    /// 监听地址（`0.0.0.0:0` 表示任意地址、随机端口）。
    pub listen_addr: SocketAddr,
    /// 群组标识：写入 Noise prologue，不同群组的设备无法互相认证。
    pub group_id: String,
    /// 连接（含 QUIC 握手）超时（秒）。
    pub connect_timeout_secs: u64,
    /// 设备认证握手超时（秒）。
    pub auth_timeout_secs: u64,
    /// 空闲超时（秒）。
    pub idle_timeout_secs: u64,
    /// keep-alive 间隔（秒），必须小于 `idle_timeout_secs`。
    pub keep_alive_interval_secs: u64,
    /// 单个流操作（打开/读/写）超时（秒）。
    pub stream_op_timeout_secs: u64,
    /// 最大并发入站连接（含尚在认证中的连接）。
    pub max_concurrent_inbound: usize,
    /// 每条连接允许对端并发打开的单向流数。
    pub max_concurrent_streams: u32,
    /// 所有连接在途入站帧的总字节上限。
    pub inbound_buffer_bytes: usize,
    /// 入站事件通道容量。
    pub event_queue_capacity: usize,
}

impl Default for QuicTransportConfig {
    fn default() -> Self {
        Self {
            listen_addr: SocketAddr::from(([0, 0, 0, 0], 0)),
            group_id: "tacit-default".to_string(),
            connect_timeout_secs: 5,
            auth_timeout_secs: 10,
            idle_timeout_secs: 30,
            keep_alive_interval_secs: 10,
            stream_op_timeout_secs: 30,
            max_concurrent_inbound: 64,
            max_concurrent_streams: 32,
            inbound_buffer_bytes: 64 * 1024 * 1024,
            event_queue_capacity: 256,
        }
    }
}

impl QuicTransportConfig {
    fn validate(&self) -> CoreResult<()> {
        if self.keep_alive_interval_secs == 0
            || self.keep_alive_interval_secs >= self.idle_timeout_secs
        {
            return Err(CoreError::Config(
                "keep_alive_interval_secs 必须大于 0 且小于 idle_timeout_secs".into(),
            ));
        }
        if self.inbound_buffer_bytes < MAX_FRAME_SIZE {
            return Err(CoreError::Config(format!(
                "inbound_buffer_bytes 至少为单帧上限 {MAX_FRAME_SIZE}"
            )));
        }
        if self.max_concurrent_inbound == 0
            || self.max_concurrent_streams == 0
            || self.event_queue_capacity == 0
        {
            return Err(CoreError::Config("并发/队列上限必须大于 0".into()));
        }
        if self.group_id.is_empty() || self.group_id.len() > 128 {
            return Err(CoreError::Config("group_id 长度必须在 1..=128".into()));
        }
        Ok(())
    }
}

/// 上报给上层的入站事件。
///
/// 持有该帧占用的入站缓冲额度；**处理完毕后 drop**，额度才会归还。
#[derive(Debug)]
pub struct InboundEvent {
    /// 传输事件。
    pub event: TransportEvent,
    _budget: Option<OwnedSemaphorePermit>,
}

impl InboundEvent {
    fn control(event: TransportEvent) -> Self {
        Self {
            event,
            _budget: None,
        }
    }
}

/// 重复连接被关闭前的宽限期，让已经在途的帧有机会送达。
const DUPLICATE_GRACE: Duration = Duration::from_secs(2);

struct ConnEntry {
    conn: Connection,
    /// 本端是否为拨号方。
    we_dialed: bool,
}

struct Inner {
    endpoint: Endpoint,
    auth: LocalAuth,
    local_peer_id: PeerId,
    authorizer: Arc<dyn PeerAuthorizer>,
    client_config: quinn::ClientConfig,
    config: QuicTransportConfig,
    conns: Mutex<HashMap<PeerId, ConnEntry>>,
    addrs: Mutex<HashMap<PeerId, SocketAddr>>,
    /// 每个 peer 一把拨号锁，避免并发拨号同一 peer。
    dial_locks: Mutex<HashMap<PeerId, Arc<tokio::sync::Mutex<()>>>>,
    events: mpsc::Sender<InboundEvent>,
    inbound_conns: Arc<Semaphore>,
    inbound_bytes: Arc<Semaphore>,
    cancel: CancellationToken,
}

/// 经设备认证的 QUIC 传输。实现 [`SyncTransport`]。
#[derive(Clone)]
pub struct QuicTransport {
    inner: Arc<Inner>,
}

impl QuicTransport {
    /// 绑定端点并开始接受连接。
    ///
    /// 返回传输实例与入站事件接收端。接收端必须被持续消费（通常由
    /// `tacit-session` 的 `SyncNode` 负责），否则入站流会因反压而停顿。
    pub async fn bind(
        config: QuicTransportConfig,
        identity: Arc<DeviceIdentity>,
        authorizer: Arc<dyn PeerAuthorizer>,
    ) -> CoreResult<(Self, mpsc::Receiver<InboundEvent>)> {
        config.validate()?;
        let mut transport =
            build_transport_config(config.idle_timeout_secs, config.keep_alive_interval_secs)?;
        transport
            .max_concurrent_uni_streams(quinn::VarInt::from_u32(config.max_concurrent_streams));
        // 只允许一条入站双向流（认证流）。
        transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(1));
        let transport = Arc::new(transport);

        let server_config = make_peer_server_config(transport.clone())?;
        let client_config = make_peer_client_config(transport)?;
        let endpoint = Endpoint::server(server_config, config.listen_addr)
            .map_err(|e| CoreError::Transport(format!("绑定 QUIC endpoint 失败: {e}")))?;

        let (tx, rx) = mpsc::channel(config.event_queue_capacity);
        let local_peer_id = identity.peer_id();
        let inner = Arc::new(Inner {
            endpoint,
            auth: LocalAuth {
                identity,
                group_id: config.group_id.as_bytes().to_vec(),
                timeout: Duration::from_secs(config.auth_timeout_secs),
            },
            local_peer_id,
            authorizer,
            client_config,
            conns: Mutex::new(HashMap::new()),
            addrs: Mutex::new(HashMap::new()),
            dial_locks: Mutex::new(HashMap::new()),
            events: tx,
            inbound_conns: Arc::new(Semaphore::new(config.max_concurrent_inbound)),
            inbound_bytes: Arc::new(Semaphore::new(config.inbound_buffer_bytes)),
            cancel: CancellationToken::new(),
            config,
        });
        tokio::spawn(accept_loop(inner.clone()));
        info!(addr = ?inner.endpoint.local_addr().ok(), peer = %inner.local_peer_id, "QUIC 传输已启动");
        Ok((Self { inner }, rx))
    }

    /// 本地监听地址。
    pub fn local_addr(&self) -> CoreResult<SocketAddr> {
        self.inner
            .endpoint
            .local_addr()
            .map_err(|e| CoreError::Transport(format!("获取本地地址失败: {e}")))
    }

    /// 本机 PeerId（由设备身份派生）。
    pub fn local_peer_id(&self) -> &PeerId {
        &self.inner.local_peer_id
    }

    /// 记录 peer 的可拨号地址（拨号时会校验对端身份确为该 peer）。
    pub fn set_peer_addr(&self, peer_id: PeerId, addr: SocketAddr) {
        self.inner.addrs.lock().insert(peer_id, addr);
    }

    /// 移除 peer 的拨号地址。
    pub fn remove_peer_addr(&self, peer_id: &PeerId) {
        self.inner.addrs.lock().remove(peer_id);
    }

    /// peer 的已知地址（配置的或从入站连接学到的）。
    pub fn peer_addr(&self, peer_id: &PeerId) -> Option<SocketAddr> {
        self.inner.addrs.lock().get(peer_id).copied()
    }

    /// 是否已与 peer 建立经认证的连接。
    pub fn is_connected(&self, peer_id: &PeerId) -> bool {
        self.inner
            .conns
            .lock()
            .get(peer_id)
            .is_some_and(|e| e.conn.close_reason().is_none())
    }

    /// 当前已认证连接的 peer 列表。
    pub fn connected_peers(&self) -> Vec<PeerId> {
        self.inner
            .conns
            .lock()
            .iter()
            .filter(|(_, e)| e.conn.close_reason().is_none())
            .map(|(p, _)| p.clone())
            .collect()
    }

    /// 拨号并认证指定 peer。对端认证出的身份必须正是 `peer_id`，否则断开。
    pub async fn connect(&self, peer_id: &PeerId, addr: SocketAddr) -> CoreResult<()> {
        let lock = {
            let mut locks = self.inner.dial_locks.lock();
            locks
                .entry(peer_id.clone())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                .clone()
        };
        let _guard = lock.lock().await;
        if self.is_connected(peer_id) {
            return Ok(());
        }
        let authed = dial(&self.inner, addr).await?;
        if authed != *peer_id {
            return Err(CoreError::Crypto(format!(
                "地址 {addr} 上的设备是 {authed}，而不是期望的 {peer_id}"
            )));
        }
        self.inner.addrs.lock().insert(peer_id.clone(), addr);
        Ok(())
    }

    /// 拨号任意已授权设备，返回其 PeerId（用于只知道地址的场景）。
    pub async fn connect_addr(&self, addr: SocketAddr) -> CoreResult<PeerId> {
        let peer = dial(&self.inner, addr).await?;
        self.inner.addrs.lock().insert(peer.clone(), addr);
        Ok(peer)
    }

    /// 关闭与 peer 的连接（不删除其地址）。读循环随后会上报 `PeerOffline`。
    pub fn close_peer(&self, peer_id: &PeerId) {
        if let Some(entry) = self.inner.conns.lock().get(peer_id) {
            entry.conn.close(CLOSE_NORMAL.into(), b"close_peer");
        }
    }

    /// Force a TLS 1-RTT key update on every open connection (used after a
    /// revocation as defence in depth: the new traffic keys are derived forward
    /// from the current ones, so the old ones are discarded).
    pub fn rekey_all(&self) -> usize {
        let conns = self.inner.conns.lock();
        for entry in conns.values() {
            entry.conn.force_key_update();
        }
        conns.len()
    }

    /// 关闭全部连接（网络切换时使用），保留地址以便重连。
    pub fn close_all(&self) {
        for entry in self.inner.conns.lock().values() {
            entry.conn.close(CLOSE_NORMAL.into(), b"close_all");
        }
    }

    /// 优雅关闭：停止接受新连接，关闭所有连接并等待对端确认（最多 `grace`）。
    pub async fn shutdown(&self, grace: Duration) {
        self.inner.cancel.cancel();
        self.inner
            .endpoint
            .close(CLOSE_SHUTDOWN.into(), b"shutdown");
        self.inner.conns.lock().clear();
        if tokio::time::timeout(grace, self.inner.endpoint.wait_idle())
            .await
            .is_err()
        {
            warn!("QUIC endpoint 未在宽限期内空闲，强制退出");
        }
    }

    async fn send_frame(
        &self,
        peer_id: &PeerId,
        bytes: Vec<u8>,
        priority: Priority,
    ) -> CoreResult<()> {
        if bytes.len() > MAX_FRAME_SIZE {
            return Err(CoreError::Transport(format!(
                "帧大小 {} 超过上限 {MAX_FRAME_SIZE}",
                bytes.len()
            )));
        }
        let conn = self.connection_for(peer_id).await?;
        let op_timeout = Duration::from_secs(self.inner.config.stream_op_timeout_secs);
        let fut = async {
            let mut stream = conn
                .open_uni()
                .await
                .map_err(|e| CoreError::Transport(format!("打开流失败: {e}")))?;
            let quic_priority = match priority {
                Priority::High => 2,
                Priority::Medium => 1,
                Priority::Low => 0,
            };
            // 优先级只是调度提示，设置失败（流已重置）由后续写入报告。
            let _ = stream.set_priority(quic_priority);
            let len =
                u32::try_from(bytes.len()).map_err(|_| CoreError::Transport("帧过大".into()))?;
            stream
                .write_all(&len.to_be_bytes())
                .await
                .map_err(|e| CoreError::Transport(format!("写入失败: {e}")))?;
            stream
                .write_all(&bytes)
                .await
                .map_err(|e| CoreError::Transport(format!("写入失败: {e}")))?;
            stream
                .finish()
                .map_err(|e| CoreError::Transport(format!("finish 失败: {e}")))
        };
        tokio::time::timeout(op_timeout, fut)
            .await
            .map_err(|_| CoreError::Transport("QUIC 流操作超时".into()))?
    }

    /// 发送路径只使用已建立的连接，**不**在这里拨号：拨号由上层带退避的调度器负责，
    /// 否则一个离线 peer 会让每个待发动作都卡满连接超时。
    async fn connection_for(&self, peer_id: &PeerId) -> CoreResult<Connection> {
        self.live_connection(peer_id)
            .ok_or_else(|| CoreError::Transport(format!("peer {peer_id} 未连接")))
    }

    fn live_connection(&self, peer_id: &PeerId) -> Option<Connection> {
        self.inner
            .conns
            .lock()
            .get(peer_id)
            .filter(|e| e.conn.close_reason().is_none())
            .map(|e| e.conn.clone())
    }
}

/// 拨号 + 认证 + 注册，返回对端 PeerId。
async fn dial(inner: &Arc<Inner>, addr: SocketAddr) -> CoreResult<PeerId> {
    if inner.cancel.is_cancelled() {
        return Err(CoreError::Transport("传输已关闭".into()));
    }
    let connecting = inner
        .endpoint
        .connect_with(inner.client_config.clone(), addr, "tacit")
        .map_err(|e| CoreError::Transport(format!("发起连接失败: {e}")))?;
    let conn = tokio::time::timeout(
        Duration::from_secs(inner.config.connect_timeout_secs),
        connecting,
    )
    .await
    .map_err(|_| CoreError::Transport(format!("连接 {addr} 超时")))?
    .map_err(|e| CoreError::Transport(format!("连接 {addr} 失败: {e}")))?;
    match authenticate_outbound(&conn, &inner.auth, inner.authorizer.as_ref()).await {
        Ok(peer) => {
            debug!(peer = %peer.peer_id, %addr, "出站连接认证成功");
            register(inner, conn, peer.peer_id.clone(), true);
            Ok(peer.peer_id)
        }
        Err(e) => {
            conn.close(CLOSE_UNAUTHORIZED.into(), b"unauthorized");
            Err(e)
        }
    }
}

async fn accept_loop(inner: Arc<Inner>) {
    loop {
        let incoming = tokio::select! {
            _ = inner.cancel.cancelled() => break,
            incoming = inner.endpoint.accept() => match incoming {
                Some(i) => i,
                None => break,
            },
        };
        // 未验证源地址的连接先走 Retry，防止伪造源地址的放大/耗尽攻击。
        if !incoming.remote_address_validated() {
            if let Err(e) = incoming.retry() {
                debug!(error = %e, "发送 QUIC Retry 失败");
            }
            continue;
        }
        let permit = match inner.inbound_conns.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                warn!(remote = %incoming.remote_address(), "入站连接数达到上限，拒绝");
                incoming.refuse();
                continue;
            }
        };
        let inner = inner.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let conn = match tokio::time::timeout(
                Duration::from_secs(inner.config.connect_timeout_secs),
                incoming,
            )
            .await
            {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => {
                    debug!(error = %e, "入站 QUIC 握手失败");
                    return;
                }
                Err(_) => {
                    debug!("入站 QUIC 握手超时");
                    return;
                }
            };
            let remote = conn.remote_address();
            match authenticate_inbound(&conn, &inner.auth, inner.authorizer.as_ref()).await {
                Ok(peer) => {
                    debug!(peer = %peer.peer_id, %remote, "入站连接认证成功");
                    // 单 socket 模型下对端源地址即其监听地址，记下来供断线后回拨。
                    inner
                        .addrs
                        .lock()
                        .entry(peer.peer_id.clone())
                        .or_insert(remote);
                    register(&inner, conn.clone(), peer.peer_id, false);
                    // 持有并发许可直到连接结束，限制同时存活的入站连接数。
                    conn.closed().await;
                }
                Err(e) => {
                    warn!(%remote, error = %e, "入站连接认证失败，断开");
                    let code = if matches!(e, CoreError::Crypto(_)) {
                        CLOSE_UNAUTHORIZED
                    } else {
                        CLOSE_PROTOCOL
                    };
                    conn.close(code.into(), b"unauthorized");
                }
            }
        });
    }
    debug!("QUIC accept 循环退出");
}

/// 确定性去重：同一对设备的两条连接中，保留 PeerId 较小一方拨出的那条。
fn preferred(local: &PeerId, remote: &PeerId, we_dialed: bool) -> bool {
    if we_dialed {
        local < remote
    } else {
        remote < local
    }
}

/// 注册已认证连接并启动其读循环。
fn register(inner: &Arc<Inner>, conn: Connection, peer: PeerId, we_dialed: bool) {
    let became_online = {
        let mut conns = inner.conns.lock();
        match conns.get(&peer) {
            Some(existing) if existing.conn.close_reason().is_none() => {
                if existing.conn.stable_id() == conn.stable_id() {
                    return;
                }
                let new_wins = if existing.we_dialed == we_dialed {
                    // 同方向的重连：新连接取代旧连接。
                    true
                } else {
                    preferred(&inner.local_peer_id, &peer, we_dialed)
                };
                if new_wins {
                    let old = conns.insert(
                        peer.clone(),
                        ConnEntry {
                            conn: conn.clone(),
                            we_dialed,
                        },
                    );
                    if let Some(old) = old {
                        if old.we_dialed == we_dialed {
                            old.conn.close(CLOSE_DUPLICATE.into(), b"superseded");
                        } else {
                            // 同时互拨：对端可能还没登记胜出的那条连接，立刻关闭
                            // 会让对端短暂认为我们下线。宽限期后再关。
                            let c = old.conn;
                            tokio::spawn(async move {
                                tokio::time::sleep(DUPLICATE_GRACE).await;
                                c.close(CLOSE_DUPLICATE.into(), b"duplicate");
                            });
                        }
                    }
                } else {
                    // 新连接落败：继续读完对端可能已经发出的帧，宽限期后关闭。
                    debug!(peer = %peer, "重复连接，保留既有连接");
                    tokio::spawn(read_loop(inner.clone(), conn.clone(), peer, false));
                    tokio::spawn(async move {
                        tokio::time::sleep(DUPLICATE_GRACE).await;
                        conn.close(CLOSE_DUPLICATE.into(), b"duplicate");
                    });
                    return;
                }
                false
            }
            _ => {
                conns.insert(
                    peer.clone(),
                    ConnEntry {
                        conn: conn.clone(),
                        we_dialed,
                    },
                );
                true
            }
        }
    };
    if became_online {
        info!(peer = %peer, we_dialed, "peer 已连接");
        if inner
            .events
            .try_send(InboundEvent::control(TransportEvent::PeerOnline {
                peer_id: peer.clone(),
            }))
            .is_err()
        {
            // 通道满：异步投递，保证 PeerOnline 不丢失。
            let tx = inner.events.clone();
            let p = peer.clone();
            tokio::spawn(async move {
                let _ = tx
                    .send(InboundEvent::control(TransportEvent::PeerOnline {
                        peer_id: p,
                    }))
                    .await;
            });
        }
    }
    tokio::spawn(read_loop(inner.clone(), conn, peer, true));
}

async fn read_loop(inner: Arc<Inner>, conn: Connection, peer: PeerId, tracked: bool) {
    loop {
        let stream = tokio::select! {
            _ = inner.cancel.cancelled() => break,
            s = conn.accept_uni() => s,
        };
        match stream {
            Ok(stream) => {
                tokio::spawn(read_frame(inner.clone(), stream, peer.clone()));
            }
            Err(e) => {
                debug!(peer = %peer, error = %e, "连接结束");
                break;
            }
        }
    }
    if !tracked {
        return;
    }
    // 只有当前登记的仍是这条连接时才算下线（被替换的旧连接关闭不影响在线状态）。
    let went_offline = {
        let mut conns = inner.conns.lock();
        match conns.get(&peer) {
            Some(e) if e.conn.stable_id() == conn.stable_id() => {
                conns.remove(&peer);
                true
            }
            _ => false,
        }
    };
    if went_offline && !inner.cancel.is_cancelled() {
        info!(peer = %peer, "peer 已断开");
        let _ = inner
            .events
            .send(InboundEvent::control(TransportEvent::PeerOffline {
                peer_id: peer,
            }))
            .await;
    }
}

async fn read_frame(inner: Arc<Inner>, mut stream: quinn::RecvStream, peer: PeerId) {
    let op_timeout = Duration::from_secs(inner.config.stream_op_timeout_secs);
    let result = tokio::time::timeout(op_timeout, async {
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).await.ok()?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > MAX_FRAME_SIZE {
            warn!(peer = %peer, len, "入站帧长度非法，丢弃");
            let _ = stream.stop(quinn::VarInt::from_u32(CLOSE_PROTOCOL));
            return None;
        }
        // 先申请字节额度再分配缓冲，保证所有在途入站帧的总内存有界。
        let permits = u32::try_from(len).ok()?;
        let budget = inner
            .inbound_bytes
            .clone()
            .acquire_many_owned(permits)
            .await
            .ok()?;
        let mut buf = vec![0u8; len];
        stream.read_exact(&mut buf).await.ok()?;
        Some((buf, budget))
    })
    .await;
    let Ok(Some((buf, budget))) = result else {
        return;
    };
    let event = if let Ok(wire) = tacit_transport::decode_data(&buf) {
        let mut frame = wire.to_data_frame();
        // actor_id 来自对端自述，不可信；以认证出的 PeerId 为准。
        frame.actor_id = peer.clone();
        TransportEvent::Data {
            peer_id: peer,
            frame,
        }
    } else {
        match tacit_transport::decode_control(&buf) {
            Ok((msg, _sid)) => TransportEvent::Control { peer_id: peer, msg },
            Err(e) => {
                warn!(peer = %peer, error = %e, len = buf.len(), "无法解码入站帧，丢弃");
                return;
            }
        }
    };
    drop(buf);
    let _ = inner
        .events
        .send(InboundEvent {
            event,
            _budget: Some(budget),
        })
        .await;
}

#[async_trait]
impl SyncTransport for QuicTransport {
    async fn send_data(
        &self,
        peer_id: &PeerId,
        frame: DataFrame,
        priority: Priority,
        _preferred_path: PathPreference,
    ) -> CoreResult<()> {
        let bytes = encode_data(
            &frame.doc_id,
            &frame.actor_id,
            frame.seq,
            frame.kind,
            &frame.payload,
            tacit_core::BatchFlag::Single,
            [0u8; 8],
        )
        .map_err(|e| CoreError::Serialize(format!("数据帧编码失败: {e}")))?;
        self.send_frame(peer_id, bytes, priority).await
    }

    async fn send_control(
        &self,
        peer_id: &PeerId,
        msg: ControlMsg,
        priority: Priority,
    ) -> CoreResult<()> {
        let bytes = encode_control(&msg, 0)
            .map_err(|e| CoreError::Serialize(format!("控制帧编码失败: {e}")))?;
        self.send_frame(peer_id, bytes, priority).await
    }

    async fn reconnect_peer(&self, peer_id: &PeerId) -> CoreResult<()> {
        self.close_peer(peer_id);
        let addr = self
            .peer_addr(peer_id)
            .ok_or_else(|| CoreError::Transport(format!("peer {peer_id} 地址未知")))?;
        self.connect(peer_id, addr).await
    }

    async fn notify_network_changed(&self, online: bool, _net_type: NetworkType) -> CoreResult<()> {
        // 网络切换后旧路径通常已失效：关闭全部连接，由上层的重连调度立即重拨。
        self.close_all();
        if !online {
            info!("网络离线，已关闭全部 QUIC 连接");
        }
        Ok(())
    }
}
