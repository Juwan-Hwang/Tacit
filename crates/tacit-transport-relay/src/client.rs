//! Relay 客户端传输：经不可信 relay 的端到端认证加密同步通道。
//!
//! [`RelayTransport`] 实现 [`SyncTransport`]，可与 QUIC 直连并列作为 `SyncNode`
//! 的回退路径（两台设备无法直连——不同 NAT / 网络——时自动经 relay 同步）。
//!
//! - 与 relay：单条 QUIC 连接、单条双向流；服务端证书固定（pin）；
//!   注册用 [`crate::admission`] 证明群组成员资格与设备身份。
//! - 与对端：[`crate::e2e`] 在 relay 之上跑 Noise_XX，经 [`PeerAuthorizer`]
//!   授权后才交换数据；relay 只看到密文。
//! - 后台监督任务负责断线重连（带抖动的指数退避）；relay 断开时上报所有经 relay
//!   可达 peer 的 `PeerOffline`。
//! - 所有出站消息经单一写任务按序写出，保证握手消息先于数据。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use quinn::Endpoint;
use rustls::pki_types::CertificateDer;
use tacit_core::{CoreError, CoreResult, DataFrame, NetworkType, PeerId, Priority};
use tacit_crypto::DeviceIdentity;
use tacit_transport::{
    decode_authenticated_frame, encode_control, encode_data_frame, ControlMsg, PathPreference,
    SyncTransport, TransportEvent, MAX_FRAME_SIZE,
};
use tacit_transport_quic::PeerAuthorizer;
use tokio::sync::{mpsc, oneshot, Notify};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::admission::generate_proof;
use crate::e2e::E2eManager;
use crate::protocol::{read_message, write_message, ForwardStatus, RelayMessage, ALPN_RELAY};

/// Relay 客户端配置。
#[derive(Debug, Clone)]
pub struct RelayClientConfig {
    /// relay 地址。
    pub relay_addr: SocketAddr,
    /// relay 服务端证书（固定，不走 WebPKI）。
    pub server_cert: CertificateDer<'static>,
    /// relay 群组共享密钥。
    pub secret: Vec<u8>,
    /// 设备群组标识（写入 E2E Noise prologue，须与 QUIC 一致）。
    pub group_id: String,
    /// 等待 E2E 会话建立 / 转发结果的超时。
    pub op_timeout: Duration,
    /// 重连退避下限。
    pub reconnect_min: Duration,
    /// 重连退避上限。
    pub reconnect_max: Duration,
    /// 入站事件通道容量。
    pub event_queue_capacity: usize,
    /// Optional cover traffic: about once per interval (randomised ±50%) send each
    /// peer with an established session an empty, padded, authenticated frame that
    /// the receiver discards. Hides idle periods and the timing of real edits from
    /// the relay at the cost of bandwidth and battery. `None` (default) disables it.
    pub cover_traffic: Option<Duration>,
}

impl RelayClientConfig {
    /// 以默认参数创建。
    pub fn new(
        relay_addr: SocketAddr,
        server_cert: CertificateDer<'static>,
        secret: Vec<u8>,
        group_id: impl Into<String>,
    ) -> Self {
        Self {
            relay_addr,
            server_cert,
            secret,
            group_id: group_id.into(),
            op_timeout: Duration::from_secs(10),
            reconnect_min: Duration::from_millis(250),
            reconnect_max: Duration::from_secs(30),
            event_queue_capacity: 256,
            cover_traffic: None,
        }
    }
}

struct Link {
    out: mpsc::Sender<RelayMessage>,
    conn: quinn::Connection,
}

struct Inner {
    config: RelayClientConfig,
    identity: Arc<DeviceIdentity>,
    authorizer: Arc<dyn PeerAuthorizer>,
    e2e: E2eManager,
    endpoint: Endpoint,
    client_config: quinn::ClientConfig,
    link: Mutex<Option<Link>>,
    /// Admission secrets to try, in order (current key first; older keys remain as
    /// fallbacks until the relay operator retires them).
    secrets: Mutex<Vec<Vec<u8>>>,
    pending: Mutex<HashMap<u64, oneshot::Sender<ForwardStatus>>>,
    next_id: AtomicU64,
    events: mpsc::Sender<TransportEvent>,
    session_changed: Notify,
    link_changed: Notify,
    cancel: CancellationToken,
}

/// 经 relay 的端到端加密传输。可廉价克隆。
#[derive(Clone)]
pub struct RelayTransport {
    inner: Arc<Inner>,
}

impl RelayTransport {
    /// 启动客户端：后台连接 relay（失败自动重试），返回传输与入站事件接收端。
    pub fn start(
        config: RelayClientConfig,
        identity: Arc<DeviceIdentity>,
        authorizer: Arc<dyn PeerAuthorizer>,
    ) -> CoreResult<(Self, mpsc::Receiver<TransportEvent>)> {
        if config.reconnect_min.is_zero() || config.reconnect_min > config.reconnect_max {
            return Err(CoreError::Config(
                "reconnect_min 必须 > 0 且 ≤ reconnect_max".into(),
            ));
        }
        if config.event_queue_capacity == 0 {
            return Err(CoreError::Config("event_queue_capacity 必须 > 0".into()));
        }
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(config.server_cert.clone())
            .map_err(|e| CoreError::Crypto(format!("relay 证书无效: {e}")))?;
        let mut tls =
            rustls::ClientConfig::builder_with_provider(tacit_transport_quic::tls_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|e| CoreError::Crypto(format!("relay TLS 配置失败: {e}")))?
                .with_root_certificates(roots)
                .with_no_client_auth();
        tls.alpn_protocols = vec![ALPN_RELAY.to_vec()];
        let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
            .map_err(|e| CoreError::Crypto(format!("relay QUIC 配置失败: {e}")))?;
        let mut client_config = quinn::ClientConfig::new(Arc::new(quic));
        client_config.transport_config(tacit_transport_quic::make_transport_config(60, 15)?);
        let bind: SocketAddr = if config.relay_addr.is_ipv6() {
            SocketAddr::from(([0u16; 8], 0))
        } else {
            SocketAddr::from(([0u8; 4], 0))
        };
        let endpoint = Endpoint::client(bind)
            .map_err(|e| CoreError::Transport(format!("创建 relay endpoint 失败: {e}")))?;
        let e2e = E2eManager::new(identity.clone(), authorizer.clone(), &config.group_id)?;
        let initial_secrets = vec![config.secret.clone()];
        let (tx, rx) = mpsc::channel(config.event_queue_capacity);
        let inner = Arc::new(Inner {
            config,
            identity,
            authorizer,
            e2e,
            endpoint,
            client_config,
            link: Mutex::new(None),
            secrets: Mutex::new(initial_secrets),
            pending: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            events: tx,
            session_changed: Notify::new(),
            link_changed: Notify::new(),
            cancel: CancellationToken::new(),
        });
        tokio::spawn(supervisor(inner.clone()));
        if let Some(every) = inner.config.cover_traffic {
            tokio::spawn(cover_loop(inner.clone(), every));
        }
        Ok((Self { inner }, rx))
    }

    /// 是否已注册到 relay。
    pub fn is_relay_connected(&self) -> bool {
        self.inner.link.lock().is_some()
    }

    /// 是否已与 peer 建立经 relay 的 E2E 会话。
    pub fn is_peer_reachable(&self, peer: &PeerId) -> bool {
        self.inner.e2e.is_established(peer)
    }

    /// 经 relay 可达的 peer。
    pub fn reachable_peers(&self) -> Vec<PeerId> {
        self.inner.e2e.established_peers()
    }

    /// 等待与 relay 的连接就绪（测试 / 启动时使用）。
    pub async fn wait_relay_connected(&self, timeout: Duration) -> CoreResult<()> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.inner.link_changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_relay_connected() {
                return Ok(());
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return Err(CoreError::Transport("等待 relay 连接超时".into()));
            }
        }
    }

    /// 确保与 peer 的 E2E 会话已建立（必要时发起握手并等待）。
    pub async fn ensure_session(&self, peer: &PeerId) -> CoreResult<()> {
        let deadline = tokio::time::Instant::now() + self.inner.config.op_timeout;
        loop {
            let notified = self.inner.session_changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.inner.e2e.is_established(peer) {
                return Ok(());
            }
            self.inner.initiate(peer);
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return Err(CoreError::Transport(format!(
                    "经 relay 与 {peer} 建立 E2E 会话超时"
                )));
            }
        }
    }

    /// Switch to a new set of admission secrets (group key rotation): `secrets[0]`
    /// is tried first, the rest are fallbacks while the relay still accepts them.
    /// The current relay link is closed so the device re-registers at once; this also
    /// re-keys every end-to-end session (they are re-established with fresh Noise
    /// handshakes on the new link).
    pub fn set_admission_secrets(&self, secrets: Vec<Vec<u8>>) -> CoreResult<()> {
        if secrets.is_empty() || secrets.iter().any(|s| s.is_empty()) {
            return Err(CoreError::Config(
                "admission secrets must not be empty".into(),
            ));
        }
        *self.inner.secrets.lock() = secrets;
        self.rekey_sessions();
        Ok(())
    }

    /// Drop every end-to-end session and re-register with the relay, so all relay
    /// sessions are re-established with fresh handshakes (used after a revocation).
    pub fn rekey_sessions(&self) {
        if let Some(link) = self.inner.link.lock().as_ref() {
            link.conn.close(0u32.into(), b"rekey");
        }
    }

    /// 丢弃与 peer 的 E2E 会话（例如设备被撤销）。
    pub fn close_peer(&self, peer: &PeerId) {
        if self.inner.e2e.drop_peer(peer) {
            let _ = self.inner.events.try_send(TransportEvent::PeerOffline {
                peer_id: peer.clone(),
            });
        }
    }

    /// 断开 relay 并停止后台任务。
    pub async fn shutdown(&self) {
        self.inner.cancel.cancel();
        if let Some(link) = self.inner.link.lock().take() {
            link.conn.close(0u32.into(), b"shutdown");
        }
        let _ = tokio::time::timeout(Duration::from_secs(1), self.inner.endpoint.wait_idle()).await;
    }

    async fn send_frame(&self, peer: &PeerId, bytes: Vec<u8>) -> CoreResult<()> {
        if bytes.len() > MAX_FRAME_SIZE {
            return Err(CoreError::Transport("帧超过上限".into()));
        }
        self.ensure_session(peer).await?;
        let wires = self.inner.e2e.seal(peer, &bytes)?;
        let out = self
            .inner
            .link
            .lock()
            .as_ref()
            .map(|l| l.out.clone())
            .ok_or_else(|| CoreError::Transport("未连接 relay".into()))?;
        let mut waits = Vec::with_capacity(wires.len());
        for data in wires {
            let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
            let (tx, rx) = oneshot::channel();
            self.inner.pending.lock().insert(id, tx);
            out.send(RelayMessage::Forward {
                id,
                target: peer.clone(),
                data,
            })
            .await
            .map_err(|_| CoreError::Transport("relay 连接已关闭".into()))?;
            waits.push((id, rx));
        }
        let timeout = self.inner.config.op_timeout;
        for (id, rx) in waits {
            let res = tokio::time::timeout(timeout, rx).await;
            self.inner.pending.lock().remove(&id);
            match res {
                Ok(Ok(ForwardStatus::Ok)) => {}
                Ok(Ok(status)) => {
                    return Err(CoreError::Transport(format!("relay 转发失败: {status:?}")))
                }
                Ok(Err(_)) => return Err(CoreError::Transport("relay 连接已断开".into())),
                Err(_) => return Err(CoreError::Transport("relay 转发确认超时".into())),
            }
        }
        Ok(())
    }
}

impl Inner {
    fn out(&self) -> Option<mpsc::Sender<RelayMessage>> {
        self.link.lock().as_ref().map(|l| l.out.clone())
    }

    /// 发起握手（若需要），HS1 按序入队。
    fn initiate(&self, peer: &PeerId) {
        let Some(out) = self.out() else { return };
        match self.e2e.start_handshake(peer) {
            Ok(Some(hs1)) => {
                let id = self.next_id.fetch_add(1, Ordering::Relaxed);
                if out
                    .try_send(RelayMessage::Forward {
                        id,
                        target: peer.clone(),
                        data: hs1,
                    })
                    .is_err()
                {
                    debug!(peer = %peer, "relay 出站队列满，握手稍后重试");
                }
            }
            Ok(None) => {}
            Err(e) => debug!(peer = %peer, error = %e, "发起 relay E2E 握手失败"),
        }
    }

    async fn emit(&self, ev: TransportEvent) {
        let _ = self.events.send(ev).await;
    }
}

fn jitter(d: Duration) -> Duration {
    let pct: u32 = rand::random::<u32>() % 41 + 80;
    d * pct / 100
}

/// Cover traffic: indistinguishable (to the relay) padded empty frames.
async fn cover_loop(inner: Arc<Inner>, every: Duration) {
    let every = every.max(Duration::from_millis(100));
    loop {
        let pct: u32 = rand::random::<u32>() % 101 + 50; // 50%..150%
        tokio::select! {
            _ = inner.cancel.cancelled() => return,
            _ = tokio::time::sleep(every * pct / 100) => {}
        }
        let Some(out) = inner.out() else { continue };
        for peer in inner.e2e.established_peers() {
            if let Some(data) = inner.e2e.seal_cover(&peer) {
                let id = inner.next_id.fetch_add(1, Ordering::Relaxed);
                let _ = out.try_send(RelayMessage::Forward {
                    id,
                    target: peer,
                    data,
                });
            }
        }
    }
}

async fn supervisor(inner: Arc<Inner>) {
    let mut backoff = inner.config.reconnect_min;
    while !inner.cancel.is_cancelled() {
        match connect(&inner).await {
            Ok((conn, send, recv)) => {
                backoff = inner.config.reconnect_min;
                run_link(&inner, conn, send, recv).await;
            }
            Err(e) => debug!(error = %e, addr = %inner.config.relay_addr, "连接 relay 失败"),
        }
        if inner.cancel.is_cancelled() {
            break;
        }
        let wait = jitter(backoff);
        backoff = (backoff * 2).min(inner.config.reconnect_max);
        tokio::select! {
            _ = inner.cancel.cancelled() => break,
            _ = tokio::time::sleep(wait) => {}
        }
    }
    debug!("relay 监督任务退出");
}

/// Register with the first admission secret the relay accepts.
async fn connect(
    inner: &Arc<Inner>,
) -> CoreResult<(quinn::Connection, quinn::SendStream, quinn::RecvStream)> {
    let secrets = inner.secrets.lock().clone();
    let mut last = CoreError::Config("no admission secret".into());
    for (i, secret) in secrets.iter().enumerate() {
        match connect_with_secret(inner, secret).await {
            Ok(v) => {
                if i > 0 {
                    warn!(
                        index = i,
                        "relay accepted only an older admission key; the relay operator has not installed the current one yet"
                    );
                }
                return Ok(v);
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

async fn connect_with_secret(
    inner: &Arc<Inner>,
    secret: &[u8],
) -> CoreResult<(quinn::Connection, quinn::SendStream, quinn::RecvStream)> {
    let timeout = inner.config.op_timeout;
    let conn = tokio::time::timeout(
        timeout,
        inner
            .endpoint
            .connect_with(
                inner.client_config.clone(),
                inner.config.relay_addr,
                "tacit",
            )
            .map_err(|e| CoreError::Transport(format!("发起 relay 连接失败: {e}")))?,
    )
    .await
    .map_err(|_| CoreError::Transport("连接 relay 超时".into()))?
    .map_err(|e| CoreError::Transport(format!("连接 relay 失败: {e}")))?;
    let fut = async {
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| CoreError::Transport(format!("打开 relay 流失败: {e}")))?;
        let proof = generate_proof(&inner.identity, secret)?;
        write_message(&mut send, &RelayMessage::Register(proof)).await?;
        match read_message(&mut recv).await? {
            Some(RelayMessage::RegisterOk) => Ok((send, recv)),
            Some(RelayMessage::RegisterDenied { reason }) => {
                Err(CoreError::Transport(format!("relay 拒绝注册: {reason}")))
            }
            _ => Err(CoreError::Transport("relay 注册响应非法".into())),
        }
    };
    match tokio::time::timeout(timeout, fut).await {
        Ok(Ok((send, recv))) => Ok((conn, send, recv)),
        Ok(Err(e)) => {
            conn.close(0u32.into(), b"register failed");
            Err(e)
        }
        Err(_) => {
            conn.close(0u32.into(), b"register timeout");
            Err(CoreError::Transport("relay 注册超时".into()))
        }
    }
}

async fn run_link(
    inner: &Arc<Inner>,
    conn: quinn::Connection,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
) {
    let (out_tx, mut out_rx) = mpsc::channel::<RelayMessage>(1024);
    *inner.link.lock() = Some(Link {
        out: out_tx.clone(),
        conn: conn.clone(),
    });
    inner.link_changed.notify_waiters();
    info!(relay = %inner.config.relay_addr, "已注册到 relay");
    let writer_conn = conn.clone();
    let writer = tokio::spawn(async move {
        while let Some(m) = out_rx.recv().await {
            if write_message(&mut send, &m).await.is_err() {
                writer_conn.close(0u32.into(), b"write failed");
                break;
            }
        }
    });

    loop {
        let msg = tokio::select! {
            _ = inner.cancel.cancelled() => break,
            m = read_message(&mut recv) => m,
        };
        let msg = match msg {
            Ok(Some(m)) => m,
            Ok(None) => break,
            Err(e) => {
                debug!(error = %e, "relay 连接读取失败");
                break;
            }
        };
        match msg {
            RelayMessage::Incoming { from, data } => {
                let o = inner.e2e.on_incoming(&from, &data);
                for reply in o.replies {
                    let id = inner.next_id.fetch_add(1, Ordering::Relaxed);
                    let _ = out_tx.try_send(RelayMessage::Forward {
                        id,
                        target: from.clone(),
                        data: reply,
                    });
                }
                if o.lost {
                    inner
                        .emit(TransportEvent::PeerOffline {
                            peer_id: from.clone(),
                        })
                        .await;
                    inner.initiate(&from);
                }
                if o.established {
                    inner.session_changed.notify_waiters();
                    inner
                        .emit(TransportEvent::PeerOnline {
                            peer_id: from.clone(),
                        })
                        .await;
                }
                for plain in o.delivered {
                    match decode_authenticated_frame(&from, &plain) {
                        Ok(ev) => inner.emit(ev).await,
                        Err(e) => warn!(peer = %from, error = %e, "relay 入站帧解码失败，丢弃"),
                    }
                }
            }
            RelayMessage::ForwardResult { id, status } => {
                if let Some(tx) = inner.pending.lock().remove(&id) {
                    let _ = tx.send(status);
                }
            }
            RelayMessage::PeerOnline { peer_id } => {
                if peer_id != inner.identity.peer_id() && inner.authorizer.is_trusted_peer(&peer_id)
                {
                    inner.initiate(&peer_id);
                }
            }
            RelayMessage::PeerOffline { peer_id } => {
                if inner.e2e.drop_peer(&peer_id) {
                    inner.session_changed.notify_waiters();
                    inner.emit(TransportEvent::PeerOffline { peer_id }).await;
                }
            }
            RelayMessage::Pong(_) => {}
            other => {
                debug!(msg = ?std::mem::discriminant(&other), "relay 下发了非法消息，断开");
                break;
            }
        }
    }

    // 链路结束：清理状态并上报离线。
    inner.link.lock().take();
    inner.link_changed.notify_waiters();
    conn.close(0u32.into(), b"link closed");
    writer.abort();
    inner.pending.lock().clear();
    for p in inner.e2e.clear() {
        inner.emit(TransportEvent::PeerOffline { peer_id: p }).await;
    }
    inner.session_changed.notify_waiters();
    info!(relay = %inner.config.relay_addr, "relay 链路断开");
}

#[async_trait]
impl SyncTransport for RelayTransport {
    async fn send_data(
        &self,
        peer_id: &PeerId,
        frame: DataFrame,
        _priority: Priority,
        _preferred_path: PathPreference,
    ) -> CoreResult<()> {
        let bytes = encode_data_frame(&frame)
            .map_err(|e| CoreError::Serialize(format!("数据帧编码失败: {e}")))?;
        self.send_frame(peer_id, bytes).await
    }

    async fn send_control(
        &self,
        peer_id: &PeerId,
        msg: ControlMsg,
        _priority: Priority,
    ) -> CoreResult<()> {
        let bytes = encode_control(&msg, 0)
            .map_err(|e| CoreError::Serialize(format!("控制帧编码失败: {e}")))?;
        self.send_frame(peer_id, bytes).await
    }

    async fn reconnect_peer(&self, peer_id: &PeerId) -> CoreResult<()> {
        self.ensure_session(peer_id).await
    }

    async fn notify_network_changed(&self, online: bool, _net: NetworkType) -> CoreResult<()> {
        // 网络切换后旧 QUIC 路径通常失效：主动断开，监督任务会立即重连。
        if let Some(link) = self.inner.link.lock().as_ref() {
            link.conn.close(0u32.into(), b"network changed");
        }
        debug!(online, "relay: 网络变化，重建链路");
        Ok(())
    }
}
