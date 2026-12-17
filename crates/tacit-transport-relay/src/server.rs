//! Relay 服务端。
//!
//! - 每个客户端一条 QUIC 连接、一条双向流；第一条消息必须是 `Register`。
//! - 准入：群组 HMAC + 设备签名 + nonce 防重放（见 [`crate::admission`]）。
//!   路由身份 = 由注册公钥派生的 PeerId，同一设备重复注册时新连接取代旧连接。
//! - 转发：`Incoming.from` 一律由服务端按连接的注册身份填写，客户端无法伪造。
//! - 资源边界：并发连接数、注册超时、单条消息大小、每个 peer 的令牌桶限流、
//!   每个 peer 的有界推送队列（满则 `Congested`，不阻塞其他 peer）。
//! - 周期清理：过期 admission nonce、长期不活跃 peer 的令牌桶。
//!
//! relay 看不到同步内容：转发的数据是设备间的端到端 Noise 密文（[`crate::e2e`]）。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use quinn::{Connection, Endpoint};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tacit_core::{CoreError, CoreResult, PeerId};
use tokio::sync::{mpsc, Semaphore};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::admission::{verify_proof, AdmissionNonceCache};
use crate::protocol::{read_message, write_message, ForwardStatus, RelayMessage, ALPN_RELAY};

/// Relay 服务端配置。
#[derive(Debug, Clone)]
pub struct RelayServerConfig {
    /// 监听地址。
    pub listen_addr: SocketAddr,
    /// Admission secret (group HMAC key). More secrets can be accepted at the same
    /// time (key rotation) via [`RelayServer::set_admission_secrets`].
    pub secret: Vec<u8>,
    /// admission proof 有效期（秒），也是允许的时钟误差。
    pub proof_max_age_secs: u64,
    /// 最大并发客户端连接。
    pub max_connections: usize,
    /// nonce 缓存容量。
    pub nonce_cache_capacity: usize,
    /// 注册超时。
    pub register_timeout: Duration,
    /// 每个 peer 令牌桶容量（字节）。
    pub rate_burst_bytes: f64,
    /// 每个 peer 令牌桶补充速率（字节/秒）。
    pub rate_bytes_per_sec: f64,
    /// 每个 peer 推送队列长度（消息数）。
    pub push_queue: usize,
    /// QUIC 空闲超时（秒）。
    pub idle_timeout_secs: u64,
    /// QUIC keep-alive（秒）。
    pub keep_alive_secs: u64,
    /// 周期清理间隔。
    pub cleanup_interval: Duration,
    /// Reject admission proofs issued before this server started (closes the replay
    /// window a restart would otherwise reopen, since the nonce cache is in memory).
    pub reject_proofs_before_start: bool,
}

impl RelayServerConfig {
    /// 以默认参数创建。
    pub fn new(listen_addr: SocketAddr, secret: Vec<u8>) -> Self {
        Self {
            listen_addr,
            secret,
            proof_max_age_secs: 60,
            max_connections: 1024,
            nonce_cache_capacity: 100_000,
            register_timeout: Duration::from_secs(10),
            rate_burst_bytes: 16.0 * 1024.0 * 1024.0,
            rate_bytes_per_sec: 2.0 * 1024.0 * 1024.0,
            push_queue: 1024,
            idle_timeout_secs: 60,
            keep_alive_secs: 15,
            cleanup_interval: Duration::from_secs(30),
            reject_proofs_before_start: true,
        }
    }

    fn validate(&self) -> CoreResult<()> {
        if self.secret.len() < 16 {
            return Err(CoreError::Config("relay secret 至少 16 字节".into()));
        }
        if self.max_connections == 0 || self.push_queue == 0 || self.nonce_cache_capacity == 0 {
            return Err(CoreError::Config("relay 上限参数必须大于 0".into()));
        }
        if self.rate_burst_bytes < crate::protocol::MAX_FORWARD_DATA as f64
            || self.rate_bytes_per_sec <= 0.0
        {
            return Err(CoreError::Config(
                "rate_burst_bytes 至少为单条转发上限，速率必须 > 0".into(),
            ));
        }
        if self.keep_alive_secs == 0 || self.keep_alive_secs >= self.idle_timeout_secs {
            return Err(CoreError::Config(
                "keep_alive_secs 必须 > 0 且 < idle_timeout_secs".into(),
            ));
        }
        Ok(())
    }
}

/// 令牌桶限流。
struct TokenBucket {
    tokens: f64,
    capacity: f64,
    rate: f64,
    last: Instant,
}

impl TokenBucket {
    fn new(capacity: f64, rate: f64) -> Self {
        Self {
            tokens: capacity,
            capacity,
            rate,
            last: Instant::now(),
        }
    }

    fn try_consume(&mut self, cost: f64) -> bool {
        let now = Instant::now();
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + dt * self.rate).min(self.capacity);
        self.last = now;
        if self.tokens >= cost {
            self.tokens -= cost;
            true
        } else {
            false
        }
    }
}

struct PeerConn {
    tx: mpsc::Sender<RelayMessage>,
    token: u64,
    conn: Connection,
    /// Fingerprint of the admission secret this connection registered with.
    secret_fp: [u8; 32],
}

fn secret_fingerprint(secret: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"tacit-relay-secret-fp");
    h.update(secret);
    h.finalize().into()
}

struct State {
    config: RelayServerConfig,
    /// Accepted admission secrets (rotation: new and not-yet-retired keys).
    secrets: parking_lot::RwLock<Vec<Vec<u8>>>,
    nonces: AdmissionNonceCache,
    peers: Mutex<HashMap<PeerId, PeerConn>>,
    buckets: Mutex<HashMap<PeerId, TokenBucket>>,
    next_token: AtomicU64,
    slots: Arc<Semaphore>,
    cancel: CancellationToken,
}

/// Relay 服务端。
pub struct RelayServer {
    endpoint: Endpoint,
    state: Arc<State>,
    cert: CertificateDer<'static>,
}

impl RelayServer {
    /// 用给定证书绑定。客户端需固定（pin）该证书。
    pub fn bind(
        config: RelayServerConfig,
        cert: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
    ) -> CoreResult<Self> {
        config.validate()?;
        let mut tls =
            rustls::ServerConfig::builder_with_provider(tacit_transport_quic::tls_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|e| CoreError::Crypto(format!("relay TLS 配置失败: {e}")))?
                .with_no_client_auth()
                .with_single_cert(vec![cert.clone()], key)
                .map_err(|e| CoreError::Crypto(format!("relay TLS 配置失败: {e}")))?;
        tls.alpn_protocols = vec![ALPN_RELAY.to_vec()];
        let quic = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
            .map_err(|e| CoreError::Crypto(format!("relay QUIC 配置失败: {e}")))?;
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic));
        let mut transport = tacit_transport_quic::build_transport_config(
            config.idle_timeout_secs,
            config.keep_alive_secs,
        )?;
        transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(1));
        transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(0));
        server_config.transport_config(Arc::new(transport));
        let endpoint = Endpoint::server(server_config, config.listen_addr)
            .map_err(|e| CoreError::Transport(format!("relay 绑定失败: {e}")))?;
        let nonce_ttl = config.proof_max_age_secs.saturating_mul(2);
        let state = Arc::new(State {
            nonces: if config.reject_proofs_before_start {
                AdmissionNonceCache::new(nonce_ttl, config.nonce_cache_capacity)
            } else {
                AdmissionNonceCache::without_floor(nonce_ttl, config.nonce_cache_capacity)
            },
            slots: Arc::new(Semaphore::new(config.max_connections)),
            secrets: parking_lot::RwLock::new(vec![config.secret.clone()]),
            config,
            peers: Mutex::new(HashMap::new()),
            buckets: Mutex::new(HashMap::new()),
            next_token: AtomicU64::new(1),
            cancel: CancellationToken::new(),
        });
        Ok(Self {
            endpoint,
            state,
            cert,
        })
    }

    /// 生成临时自签证书并绑定（测试 / 局域网临时 relay）。
    pub fn bind_ephemeral(config: RelayServerConfig) -> CoreResult<Self> {
        let (cert, key) = tacit_transport_quic::generate_self_signed_cert()?;
        Self::bind(config, cert, key)
    }

    /// 服务端证书（客户端用它做证书固定）。
    pub fn certificate(&self) -> CertificateDer<'static> {
        self.cert.clone()
    }

    /// 本地监听地址。
    pub fn local_addr(&self) -> CoreResult<SocketAddr> {
        self.endpoint
            .local_addr()
            .map_err(|e| CoreError::Transport(format!("获取本地地址失败: {e}")))
    }

    /// 当前在线（已注册）peer 数。
    pub fn online_count(&self) -> usize {
        self.state.peers.lock().len()
    }

    /// Replace the set of accepted admission secrets (group key rotation).
    ///
    /// New registrations must use one of `secrets`. Connections that registered with
    /// a secret that is no longer in the set are closed at once (close code 3,
    /// "admission key retired"), so a revoked device holding only a retired key loses
    /// relay access immediately rather than at its next reconnect. Returns the number
    /// of evicted connections.
    pub fn set_admission_secrets(&self, secrets: Vec<Vec<u8>>) -> CoreResult<usize> {
        if secrets.is_empty() || secrets.iter().any(|s| s.len() < 16) {
            return Err(CoreError::Config(
                "at least one admission secret of >= 16 bytes is required".into(),
            ));
        }
        let fps: Vec<[u8; 32]> = secrets.iter().map(|s| secret_fingerprint(s)).collect();
        *self.state.secrets.write() = secrets;
        let mut evicted = 0;
        self.state.peers.lock().retain(|peer, pc| {
            if fps.contains(&pc.secret_fp) {
                true
            } else {
                info!(peer = %peer, "admission key retired: closing relay connection");
                pc.conn.close(3u32.into(), b"admission key retired");
                evicted += 1;
                false
            }
        });
        Ok(evicted)
    }

    /// How many registered devices use each accepted admission secret, in the order
    /// of the current secret list. Lets an operator see when every remaining device
    /// has moved to a rotated key before retiring the old one.
    pub fn admission_secret_usage(&self) -> Vec<usize> {
        let fps: Vec<[u8; 32]> = self
            .state
            .secrets
            .read()
            .iter()
            .map(|s| secret_fingerprint(s))
            .collect();
        let peers = self.state.peers.lock();
        fps.iter()
            .map(|fp| peers.values().filter(|p| p.secret_fp == *fp).count())
            .collect()
    }

    /// Number of accepted admission secrets.
    pub fn admission_secret_count(&self) -> usize {
        self.state.secrets.read().len()
    }

    /// 当前 admission nonce 缓存条目数（监控用）。
    pub fn nonce_cache_len(&self) -> usize {
        self.state.nonces.len()
    }

    /// 运行接受循环直到 [`close`](Self::close)。
    pub async fn run(&self) {
        let cleanup = tokio::spawn(cleanup_loop(self.state.clone()));
        loop {
            let incoming = tokio::select! {
                _ = self.state.cancel.cancelled() => break,
                i = self.endpoint.accept() => i,
            };
            let Some(incoming) = incoming else { break };
            let Ok(permit) = self.state.slots.clone().try_acquire_owned() else {
                warn!("relay 连接数已达上限，拒绝新连接");
                incoming.refuse();
                continue;
            };
            let state = self.state.clone();
            tokio::spawn(async move {
                let _permit = permit;
                match incoming.await {
                    Ok(conn) => handle_connection(state, conn).await,
                    Err(e) => debug!(error = %e, "relay 客户端握手失败"),
                }
            });
        }
        cleanup.abort();
        debug!("relay 接受循环退出");
    }

    /// Graceful shutdown: stop accepting, tell clients the relay is closing and wait
    /// (bounded by `grace`) for connections to drain.
    pub async fn shutdown(&self, grace: Duration) {
        self.close();
        let _ = tokio::time::timeout(grace, self.endpoint.wait_idle()).await;
    }

    /// 关闭服务端。
    pub fn close(&self) {
        self.state.cancel.cancel();
        self.endpoint.close(0u32.into(), b"relay closing");
        self.state.peers.lock().clear();
    }
}

impl Drop for RelayServer {
    fn drop(&mut self) {
        self.state.cancel.cancel();
    }
}

async fn cleanup_loop(state: Arc<State>) {
    let mut tick = tokio::time::interval(state.config.cleanup_interval);
    loop {
        tokio::select! {
            _ = state.cancel.cancelled() => return,
            _ = tick.tick() => {}
        }
        state.nonces.cleanup();
        let online: Vec<PeerId> = state.peers.lock().keys().cloned().collect();
        let idle = Duration::from_secs(600);
        state
            .buckets
            .lock()
            .retain(|p, b| online.contains(p) || b.last.elapsed() < idle);
    }
}

async fn handle_connection(state: Arc<State>, conn: Connection) {
    let remote = conn.remote_address();
    let accepted = tokio::time::timeout(state.config.register_timeout, async {
        let (mut send, mut recv) = conn.accept_bi().await.ok()?;
        let first = read_message(&mut recv).await.ok()??;
        Some((send_first(&state, &mut send, first).await?, send, recv))
    })
    .await;
    let Ok(Some(((peer, fp), send, recv))) = accepted else {
        debug!(%remote, "relay 注册失败或超时");
        conn.close(1u32.into(), b"register failed");
        return;
    };
    serve_peer(state, conn, peer, fp, send, recv).await;
}

/// 处理第一条消息（必须是 Register）。成功返回注册身份。
async fn send_first(
    state: &State,
    send: &mut quinn::SendStream,
    first: RelayMessage,
) -> Option<(PeerId, [u8; 32])> {
    let RelayMessage::Register(proof) = first else {
        return None;
    };
    let verdict = {
        let secrets = state.secrets.read().clone();
        let mut last_err = None;
        let mut ok = None;
        for secret in &secrets {
            match verify_proof(&proof, secret, state.config.proof_max_age_secs) {
                Ok(peer) => {
                    ok = Some((peer, secret_fingerprint(secret)));
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        match ok {
            Some(v) => state
                .nonces
                .check_and_insert(&proof.nonce, proof.timestamp_ms)
                .map(|()| v),
            None => Err(last_err
                .unwrap_or_else(|| CoreError::Crypto("no admission secret configured".into()))),
        }
    };
    match verdict {
        Ok(v) => Some(v),
        Err(e) => {
            warn!(error = %e, "relay 拒绝注册");
            let _ = write_message(
                send,
                &RelayMessage::RegisterDenied {
                    reason: "admission denied".into(),
                },
            )
            .await;
            let _ = send.finish();
            None
        }
    }
}

async fn serve_peer(
    state: Arc<State>,
    conn: Connection,
    peer: PeerId,
    secret_fp: [u8; 32],
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
) {
    let (tx, mut rx) = mpsc::channel::<RelayMessage>(state.config.push_queue);
    let token = state.next_token.fetch_add(1, Ordering::Relaxed);
    // 先把 RegisterOk 与当前在线列表放进本连接队列，再公开本连接，保证顺序。
    let _ = tx.try_send(RelayMessage::RegisterOk);
    let others: Vec<PeerId> = {
        let mut peers = state.peers.lock();
        // The key may have been retired while this registration was being verified.
        if !state
            .secrets
            .read()
            .iter()
            .any(|k| secret_fingerprint(k) == secret_fp)
        {
            drop(peers);
            conn.close(3u32.into(), b"admission key retired");
            return;
        }
        let others: Vec<PeerId> = peers.keys().filter(|p| **p != peer).cloned().collect();
        if let Some(old) = peers.insert(
            peer.clone(),
            PeerConn {
                tx: tx.clone(),
                token,
                conn: conn.clone(),
                secret_fp,
            },
        ) {
            debug!(peer = %peer, "同一设备重新注册，关闭旧连接");
            old.conn.close(2u32.into(), b"superseded");
        }
        for p in &others {
            if let Some(pc) = peers.get(p) {
                let _ = pc.tx.try_send(RelayMessage::PeerOnline {
                    peer_id: peer.clone(),
                });
            }
        }
        others
    };
    for p in others {
        let _ = tx.try_send(RelayMessage::PeerOnline { peer_id: p });
    }
    info!(peer = %peer, "relay peer 已注册");

    let writer = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if write_message(&mut send, &msg).await.is_err() {
                break;
            }
        }
        let _ = send.finish();
    });

    loop {
        let msg = tokio::select! {
            _ = state.cancel.cancelled() => break,
            m = read_message(&mut recv) => m,
        };
        match msg {
            Ok(Some(RelayMessage::Forward { id, target, data })) => {
                let status = route(&state, &peer, &target, data);
                if tx
                    .send(RelayMessage::ForwardResult { id, status })
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Ok(Some(RelayMessage::Ping(n))) => {
                if tx.send(RelayMessage::Pong(n)).await.is_err() {
                    break;
                }
            }
            Ok(Some(other)) => {
                debug!(peer = %peer, msg = ?std::mem::discriminant(&other), "relay 收到非法消息，断开");
                conn.close(1u32.into(), b"protocol violation");
                break;
            }
            Ok(None) => break,
            Err(e) => {
                debug!(peer = %peer, error = %e, "relay 读取失败");
                conn.close(1u32.into(), b"protocol error");
                break;
            }
        }
    }
    drop(tx);
    writer.abort();
    let removed = {
        let mut peers = state.peers.lock();
        if peers.get(&peer).is_some_and(|pc| pc.token == token) {
            peers.remove(&peer);
            for pc in peers.values() {
                let _ = pc.tx.try_send(RelayMessage::PeerOffline {
                    peer_id: peer.clone(),
                });
            }
            true
        } else {
            false
        }
    };
    if removed {
        info!(peer = %peer, "relay peer 已下线");
    }
}

fn route(state: &State, from: &PeerId, target: &PeerId, data: Vec<u8>) -> ForwardStatus {
    if from == target {
        return ForwardStatus::Rejected;
    }
    let allowed = {
        let mut buckets = state.buckets.lock();
        buckets
            .entry(from.clone())
            .or_insert_with(|| {
                TokenBucket::new(
                    state.config.rate_burst_bytes,
                    state.config.rate_bytes_per_sec,
                )
            })
            .try_consume(data.len().max(1) as f64)
    };
    if !allowed {
        return ForwardStatus::RateLimited;
    }
    let peers = state.peers.lock();
    let Some(pc) = peers.get(target) else {
        return ForwardStatus::Offline;
    };
    match pc.tx.try_send(RelayMessage::Incoming {
        from: from.clone(),
        data,
    }) {
        Ok(()) => ForwardStatus::Ok,
        Err(mpsc::error::TrySendError::Full(_)) => ForwardStatus::Congested,
        Err(mpsc::error::TrySendError::Closed(_)) => ForwardStatus::Offline,
    }
}
