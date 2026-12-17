//! SyncEngine：同步调度引擎。
//!
//! 实现 [`SyncEngine`] trait，处理 push/pull 会话、依赖等待、双水位计算。
//!
//! 设计要点：
//! - 同步外观、异步内核：trait 方法同步，内部产生 [`SyncAction`] 通过 channel 输出。
//! - 上层（ffi/集成层）消费 SyncAction，转换为实际传输调用。
//! - 不直接接触网络，便于单机回放测试。
//!
//! 调度流程（蓝图 177-187 行）：
//! 1. 发现 peer → on_peer_summary
//! 2. 交换 frontier → request_sync
//! 3. 优先同步 MetaDoc
//! 4. 按需拉 block
//! 5. 若 block frontier < expected_frontier，进入依赖等待队列
//! 6. 退避重试，直至满足预期或会话结束
//! 7. 达到条件时更新 ack 并评估 compaction

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use parking_lot::Mutex;
use tacit_core::{
    AckSummary, BlockId, ChangeEnvelope, CoreError, CoreResult, DocId, Frontier, FrontierOps,
    PeerId, PeerSummary, Priority, SyncReason, TelemetryCollector, Viewport,
};
use tacit_transport::{ControlMsg, PathPreference, StoreAndForward};
use tracing::{debug, error, info, warn};

use crate::doc_store::DocStore;
use crate::hot_path::HotPathController;
use crate::pending::{PendingBlockFetch, PendingFetchQueue};
use crate::priority_queue::PriorityQueue;
use crate::watermarks::WatermarkCalculator;

mod group_key;
mod revocation_sync;
pub use group_key::{relay_admission_secret, GroupKey, GROUP_KEY_LEN};

mod reconcile;

/// 解析 `host:port` 或 IPv6 端点字符串为 [`tacit_core::Endpoint`]。
///
/// 纯字符串解析，**不执行 DNS 查询**（避免阻塞异步线程 + 保留主机名供 TLS/SNI）。
///
/// 1. 尝试 `SocketAddr` 解析（覆盖 `IPv4:port` 和 `[IPv6]:port`）
/// 2. 尝试 `IpAddr` 解析（覆盖裸 IP，端口 0）
/// 3. 回退 `rfind(':')` 分割（覆盖 `hostname:port`，保留主机名）
/// 4. 纯主机名（端口 0）
fn parse_endpoint(addr: &str) -> tacit_core::Endpoint {
    // 1. SocketAddr：IPv4:port / [IPv6]:port
    if let Ok(socket_addr) = addr.parse::<std::net::SocketAddr>() {
        return tacit_core::Endpoint::new(socket_addr.ip().to_string(), socket_addr.port());
    }
    // 2. 裸 IpAddr（无端口）
    if let Ok(ip_addr) = addr.parse::<std::net::IpAddr>() {
        return tacit_core::Endpoint::new(ip_addr.to_string(), 0);
    }
    // 3. hostname:port — 保留原始主机名供 TLS/SNI
    //    对于带方括号的 IPv6（如 [2001:db8::1]:port），仅在 ']' 之后查找端口冒号
    let colon_idx = if let Some(bracket_idx) = addr.rfind(']') {
        addr[bracket_idx..].rfind(':').map(|i| bracket_idx + i)
    } else {
        addr.rfind(':')
    };

    if let Some(idx) = colon_idx {
        let host = &addr[..idx];
        let port: u16 = addr[idx + 1..].parse().unwrap_or(0);
        // 去除 IPv6 方括号 [::1]:port → ::1
        let host = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        tacit_core::Endpoint::new(host, port)
    } else {
        // 4. 纯主机名或带方括号的裸 IPv6（如 [2001:db8::1]）
        let host = addr
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(addr);
        tacit_core::Endpoint::new(host, 0)
    }
}

/// 同步动作：SyncEngine 产生的待执行动作。
///
/// 上层消费这些动作并转换为实际传输调用。
#[derive(Debug, Clone)]
pub enum SyncAction {
    /// 发送数据帧。
    ///
    /// `entry_id`：若此动作来自 store-and-forward 重发，携带 sync_log entry_id，
    /// 供传输层在**成功发送后**标记 delivered。若为 None 则非 store-and-forward 来源。
    SendData {
        /// Device (peer) this refers to.
        peer_id: PeerId,
        /// Document identifier.
        doc_id: DocId,
        /// Block identifier.
        block_id: Option<BlockId>,
        /// Encoded payload.
        bytes: Vec<u8>,
        /// Scheduling priority.
        priority: Priority,
        /// Preferred transport path.
        path: PathPreference,
        /// Store-and-forward entry identifier.
        entry_id: Option<String>,
    },
    /// 发送控制消息。
    SendControl {
        /// Device (peer) this refers to.
        peer_id: PeerId,
        /// Control message.
        msg: ControlMsg,
        /// Scheduling priority.
        priority: Priority,
    },
    /// 请求对端发送自 since 之后的 delta。
    ///
    /// `priority` 由调用方按场景指定：活跃文档同步用 High，
    /// 冷文档追赶/后台补齐用 Low。
    RequestDelta {
        /// Device (peer) this refers to.
        peer_id: PeerId,
        /// Document identifier.
        doc_id: DocId,
        /// Block identifier.
        block_id: Option<BlockId>,
        /// Frontier the peer already has.
        since: Frontier,
        /// Scheduling priority.
        priority: Priority,
    },
    /// 事件通知（供 UI/日志）。
    EmitEvent(tacit_core::CoreEvent),
}

/// peer 同步状态。
#[derive(Debug, Clone)]
struct PeerSyncState {
    /// Frontier from the peer's summary (aggregated, informational only — never used
    /// as a delta base because it is not per document).
    known_frontier: Frontier,
    /// Per-document lower bound of the peer's MetaDoc version vector (same rules as
    /// `block_frontiers`). Empty / absent → snapshot.
    meta_frontiers: std::collections::HashMap<DocId, Frontier>,
    /// 最后一次在线时间（用于 stale 判定）。
    last_seen: SystemTime,
    /// 是否在线。
    online: bool,
    /// Per-block lower bound of what the peer holds.
    ///
    /// Set from the peer's [`tacit_transport::SyncDigest`] (its complete version
    /// vector, exact when sent) or from an anti-entropy hash match, and merged with
    /// the remote entries of data the peer sent us. It is **never** advanced
    /// optimistically on send: a lost frame must not make us believe the peer has
    /// data it lacks. Cleared when the peer goes offline. Empty → snapshot.
    block_frontiers: std::collections::HashMap<(DocId, BlockId), Frontier>,
}

/// SyncEngine trait（蓝图定义）。
pub trait SyncEngine: Send + Sync {
    /// 本地变更通知。
    fn on_local_change(&self, doc_id: DocId, change: ChangeEnvelope) -> CoreResult<()>;
    /// peer 摘要通知。
    fn on_peer_summary(&self, peer_id: PeerId, summary: PeerSummary) -> CoreResult<()>;
    /// 请求同步。
    fn request_sync(&self, peer_id: PeerId, reason: SyncReason) -> CoreResult<()>;
    /// fast-resume。
    ///
    /// `viewport` 为视口信息（可见 block 范围），传入后首屏恢复会优先加载
    /// 视口内 block；传 None 则跳过"可见 block 优先"阶段，直接加载全部活跃 block。
    fn fast_resume(&self, viewport: Option<Viewport>) -> CoreResult<()>;
}

/// 默认 SyncEngine 实现。
pub struct DefaultSyncEngine {
    doc_store: Arc<DocStore>,
    pending: Arc<PendingFetchQueue>,
    /// Store-and-forward：离线消息持久化与重发。
    store_forward: StoreAndForward,
    watermarks: WatermarkCalculator,
    peer_states: Mutex<std::collections::HashMap<PeerId, PeerSyncState>>,
    /// 负缓存：已通过 DB 查询确认为非 Trusted 的 peer ID。
    /// 避免未信任 peer 频繁发送 Capabilities 触发重复 DB 查询（DoS 防护）。
    /// 当 peer 被 handle_introduce 提升为 Trusted 时，从此集合移除。
    untrusted_cache: Mutex<std::collections::HashSet<PeerId>>,
    actions: PriorityQueue,
    /// Next anti-entropy round per online peer.
    anti_entropy_due: Mutex<std::collections::HashMap<PeerId, Instant>>,
    /// Peers we have sent our full digest to since they (re)connected.
    digest_sent: Mutex<std::collections::HashSet<PeerId>>,
    telemetry: Arc<TelemetryCollector>,
    hot_path: HotPathController,
    /// Hex Ed25519 public key of this device (verifies our own revocation records
    /// when they are gossiped back to us).
    local_pubkey_hex: Mutex<Option<String>>,
    config: EngineConfig,
}

/// 引擎配置。
#[derive(Debug, Clone)]
pub struct EngineConfig {
    /// Device (peer) this refers to.
    pub peer_id: PeerId,
    /// How long a device may be stale before it is ignored by the soft watermark.
    pub soft_watermark_timeout: Duration,
    /// Initial retry backoff.
    pub backoff_init: Duration,
    /// Maximum retry backoff.
    pub backoff_max: Duration,
    /// Interval between anti-entropy probes per peer (`0` disables anti-entropy).
    pub anti_entropy_interval: Duration,
    /// Delay of the first anti-entropy probe after a peer connects.
    pub anti_entropy_initial_delay: Duration,
    /// Forward changes imported from one peer to the other online peers
    /// (multi-hop convergence in non-fully-connected topologies).
    pub forward_remote_changes: bool,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            peer_id: PeerId::new("0"),
            soft_watermark_timeout: Duration::from_secs(60 * 60 * 24 * 3),
            backoff_init: Duration::from_millis(200),
            backoff_max: Duration::from_secs(2),
            anti_entropy_interval: Duration::from_secs(30),
            anti_entropy_initial_delay: Duration::from_secs(3),
            forward_remote_changes: true,
        }
    }
}

impl DefaultSyncEngine {
    /// 创建引擎。
    pub fn new(doc_store: Arc<DocStore>, config: EngineConfig) -> Self {
        let pending = Arc::new(PendingFetchQueue::new(
            config.backoff_init,
            config.backoff_max,
        ));
        let store_forward = StoreAndForward::new(Arc::new(doc_store.store().clone()));
        let watermarks = WatermarkCalculator::new(config.soft_watermark_timeout);

        // 预加载：从 DB 读取所有已知 peer 到内存，初始状态为离线
        // 避免在 push_local_change 热路径上同步查询 DB
        let peer_states = {
            let conn = doc_store.store().conn();
            let mut map = std::collections::HashMap::new();
            if let Ok(peers) = tacit_store::dao::list_peers(&conn) {
                let my_id = doc_store.peer_id();
                for peer in peers {
                    if peer.peer_id != *my_id && peer.trust_state == tacit_core::TrustState::Trusted
                    {
                        map.insert(
                            peer.peer_id,
                            PeerSyncState {
                                known_frontier: Frontier::new(),
                                last_seen: SystemTime::now(),
                                online: false,
                                block_frontiers: std::collections::HashMap::new(),
                                meta_frontiers: std::collections::HashMap::new(),
                            },
                        );
                    }
                }
            } else {
                tracing::error!("预加载 peer_states 失败：list_peers 返回错误");
            }
            Mutex::new(map)
        };

        Self {
            doc_store,
            pending,
            store_forward,
            watermarks,
            peer_states,
            untrusted_cache: Mutex::new(std::collections::HashSet::new()),
            actions: PriorityQueue::new(),
            anti_entropy_due: Mutex::new(std::collections::HashMap::new()),
            digest_sent: Mutex::new(std::collections::HashSet::new()),
            telemetry: Arc::new(TelemetryCollector::default()),
            hot_path: HotPathController::default(),
            local_pubkey_hex: Mutex::new(None),
            config,
        }
    }

    /// Store-and-forward 引用。
    pub fn store_forward(&self) -> &StoreAndForward {
        &self.store_forward
    }

    /// 本地 PeerId。
    pub fn peer_id(&self) -> &PeerId {
        &self.config.peer_id
    }

    /// 检查 peer 是否已被信任（内存查询，避免 hot path 上的 DB I/O）。
    ///
    /// `peer_states` 在 preload 时只加载 `Trusted` peer，且 `handle_introduce`
    /// 不再插入 `Pending` peer，因此 `peer_states` 中的 peer 必然是 `Trusted`。
    pub fn is_peer_trusted(&self, peer_id: &PeerId) -> bool {
        self.peer_states.lock().contains_key(peer_id)
    }

    /// 从负缓存中移除指定 peer，允许重新查询其信任状态。
    ///
    /// 适用于 peer 被提升为 Trusted（如通过 SAS 配对或 Noise 握手验证）后，
    /// 清除其在内存中的拒绝缓存，使后续 `on_peer_summary` 能正常通过 DB 验证。
    pub fn clear_untrusted_cache(&self, peer_id: &PeerId) {
        self.untrusted_cache.lock().remove(peer_id);
    }

    /// 升级 peer 信任状态为 Trusted。
    ///
    /// 宿主在完成 Noise 握手 / SAS 配对后调用此方法，将 peer 从 Pending 升级为 Trusted。
    /// 同时清除 `untrusted_cache` 中的负缓存条目（否则 `on_peer_summary` 会因
    /// 负缓存命中而永久拒绝该 peer），并初始化 `peer_states` 条目。
    pub fn upgrade_peer_trust(&self, peer_id: &PeerId, device_pubkey: &str) -> CoreResult<()> {
        // 1. 更新 DB 中的 trust_state
        let conn = self.doc_store.store().conn();
        let existing = tacit_store::dao::get_peer(&conn, peer_id)?;
        // (Re)starting to trust a peer sets its trust-start floor to a fresh Lamport
        // tick: revocations of it that causally precede this moment are void (see
        // `crate::revocation`).
        if existing
            .as_ref()
            .is_none_or(|r| r.trust_state != tacit_core::TrustState::Trusted)
        {
            let at = tacit_store::dao::lamport_tick(&conn)?;
            tacit_store::dao::set_trust_start(&conn, peer_id, at)?;
        }
        match existing {
            Some(mut record) => {
                record.trust_state = tacit_core::TrustState::Trusted;
                if !device_pubkey.is_empty() {
                    record.device_pubkey = device_pubkey.to_string();
                } else if record.device_pubkey.is_empty() {
                    return Err(tacit_core::CoreError::Sync(format!(
                        "upgrade_peer_trust: peer {} 已在 DB 中但 device_pubkey 为空且未提供新值",
                        peer_id
                    )));
                }
                tacit_store::dao::upsert_peer(&conn, &record)?;
            }
            None => {
                // peer 不在 DB 中（如通过 Noise 握手直接信任的新 peer），
                // 创建新 PeerRecord 并标记为 Trusted。
                if device_pubkey.is_empty() {
                    return Err(tacit_core::CoreError::Sync(format!(
                        "upgrade_peer_trust: peer {} 不在 DB 中且未提供 device_pubkey",
                        peer_id
                    )));
                }
                let record = tacit_core::PeerRecord {
                    peer_id: peer_id.clone(),
                    device_pubkey: device_pubkey.to_string(),
                    capabilities: Default::default(),
                    trust_state: tacit_core::TrustState::Trusted,
                    anchor_priority: 0,
                    last_seen_at: SystemTime::now(),
                    last_endpoint: None,
                    nat_capability: tacit_core::NatCapability::Unknown,
                    relay_hint: None,
                    success_ema: 1.0,
                    rotation_seq: 0,
                };
                tacit_store::dao::upsert_peer(&conn, &record)?;
            }
        }

        // 2. 清除负缓存
        self.untrusted_cache.lock().remove(peer_id);

        // 3. 初始化 peer_states（若不存在）
        let mut states = self.peer_states.lock();
        states
            .entry(peer_id.clone())
            .or_insert_with(|| PeerSyncState {
                known_frontier: Frontier::new(),
                last_seen: SystemTime::now(),
                online: false,
                block_frontiers: std::collections::HashMap::new(),
                meta_frontiers: std::collections::HashMap::new(),
            });

        tracing::info!(peer = %peer_id, "peer 信任状态已升级为 Trusted");
        Ok(())
    }

    /// 把经传输层认证的设备公钥映射为受信任 peer。
    ///
    /// 只有 `trust_state == Trusted` 且记录的公钥与 `ed25519_pubkey` **完全相等**的
    /// peer 才会被返回；本机、Pending、Revoked 一律拒绝。供 QUIC 传输的
    /// `PeerAuthorizer` 使用（每次连接认证调用一次）。
    pub fn authorize_device_key(&self, ed25519_pubkey: &[u8; 32]) -> Option<PeerId> {
        let wanted = hex::encode(ed25519_pubkey);
        let peers = {
            let conn = self.doc_store.store().conn();
            match tacit_store::dao::list_peers(&conn) {
                Ok(p) => p,
                Err(e) => {
                    error!(error = %e, "授权查询失败，拒绝连接");
                    return None;
                }
            }
        };
        let my_id = self.peer_id();
        peers
            .into_iter()
            .find(|p| {
                p.trust_state == tacit_core::TrustState::Trusted
                    && p.peer_id != *my_id
                    && p.device_pubkey.eq_ignore_ascii_case(&wanted)
            })
            .map(|p| p.peer_id)
    }

    /// 列出所有受信任 peer 的记录（不含本机）。
    pub fn trusted_peers(&self) -> CoreResult<Vec<tacit_core::PeerRecord>> {
        let conn = self.doc_store.store().conn();
        let my_id = self.peer_id().clone();
        Ok(tacit_store::dao::list_peers(&conn)?
            .into_iter()
            .filter(|p| p.trust_state == tacit_core::TrustState::Trusted && p.peer_id != my_id)
            .collect())
    }

    /// 持久化 peer 最近一次可达地址（用于重启后自动重连）。
    pub fn record_peer_endpoint(
        &self,
        peer_id: &PeerId,
        endpoint: tacit_core::Endpoint,
    ) -> CoreResult<()> {
        let conn = self.doc_store.store().conn();
        if let Some(mut record) = tacit_store::dao::get_peer(&conn, peer_id)? {
            if record.last_endpoint.as_ref() != Some(&endpoint) {
                record.last_endpoint = Some(endpoint);
                record.last_seen_at = SystemTime::now();
                tacit_store::dao::upsert_peer(&conn, &record)?;
            }
        }
        Ok(())
    }

    /// 标记 peer 为离线状态。
    ///
    /// 当传输层报告 `PeerOffline` 时调用，使 `push_local_change` 能正确
    /// 将后续变更写入 store-and-forward 而非直接 SendData（避免数据丢失）。
    pub fn mark_peer_offline(&self, peer_id: &PeerId) {
        let mut states = self.peer_states.lock();
        if let Some(state) = states.get_mut(peer_id) {
            state.online = false;
            // Forget what we believed the peer holds: it is re-learnt from its digest on
            // reconnect, and a stale belief could only ever make deltas larger.
            state.known_frontier = Frontier::new();
            state.block_frontiers.clear();
            state.meta_frontiers.clear();
        }
        drop(states);
        self.anti_entropy_due.lock().remove(peer_id);
        self.digest_sent.lock().remove(peer_id);
    }

    /// DocStore 引用（供 session 层导出 delta 响应 NeedRanges）。
    pub fn doc_store(&self) -> &Arc<DocStore> {
        &self.doc_store
    }

    /// 取出所有待执行的 SyncAction（按优先级排序）。
    ///
    /// Hot-Path 模式下仅返回控制类动作，数据类动作延后。
    pub fn drain_actions(&self) -> Vec<SyncAction> {
        let all = self.actions.drain();
        let (processable, deferred) = self.hot_path.partition(all);
        // 延后的动作重新入队，等 Normal 模式时再处理
        for a in deferred {
            self.actions.push(a);
        }
        // 更新 telemetry backlog
        self.telemetry
            .set_backlog(self.actions.len() as u32, self.pending.len() as u32);
        processable
    }

    /// 仅取出 EmitEvent 类型的动作，非事件动作保留在队列中。
    ///
    /// 用于 FFI 层在触发同步后立即分发事件给 UI 监听器，
    /// 同时保留 SendData/SendControl/RequestDelta 等动作供集成层通过 drain_actions 消费。
    pub fn drain_events(&self) -> Vec<SyncAction> {
        let all = self.actions.drain();
        let mut events = Vec::new();
        for action in all {
            if matches!(action, SyncAction::EmitEvent(_)) {
                events.push(action);
            } else {
                // 非事件动作重新入队
                self.actions.push(action);
            }
        }
        // 更新 telemetry backlog
        self.telemetry
            .set_backlog(self.actions.len() as u32, self.pending.len() as u32);
        events
    }

    /// 待执行动作数量。
    pub fn pending_actions(&self) -> usize {
        self.actions.len()
    }

    /// 依赖等待队列引用。
    pub fn pending_queue(&self) -> &Arc<PendingFetchQueue> {
        &self.pending
    }

    /// Telemetry 采集器引用。
    pub fn telemetry(&self) -> &Arc<TelemetryCollector> {
        &self.telemetry
    }

    /// Hot-Path 控制器引用。
    pub fn hot_path(&self) -> &HotPathController {
        &self.hot_path
    }

    /// 触发 Hot-Path 模式（设备短暂唤醒）。
    pub fn trigger_hot_path(&self) {
        debug!("触发 Hot-Path 模式");
        self.hot_path.trigger_hot();
    }

    /// 退出 Hot-Path 模式，恢复正常处理。
    pub fn exit_hot_path(&self) {
        debug!("退出 Hot-Path 模式");
        self.hot_path.enter_normal();
    }

    /// 清理 stale peer：移除超过 `max_age` 未活跃的 peer 状态。
    ///
    /// 返回被移除的 peer 列表。调用方可据此通知 PeerRegistry 撤销 peer。
    /// 此方法利用 `PeerSyncState.last_seen` 字段进行判定。
    pub fn cleanup_stale_peers(&self, max_age: std::time::Duration) -> Vec<PeerId> {
        let mut states = self.peer_states.lock();
        let now = SystemTime::now();
        let mut removed = Vec::new();
        states.retain(|peer_id, state| {
            let stale = now
                .duration_since(state.last_seen)
                .map(|d| d > max_age)
                .unwrap_or(false);
            if stale {
                removed.push(peer_id.clone());
                false
            } else {
                true
            }
        });
        if !removed.is_empty() {
            debug!(count = removed.len(), "清理 stale peer 状态");
        }
        removed
    }

    /// 处理依赖等待重试。
    ///
    /// 取出到期的等待条目，从 observed_frontier 增量拉取（而非从头拉取）。
    pub fn process_pending(&self, now: Instant) -> CoreResult<()> {
        let ready = self.pending.drain_ready(now);
        for fetch in ready {
            debug!(
                peer = %fetch.peer_id, doc = %fetch.doc_id, block = %fetch.block_id,
                retries = fetch.retries, "重试拉取缺失 block"
            );
            // 从 observed_frontier 增量拉取，避免每次从头拉取完整 delta
            // Ask from our *current* complete version vector, so the peer sends exactly
            // what is still missing (falls back to the recorded observation).
            let since = self
                .doc_store
                .block_vv(&fetch.doc_id, &fetch.block_id)
                .unwrap_or_else(|_| fetch.observed_frontier.clone());
            self.push_action(SyncAction::RequestDelta {
                peer_id: fetch.peer_id.clone(),
                doc_id: fetch.doc_id.clone(),
                block_id: Some(fetch.block_id.clone()),
                since,
                priority: Priority::High,
            });
            // 重新入队等待下次重试
            self.pending.requeue(fetch, now);
        }
        Ok(())
    }

    /// 计算指定文档的双水位。
    pub fn compute_watermarks(&self, doc_id: &DocId) -> CoreResult<tacit_core::Watermarks> {
        let conn = self.doc_store.store().conn();
        let acks = tacit_store::dao::list_acks_by_doc(&conn, doc_id)?;
        Ok(self.watermarks.compute(doc_id, &acks, SystemTime::now()))
    }

    /// stale 追赶：导出 shallow snapshot + tail delta 供远端追赶。
    ///
    /// 返回 (shallow_snapshot_bytes, tail_delta_bytes)。
    pub fn stale_catchup_export(
        &self,
        doc_id: &DocId,
        block_id: &BlockId,
        at: &Frontier,
        since: &Frontier,
    ) -> CoreResult<(Vec<u8>, Vec<u8>)> {
        let shallow = self.doc_store.export_block_shallow(doc_id, block_id, at)?;
        let tail = self
            .doc_store
            .export_block_delta(doc_id, block_id, since)
            .or_else(|_| self.doc_store.export_block_snapshot(doc_id, block_id))?;
        Ok((shallow, tail))
    }

    /// 应用远端 block delta（传输层收到数据后调用）。
    pub fn apply_remote_block_delta(
        &self,
        doc_id: &DocId,
        block_id: &BlockId,
        bytes: &[u8],
        peer_id: &PeerId,
    ) -> CoreResult<()> {
        // 在导入前捕获 frontier，用于计算远端 delta 实际贡献了哪些条目。
        let frontier_before = self
            .doc_store
            .block_frontier(doc_id, block_id)
            .unwrap_or_default();
        let result = match self.doc_store.import_block(doc_id, block_id, bytes) {
            Ok(r) => r,
            Err(e @ CoreError::BlockNotFound { .. }) | Err(e @ CoreError::DocNotFound(_)) => {
                // block 尚未出现在本地 MetaDoc 中（meta 更新乱序或丢失）：
                // 主动向对端请求 meta 增量自愈；同时登记一条 PendingBlockFetch，
                // 因为这帧数据已被丢弃，而对端显然持有该 block——meta 到达后由重试拉回。
                self.request_catch_up(peer_id, doc_id, None);
                if !self.pending.contains(doc_id, block_id, peer_id) {
                    self.pending.enqueue(PendingBlockFetch {
                        doc_id: doc_id.clone(),
                        block_id: block_id.clone(),
                        expected_frontier: Frontier::new(),
                        observed_frontier: Frontier::new(),
                        peer_id: peer_id.clone(),
                        retry_at: Instant::now(),
                        retries: 0,
                        phase: crate::pending::BackoffPhase::Normal,
                    });
                }
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        debug!(
            peer = %peer_id, doc = %doc_id, block = %block_id,
            changed = result.changed, missing_deps = result.missing_deps, "已导入远端 block 数据"
        );
        if result.missing_deps {
            self.request_catch_up(peer_id, doc_id, Some(block_id));
        } else if !result.changed {
            // 对端的数据已全部包含在本地：该 peer 上的待拉取条目已满足。
            self.pending.remove(doc_id, block_id, peer_id);
        }
        if result.changed {
            // 更新 observed_frontier，移除依赖等待
            self.pending.remove(doc_id, block_id, peer_id);
            // 更新 ack
            let frontier = self.doc_store.block_frontier(doc_id, block_id)?;
            let conn = self.doc_store.store().conn();
            tacit_store::dao::upsert_ack(
                &conn,
                &AckSummary {
                    peer_id: peer_id.clone(),
                    doc_id: doc_id.clone(),
                    ack_checkpoint: None,
                    ack_frontier: frontier.clone(),
                    updated_at: SystemTime::now(),
                    version_override: None,
                },
            )?;
            // 更新 per-peer block_frontiers：只记录远端 delta 实际新增/更新的条目
            // （导入前后的差异），并排除本地 peer 的条目。
            // 如果直接记录本地 post-import frontier，会包含本地未发送的编辑，
            // 导致 run_push_pull 的 export_block_delta(since=frontier) 跳过这些编辑。
            let local_pid = self.peer_id().0.clone();
            let remote_frontier = Frontier::from_iter(
                frontier
                    .entries()
                    .filter(|(peer, _)| *peer != local_pid.as_str())
                    .filter(|(peer, seq)| {
                        // 只保留 before 中不存在或 seq 更大的条目（即 delta 新增的）
                        frontier_before
                            .get(&PeerId::new(*peer))
                            .is_none_or(|old| *seq > old)
                    })
                    .map(|(peer, seq)| (PeerId::new(peer), seq)),
            );
            if !remote_frontier.is_empty() {
                let mut states = self.peer_states.lock();
                if let Some(s) = states.get_mut(peer_id) {
                    // 合并而非替换：新 delta 只包含远端新增的条目，
                    // 之前已知的条目（如来自前次 snapshot 的）必须保留。
                    // 用 insert 会丢失旧条目，导致 coverage gate 低估对端知识，
                    // 引起冗余推送。
                    let key = (doc_id.clone(), block_id.clone());
                    s.block_frontiers
                        .entry(key)
                        .and_modify(|existing| {
                            existing.merge(&remote_frontier);
                        })
                        .or_insert(remote_frontier);
                }
            }
            if let Err(e) = self.forward_remote_change(doc_id, Some(block_id), peer_id) {
                if matches!(e, CoreError::Store(_) | CoreError::Internal(_)) {
                    return Err(e);
                }
                warn!(doc = %doc_id, block = %block_id, error = %e, "forwarding block change failed");
            }
        }
        Ok(())
    }

    /// #8 接入点：peer 侧接收 anchor 发来的 shallow snapshot 并执行手术式重入。
    ///
    /// 当 anchor 检测到 peer 处于 stale 状态时，anchor 调用 `stale_catchup_export`
    /// 导出 shallow snapshot + tail delta 并发送给 peer。peer 收到后调用此方法：
    ///
    /// 1. 检测本地是否有自 `stale_frontier` 以来的独有变更
    /// 2. 如果有冲突，调用 `surgical_reentry` 执行手术式重入（备份→提取本地增量→重建→重放）
    /// 3. 如果无冲突，直接导入 snapshot
    /// 4. 冲突合并后发射 `ConflictMerged` 事件通知 UI
    pub fn apply_recovery_snapshot(
        &self,
        doc_id: &DocId,
        block_id: &BlockId,
        remote_snapshot: &[u8],
        stale_frontier: &Frontier,
    ) -> CoreResult<()> {
        use crate::recovery::surgical_reentry;
        use tacit_core::FrontierOps;

        // 检测本地是否有独有变更（local_frontier 未被 stale_frontier 覆盖）
        // 如果本地不存在该 block（BlockNotFound），则视为无本地独有变更，直接导入。
        // 其他错误（DB I/O 等）必须向上传播，否则恢复时可能静默覆盖本地更改。
        let local_frontier = self.doc_store.block_frontier(doc_id, block_id);
        let has_local_changes = match local_frontier {
            Ok(lf) => !stale_frontier.covers(&lf),
            Err(tacit_core::CoreError::BlockNotFound { .. }) => false,
            Err(e) => return Err(e),
        };

        if has_local_changes {
            debug!(
                doc_id = %doc_id,
                block_id = %block_id,
                "检测到本地独有变更，执行手术式重入"
            );
            let result = surgical_reentry(
                &self.doc_store,
                doc_id,
                block_id,
                remote_snapshot,
                stale_frontier,
            )?;

            if result.had_conflict {
                self.push_action(SyncAction::EmitEvent(
                    tacit_core::CoreEvent::ConflictMerged {
                        doc_id: doc_id.clone(),
                        block_id: Some(block_id.clone()),
                    },
                ));
            }
        } else {
            debug!(
                doc_id = %doc_id,
                block_id = %block_id,
                "无本地独有变更，直接导入 shallow snapshot"
            );
            self.doc_store
                .import_block(doc_id, block_id, remote_snapshot)?;
        }

        Ok(())
    }

    /// 应用远端 MetaDoc delta。
    /// 收到依赖本地缺失历史的数据时，向对端请求自本地 frontier 以来的增量
    /// （文档/block 本地不存在时请求完整快照）。
    fn request_catch_up(&self, peer_id: &PeerId, doc_id: &DocId, block_id: Option<&BlockId>) {
        let since = match block_id {
            Some(b) => self.doc_store.block_vv(doc_id, b).unwrap_or_default(),
            None => self.doc_store.meta_vv(doc_id).unwrap_or_default(),
        };
        debug!(peer = %peer_id, doc = %doc_id, block = ?block_id, "数据依赖缺失，请求对端增量");
        self.push_action(SyncAction::RequestDelta {
            peer_id: peer_id.clone(),
            doc_id: doc_id.clone(),
            block_id: block_id.cloned(),
            since,
            priority: Priority::High,
        });
    }

    /// Imports a MetaDoc delta received from a device.
    pub fn apply_remote_meta_delta(
        &self,
        doc_id: &DocId,
        bytes: &[u8],
        peer_id: &PeerId,
    ) -> CoreResult<()> {
        // 导入前已登记的 block，用于识别本次 meta 新引入的 block。
        let known_before: std::collections::HashSet<BlockId> = self
            .doc_store
            .list_blocks(doc_id)
            .map(|v| v.into_iter().map(|b| b.block_id).collect())
            .unwrap_or_default();
        let result = self.doc_store.import_meta(doc_id, bytes)?;
        if result.missing_deps {
            self.request_catch_up(peer_id, doc_id, None);
        }
        if result.changed {
            if let Err(e) = self.forward_remote_change(doc_id, None, peer_id) {
                if matches!(e, CoreError::Store(_) | CoreError::Internal(_)) {
                    return Err(e);
                }
                warn!(doc = %doc_id, error = %e, "forwarding meta change failed");
            }
            // What we know the sender holds for each block (from its digest or from data it
            // sent). A block we hold less of than that is fetched from it.
            let peer_block_known: std::collections::HashMap<BlockId, Frontier> = {
                let states = self.peer_states.lock();
                states
                    .get(peer_id)
                    .map(|s| {
                        s.block_frontiers
                            .iter()
                            .filter(|((d, _), _)| d == doc_id)
                            .map(|((_, b), f)| (b.clone(), f.clone()))
                            .collect()
                    })
                    .unwrap_or_default()
            };

            // 检查是否有新 block 需要拉取
            let blocks = self.doc_store.list_active_blocks(doc_id)?;
            for block in blocks {
                let local_frontier = self.doc_store.block_vv(doc_id, &block.block_id);
                let peer_known_frontier = peer_block_known
                    .get(&block.block_id)
                    .cloned()
                    .unwrap_or_default();
                // 入队条件：block 完全缺失，或本地 block 版本向量落后于对端已知版本向量。
                // 本次 meta 新引入、本地尚无内容的 block 也必须拉取：它的数据帧
                // 可能先于 meta 到达而被丢弃。
                let newly_registered = !known_before.contains(&block.block_id);
                let need_fetch = match &local_frontier {
                    Err(_) => true,
                    Ok(local) if newly_registered && local.is_empty() => true,
                    Ok(local) => !local.covers(&peer_known_frontier),
                };
                if need_fetch {
                    let observed = local_frontier.unwrap_or_default();
                    // 新登记的空 block：发来 meta 的 peer 未必持有 block 数据（多设备网状
                    // 拓扑里 meta 可能经第三台设备转来），向所有在线 peer 请求，谁有谁回。
                    let sources: Vec<PeerId> = if newly_registered && observed.is_empty() {
                        let states = self.peer_states.lock();
                        let mut v: Vec<PeerId> = states
                            .iter()
                            .filter(|(p, s)| s.online && *p != peer_id)
                            .map(|(p, _)| p.clone())
                            .collect();
                        v.push(peer_id.clone());
                        v
                    } else {
                        vec![peer_id.clone()]
                    };
                    for source in sources {
                        self.pending.enqueue(PendingBlockFetch {
                            doc_id: doc_id.clone(),
                            block_id: block.block_id.clone(),
                            expected_frontier: peer_known_frontier.clone(),
                            observed_frontier: observed.clone(),
                            peer_id: source,
                            retry_at: Instant::now(),
                            retries: 0,
                            phase: crate::pending::BackoffPhase::Normal,
                        });
                    }
                    self.push_action(SyncAction::EmitEvent(
                        tacit_core::CoreEvent::SyncBlockedOnDependency {
                            doc_id: doc_id.clone(),
                            block_id: block.block_id.clone(),
                        },
                    ));
                }
            }
        }
        Ok(())
    }

    /// 推送本地变更给所有在线 peer，并为离线 peer 记录待发消息。
    ///
    /// # Delta 导出语义
    ///
    /// **必须使用 peer 的已知 frontier 作为 `since` 参数**，而非 `change.frontier`
    ///（后者是本地编辑后的*新* frontier）。`UpdatesSince(新frontier)` 会返回空 delta，
    /// 因为没有任何操作发生在新 frontier 之后。
    ///
    /// 与 `run_push_pull` 保持一致：peer 的 `known_frontier` 为空（首次同步）时
    /// 走 snapshot 路径，非空时走 delta 路径，delta 失败时回退 snapshot。
    ///
    /// # 锁粒度
    ///
    /// 先在锁内 clone peer ID + 已知 frontier，立刻释放锁，
    /// 然后在锁外执行 delta 导出（可能触发 I/O）。
    fn push_local_change(&self, doc_id: &DocId, change: &ChangeEnvelope) -> CoreResult<()> {
        // 1. 锁内：分离在线/离线 peer，同时收集每个在线 peer 的已知 frontier
        let (online_peers, offline_peer_ids): (Vec<(PeerId, Frontier, Frontier)>, Vec<PeerId>) = {
            let peers = self.peer_states.lock();
            let mut online = Vec::new();
            let mut offline = Vec::new();
            for (peer_id, state) in peers.iter() {
                if state.online {
                    // (peer_id, meta_known_frontier, block_known_frontier)
                    // block_known_frontier：若变更涉及 block，取 peer 对该 block 的已知 frontier
                    let block_frontier = change.block_id.as_ref().and_then(|bid| {
                        state
                            .block_frontiers
                            .get(&(doc_id.clone(), bid.clone()))
                            .cloned()
                    });
                    let since_block = block_frontier.unwrap_or_default();
                    let since_meta = state
                        .meta_frontiers
                        .get(doc_id)
                        .cloned()
                        .unwrap_or_default();
                    online.push((peer_id.clone(), since_meta, since_block));
                } else {
                    offline.push(peer_id.clone());
                }
            }
            (online, offline)
        };

        // 2. 锁外：对每个在线 peer 用其已知 frontier 导出 delta 并推送
        for (peer_id, meta_since, block_since) in &online_peers {
            let bytes = if let Some(block_id) = &change.block_id {
                if block_since.is_empty() {
                    // peer 首次同步该 block → 发 snapshot
                    self.doc_store.export_block_snapshot(doc_id, block_id)?
                } else {
                    // 尝试 delta 导出；失败或空 delta 回退到 snapshot。
                    // 空 delta 防护：block_frontiers 可能被 doc-level ack 过度推进
                    //（ack_frontier 是 per-doc 聚合，不区分 block），
                    // 导致 UpdatesSince(过度推进的 since) 返回 Ok(empty)。
                    // 不回退则 peer 永久缺失 block 基座数据。
                    let delta = self
                        .doc_store
                        .export_block_delta(doc_id, block_id, block_since)
                        .or_else(|e| {
                            warn!(
                                peer_id = %peer_id,
                                doc_id = %doc_id,
                                block_id = %block_id,
                                error = %e,
                                "block delta 导出失败，回退到 snapshot"
                            );
                            self.doc_store.export_block_snapshot(doc_id, block_id)
                        })?;
                    if delta.is_empty() {
                        warn!(
                            peer_id = %peer_id,
                            doc_id = %doc_id,
                            block_id = %block_id,
                            "block delta 导出为空（frontier 可能被过度推进），回退到 snapshot"
                        );
                        self.doc_store.export_block_snapshot(doc_id, block_id)?
                    } else {
                        delta
                    }
                }
            } else if meta_since.is_empty() {
                // peer 首次同步该 doc 的 MetaDoc → 发 snapshot
                self.doc_store.export_meta_snapshot(doc_id)?
            } else {
                let delta = self
                    .doc_store
                    .export_meta_delta(doc_id, meta_since)
                    .or_else(|e| {
                        warn!(
                            peer_id = %peer_id,
                            doc_id = %doc_id,
                            error = %e,
                            "meta delta 导出失败，回退到 snapshot"
                        );
                        self.doc_store.export_meta_snapshot(doc_id)
                    })?;
                if delta.is_empty() {
                    warn!(
                        peer_id = %peer_id,
                        doc_id = %doc_id,
                        "meta delta 导出为空，回退到 snapshot"
                    );
                    self.doc_store.export_meta_snapshot(doc_id)?
                } else {
                    delta
                }
            };
            self.push_action(SyncAction::SendData {
                peer_id: peer_id.clone(),
                doc_id: doc_id.clone(),
                block_id: change.block_id.clone(),
                bytes,
                priority: Priority::High,
                path: PathPreference::Any,
                entry_id: None,
            });
        }

        // 3. 对每个离线 peer 记录待发 delta（store-and-forward）
        if !offline_peer_ids.is_empty() {
            let frontier_str = change.frontier.to_canonical_string();
            for peer_id in &offline_peer_ids {
                // 使用 \x1F (ASCII Unit Separator) 作为分隔符，避免 doc_id/block_id
                // 含 ':' 时 entry_id 碰撞导致 sync_log INSERT OR REPLACE 静默覆盖。
                let sep = '\x1f';
                let (entry_id, delta_id) = if let Some(block_id) = &change.block_id {
                    (
                        format!("{peer_id}{sep}{doc_id}{sep}{block_id}{sep}{frontier_str}"),
                        format!("block_delta{sep}{block_id}"),
                    )
                } else {
                    (
                        format!("{peer_id}{sep}{doc_id}{sep}meta{sep}{frontier_str}"),
                        "meta_delta".to_string(),
                    )
                };
                if let Err(e) = self
                    .store_forward
                    .record_pending(&entry_id, doc_id, &delta_id, peer_id, "quic")
                {
                    // 编辑已通过 apply_local_edit 持久化，传播错误会让 UI 误以为编辑失败而重试，
                    // 导致 double-apply。改为 error! 级别日志：变更已持久化，store-and-forward
                    // 记录失败时，对端上线后 on_peer_summary → run_push_pull 会导出当前状态（含此编辑）。
                    error!(
                        peer_id = %peer_id,
                        doc_id = %doc_id,
                        error = %e,
                        "store-and-forward 记录待发失败；变更已持久化，对端上线后通过 push/pull 补发"
                    );
                }
            }
            debug!(
                online = online_peers.len(),
                offline = offline_peer_ids.len(),
                "本地变更推送完成（离线 peer 已记录待发）"
            );
        }

        Ok(())
    }

    /// 处理对端 AckSummary：持久化 ack_frontier 到 DB。
    ///
    /// 封装在引擎层而非 session 层，使引擎能感知对端确认进度，
    /// 为后续水位计算和 compaction 触发提供基础。
    ///
    /// **不在此处更新 `block_frontiers`**：`ack_frontier` 是 per-doc 聚合的，
    /// 不区分 block——peer 可能 ack 了 MetaDoc 进度但尚未收到 block 数据。
    /// 从 doc-level ack 推进 block_frontiers 会导致后续 `export_block_delta`
    /// 跳过 block 的 base edits（peer 收到 delta 但没有 base snapshot）。
    /// `block_frontiers` 只在 `apply_remote_block_delta`（传输确认收到 block 数据）时更新。
    pub fn handle_ack_summary(&self, msg: &tacit_core::AckSummary) -> CoreResult<()> {
        let conn = self.doc_store.store().conn();
        tacit_store::dao::upsert_ack(&conn, msg)?;
        Ok(())
    }

    /// 处理远端撤销消息：移除 peer 状态并发射事件。
    ///
    /// 收到 `RevokePeer` 后：
    /// 1. 从 `peer_states` 中移除被撤销的 peer
    /// 2. 清理该 peer 的依赖等待条目
    /// 3. 发射 `PeerRevoked` 事件供上层（PeerRegistry / UI）处理
    pub fn handle_revoke(&self, revoked_peer: &PeerId, _reason: &str) -> CoreResult<()> {
        // 1. 移除 peer 同步状态
        let was_known = {
            let mut states = self.peer_states.lock();
            states.remove(revoked_peer).is_some()
        };

        // 即使 peer_states 中不存在（例如 peer 仅在 DB 中注册但未在线），
        // 也需要持久化撤销状态到数据库，防止重启后恢复信任。
        // 2. 持久化撤销状态到数据库
        {
            let conn = self.doc_store.store().conn();
            tacit_store::dao::revoke_peer(&conn, revoked_peer)?;
        }

        if was_known {
            // 3. 清理该 peer 的依赖等待条目
            self.pending.remove_peer(revoked_peer);
        }

        // 4. 发射事件，确保上层（PeerRegistry / UI）能感知到该 peer 被撤销，即使其当前不在线
        self.push_action(SyncAction::EmitEvent(tacit_core::CoreEvent::PeerRevoked {
            peer_id: revoked_peer.clone(),
        }));

        debug!(
            peer = %revoked_peer,
            was_known,
            "peer 已被撤销，状态已清理并持久化"
        );

        Ok(())
    }

    /// 处理远程信任链引入消息（§12.2 Introduce）。
    ///
    /// 收到 `IntroducePeer` 后：
    /// 1. 校验介绍人是否为已信任的 peer（防止未知 peer 随意引入）
    /// 2. 将被介绍的 peer 写入 `peers` 表（`TrustState::Pending`），供后续直接连接验证
    /// 3. 发射 `PeerIntroduced` 事件，供上层（PeerRegistry / UI）感知新 peer
    /// 4. 若被介绍的 peer 携带 endpoint，可选触发连接尝试（由上层决策）
    ///
    /// 安全模型：
    /// - 介绍人必须是当前已知的在线 peer（`peer_states` 中存在）
    /// - 被介绍的 peer 初始为 `Pending` 状态，不自动信任
    /// - 后续需通过 Noise 握手完成身份验证后升级为 `Trusted`
    pub fn handle_introduce(
        &self,
        msg: &tacit_transport::IntroducePeer,
        sender_peer_id: &PeerId,
    ) -> CoreResult<()> {
        // 0. 拒绝引入本地 peer 自身：本地节点不应被注册为自身的 Pending 节点
        if msg.introduced_peer == *self.doc_store.peer_id() {
            return Err(tacit_core::CoreError::Sync("不能引入本地 peer 自身".into()));
        }

        // 1. 校验发送者 == 介绍人（防止第三方冒充介绍人发起引入）
        if sender_peer_id != &msg.introducer {
            return Err(tacit_core::CoreError::Sync(format!(
                "介绍消息发送者 {sender_peer_id} 与介绍人 {} 不匹配，拒绝引入",
                msg.introducer
            )));
        }

        // 2. 校验介绍人是否已知且已被信任（Pending peer 不得引入他人）
        let introducer_trusted = {
            let conn = self.doc_store.store().conn();
            match tacit_store::dao::get_peer(&conn, &msg.introducer) {
                Ok(Some(record)) => record.trust_state == tacit_core::TrustState::Trusted,
                _ => false,
            }
        };

        if !introducer_trusted {
            return Err(tacit_core::CoreError::Sync(format!(
                "介绍人 {} 未被信任，拒绝引入未知信任链",
                msg.introducer
            )));
        }

        // 3. 校验被介绍 peer 的公钥 hex 格式（必须是 64 字符 hex，解码为 32 字节）
        if msg.introduced_pubkey_hex.len() != 64 || hex::decode(&msg.introduced_pubkey_hex).is_err()
        {
            return Err(tacit_core::CoreError::Sync(format!(
                "被介绍的 peer 公钥 hex 格式不合法: {}",
                msg.introduced_pubkey_hex
            )));
        }

        // 4. 将被介绍的 peer 写入 peers 表（Pending 状态）
        //    同时清除该 peer 的负缓存条目——如果之前被拒绝过，
        //    现在通过介绍进入信任链，后续 on_peer_summary 应允许 DB 查询。
        self.untrusted_cache.lock().remove(&msg.introduced_peer);
        {
            let conn = self.doc_store.store().conn();
            let existing = tacit_store::dao::get_peer(&conn, &msg.introduced_peer)?;

            // 已存在的 peer：
            // - Trusted peer：不覆盖公钥/信任状态/endpoint，防止劫持
            // - Pending peer：允许更新公钥和 endpoint（介绍人已验证为 Trusted）。
            //   这防止恶意 peer 预注册假公钥锁定 victim peer ID 的攻击。
            if let Some(mut record) = existing {
                if record.trust_state == tacit_core::TrustState::Pending {
                    let mut updated = false;
                    if record.device_pubkey != msg.introduced_pubkey_hex {
                        record.device_pubkey = msg.introduced_pubkey_hex.clone();
                        updated = true;
                    }
                    if let Some(addr) = &msg.endpoint {
                        let parsed = parse_endpoint(addr);
                        if record.last_endpoint.as_ref() != Some(&parsed) {
                            record.last_endpoint = Some(parsed);
                            updated = true;
                        }
                    }
                    if updated {
                        tacit_store::dao::upsert_peer(&conn, &record)?;
                        debug!(
                            introduced = %msg.introduced_peer,
                            "远程信任链引入：更新 Pending peer 的公钥/endpoint"
                        );
                    }
                } else {
                    debug!(
                        introduced = %msg.introduced_peer,
                        "远程信任链引入：忽略对已信任 peer 的 endpoint 更新以防劫持"
                    );
                }
            } else {
                let record = tacit_core::PeerRecord {
                    peer_id: msg.introduced_peer.clone(),
                    device_pubkey: msg.introduced_pubkey_hex.clone(),
                    capabilities: Default::default(),
                    trust_state: tacit_core::TrustState::Pending,
                    anchor_priority: 0,
                    last_seen_at: SystemTime::now(),
                    last_endpoint: msg.endpoint.as_ref().map(|addr| parse_endpoint(addr)),
                    nat_capability: tacit_core::NatCapability::Unknown,
                    relay_hint: None,
                    success_ema: 0.0,
                    rotation_seq: 0,
                };
                tacit_store::dao::upsert_peer(&conn, &record)?;
                debug!(
                    introducer = %msg.introducer,
                    introduced = %msg.introduced_peer,
                    "远程信任链引入：新 peer 已注册为 Pending"
                );
            }
        }

        // 3. 发射事件
        self.push_action(SyncAction::EmitEvent(
            tacit_core::CoreEvent::PeerIntroduced {
                introducer: msg.introducer.clone(),
                introduced_peer: msg.introduced_peer.clone(),
                introduced_pubkey_hex: msg.introduced_pubkey_hex.clone(),
                endpoint: msg.endpoint.clone(),
            },
        ));

        // 注意：不在此处将 Pending peer 插入 peer_states。
        // peer_states 用于 push_local_change 识别离线 peer 并生成 store-and-forward 记录，
        // 未信任的 Pending peer 不应累积同步消息。仅在升级为 Trusted 且收到 PeerSummary 时才插入。

        Ok(())
    }

    /// 处理密钥轮换通知（§12.2 KeyRotate）。
    ///
    /// 收到 `KeyRotateNotice` 后：
    /// 1. 校验 peer 是否已知（未知的 peer 不允许轮换密钥）
    /// 2. 校验 `rotation_seq` 单调递增（防止重放攻击）
    /// 3. 更新 `peers` 表中该 peer 的 `device_pubkey`
    /// 4. 发射 `PeerKeyRotated` 事件，供上层（Crypto 层 / PeerRegistry）更新密钥缓存
    ///
    /// 安全模型：
    /// - `rotation_seq` 必须大于已存储的序号（从 0 开始，首次轮换为 1）
    /// - 新公钥写入后，旧公钥立即失效，后续握手使用新公钥验证
    /// - 轮换不改变 `TrustState`（已信任的 peer 轮换密钥后仍为 Trusted）
    pub fn handle_key_rotate(&self, msg: &tacit_transport::KeyRotateNotice) -> CoreResult<()> {
        // 拒绝为本地 peer 执行密钥轮换：本地密钥由本地安全管理，不响应网络端轮换通知
        if msg.peer_id == *self.doc_store.peer_id() {
            return Err(tacit_core::CoreError::Crypto(
                "不能为本地 peer 执行密钥轮换".into(),
            ));
        }

        // 0. 校验新公钥 hex 格式（必须是 64 字符 hex，解码为 32 字节）
        if msg.new_pubkey_hex.len() != 64 || hex::decode(&msg.new_pubkey_hex).is_err() {
            return Err(tacit_core::CoreError::Crypto(format!(
                "新公钥 hex 格式不合法: {}",
                msg.new_pubkey_hex
            )));
        }

        // 1. 校验 peer 是否已知
        let conn = self.doc_store.store().conn();
        let existing = tacit_store::dao::get_peer(&conn, &msg.peer_id)?;

        let mut record = existing.ok_or_else(|| {
            tacit_core::CoreError::PeerNotFound(format!(
                "密钥轮换失败：peer {} 不在已知列表中",
                msg.peer_id
            ))
        })?;

        // 2. 校验 rotation_seq 单调递增（使用 peers 表中独立的 rotation_seq 列）
        let current_seq = record.rotation_seq;
        if msg.rotation_seq <= current_seq {
            return Err(tacit_core::CoreError::Crypto(format!(
                "密钥轮换序号不递增：当前 {}，收到 {}（可能是重放攻击）",
                current_seq, msg.rotation_seq
            )));
        }

        // 3. 验证轮换签名：用旧公钥验证，防止第三方伪造轮换通知
        let sign_message = format!(
            "{}:{}:{}",
            msg.peer_id, msg.new_pubkey_hex, msg.rotation_seq
        );
        let old_pubkey_bytes = hex::decode(&record.device_pubkey)
            .map_err(|e| tacit_core::CoreError::Crypto(format!("旧公钥 hex 解码失败: {e}")))?;
        let old_pubkey_arr: [u8; 32] = old_pubkey_bytes.as_slice().try_into().map_err(|_| {
            tacit_core::CoreError::Crypto("旧公钥长度不合法（期望 32 字节）".into())
        })?;
        tacit_crypto::verify(sign_message.as_bytes(), &msg.signature, &old_pubkey_arr)?;

        // 4. 更新公钥与序号
        let old_pubkey = record.device_pubkey.clone();
        record.device_pubkey = msg.new_pubkey_hex.clone();
        record.rotation_seq = msg.rotation_seq;
        tacit_store::dao::upsert_peer(&conn, &record)?;

        debug!(
            peer = %msg.peer_id,
            old_pubkey = %old_pubkey,
            new_pubkey = %msg.new_pubkey_hex,
            seq = msg.rotation_seq,
            "密钥轮换完成"
        );

        // 4. 发射事件
        self.push_action(SyncAction::EmitEvent(
            tacit_core::CoreEvent::PeerKeyRotated {
                peer_id: msg.peer_id.clone(),
                new_pubkey_hex: msg.new_pubkey_hex.clone(),
                rotation_seq: msg.rotation_seq,
            },
        ));

        Ok(())
    }

    /// 推送动作到优先级队列。
    ///
    /// 公开供 session 层（tacit-session）在响应 NeedRanges 等场景下直接入队。
    pub fn push_action(&self, action: SyncAction) {
        self.actions.push(action);
    }

    /// 标记已信任 peer 为在线状态（不修改 frontier）。
    ///
    /// 供 FFI 层的 `ffi_on_peer_online` 调用——当宿主只调 `ffi_on_peer_online`
    /// 而尚未调 `ffi_on_peer_summary` 时，确保 `push_local_change` 路由到
    /// live send 而非 store-and-forward。后续 `ffi_on_peer_summary` 会用
    /// 真实 frontier 覆盖并触发 sync。
    ///
    /// **信任验证**：若 peer 不在 `peer_states` 中（即未在 engine 构造时预加载），
    /// 会查询 DB 确认其 `trust_state == Trusted` 后才创建 entry。
    /// 非信任 peer 不会被插入 `peer_states`，维护"peer_states 中的 peer 必然是
    /// Trusted"的不变量。
    ///
    /// 返回 `true` 表示 peer 已标记 online，`false` 表示 peer 未信任（已忽略）。
    pub fn mark_peer_online(&self, peer_id: &PeerId) -> bool {
        // 快路径：peer 已在 peer_states 中
        {
            let mut states = self.peer_states.lock();
            if let Some(s) = states.get_mut(peer_id) {
                s.online = true;
                s.last_seen = SystemTime::now();
                return true;
            }
        }
        // 慢路径：peer 不在 peer_states 中，查 DB 确认信任状态
        // DoS 防护：先查负缓存
        if self.untrusted_cache.lock().contains(peer_id) {
            tracing::warn!(peer = %peer_id, "mark_peer_online 拒绝：负缓存命中");
            return false;
        }
        let is_trusted = {
            let conn = self.doc_store.store().conn();
            match tacit_store::dao::get_peer(&conn, peer_id) {
                Ok(Some(record)) => record.trust_state == tacit_core::TrustState::Trusted,
                Ok(None) => false,
                Err(e) => {
                    tracing::error!(peer = %peer_id, error = %e, "mark_peer_online 查询信任状态失败");
                    return false;
                }
            }
        };
        if !is_trusted {
            self.untrusted_cache.lock().insert(peer_id.clone());
            tracing::warn!(peer = %peer_id, "mark_peer_online 拒绝：peer 未信任");
            return false;
        }
        // 信任通过，创建 entry
        let now = SystemTime::now();
        let mut states = self.peer_states.lock();
        states
            .entry(peer_id.clone())
            .or_insert_with(|| PeerSyncState {
                known_frontier: Frontier::new(),
                last_seen: now,
                online: true,
                block_frontiers: Default::default(),
                meta_frontiers: Default::default(),
            });
        if let Some(s) = states.get_mut(peer_id) {
            s.online = true;
            s.last_seen = now;
        }
        true
    }

    /// 返回当前所有在线 peer 的 ID 列表。
    ///
    /// 供 recovery 编排器在冷文档追赶阶段为每个在线 peer 生成低优 RequestDelta。
    pub fn online_peers(&self) -> Vec<PeerId> {
        let states = self.peer_states.lock();
        states
            .iter()
            .filter(|(_, s)| s.online)
            .map(|(p, _)| p.clone())
            .collect()
    }
}

impl SyncEngine for DefaultSyncEngine {
    fn on_local_change(&self, doc_id: DocId, change: ChangeEnvelope) -> CoreResult<()> {
        // 推送给所有在线 peer
        self.push_local_change(&doc_id, &change)?;
        Ok(())
    }

    fn on_peer_summary(&self, peer_id: PeerId, summary: PeerSummary) -> CoreResult<()> {
        // 信任验证：如果 peer 不在内存 peer_states 中，查 DB 确认是否 Trusted。
        // 这是首次收到已信任 peer summary 时的入口——DB 中已有 Trusted 记录但
        // peer_states 尚未包含（例如 engine 构造后新增的 Trusted peer）。
        if !self.peer_states.lock().contains_key(&peer_id) {
            // DoS 防护：先查负缓存，如果该 peer 已被确认为非 Trusted，直接拒绝，
            // 避免未信任 peer 频繁发送 Capabilities 触发重复 DB 查询。
            if self.untrusted_cache.lock().contains(&peer_id) {
                return Err(tacit_core::CoreError::Sync(format!(
                    "拒绝未信任 peer {} 的 summary（负缓存命中）",
                    peer_id
                )));
            }

            let is_trusted = {
                let conn = self.doc_store.store().conn();
                match tacit_store::dao::get_peer(&conn, &peer_id) {
                    Ok(Some(record)) => record.trust_state == tacit_core::TrustState::Trusted,
                    Ok(None) => false,
                    Err(e) => {
                        // DB 错误（如锁竞争、I/O 故障）不应写入负缓存，
                        // 否则瞬态错误会变成永久拒绝（直到 engine 重启）。
                        tracing::error!(peer = %peer_id, error = %e, "查询 peer 信任状态失败");
                        return Err(e);
                    }
                }
            };
            if !is_trusted {
                // 缓存所有非 Trusted 的 peer（包括 Pending 和 Revoked），
                // 防止未信任 peer 高频发送 Capabilities 触发重复 DB 查询。
                // 当 Pending peer 通过 handle_introduce 升级为 Trusted 时，
                // handle_introduce 会清除其负缓存条目。
                let mut cache = self.untrusted_cache.lock();
                // 容量限制：防止攻击者通过大量随机 PeerId 耗尽内存。
                // 达到上限时清空整个缓存（安全——负缓存清空只会导致
                // 后续请求重新查一次 DB，不影响正确性）。
                if cache.len() >= 10_000 {
                    cache.clear();
                }
                cache.insert(peer_id.clone());
                return Err(tacit_core::CoreError::Sync(format!(
                    "拒绝未信任 peer {} 的 summary",
                    peer_id
                )));
            }
            // Trusted peer 首次出现，从负缓存中移除。
            // peer_states 的插入由下方 states.insert 统一处理，
            // 无需在此处 or_insert_with（会被下方 insert 覆盖，造成双重锁）。
            self.untrusted_cache.lock().remove(&peer_id);
        }

        // 更新 peer 状态，检测从离线→在线的转换
        let _was_offline = {
            let mut states = self.peer_states.lock();
            let was_offline = states.get(&peer_id).map(|s| !s.online).unwrap_or(true);
            // 保留已有的 block_frontiers，仅更新 meta frontier / online / last_seen
            let block_frontiers = states
                .get(&peer_id)
                .map(|s| s.block_frontiers.clone())
                .unwrap_or_default();
            let meta_frontiers = states
                .get(&peer_id)
                .map(|s| s.meta_frontiers.clone())
                .unwrap_or_default();
            // 若 summary.frontier 为空（如 FFI 宿主不携带 frontier 信息），
            // 保留已有的 known_frontier，避免覆盖 delta 优化基线。
            // FFI 路径（ffi_on_peer_summary）总是传空 frontier，
            // 若始终覆盖会导致每次调用都重置为空，触发全量 snapshot flood。
            // peer 重置场景由 run_push_pull 的 RequestDelta 拉取恢复：
            // peer 收到 RequestDelta 后发现自己无数据，请求 snapshot 即可追上。
            let known_frontier = if summary.frontier.is_empty() {
                states
                    .get(&peer_id)
                    .map(|s| s.known_frontier.clone())
                    .unwrap_or_default()
            } else {
                summary.frontier.clone()
            };
            states.insert(
                peer_id.clone(),
                PeerSyncState {
                    known_frontier,
                    last_seen: SystemTime::now(),
                    online: summary.online,
                    block_frontiers,
                    meta_frontiers,
                },
            );
            was_offline
        };

        // peer 在线时：重发未投递的待发消息。
        // 不依赖 was_offline 标志——mark_peer_online 可能在 on_peer_summary 之前
        // 已设 online=true，导致 was_offline=false，但 S&F 记录仍需重发。
        if summary.online {
            match self.store_forward.list_undelivered(&peer_id) {
                Ok(records) => {
                    if !records.is_empty() {
                        info!(
                            peer_id = %peer_id,
                            count = records.len(),
                            "peer 上线，重发未投递消息"
                        );
                        // 去重：同一 (doc_id, block_id) 只导出/发送一次最新 delta
                        // 逆序遍历（最新优先），确保发送最新记录的 entry_id
                        let mut sent_deltas: std::collections::HashSet<(DocId, Option<BlockId>)> =
                            std::collections::HashSet::new();
                        // 收集去重跳过的 entry_id，循环结束后批量标记（避免逐条 auto-commit 的 fsync 开销）
                        let mut dedup_entry_ids: Vec<String> = Vec::new();
                        for rec in records.iter().rev() {
                            // 从 delta_id 解析出 block_id（格式: "block_delta\x1f{id}" 或 "meta_delta"）
                            let block_id = if rec.delta_id == "meta_delta" {
                                None
                            } else if let Some(bid_str) =
                                rec.delta_id.strip_prefix("block_delta\u{1f}")
                            {
                                Some(BlockId::new(bid_str))
                            } else {
                                debug!(
                                    peer_id = %peer_id,
                                    delta_id = %rec.delta_id,
                                    "未知 delta_id 格式，当作 meta_delta 处理"
                                );
                                None
                            };

                            // 去重：已成功发送过该 (doc_id, block_id) 的最新 delta，标记已投递+已确认并跳过
                            let key = (rec.doc_id.clone(), block_id.clone());
                            if sent_deltas.contains(&key) {
                                dedup_entry_ids.push(rec.entry_id.clone());
                                continue;
                            }

                            // Block delta：不使用 ack_frontier（可能被 block delta 覆盖），
                            // 直接导出 snapshot。
                            // Meta delta：用 peer 的 known_frontier（来自 Capabilities/PeerSummary）
                            // 作为增量基线，而非 ack_frontier（会被 apply_remote_block_delta
                            // 覆盖为 block frontier，导致 meta delta baseline 不正确）。
                            let peer_meta_frontier = if block_id.is_some() {
                                Frontier::new()
                            } else {
                                let states = self.peer_states.lock();
                                states
                                    .get(&peer_id)
                                    .and_then(|s| s.meta_frontiers.get(&rec.doc_id).cloned())
                                    .unwrap_or_default()
                            };

                            let bytes_res = if let Some(ref bid) = block_id {
                                // Block 的 Frontier 与 MetaDoc 的 summary.frontier 不兼容，
                                // 直接导出 snapshot
                                self.doc_store.export_block_snapshot(&rec.doc_id, bid)
                            } else if peer_meta_frontier.is_empty() {
                                self.doc_store.export_meta_snapshot(&rec.doc_id)
                            } else {
                                self.doc_store
                                    .export_meta_delta(&rec.doc_id, &peer_meta_frontier)
                                    .or_else(|_| self.doc_store.export_meta_snapshot(&rec.doc_id))
                            };

                            let bytes = match bytes_res {
                                Ok(b) => b,
                                Err(e) => {
                                    // BlockNotFound/DocNotFound 等永久性错误：
                                    // 标记为已投递，防止无限重试和数据库累积
                                    if matches!(
                                        e,
                                        tacit_core::CoreError::BlockNotFound { .. }
                                            | tacit_core::CoreError::DocNotFound(_)
                                    ) {
                                        dedup_entry_ids.push(rec.entry_id.clone());
                                        continue;
                                    }
                                    debug!(
                                        peer_id = %peer_id,
                                        doc_id = %rec.doc_id,
                                        error = %e,
                                        "重发：导出 delta 失败，跳过"
                                    );
                                    continue;
                                }
                            };

                            self.push_action(SyncAction::SendData {
                                peer_id: peer_id.clone(),
                                doc_id: rec.doc_id.clone(),
                                block_id,
                                bytes,
                                priority: Priority::High,
                                path: PathPreference::Any,
                                entry_id: Some(rec.entry_id.clone()),
                            });

                            sent_deltas.insert(key);
                        }

                        // 批量标记去重跳过的旧记录为已投递+已确认。
                        // 这些记录已被新版本覆盖（新版本已在 sync_log 中），不会重复发送。
                        // 标记它们可防止数据库无限累积。
                        if !dedup_entry_ids.is_empty() {
                            let refs: Vec<&str> =
                                dedup_entry_ids.iter().map(|s| s.as_str()).collect();
                            if let Err(e) = self
                                .store_forward
                                .mark_delivered_and_acknowledged_batch(&refs)
                            {
                                debug!(
                                    peer_id = %peer_id,
                                    error = %e,
                                    "批量标记去重记录失败"
                                );
                            }
                        }
                        // 实际发送的记录在 SyncSession::drive_outbound 中由
                        // mark_delivered_and_acknowledged_batch 统一标记。
                        // at-most-once 合约：transport Ok = 投递完成（CRDT 幂等保证安全）。
                        // 若帧在传输中丢失，run_push_pull 的 RequestDelta pull 可恢复数据。
                    }
                }
                Err(e) => {
                    debug!(
                        peer_id = %peer_id,
                        error = %e,
                        "重发未投递消息失败"
                    );
                }
            }
        }

        // 对所有已知 doc 发送 ack 摘要给 peer。
        // AckSummary 表示"本设备对该 doc 已确认到哪个 frontier"，
        // 因此 ack_frontier 应为本地 meta frontier，而非 peer 报告的 frontier。
        let docs = {
            let conn = self.doc_store.store().conn();
            tacit_store::dao::list_docs(&conn)?
        };
        for doc in docs {
            // 读取本地 meta frontier；若 doc 尚无 meta（刚创建），用空 frontier 兜底
            let local_frontier = self
                .doc_store
                .meta_frontier(&doc.doc_id)
                .unwrap_or_default();
            self.push_action(SyncAction::SendControl {
                peer_id: peer_id.clone(),
                msg: ControlMsg::AckSummary(AckSummary {
                    peer_id: self.config.peer_id.clone(),
                    doc_id: doc.doc_id.clone(),
                    ack_checkpoint: None,
                    ack_frontier: local_frontier,
                    updated_at: SystemTime::now(),
                    version_override: None,
                }),
                priority: Priority::Medium,
            });
        }
        Ok(())
    }

    fn request_sync(&self, peer_id: PeerId, reason: SyncReason) -> CoreResult<()> {
        self.push_action(SyncAction::EmitEvent(tacit_core::CoreEvent::SyncStarted {
            peer_id: peer_id.clone(),
            reason,
        }));
        // 同步前先刷新脏 block，确保最新编辑已持久化
        self.doc_store.flush_dirty_blocks()?;
        // Delta-on-reconnect: exchange complete version vectors; each side pushes
        // exactly what the other is missing (see `reconcile`).
        self.send_all_digests(&peer_id)?;
        self.push_action(SyncAction::EmitEvent(
            tacit_core::CoreEvent::SyncCompleted { peer_id },
        ));
        Ok(())
    }

    fn fast_resume(&self, viewport: Option<Viewport>) -> CoreResult<()> {
        // 首屏恢复策略：Meta-Document 骨架 → 可见 block → 活跃文档剩余 block → 冷文档追赶
        let coord = crate::recovery::RecoveryCoordinator::new(self.doc_store.clone());
        coord.first_screen_recovery(self, viewport)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tacit_store::Store;

    fn pid(n: u64) -> PeerId {
        PeerId(n.to_string())
    }

    fn make_engine() -> (DefaultSyncEngine, Arc<DocStore>) {
        let store = Store::open_memory().unwrap();
        let doc_store = Arc::new(DocStore::new(pid(1), store, 32));
        doc_store.create_doc(DocId::new("d1"), "note").unwrap();
        let engine = DefaultSyncEngine::new(
            doc_store.clone(),
            EngineConfig {
                peer_id: pid(1),
                ..Default::default()
            },
        );
        (engine, doc_store)
    }

    #[test]
    fn local_change_pushes_to_online_peer() {
        let (engine, doc_store) = make_engine();
        // 创建 block
        doc_store
            .create_block(
                &DocId::new("d1"),
                BlockId::new("b1"),
                tacit_core::BlockKind::Text,
            )
            .unwrap();
        // 标记 peer 在线
        write_trusted_peer(&doc_store, &pid(2));
        engine
            .on_peer_summary(
                pid(2),
                PeerSummary {
                    peer_id: pid(2),
                    online: true,
                    frontier: Frontier::new(),
                    capabilities: Default::default(),
                },
            )
            .unwrap();
        // 本地编辑
        doc_store
            .apply_local_edit(&DocId::new("d1"), &BlockId::new("b1"), b"hello")
            .unwrap();
        let frontier = doc_store
            .block_frontier(&DocId::new("d1"), &BlockId::new("b1"))
            .unwrap();
        engine
            .on_local_change(
                DocId::new("d1"),
                ChangeEnvelope {
                    doc_id: DocId::new("d1"),
                    block_id: Some(BlockId::new("b1")),
                    delta: bytes::Bytes::new(),
                    frontier,
                },
            )
            .unwrap();
        let actions = engine.drain_actions();
        // 应该有 SendData 动作
        assert!(actions
            .iter()
            .any(|a| matches!(a, SyncAction::SendData { .. })));
    }

    #[test]
    fn request_sync_generates_push_pull() {
        let (engine, doc_store) = make_engine();
        doc_store
            .create_block(
                &DocId::new("d1"),
                BlockId::new("b1"),
                tacit_core::BlockKind::Text,
            )
            .unwrap();
        doc_store
            .apply_local_edit(&DocId::new("d1"), &BlockId::new("b1"), b"data")
            .unwrap();
        engine
            .request_sync(pid(2), SyncReason::UserForeground)
            .unwrap();
        let actions = engine.drain_actions();
        // 应该有 SyncStarted 和 SyncCompleted 事件
        assert!(actions.iter().any(|a| matches!(
            a,
            SyncAction::EmitEvent(tacit_core::CoreEvent::SyncStarted { .. })
        )));
        assert!(actions.iter().any(|a| matches!(
            a,
            SyncAction::EmitEvent(tacit_core::CoreEvent::SyncCompleted { .. })
        )));
    }

    #[test]
    fn watermarks_computation() {
        let (engine, doc_store) = make_engine();
        // 注意：必须先释放 conn 锁，否则 compute_watermarks 内部再次获取会死锁。
        {
            let conn = doc_store.store().conn();
            // 插入两个 peer 的 ack
            tacit_store::dao::upsert_ack(
                &conn,
                &AckSummary {
                    peer_id: pid(2),
                    doc_id: DocId::new("d1"),
                    ack_checkpoint: None,
                    ack_frontier: Frontier::from_iter([(pid(1), 5)]),
                    updated_at: SystemTime::now(),
                    version_override: None,
                },
            )
            .unwrap();
            tacit_store::dao::upsert_ack(
                &conn,
                &AckSummary {
                    peer_id: pid(3),
                    doc_id: DocId::new("d1"),
                    ack_checkpoint: None,
                    ack_frontier: Frontier::from_iter([(pid(1), 3)]),
                    updated_at: SystemTime::now(),
                    version_override: None,
                },
            )
            .unwrap();
        } // conn 在此 drop
        let w = engine.compute_watermarks(&DocId::new("d1")).unwrap();
        // hard = min(5,3) = 3
        assert_eq!(w.hard_frontier.get(&pid(1)), Some(3));
        // soft = max(5,3) = 5
        assert_eq!(w.soft_frontier.get(&pid(1)), Some(5));
    }

    #[test]
    fn fast_resume_opens_all_docs() {
        let (engine, doc_store) = make_engine();
        doc_store
            .create_block(
                &DocId::new("d1"),
                BlockId::new("b1"),
                tacit_core::BlockKind::Text,
            )
            .unwrap();
        // fast_resume 不应报错
        engine.fast_resume(None).unwrap();
    }

    #[test]
    fn pending_queue_backoff() {
        let (engine, _doc_store) = make_engine();
        let now = Instant::now();
        // 入队一个依赖等待
        engine.pending_queue().enqueue(PendingBlockFetch {
            doc_id: DocId::new("d1"),
            block_id: BlockId::new("b1"),
            expected_frontier: Frontier::new(),
            observed_frontier: Frontier::new(),
            peer_id: pid(2),
            retry_at: now,
            retries: 0,
            phase: crate::pending::BackoffPhase::Normal,
        });
        // 处理到期条目
        engine.process_pending(now).unwrap();
        // 应该产生 RequestDelta 动作并重新入队
        let actions = engine.drain_actions();
        assert!(actions
            .iter()
            .any(|a| matches!(a, SyncAction::RequestDelta { .. })));
        assert_eq!(engine.pending_queue().len(), 1);
    }

    #[test]
    fn handle_revoke_removes_peer_and_emits_event() {
        let (engine, doc_store) = make_engine();
        // 注册 peer
        write_trusted_peer(&doc_store, &pid(2));
        engine
            .on_peer_summary(
                pid(2),
                PeerSummary {
                    peer_id: pid(2),
                    online: true,
                    frontier: Frontier::new(),
                    capabilities: Default::default(),
                },
            )
            .unwrap();
        // 确认 peer 已注册
        assert_eq!(engine.online_peers().len(), 1);

        // 撤销 peer
        engine.handle_revoke(&pid(2), "test revocation").unwrap();

        // peer 应已移除
        assert_eq!(engine.online_peers().len(), 0);

        // 应发射 PeerRevoked 事件
        let actions = engine.drain_actions();
        assert!(actions.iter().any(|a| matches!(
            a,
            SyncAction::EmitEvent(tacit_core::CoreEvent::PeerRevoked { .. })
        )));
    }

    #[test]
    fn handle_revoke_cleans_pending_queue() {
        let (engine, doc_store) = make_engine();
        // 注册 peer
        write_trusted_peer(&doc_store, &pid(2));
        engine
            .on_peer_summary(
                pid(2),
                PeerSummary {
                    peer_id: pid(2),
                    online: true,
                    frontier: Frontier::new(),
                    capabilities: Default::default(),
                },
            )
            .unwrap();
        // 入队依赖等待
        let now = Instant::now();
        engine.pending_queue().enqueue(PendingBlockFetch {
            doc_id: DocId::new("d1"),
            block_id: BlockId::new("b1"),
            expected_frontier: Frontier::new(),
            observed_frontier: Frontier::new(),
            peer_id: pid(2),
            retry_at: now,
            retries: 0,
            phase: crate::pending::BackoffPhase::Normal,
        });
        assert_eq!(engine.pending_queue().len(), 1);

        // 撤销 peer
        engine.handle_revoke(&pid(2), "test").unwrap();

        // 依赖等待应被清理
        assert_eq!(engine.pending_queue().len(), 0);
    }

    // ===== handle_introduce 测试 =====

    /// 辅助：仅写 DB 注册 Trusted peer（不调 on_peer_summary）。
    /// 测试可随后用自定义 online/frontier 参数调 on_peer_summary。
    fn write_trusted_peer(doc_store: &DocStore, peer_id: &PeerId) {
        let conn = doc_store.store().conn();
        tacit_store::dao::upsert_peer(
            &conn,
            &tacit_core::PeerRecord {
                peer_id: peer_id.clone(),
                device_pubkey: "trusted".to_string(),
                capabilities: Default::default(),
                trust_state: tacit_core::TrustState::Trusted,
                anchor_priority: 0,
                last_seen_at: SystemTime::now(),
                last_endpoint: None,
                nat_capability: tacit_core::NatCapability::Unknown,
                relay_hint: None,
                success_ema: 1.0,
                rotation_seq: 0,
            },
        )
        .unwrap();
    }

    /// 辅助：注册在线 peer（先写 DB 为 Trusted，再调 on_peer_summary 插入 peer_states）。
    /// 注意：conn 必须在 on_peer_summary 调用前释放，否则 parking_lot 不可重入会死锁。
    fn register_online_peer(engine: &DefaultSyncEngine, doc_store: &DocStore, peer_id: PeerId) {
        write_trusted_peer(doc_store, &peer_id);
        let summary = PeerSummary {
            peer_id: peer_id.clone(),
            online: true,
            frontier: Frontier::new(),
            capabilities: Default::default(),
        };
        engine.on_peer_summary(peer_id, summary).unwrap();
    }

    /// 辅助：注册已信任的在线 peer（DB + 内存）。
    fn register_trusted_peer(engine: &DefaultSyncEngine, doc_store: &DocStore, peer_id: PeerId) {
        register_online_peer(engine, doc_store, peer_id);
    }

    #[test]
    fn handle_introduce_registers_new_peer_as_pending() {
        let (engine, doc_store) = make_engine();
        register_trusted_peer(&engine, &doc_store, pid(2));

        let pubkey = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let msg = tacit_transport::IntroducePeer {
            introducer: pid(2),
            introduced_peer: pid(3),
            introduced_pubkey_hex: pubkey.to_string(),
            endpoint: Some("192.168.1.100:8080".to_string()),
        };
        engine.handle_introduce(&msg, &pid(2)).unwrap();

        let conn = doc_store.store().conn();
        let peer = tacit_store::dao::get_peer(&conn, &pid(3)).unwrap();
        assert!(peer.is_some());
        let peer = peer.unwrap();
        assert_eq!(peer.trust_state, tacit_core::TrustState::Pending);
        assert_eq!(peer.device_pubkey, pubkey);
        assert!(peer.last_endpoint.is_some());
    }

    #[test]
    fn handle_introduce_emits_peer_introduced_event() {
        let (engine, doc_store) = make_engine();
        register_trusted_peer(&engine, &doc_store, pid(2));

        let pubkey = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        let msg = tacit_transport::IntroducePeer {
            introducer: pid(2),
            introduced_peer: pid(3),
            introduced_pubkey_hex: pubkey.to_string(),
            endpoint: None,
        };
        engine.handle_introduce(&msg, &pid(2)).unwrap();

        let actions = engine.drain_actions();
        assert!(actions.iter().any(|a| matches!(
            a,
            SyncAction::EmitEvent(tacit_core::CoreEvent::PeerIntroduced {
                introduced_peer,
                ..
            }) if introduced_peer == &pid(3)
        )));
    }

    #[test]
    fn handle_introduce_rejects_unknown_introducer() {
        let (engine, _doc_store) = make_engine();

        let msg = tacit_transport::IntroducePeer {
            introducer: pid(99),
            introduced_peer: pid(3),
            introduced_pubkey_hex:
                "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef".to_string(),
            endpoint: None,
        };
        let result = engine.handle_introduce(&msg, &pid(99));
        assert!(result.is_err());
    }

    #[test]
    fn handle_introduce_rejects_mismatched_sender() {
        let (engine, doc_store) = make_engine();
        register_trusted_peer(&engine, &doc_store, pid(2));
        register_online_peer(&engine, &doc_store, pid(5));

        // pid(5) 试图冒充 pid(2) 发起引入
        let msg = tacit_transport::IntroducePeer {
            introducer: pid(2),
            introduced_peer: pid(3),
            introduced_pubkey_hex:
                "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef".to_string(),
            endpoint: None,
        };
        let result = engine.handle_introduce(&msg, &pid(5));
        assert!(result.is_err());
    }

    #[test]
    fn handle_introduce_does_not_overwrite_existing_peer() {
        let (engine, doc_store) = make_engine();
        register_trusted_peer(&engine, &doc_store, pid(2));

        {
            let conn = doc_store.store().conn();
            tacit_store::dao::upsert_peer(
                &conn,
                &tacit_core::PeerRecord {
                    peer_id: pid(3),
                    device_pubkey:
                        "aabbccdd11223344aabbccdd11223344aabbccdd11223344aabbccdd11223344"
                            .to_string(),
                    capabilities: Default::default(),
                    trust_state: tacit_core::TrustState::Trusted,
                    anchor_priority: 5,
                    last_seen_at: SystemTime::now(),
                    last_endpoint: None,
                    nat_capability: tacit_core::NatCapability::Unknown,
                    relay_hint: None,
                    success_ema: 0.9,
                    rotation_seq: 0,
                },
            )
            .unwrap();
        }

        let msg = tacit_transport::IntroducePeer {
            introducer: pid(2),
            introduced_peer: pid(3),
            introduced_pubkey_hex:
                "1122334455667788112233445566778811223344556677881122334455667788".to_string(),
            endpoint: None,
        };
        engine.handle_introduce(&msg, &pid(2)).unwrap();

        let conn = doc_store.store().conn();
        let peer = tacit_store::dao::get_peer(&conn, &pid(3)).unwrap().unwrap();
        assert_eq!(peer.trust_state, tacit_core::TrustState::Trusted);
        assert_eq!(
            peer.device_pubkey,
            "aabbccdd11223344aabbccdd11223344aabbccdd11223344aabbccdd11223344"
        );
    }

    // ===== handle_key_rotate 测试 =====

    /// 辅助：生成 DeviceIdentity 并返回 (identity, pubkey_hex)。
    fn make_identity() -> (tacit_crypto::identity::DeviceIdentity, String) {
        let id = tacit_crypto::identity::DeviceIdentity::generate().unwrap();
        let pubkey_hex = hex::encode(id.public_key());
        (id, pubkey_hex)
    }

    /// 辅助：用旧身份签发 KeyRotateNotice。
    fn sign_rotation(
        identity: &tacit_crypto::identity::DeviceIdentity,
        peer_id: &PeerId,
        new_pubkey_hex: &str,
        rotation_seq: u64,
    ) -> tacit_transport::KeyRotateNotice {
        let message = format!("{}:{}:{}", peer_id, new_pubkey_hex, rotation_seq);
        let sig = tacit_crypto::sign(identity, message.as_bytes());
        tacit_transport::KeyRotateNotice {
            peer_id: peer_id.clone(),
            new_pubkey_hex: new_pubkey_hex.to_string(),
            rotation_seq,
            signature: sig.to_vec(),
        }
    }

    #[test]
    fn handle_key_rotate_updates_pubkey_and_seq() {
        let (engine, doc_store) = make_engine();
        register_online_peer(&engine, &doc_store, pid(2));

        let (old_id, old_pubkey_hex) = make_identity();
        let (_, new_pubkey_hex) = make_identity();

        {
            let conn = doc_store.store().conn();
            tacit_store::dao::upsert_peer(
                &conn,
                &tacit_core::PeerRecord {
                    peer_id: pid(2),
                    device_pubkey: old_pubkey_hex,
                    capabilities: Default::default(),
                    trust_state: tacit_core::TrustState::Trusted,
                    anchor_priority: 0,
                    last_seen_at: SystemTime::now(),
                    last_endpoint: None,
                    nat_capability: tacit_core::NatCapability::Unknown,
                    relay_hint: None,
                    success_ema: 1.0,
                    rotation_seq: 0,
                },
            )
            .unwrap();
        }

        let msg = sign_rotation(&old_id, &pid(2), &new_pubkey_hex, 1);
        engine.handle_key_rotate(&msg).unwrap();

        let conn = doc_store.store().conn();
        let peer = tacit_store::dao::get_peer(&conn, &pid(2)).unwrap().unwrap();
        assert_eq!(peer.device_pubkey, new_pubkey_hex);
        assert_eq!(peer.rotation_seq, 1);
        assert_eq!(peer.trust_state, tacit_core::TrustState::Trusted);
    }

    #[test]
    fn handle_key_rotate_emits_event() {
        let (engine, doc_store) = make_engine();
        register_online_peer(&engine, &doc_store, pid(2));

        let (old_id, old_pubkey_hex) = make_identity();
        let (_, new_pubkey_hex) = make_identity();

        {
            let conn = doc_store.store().conn();
            tacit_store::dao::upsert_peer(
                &conn,
                &tacit_core::PeerRecord {
                    peer_id: pid(2),
                    device_pubkey: old_pubkey_hex,
                    capabilities: Default::default(),
                    trust_state: tacit_core::TrustState::Trusted,
                    anchor_priority: 0,
                    last_seen_at: SystemTime::now(),
                    last_endpoint: None,
                    nat_capability: tacit_core::NatCapability::Unknown,
                    relay_hint: None,
                    success_ema: 1.0,
                    rotation_seq: 0,
                },
            )
            .unwrap();
        }

        let msg = sign_rotation(&old_id, &pid(2), &new_pubkey_hex, 1);
        engine.handle_key_rotate(&msg).unwrap();

        let actions = engine.drain_actions();
        assert!(actions.iter().any(|a| matches!(
            a,
            SyncAction::EmitEvent(tacit_core::CoreEvent::PeerKeyRotated {
                peer_id,
                rotation_seq: 1,
                ..
            }) if peer_id == &pid(2)
        )));
    }

    #[test]
    fn handle_key_rotate_rejects_unknown_peer() {
        let (engine, _doc_store) = make_engine();

        let msg = tacit_transport::KeyRotateNotice {
            peer_id: pid(99),
            new_pubkey_hex: "newkey".to_string(),
            rotation_seq: 1,
            signature: vec![0u8; 64],
        };
        let result = engine.handle_key_rotate(&msg);
        assert!(result.is_err());
    }

    #[test]
    fn handle_key_rotate_rejects_non_incrementing_seq() {
        let (engine, doc_store) = make_engine();
        register_online_peer(&engine, &doc_store, pid(2));

        let (_, pubkey_hex) = make_identity();
        let pubkey_hex_check = pubkey_hex.clone();

        {
            let conn = doc_store.store().conn();
            tacit_store::dao::upsert_peer(
                &conn,
                &tacit_core::PeerRecord {
                    peer_id: pid(2),
                    device_pubkey: pubkey_hex,
                    capabilities: Default::default(),
                    trust_state: tacit_core::TrustState::Trusted,
                    anchor_priority: 0,
                    last_seen_at: SystemTime::now(),
                    last_endpoint: None,
                    nat_capability: tacit_core::NatCapability::Unknown,
                    relay_hint: None,
                    success_ema: 1.0,
                    rotation_seq: 3,
                },
            )
            .unwrap();
        }

        // seq=3 不递增
        let msg = tacit_transport::KeyRotateNotice {
            peer_id: pid(2),
            new_pubkey_hex: "00".repeat(32),
            rotation_seq: 3,
            signature: vec![0u8; 64],
        };
        assert!(engine.handle_key_rotate(&msg).is_err());

        // seq=2 回退
        let msg = tacit_transport::KeyRotateNotice {
            peer_id: pid(2),
            new_pubkey_hex: "00".repeat(32),
            rotation_seq: 2,
            signature: vec![0u8; 64],
        };
        assert!(engine.handle_key_rotate(&msg).is_err());

        // 公钥不变
        let conn = doc_store.store().conn();
        let peer = tacit_store::dao::get_peer(&conn, &pid(2)).unwrap().unwrap();
        assert_eq!(peer.device_pubkey, pubkey_hex_check);
    }

    #[test]
    fn handle_key_rotate_rejects_invalid_signature() {
        let (engine, doc_store) = make_engine();
        register_online_peer(&engine, &doc_store, pid(2));

        let (_, old_pubkey_hex) = make_identity();
        let old_pubkey_hex_check = old_pubkey_hex.clone();

        {
            let conn = doc_store.store().conn();
            tacit_store::dao::upsert_peer(
                &conn,
                &tacit_core::PeerRecord {
                    peer_id: pid(2),
                    device_pubkey: old_pubkey_hex,
                    capabilities: Default::default(),
                    trust_state: tacit_core::TrustState::Trusted,
                    anchor_priority: 0,
                    last_seen_at: SystemTime::now(),
                    last_endpoint: None,
                    nat_capability: tacit_core::NatCapability::Unknown,
                    relay_hint: None,
                    success_ema: 1.0,
                    rotation_seq: 0,
                },
            )
            .unwrap();
        }

        // 用无效签名
        let msg = tacit_transport::KeyRotateNotice {
            peer_id: pid(2),
            new_pubkey_hex: "00".repeat(32),
            rotation_seq: 1,
            signature: vec![0u8; 64],
        };
        assert!(engine.handle_key_rotate(&msg).is_err());

        // 公钥不变
        let conn = doc_store.store().conn();
        let peer = tacit_store::dao::get_peer(&conn, &pid(2)).unwrap().unwrap();
        assert_eq!(peer.device_pubkey, old_pubkey_hex_check);
    }

    #[test]
    fn handle_key_rotate_chained_rotations() {
        let (engine, doc_store) = make_engine();
        register_online_peer(&engine, &doc_store, pid(2));

        let (id_v0, pubkey_v0) = make_identity();
        let (id_v1, pubkey_v1) = make_identity();
        let (id_v2, pubkey_v2) = make_identity();
        let (_id_v3, pubkey_v3) = make_identity();

        {
            let conn = doc_store.store().conn();
            tacit_store::dao::upsert_peer(
                &conn,
                &tacit_core::PeerRecord {
                    peer_id: pid(2),
                    device_pubkey: pubkey_v0,
                    capabilities: Default::default(),
                    trust_state: tacit_core::TrustState::Trusted,
                    anchor_priority: 0,
                    last_seen_at: SystemTime::now(),
                    last_endpoint: None,
                    nat_capability: tacit_core::NatCapability::Unknown,
                    relay_hint: None,
                    success_ema: 1.0,
                    rotation_seq: 0,
                },
            )
            .unwrap();
        }

        // seq=1: 用 id_v0 签名，轮换到 pubkey_v1
        let msg = sign_rotation(&id_v0, &pid(2), &pubkey_v1, 1);
        engine.handle_key_rotate(&msg).unwrap();

        // seq=2: 用 id_v1 签名，轮换到 pubkey_v2
        let msg = sign_rotation(&id_v1, &pid(2), &pubkey_v2, 2);
        engine.handle_key_rotate(&msg).unwrap();

        // seq=3: 用 id_v2 签名，轮换到 pubkey_v3
        let msg = sign_rotation(&id_v2, &pid(2), &pubkey_v3, 3);
        engine.handle_key_rotate(&msg).unwrap();

        let conn = doc_store.store().conn();
        let peer = tacit_store::dao::get_peer(&conn, &pid(2)).unwrap().unwrap();
        assert_eq!(peer.device_pubkey, pubkey_v3);
        assert_eq!(peer.rotation_seq, 3);
    }

    // ===== Store-and-forward 接入测试 =====

    #[test]
    fn local_change_records_pending_for_offline_peer() {
        let (engine, doc_store) = make_engine();
        doc_store
            .create_block(
                &DocId::new("d1"),
                BlockId::new("b1"),
                tacit_core::BlockKind::Text,
            )
            .unwrap();
        doc_store
            .apply_local_edit(&DocId::new("d1"), &BlockId::new("b1"), b"hello")
            .unwrap();
        let frontier = doc_store
            .block_frontier(&DocId::new("d1"), &BlockId::new("b1"))
            .unwrap();

        // 注册离线 peer
        write_trusted_peer(&doc_store, &pid(2));
        engine
            .on_peer_summary(
                pid(2),
                PeerSummary {
                    peer_id: pid(2),
                    online: false,
                    frontier: Frontier::new(),
                    capabilities: Default::default(),
                },
            )
            .unwrap();

        // 本地编辑 → 应记录待发
        engine
            .on_local_change(
                DocId::new("d1"),
                ChangeEnvelope {
                    doc_id: DocId::new("d1"),
                    block_id: Some(BlockId::new("b1")),
                    delta: bytes::Bytes::new(),
                    frontier,
                },
            )
            .unwrap();

        // drain_actions 不应有 SendData（离线 peer 不推送）
        let actions = engine.drain_actions();
        assert!(!actions
            .iter()
            .any(|a| matches!(a, SyncAction::SendData { .. })));

        // sync_log 中应有一条未投递记录
        let undelivered = engine.store_forward().list_undelivered(&pid(2)).unwrap();
        assert_eq!(undelivered.len(), 1);
    }

    #[test]
    fn peer_online_triggers_resend_undelivered() {
        let (engine, doc_store) = make_engine();
        doc_store
            .create_block(
                &DocId::new("d1"),
                BlockId::new("b1"),
                tacit_core::BlockKind::Text,
            )
            .unwrap();
        doc_store
            .apply_local_edit(&DocId::new("d1"), &BlockId::new("b1"), b"data")
            .unwrap();
        let frontier = doc_store
            .block_frontier(&DocId::new("d1"), &BlockId::new("b1"))
            .unwrap();

        // 1. 注册离线 peer
        write_trusted_peer(&doc_store, &pid(2));
        engine
            .on_peer_summary(
                pid(2),
                PeerSummary {
                    peer_id: pid(2),
                    online: false,
                    frontier: Frontier::new(),
                    capabilities: Default::default(),
                },
            )
            .unwrap();

        // 2. 本地编辑 → 记录待发
        engine
            .on_local_change(
                DocId::new("d1"),
                ChangeEnvelope {
                    doc_id: DocId::new("d1"),
                    block_id: Some(BlockId::new("b1")),
                    delta: bytes::Bytes::new(),
                    frontier,
                },
            )
            .unwrap();

        // 3. peer 上线 → 应触发重发
        engine
            .on_peer_summary(
                pid(2),
                PeerSummary {
                    peer_id: pid(2),
                    online: true,
                    frontier: Frontier::new(),
                    capabilities: Default::default(),
                },
            )
            .unwrap();

        // 应有 SendData 动作（重发的消息）
        let actions = engine.drain_actions();
        assert!(actions
            .iter()
            .any(|a| matches!(a, SyncAction::SendData { peer_id, .. } if peer_id == &pid(2))));
    }

    // ===== push_local_change delta 选择测试 =====

    /// 辅助：从 actions 中提取发给指定 peer 的 SendData bytes。
    fn extract_send_data(
        actions: &[SyncAction],
        peer: &PeerId,
    ) -> Option<(Option<BlockId>, Vec<u8>)> {
        for a in actions {
            if let SyncAction::SendData {
                peer_id,
                block_id,
                bytes,
                ..
            } = a
            {
                if peer_id == peer {
                    return Some((block_id.clone(), bytes.clone()));
                }
            }
        }
        None
    }

    /// 测试 (a)：peer 的 block_frontier 为空（首次同步）→ 收到非空 snapshot。
    #[test]
    fn push_local_change_empty_frontier_sends_snapshot() {
        let (engine, doc_store) = make_engine();
        doc_store
            .create_block(
                &DocId::new("d1"),
                BlockId::new("b1"),
                tacit_core::BlockKind::Text,
            )
            .unwrap();
        doc_store
            .apply_local_edit(&DocId::new("d1"), &BlockId::new("b1"), b"hello")
            .unwrap();
        let frontier = doc_store
            .block_frontier(&DocId::new("d1"), &BlockId::new("b1"))
            .unwrap();

        // 注册在线 peer，frontier 为空（首次同步）
        register_online_peer(&engine, &doc_store, pid(2));

        engine
            .on_local_change(
                DocId::new("d1"),
                ChangeEnvelope {
                    doc_id: DocId::new("d1"),
                    block_id: Some(BlockId::new("b1")),
                    delta: bytes::Bytes::new(),
                    frontier,
                },
            )
            .unwrap();

        let actions = engine.drain_actions();
        let (_, bytes) = extract_send_data(&actions, &pid(2)).expect("应有 SendData");
        // snapshot 非空
        assert!(!bytes.is_empty(), "首次同步应收到非空 snapshot");
    }

    /// 测试 (b)：peer 已有 block_frontier → 收到非空 delta（而非 snapshot）。
    #[test]
    fn push_local_change_known_frontier_sends_delta() {
        let (engine, doc_store) = make_engine();
        doc_store
            .create_block(
                &DocId::new("d1"),
                BlockId::new("b1"),
                tacit_core::BlockKind::Text,
            )
            .unwrap();
        // 第一次编辑
        doc_store
            .apply_local_edit(&DocId::new("d1"), &BlockId::new("b1"), b"hello")
            .unwrap();
        let frontier_after_first = doc_store
            .block_frontier(&DocId::new("d1"), &BlockId::new("b1"))
            .unwrap();

        // 注册在线 peer
        register_online_peer(&engine, &doc_store, pid(2));

        // 模拟 peer 已收到第一次编辑的 snapshot：手动设置 block_frontiers
        {
            let mut states = engine.peer_states.lock();
            if let Some(s) = states.get_mut(&pid(2)) {
                s.block_frontiers.insert(
                    (DocId::new("d1"), BlockId::new("b1")),
                    frontier_after_first.clone(),
                );
            }
        }

        // 第二次编辑
        doc_store
            .apply_local_edit(&DocId::new("d1"), &BlockId::new("b1"), b" world")
            .unwrap();
        let frontier_after_second = doc_store
            .block_frontier(&DocId::new("d1"), &BlockId::new("b1"))
            .unwrap();

        engine
            .on_local_change(
                DocId::new("d1"),
                ChangeEnvelope {
                    doc_id: DocId::new("d1"),
                    block_id: Some(BlockId::new("b1")),
                    delta: bytes::Bytes::new(),
                    frontier: frontier_after_second,
                },
            )
            .unwrap();

        let actions = engine.drain_actions();
        let (_, bytes) = extract_send_data(&actions, &pid(2)).expect("应有 SendData");

        // delta 应非空（包含 " world" 的增量）
        assert!(!bytes.is_empty(), "已知 frontier 的 peer 应收到非空 delta");

        // delta 应小于 snapshot（增量比全量小）
        let snapshot = doc_store
            .export_block_snapshot(&DocId::new("d1"), &BlockId::new("b1"))
            .unwrap();
        assert!(
            bytes.len() <= snapshot.len(),
            "delta ({}) 应 <= snapshot ({})",
            bytes.len(),
            snapshot.len()
        );
    }

    /// 测试 (c)：本地 authored block 始终走 snapshot 路径（block_frontiers 不被更新）。
    ///
    /// `block_frontiers` 只在 `apply_remote_block_delta`（收到 peer 的 block 数据）时更新，
    /// 且只记录远端 peer 的条目（排除本地 peer）。对于本地 authored block，
    /// `block_frontiers` 始终为空，每次编辑都走 snapshot 路径——这是正确性优先于性能的设计：
    /// 从 doc-level ack 推进 block_frontiers 会导致 peer 收到 delta 但缺少 base snapshot。
    /// 空 delta 回退防护确保即使 block_frontiers 被错误推进，也不会发送空 delta。
    #[test]
    fn local_authored_block_always_uses_snapshot() {
        let (engine, doc_store) = make_engine();
        doc_store
            .create_block(
                &DocId::new("d1"),
                BlockId::new("b1"),
                tacit_core::BlockKind::Text,
            )
            .unwrap();
        // 第一次编辑
        doc_store
            .apply_local_edit(&DocId::new("d1"), &BlockId::new("b1"), b"first")
            .unwrap();
        let frontier_after_first = doc_store
            .block_frontier(&DocId::new("d1"), &BlockId::new("b1"))
            .unwrap();

        // 注册在线 peer
        register_online_peer(&engine, &doc_store, pid(2));

        // 1. 第一次推送 → peer 的 block_frontier 为空 → 走 snapshot
        engine
            .on_local_change(
                DocId::new("d1"),
                ChangeEnvelope {
                    doc_id: DocId::new("d1"),
                    block_id: Some(BlockId::new("b1")),
                    delta: bytes::Bytes::new(),
                    frontier: frontier_after_first.clone(),
                },
            )
            .unwrap();
        let actions = engine.drain_actions();
        let (_, snap1) = extract_send_data(&actions, &pid(2)).expect("第一次应有 SendData");
        assert!(!snap1.is_empty(), "首次同步应收到非空 snapshot");

        // 2. 验证 block_frontiers 仍为空（本地 authored block 不会被更新）
        {
            let states = engine.peer_states.lock();
            let s = states.get(&pid(2)).expect("peer 应存在");
            let bf = s
                .block_frontiers
                .get(&(DocId::new("d1"), BlockId::new("b1")));
            assert!(bf.is_none() || bf.is_some_and(|f| f.is_empty()));
        }

        // 3. 第二次编辑 → 仍走 snapshot 路径（block_frontier 仍为空）
        doc_store
            .apply_local_edit(&DocId::new("d1"), &BlockId::new("b1"), b" second")
            .unwrap();
        let frontier_after_second = doc_store
            .block_frontier(&DocId::new("d1"), &BlockId::new("b1"))
            .unwrap();

        engine
            .on_local_change(
                DocId::new("d1"),
                ChangeEnvelope {
                    doc_id: DocId::new("d1"),
                    block_id: Some(BlockId::new("b1")),
                    delta: bytes::Bytes::new(),
                    frontier: frontier_after_second,
                },
            )
            .unwrap();

        let actions = engine.drain_actions();
        let (_, snap2) = extract_send_data(&actions, &pid(2)).expect("第二次应有 SendData");
        assert!(
            !snap2.is_empty(),
            "本地 authored block 应始终收到非空 snapshot"
        );
    }
}
