//! Hybrid post-quantum Noise handshake
//! (`Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s` + ML-KEM-768).
//!
//! Flow (3 messages):
//! 1. initiator -> responder: `e` ; payload = replay(24) || identity(96) || ML-KEM ek(1184)
//! 2. responder -> initiator: `e, ee, s, es` ; payload (encrypted) = identity(96) || ML-KEM ct(1088)
//! 3. initiator -> responder: `s, se, psk` ; `psk = SHA-256(label || ek || ct || ss)`
//!
//! Both sides learn the ML-KEM shared secret `ss` before message 3 and install
//! it as the Noise `psk3` key, so the transport keys depend on X25519 *and*
//! ML-KEM-768: recorded traffic stays confidential unless both are broken
//! (protection against "harvest now, decrypt later"). `ek` and `ct` are hashed
//! into the Noise transcript, so substituting either makes the handshake fail.
//! Authentication (static keys, identity binding) remains classical X25519/Ed25519.
//!
//! 握手完成后双方获得对方的静态公钥，可验证身份。
//!
//! # 重放保护
//! initiator 在第一条握手消息中嵌入 timestamp + random nonce（24 字节）。
//! responder 验证时间戳在 ±60s 窗口内，拒绝过期或超前的握手消息。
//! 虽然 Noise_XX 的 ephemeral key 已防御了密钥重放（每次握手生成新密钥对），
//! 但这层防御可阻止攻击者重放整个握手流程来消耗 responder 资源（DoS 减缓）。
//!
//! # Prologue
//! 握手双方必须传入相同的 prologue 字节。不同 prologue 会导致握手失败，
//! 从而实现跨组/跨版本隔离。调用方应构造 `protocol_version || group_id`。
//!
//! Strict mode: empty payload is rejected, no backward-compat bypass.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use rand::RngCore;
use snow::HandshakeState;
use tacit_core::{CoreError, CoreResult};

use crate::kem::{self, KemKeypair, MLKEM768_CT_LEN, MLKEM768_EK_LEN};
use crate::session::Session;

/// 重放保护 payload 长度：8 字节时间戳 + 16 字节随机 nonce = 24 字节。
const REPLAY_PAYLOAD_LEN: usize = 24;

/// 允许的时间窗口偏差（秒）。
const REPLAY_WINDOW_SECS: u64 = 60;

/// Nonce 缓存硬上限。超过此值时触发强制 prune；
/// prune 后仍超限则拒绝新条目（返回 false = 视为重复），防止内存耗尽 DoS。
const MAX_NONCE_CACHE_ENTRIES: usize = 100_000;

/// 时钟回拨警告阈值（秒）。新消息时间戳比已见最大值回拨超过此阈值时记录 warn。
/// 不改变拒绝/接受逻辑，仅增加可观测性。
const CLOCK_ROLLBACK_WARN_SECS: u64 = 120;

/// prune 执行间隔（秒）。在此间隔内跳过 prune，避免高并发下 CPU DoS。
const PRUNE_INTERVAL_SECS: u64 = 10;

/// Noise 角色。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoiseRole {
    /// Sends the first handshake message.
    Initiator,
    /// Answers the first handshake message.
    Responder,
}

/// 握手结果。
pub struct HandshakeResult {
    /// 对端的静态公钥（X25519，32 字节）。
    pub remote_static_pubkey: [u8; 32],
    /// 对端的 Ed25519 验证公钥（32 字节），用于上层信任校验。
    ///
    /// 握手完成后，调用方可用此公钥查询 `PeerRegistry` 判断对端是否为已配对设备。
    /// crypto 层不做信任查询（避免循环依赖），仅暴露公钥供上层决策。
    pub remote_ed25519_pubkey: [u8; 32],
    /// 加密会话。
    pub session: Session,
}

// ---------------------------------------------------------------------------
// NonceCache — 实例级重放保护缓存（#10 + #15）
// ---------------------------------------------------------------------------

/// Nonce 缓存内部状态。
struct NonceCacheInner {
    set: HashSet<([u8; 8], [u8; 16])>,
    last_prune: Option<std::time::Instant>,
    /// 已见到的最大时间戳（用于 #13 时钟回拨检测）。
    max_seen_timestamp: u64,
}

/// 实例级重放保护缓存。
///
/// 替代原先的 `static SEEN_NONCES`，避免多 `SyncEngine` 实例共享状态导致误判重放。
/// 调用方应创建一个 `Arc<NonceCache>` 并在多个握手之间共享（同一实例的 peer
/// 之间需要共享 nonce 缓存才能检测跨握手重放）。
///
/// 内部使用 `parking_lot::Mutex`（无中毒，无 `.unwrap()`）。
pub struct NonceCache {
    inner: Mutex<NonceCacheInner>,
    /// Accepted clock difference for handshake timestamps, in seconds.
    window_secs: u64,
}

impl Default for NonceCache {
    fn default() -> Self {
        Self::new()
    }
}

impl NonceCache {
    /// 创建空的 nonce 缓存（时间窗口 ±60 s）。
    pub fn new() -> Self {
        Self::with_window(std::time::Duration::from_secs(REPLAY_WINDOW_SECS))
    }

    /// Empty cache accepting handshakes whose timestamp is within `window` of the
    /// local clock. Carriers with long delivery delays (SMS) need more than the
    /// default 60 s; the nonce set keeps every entry for the whole window, so a
    /// wider window also means more memory per handshake rate.
    pub fn with_window(window: std::time::Duration) -> Self {
        Self {
            window_secs: window.as_secs().max(1),
            inner: Mutex::new(NonceCacheInner {
                set: HashSet::new(),
                last_prune: None,
                max_seen_timestamp: 0,
            }),
        }
    }

    /// The accepted clock difference for handshake timestamps.
    pub fn window(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.window_secs)
    }

    /// 验证重放保护 payload：检查时间戳窗口 + nonce 唯一性。
    fn verify_replay(&self, payload: &[u8]) -> CoreResult<()> {
        if payload.len() < REPLAY_PAYLOAD_LEN {
            return Err(CoreError::Crypto(format!(
                "重放保护 payload 过短：需要 {REPLAY_PAYLOAD_LEN} 字节，实际 {}",
                payload.len()
            )));
        }
        let window = self.window_secs;
        let mut ts_bytes = [0u8; 8];
        ts_bytes.copy_from_slice(&payload[..8]);
        let timestamp = u64::from_be_bytes(ts_bytes);

        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&payload[8..24]);

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        // 时间窗口检查
        if timestamp > now {
            if timestamp - now > window {
                return Err(CoreError::Crypto(format!(
                    "握手时间戳超前过多 ({}s > {window}s)，拒绝",
                    timestamp - now
                )));
            }
        } else if now - timestamp > window {
            return Err(CoreError::Crypto(format!(
                "握手时间戳过期 ({}s > {window}s)，拒绝重放",
                now - timestamp
            )));
        }

        // #13 + #15: 时钟回拨检测、prune、nonce 唯一性检查——全部在单一锁区间内完成。
        {
            let mut guard = self.inner.lock();

            // #13: 时钟回拨检测。
            // 注意：max_seen_timestamp 是全局的（跨所有 peer），不同 peer 间的正常时钟偏移
            // 可能触发此警告。这是可接受的——window 已严格限制可接受的时间范围，
            // 此警告仅用于诊断，不影响接受/拒绝逻辑。
            //
            // 必须先检查回拨告警，再执行 reset——否则当回拨 > 120s 时，
            // reset 条件（max_seen > now + 60s）先触发，将 max_seen 重置为 now，
            // 导致告警条件（max_seen - timestamp > 120s）永远不满足。

            // 1. 先检查回拨告警（使用 reset 前的 max_seen_timestamp）
            if timestamp < guard.max_seen_timestamp
                && guard.max_seen_timestamp - timestamp > CLOCK_ROLLBACK_WARN_SECS
            {
                tracing::warn!(
                    "检测到时钟回拨：新消息 ts={}，已见最大 ts={}，回拨 {}s",
                    timestamp,
                    guard.max_seen_timestamp,
                    guard.max_seen_timestamp - timestamp
                );
            }

            // 2. 防止日志洪泛：如果 max_seen_timestamp 远超当前系统时间（NTP 回拨），
            //    将其重置为 now，避免后续每次握手都触发 warn 日志。
            if guard.max_seen_timestamp > now + window {
                guard.max_seen_timestamp = now;
            } else if timestamp > guard.max_seen_timestamp {
                guard.max_seen_timestamp = timestamp;
            }

            // prune 过期条目（频率限制 + 缓存满时强制）
            let now_instant = std::time::Instant::now();
            let should_prune = match guard.last_prune {
                Some(last) => {
                    now_instant.saturating_duration_since(last)
                        >= std::time::Duration::from_secs(PRUNE_INTERVAL_SECS)
                }
                None => true,
            };
            if should_prune || guard.set.len() >= MAX_NONCE_CACHE_ENTRIES {
                guard.set.retain(|(ts_bytes, _)| {
                    let ts = u64::from_be_bytes(*ts_bytes);
                    now.saturating_sub(ts) <= window
                });
                guard.last_prune = Some(now_instant);
            }

            // 硬上限检查——缓存满时批量驱逐 10% 最旧条目，防止 CPU DoS
            //
            // 安全权衡说明：
            // - 原策略（拒绝新条目）：攻击者可通过 flood 100K dummy 握手填满缓存，
            //   阻断所有合法新连接——极易利用的 DoS。
            // - 批量驱逐策略：缓存满时一次性驱逐 10% 最旧条目（约 10K 条），
            //   分摊驱逐成本——驱逐一次后可容纳约 10K 个新握手，不再每次握手都触发 O(N) 扫描。
            // - 驱逐的旧条目已接近过期窗口边缘（60s），安全影响最小。
            // - 内存上限仍由 MAX_NONCE_CACHE_ENTRIES 限制，不会无限增长。
            if guard.set.len() >= MAX_NONCE_CACHE_ENTRIES {
                tracing::warn!(
                    "nonce 缓存已达硬上限 {}，批量驱逐 10% 最旧条目",
                    MAX_NONCE_CACHE_ENTRIES
                );
                // 收集所有条目，按时间戳排序，精确移除最旧的 10%
                //
                // 注意：不能用 threshold + retain 的方式——如果攻击者用相同时间戳 flood，
                // threshold 等于该时间戳，retain(ts > threshold) 会清空整个缓存，
                // 绕过重放保护。必须精确移除 target_index 个条目。
                let mut entries: Vec<_> = guard.set.iter().copied().collect();
                let target_index = entries.len() / 10;
                if target_index > 0 {
                    entries.select_nth_unstable_by_key(target_index, |(ts, _)| {
                        u64::from_be_bytes(*ts)
                    });
                    for entry in entries.iter().take(target_index) {
                        guard.set.remove(entry);
                    }
                }
            }

            // nonce 唯一性检查
            if !guard.set.insert((ts_bytes, nonce)) {
                return Err(CoreError::Crypto("握手 nonce 重复，拒绝精确重放".into()));
            }
        }

        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Replay payload 生成
// ---------------------------------------------------------------------------

/// 生成重放保护 payload：当前时间戳（8B 大端）+ 随机 nonce（16B）。
fn generate_replay_payload() -> Vec<u8> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut payload = vec![0u8; REPLAY_PAYLOAD_LEN];
    payload[..8].copy_from_slice(&now.to_be_bytes());
    rand::thread_rng().fill_bytes(&mut payload[8..]);
    payload
}

/// 无状态传输模式下的握手结果。
pub struct StatelessHandshakeResult {
    /// 对端的静态公钥（X25519）。
    pub remote_static_pubkey: [u8; 32],
    /// 对端 Ed25519 公钥（已通过身份绑定验证）。
    pub remote_ed25519_pubkey: [u8; 32],
    /// Noise 握手哈希（双方一致），可作为会话标识。
    pub handshake_hash: [u8; 32],
    /// 显式 nonce 的 AEAD 传输状态。
    pub transport: StatelessTransport,
}

impl std::fmt::Debug for StatelessHandshakeResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StatelessHandshakeResult")
            .field(
                "remote_ed25519_pubkey",
                &hex::encode(self.remote_ed25519_pubkey),
            )
            .finish_non_exhaustive()
    }
}

/// 显式 nonce 的 Noise 传输状态（ChaCha20-Poly1305）。
pub struct StatelessTransport {
    state: snow::StatelessTransportState,
}

/// Noise 单条传输消息上限（含 16 字节 tag）。
pub const MAX_NOISE_MESSAGE_LEN: usize = 65535;
const NOISE_TAG_LEN: usize = 16;

impl StatelessTransport {
    /// 单条明文上限。
    pub const MAX_PLAINTEXT: usize = MAX_NOISE_MESSAGE_LEN - NOISE_TAG_LEN;

    /// 用显式 `nonce` 加密。调用方保证同一方向 nonce 不重复。
    pub fn encrypt(&self, nonce: u64, plaintext: &[u8]) -> CoreResult<Vec<u8>> {
        if plaintext.len() > Self::MAX_PLAINTEXT {
            return Err(CoreError::Crypto("明文超过单条 Noise 消息上限".into()));
        }
        let mut out = vec![0u8; plaintext.len() + NOISE_TAG_LEN];
        let n = self
            .state
            .write_message(nonce, plaintext, &mut out)
            .map_err(|e| CoreError::Crypto(format!("加密失败: {e}")))?;
        out.truncate(n);
        Ok(out)
    }

    /// 用显式 `nonce` 解密并校验完整性。重放检测由调用方负责。
    pub fn decrypt(&self, nonce: u64, ciphertext: &[u8]) -> CoreResult<Vec<u8>> {
        if ciphertext.len() < NOISE_TAG_LEN || ciphertext.len() > MAX_NOISE_MESSAGE_LEN {
            return Err(CoreError::Crypto("密文长度非法".into()));
        }
        let mut out = vec![0u8; ciphertext.len()];
        let n = self
            .state
            .read_message(nonce, ciphertext, &mut out)
            .map_err(|_| CoreError::Crypto("解密失败（密钥或数据不匹配）".into()))?;
        out.truncate(n);
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// NoiseHandshake
// ---------------------------------------------------------------------------

/// Noise 握手状态机。
pub struct NoiseHandshake {
    state: HandshakeState,
    role: NoiseRole,
    /// 已完成的步数（Noise_XX 共 3 步）。
    step: u8,
    /// initiator 生成的重放保护 payload（step 0 时写入握手消息）。
    replay_payload: Vec<u8>,
    /// 实例级 nonce 缓存（#15: 从全局 static 改为实例级）。
    ///
    /// `None` 表示握手已通过 prologue 绑定到一个每连接唯一的外层通道
    /// （例如 QUIC/TLS exporter），此时重放在密码学上不可能成功，
    /// 不再需要依赖双方时钟同步的时间戳窗口检查。
    nonce_cache: Option<Arc<NonceCache>>,
    /// 本地 Ed25519 公钥 + binding_proof（用于发送给对端验证身份绑定）。
    /// 非可选：身份绑定是强制性的，None 会导致握手必然失败。
    local_identity: ([u8; 32], [u8; 64]),
    /// 对端 Ed25519 公钥 + binding_proof（从握手 payload 中提取）。
    remote_identity: Option<([u8; 32], [u8; 64])>,
    /// Initiator's ephemeral ML-KEM keypair (dropped once the psk is installed).
    kem: Option<KemKeypair>,
}

/// Upper bound for one handshake message. The largest is message 1
/// (32 + 24 + 96 + 1184 = 1336 bytes); longer input is rejected outright.
pub const MAX_HANDSHAKE_MESSAGE_LEN: usize = 2048;

/// Noise parameters (the ML-KEM secret is installed as psk at position 3).
const NOISE_PARAMS: &str = "Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s";
const PSK_LOCATION: usize = 3;
const IDENTITY_LEN: usize = 32 + 64;

impl NoiseHandshake {
    /// 构造 Noise prologue：`protocol_version || group_id`。
    ///
    /// 确保握手双方使用统一格式的 prologue，避免因拼接顺序或编码不一致
    /// 导致握手失败。prologue 不匹配会导致握手在解密阶段失败，
    /// 从而实现跨版本/跨组隔离。
    ///
    /// # 参数
    /// - `protocol_version`: 协议版本号（1 字节）
    /// - `group_id`: 群组标识
    ///
    /// # 示例
    /// ```ignore
    /// let prologue = NoiseHandshake::make_prologue(1, b"group-A");
    /// let mut init = NoiseHandshake::initiator(
    ///     sk, &prologue, cache, identity,
    /// )?;
    /// ```
    pub fn make_prologue(protocol_version: u8, group_id: &[u8]) -> Vec<u8> {
        let mut prologue = Vec::with_capacity(1 + group_id.len());
        prologue.push(protocol_version);
        prologue.extend_from_slice(group_id);
        prologue
    }

    /// 创建 initiator。
    ///
    /// # 参数
    /// - `local_static_private`: 本地 X25519 静态私钥（32 字节）
    /// - `prologue`: Noise prologue 字节，双方必须一致（#6: 跨组/跨版本隔离）
    /// - `nonce_cache`: 实例级重放保护缓存（#15: 从全局 static 改为实例级）
    /// - `local_identity`: 本地 Ed25519 公钥 + binding_proof（#1: 身份绑定）
    pub fn initiator(
        local_static_private: &[u8],
        prologue: &[u8],
        nonce_cache: Arc<NonceCache>,
        local_identity: ([u8; 32], [u8; 64]),
    ) -> CoreResult<Self> {
        let params = NOISE_PARAMS
            .parse()
            .map_err(|e| CoreError::Crypto(format!("解析 Noise 参数失败: {e}")))?;
        let builder = snow::Builder::new(params);
        let state = builder
            .local_private_key(local_static_private)
            .map_err(|e| CoreError::Crypto(format!("设置本地私钥失败: {e}")))?
            .prologue(prologue)
            .map_err(|e| CoreError::Crypto(format!("设置 prologue 失败: {e}")))?
            .build_initiator()
            .map_err(|e| CoreError::Crypto(format!("构建 initiator 失败: {e}")))?;
        Ok(Self {
            state,
            role: NoiseRole::Initiator,
            step: 0,
            replay_payload: generate_replay_payload(),
            nonce_cache: Some(nonce_cache),
            local_identity,
            remote_identity: None,
            kem: Some(KemKeypair::generate()?),
        })
    }

    /// 创建 responder。
    ///
    /// # 参数
    /// - `local_static_private`: 本地 X25519 静态私钥（32 字节）
    /// - `prologue`: Noise prologue 字节，双方必须一致（#6: 跨组/跨版本隔离）
    /// - `nonce_cache`: 实例级重放保护缓存（#15: 从全局 static 改为实例级）
    /// - `local_identity`: 本地 Ed25519 公钥 + binding_proof（#1: 身份绑定）
    pub fn responder(
        local_static_private: &[u8],
        prologue: &[u8],
        nonce_cache: Arc<NonceCache>,
        local_identity: ([u8; 32], [u8; 64]),
    ) -> CoreResult<Self> {
        Self::build_responder(
            local_static_private,
            prologue,
            Some(nonce_cache),
            local_identity,
        )
    }

    /// 创建绑定到外层安全通道的 responder。
    ///
    /// 调用方**必须**在 `prologue` 中包含一个每连接唯一、双方一致且攻击者无法
    /// 控制的通道绑定值（例如 TLS 1.3 exporter 输出）。由于每次握手的 prologue
    /// 都不同，被截获的旧握手消息在新连接上必然解密失败，因此无需基于时间戳的
    /// 重放窗口（也就不再依赖双方时钟误差 ≤60s）。
    pub fn responder_channel_bound(
        local_static_private: &[u8],
        prologue: &[u8],
        local_identity: ([u8; 32], [u8; 64]),
    ) -> CoreResult<Self> {
        if prologue.len() < 32 {
            return Err(CoreError::Crypto(
                "channel-bound 握手要求 prologue 至少包含 32 字节通道绑定值".into(),
            ));
        }
        Self::build_responder(local_static_private, prologue, None, local_identity)
    }

    fn build_responder(
        local_static_private: &[u8],
        prologue: &[u8],
        nonce_cache: Option<Arc<NonceCache>>,
        local_identity: ([u8; 32], [u8; 64]),
    ) -> CoreResult<Self> {
        let params = NOISE_PARAMS
            .parse()
            .map_err(|e| CoreError::Crypto(format!("解析 Noise 参数失败: {e}")))?;
        let builder = snow::Builder::new(params);
        let state = builder
            .local_private_key(local_static_private)
            .map_err(|e| CoreError::Crypto(format!("设置本地私钥失败: {e}")))?
            .prologue(prologue)
            .map_err(|e| CoreError::Crypto(format!("设置 prologue 失败: {e}")))?
            .build_responder()
            .map_err(|e| CoreError::Crypto(format!("构建 responder 失败: {e}")))?;
        Ok(Self {
            state,
            role: NoiseRole::Responder,
            step: 0,
            replay_payload: Vec::new(),
            nonce_cache,
            local_identity,
            remote_identity: None,
            kem: None,
        })
    }

    /// 处理收到的消息，返回要发送的消息。
    ///
    /// - initiator 首次调用时 `received` 传 None。
    /// - 握手完成后返回空 Vec。
    ///
    /// # 重放保护
    /// initiator 在 step 0 将 timestamp + nonce 嵌入握手 payload。
    /// responder 在 step 0 提取并验证时间戳新鲜性与 nonce 唯一性，
    /// 拒绝过期/超前/重复的握手消息。
    /// 空 payload 被拒绝，不存在向后兼容绕过。
    pub fn step(&mut self, received: Option<&[u8]>) -> CoreResult<Vec<u8>> {
        if let Some(msg) = received {
            if msg.len() > MAX_HANDSHAKE_MESSAGE_LEN {
                return Err(CoreError::Crypto(format!(
                    "握手消息过长：{} 字节（上限 {MAX_HANDSHAKE_MESSAGE_LEN}）",
                    msg.len()
                )));
            }
        }
        let mut buf = vec![0u8; MAX_HANDSHAKE_MESSAGE_LEN];
        match self.role {
            NoiseRole::Initiator => match self.step {
                0 => {
                    // -> e (含 replay protection payload + 身份绑定)
                    let payload = self.build_initiator_payload();
                    let len = self
                        .state
                        .write_message(&payload, &mut buf)
                        .map_err(|e| CoreError::Crypto(format!("write_message 失败: {e}")))?;
                    self.step = 1;
                    Ok(buf[..len].to_vec())
                }
                1 => {
                    // <- e, ee, s, es (含 responder 身份绑定)
                    let received = received
                        .ok_or_else(|| CoreError::Crypto("initiator step 1 需要收到消息".into()))?;
                    let payload_len = self
                        .state
                        .read_message(received, &mut buf)
                        .map_err(|e| CoreError::Crypto(format!("read_message 失败: {e}")))?;
                    // 提取 responder 的身份绑定信息（缺失时立即失败，防止 DoS）
                    self.extract_remote_identity(&buf[..payload_len])?;
                    let ct = buf
                        .get(IDENTITY_LEN..payload_len)
                        .filter(|c| c.len() == MLKEM768_CT_LEN)
                        .ok_or_else(|| {
                            CoreError::Crypto(
                                "handshake message 2 lacks the ML-KEM ciphertext".into(),
                            )
                        })?;
                    let kp = self
                        .kem
                        .take()
                        .ok_or_else(|| CoreError::Crypto("ML-KEM keypair missing".into()))?;
                    let ss = kp.decapsulate(ct)?;
                    let psk = kem::derive_noise_psk(kp.public_bytes(), ct, &ss);
                    self.state
                        .set_psk(PSK_LOCATION, &psk[..])
                        .map_err(|e| CoreError::Crypto(format!("set_psk failed: {e}")))?;
                    // -> s, se, psk
                    let len = self
                        .state
                        .write_message(&[], &mut buf)
                        .map_err(|e| CoreError::Crypto(format!("write_message 失败: {e}")))?;
                    self.step = 2;
                    Ok(buf[..len].to_vec())
                }
                _ => Ok(Vec::new()),
            },
            NoiseRole::Responder => match self.step {
                0 => {
                    // <- e (含 replay protection payload + initiator 身份绑定)
                    let received = received
                        .ok_or_else(|| CoreError::Crypto("responder step 0 需要收到消息".into()))?;
                    let payload_len = self
                        .state
                        .read_message(received, &mut buf)
                        .map_err(|e| CoreError::Crypto(format!("read_message 失败: {e}")))?;

                    let payload = &buf[..payload_len];
                    if payload.len() < REPLAY_PAYLOAD_LEN {
                        return Err(CoreError::Crypto(
                            "握手 payload 过短，拒绝无重放保护的握手".into(),
                        ));
                    }
                    // 提取 replay payload 和 initiator 身份绑定（缺失时立即失败，防止 DoS）
                    let replay_len = self.extract_replay_and_remote_identity(payload)?;
                    if let Some(cache) = &self.nonce_cache {
                        cache.verify_replay(&payload[..replay_len])?;
                        tracing::debug!("握手重放保护验证通过");
                    }

                    // Hybrid PQ: encapsulate to the initiator's ML-KEM key.
                    let ek = payload
                        .get(replay_len + IDENTITY_LEN..)
                        .filter(|e| e.len() == MLKEM768_EK_LEN)
                        .ok_or_else(|| {
                            CoreError::Crypto(
                                "handshake message 1 lacks the ML-KEM public key".into(),
                            )
                        })?;
                    let (ct, ss) = kem::encapsulate(ek)?;
                    let psk = kem::derive_noise_psk(ek, &ct, &ss);
                    self.state
                        .set_psk(PSK_LOCATION, &psk[..])
                        .map_err(|e| CoreError::Crypto(format!("set_psk failed: {e}")))?;

                    // -> e, ee, s, es (identity binding || ML-KEM ciphertext)
                    let mut resp_payload = self.build_responder_payload();
                    resp_payload.extend_from_slice(&ct);
                    let len = self
                        .state
                        .write_message(&resp_payload, &mut buf)
                        .map_err(|e| CoreError::Crypto(format!("write_message 失败: {e}")))?;
                    self.step = 1;
                    Ok(buf[..len].to_vec())
                }
                1 => {
                    // <- s, se
                    let received = received
                        .ok_or_else(|| CoreError::Crypto("responder step 1 需要收到消息".into()))?;
                    self.state
                        .read_message(received, &mut buf)
                        .map_err(|e| CoreError::Crypto(format!("read_message 失败: {e}")))?;
                    self.step = 2;
                    Ok(Vec::new())
                }
                _ => Ok(Vec::new()),
            },
        }
    }

    /// 握手是否完成。
    pub fn is_finished(&self) -> bool {
        self.step >= 2
    }

    /// 构建 initiator step 0 payload：replay_payload + 本地身份绑定（如果有）。
    fn build_initiator_payload(&self) -> Vec<u8> {
        let mut payload = self.replay_payload.clone();
        let (pubkey, proof) = &self.local_identity;
        payload.extend_from_slice(pubkey);
        payload.extend_from_slice(proof);
        if let Some(kp) = &self.kem {
            payload.extend_from_slice(kp.public_bytes());
        }
        payload
    }

    /// 构建 responder step 0 response payload：本地身份绑定（如果有）。
    fn build_responder_payload(&self) -> Vec<u8> {
        let (pubkey, proof) = &self.local_identity;
        let mut payload = Vec::with_capacity(32 + 64);
        payload.extend_from_slice(pubkey);
        payload.extend_from_slice(proof);
        payload
    }

    /// 从 responder 的 payload 中提取身份绑定信息（initiator step 1 调用）。
    ///
    /// 缺失身份绑定证明时立即返回错误，防止攻击者在不发送身份信息的情况下
    /// 强制对端完成昂贵的密码学操作（DoS 减缓）。
    fn extract_remote_identity(&mut self, payload: &[u8]) -> CoreResult<()> {
        if payload.len() < IDENTITY_LEN {
            return Err(CoreError::Crypto(
                "握手 payload 缺少对端身份绑定信息（pubkey + proof）".into(),
            ));
        }
        let mut pubkey = [0u8; 32];
        pubkey.copy_from_slice(&payload[..32]);
        let mut proof = [0u8; 64];
        proof.copy_from_slice(&payload[32..IDENTITY_LEN]);
        self.remote_identity = Some((pubkey, proof));
        Ok(())
    }

    /// 从 initiator 的 payload 中提取 replay payload 和身份绑定（responder step 0 调用）。
    ///
    /// 缺失身份绑定证明时立即返回错误，防止攻击者在不发送身份信息的情况下
    /// 强制对端完成昂贵的密码学操作（DoS 减缓）。
    /// 成功时返回 replay payload 的长度。
    fn extract_replay_and_remote_identity(&mut self, payload: &[u8]) -> CoreResult<usize> {
        const REPLAY_LEN: usize = REPLAY_PAYLOAD_LEN;
        if payload.len() < REPLAY_LEN + IDENTITY_LEN {
            return Err(CoreError::Crypto(
                "握手 payload 缺少对端身份绑定信息（pubkey + proof）".into(),
            ));
        }
        let mut pubkey = [0u8; 32];
        pubkey.copy_from_slice(&payload[REPLAY_LEN..REPLAY_LEN + 32]);
        let mut proof = [0u8; 64];
        proof.copy_from_slice(&payload[REPLAY_LEN + 32..REPLAY_LEN + IDENTITY_LEN]);
        self.remote_identity = Some((pubkey, proof));
        Ok(REPLAY_LEN)
    }

    /// 校验握手已完成且对端身份绑定有效，返回 (X25519 静态公钥, Ed25519 公钥)。
    fn verified_remote(&self) -> CoreResult<([u8; 32], [u8; 32])> {
        if !self.is_finished() {
            return Err(CoreError::Crypto("握手未完成".into()));
        }
        let remote_static = self
            .state
            .get_remote_static()
            .ok_or_else(|| CoreError::Crypto("无法获取对端静态公钥".into()))?;
        let mut remote_pubkey = [0u8; 32];
        if remote_static.len() != 32 {
            return Err(CoreError::Crypto("对端静态公钥长度非法".into()));
        }
        remote_pubkey.copy_from_slice(remote_static);
        let (ed25519_pubkey, binding_proof) = self
            .remote_identity
            .as_ref()
            .ok_or_else(|| CoreError::Crypto("握手缺少对端身份信息（remote_identity）".into()))?;
        crate::identity::verify_static_binding(ed25519_pubkey, &remote_pubkey, binding_proof)?;
        Ok((remote_pubkey, *ed25519_pubkey))
    }

    /// 转为**无状态**传输模式：每条消息由调用方提供显式 nonce（计数器）。
    ///
    /// 适用于可能乱序、丢包或被中继重排的承载（例如 relay 转发）：接收方按消息
    /// 携带的计数器解密，并自行维护重放窗口。调用方必须保证同一方向上的 nonce
    /// 永不重复。
    pub fn into_stateless_transport(self) -> CoreResult<StatelessHandshakeResult> {
        let (remote_static_pubkey, remote_ed25519_pubkey) = self.verified_remote()?;
        let hh = self.state.get_handshake_hash();
        let mut handshake_hash = [0u8; 32];
        if hh.len() < 32 {
            return Err(CoreError::Crypto("握手哈希长度非法".into()));
        }
        handshake_hash.copy_from_slice(&hh[..32]);
        let transport = self
            .state
            .into_stateless_transport_mode()
            .map_err(|e| CoreError::Crypto(format!("转为无状态传输模式失败: {e}")))?;
        Ok(StatelessHandshakeResult {
            remote_static_pubkey,
            remote_ed25519_pubkey,
            handshake_hash,
            transport: StatelessTransport { state: transport },
        })
    }

    /// 转为传输模式，返回对端公钥和加密会话。
    /// 如果握手过程中收到了对端的身份绑定信息，会在此验证。
    pub fn into_transport(self) -> CoreResult<HandshakeResult> {
        if !self.is_finished() {
            return Err(CoreError::Crypto("握手未完成".into()));
        }
        let remote_static = self
            .state
            .get_remote_static()
            .ok_or_else(|| CoreError::Crypto("无法获取对端静态公钥".into()))?;
        let mut remote_pubkey = [0u8; 32];
        remote_pubkey.copy_from_slice(remote_static);

        // #1: 验证身份绑定——确保 X25519 静态公钥确实属于对端的 Ed25519 身份。
        // CRITICAL: 强制要求身份验证，remote_identity 必须存在且通过验证。
        let (ed25519_pubkey, binding_proof) = self
            .remote_identity
            .as_ref()
            .ok_or_else(|| CoreError::Crypto("握手缺少对端身份信息（remote_identity）".into()))?;
        crate::identity::verify_static_binding(ed25519_pubkey, &remote_pubkey, binding_proof)?;
        tracing::debug!("身份绑定验证通过");

        let transport = self
            .state
            .into_transport_mode()
            .map_err(|e| CoreError::Crypto(format!("转为传输模式失败: {e}")))?;
        Ok(HandshakeResult {
            remote_static_pubkey: remote_pubkey,
            remote_ed25519_pubkey: *ed25519_pubkey,
            session: Session::new(transport),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::DeviceIdentity;

    /// 测试用默认 prologue。
    const TEST_PROLOGUE: &[u8] = b"tacit-test-v1";

    fn make_nonce_cache() -> Arc<NonceCache> {
        Arc::new(NonceCache::new())
    }

    #[test]
    fn full_handshake() {
        let id1 = DeviceIdentity::generate().unwrap();
        let id2 = DeviceIdentity::generate().unwrap();

        let cache = make_nonce_cache();
        let local_id1 = (id1.public_key(), *id1.binding_proof());
        let local_id2 = (id2.public_key(), *id2.binding_proof());

        let mut init = NoiseHandshake::initiator(
            id1.static_keypair().private.as_slice(),
            TEST_PROLOGUE,
            cache.clone(),
            local_id1,
        )
        .unwrap();
        let mut resp = NoiseHandshake::responder(
            id2.static_keypair().private.as_slice(),
            TEST_PROLOGUE,
            cache,
            local_id2,
        )
        .unwrap();

        // step 1: initiator -> e (含 replay payload)
        let msg1 = init.step(None).unwrap();
        assert!(!msg1.is_empty());

        // step 2: responder <- e, -> e, ee, s, es
        let msg2 = resp.step(Some(&msg1)).unwrap();
        assert!(!msg2.is_empty());

        // step 3: initiator <- e, ee, s, es, -> s, se
        let msg3 = init.step(Some(&msg2)).unwrap();
        assert!(!msg3.is_empty());

        // responder <- s, se
        let msg4 = resp.step(Some(&msg3)).unwrap();
        assert!(msg4.is_empty());

        assert!(init.is_finished());
        assert!(resp.is_finished());

        // 转为传输模式
        let result1 = init.into_transport().unwrap();
        let result2 = resp.into_transport().unwrap();

        // 验证对端 X25519 公钥
        assert_eq!(result1.remote_static_pubkey, id2.static_keypair().public);
        assert_eq!(result2.remote_static_pubkey, id1.static_keypair().public);
        // 验证对端 Ed25519 公钥
        assert_eq!(result1.remote_ed25519_pubkey, id2.public_key());
        assert_eq!(result2.remote_ed25519_pubkey, id1.public_key());
    }

    #[test]
    fn encrypt_decrypt_after_handshake() {
        let id1 = DeviceIdentity::generate().unwrap();
        let id2 = DeviceIdentity::generate().unwrap();

        let cache = make_nonce_cache();
        let local_id1 = (id1.public_key(), *id1.binding_proof());
        let local_id2 = (id2.public_key(), *id2.binding_proof());

        let mut init = NoiseHandshake::initiator(
            id1.static_keypair().private.as_slice(),
            TEST_PROLOGUE,
            cache.clone(),
            local_id1,
        )
        .unwrap();
        let mut resp = NoiseHandshake::responder(
            id2.static_keypair().private.as_slice(),
            TEST_PROLOGUE,
            cache,
            local_id2,
        )
        .unwrap();

        let msg1 = init.step(None).unwrap();
        let msg2 = resp.step(Some(&msg1)).unwrap();
        let msg3 = init.step(Some(&msg2)).unwrap();
        let _ = resp.step(Some(&msg3)).unwrap();

        let result1 = init.into_transport().unwrap();
        let result2 = resp.into_transport().unwrap();

        let mut session1 = result1.session;
        let mut session2 = result2.session;

        // initiator 加密，responder 解密
        let plaintext = b"hello from initiator";
        let ciphertext = session1.encrypt(plaintext).unwrap();
        let decrypted = session2.decrypt(&ciphertext).unwrap();
        assert_eq!(decrypted, plaintext);

        // responder 加密，initiator 解密
        let plaintext2 = b"hello from responder";
        let ciphertext2 = session2.encrypt(plaintext2).unwrap();
        let decrypted2 = session1.decrypt(&ciphertext2).unwrap();
        assert_eq!(decrypted2, plaintext2);
    }

    #[test]
    fn mismatched_prologue_fails_handshake() {
        let id1 = DeviceIdentity::generate().unwrap();
        let id2 = DeviceIdentity::generate().unwrap();

        let cache = make_nonce_cache();
        let local_id1 = (id1.public_key(), *id1.binding_proof());
        let local_id2 = (id2.public_key(), *id2.binding_proof());

        let mut init = NoiseHandshake::initiator(
            id1.static_keypair().private.as_slice(),
            b"group-A",
            cache.clone(),
            local_id1,
        )
        .unwrap();
        let mut resp = NoiseHandshake::responder(
            id2.static_keypair().private.as_slice(),
            b"group-B",
            cache,
            local_id2,
        )
        .unwrap();

        let msg1 = init.step(None).unwrap();
        // With the psk modifier the message-1 payload is already AEAD-protected under a
        // key that depends on h (which includes the prologue), so the responder rejects
        // message 1 itself.
        assert!(
            resp.step(Some(&msg1)).is_err(),
            "不同 prologue 应导致握手失败"
        );
    }

    fn pq_pair() -> (NoiseHandshake, NoiseHandshake) {
        let id1 = DeviceIdentity::generate().unwrap();
        let id2 = DeviceIdentity::generate().unwrap();
        let cache = make_nonce_cache();
        let init = NoiseHandshake::initiator(
            id1.static_keypair().private.as_slice(),
            b"g",
            cache.clone(),
            (id1.public_key(), *id1.binding_proof()),
        )
        .unwrap();
        let resp = NoiseHandshake::responder(
            id2.static_keypair().private.as_slice(),
            b"g",
            cache,
            (id2.public_key(), *id2.binding_proof()),
        )
        .unwrap();
        (init, resp)
    }

    #[test]
    fn handshake_carries_ml_kem_material() {
        let (mut init, mut resp) = pq_pair();
        let m1 = init.step(None).unwrap();
        assert!(m1.len() >= 32 + REPLAY_PAYLOAD_LEN + IDENTITY_LEN + MLKEM768_EK_LEN);
        let m2 = resp.step(Some(&m1)).unwrap();
        assert!(m2.len() >= 32 + 48 + IDENTITY_LEN + MLKEM768_CT_LEN);
        let m3 = init.step(Some(&m2)).unwrap();
        resp.step(Some(&m3)).unwrap();
        let a = init.into_stateless_transport().unwrap();
        let b = resp.into_stateless_transport().unwrap();
        assert_eq!(a.handshake_hash, b.handshake_hash);
        let ct = a.transport.encrypt(1, b"pq").unwrap();
        assert_eq!(b.transport.decrypt(1, &ct).unwrap(), b"pq");
    }

    #[test]
    fn tampered_kem_public_key_or_ciphertext_fails() {
        // ek sits at the end of message 1, ct at the end of message 2 (before the tag).
        let (mut init, mut resp) = pq_pair();
        let mut m1 = init.step(None).unwrap();
        let n = m1.len();
        m1[n - 16 - 100] ^= 0x01;
        assert!(resp.step(Some(&m1)).is_err());

        let (mut init, mut resp) = pq_pair();
        let m1 = init.step(None).unwrap();
        let mut m2 = resp.step(Some(&m1)).unwrap();
        let n = m2.len();
        m2[n - 16 - 100] ^= 0x01;
        assert!(init.step(Some(&m2)).is_err());
    }

    #[test]
    fn psk_mismatch_fails_final_message() {
        // If the two sides ended up with different ML-KEM secrets the third message
        // (the first one keyed by the psk) must not authenticate.
        let (mut init, mut resp) = pq_pair();
        let m1 = init.step(None).unwrap();
        let m2 = resp.step(Some(&m1)).unwrap();
        let m3 = init.step(Some(&m2)).unwrap();
        resp.state.set_psk(PSK_LOCATION, &[7u8; 32]).unwrap();
        assert!(resp.step(Some(&m3)).is_err());
    }

    #[test]
    fn replay_protection_rejects_expired_timestamp() {
        let cache = make_nonce_cache();
        // 构造过期的 payload（时间戳 = 现在 - 120s，超过 60s 窗口）
        let mut expired = vec![0u8; REPLAY_PAYLOAD_LEN];
        let old_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
            - 120;
        expired[..8].copy_from_slice(&(old_ts).to_be_bytes());
        rand::thread_rng().fill_bytes(&mut expired[8..]);

        let result = cache.verify_replay(&expired);
        assert!(result.is_err(), "过期握手应被拒绝");
    }

    #[test]
    fn replay_protection_rejects_future_timestamp() {
        let cache = make_nonce_cache();
        // 构造超前的 payload（时间戳 = 现在 + 120s，超过 60s 窗口）
        let mut future = vec![0u8; REPLAY_PAYLOAD_LEN];
        let future_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
            + 120;
        future[..8].copy_from_slice(&(future_ts).to_be_bytes());
        rand::thread_rng().fill_bytes(&mut future[8..]);

        let result = cache.verify_replay(&future);
        assert!(result.is_err(), "超前握手应被拒绝");
    }

    #[test]
    fn replay_protection_rejects_duplicate_nonce() {
        let cache = make_nonce_cache();
        // 构造合法 payload
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut payload = vec![0u8; REPLAY_PAYLOAD_LEN];
        payload[..8].copy_from_slice(&now.to_be_bytes());
        rand::thread_rng().fill_bytes(&mut payload[8..]);

        // 第一次验证应通过
        let result1 = cache.verify_replay(&payload);
        assert!(result1.is_ok(), "首次验证应通过");

        // 第二次验证（相同 nonce）应拒绝
        let result2 = cache.verify_replay(&payload);
        assert!(result2.is_err(), "重复 nonce 应被拒绝");
    }

    #[test]
    fn replay_protection_accepts_fresh_payload() {
        let cache = make_nonce_cache();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut payload = vec![0u8; REPLAY_PAYLOAD_LEN];
        payload[..8].copy_from_slice(&now.to_be_bytes());
        rand::thread_rng().fill_bytes(&mut payload[8..]);

        let result = cache.verify_replay(&payload);
        assert!(result.is_ok(), "新鲜 payload 应通过验证");
    }

    #[test]
    fn replay_protection_rejects_empty_payload() {
        let cache = make_nonce_cache();
        let result = cache.verify_replay(&[]);
        assert!(result.is_err(), "空 payload 应被拒绝");
    }

    #[test]
    fn handshake_exposes_remote_ed25519_pubkey() {
        let id1 = DeviceIdentity::generate().unwrap();
        let id2 = DeviceIdentity::generate().unwrap();

        let cache = make_nonce_cache();
        let local_id1 = (id1.public_key(), *id1.binding_proof());
        let local_id2 = (id2.public_key(), *id2.binding_proof());

        let mut init = NoiseHandshake::initiator(
            id1.static_keypair().private.as_slice(),
            TEST_PROLOGUE,
            cache.clone(),
            local_id1,
        )
        .unwrap();
        let mut resp = NoiseHandshake::responder(
            id2.static_keypair().private.as_slice(),
            TEST_PROLOGUE,
            cache,
            local_id2,
        )
        .unwrap();

        let msg1 = init.step(None).unwrap();
        let msg2 = resp.step(Some(&msg1)).unwrap();
        let msg3 = init.step(Some(&msg2)).unwrap();
        let _ = resp.step(Some(&msg3)).unwrap();

        let result1 = init.into_transport().unwrap();
        let result2 = resp.into_transport().unwrap();

        // initiator 应获得 responder 的 Ed25519 公钥
        assert_eq!(result1.remote_ed25519_pubkey, id2.public_key());
        // responder 应获得 initiator 的 Ed25519 公钥
        assert_eq!(result2.remote_ed25519_pubkey, id1.public_key());
    }

    #[test]
    fn make_prologue_correct_format() {
        let prologue = NoiseHandshake::make_prologue(1, b"group-A");
        assert_eq!(
            prologue,
            vec![1u8, b'g', b'r', b'o', b'u', b'p', b'-', b'A']
        );
    }

    #[test]
    fn make_prologue_different_inputs_produce_different_output() {
        let p1 = NoiseHandshake::make_prologue(1, b"group-A");
        let p2 = NoiseHandshake::make_prologue(2, b"group-A");
        let p3 = NoiseHandshake::make_prologue(1, b"group-B");
        assert_ne!(p1, p2, "不同版本应产生不同 prologue");
        assert_ne!(p1, p3, "不同 group_id 应产生不同 prologue");
        assert_eq!(
            p1,
            NoiseHandshake::make_prologue(1, b"group-A"),
            "相同输入应产生相同 prologue"
        );
    }

    #[test]
    fn into_transport_rejects_mismatched_binding_proof() {
        let id1 = DeviceIdentity::generate().unwrap();
        let id2 = DeviceIdentity::generate().unwrap();

        let cache = make_nonce_cache();
        let local_id1 = (id1.public_key(), *id1.binding_proof());

        // 篡改 responder 的 binding proof：翻转一个 bit
        let mut tampered_proof = *id2.binding_proof();
        tampered_proof[0] ^= 0xFF;
        let local_id2 = (id2.public_key(), tampered_proof);

        let mut init = NoiseHandshake::initiator(
            id1.static_keypair().private.as_slice(),
            TEST_PROLOGUE,
            cache.clone(),
            local_id1,
        )
        .unwrap();
        let mut resp = NoiseHandshake::responder(
            id2.static_keypair().private.as_slice(),
            TEST_PROLOGUE,
            cache,
            local_id2,
        )
        .unwrap();

        let msg1 = init.step(None).unwrap();
        let msg2 = resp.step(Some(&msg1)).unwrap();
        let msg3 = init.step(Some(&msg2)).unwrap();
        let _ = resp.step(Some(&msg3)).unwrap();

        // initiator 收到篡改的 binding proof，into_transport() 应失败
        let result = init.into_transport();
        assert!(
            result.is_err(),
            "篡改的 binding proof 应导致 into_transport() 失败"
        );

        // responder 收到 id1 的正确 binding proof，into_transport() 应成功
        let result2 = resp.into_transport();
        assert!(
            result2.is_ok(),
            "正确的 binding proof 应通过 into_transport() 验证"
        );
    }

    #[test]
    fn nonce_cache_independent_across_instances() {
        // #15: 不同 NonceCache 实例应独立——同一 nonce 在不同实例中都应被接受。
        let cache1 = make_nonce_cache();
        let cache2 = make_nonce_cache();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut payload = vec![0u8; REPLAY_PAYLOAD_LEN];
        payload[..8].copy_from_slice(&now.to_be_bytes());
        rand::thread_rng().fill_bytes(&mut payload[8..]);

        // cache1 接受
        assert!(cache1.verify_replay(&payload).is_ok());
        // cache2 也应接受（独立实例，不共享状态）
        assert!(
            cache2.verify_replay(&payload).is_ok(),
            "不同 NonceCache 实例应独立"
        );
    }
}
