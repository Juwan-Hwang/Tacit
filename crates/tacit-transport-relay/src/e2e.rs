//! 经 relay 的端到端加密与设备认证（sans-IO 状态机）。
//!
//! relay 是不可信的转发者：它能看到路由元数据，但不应能读取、篡改、伪造或重放
//! 设备之间的同步数据。本模块在两台设备之间、**穿过 relay** 跑一次 Noise_XX：
//!
//! ```text
//! prologue = "tacit-relay-noise-v1" || u8(PROTOCOL_VERSION) || u16(len(group)) || group
//! ```
//!
//! - 静态密钥由设备 Ed25519 身份签名绑定（与 QUIC 路径相同），握手完成后用同一个
//!   [`PeerAuthorizer`] 判断对端公钥是否属于已配对设备，并要求它映射到的 `PeerId`
//!   与 relay 声称的发送方一致——relay 无法把 A 的流量伪装成 B 的。
//! - 没有外层通道可做绑定，所以响应方使用带时间戳 + nonce 缓存的
//!   [`NoiseHandshake::responder`] 抵御握手重放（依赖双方时钟误差在窗口内）。
//! - 传输阶段使用**显式 nonce** 的无状态 Noise 传输：每条消息携带
//!   `session_id(8) || counter(8)`，接收方用滑动窗口拒绝重放；乱序、丢包不会让
//!   会话“失步”（旧实现使用有状态 Noise 计数器，任一消息丢失即永久解密失败）。
//! - 大帧按 [`MAX_CHUNK`] 分片，接收方按 `msg_id` 重组，重组缓冲有上限。
//!
//! 线格式（relay `Forward.data` / `Incoming.data` 的内容）：
//!
//! ```text
//! 0x01 HS1 || noise   0x02 HS2 || noise   0x03 HS3 || noise
//! 0x10 DATA || session_id(8) || counter(8 BE) || ciphertext
//!      plaintext = msg_id(8 BE) || frag_idx(u16 BE) || frag_count(u16 BE)
//!                  || chunk_len(u16 BE) || chunk || zero padding
//! ```
//!
//! **Size padding.** Every plaintext is zero-padded up to the next of
//! [`PAD_BUCKETS`], so the relay only learns which bucket a fragment fell into
//! (and how many fragments a large message has), not exact frame sizes. Empty
//! messages (`frag_count = 1`, `chunk_len = 0`) are never delivered to the
//! application; they serve as session confirmation and as **cover traffic**
//! ([`E2eManager::seal_cover`]), indistinguishable from small real frames to the relay.
//!
//! ```text
//! 0x20 RESET || session_id(8)        （“我没有这个会话”，提示对端重新握手）
//! ```

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tacit_core::{CoreError, CoreResult, PeerId};
use tacit_crypto::{DeviceIdentity, NoiseHandshake, NonceCache, StatelessTransport};
use tacit_transport_quic::PeerAuthorizer;
use tracing::{debug, warn};

const PROLOGUE_LABEL: &[u8] = b"tacit-relay-noise-v1";

const T_HS1: u8 = 0x01;
const T_HS2: u8 = 0x02;
const T_HS3: u8 = 0x03;
const T_DATA: u8 = 0x10;
const T_RESET: u8 = 0x20;

/// 单个分片的最大明文 chunk。
pub const MAX_CHUNK: usize = 60 * 1024;
const FRAG_HEADER: usize = 8 + 2 + 2 + 2;
/// Plaintext sizes fragments are padded to.
pub const PAD_BUCKETS: [usize; 5] = [256, 1024, 4096, 16 * 1024, FRAG_HEADER + MAX_CHUNK];

/// Smallest bucket that fits `len` bytes of plaintext.
fn padded_len(len: usize) -> usize {
    PAD_BUCKETS
        .iter()
        .copied()
        .find(|b| *b >= len)
        .unwrap_or(len)
}
const DATA_HEADER: usize = 1 + 8 + 8;
/// 重组后单条消息上限（与帧上限一致）。
pub const MAX_MESSAGE: usize = tacit_transport::MAX_FRAME_SIZE;
/// 每个 peer 同时在重组中的消息数上限。
const MAX_PARTIALS: usize = 4;
/// 握手超时：超时的半开握手被丢弃，可重新发起。
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// 重放窗口大小（位）。
const WINDOW: u64 = 128;

type SessionId = [u8; 8];

/// 滑动重放窗口。
#[derive(Debug, Default)]
struct ReplayWindow {
    /// 已见过的最大计数器 + 1（0 表示尚未收到任何消息）。
    top: u64,
    /// bit i 表示 `top - 1 - i` 已见过。
    bits: u128,
}

impl ReplayWindow {
    fn check(&self, n: u64) -> bool {
        if n >= self.top {
            return true;
        }
        let back = self.top - 1 - n;
        back < WINDOW && self.bits & (1u128 << back) == 0
    }

    fn mark(&mut self, n: u64) {
        if n >= self.top {
            let shift = n - self.top + 1;
            self.bits = if shift >= WINDOW {
                0
            } else {
                self.bits << shift
            };
            self.bits |= 1;
            self.top = n + 1;
        } else {
            let back = self.top - 1 - n;
            if back < WINDOW {
                self.bits |= 1u128 << back;
            }
        }
    }
}

struct Partial {
    count: u16,
    received: u16,
    chunks: Vec<Option<Vec<u8>>>,
    bytes: usize,
}

struct Established {
    id: SessionId,
    /// 发起方在收到响应方第一条经认证的消息（确认）前不视为已建立：
    /// 否则对端若拒绝授权，发起方会误以为会话可用。
    confirmed: bool,
    created: Instant,
    transport: StatelessTransport,
    send_ctr: u64,
    next_msg_id: u64,
    window: ReplayWindow,
    partials: HashMap<u64, Partial>,
}

enum Handshake {
    Initiating {
        hs: NoiseHandshake,
        started: Instant,
    },
    Responding {
        hs: NoiseHandshake,
        started: Instant,
    },
}

impl Handshake {
    fn started(&self) -> Instant {
        match self {
            Self::Initiating { started, .. } | Self::Responding { started, .. } => *started,
        }
    }
}

#[derive(Default)]
struct PeerState {
    hs: Option<Handshake>,
    session: Option<Established>,
}

/// 处理一条入站 relay 数据的结果。
#[derive(Debug, Default)]
pub struct E2eOutput {
    /// 需要回发给同一 peer 的 E2E 消息（握手回复、RESET）。
    pub replies: Vec<Vec<u8>>,
    /// 重组完成的明文消息。
    pub delivered: Vec<Vec<u8>>,
    /// 本次处理是否建立（或重建）了会话。
    pub established: bool,
    /// 本次处理是否丢弃了已有会话（对端声明会话失效）。
    pub lost: bool,
}

/// E2E 会话管理器（每个 relay 客户端一个）。
pub struct E2eManager {
    identity: Arc<DeviceIdentity>,
    local_peer: PeerId,
    authorizer: Arc<dyn PeerAuthorizer>,
    prologue: Vec<u8>,
    nonce_cache: Arc<NonceCache>,
    peers: Mutex<HashMap<PeerId, PeerState>>,
}

impl E2eManager {
    /// 创建管理器。`group_id` 必须与对端一致。
    pub fn new(
        identity: Arc<DeviceIdentity>,
        authorizer: Arc<dyn PeerAuthorizer>,
        group_id: &str,
    ) -> CoreResult<Self> {
        let g = group_id.as_bytes();
        let len = u16::try_from(g.len()).map_err(|_| CoreError::Config("group_id 过长".into()))?;
        let mut prologue = Vec::with_capacity(PROLOGUE_LABEL.len() + 3 + g.len());
        prologue.extend_from_slice(PROLOGUE_LABEL);
        prologue.push(tacit_core::frame::PROTOCOL_VERSION);
        prologue.extend_from_slice(&len.to_be_bytes());
        prologue.extend_from_slice(g);
        Ok(Self {
            local_peer: identity.peer_id(),
            identity,
            authorizer,
            prologue,
            nonce_cache: Arc::new(NonceCache::new()),
            peers: Mutex::new(HashMap::new()),
        })
    }

    /// 与 peer 是否已有可用会话。
    pub fn is_established(&self, peer: &PeerId) -> bool {
        self.peers
            .lock()
            .get(peer)
            .is_some_and(|s| s.session.as_ref().is_some_and(|e| e.confirmed))
    }

    /// 已建立会话的 peer 列表。
    pub fn established_peers(&self) -> Vec<PeerId> {
        self.peers
            .lock()
            .iter()
            .filter(|(_, s)| s.session.as_ref().is_some_and(|e| e.confirmed))
            .map(|(p, _)| p.clone())
            .collect()
    }

    /// 丢弃与 peer 的全部状态（relay 报告其下线、本端断开 relay 等）。
    /// 返回之前是否有已建立的会话。
    pub fn drop_peer(&self, peer: &PeerId) -> bool {
        self.peers
            .lock()
            .remove(peer)
            .is_some_and(|s| s.session.is_some_and(|e| e.confirmed))
    }

    /// 丢弃所有状态，返回之前已建立会话的 peer。
    pub fn clear(&self) -> Vec<PeerId> {
        let mut g = self.peers.lock();
        let out = g
            .iter()
            .filter(|(_, s)| s.session.as_ref().is_some_and(|e| e.confirmed))
            .map(|(p, _)| p.clone())
            .collect();
        g.clear();
        out
    }

    fn make_identity(&self) -> ([u8; 32], [u8; 64]) {
        (self.identity.public_key(), *self.identity.binding_proof())
    }

    /// 若尚无会话且无进行中的握手，发起握手并返回 HS1。
    pub fn start_handshake(&self, peer: &PeerId) -> CoreResult<Option<Vec<u8>>> {
        if *peer == self.local_peer {
            return Err(CoreError::Transport("不能与自己握手".into()));
        }
        let mut g = self.peers.lock();
        let st = g.entry(peer.clone()).or_default();
        if let Some(e) = &st.session {
            // 已建立，或刚完成握手正在等待对端确认：不重复发起。
            if e.confirmed || e.created.elapsed() < HANDSHAKE_TIMEOUT {
                return Ok(None);
            }
        }
        if let Some(h) = &st.hs {
            if h.started().elapsed() < HANDSHAKE_TIMEOUT {
                return Ok(None);
            }
        }
        let mut hs = NoiseHandshake::initiator(
            &self.identity.static_keypair().private,
            &self.prologue,
            self.nonce_cache.clone(),
            self.make_identity(),
        )?;
        let m1 = hs.step(None)?;
        st.hs = Some(Handshake::Initiating {
            hs,
            started: Instant::now(),
        });
        Ok(Some(prefixed(T_HS1, &m1)))
    }

    /// 加密并分片一条消息。会话未建立时返回错误。
    pub fn seal(&self, peer: &PeerId, msg: &[u8]) -> CoreResult<Vec<Vec<u8>>> {
        if msg.len() > MAX_MESSAGE {
            return Err(CoreError::Transport("消息超过上限".into()));
        }
        let mut g = self.peers.lock();
        let sess = g
            .get_mut(peer)
            .and_then(|s| s.session.as_mut())
            .filter(|e| e.confirmed)
            .ok_or_else(|| CoreError::Transport(format!("与 {peer} 的 relay E2E 会话未建立")))?;
        seal_into(sess, msg)
    }

    fn seal_session(sess: &mut Established, msg: &[u8]) -> CoreResult<Vec<Vec<u8>>> {
        let count = msg.len().div_ceil(MAX_CHUNK).max(1);
        let count16 =
            u16::try_from(count).map_err(|_| CoreError::Transport("分片数过多".into()))?;
        let msg_id = sess.next_msg_id;
        sess.next_msg_id = sess.next_msg_id.wrapping_add(1);
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let chunk = msg
                .get(i * MAX_CHUNK..((i + 1) * MAX_CHUNK).min(msg.len()))
                .unwrap_or(&[]);
            let target = padded_len(FRAG_HEADER + chunk.len());
            let mut pt = Vec::with_capacity(target);
            pt.extend_from_slice(&msg_id.to_be_bytes());
            pt.extend_from_slice(&(i as u16).to_be_bytes());
            pt.extend_from_slice(&count16.to_be_bytes());
            // chunk.len() <= MAX_CHUNK < 65536
            pt.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            pt.extend_from_slice(chunk);
            pt.resize(target, 0);
            let ctr = sess.send_ctr;
            if ctr == u64::MAX {
                return Err(CoreError::Crypto("E2E 计数器耗尽，需要重新握手".into()));
            }
            sess.send_ctr += 1;
            let ct = sess.transport.encrypt(ctr, &pt)?;
            let mut wire = Vec::with_capacity(DATA_HEADER + ct.len());
            wire.push(T_DATA);
            wire.extend_from_slice(&sess.id);
            wire.extend_from_slice(&ctr.to_be_bytes());
            wire.extend_from_slice(&ct);
            out.push(wire);
        }
        Ok(out)
    }

    /// A cover-traffic message for `peer`: an empty message padded to a random small
    /// bucket. The receiver authenticates and discards it; to the relay it looks like
    /// any other small frame. `None` if no confirmed session exists.
    pub fn seal_cover(&self, peer: &PeerId) -> Option<Vec<u8>> {
        let mut g = self.peers.lock();
        let sess = g
            .get_mut(peer)
            .and_then(|s| s.session.as_mut())
            .filter(|e| e.confirmed)?;
        // Cover frames imitate the common case: control frames and small deltas.
        let bucket = if rand::random::<u8>() < 192 {
            256
        } else {
            1024
        };
        Self::seal_padded(sess, bucket).ok()
    }

    fn seal_padded(sess: &mut Established, size: usize) -> CoreResult<Vec<u8>> {
        let msg_id = sess.next_msg_id;
        sess.next_msg_id = sess.next_msg_id.wrapping_add(1);
        let mut pt = vec![0u8; size.max(FRAG_HEADER)];
        pt[..8].copy_from_slice(&msg_id.to_be_bytes());
        pt[8..10].copy_from_slice(&0u16.to_be_bytes());
        pt[10..12].copy_from_slice(&1u16.to_be_bytes());
        // chunk_len = 0 (already zero)
        let ctr = sess.send_ctr;
        if ctr == u64::MAX {
            return Err(CoreError::Crypto("E2E 计数器耗尽，需要重新握手".into()));
        }
        sess.send_ctr += 1;
        let ct = sess.transport.encrypt(ctr, &pt)?;
        let mut wire = Vec::with_capacity(DATA_HEADER + ct.len());
        wire.push(T_DATA);
        wire.extend_from_slice(&sess.id);
        wire.extend_from_slice(&ctr.to_be_bytes());
        wire.extend_from_slice(&ct);
        Ok(wire)
    }

    /// 处理来自 `from`（由 relay 声称）的一条 E2E 消息。
    ///
    /// 协议错误只会导致该消息被丢弃（或握手被重置），不会 panic，也不会影响其他 peer。
    pub fn on_incoming(&self, from: &PeerId, data: &[u8]) -> E2eOutput {
        let mut out = E2eOutput::default();
        if *from == self.local_peer {
            return out;
        }
        let Some((&tag, body)) = data.split_first() else {
            return out;
        };
        let res = match tag {
            T_HS1 => self.on_hs1(from, body, &mut out),
            T_HS2 => self.on_hs2(from, body, &mut out),
            T_HS3 => self.on_hs3(from, body, &mut out),
            T_DATA => self.on_data(from, body, &mut out),
            T_RESET => {
                self.on_reset(from, body, &mut out);
                Ok(())
            }
            _ => Err(CoreError::Transport("未知 E2E 消息类型".into())),
        };
        if let Err(e) = res {
            debug!(peer = %from, error = %e, "丢弃 relay E2E 消息");
        }
        out
    }

    fn on_hs1(&self, from: &PeerId, body: &[u8], out: &mut E2eOutput) -> CoreResult<()> {
        let mut g = self.peers.lock();
        let st = g.entry(from.clone()).or_default();
        if let Some(Handshake::Initiating { started, .. }) = &st.hs {
            // 同时发起：PeerId 较小者保持发起方，另一方让步。
            if self.local_peer < *from && started.elapsed() < HANDSHAKE_TIMEOUT {
                return Ok(());
            }
        }
        let mut hs = NoiseHandshake::responder(
            &self.identity.static_keypair().private,
            &self.prologue,
            self.nonce_cache.clone(),
            self.make_identity(),
        )?;
        let m2 = hs.step(Some(body))?;
        st.hs = Some(Handshake::Responding {
            hs,
            started: Instant::now(),
        });
        out.replies.push(prefixed(T_HS2, &m2));
        Ok(())
    }

    fn on_hs2(&self, from: &PeerId, body: &[u8], out: &mut E2eOutput) -> CoreResult<()> {
        let mut g = self.peers.lock();
        let Some(st) = g.get_mut(from) else {
            return Err(CoreError::Transport("意外的 HS2".into()));
        };
        let Some(Handshake::Initiating { mut hs, .. }) = st.hs.take() else {
            return Err(CoreError::Transport("意外的 HS2".into()));
        };
        let m3 = hs.step(Some(body))?;
        let sess = self.finish(from, hs, false)?;
        st.session = Some(sess);
        out.replies.push(prefixed(T_HS3, &m3));
        Ok(())
    }

    fn on_hs3(&self, from: &PeerId, body: &[u8], out: &mut E2eOutput) -> CoreResult<()> {
        let mut g = self.peers.lock();
        let Some(st) = g.get_mut(from) else {
            return Err(CoreError::Transport("意外的 HS3".into()));
        };
        let Some(Handshake::Responding { mut hs, .. }) = st.hs.take() else {
            return Err(CoreError::Transport("意外的 HS3".into()));
        };
        hs.step(Some(body))?;
        let mut sess = self.finish(from, hs, true)?;
        // 向发起方发送一条经认证的空消息作为确认。
        out.replies.extend(seal_into(&mut sess, &[])?);
        st.session = Some(sess);
        out.established = true;
        Ok(())
    }

    fn finish(
        &self,
        from: &PeerId,
        hs: NoiseHandshake,
        confirmed: bool,
    ) -> CoreResult<Established> {
        let res = hs.into_stateless_transport()?;
        let key = res.remote_ed25519_pubkey;
        match self.authorizer.authorize(&key) {
            Some(p) if p == *from => {}
            Some(p) => {
                warn!(claimed = %from, actual = %p, "relay 声称的发送方与认证身份不符，拒绝");
                return Err(CoreError::Crypto("relay 发送方与认证身份不符".into()));
            }
            None => {
                return Err(CoreError::Crypto(format!(
                    "设备 {} 未配对或已撤销",
                    hex::encode(key)
                )))
            }
        }
        let mut id = [0u8; 8];
        id.copy_from_slice(&res.handshake_hash[..8]);
        debug!(peer = %from, "relay E2E 会话已建立");
        Ok(Established {
            id,
            confirmed,
            created: Instant::now(),
            transport: res.transport,
            send_ctr: 0,
            next_msg_id: 0,
            window: ReplayWindow::default(),
            partials: HashMap::new(),
        })
    }

    fn on_reset(&self, from: &PeerId, body: &[u8], out: &mut E2eOutput) {
        let mut g = self.peers.lock();
        if let Some(st) = g.get_mut(from) {
            if st.session.as_ref().is_some_and(|s| s.id[..] == *body) {
                st.session = None;
                out.lost = true;
            }
        }
    }

    fn on_data(&self, from: &PeerId, body: &[u8], out: &mut E2eOutput) -> CoreResult<()> {
        if body.len() < 16 {
            return Err(CoreError::Transport("DATA 过短".into()));
        }
        let (sid, rest) = body.split_at(8);
        let (ctr, ct) = rest.split_at(8);
        let mut ctr_b = [0u8; 8];
        ctr_b.copy_from_slice(ctr);
        let ctr = u64::from_be_bytes(ctr_b);
        let mut g = self.peers.lock();
        let sess = match g.get_mut(from).and_then(|s| s.session.as_mut()) {
            Some(s) if s.id[..] == *sid => s,
            _ => {
                // 未知会话：提示对端重新握手（对端若仍持有该会话会丢弃它）。
                out.replies.push(prefixed(T_RESET, sid));
                return Err(CoreError::Transport("未知 E2E 会话".into()));
            }
        };
        if !sess.window.check(ctr) {
            return Err(CoreError::Crypto("E2E 重放或过旧的消息".into()));
        }
        let pt = sess.transport.decrypt(ctr, ct)?;
        sess.window.mark(ctr);
        if !sess.confirmed {
            sess.confirmed = true;
            out.established = true;
        }
        if pt.len() < FRAG_HEADER {
            return Err(CoreError::Transport("分片头过短".into()));
        }
        let mut b8 = [0u8; 8];
        b8.copy_from_slice(&pt[..8]);
        let msg_id = u64::from_be_bytes(b8);
        let idx = u16::from_be_bytes([pt[8], pt[9]]);
        let count = u16::from_be_bytes([pt[10], pt[11]]);
        let chunk_len = usize::from(u16::from_be_bytes([pt[12], pt[13]]));
        let chunk = pt
            .get(FRAG_HEADER..FRAG_HEADER + chunk_len)
            .ok_or_else(|| CoreError::Transport("分片长度超出明文".into()))?;
        if count == 0 || idx >= count || chunk.len() > MAX_CHUNK {
            return Err(CoreError::Transport("分片头非法".into()));
        }
        if usize::from(count) > MAX_MESSAGE.div_ceil(MAX_CHUNK) {
            return Err(CoreError::Transport("分片数超过上限".into()));
        }
        if count == 1 {
            // 空消息是会话确认，不上交。
            if !chunk.is_empty() {
                out.delivered.push(chunk.to_vec());
            }
            return Ok(());
        }
        if !sess.partials.contains_key(&msg_id) && sess.partials.len() >= MAX_PARTIALS {
            // 丢弃最旧的未完成消息，限制内存。
            if let Some(oldest) = sess.partials.keys().min().copied() {
                sess.partials.remove(&oldest);
            }
        }
        let p = sess.partials.entry(msg_id).or_insert_with(|| Partial {
            count,
            received: 0,
            chunks: vec![None; usize::from(count)],
            bytes: 0,
        });
        if p.count != count {
            sess.partials.remove(&msg_id);
            return Err(CoreError::Transport("分片数不一致".into()));
        }
        let slot = &mut p.chunks[usize::from(idx)];
        if slot.is_none() {
            p.bytes += chunk.len();
            if p.bytes > MAX_MESSAGE {
                sess.partials.remove(&msg_id);
                return Err(CoreError::Transport("重组消息超过上限".into()));
            }
            *slot = Some(chunk.to_vec());
            p.received += 1;
        }
        if p.received == p.count {
            if let Some(p) = sess.partials.remove(&msg_id) {
                let mut msg = Vec::with_capacity(p.bytes);
                for c in p.chunks.into_iter().flatten() {
                    msg.extend_from_slice(&c);
                }
                out.delivered.push(msg);
            }
        }
        Ok(())
    }
}

fn seal_into(sess: &mut Established, msg: &[u8]) -> CoreResult<Vec<Vec<u8>>> {
    E2eManager::seal_session(sess, msg)
}

fn prefixed(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(1 + body.len());
    v.push(tag);
    v.extend_from_slice(body);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Allow(Vec<[u8; 32]>);
    impl PeerAuthorizer for Allow {
        fn authorize(&self, k: &[u8; 32]) -> Option<PeerId> {
            self.0
                .contains(k)
                .then(|| tacit_crypto::PeerPubkey(*k).to_peer_id())
        }
    }

    fn pair() -> (E2eManager, E2eManager, PeerId, PeerId) {
        let a = Arc::new(DeviceIdentity::generate().unwrap());
        let b = Arc::new(DeviceIdentity::generate().unwrap());
        let (pa, pb) = (a.peer_id(), b.peer_id());
        let ma = E2eManager::new(a.clone(), Arc::new(Allow(vec![b.public_key()])), "g").unwrap();
        let mb = E2eManager::new(b, Arc::new(Allow(vec![a.public_key()])), "g").unwrap();
        (ma, mb, pa, pb)
    }

    /// 在两端之间搬运消息直到安静。
    fn pump(
        a: &E2eManager,
        b: &E2eManager,
        pa: &PeerId,
        pb: &PeerId,
        mut to_b: Vec<Vec<u8>>,
    ) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let mut to_a: Vec<Vec<u8>> = Vec::new();
        let (mut got_a, mut got_b) = (Vec::new(), Vec::new());
        while !to_a.is_empty() || !to_b.is_empty() {
            for m in std::mem::take(&mut to_b) {
                let o = b.on_incoming(pa, &m);
                to_a.extend(o.replies);
                got_b.extend(o.delivered);
            }
            for m in std::mem::take(&mut to_a) {
                let o = a.on_incoming(pb, &m);
                to_b.extend(o.replies);
                got_a.extend(o.delivered);
            }
        }
        (got_a, got_b)
    }

    fn establish(a: &E2eManager, b: &E2eManager, pa: &PeerId, pb: &PeerId) {
        let hs1 = a.start_handshake(pb).unwrap().unwrap();
        pump(a, b, pa, pb, vec![hs1]);
        assert!(a.is_established(pb) && b.is_established(pa));
    }

    #[test]
    fn handshake_and_roundtrip() {
        let (a, b, pa, pb) = pair();
        establish(&a, &b, &pa, &pb);
        let msgs = a.seal(&pb, b"hello").unwrap();
        let (_, got) = pump(&a, &b, &pa, &pb, msgs);
        assert_eq!(got, vec![b"hello".to_vec()]);
        let back = b.seal(&pa, b"world").unwrap();
        let mut got_a = Vec::new();
        for m in back {
            got_a.extend(a.on_incoming(&pb, &m).delivered);
        }
        assert_eq!(got_a, vec![b"world".to_vec()]);
    }

    #[test]
    fn wire_sizes_only_reveal_padding_buckets() {
        let (a, b, pa, pb) = pair();
        establish(&a, &b, &pa, &pb);
        let wire_sizes: Vec<usize> = PAD_BUCKETS.iter().map(|p| DATA_HEADER + p + 16).collect();
        for len in [
            0usize, 1, 7, 200, 242, 243, 1000, 3000, 9000, 20_000, MAX_CHUNK,
        ] {
            let msg = vec![0xAB; len];
            for w in a.seal(&pb, &msg).unwrap() {
                assert!(
                    wire_sizes.contains(&w.len()),
                    "len {len} -> wire {}",
                    w.len()
                );
            }
        }
        // Two different small payloads look identical in size.
        let x = a.seal(&pb, b"a").unwrap();
        let y = a.seal(&pb, &[1u8; 200]).unwrap();
        assert_eq!(x[0].len(), y[0].len());
        // ...and are delivered exactly (padding stripped).
        let (_, got) = pump(&a, &b, &pa, &pb, [x, y].concat());
        assert_eq!(got, vec![b"a".to_vec(), vec![1u8; 200]]);
    }

    #[test]
    fn cover_traffic_is_authenticated_and_discarded() {
        let (a, b, pa, pb) = pair();
        assert!(a.seal_cover(&pb).is_none(), "no session, no cover");
        establish(&a, &b, &pa, &pb);
        let small = a.seal(&pb, b"x").unwrap()[0].len();
        let mut covers = Vec::new();
        for _ in 0..20 {
            let c = a.seal_cover(&pb).unwrap();
            assert!(c.len() == small || c.len() == DATA_HEADER + 1024 + 16);
            covers.push(c);
        }
        let (_, got) = pump(&a, &b, &pa, &pb, covers.clone());
        assert!(got.is_empty(), "cover frames are never delivered");
        // Replayed cover frames are rejected like any other data.
        for c in covers {
            assert!(b.on_incoming(&pa, &c).delivered.is_empty());
        }
        // The session still works afterwards.
        let (_, got) = pump(&a, &b, &pa, &pb, a.seal(&pb, b"real").unwrap());
        assert_eq!(got, vec![b"real".to_vec()]);
    }

    #[test]
    fn large_message_fragmented_and_reordered() {
        let (a, b, pa, pb) = pair();
        establish(&a, &b, &pa, &pb);
        let big: Vec<u8> = (0..(MAX_CHUNK * 3 + 17)).map(|i| i as u8).collect();
        let mut frags = a.seal(&pb, &big).unwrap();
        assert_eq!(frags.len(), 4);
        frags.reverse();
        let mut got = Vec::new();
        for f in frags {
            got.extend(b.on_incoming(&pa, &f).delivered);
        }
        assert_eq!(got, vec![big]);
    }

    #[test]
    fn replay_and_tamper_rejected() {
        let (a, b, pa, pb) = pair();
        establish(&a, &b, &pa, &pb);
        let m = a.seal(&pb, b"x").unwrap().remove(0);
        assert_eq!(b.on_incoming(&pa, &m).delivered.len(), 1);
        assert!(
            b.on_incoming(&pa, &m).delivered.is_empty(),
            "重放必须被拒绝"
        );
        let mut t = a.seal(&pb, b"y").unwrap().remove(0);
        let last = t.len() - 1;
        t[last] ^= 1;
        assert!(
            b.on_incoming(&pa, &t).delivered.is_empty(),
            "篡改必须被拒绝"
        );
    }

    #[test]
    fn loss_does_not_desync() {
        let (a, b, pa, pb) = pair();
        establish(&a, &b, &pa, &pb);
        let _lost = a.seal(&pb, b"lost").unwrap();
        let m = a.seal(&pb, b"ok").unwrap().remove(0);
        assert_eq!(b.on_incoming(&pa, &m).delivered, vec![b"ok".to_vec()]);
    }

    #[test]
    fn relay_cannot_spoof_sender() {
        // relay 把 A 的握手伪装成来自 C 的：B 的授权器把 A 的公钥映射为 A，不等于 C → 拒绝。
        let (a, b, pa, pb) = pair();
        let c = DeviceIdentity::generate().unwrap().peer_id();
        let hs1 = a.start_handshake(&pb).unwrap().unwrap();
        let o = b.on_incoming(&c, &hs1);
        let hs2 = o.replies[0].clone();
        let o = a.on_incoming(&pb, &hs2);
        assert!(!a.is_established(&pb), "未收到确认前发起方不视为已建立");
        let hs3 = o.replies[0].clone();
        let o = b.on_incoming(&c, &hs3);
        assert!(!o.established);
        assert!(o.replies.is_empty(), "授权失败不发送确认");
        assert!(!b.is_established(&c));
        assert!(!a.is_established(&pb));
        let _ = pa;
    }

    #[test]
    fn unauthorized_peer_rejected() {
        let a = Arc::new(DeviceIdentity::generate().unwrap());
        let b = Arc::new(DeviceIdentity::generate().unwrap());
        let (pa, pb) = (a.peer_id(), b.peer_id());
        let ma = E2eManager::new(a.clone(), Arc::new(Allow(vec![b.public_key()])), "g").unwrap();
        // b 不信任 a
        let mb = E2eManager::new(b, Arc::new(Allow(vec![])), "g").unwrap();
        let hs1 = ma.start_handshake(&pb).unwrap().unwrap();
        pump(&ma, &mb, &pa, &pb, vec![hs1]);
        assert!(!mb.is_established(&pa));
        assert!(
            !ma.is_established(&pb),
            "对端拒绝时发起方也不得认为会话可用"
        );
        assert!(ma.seal(&pb, b"x").is_err());
    }

    #[test]
    fn group_mismatch_fails() {
        let a = Arc::new(DeviceIdentity::generate().unwrap());
        let b = Arc::new(DeviceIdentity::generate().unwrap());
        let (pa, pb) = (a.peer_id(), b.peer_id());
        let ma = E2eManager::new(a.clone(), Arc::new(Allow(vec![b.public_key()])), "g1").unwrap();
        let mb = E2eManager::new(b, Arc::new(Allow(vec![a.public_key()])), "g2").unwrap();
        let hs1 = ma.start_handshake(&pb).unwrap().unwrap();
        pump(&ma, &mb, &pa, &pb, vec![hs1]);
        assert!(!ma.is_established(&pb) && !mb.is_established(&pa));
    }

    #[test]
    fn simultaneous_initiation_converges() {
        let (a, b, pa, pb) = pair();
        let h_a = a.start_handshake(&pb).unwrap().unwrap();
        let h_b = b.start_handshake(&pa).unwrap().unwrap();
        // 交叉投递
        let ob = b.on_incoming(&pa, &h_a);
        let oa = a.on_incoming(&pb, &h_b);
        let mut to_b: Vec<Vec<u8>> = oa.replies;
        let mut to_a: Vec<Vec<u8>> = ob.replies;
        while !to_a.is_empty() || !to_b.is_empty() {
            for m in std::mem::take(&mut to_b) {
                to_a.extend(b.on_incoming(&pa, &m).replies);
            }
            for m in std::mem::take(&mut to_a) {
                to_b.extend(a.on_incoming(&pb, &m).replies);
            }
        }
        assert!(a.is_established(&pb) && b.is_established(&pa));
        let m = a.seal(&pb, b"z").unwrap();
        let (_, got) = pump(&a, &b, &pa, &pb, m);
        assert_eq!(got, vec![b"z".to_vec()]);
    }

    #[test]
    fn restart_triggers_reset_and_rehandshake() {
        let (a, b, pa, pb) = pair();
        establish(&a, &b, &pa, &pb);
        // b 丢失状态（重启）
        b.clear();
        let m = a.seal(&pb, b"after restart").unwrap().remove(0);
        let o = b.on_incoming(&pa, &m);
        assert!(o.delivered.is_empty());
        assert_eq!(o.replies.len(), 1);
        let o = a.on_incoming(&pb, &o.replies[0]);
        assert!(o.lost);
        assert!(!a.is_established(&pb));
        establish(&a, &b, &pa, &pb);
    }

    #[test]
    fn garbage_never_panics() {
        let (a, b, pa, pb) = pair();
        establish(&a, &b, &pa, &pb);
        for len in 0..64 {
            for tag in [0u8, 1, 2, 3, 0x10, 0x20, 0xff] {
                let mut v = vec![tag];
                v.extend((0..len).map(|i| (i * 31) as u8));
                let _ = b.on_incoming(&pa, &v);
            }
        }
        assert!(b.is_established(&pa));
    }

    #[test]
    fn replay_window_semantics() {
        let mut w = ReplayWindow::default();
        assert!(w.check(0));
        w.mark(0);
        assert!(!w.check(0));
        w.mark(5);
        assert!(w.check(3));
        w.mark(3);
        assert!(!w.check(3));
        w.mark(1000);
        assert!(!w.check(5), "超出窗口的旧消息被拒绝");
        assert!(w.check(999));
    }
}
