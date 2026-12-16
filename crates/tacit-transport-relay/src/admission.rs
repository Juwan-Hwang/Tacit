//! Admission proof：relay 准入证明（v2）。
//!
//! 一个 proof 同时证明两件事：
//!
//! 1. **群组成员资格**：`group_tag = HMAC-SHA256(relay_secret, msg)`，只有持有 relay
//!    共享密钥的客户端能生成。
//! 2. **设备身份**：`signature = Ed25519(device_key, msg)`，relay 由此确认注册者确实
//!    持有其声称的设备私钥。relay 路由用的 `PeerId` 由公钥派生
//!    （[`tacit_crypto::PeerPubkey::to_peer_id`]），因此**无法冒充他人注册**、
//!    劫持别人的转发流量。
//!
//! ```text
//! msg = "tacit-relay-admission-v2" || device_pubkey(32) || timestamp_ms(i64 BE) || nonce(16)
//! ```
//!
//! 防重放：服务端校验时间戳窗口（允许双向 `max_age` 的时钟误差），并在窗口内用
//! [`AdmissionNonceCache`] 记住见过的 nonce；同一 proof 第二次出现即拒绝。
//! 缓存有容量上限，满时拒绝新注册（fail-closed），不会无界增长。
//!
//! 这些设计吸收了 PR #159 / #171 中“nonce 防重放 + 周期清理”的思路，并额外加入
//! 设备签名绑定。

use std::collections::{HashMap, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, Verifier, VerifyingKey};
use hmac::{Hmac, Mac};
use parking_lot::Mutex;
use sha2::Sha256;
use tacit_core::{CoreError, CoreResult, PeerId};
use tacit_crypto::{DeviceIdentity, PeerPubkey};

type HmacSha256 = Hmac<Sha256>;

const DOMAIN: &[u8] = b"tacit-relay-admission-v2";
/// nonce 长度。
pub const NONCE_LEN: usize = 16;
/// 编码后的 proof 长度：pubkey 32 + ts 8 + nonce 16 + tag 32 + sig 64。
pub const PROOF_LEN: usize = 32 + 8 + NONCE_LEN + 32 + 64;

/// Admission proof。
#[derive(Clone, PartialEq, Eq)]
pub struct AdmissionProof {
    /// 设备 Ed25519 公钥。
    pub device_pubkey: [u8; 32],
    /// 生成时间（Unix 毫秒）。
    pub timestamp_ms: i64,
    /// 随机 nonce。
    pub nonce: [u8; NONCE_LEN],
    /// HMAC-SHA256(relay_secret, msg)。
    pub group_tag: [u8; 32],
    /// Ed25519(device_key, msg)。
    pub signature: [u8; 64],
}

impl std::fmt::Debug for AdmissionProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdmissionProof")
            .field("peer_id", &self.peer_id())
            .field("timestamp_ms", &self.timestamp_ms)
            .finish_non_exhaustive()
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn signed_message(pubkey: &[u8; 32], ts: i64, nonce: &[u8; NONCE_LEN]) -> Vec<u8> {
    let mut m = Vec::with_capacity(DOMAIN.len() + 32 + 8 + NONCE_LEN);
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(pubkey);
    m.extend_from_slice(&ts.to_be_bytes());
    m.extend_from_slice(nonce);
    m
}

fn group_mac(secret: &[u8], msg: &[u8]) -> CoreResult<HmacSha256> {
    if secret.is_empty() {
        return Err(CoreError::Config("relay 共享密钥不能为空".into()));
    }
    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|e| CoreError::Crypto(format!("HMAC 初始化失败: {e}")))?;
    mac.update(msg);
    Ok(mac)
}

impl AdmissionProof {
    /// 注册者的 PeerId（由公钥派生）。
    pub fn peer_id(&self) -> PeerId {
        PeerPubkey(self.device_pubkey).to_peer_id()
    }

    /// 固定长度编码。
    pub fn to_bytes(&self) -> [u8; PROOF_LEN] {
        let mut out = [0u8; PROOF_LEN];
        out[..32].copy_from_slice(&self.device_pubkey);
        out[32..40].copy_from_slice(&self.timestamp_ms.to_be_bytes());
        out[40..56].copy_from_slice(&self.nonce);
        out[56..88].copy_from_slice(&self.group_tag);
        out[88..].copy_from_slice(&self.signature);
        out
    }

    /// 解码（只检查长度，不做密码学校验）。
    pub fn from_bytes(b: &[u8]) -> CoreResult<Self> {
        if b.len() != PROOF_LEN {
            return Err(CoreError::Crypto(format!(
                "admission proof 长度非法: {}",
                b.len()
            )));
        }
        let mut p = Self {
            device_pubkey: [0; 32],
            timestamp_ms: 0,
            nonce: [0; NONCE_LEN],
            group_tag: [0; 32],
            signature: [0; 64],
        };
        p.device_pubkey.copy_from_slice(&b[..32]);
        let mut ts = [0u8; 8];
        ts.copy_from_slice(&b[32..40]);
        p.timestamp_ms = i64::from_be_bytes(ts);
        p.nonce.copy_from_slice(&b[40..56]);
        p.group_tag.copy_from_slice(&b[56..88]);
        p.signature.copy_from_slice(&b[88..]);
        Ok(p)
    }
}

/// 生成 admission proof。
pub fn generate_proof(identity: &DeviceIdentity, secret: &[u8]) -> CoreResult<AdmissionProof> {
    let device_pubkey = identity.public_key();
    let timestamp_ms = now_ms();
    let nonce: [u8; NONCE_LEN] = rand::random();
    let msg = signed_message(&device_pubkey, timestamp_ms, &nonce);
    let tag = group_mac(secret, &msg)?.finalize().into_bytes();
    let mut group_tag = [0u8; 32];
    group_tag.copy_from_slice(&tag);
    let signature = identity.signing_key().sign(&msg).to_bytes();
    Ok(AdmissionProof {
        device_pubkey,
        timestamp_ms,
        nonce,
        group_tag,
        signature,
    })
}

/// 只校验 proof 的时间窗口、群组 HMAC 与设备签名（不做重放检查）。
///
/// 返回注册者的 PeerId。
pub fn verify_proof(
    proof: &AdmissionProof,
    secret: &[u8],
    max_age_secs: u64,
) -> CoreResult<PeerId> {
    let window_ms = i64::try_from(max_age_secs.saturating_mul(1000)).unwrap_or(i64::MAX);
    let skew = now_ms().saturating_sub(proof.timestamp_ms);
    if skew.unsigned_abs() > window_ms.unsigned_abs() {
        return Err(CoreError::Crypto(
            "admission proof 已过期或时间戳超前".into(),
        ));
    }
    let msg = signed_message(&proof.device_pubkey, proof.timestamp_ms, &proof.nonce);
    // HMAC 校验（verify_slice 为常量时间比较）。
    group_mac(secret, &msg)?
        .verify_slice(&proof.group_tag)
        .map_err(|_| CoreError::Crypto("admission proof 群组标签无效".into()))?;
    let vk = VerifyingKey::from_bytes(&proof.device_pubkey)
        .map_err(|_| CoreError::Crypto("admission proof 公钥无效".into()))?;
    vk.verify(&msg, &Signature::from_bytes(&proof.signature))
        .map_err(|_| CoreError::Crypto("admission proof 设备签名无效".into()))?;
    Ok(proof.peer_id())
}

/// 服务端 nonce 去重缓存（有界、按时间过期）。
///
/// The cache lives in memory. To make a restart safe without persisting it, the
/// cache also enforces a **floor**: proofs whose timestamp is older than the moment
/// the cache was created are rejected. Every proof a client could have used before
/// the restart is therefore dead after it, and the replay window the restart would
/// otherwise reopen (up to the proof lifetime) is closed. A client whose clock lags
/// the relay's is refused until its clock passes the floor (at most the skew); it
/// simply retries with a fresh proof.
pub struct AdmissionNonceCache {
    inner: Mutex<NonceInner>,
    capacity: usize,
    ttl_ms: i64,
    floor_ms: Option<i64>,
}

struct NonceInner {
    seen: HashMap<[u8; NONCE_LEN], i64>,
    order: VecDeque<([u8; NONCE_LEN], i64)>,
}

impl AdmissionNonceCache {
    /// `ttl_secs` 应 ≥ 2 × proof 有效期（覆盖双向时钟误差窗口）。
    pub fn new(ttl_secs: u64, capacity: usize) -> Self {
        Self {
            inner: Mutex::new(NonceInner {
                seen: HashMap::new(),
                order: VecDeque::new(),
            }),
            capacity: capacity.max(1),
            ttl_ms: i64::try_from(ttl_secs.saturating_mul(1000)).unwrap_or(i64::MAX),
            floor_ms: Some(now_ms()),
        }
    }

    /// Like [`Self::new`] but without the start-time floor (only safe when the cache
    /// outlives every proof it could see, e.g. in tests).
    pub fn without_floor(ttl_secs: u64, capacity: usize) -> Self {
        Self {
            floor_ms: None,
            ..Self::new(ttl_secs, capacity)
        }
    }

    /// Proofs issued before this instant (ms since the Unix epoch) are rejected.
    pub fn floor_ms(&self) -> Option<i64> {
        self.floor_ms
    }

    /// 首次见到返回 Ok；重放、早于启动时刻（floor）或缓存已满返回错误。
    pub fn check_and_insert(&self, nonce: &[u8; NONCE_LEN], timestamp_ms: i64) -> CoreResult<()> {
        if let Some(floor) = self.floor_ms {
            if timestamp_ms < floor {
                return Err(CoreError::Crypto(
                    "admission proof 早于 relay 启动时刻（可能是重启前截获的重放）".into(),
                ));
            }
        }
        let now = now_ms();
        let mut g = self.inner.lock();
        Self::evict(&mut g, now, self.ttl_ms);
        if g.seen.contains_key(nonce) {
            return Err(CoreError::Crypto("admission proof 重放".into()));
        }
        if g.seen.len() >= self.capacity {
            return Err(CoreError::Transport("relay 繁忙：准入缓存已满".into()));
        }
        g.seen.insert(*nonce, now);
        g.order.push_back((*nonce, now));
        Ok(())
    }

    /// 清理过期条目（服务端定时调用；`check_and_insert` 也会顺带清理）。
    pub fn cleanup(&self) {
        let mut g = self.inner.lock();
        Self::evict(&mut g, now_ms(), self.ttl_ms);
    }

    /// 当前条目数。
    pub fn len(&self) -> usize {
        self.inner.lock().seen.len()
    }

    /// 是否为空。
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn evict(g: &mut NonceInner, now: i64, ttl: i64) {
        while let Some((n, t)) = g.order.front().copied() {
            if now.saturating_sub(t) <= ttl {
                break;
            }
            g.order.pop_front();
            g.seen.remove(&n);
        }
    }
}

/// 完整校验：时间窗口 + HMAC + 签名 + 防重放。
pub fn verify_proof_with_replay(
    proof: &AdmissionProof,
    secret: &[u8],
    max_age_secs: u64,
    cache: &AdmissionNonceCache,
) -> CoreResult<PeerId> {
    let peer = verify_proof(proof, secret, max_age_secs)?;
    cache.check_and_insert(&proof.nonce, proof.timestamp_ms)?;
    Ok(peer)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id() -> DeviceIdentity {
        DeviceIdentity::generate().unwrap()
    }

    #[test]
    fn generate_and_verify() {
        let d = id();
        let proof = generate_proof(&d, b"group_secret_key").unwrap();
        assert_eq!(
            verify_proof(&proof, b"group_secret_key", 60).unwrap(),
            d.peer_id()
        );
    }

    #[test]
    fn roundtrip_bytes() {
        let proof = generate_proof(&id(), b"s").unwrap();
        assert_eq!(
            AdmissionProof::from_bytes(&proof.to_bytes()).unwrap(),
            proof
        );
        assert!(AdmissionProof::from_bytes(&[0u8; 10]).is_err());
    }

    #[test]
    fn rejects_wrong_secret() {
        let proof = generate_proof(&id(), b"correct").unwrap();
        assert!(verify_proof(&proof, b"wrong", 60).is_err());
    }

    #[test]
    fn rejects_empty_secret() {
        assert!(generate_proof(&id(), b"").is_err());
    }

    #[test]
    fn rejects_expired_and_future() {
        let d = id();
        let mut p = generate_proof(&d, b"s").unwrap();
        p.timestamp_ms -= 120_000;
        assert!(verify_proof(&p, b"s", 60).is_err());
        let mut p = generate_proof(&d, b"s").unwrap();
        p.timestamp_ms += 120_000;
        assert!(verify_proof(&p, b"s", 60).is_err());
    }

    #[test]
    fn rejects_impersonation() {
        // 攻击者持有群组密钥，但想以另一台设备的公钥注册。
        let victim = id();
        let attacker = id();
        let mut p = generate_proof(&attacker, b"s").unwrap();
        p.device_pubkey = victim.public_key();
        // 重新计算 HMAC（攻击者知道 secret），但签名无法伪造。
        let msg = signed_message(&p.device_pubkey, p.timestamp_ms, &p.nonce);
        p.group_tag
            .copy_from_slice(&group_mac(b"s", &msg).unwrap().finalize().into_bytes());
        assert!(verify_proof(&p, b"s", 60).is_err());
    }

    #[test]
    fn rejects_tampered_nonce() {
        let mut p = generate_proof(&id(), b"s").unwrap();
        p.nonce[0] ^= 1;
        assert!(verify_proof(&p, b"s", 60).is_err());
    }

    #[test]
    fn replay_rejected_distinct_accepted() {
        let d = id();
        let cache = AdmissionNonceCache::new(120, 100);
        let p1 = generate_proof(&d, b"s").unwrap();
        let p2 = generate_proof(&d, b"s").unwrap();
        assert!(verify_proof_with_replay(&p1, b"s", 60, &cache).is_ok());
        assert!(verify_proof_with_replay(&p1, b"s", 60, &cache).is_err());
        assert!(verify_proof_with_replay(&p2, b"s", 60, &cache).is_ok());
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn cache_is_bounded() {
        let cache = AdmissionNonceCache::new(120, 2);
        let t = now_ms();
        cache.check_and_insert(&[1; 16], t).unwrap();
        cache.check_and_insert(&[2; 16], t).unwrap();
        assert!(cache.check_and_insert(&[3; 16], t).is_err());
    }

    #[test]
    fn cache_expires() {
        let cache = AdmissionNonceCache::new(0, 10);
        cache.check_and_insert(&[1; 16], now_ms()).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        cache.cleanup();
        assert!(cache.is_empty());
    }

    #[test]
    fn proofs_issued_before_restart_are_rejected() {
        let d = id();
        // Captured before the relay (re)started: valid signature, fresh nonce for the
        // new process, inside the 60 s window — but it predates the floor.
        let captured = generate_proof(&d, b"s").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let restarted = AdmissionNonceCache::new(120, 100);
        assert!(restarted.floor_ms().unwrap() > captured.timestamp_ms);
        let err = verify_proof_with_replay(&captured, b"s", 60, &restarted).unwrap_err();
        assert!(err.to_string().contains("启动"), "{err}");
        assert!(
            restarted.is_empty(),
            "a rejected proof must not consume cache space"
        );
        // A proof made after the restart is accepted, once.
        let fresh = generate_proof(&d, b"s").unwrap();
        assert!(verify_proof_with_replay(&fresh, b"s", 60, &restarted).is_ok());
        assert!(verify_proof_with_replay(&fresh, b"s", 60, &restarted).is_err());
        // Without the floor the captured proof would have been accepted.
        let no_floor = AdmissionNonceCache::without_floor(120, 100);
        assert!(verify_proof_with_replay(&captured, b"s", 60, &no_floor).is_ok());
    }
}
