//! 首次配对：面对面扫码绑定（pairing protocol v2）。
//!
//! # 协议
//!
//! 1. **发起方**（已有设备）生成随机 `group_id`（首台设备）或沿用已有 `group_id`，
//!    以及 16 字节一次性 `binding_salt`，把 [`PairingPayload`]
//!    （`group_id`、发起方 Ed25519 公钥、`binding_salt`、引导地址）编码为二维码。
//! 2. **响应方**（新设备）扫码。二维码是光学信道：响应方由此获得发起方公钥的
//!    可信副本，以及一个只有在场者才知道的 `binding_salt`。
//! 3. 响应方通过网络（QUIC）连接发起方，Noise_XX 握手后双方各自得到对方经过
//!    身份绑定证明的 Ed25519 公钥。响应方用 `binding_salt` 计算
//!    [`PairingSession::responder_proof`] 发给发起方。发起方用
//!    [`PairingSession::verify_responder_proof`] 校验——证明响应方确实扫过二维码，
//!    且证明覆盖了响应方公钥，中间人无法替换。
//! 4. 双方屏幕显示 **6 位** SAS 短码。SAS 由覆盖**双方公钥**的转录摘要派生，
//!    用户目视比对一致后点击确认（[`PairingSession::confirm`]）。即便二维码被他人
//!    偷拍（盐泄露），偷拍者替换任一方公钥都会导致两端 SAS 不一致。
//!
//! # 与 v1 的差异（0.2.0）
//!
//! - v1 的 SAS 只覆盖二维码内容（发起方公钥 + 盐），**不覆盖响应方公钥**，
//!   因而无法检测响应方公钥被替换；且只有 4 位（`mod 10000`，有取模偏差）。
//! - v2 的 SAS 覆盖双方公钥，取 6 位十进制，并用拒绝采样消除取模偏差。
//!
//! 所有比较均为常量时间。

use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tacit_core::{CoreError, CoreResult};

/// HMAC-SHA256 类型别名。
type HmacSha256 = Hmac<Sha256>;

/// Ed25519 公钥长度（字节）。
pub const ED25519_PUBKEY_LEN: usize = 32;

/// 绑定盐长度（字节）。
pub const BINDING_SALT_LEN: usize = 16;

/// 当前配对协议版本（写入二维码）。
pub const PAIRING_PROTOCOL_VERSION: u8 = 2;

/// SAS 位数。
pub const SAS_DIGITS: usize = 6;

/// SAS 取值上界（不含）：10^6，取值范围 `000000..=999999`。
pub const SAS_MODULUS: u32 = 1_000_000;

/// 二维码中 `group_id` 的最大长度（字节）。
pub const MAX_GROUP_ID_LEN: usize = 128;
/// 二维码中引导提示的最大条数。
pub const MAX_BOOTSTRAP_HINTS: usize = 8;
/// 单条引导提示的最大长度（字节）。
pub const MAX_BOOTSTRAP_HINT_LEN: usize = 256;

/// 配对 payload 最大有效期：5 分钟（300 秒）。
pub const MAX_PAIRING_AGE_SECS: i64 = 300;

const TRANSCRIPT_DOMAIN: &[u8] = b"tacit-pairing-transcript-v2";
const SAS_DOMAIN: &[u8] = b"tacit-pairing-sas-v2";
const PROOF_DOMAIN: &[u8] = b"tacit-pairing-proof-v2";

/// 二进制字段的 hex 编解码辅助模块（用于 JSON 序列化）。
mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    /// 将 `&[u8]` 序列化为 hex 字符串。
    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(bytes))
    }

    /// 从 hex 字符串反序列化为 `Vec<u8>`。
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        hex::decode(s).map_err(serde::de::Error::custom)
    }
}

fn default_pairing_version() -> u8 {
    PAIRING_PROTOCOL_VERSION
}

/// 配对载荷：编码进二维码的内容。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingPayload {
    /// 配对协议版本。
    #[serde(default = "default_pairing_version")]
    pub version: u8,
    /// 群组标识（同一用户的所有设备共享）。
    pub group_id: String,
    /// 发起方 Ed25519 公钥（32 字节）。
    #[serde(with = "hex_bytes")]
    pub initiator_pubkey: Vec<u8>,
    /// 一次性绑定盐（16 字节）。只经由光学信道传递，充当配对口令。
    #[serde(with = "hex_bytes")]
    pub binding_salt: Vec<u8>,
    /// 可选引导提示（例如发起方的 `ip:port`）。
    pub bootstrap_hints: Vec<String>,
    /// 发起方生成载荷的时刻（Unix 毫秒）。
    pub timestamp: i64,
}

impl PairingPayload {
    /// 构造新的配对载荷，校验字段长度。
    pub fn new(
        group_id: String,
        initiator_pubkey: Vec<u8>,
        binding_salt: Vec<u8>,
        bootstrap_hints: Vec<String>,
        timestamp: i64,
    ) -> CoreResult<Self> {
        let payload = Self {
            version: PAIRING_PROTOCOL_VERSION,
            group_id,
            initiator_pubkey,
            binding_salt,
            bootstrap_hints,
            timestamp,
        };
        payload.check_fields()?;
        Ok(payload)
    }

    fn check_fields(&self) -> CoreResult<()> {
        if self.version != PAIRING_PROTOCOL_VERSION {
            return Err(CoreError::Crypto(format!(
                "不支持的配对协议版本 {}（本端为 {PAIRING_PROTOCOL_VERSION}）",
                self.version
            )));
        }
        if self.initiator_pubkey.len() != ED25519_PUBKEY_LEN {
            return Err(CoreError::Crypto(format!(
                "initiator_pubkey 长度必须为 {ED25519_PUBKEY_LEN} 字节，实际 {}",
                self.initiator_pubkey.len()
            )));
        }
        if self.binding_salt.len() != BINDING_SALT_LEN {
            return Err(CoreError::Crypto(format!(
                "binding_salt 长度必须为 {BINDING_SALT_LEN} 字节，实际 {}",
                self.binding_salt.len()
            )));
        }
        if self.group_id.is_empty() || self.group_id.len() > MAX_GROUP_ID_LEN {
            return Err(CoreError::Crypto(format!(
                "group_id 长度必须在 1..={MAX_GROUP_ID_LEN} 字节之间"
            )));
        }
        if self.bootstrap_hints.len() > MAX_BOOTSTRAP_HINTS
            || self
                .bootstrap_hints
                .iter()
                .any(|h| h.len() > MAX_BOOTSTRAP_HINT_LEN)
        {
            return Err(CoreError::Crypto("bootstrap_hints 数量或长度超限".into()));
        }
        Ok(())
    }

    /// 序列化为 JSON 字符串，供二维码编码。
    pub fn to_qr_json(&self) -> CoreResult<String> {
        serde_json::to_string(self)
            .map_err(|e| CoreError::Crypto(format!("PairingPayload 序列化失败: {e}")))
    }

    /// 从 JSON 字符串反序列化（扫码得到的内容）。
    ///
    /// 二维码内容来自外部输入：除 JSON 解析外校验全部字段长度，拒绝畸形载荷。
    pub fn from_qr_json(json: &str) -> CoreResult<Self> {
        // 二维码容量本身有限；超过 4 KiB 的输入一定不是合法载荷。
        if json.len() > 4096 {
            return Err(CoreError::Crypto("配对二维码内容过长".into()));
        }
        let payload: Self = serde_json::from_str(json)
            .map_err(|e| CoreError::Crypto(format!("PairingPayload 反序列化失败: {e}")))?;
        payload.check_fields()?;
        Ok(payload)
    }
}

/// 计算二维码绑定摘要：`HMAC-SHA256(key = binding_salt, group_id || initiator_pubkey)`。
///
/// 用于检测二维码字段被篡改；**不**覆盖响应方公钥，因此不能单独用作 SAS。
pub fn compute_binding_digest(
    group_id: &str,
    initiator_pubkey: &[u8],
    binding_salt: &[u8],
) -> [u8; 32] {
    let mut mac = new_hmac(binding_salt);
    mac.update(group_id.as_bytes());
    mac.update(initiator_pubkey);
    mac.finalize().into_bytes().into()
}

/// 计算覆盖双方公钥的配对转录摘要。
///
/// 每个变长字段都带 4 字节长度前缀，避免拼接歧义。
pub fn compute_pairing_transcript(
    group_id: &str,
    initiator_pubkey: &[u8],
    responder_pubkey: &[u8],
    binding_salt: &[u8],
) -> [u8; 32] {
    let mut mac = new_hmac(binding_salt);
    mac.update(TRANSCRIPT_DOMAIN);
    for field in [group_id.as_bytes(), initiator_pubkey, responder_pubkey] {
        mac.update(&(field.len() as u32).to_be_bytes());
        mac.update(field);
    }
    mac.finalize().into_bytes().into()
}

fn new_hmac(key: &[u8]) -> HmacSha256 {
    // HMAC 对任意长度的密钥都有定义（长密钥会被哈希、短密钥会被填充），
    // `new_from_slice` 对 HMAC 永不失败；这里通过 `<Mac>::new` 的 KeyInit 路径构造，
    // 避免在库代码里出现 expect。
    match <HmacSha256 as Mac>::new_from_slice(key) {
        Ok(m) => m,
        Err(_) => <HmacSha256 as Mac>::new(&Default::default()),
    }
}

/// 从转录摘要派生 6 位 SAS 短码（`0..=999_999`），无取模偏差。
///
/// 采用拒绝采样：把 `SHA-256(SAS_DOMAIN || transcript || counter)` 切成 8 个
/// 大端 `u32`，接受第一个小于 `floor(2^32 / 10^6) * 10^6` 的值再取模。
/// 单块被拒概率约 2.25e-4，整块全拒约 1e-29；即便如此也会递增 counter 继续，
/// 因此结果对任意输入都是确定且均匀的。
pub fn derive_sas_code(transcript: &[u8; 32]) -> u32 {
    const LIMIT: u32 = (u32::MAX / SAS_MODULUS) * SAS_MODULUS;
    let mut counter: u32 = 0;
    loop {
        let mut hasher = Sha256::new();
        hasher.update(SAS_DOMAIN);
        hasher.update(transcript);
        hasher.update(counter.to_be_bytes());
        let block = hasher.finalize();
        let (words, _) = block.as_slice().as_chunks::<4>();
        for word in words {
            let v = u32::from_be_bytes(*word);
            if v < LIMIT {
                return v % SAS_MODULUS;
            }
        }
        counter = counter.wrapping_add(1);
    }
}

/// 将 SAS 短码格式化为 6 位零填充字符串（如 `004217`）。
pub fn format_sas_code(sas: u32) -> String {
    format!("{sas:06}")
}

/// 常量时间比对两端 SAS 短码。
pub fn confirm_sas_code(local: u32, remote: u32) -> CoreResult<()> {
    if local.ct_eq(&remote).into() {
        Ok(())
    } else {
        // 不在错误信息里回显本地 SAS：错误可能被记录到日志或展示给对端。
        Err(CoreError::Crypto("SAS 短码不匹配".into()))
    }
}

/// 配对角色。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingRole {
    /// 发起方：生成二维码（已在群组中的设备）。
    Initiator,
    /// 响应方：扫码（新加入的设备）。
    Responder,
}

/// 配对会话状态机。
///
/// 发起方：[`initiator`](Self::initiator) → [`qr_json`](Self::qr_json) →
/// 收到响应方公钥与证明后 [`verify_responder_proof`](Self::verify_responder_proof) →
/// 显示 [`sas_display`](Self::sas_display) → 用户确认 [`confirm`](Self::confirm)。
///
/// 响应方：[`responder_from_qr`](Self::responder_from_qr) →
/// 发送 [`responder_proof`](Self::responder_proof) → 显示 SAS → [`confirm`](Self::confirm)。
pub struct PairingSession {
    role: PairingRole,
    group_id: String,
    initiator_pubkey: Vec<u8>,
    responder_pubkey: Option<[u8; ED25519_PUBKEY_LEN]>,
    binding_salt: zeroize::Zeroizing<Vec<u8>>,
    binding_digest: [u8; 32],
    created_at_ms: i64,
    confirmed: bool,
    bootstrap_hints: Vec<String>,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

impl PairingSession {
    /// 发起方创建配对会话（生成新的一次性绑定盐）。
    pub fn initiator(
        group_id: String,
        initiator_pubkey: Vec<u8>,
        bootstrap_hints: Vec<String>,
    ) -> CoreResult<Self> {
        let salt = generate_binding_salt();
        let created_at_ms = now_ms();
        // 借用 PairingPayload 做字段校验
        PairingPayload::new(
            group_id.clone(),
            initiator_pubkey.clone(),
            salt.to_vec(),
            bootstrap_hints.clone(),
            created_at_ms,
        )?;
        let digest = compute_binding_digest(&group_id, &initiator_pubkey, &salt);
        Ok(Self {
            role: PairingRole::Initiator,
            group_id,
            initiator_pubkey,
            responder_pubkey: None,
            binding_salt: zeroize::Zeroizing::new(salt.to_vec()),
            binding_digest: digest,
            created_at_ms,
            confirmed: false,
            bootstrap_hints,
        })
    }

    /// 响应方从二维码 JSON 创建配对会话。
    ///
    /// `responder_pubkey` 为本机（响应方）的 Ed25519 公钥。
    pub fn responder_from_qr(qr_json: &str, responder_pubkey: &[u8]) -> CoreResult<Self> {
        let payload = PairingPayload::from_qr_json(qr_json)?;
        if !validate_payload_structure(&payload) {
            return Err(CoreError::Crypto(
                "配对 payload 校验失败：已过期或字段不合法".into(),
            ));
        }
        let responder_pubkey = to_pubkey(responder_pubkey)?;
        if responder_pubkey.as_slice() == payload.initiator_pubkey.as_slice() {
            return Err(CoreError::Crypto("不能与自身配对".into()));
        }
        let digest = compute_binding_digest(
            &payload.group_id,
            &payload.initiator_pubkey,
            &payload.binding_salt,
        );
        Ok(Self {
            role: PairingRole::Responder,
            group_id: payload.group_id,
            initiator_pubkey: payload.initiator_pubkey,
            responder_pubkey: Some(responder_pubkey),
            binding_salt: zeroize::Zeroizing::new(payload.binding_salt),
            binding_digest: digest,
            created_at_ms: payload.timestamp,
            confirmed: false,
            bootstrap_hints: payload.bootstrap_hints,
        })
    }

    /// 获取配对载荷（发起方编码二维码用）。
    pub fn payload(&self) -> CoreResult<PairingPayload> {
        PairingPayload::new(
            self.group_id.clone(),
            self.initiator_pubkey.clone(),
            self.binding_salt.to_vec(),
            self.bootstrap_hints.clone(),
            self.created_at_ms,
        )
    }

    /// 编码为二维码 JSON（发起方使用）。
    pub fn qr_json(&self) -> CoreResult<String> {
        self.payload()?.to_qr_json()
    }

    /// 会话是否已超过 [`MAX_PAIRING_AGE_SECS`]。
    pub fn is_expired(&self) -> bool {
        now_ms().saturating_sub(self.created_at_ms).saturating_abs() / 1000 > MAX_PAIRING_AGE_SECS
    }

    /// 响应方生成配对证明：`HMAC(binding_salt, PROOF_DOMAIN || transcript)`。
    ///
    /// 证明响应方看到过二维码（知道盐），并把响应方公钥绑定进证明。
    pub fn responder_proof(&self) -> CoreResult<[u8; 32]> {
        let transcript = self.transcript()?;
        let mut mac = new_hmac(&self.binding_salt);
        mac.update(PROOF_DOMAIN);
        mac.update(&transcript);
        Ok(mac.finalize().into_bytes().into())
    }

    /// 发起方记录经 Noise 握手认证的响应方公钥，并常量时间校验其配对证明。
    ///
    /// 只有证明有效时才记录公钥；失败时会话保持未绑定状态，可继续等待合法响应方。
    pub fn verify_responder_proof(
        &mut self,
        responder_pubkey: &[u8],
        proof: &[u8],
    ) -> CoreResult<()> {
        if self.role != PairingRole::Initiator {
            return Err(CoreError::Crypto("只有发起方需要校验响应方证明".into()));
        }
        if self.is_expired() {
            return Err(CoreError::Crypto("配对会话已过期".into()));
        }
        let key = to_pubkey(responder_pubkey)?;
        if key.as_slice() == self.initiator_pubkey.as_slice() {
            return Err(CoreError::Crypto("不能与自身配对".into()));
        }
        let previous = self.responder_pubkey.replace(key);
        let expected = self.responder_proof()?;
        if proof.len() == expected.len() && bool::from(expected.ct_eq(proof)) {
            Ok(())
        } else {
            self.responder_pubkey = previous;
            Err(CoreError::Crypto("配对证明无效".into()))
        }
    }

    fn transcript(&self) -> CoreResult<[u8; 32]> {
        let responder = self
            .responder_pubkey
            .ok_or_else(|| CoreError::Crypto("尚未获得响应方公钥".into()))?;
        Ok(compute_pairing_transcript(
            &self.group_id,
            &self.initiator_pubkey,
            &responder,
            &self.binding_salt,
        ))
    }

    /// 6 位 SAS 短码。需要双方公钥都已确定。
    pub fn sas_code(&self) -> CoreResult<u32> {
        Ok(derive_sas_code(&self.transcript()?))
    }

    /// 格式化的 6 位 SAS 字符串（如 `"004217"`）。
    pub fn sas_display(&self) -> CoreResult<String> {
        Ok(format_sas_code(self.sas_code()?))
    }

    /// 二维码绑定摘要。
    pub fn binding_digest(&self) -> &[u8; 32] {
        &self.binding_digest
    }

    /// 配对角色。
    pub fn role(&self) -> PairingRole {
        self.role
    }

    /// group_id。
    pub fn group_id(&self) -> &str {
        &self.group_id
    }

    /// 发起方公钥。
    pub fn initiator_pubkey(&self) -> &[u8] {
        &self.initiator_pubkey
    }

    /// 响应方公钥（发起方在证明校验通过后才有）。
    pub fn responder_pubkey(&self) -> Option<&[u8; ED25519_PUBKEY_LEN]> {
        self.responder_pubkey.as_ref()
    }

    /// 引导提示。
    pub fn bootstrap_hints(&self) -> &[String] {
        &self.bootstrap_hints
    }

    /// 用户确认两端 SAS 一致：比对本地 SAS 与用户输入/对端显示的 SAS。
    ///
    /// 重复调用已确认的会话返回 `Ok(())`（幂等）。
    pub fn confirm(&mut self, remote_sas: u32) -> CoreResult<()> {
        if self.confirmed {
            return Ok(());
        }
        confirm_sas_code(self.sas_code()?, remote_sas)?;
        self.confirmed = true;
        Ok(())
    }

    /// 是否已确认。
    pub fn is_confirmed(&self) -> bool {
        self.confirmed
    }
}

fn to_pubkey(bytes: &[u8]) -> CoreResult<[u8; ED25519_PUBKEY_LEN]> {
    bytes.try_into().map_err(|_| {
        CoreError::Crypto(format!(
            "公钥长度必须为 {ED25519_PUBKEY_LEN} 字节，实际 {}",
            bytes.len()
        ))
    })
}

/// 验证 payload 结构合法性：字段长度、版本、group_id、时效（±5 分钟）。
pub fn validate_payload_structure(payload: &PairingPayload) -> bool {
    if payload.check_fields().is_err() {
        return false;
    }
    let age_secs = match now_ms()
        .checked_sub(payload.timestamp)
        .and_then(|diff| diff.checked_abs())
    {
        Some(diff) => diff / 1000,
        None => return false,
    };
    age_secs <= MAX_PAIRING_AGE_SECS
}

/// 用 `OsRng` 生成 16 字节绑定盐。
pub fn generate_binding_salt() -> [u8; BINDING_SALT_LEN] {
    let mut salt = [0u8; BINDING_SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    salt
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> Vec<u8> {
        vec![b; 32]
    }

    fn test_payload() -> PairingPayload {
        PairingPayload::new(
            "group-123".to_string(),
            key(1),
            vec![0xA0; BINDING_SALT_LEN],
            vec!["127.0.0.1:4433".to_string()],
            now_ms(),
        )
        .unwrap()
    }

    fn paired_sessions() -> (PairingSession, PairingSession) {
        let mut init = PairingSession::initiator("g".into(), key(1), vec![]).unwrap();
        let qr = init.qr_json().unwrap();
        let resp = PairingSession::responder_from_qr(&qr, &key(2)).unwrap();
        let proof = resp.responder_proof().unwrap();
        init.verify_responder_proof(&key(2), &proof).unwrap();
        (init, resp)
    }

    #[test]
    fn qr_json_roundtrip_and_hex_fields() {
        let payload = test_payload();
        let json = payload.to_qr_json().unwrap();
        assert!(json.contains(&hex::encode(&payload.initiator_pubkey)));
        assert!(json.contains(&hex::encode(&payload.binding_salt)));
        assert_eq!(PairingPayload::from_qr_json(&json).unwrap(), payload);
    }

    #[test]
    fn from_qr_json_rejects_malformed() {
        assert!(PairingPayload::from_qr_json(r#"{"group_id":"x"}"#).is_err());
        assert!(PairingPayload::from_qr_json("not json").is_err());
        let short_key = r#"{"group_id":"g","initiator_pubkey":"0102","binding_salt":"0102030405060708090a0b0c0d0e0f10","bootstrap_hints":[],"timestamp":0}"#;
        assert!(PairingPayload::from_qr_json(short_key).is_err());
        let mut p = test_payload();
        p.version = 1;
        assert!(PairingPayload::from_qr_json(&p.to_qr_json().unwrap()).is_err());
        let mut p = test_payload();
        p.bootstrap_hints = vec!["x".repeat(MAX_BOOTSTRAP_HINT_LEN + 1)];
        assert!(PairingPayload::from_qr_json(&p.to_qr_json().unwrap()).is_err());
        assert!(PairingPayload::from_qr_json(&"x".repeat(5000)).is_err());
    }

    #[test]
    fn binding_digest_deterministic_and_input_sensitive() {
        let salt = [0x42u8; BINDING_SALT_LEN];
        let base = compute_binding_digest("g", &key(1), &salt);
        assert_eq!(base, compute_binding_digest("g", &key(1), &salt));
        assert_ne!(base, compute_binding_digest("h", &key(1), &salt));
        assert_ne!(base, compute_binding_digest("g", &key(2), &salt));
        assert_ne!(base, compute_binding_digest("g", &key(1), &[0x43; 16]));
    }

    #[test]
    fn transcript_binds_both_keys_without_ambiguity() {
        let salt = [7u8; 16];
        let t = compute_pairing_transcript("g", &key(1), &key(2), &salt);
        assert_ne!(t, compute_pairing_transcript("g", &key(1), &key(3), &salt));
        assert_ne!(t, compute_pairing_transcript("g", &key(2), &key(1), &salt));
        // 长度前缀：移动字段边界必须得到不同摘要
        assert_ne!(
            compute_pairing_transcript("ab", b"c", b"d", &salt),
            compute_pairing_transcript("a", b"bc", b"d", &salt)
        );
    }

    #[test]
    fn sas_is_six_digits_and_deterministic() {
        for i in 0..2000u32 {
            let mut t = [0u8; 32];
            t[..4].copy_from_slice(&i.to_be_bytes());
            let sas = derive_sas_code(&t);
            assert!(sas < SAS_MODULUS);
            assert_eq!(sas, derive_sas_code(&t));
            assert_eq!(format_sas_code(sas).len(), SAS_DIGITS);
        }
        assert_eq!(format_sas_code(42), "000042");
        assert_eq!(format_sas_code(999_999), "999999");
    }

    #[test]
    fn sas_distribution_is_roughly_uniform() {
        // 10 个桶（首位数字），2 万个样本：每桶期望 2000，允许 ±15%。
        let mut buckets = [0u32; 10];
        for i in 0..20_000u32 {
            let mut t = [0u8; 32];
            t[..4].copy_from_slice(&i.to_le_bytes());
            buckets[(derive_sas_code(&t) / 100_000) as usize] += 1;
        }
        for b in buckets {
            assert!((1700..=2300).contains(&b), "bucket={b} buckets={buckets:?}");
        }
    }

    #[test]
    fn confirm_sas_code_is_exact() {
        assert!(confirm_sas_code(123_456, 123_456).is_ok());
        assert!(confirm_sas_code(123_456, 123_457).is_err());
        assert!(confirm_sas_code(0, 999_999).is_err());
    }

    #[test]
    fn validate_payload_structure_rejects_tampered_and_expired() {
        assert!(validate_payload_structure(&test_payload()));
        let mut p = test_payload();
        p.initiator_pubkey.pop();
        assert!(!validate_payload_structure(&p));
        let mut p = test_payload();
        p.binding_salt.push(0);
        assert!(!validate_payload_structure(&p));
        let mut p = test_payload();
        p.group_id.clear();
        assert!(!validate_payload_structure(&p));
        let mut p = test_payload();
        p.timestamp -= 600_000;
        assert!(!validate_payload_structure(&p));
    }

    #[test]
    fn generate_binding_salt_produces_distinct_values() {
        assert_ne!(generate_binding_salt(), generate_binding_salt());
    }

    #[test]
    fn full_flow_both_sides_agree_on_sas() {
        let (mut init, mut resp) = paired_sessions();
        assert_eq!(init.role(), PairingRole::Initiator);
        assert_eq!(resp.role(), PairingRole::Responder);
        let sas = init.sas_code().unwrap();
        assert_eq!(sas, resp.sas_code().unwrap());
        assert_eq!(init.sas_display().unwrap().len(), 6);
        assert_eq!(init.binding_digest(), resp.binding_digest());
        init.confirm(resp.sas_code().unwrap()).unwrap();
        resp.confirm(sas).unwrap();
        assert!(init.is_confirmed() && resp.is_confirmed());
        // 幂等
        resp.confirm(sas).unwrap();
        assert_eq!(init.responder_pubkey(), Some(&[2u8; 32]));
    }

    #[test]
    fn initiator_has_no_sas_before_responder_is_bound() {
        let init = PairingSession::initiator("g".into(), key(1), vec![]).unwrap();
        assert!(init.sas_code().is_err());
    }

    #[test]
    fn substituted_responder_key_is_detected() {
        let mut init = PairingSession::initiator("g".into(), key(1), vec![]).unwrap();
        let qr = init.qr_json().unwrap();
        let resp = PairingSession::responder_from_qr(&qr, &key(2)).unwrap();
        let proof = resp.responder_proof().unwrap();
        // 中间人把响应方公钥换成自己的：证明不再匹配
        assert!(init.verify_responder_proof(&key(9), &proof).is_err());
        assert!(init.responder_pubkey().is_none());
        // 伪造证明
        assert!(init.verify_responder_proof(&key(2), &[0u8; 32]).is_err());
        assert!(init.verify_responder_proof(&key(2), &proof[..31]).is_err());
        // 合法的仍然可以通过
        init.verify_responder_proof(&key(2), &proof).unwrap();
    }

    #[test]
    fn attacker_without_salt_cannot_forge_proof_and_sas_differs() {
        // 攻击者偷到了发起方公钥和 group_id，但没扫到二维码（不知道盐）。
        let init = PairingSession::initiator("g".into(), key(1), vec![]).unwrap();
        let forged_qr = PairingPayload::new("g".into(), key(1), vec![0u8; 16], vec![], now_ms())
            .unwrap()
            .to_qr_json()
            .unwrap();
        let attacker = PairingSession::responder_from_qr(&forged_qr, &key(5)).unwrap();
        let mut init = init;
        assert!(init
            .verify_responder_proof(&key(5), &attacker.responder_proof().unwrap())
            .is_err());
    }

    #[test]
    fn mismatched_sas_confirmation_fails() {
        let (_init, mut resp) = paired_sessions();
        let wrong = (resp.sas_code().unwrap() + 1) % SAS_MODULUS;
        assert!(resp.confirm(wrong).is_err());
        assert!(!resp.is_confirmed());
    }

    #[test]
    fn responder_rejects_expired_or_self_pairing() {
        let mut p = test_payload();
        p.timestamp -= (MAX_PAIRING_AGE_SECS + 60) * 1000;
        assert!(PairingSession::responder_from_qr(&p.to_qr_json().unwrap(), &key(2)).is_err());
        let p = test_payload();
        assert!(PairingSession::responder_from_qr(&p.to_qr_json().unwrap(), &key(1)).is_err());
    }
}
