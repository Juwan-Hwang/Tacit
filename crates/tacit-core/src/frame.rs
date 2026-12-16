//! 协议帧二进制编解码。
//!
//! v1.0 规范第 13 节定义三种帧格式：
//! - Discovery Frame：发现层广播
//! - Control Frame：控制消息（TLV payload）
//! - Data Frame：数据传输（含批次签名）
//!
//! 所有帧以 magic(2) 开头，标识为 Tacit 协议帧。

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::ids::{DocId, PeerId, SessionId};
use crate::model::{AnchorCapabilities, DataFrame, DataFrameKind};

/// 协议 magic number: "TC"。
pub const MAGIC: [u8; 2] = [0x54, 0x43];

/// Wire-format identifier carried in every frame header. Decoders accept only
/// this value; there is no negotiation and no other format.
pub const PROTOCOL_VERSION: u8 = 1;

/// Bounds-checked big-endian reader used by every frame decoder.
///
/// All decoders in this module parse untrusted network input; they must never
/// index out of bounds or panic. Every read goes through this cursor, which
/// returns [`FrameError::TooShort`] instead of panicking.
struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], FrameError> {
        let end = self.pos.checked_add(n).ok_or(FrameError::TooShort)?;
        let slice = self.data.get(self.pos..end).ok_or(FrameError::TooShort)?;
        self.pos = end;
        Ok(slice)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], FrameError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, FrameError> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16, FrameError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, FrameError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, FrameError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// Reads magic + version and rejects anything that is not the current protocol.
    fn header(&mut self) -> Result<u8, FrameError> {
        if self.array::<2>()? != MAGIC {
            return Err(FrameError::BadMagic);
        }
        let version = self.u8()?;
        if version != PROTOCOL_VERSION {
            return Err(FrameError::VersionMismatch(version));
        }
        Ok(version)
    }

    /// Strict framing: trailing garbage after a complete frame is an error.
    fn finish(&self) -> Result<(), FrameError> {
        if self.pos == self.data.len() {
            Ok(())
        } else {
            Err(FrameError::TrailingBytes(self.data.len() - self.pos))
        }
    }
}

// ===== Discovery Frame =====

/// Discovery Frame（规范 13.1）。
///
/// ```text
/// magic(2) | version(1) | group_id(4) | device_id(8) | capability_bits(2) | checksum(2)
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryFrame {
    /// Wire-format identifier (must equal `PROTOCOL_VERSION`).
    pub version: u8,
    /// group_id 的 4 字节标识。
    pub group_id: [u8; 4],
    /// device_id 的 8 字节标识。
    pub device_id: [u8; 8],
    /// 能力位（can_anchor | can_relay | persistent 各 1 bit）。
    pub capability_bits: [u8; 2],
    /// 校验和（group_id + device_id + capability_bits 的 CRC16）。
    pub checksum: u16,
}

impl DiscoveryFrame {
    /// 从 PresenceHint 构造 DiscoveryFrame。
    pub fn from_presence(group_id: &str, device_id: &str, caps: AnchorCapabilities) -> Self {
        let group_bytes = group_id_to_bytes(group_id);
        let device_bytes = device_id_to_bytes(device_id);
        let cap_bits = caps_to_bits(caps);
        let checksum = crc16(&group_bytes, &device_bytes, &cap_bits);
        Self {
            version: PROTOCOL_VERSION,
            group_id: group_bytes,
            device_id: device_bytes,
            capability_bits: cap_bits,
            checksum,
        }
    }

    /// 编码为字节流。
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(19);
        buf.extend_from_slice(&MAGIC);
        buf.push(self.version);
        buf.extend_from_slice(&self.group_id);
        buf.extend_from_slice(&self.device_id);
        buf.extend_from_slice(&self.capability_bits);
        buf.extend_from_slice(&self.checksum.to_be_bytes());
        buf
    }

    /// 从字节流解码（严格：版本必须匹配，不允许尾随字节）。
    pub fn decode(data: &[u8]) -> Result<Self, FrameError> {
        let mut c = Cursor::new(data);
        let version = c.header()?;
        let group_id: [u8; 4] = c.array()?;
        let device_id: [u8; 8] = c.array()?;
        let capability_bits: [u8; 2] = c.array()?;
        let checksum = c.u16()?;
        c.finish()?;

        // 校验 checksum
        let expected = crc16(&group_id, &device_id, &capability_bits);
        if expected != checksum {
            return Err(FrameError::ChecksumMismatch);
        }
        Ok(Self {
            version,
            group_id,
            device_id,
            capability_bits,
            checksum,
        })
    }

    /// 解析能力位。
    pub fn capabilities(&self) -> AnchorCapabilities {
        bits_to_caps(&self.capability_bits)
    }
}

// ===== Control Frame =====

/// Control Frame 控制类型（规范 13.2 TLV 类型）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum ControlType {
    /// Capabilities announcement (sent on connect).
    Capabilities = 1,
    /// Latest checkpoint the sender has.
    KnownCheckpoint = 2,
    /// Per-document acknowledgements.
    AckSummary = 3,
    /// Request for missing data.
    NeedRanges = 4,
    /// Address hints.
    TransportHints = 5,
    /// Relay hints.
    RelayHints = 6,
    /// Introduce one device to another.
    Introduce = 7,
    /// Local revoke intent.
    Revoke = 8,
    /// Identity key rotation notice.
    KeyRotate = 9,
    /// Why a sync was requested.
    SyncIntent = 10,
    /// Per-document version-vector digest (delta-on-reconnect / anti-entropy).
    SyncDigest = 11,
    /// Compact per-document digest hashes (periodic anti-entropy probe).
    DigestHashes = 12,
    /// Signed device revocation record (gossiped to every trusted device).
    SignedRevocation = 13,
    /// Group key update (rotated after a revocation, sent only to trusted devices).
    GroupKey = 14,
}

impl ControlType {
    /// Parses the wire value; `None` if it is unknown.
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Capabilities),
            2 => Some(Self::KnownCheckpoint),
            3 => Some(Self::AckSummary),
            4 => Some(Self::NeedRanges),
            5 => Some(Self::TransportHints),
            6 => Some(Self::RelayHints),
            7 => Some(Self::Introduce),
            8 => Some(Self::Revoke),
            9 => Some(Self::KeyRotate),
            10 => Some(Self::SyncIntent),
            11 => Some(Self::SyncDigest),
            12 => Some(Self::DigestHashes),
            13 => Some(Self::SignedRevocation),
            14 => Some(Self::GroupKey),
            _ => None,
        }
    }
}

/// Control Frame（规范 13.2）。
///
/// ```text
/// magic(2) | version(1) | ctrl_type(1) | session_id(8) | payload_len(2) | payload(n)
/// ```
///
/// 帧本身不带 MAC：完整性由 QUIC/TLS 1.3 会话或 relay E2E 的 AEAD 保证。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlFrame {
    /// Wire-format identifier (must equal `PROTOCOL_VERSION`).
    pub version: u8,
    /// Control message type.
    pub ctrl_type: ControlType,
    /// Sender session identifier.
    pub session_id: u64,
    /// TLV 编码的 payload。
    pub payload: Vec<u8>,
}

impl ControlFrame {
    /// 创建 ControlFrame。
    pub fn new(ctrl_type: ControlType, session_id: u64, payload: Vec<u8>) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            ctrl_type,
            session_id,
            payload,
        }
    }

    /// 编码为字节流。
    ///
    /// payload 长度字段为 u16；超过 65535 字节返回 [`FrameError::FrameTooLarge`]，
    /// 绝不静默截断。
    pub fn encode(&self) -> Result<Vec<u8>, FrameError> {
        let payload_len = u16::try_from(self.payload.len())
            .map_err(|_| FrameError::FrameTooLarge(self.payload.len()))?;
        let mut buf = Vec::with_capacity(14 + self.payload.len());
        buf.extend_from_slice(&MAGIC);
        buf.push(self.version);
        buf.push(self.ctrl_type as u8);
        buf.extend_from_slice(&self.session_id.to_be_bytes());
        buf.extend_from_slice(&payload_len.to_be_bytes());
        buf.extend_from_slice(&self.payload);
        Ok(buf)
    }

    /// 从字节流解码（严格：版本必须匹配，不允许尾随字节）。
    pub fn decode(data: &[u8]) -> Result<Self, FrameError> {
        let mut c = Cursor::new(data);
        let version = c.header()?;
        let raw_type = c.u8()?;
        let ctrl_type =
            ControlType::from_u8(raw_type).ok_or(FrameError::UnknownControlType(raw_type))?;
        let session_id = c.u64()?;
        let payload_len = usize::from(c.u16()?);
        let payload = c.take(payload_len)?.to_vec();
        c.finish()?;
        Ok(Self {
            version,
            ctrl_type,
            session_id,
            payload,
        })
    }
}

// ===== Data Frame =====

/// 批次标志（规范 13.4，flags 低 2 bits）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum BatchFlag {
    /// 单帧（非批次）。
    Single = 0b00,
    /// 批次开始。
    BatchStart = 0b01,
    /// 批次中间。
    BatchMiddle = 0b10,
    /// 批次结束。
    BatchEnd = 0b11,
}

impl BatchFlag {
    /// Extracts the batch flag from the low two bits of `flags`.
    pub fn from_flags(flags: u8) -> Self {
        match flags & 0b11 {
            0b00 => Self::Single,
            0b01 => Self::BatchStart,
            0b10 => Self::BatchMiddle,
            _ => Self::BatchEnd,
        }
    }

    /// Wire value of the flag.
    pub fn as_u8(&self) -> u8 {
        *self as u8
    }
}

/// Data Frame（规范 13.3）。
///
/// 格式（变长 ID）：
/// ```text
/// magic(2) | version(1) | flags(1)
/// | doc_id_len(1) | doc_id(n) | actor_id_len(1) | actor_id(m)
/// | seq(4) | kind(1) | payload_len(4) | payload(n)
/// | ref(8) | sig_len(2) | sig(batch)
/// ```
///
/// `doc_id` / `actor_id` 以原始 UTF-8 字节（变长）传输，接收方可无损还原
/// DocId/PeerId 字符串。
///
/// 帧本身不带 MAC：完整性由 QUIC/TLS 1.3 会话或 relay E2E 的 AEAD 保证。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataFrameWire {
    /// Wire-format identifier (must equal `PROTOCOL_VERSION`).
    pub version: u8,
    /// flags：低 2 位为 BatchFlag，高 6 位保留。
    pub flags: u8,
    /// doc_id 原始字节（变长）。
    pub doc_id: Vec<u8>,
    /// actor_id（发送方 peer）原始字节（变长）。
    pub actor_id: Vec<u8>,
    /// 序号。
    pub seq: u32,
    /// 帧类型。
    pub kind: DataFrameKind,
    /// 负载。
    pub payload: Bytes,
    /// 引用（如关联的 checkpoint_id 或前置帧 hash）。
    pub ref_id: [u8; 8],
    /// 批次完整性标签（可变长度，由 sig_len 字段指示）。
    pub sig: Vec<u8>,
}

/// 单个变长字段的最大字节数（防止恶意对端发送超长 ID 耗尽内存）。
pub const MAX_ID_LEN: usize = 255;

impl DataFrameWire {
    /// 创建 DataFrameWire（sig 初始为空，由批次完整性标签填充）。
    ///
    /// 返回 `FrameError::FrameTooLarge` 若 `doc_id` 或 `actor_id` 超过 `MAX_ID_LEN`（255）字节。
    pub fn new(
        doc_id: &DocId,
        actor_id: &PeerId,
        seq: u32,
        kind: DataFrameKind,
        payload: Bytes,
        batch_flag: BatchFlag,
        ref_id: [u8; 8],
    ) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            flags: batch_flag.as_u8(),
            doc_id: doc_id.as_str().as_bytes().to_vec(),
            actor_id: actor_id.as_str().as_bytes().to_vec(),
            seq,
            kind,
            payload,
            ref_id,
            sig: Vec::new(),
        }
    }

    /// 校验 doc_id / actor_id 是否在协议允许的最大长度内。
    ///
    /// 在 `encode` 前调用，确保变长 ID 不会被 `as u8` 静默截断。
    pub fn validate_id_lengths(&self) -> Result<(), FrameError> {
        if self.doc_id.len() > MAX_ID_LEN {
            return Err(FrameError::FrameTooLarge(self.doc_id.len()));
        }
        if self.actor_id.len() > MAX_ID_LEN {
            return Err(FrameError::FrameTooLarge(self.actor_id.len()));
        }
        // sig 长度校验：防止 `as u16` 静默截断
        if self.sig.len() > u16::MAX as usize {
            return Err(FrameError::FrameTooLarge(self.sig.len()));
        }
        // payload 长度校验：防止 `as u32` 静默截断
        if self.payload.len() > u32::MAX as usize {
            return Err(FrameError::FrameTooLarge(self.payload.len()));
        }
        Ok(())
    }

    /// 获取批次标志。
    pub fn batch_flag(&self) -> BatchFlag {
        BatchFlag::from_flags(self.flags)
    }

    /// 转换为领域模型 DataFrame。
    ///
    /// `decode` 已拒绝非 UTF-8 ID，但 `doc_id`/`actor_id` 是 public 字段，
    /// 调用方可能直接构造非 UTF-8 的 `DataFrameWire`。此处使用带前缀的 hex 回退
    /// （`\0hex:`），既不 panic 也不与合法 ID 碰撞。
    pub fn to_data_frame(&self) -> DataFrame {
        let doc_id = std::str::from_utf8(&self.doc_id)
            .map(DocId::new)
            .unwrap_or_else(|_| DocId::new(format!("\u{0}hex:{}", hex::encode(&self.doc_id))));
        let actor_id = std::str::from_utf8(&self.actor_id)
            .map(PeerId::new)
            .unwrap_or_else(|_| PeerId::new(format!("\u{0}hex:{}", hex::encode(&self.actor_id))));
        DataFrame {
            doc_id,
            actor_id,
            seq: self.seq,
            kind: self.kind,
            payload: self.payload.clone(),
            session_id: SessionId::new(0),
        }
    }

    /// 编码为字节流（变长 ID 格式）。
    ///
    /// 返回 `FrameError::FrameTooLarge` 若 `doc_id` 或 `actor_id` 超过 255 字节。
    pub fn encode(&self) -> Result<Vec<u8>, FrameError> {
        self.validate_id_lengths()?;
        // validate_id_lengths 已保证下列转换不会失败；仍用 try_from 以免未来改动引入截断。
        let too_large = |n: usize| FrameError::FrameTooLarge(n);
        let payload_len =
            u32::try_from(self.payload.len()).map_err(|_| too_large(self.payload.len()))?;
        let sig_len = u16::try_from(self.sig.len()).map_err(|_| too_large(self.sig.len()))?;
        let doc_id_len =
            u8::try_from(self.doc_id.len()).map_err(|_| too_large(self.doc_id.len()))?;
        let actor_id_len =
            u8::try_from(self.actor_id.len()).map_err(|_| too_large(self.actor_id.len()))?;
        let mut buf = Vec::with_capacity(
            2 + 1
                + 1
                + 1
                + self.doc_id.len()
                + 1
                + self.actor_id.len()
                + 4
                + 1
                + 4
                + self.payload.len()
                + 8
                + 2
                + self.sig.len(),
        );
        buf.extend_from_slice(&MAGIC);
        buf.push(self.version);
        buf.push(self.flags);
        buf.push(doc_id_len);
        buf.extend_from_slice(&self.doc_id);
        buf.push(actor_id_len);
        buf.extend_from_slice(&self.actor_id);
        buf.extend_from_slice(&self.seq.to_be_bytes());
        buf.push(data_frame_kind_to_u8(self.kind));
        buf.extend_from_slice(&payload_len.to_be_bytes());
        buf.extend_from_slice(&self.payload);
        buf.extend_from_slice(&self.ref_id);
        buf.extend_from_slice(&sig_len.to_be_bytes());
        buf.extend_from_slice(&self.sig);
        Ok(buf)
    }

    /// 从字节流解码（变长 ID 格式）。
    ///
    /// 帧布局：`magic(2) | version(1) | flags(1) | doc_id_len(1) | doc_id(n)
    /// | actor_id_len(1) | actor_id(m) | seq(4) | kind(1) | payload_len(4)
    /// | payload(n) | ref(8) | sig_len(2) | sig(k)`
    pub fn decode(data: &[u8]) -> Result<Self, FrameError> {
        let mut c = Cursor::new(data);
        let version = c.header()?;
        let flags = c.u8()?;

        // doc_id / actor_id（变长）— 必须是合法 UTF-8，防止非 UTF-8 ID 混入正常命名空间
        let doc_id_len = usize::from(c.u8()?);
        let doc_id = c.take(doc_id_len)?.to_vec();
        if std::str::from_utf8(&doc_id).is_err() {
            return Err(FrameError::Deserialize("doc_id 非合法 UTF-8".into()));
        }
        let actor_id_len = usize::from(c.u8()?);
        let actor_id = c.take(actor_id_len)?.to_vec();
        if std::str::from_utf8(&actor_id).is_err() {
            return Err(FrameError::Deserialize("actor_id 非合法 UTF-8".into()));
        }

        let seq = c.u32()?;
        let kind = u8_to_data_frame_kind(c.u8()?)?;
        let payload_len = usize::try_from(c.u32()?).map_err(|_| FrameError::TooShort)?;
        // take() 在分配前做边界检查：声明长度大于实际数据时直接报错，不会预分配。
        let payload = Bytes::copy_from_slice(c.take(payload_len)?);
        let ref_id: [u8; 8] = c.array()?;
        let sig_len = usize::from(c.u16()?);
        let sig = c.take(sig_len)?.to_vec();
        c.finish()?;

        Ok(Self {
            version,
            flags,
            doc_id,
            actor_id,
            seq,
            kind,
            payload,
            ref_id,
            sig,
        })
    }
}

// ===== TLV 编解码 =====

/// TLV（Type-Length-Value）编解码。
///
/// 规范 13.2：Control Frame payload 使用 TLV。
/// 格式：Type(1) | Length(2) | Value(n)
pub struct Tlv;

impl Tlv {
    /// 编码单个 TLV。
    ///
    /// value 长度字段为 u16；超长返回 [`FrameError::FrameTooLarge`] 而非截断。
    pub fn encode(tlv_type: u8, value: &[u8]) -> Result<Vec<u8>, FrameError> {
        let len = u16::try_from(value.len()).map_err(|_| FrameError::FrameTooLarge(value.len()))?;
        let mut buf = Vec::with_capacity(3 + value.len());
        buf.push(tlv_type);
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(value);
        Ok(buf)
    }

    /// 解码所有 TLV 条目。
    pub fn decode_all(data: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, FrameError> {
        let mut result = Vec::new();
        let mut pos = 0;
        while pos < data.len() {
            if pos + 3 > data.len() {
                return Err(FrameError::TooShort);
            }
            let tlv_type = data[pos];
            let len = u16::from_be_bytes([data[pos + 1], data[pos + 2]]) as usize;
            pos += 3;
            if pos + len > data.len() {
                return Err(FrameError::TooShort);
            }
            let value = data[pos..pos + len].to_vec();
            result.push((tlv_type, value));
            pos += len;
        }
        Ok(result)
    }

    /// 编码多个 TLV 条目为连续字节流。
    pub fn encode_all(entries: &[(u8, Vec<u8>)]) -> Result<Vec<u8>, FrameError> {
        let mut buf = Vec::new();
        for (t, v) in entries {
            buf.extend_from_slice(&Self::encode(*t, v)?);
        }
        Ok(buf)
    }
}

// ===== 帧错误 =====

/// 帧编解码错误。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    /// Input ended before the frame did.
    #[error("数据过短")]
    TooShort,
    /// Magic bytes are not `TC`.
    #[error("magic 不匹配")]
    BadMagic,
    /// Checksum does not match.
    #[error("checksum 不匹配")]
    ChecksumMismatch,
    /// Unknown control type byte.
    #[error("未知控制类型: {0}")]
    UnknownControlType(u8),
    /// Unknown data frame kind byte.
    #[error("未知数据帧类型: {0}")]
    UnknownDataFrameKind(u8),
    /// Version byte is not `PROTOCOL_VERSION`.
    #[error("版本不兼容: {0}")]
    VersionMismatch(u8),
    /// Frame exceeds the size limit.
    #[error("帧过大: {0} 字节，超过最大限制")]
    FrameTooLarge(usize),
    /// Payload could not be encoded.
    #[error("序列化失败: {0}")]
    Serialize(String),
    /// Payload could not be decoded.
    #[error("反序列化失败: {0}")]
    Deserialize(String),
    /// Bytes left over after the frame.
    #[error("帧尾部存在 {0} 个多余字节")]
    TrailingBytes(usize),
}

// ===== 辅助函数 =====

/// group_id 字符串转 4 字节（取前 4 字节 hash）。
///
/// Discovery Frame 仍用固定 4 字节以保持发现层帧大小恒定（19 字节），
/// 因为发现层广播帧越小越好，且 group_id 碰撞不影响安全性
///（真正的身份验证在后续 Handshake 中完成）。
fn group_id_to_bytes(group_id: &str) -> [u8; 4] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(group_id.as_bytes());
    let result = hasher.finalize();
    let mut out = [0u8; 4];
    out.copy_from_slice(&result[0..4]);
    out
}

/// device_id 字符串转 8 字节。
fn device_id_to_bytes(device_id: &str) -> [u8; 8] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(device_id.as_bytes());
    let result = hasher.finalize();
    let mut out = [0u8; 8];
    out.copy_from_slice(&result[0..8]);
    out
}

/// 能力位转 2 字节。
fn caps_to_bits(caps: AnchorCapabilities) -> [u8; 2] {
    let mut bits: u16 = 0;
    if caps.can_anchor {
        bits |= 1 << 0;
    }
    if caps.can_relay {
        bits |= 1 << 1;
    }
    if caps.persistent {
        bits |= 1 << 2;
    }
    bits.to_be_bytes()
}

/// 2 字节解析能力位。
fn bits_to_caps(bits: &[u8; 2]) -> AnchorCapabilities {
    let val = u16::from_be_bytes(*bits);
    AnchorCapabilities {
        can_anchor: val & (1 << 0) != 0,
        can_relay: val & (1 << 1) != 0,
        persistent: val & (1 << 2) != 0,
    }
}

/// CRC16-CCITT 校验和。
fn crc16(group: &[u8; 4], device: &[u8; 8], caps: &[u8; 2]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for byte in group.iter().chain(device.iter()).chain(caps.iter()) {
        crc ^= (*byte as u16) << 8;
        for _ in 0..8 {
            if crc & 0x8000 != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// DataFrameKind 转 u8。
fn data_frame_kind_to_u8(kind: DataFrameKind) -> u8 {
    match kind {
        DataFrameKind::Delta => 0,
        DataFrameKind::SnapshotChunk => 1,
        DataFrameKind::BatchMiddle => 2,
    }
}

/// u8 转 DataFrameKind。
///
/// 未知值返回错误而非静默降级为 Delta，避免错误数据被误处理。
fn u8_to_data_frame_kind(v: u8) -> Result<DataFrameKind, FrameError> {
    match v {
        0 => Ok(DataFrameKind::Delta),
        1 => Ok(DataFrameKind::SnapshotChunk),
        2 => Ok(DataFrameKind::BatchMiddle),
        other => Err(FrameError::UnknownDataFrameKind(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_frame_roundtrip() {
        let caps = AnchorCapabilities {
            can_anchor: true,
            can_relay: false,
            persistent: true,
        };
        let frame = DiscoveryFrame::from_presence("group1", "device1", caps);
        let encoded = frame.encode();
        let decoded = DiscoveryFrame::decode(&encoded).unwrap();
        assert_eq!(frame, decoded);
        assert_eq!(decoded.capabilities(), caps);
    }

    #[test]
    fn discovery_frame_bad_magic() {
        let mut data = vec![0x00, 0x00];
        data.extend_from_slice(&[0u8; 17]);
        assert_eq!(
            DiscoveryFrame::decode(&data).unwrap_err(),
            FrameError::BadMagic
        );
    }

    #[test]
    fn discovery_frame_checksum_mismatch() {
        let caps = AnchorCapabilities::default();
        let mut frame = DiscoveryFrame::from_presence("g", "d", caps);
        frame.checksum = frame.checksum.wrapping_add(1);
        let encoded = frame.encode();
        assert_eq!(
            DiscoveryFrame::decode(&encoded).unwrap_err(),
            FrameError::ChecksumMismatch
        );
    }

    #[test]
    fn control_frame_roundtrip() {
        let payload = Tlv::encode(ControlType::AckSummary as u8, b"ack_data").unwrap();
        let frame = ControlFrame::new(ControlType::AckSummary, 12345, payload);
        let encoded = frame.encode().unwrap();
        let decoded = ControlFrame::decode(&encoded).unwrap();
        assert_eq!(frame, decoded);
    }

    #[test]
    fn data_frame_roundtrip() {
        let doc_id = DocId::new("doc1");
        let actor_id = PeerId::new("42");
        let payload = Bytes::from_static(b"hello world");
        let frame = DataFrameWire::new(
            &doc_id,
            &actor_id,
            99,
            DataFrameKind::Delta,
            payload,
            BatchFlag::BatchStart,
            [0u8; 8],
        );
        let encoded = frame.encode().unwrap();
        let decoded = DataFrameWire::decode(&encoded).unwrap();
        assert_eq!(frame, decoded);
        assert_eq!(decoded.batch_flag(), BatchFlag::BatchStart);
    }

    #[test]
    fn data_frame_id_reversibility() {
        // 核心保证：doc_id/actor_id 编码后解码可无损还原
        let doc_id = DocId::new("my-document-123");
        let actor_id = PeerId::new("peer-abc-xyz");
        let frame = DataFrameWire::new(
            &doc_id,
            &actor_id,
            1,
            DataFrameKind::Delta,
            Bytes::from_static(b"data"),
            BatchFlag::Single,
            [0u8; 8],
        );
        let encoded = frame.encode().unwrap();
        let decoded = DataFrameWire::decode(&encoded).unwrap();
        let df = decoded.to_data_frame();
        assert_eq!(df.doc_id, doc_id, "doc_id 必须可逆还原");
        assert_eq!(df.actor_id, actor_id, "actor_id 必须可逆还原");
    }

    #[test]
    fn data_frame_long_id() {
        // 变长 ID 支持任意长度（1..=255）
        let long_id = "a".repeat(200);
        let doc_id = DocId::new(long_id.clone());
        let actor_id = PeerId::new("p");
        let frame = DataFrameWire::new(
            &doc_id,
            &actor_id,
            0,
            DataFrameKind::SnapshotChunk,
            Bytes::from_static(b"x"),
            BatchFlag::Single,
            [0xff; 8],
        );
        let encoded = frame.encode().unwrap();
        let decoded = DataFrameWire::decode(&encoded).unwrap();
        assert_eq!(decoded.doc_id, long_id.as_bytes());
        let df = decoded.to_data_frame();
        assert_eq!(df.doc_id, doc_id);
    }

    #[test]
    fn data_frame_empty_id() {
        // 空 ID 也能正确编解码
        let doc_id = DocId::new("");
        let actor_id = PeerId::new("");
        let frame = DataFrameWire::new(
            &doc_id,
            &actor_id,
            0,
            DataFrameKind::Delta,
            Bytes::new(),
            BatchFlag::Single,
            [0u8; 8],
        );
        let encoded = frame.encode().unwrap();
        let decoded = DataFrameWire::decode(&encoded).unwrap();
        assert_eq!(frame, decoded);
    }

    #[test]
    fn tlv_encode_decode() {
        let entries = vec![(1u8, b"hello".to_vec()), (2u8, b"world".to_vec())];
        let encoded = Tlv::encode_all(&entries).unwrap();
        let decoded = Tlv::decode_all(&encoded).unwrap();
        assert_eq!(decoded, entries);
    }

    #[test]
    fn data_frame_oversize_id_rejected() {
        // ID 超过 MAX_ID_LEN (255) 应返回 FrameTooLarge 而非静默截断
        let long_id = "x".repeat(256);
        let doc_id = DocId::new(long_id);
        let actor_id = PeerId::new("p");
        let frame = DataFrameWire::new(
            &doc_id,
            &actor_id,
            0,
            DataFrameKind::Delta,
            Bytes::from_static(b"data"),
            BatchFlag::Single,
            [0u8; 8],
        );
        let result = frame.encode();
        assert!(result.is_err(), "超过 255 字节的 ID 必须被拒绝");
        match result {
            Err(FrameError::FrameTooLarge(_)) => {}
            other => panic!("期望 FrameTooLarge，得到 {other:?}"),
        }
    }

    #[test]
    fn batch_flag_from_flags() {
        assert_eq!(BatchFlag::from_flags(0b00), BatchFlag::Single);
        assert_eq!(BatchFlag::from_flags(0b01), BatchFlag::BatchStart);
        assert_eq!(BatchFlag::from_flags(0b10), BatchFlag::BatchMiddle);
        assert_eq!(BatchFlag::from_flags(0b11), BatchFlag::BatchEnd);
        // 高位不影响
        assert_eq!(BatchFlag::from_flags(0b1100), BatchFlag::Single);
    }

    #[test]
    fn control_frame_oversize_payload_rejected() {
        let frame = ControlFrame::new(ControlType::AckSummary, 1, vec![0u8; 70_000]);
        assert_eq!(frame.encode(), Err(FrameError::FrameTooLarge(70_000)));
        assert!(Tlv::encode(1, &vec![0u8; 70_000]).is_err());
    }

    #[test]
    fn decoders_reject_trailing_bytes() {
        let caps = AnchorCapabilities::default();
        let mut disc = DiscoveryFrame::from_presence("g", "d", caps).encode();
        disc.push(0);
        assert_eq!(
            DiscoveryFrame::decode(&disc),
            Err(FrameError::TrailingBytes(1))
        );

        let mut ctrl = ControlFrame::new(ControlType::SyncIntent, 7, b"x".to_vec())
            .encode()
            .unwrap();
        ctrl.extend_from_slice(b"junk");
        assert_eq!(
            ControlFrame::decode(&ctrl),
            Err(FrameError::TrailingBytes(4))
        );

        let mut data = DataFrameWire::new(
            &DocId::new("d"),
            &PeerId::new("1"),
            0,
            DataFrameKind::Delta,
            Bytes::from_static(b"p"),
            BatchFlag::Single,
            [0u8; 8],
        )
        .encode()
        .unwrap();
        data.push(0xff);
        assert_eq!(
            DataFrameWire::decode(&data),
            Err(FrameError::TrailingBytes(1))
        );
    }

    #[test]
    fn decoders_reject_foreign_versions() {
        let caps = AnchorCapabilities::default();
        let mut disc = DiscoveryFrame::from_presence("g", "d", caps).encode();
        disc[2] = PROTOCOL_VERSION.wrapping_add(1);
        assert_eq!(
            DiscoveryFrame::decode(&disc),
            Err(FrameError::VersionMismatch(
                PROTOCOL_VERSION.wrapping_add(1)
            ))
        );
        let mut ctrl = ControlFrame::new(ControlType::SyncIntent, 7, vec![])
            .encode()
            .unwrap();
        ctrl[2] = 0;
        assert_eq!(
            ControlFrame::decode(&ctrl),
            Err(FrameError::VersionMismatch(0))
        );
    }

    #[test]
    fn data_frame_huge_declared_payload_does_not_allocate_or_panic() {
        // 声明 4 GiB payload 但实际只有几个字节：必须返回 TooShort，不能 OOM / panic。
        let mut buf = vec![];
        buf.extend_from_slice(&MAGIC);
        buf.push(PROTOCOL_VERSION);
        buf.push(0); // flags
        buf.push(0); // doc_id_len
        buf.push(0); // actor_id_len
        buf.extend_from_slice(&0u32.to_be_bytes()); // seq
        buf.push(0); // kind
        buf.extend_from_slice(&u32::MAX.to_be_bytes()); // payload_len
        buf.extend_from_slice(&[0u8; 10]);
        assert_eq!(DataFrameWire::decode(&buf), Err(FrameError::TooShort));
    }

    #[test]
    fn decoders_never_panic_on_prefixes() {
        let full = DataFrameWire::new(
            &DocId::new("doc"),
            &PeerId::new("42"),
            9,
            DataFrameKind::SnapshotChunk,
            Bytes::from_static(b"payload"),
            BatchFlag::BatchEnd,
            [3u8; 8],
        )
        .encode()
        .unwrap();
        for n in 0..full.len() {
            assert!(DataFrameWire::decode(&full[..n]).is_err());
            let _ = ControlFrame::decode(&full[..n]);
            let _ = DiscoveryFrame::decode(&full[..n]);
            let _ = Tlv::decode_all(&full[..n]);
        }
    }
}
