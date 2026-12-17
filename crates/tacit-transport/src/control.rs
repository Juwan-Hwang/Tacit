//! 控制消息定义。
//!
//! 对应协议层 Control Frame 的 TLV payload 类型（v1.0 规范 13.2）。
//! sync 层通过这些消息与对端协调 frontier、缺口、能力。
//!
//! v1.0 规范定义的 TLV 类型包括：
//! Capabilities、KnownCheckpoint、AckSummary、NeedRanges、
//! TransportHints、RelayHints、Introduce、Revoke、KeyRotate。

use serde::{Deserialize, Serialize};
use tacit_core::{AckSummary, AnchorCapabilities, CheckpointId, DocId, Frontier, PeerId};

/// 控制消息。对应 Control Frame payload 的 TLV 类型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlMsg {
    /// 能力公告。会话建立后交换。
    Capabilities(PeerAnnouncement),
    /// 已知 checkpoint 摘要，用于协调压缩边界。
    KnownCheckpoint {
        /// Device (peer) this refers to.
        peer_id: PeerId,
        /// Document identifier.
        doc_id: DocId,
        /// Latest checkpoint the sender has, if any.
        checkpoint: Option<CheckpointId>,
        /// Loro frontier (DAG heads).
        frontier: Frontier,
    },
    /// ack 摘要。
    AckSummary(AckSummary),
    /// 缺口请求：请求对端发送自 `since` 之后的 delta。
    NeedRanges(NeedRanges),
    /// 同步意图：表明本端希望开始同步。
    SyncIntent {
        /// Device (peer) this refers to.
        peer_id: PeerId,
        /// Document identifier.
        doc_id: DocId,
    },
    /// 传输提示：告知对端本端偏好的传输路径与参数。
    TransportHints(TransportHints),
    /// 中继提示：告知对端可用的中继服务器信息。
    RelayHints(RelayHints),
    /// 介绍消息：向对端介绍另一个已知 peer（用于 NAT 穿透场景）。
    Introduce(IntroducePeer),
    /// 撤销消息：撤销某个 peer 的访问权限。
    Revoke(RevokePeer),
    /// 密钥轮换通知：告知对端已轮换会话密钥。
    KeyRotate(KeyRotateNotice),
    /// Version-vector digest of one document (or one part of it).
    SyncDigest(SyncDigest),
    /// Digest hashes of several documents (anti-entropy probe).
    DigestHashes(DigestHashes),
    /// Signed revocation of a device, gossiped across the trusted set.
    SignedRevocation(SignedRevocation),
    /// Current group key; only ever sent to trusted devices over authenticated,
    /// encrypted links.
    GroupKey(GroupKeyUpdate),
}

/// Group key at an epoch.
///
/// The group key is rotated by a device that revokes another, and spread to the
/// remaining trusted devices over their authenticated channels (QUIC/TLS after
/// Noise device authentication, or relay end-to-end Noise sessions). The relay
/// admission secret is derived from it, so a revoked device that only knows older
/// keys is locked out of the relay once the operator installs the new secret.
/// Concurrent rotations converge: the higher `(epoch, SHA-256(key))` wins.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupKeyUpdate {
    /// Rotation counter (>= 1).
    pub epoch: u64,
    /// 32-byte key, hex.
    pub key_hex: String,
    /// Devices that must never receive this key (the revoked devices the sender
    /// knows of). Lets a receiver that has not yet seen the revocation record still
    /// refuse to forward the key to the revoked device.
    #[serde(default)]
    pub excluded: Vec<PeerId>,
}

impl std::fmt::Debug for GroupKeyUpdate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupKeyUpdate")
            .field("epoch", &self.epoch)
            .field("key_hex", &"<redacted>")
            .finish()
    }
}

/// Upper bound for the JSON body of one digest message. A control frame payload is
/// limited to 65535 bytes; this leaves room for the TLV header and JSON overhead.
pub const MAX_DIGEST_JSON: usize = 48 * 1024;

/// Version vector of one block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockVersion {
    /// Block identifier.
    pub block_id: String,
    /// Complete version vector (op count per Loro peer), **not** DAG heads.
    pub vv: Frontier,
}

/// Version-vector digest of one document.
///
/// A large document is split into several parts; every part carries the MetaDoc
/// version vector and a disjoint subset of the active blocks, so each part can be
/// processed on its own (the receiver never infers anything from a block's absence).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncDigest {
    /// Document identifier.
    pub doc_id: DocId,
    /// Complete MetaDoc version vector of the sender.
    pub meta_vv: Frontier,
    /// Version vectors of (a subset of) the sender's active blocks.
    pub blocks: Vec<BlockVersion>,
    /// Ask the receiver to answer with its own digest of this document
    /// (used by anti-entropy so that both sides repair in one round).
    pub reply: bool,
}

impl SyncDigest {
    /// Split a digest into parts whose JSON encoding stays below [`MAX_DIGEST_JSON`].
    ///
    /// Always returns at least one part (a document without blocks still needs its
    /// MetaDoc version vector compared).
    pub fn split(
        doc_id: DocId,
        meta_vv: Frontier,
        blocks: Vec<BlockVersion>,
        reply: bool,
    ) -> Vec<SyncDigest> {
        let base = serde_json::to_vec(&SyncDigest {
            doc_id: doc_id.clone(),
            meta_vv: meta_vv.clone(),
            blocks: Vec::new(),
            reply,
        })
        .map(|v| v.len())
        .unwrap_or(0);
        let mut parts = Vec::new();
        let mut cur: Vec<BlockVersion> = Vec::new();
        let mut cur_len = base;
        for b in blocks {
            let len = serde_json::to_vec(&b).map(|v| v.len() + 1).unwrap_or(0);
            if !cur.is_empty() && cur_len + len > MAX_DIGEST_JSON {
                parts.push(std::mem::take(&mut cur));
                cur_len = base;
            }
            cur_len += len;
            cur.push(b);
        }
        parts.push(cur);
        parts
            .into_iter()
            .map(|blocks| SyncDigest {
                doc_id: doc_id.clone(),
                meta_vv: meta_vv.clone(),
                blocks,
                reply,
            })
            .collect()
    }
}

/// Digest hash of one document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocHash {
    /// Document identifier.
    pub doc_id: DocId,
    /// First 8 bytes (big endian) of SHA-256 over the canonical digest
    /// (MetaDoc vv + sorted active block vvs).
    pub hash: u64,
}

/// Anti-entropy probe: digest hashes for (a subset of) the sender's documents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestHashes {
    /// Per-document digest hashes.
    pub docs: Vec<DocHash>,
}

impl DigestHashes {
    /// Split into messages whose JSON stays below [`MAX_DIGEST_JSON`].
    pub fn split(docs: Vec<DocHash>) -> Vec<DigestHashes> {
        let mut out = Vec::new();
        let mut cur = Vec::new();
        let mut cur_len = 16;
        for d in docs {
            let len = serde_json::to_vec(&d).map(|v| v.len() + 1).unwrap_or(0);
            if !cur.is_empty() && cur_len + len > MAX_DIGEST_JSON {
                out.push(DigestHashes {
                    docs: std::mem::take(&mut cur),
                });
                cur_len = 16;
            }
            cur_len += len;
            cur.push(d);
        }
        if !cur.is_empty() {
            out.push(DigestHashes { docs: cur });
        }
        out
    }
}

/// Signed revocation record.
///
/// `signature` is an Ed25519 signature by the **signer's** device key over
/// [`SignedRevocation::signing_bytes`]. Records are idempotent and are gossiped to
/// every trusted device (and re-announced on each connection), so a device that was
/// offline when the revocation happened still learns about it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRevocation {
    /// Device that issued the revocation.
    pub signer: PeerId,
    /// Hex Ed25519 public key of the signer.
    pub signer_pubkey_hex: String,
    /// Revoked device.
    pub target: PeerId,
    /// Hex Ed25519 public key of the revoked device.
    pub target_pubkey_hex: String,
    /// Lamport timestamp of the signer's trust clock at issue time (>= 1). Used to
    /// order revocations against pairings causally; no wall clock is involved.
    pub lamport: u64,
    /// Free-form reason (bounded by the frame size).
    pub reason: String,
    /// 64-byte Ed25519 signature.
    pub signature: Vec<u8>,
}

impl SignedRevocation {
    /// Domain-separated bytes covered by the signature.
    pub fn signing_bytes(
        signer: &PeerId,
        signer_pubkey_hex: &str,
        target: &PeerId,
        target_pubkey_hex: &str,
        lamport: u64,
        reason: &str,
    ) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(b"tacit-revocation-lamport\0");
        for part in [
            signer.as_str(),
            signer_pubkey_hex,
            target.as_str(),
            target_pubkey_hex,
        ] {
            v.extend_from_slice(&(part.len() as u32).to_be_bytes());
            v.extend_from_slice(part.as_bytes());
        }
        v.extend_from_slice(&lamport.to_be_bytes());
        v.extend_from_slice(&(reason.len() as u32).to_be_bytes());
        v.extend_from_slice(reason.as_bytes());
        v
    }

    /// Bytes this record's signature must cover.
    pub fn message(&self) -> Vec<u8> {
        Self::signing_bytes(
            &self.signer,
            &self.signer_pubkey_hex,
            &self.target,
            &self.target_pubkey_hex,
            self.lamport,
            &self.reason,
        )
    }
}

/// peer 公告信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerAnnouncement {
    /// Device (peer) this refers to.
    pub peer_id: PeerId,
    /// Anchor / relay capabilities the device advertises.
    pub capabilities: AnchorCapabilities,
    /// 当前已知 frontier（按 doc 聚合，可选）。
    pub frontier: Frontier,
}

/// 缺口请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeedRanges {
    /// Document identifier.
    pub doc_id: DocId,
    /// None 表示请求 Meta-Document；Some(block_id) 表示请求指定 block。
    pub block_id: Option<String>,
    /// 请求自该 frontier 之后的增量。
    pub since: Frontier,
}

/// 传输提示：告知对端本端偏好的传输路径与参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportHints {
    /// Device (peer) this refers to.
    pub peer_id: PeerId,
    /// 偏好路径类型：如 "lan"、"wan"、"relay"。
    pub preferred_path: String,
    /// 建议的最大传输单元。
    pub mtu: Option<u16>,
}

/// 中继提示：告知对端可用的中继服务器信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayHints {
    /// Device (peer) this refers to.
    pub peer_id: PeerId,
    /// 中继服务器地址（host:port）。
    pub relay_addr: String,
    /// 中继服务器是否需要认证。
    pub requires_auth: bool,
}

/// 介绍消息：向对端介绍另一个已知 peer。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntroducePeer {
    /// Device that makes the introduction.
    pub introducer: PeerId,
    /// 被介绍的 peer 的 PeerId。
    pub introduced_peer: PeerId,
    /// 被介绍的 peer 的公钥（Ed25519 验证密钥，hex 编码）。
    pub introduced_pubkey_hex: String,
    /// 被介绍的 peer 的可达地址（如 host:port），可选。
    pub endpoint: Option<String>,
}

/// 撤销消息：撤销某个 peer 的访问权限。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokePeer {
    /// Device that revokes.
    pub revoker: PeerId,
    /// 被撤销的 peer 的 PeerId。
    pub revoked_peer: PeerId,
    /// 撤销原因。
    pub reason: String,
}

/// 密钥轮换通知。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRotateNotice {
    /// Device (peer) this refers to.
    pub peer_id: PeerId,
    /// 新公钥的 hex 编码（轮换后的 Ed25519 验证密钥）。
    pub new_pubkey_hex: String,
    /// 轮换序号，单调递增。
    pub rotation_seq: u64,
    /// 轮换签名：用**旧**私钥对 `peer_id:new_pubkey_hex:rotation_seq` 的 Ed25519 签名（64 字节）。
    ///
    /// 接收方用旧公钥验证，防止第三方伪造轮换通知劫持身份。
    pub signature: Vec<u8>,
}
