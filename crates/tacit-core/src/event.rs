//! 统一事件模型。
//!
//! 平台层订阅这些事件以驱动 UI 更新。收到 `ConflictMerged` 后，
//! 优先使用差量渲染或列表 diff 动画，而不是整页重载。

use serde::{Deserialize, Serialize};

use crate::ids::{BlockId, DocId, PeerId};

/// 同步触发原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SyncReason {
    /// 用户前台触发。
    UserForeground,
    /// 网络恢复后 fast-resume。
    FastResume,
    /// peer 上线。
    PeerOnline,
    /// 定时心跳。
    Heartbeat,
    /// 检测到缺口。
    GapDetected,
}

/// 同步阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SyncStage {
    /// 交换 frontier。
    Negotiate,
    /// 同步 Meta-Document。
    MetaDoc,
    /// 拉取 block。
    PullBlocks,
    /// 依赖等待。
    WaitDependency,
    /// 完成。
    Done,
}

/// 错误作用域，用于事件分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ErrorScope {
    /// Storage layer.
    Store,
    /// CRDT layer.
    Crdt,
    /// Transport layer.
    Transport,
    /// Cryptography.
    Crypto,
    /// Sync engine.
    Sync,
    /// Configuration.
    Config,
}

/// 核心事件。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum CoreEvent {
    /// A sync with a device started.
    SyncStarted {
        /// Device concerned.
        peer_id: PeerId,
        /// Why it happened.
        reason: SyncReason,
    },
    /// Progress of a document sync.
    SyncProgress {
        /// Document identifier.
        doc_id: DocId,
        /// Current stage.
        stage: SyncStage,
        /// Progress from 0.0 to 1.0.
        progress: f32,
    },
    /// A block waits for data it depends on.
    SyncBlockedOnDependency {
        /// Document identifier.
        doc_id: DocId,
        /// Block identifier.
        block_id: BlockId,
    },
    /// A sync with a device completed.
    SyncCompleted {
        /// Device concerned.
        peer_id: PeerId,
    },
    /// A device went online or offline.
    PeerStatusChanged {
        /// Device concerned.
        peer_id: PeerId,
        /// Whether the device / network is reachable.
        online: bool,
    },
    /// The anchor device changed.
    AnchorChanged {
        /// Previous value.
        old: Option<PeerId>,
        /// New value.
        new: Option<PeerId>,
    },
    /// Concurrent edits were merged.
    ConflictMerged {
        /// Document identifier.
        doc_id: DocId,
        /// Block identifier.
        block_id: Option<BlockId>,
    },
    /// An error the host should know about.
    ErrorRaised {
        /// Subsystem the error came from.
        scope: ErrorScope,
        /// Human-readable description.
        message: String,
    },
    /// A device was revoked.
    PeerRevoked {
        /// Device concerned.
        peer_id: PeerId,
    },
    /// A device revoked only by signed revocations that turned out to be void (their
    /// signer had itself been revoked earlier) is trusted again.
    PeerTrustRestored {
        /// Device concerned.
        peer_id: PeerId,
    },
    /// The group key moved to a new epoch (a device was revoked somewhere in the
    /// group). The relay admission secret derived from it should be installed on the
    /// relay and the old one retired, so revoked devices lose relay access.
    GroupKeyRotated {
        /// Group key epoch (rotation counter).
        epoch: u64,
    },
    /// 远程信任链引入：收到 IntroducePeer 后发射，供上层（PeerRegistry）将新 peer
    /// 注册为 Pending 状态，等待后续直接连接验证。
    PeerIntroduced {
        /// 介绍人。
        introducer: PeerId,
        /// 被介绍的 peer。
        introduced_peer: PeerId,
        /// 被介绍的 peer 的公钥（hex）。
        introduced_pubkey_hex: String,
        /// 被介绍的 peer 的可达地址（可选）。
        endpoint: Option<String>,
    },
    /// 密钥轮换通知：收到 KeyRotateNotice 后发射，供上层（PeerRegistry / Crypto 层）
    /// 更新 peer 的公钥并验证新密钥的合法性。
    PeerKeyRotated {
        /// 轮换密钥的 peer。
        peer_id: PeerId,
        /// 新公钥（hex）。
        new_pubkey_hex: String,
        /// 轮换序号。
        rotation_seq: u64,
    },
}
