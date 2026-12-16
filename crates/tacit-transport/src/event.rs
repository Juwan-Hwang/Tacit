//! 传输层事件。
//!
//! 传输层向 sync 层上报的事件。sync 层订阅这些事件以驱动状态机。

use serde::{Deserialize, Serialize};
use tacit_core::{DataFrame, DocId, PeerId};

/// 传输层事件。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TransportEvent {
    /// peer 上线。
    PeerOnline {
        /// Device (peer) this refers to.
        peer_id: PeerId,
    },
    /// peer 离线。
    PeerOffline {
        /// Device (peer) this refers to.
        peer_id: PeerId,
    },
    /// 收到对端控制消息。
    Control {
        /// Device (peer) this refers to.
        peer_id: PeerId,
        /// Control message.
        msg: super::ControlMsg,
    },
    /// 收到对端数据帧。
    Data {
        /// Device (peer) this refers to.
        peer_id: PeerId,
        /// Decoded data frame.
        frame: DataFrame,
    },
    /// 网络状态变化。
    NetworkChanged {
        /// Whether the device / network is reachable.
        online: bool,
    },
    /// 文档同步完成通知（传输层视角）。
    DocSynced {
        /// Device (peer) this refers to.
        peer_id: PeerId,
        /// Document identifier.
        doc_id: DocId,
    },
}
