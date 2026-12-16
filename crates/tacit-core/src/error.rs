//! Tacit 错误类型。
//!
//! 库内部统一使用 `thiserror` 定义精确错误；FFI 边界再统一转换为
//! 平台可消费的错误码或字符串。

use thiserror::Error;

/// Tacit 核心错误。
#[derive(Debug, Error)]
pub enum CoreError {
    /// Document does not exist.
    #[error("文档不存在: {0}")]
    DocNotFound(String),

    /// Block does not exist in the document.
    #[error("block 不存在: doc={doc_id} block={block_id}")]
    BlockNotFound {
        /// Document identifier.
        doc_id: String,
        /// Block identifier.
        block_id: String,
    },

    /// Frontier could not be parsed or is not reachable.
    #[error("frontier 非法: {0}")]
    InvalidFrontier(String),

    /// Unknown device.
    #[error("peer 不存在: {0}")]
    PeerNotFound(String),

    /// Serialisation failed.
    #[error("序列化失败: {0}")]
    Serialize(String),

    /// Deserialisation failed (malformed input).
    #[error("反序列化失败: {0}")]
    Deserialize(String),

    /// SQLite / storage error.
    #[error("存储错误: {0}")]
    Store(String),

    /// Loro CRDT error.
    #[error("CRDT 错误: {0}")]
    Crdt(String),

    /// Network transport error.
    #[error("传输错误: {0}")]
    Transport(String),

    /// Cryptographic or authentication failure.
    #[error("加密错误: {0}")]
    Crypto(String),

    /// Sync protocol error.
    #[error("同步错误: {0}")]
    Sync(String),

    /// Invalid configuration or API misuse.
    #[error("配置错误: {0}")]
    Config(String),

    /// I/O error.
    #[error("IO 错误: {0}")]
    Io(#[from] std::io::Error),

    /// Internal invariant violated (a bug).
    #[error("内部错误: {0}")]
    Internal(String),
}

/// 库内统一返回类型。
pub type CoreResult<T> = Result<T, CoreError>;
