//! Tacit-store：SQLite 持久化层。
//!
//! 职责：
//! - 单连接 + Mutex 模型，开启 WAL。
//! - 提供 peer/ack/snapshot/checkpoint/block_sync_state/transport_stats 等 DAO。
//! - 快照安装通过事务保证原子性（双缓冲由调用方配合临时行 + 原子切换实现）。

#![deny(missing_docs)]

pub mod compression;
pub mod dao;
#[cfg(feature = "sqlcipher")]
pub mod encryption;
pub mod store;

/// Whether `path` is an existing, non-empty **plaintext** SQLite database
/// (its first 16 bytes are the SQLite header). An encrypted (SQLCipher) file,
/// an empty file or a missing file return `false`.
pub fn is_plaintext_sqlite(path: &std::path::Path) -> std::io::Result<bool> {
    use std::io::Read;
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    let mut header = [0u8; 16];
    match f.read_exact(&mut header) {
        Ok(()) => Ok(&header == b"SQLite format 3\0"),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e),
    }
}

pub use dao::{
    best_anchor, cleanup_acknowledged, delete_checkpoint, delete_old_snapshots, delete_snapshot,
    get_ack, get_doc, get_latest_checkpoint, get_latest_snapshot, get_peer, get_snapshot,
    get_transport_stats, insert_checkpoint, insert_snapshot, insert_sync_log, list_acks_by_doc,
    list_checkpoints_by_doc, list_docs, list_peers, list_pending_blocks, list_relay_candidates,
    list_transport_stats, list_unacknowledged, list_undelivered, mark_acknowledged, mark_delivered,
    mark_peer_seen, revoke_peer, update_transport_ema, upsert_ack, upsert_block_sync_state,
    upsert_doc, upsert_peer, upsert_transport_stats, BlockSyncStateRecord, CheckpointRecord,
    DocRecord, SyncLogRecord, TransportStatsRecord,
};
pub use store::{ConnGuard, Store, TxnExecutor};
