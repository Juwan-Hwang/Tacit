//! Snapshot 分片传输与重组。
//!
//! v1.0 规范第 8 节 stale peer 追赶：
//! - 大 snapshot 分片传输，避免单帧过大。
//! - 接收方按 (checkpoint_id, index) 重组。
//! - 收齐所有分片后合并为完整 snapshot。
//!
//! 本模块提供分片重组器，发送方使用 CheckpointManager::chunk_snapshot 生成分片。

use std::collections::HashMap;

use parking_lot::Mutex;
use tacit_core::{CheckpointId, CoreError, CoreResult, SnapshotChunk};
use tracing::{debug, info};

/// 同时进行重组的 checkpoint 上限（超过时淘汰最早开始的一个）。
pub const MAX_PENDING_CHECKPOINTS: usize = 16;
/// 单个 snapshot 的最大分片数。
pub const MAX_CHUNKS_PER_SNAPSHOT: u32 = 16 * 1024;
/// 所有未完成重组缓冲的总字节上限。
pub const MAX_REASSEMBLY_BYTES: usize = 256 * 1024 * 1024;

/// 分片重组器：按 checkpoint_id 聚合分片，收齐后合并。
///
/// 分片来自网络，因此所有资源都有上限：并发重组数、每个 snapshot 的分片数、
/// 缓冲总字节数。越界的分片返回错误而不是无界增长。
pub struct SnapshotReassembler {
    /// checkpoint_id -> 重组状态
    pending: Mutex<HashMap<String, ReassemblyState>>,
}

#[derive(Debug)]
struct ReassemblyState {
    /// 已收到的分片：index -> chunk。
    chunks: HashMap<u32, SnapshotChunk>,
    /// 总分片数（第一个分片确定）。
    total: u32,
    /// 已缓冲字节数。
    bytes: usize,
    /// 开始顺序（用于淘汰最早的未完成重组）。
    started: u64,
}

impl SnapshotReassembler {
    /// Creates a new `SnapshotReassembler`.
    pub fn new() -> Self {
        Self {
            pending: Mutex::new(HashMap::new()),
        }
    }

    /// 接收一个分片。
    ///
    /// 返回 `Ok(Some(complete_snapshot))` 表示已收齐所有分片并合并完成。
    /// 返回 `Ok(None)` 表示还需要更多分片。
    pub fn receive_chunk(&self, chunk: SnapshotChunk) -> CoreResult<Option<Vec<u8>>> {
        if chunk.total == 0 || chunk.total > MAX_CHUNKS_PER_SNAPSHOT {
            return Err(CoreError::Store(format!(
                "分片总数非法: total={} (上限 {MAX_CHUNKS_PER_SNAPSHOT})",
                chunk.total
            )));
        }
        if chunk.index >= chunk.total {
            return Err(CoreError::Store(format!(
                "分片 index 越界: index={}, total={}",
                chunk.index, chunk.total
            )));
        }
        let checkpoint_id_str = chunk.checkpoint_id.as_str().to_string();
        let mut pending = self.pending.lock();

        if !pending.contains_key(&checkpoint_id_str) {
            if pending.len() >= MAX_PENDING_CHECKPOINTS {
                if let Some(oldest) = pending
                    .iter()
                    .min_by_key(|(_, st)| st.started)
                    .map(|(k, _)| k.clone())
                {
                    debug!(checkpoint_id = %oldest, "重组槽位已满，淘汰最早的未完成重组");
                    pending.remove(&oldest);
                }
            }
            let started = pending.values().map(|st| st.started + 1).max().unwrap_or(0);
            pending.insert(
                checkpoint_id_str.clone(),
                ReassemblyState {
                    chunks: HashMap::new(),
                    total: chunk.total,
                    bytes: 0,
                    started,
                },
            );
        }
        let buffered_total: usize = pending.values().map(|st| st.bytes).sum();
        let Some(state) = pending.get_mut(&checkpoint_id_str) else {
            return Ok(None);
        };

        if state.total != chunk.total {
            return Err(CoreError::Store(format!(
                "分片总数不匹配: 期望 {}, 实际 {}",
                state.total, chunk.total
            )));
        }

        // 存入分片（幂等：重复分片忽略）
        if state.chunks.contains_key(&chunk.index) {
            debug!(checkpoint_id = %checkpoint_id_str, index = chunk.index, "收到重复分片，已忽略");
            return Ok(None);
        }
        if buffered_total.saturating_add(chunk.data.len()) > MAX_REASSEMBLY_BYTES {
            pending.remove(&checkpoint_id_str);
            return Err(CoreError::Store(format!(
                "snapshot 重组缓冲超过上限 {MAX_REASSEMBLY_BYTES} 字节"
            )));
        }
        state.bytes += chunk.data.len();
        state.chunks.insert(chunk.index, chunk);
        debug!(
            checkpoint_id = %checkpoint_id_str,
            received = state.chunks.len(),
            total = state.total,
            "收到分片"
        );

        // 检查是否收齐
        let total = state.total;
        if state.chunks.len() as u32 != total {
            return Ok(None);
        }
        let mut complete = Vec::with_capacity(state.bytes);
        for i in 0..total {
            let chunk = state
                .chunks
                .get(&i)
                .ok_or_else(|| CoreError::Store(format!("缺少分片: index={}", i)))?;
            complete.extend_from_slice(&chunk.data);
        }
        pending.remove(&checkpoint_id_str);
        info!(
            checkpoint_id = %checkpoint_id_str,
            size = complete.len(),
            "snapshot 分片重组完成"
        );
        Ok(Some(complete))
    }

    /// 获取指定 checkpoint 的重组进度。
    pub fn progress(&self, checkpoint_id: &CheckpointId) -> (u32, u32) {
        let pending = self.pending.lock();
        if let Some(state) = pending.get(checkpoint_id.as_str()) {
            (state.chunks.len() as u32, state.total)
        } else {
            (0, 0)
        }
    }

    /// 取消指定 checkpoint 的重组（清理已收到的分片）。
    pub fn cancel(&self, checkpoint_id: &CheckpointId) {
        self.pending.lock().remove(checkpoint_id.as_str());
    }

    /// 清理所有未完成的重组。
    pub fn clear(&self) {
        self.pending.lock().clear();
    }
}

impl Default for SnapshotReassembler {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    fn make_chunk(checkpoint_id: &str, index: u32, total: u32, data: &[u8]) -> SnapshotChunk {
        SnapshotChunk {
            checkpoint_id: CheckpointId::new(checkpoint_id),
            index,
            total,
            data: Bytes::copy_from_slice(data),
        }
    }

    #[test]
    fn rejects_hostile_totals() {
        let r = SnapshotReassembler::new();
        assert!(r.receive_chunk(make_chunk("c", 0, 0, b"x")).is_err());
        assert!(r
            .receive_chunk(make_chunk("c", 0, MAX_CHUNKS_PER_SNAPSHOT + 1, b"x"))
            .is_err());
    }

    #[test]
    fn bounds_concurrent_reassemblies() {
        let r = SnapshotReassembler::new();
        for i in 0..(MAX_PENDING_CHECKPOINTS + 5) {
            assert!(r
                .receive_chunk(make_chunk(&format!("c{i}"), 0, 2, b"x"))
                .unwrap()
                .is_none());
        }
        assert_eq!(r.pending.lock().len(), MAX_PENDING_CHECKPOINTS);
        // 最早的已被淘汰，最新的仍在
        assert_eq!(r.progress(&CheckpointId::new("c0")), (0, 0));
        let last = format!("c{}", MAX_PENDING_CHECKPOINTS + 4);
        assert_eq!(r.progress(&CheckpointId::new(&last)), (1, 2));
    }

    #[test]
    fn reassembles_complete_snapshot() {
        let reassembler = SnapshotReassembler::new();
        let data = b"hello world this is a snapshot";
        let chunks = [
            make_chunk("ckpt1", 0, 3, &data[0..10]),
            make_chunk("ckpt1", 1, 3, &data[10..20]),
            make_chunk("ckpt1", 2, 3, &data[20..]),
        ];

        // 前两个分片不应完成
        assert!(reassembler
            .receive_chunk(chunks[0].clone())
            .unwrap()
            .is_none());
        assert!(reassembler
            .receive_chunk(chunks[1].clone())
            .unwrap()
            .is_none());

        // 第三个分片应完成
        let result = reassembler.receive_chunk(chunks[2].clone()).unwrap();
        assert!(result.is_some());
        let snapshot = result.unwrap();
        assert_eq!(snapshot, data);
    }

    #[test]
    fn handles_out_of_order() {
        let reassembler = SnapshotReassembler::new();
        let data = b"0123456789";
        let chunks = [
            make_chunk("ckpt1", 0, 3, &data[0..4]),
            make_chunk("ckpt1", 1, 3, &data[4..7]),
            make_chunk("ckpt1", 2, 3, &data[7..]),
        ];

        // 乱序接收
        assert!(reassembler
            .receive_chunk(chunks[2].clone())
            .unwrap()
            .is_none());
        assert!(reassembler
            .receive_chunk(chunks[0].clone())
            .unwrap()
            .is_none());
        let result = reassembler.receive_chunk(chunks[1].clone()).unwrap();
        assert!(result.is_some());
        assert_eq!(result.unwrap(), data);
    }

    #[test]
    fn ignores_duplicate_chunks() {
        let reassembler = SnapshotReassembler::new();
        let data = b"hello";
        let chunks = [
            make_chunk("ckpt1", 0, 2, &data[0..3]),
            make_chunk("ckpt1", 1, 2, &data[3..]),
        ];

        reassembler.receive_chunk(chunks[0].clone()).unwrap();
        // 重复发送第一个分片
        reassembler.receive_chunk(chunks[0].clone()).unwrap();
        let result = reassembler.receive_chunk(chunks[1].clone()).unwrap();
        assert!(result.is_some());
        assert_eq!(result.unwrap(), data);
    }

    #[test]
    fn rejects_total_mismatch() {
        let reassembler = SnapshotReassembler::new();
        reassembler
            .receive_chunk(make_chunk("ckpt1", 0, 3, b"abc"))
            .unwrap();
        let result = reassembler.receive_chunk(make_chunk("ckpt1", 1, 2, b"de"));
        assert!(result.is_err());
    }

    #[test]
    fn rejects_out_of_bounds_index() {
        let reassembler = SnapshotReassembler::new();
        let result = reassembler.receive_chunk(make_chunk("ckpt1", 5, 3, b"abc"));
        assert!(result.is_err());
    }

    #[test]
    fn progress_tracking() {
        let reassembler = SnapshotReassembler::new();
        reassembler
            .receive_chunk(make_chunk("ckpt1", 0, 3, b"abc"))
            .unwrap();
        reassembler
            .receive_chunk(make_chunk("ckpt1", 1, 3, b"def"))
            .unwrap();

        let (received, total) = reassembler.progress(&CheckpointId::new("ckpt1"));
        assert_eq!(received, 2);
        assert_eq!(total, 3);
    }

    #[test]
    fn cancel_clears_state() {
        let reassembler = SnapshotReassembler::new();
        reassembler
            .receive_chunk(make_chunk("ckpt1", 0, 3, b"abc"))
            .unwrap();
        assert_eq!(reassembler.progress(&CheckpointId::new("ckpt1")).0, 1);

        reassembler.cancel(&CheckpointId::new("ckpt1"));
        assert_eq!(reassembler.progress(&CheckpointId::new("ckpt1")).0, 0);
    }
}
