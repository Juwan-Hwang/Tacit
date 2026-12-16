//! DocStore：文档状态管理器。
//!
//! 持有 MetaDoc 与 BlockDocCache，协调与 Store 的持久化。
//! SyncEngine 通过 DocStore 操作文档状态，不直接接触 LoroDoc。
//!
//! 职责：
//! - 打开/恢复文档（MetaDoc + BlockDoc）
//! - 应用本地编辑，产生 delta
//! - 导入远端 delta/snapshot
//! - 导出 delta/snapshot 供传输
//! - 与 Store 协调持久化 frontier/snapshot

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use parking_lot::Mutex;
use tacit_core::{
    ApplyResult, BlockId, BlockKind, BlockRecord, CoreError, CoreResult, DocId, Frontier,
    ImportResult, PeerId,
};
use tacit_crdt::{BlockDoc, BlockDocCache, MetaDoc};
use tacit_store::{dao, Store};
use tracing::debug;

use tacit_core::CheckpointId;

/// 文档状态管理器。
///
/// 每个 doc 对应一个 MetaDoc（常驻内存）和若干 BlockDoc（LRU 缓存）。
/// 持久化层通过 [`Store`] 协调，frontier/snapshot 落 SQLite。
pub struct DocStore {
    peer_id: PeerId,
    store: Store,
    cache: BlockDocCache,
    /// doc_id -> MetaDoc。常驻内存。
    metas: Mutex<HashMap<DocId, Arc<MetaDoc>>>,
    /// 脏 block 集合：(doc_id, block_id) — 已编辑但未持久化 snapshot 的 block。
    /// apply_local_edit 时标记，flush_dirty_blocks 时批量写入并清空。
    dirty_blocks: Mutex<HashSet<(DocId, BlockId)>>,
}

impl DocStore {
    /// 创建 DocStore。
    pub fn new(peer_id: PeerId, store: Store, cache_capacity: usize) -> Self {
        Self {
            peer_id,
            store,
            cache: BlockDocCache::new(cache_capacity),
            metas: Mutex::new(HashMap::new()),
            dirty_blocks: Mutex::new(HashSet::new()),
        }
    }

    /// 本设备 PeerId。
    pub fn peer_id(&self) -> &PeerId {
        &self.peer_id
    }

    /// BlockDoc 缓存键：`<doc_id 字节长度>:<doc_id><block_id>`。
    ///
    /// 0.1.x 只用 block_id 作键，不同文档里同名 block（例如都叫 `b1`）会在缓存中
    /// 互相覆盖，导致读写到错误文档的数据。长度前缀保证编码无歧义、可逆。
    fn cache_key(doc_id: &DocId, block_id: &BlockId) -> BlockId {
        BlockId::new(format!(
            "{}:{}{}",
            doc_id.as_str().len(),
            doc_id.as_str(),
            block_id.as_str()
        ))
    }

    fn parse_cache_key(key: &BlockId) -> Option<(DocId, BlockId)> {
        let k = key.as_str();
        let (len, rest) = k.split_once(':')?;
        let len: usize = len.parse().ok()?;
        if !rest.is_char_boundary(len) {
            return None;
        }
        let (doc, block) = rest.split_at(len);
        Some((DocId::new(doc), BlockId::new(block)))
    }

    fn cache_get(&self, doc_id: &DocId, block_id: &BlockId) -> Option<Arc<BlockDoc>> {
        self.cache.get(&Self::cache_key(doc_id, block_id))
    }

    fn cache_remove(&self, doc_id: &DocId, block_id: &BlockId) {
        self.cache.remove(&Self::cache_key(doc_id, block_id));
    }

    /// 插入缓存，并保证**脏 block 不会因 LRU 淘汰而丢失编辑**。
    ///
    /// 0.1.x 忽略了 `insert` 返回的被淘汰条目，而 `flush_dirty_blocks` 只持久化仍在
    /// 缓存中的脏 block——一个已编辑但未 flush 的 block 被挤出缓存后，其编辑永久丢失。
    fn cache_insert(
        &self,
        doc_id: &DocId,
        block_id: &BlockId,
        block: Arc<BlockDoc>,
    ) -> CoreResult<()> {
        // 即将触发淘汰时先把所有脏 block 落盘，这样被淘汰者一定是干净的。
        if self.cache.len() >= self.cache.capacity() && self.has_dirty_blocks() {
            self.flush_dirty_blocks()?;
        }
        let evicted = self.cache.insert(Self::cache_key(doc_id, block_id), block);
        if let Some((key, evicted_doc)) = evicted {
            // DocStore 以 SQLite 为准，缓存的冷 snapshot 只会白占内存。
            self.cache.discard_cold(&key);
            if let Some((ed, eb)) = Self::parse_cache_key(&key) {
                // 兜底：flush 与 insert 之间若有其他线程把被淘汰者标脏，这里同步落盘。
                let was_dirty = self.dirty_blocks.lock().remove(&(ed.clone(), eb.clone()));
                if was_dirty {
                    let snap = evicted_doc.export_snapshot()?;
                    let conn = self.store.conn();
                    if let Err(e) = dao::insert_snapshot(
                        &conn,
                        &ed,
                        &CheckpointId::new(eb.as_str()),
                        &snap,
                        tacit_core::SnapshotKind::Full,
                        SystemTime::now(),
                    ) {
                        drop(conn);
                        tracing::error!(doc = %ed, block = %eb, error = %e, "被淘汰的脏 block 落盘失败，放回缓存");
                        self.dirty_blocks.lock().insert((ed.clone(), eb.clone()));
                        self.cache.insert(key, evicted_doc);
                        return Err(e);
                    }
                }
            }
        }
        Ok(())
    }

    /// 底层 Store 引用。
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// 获取文档的 kind（从 documents 表读取，避免硬编码）。
    fn doc_kind(&self, doc_id: &DocId) -> CoreResult<String> {
        let conn = self.store.conn();
        let rec = dao::get_doc(&conn, doc_id)?
            .ok_or_else(|| CoreError::DocNotFound(doc_id.to_string()))?;
        Ok(rec.kind)
    }

    /// 创建新文档。
    pub fn create_doc(&self, doc_id: DocId, kind: &str) -> CoreResult<()> {
        let meta = MetaDoc::new(doc_id.clone(), &self.peer_id)?;
        // kind 写入 MetaDoc：既让其他设备能还原文档类型，也保证空文档有 op 可同步。
        meta.set_doc_kind(kind)?;
        let frontier = meta.frontier()?;
        let snap = meta.export_snapshot()?;
        // doc 记录与 meta snapshot 原子落盘（0.1.x 不写 snapshot，重启后丢失 meta）。
        self.store.transaction(|conn| {
            dao::insert_snapshot(
                conn,
                &doc_id,
                &CheckpointId::new("meta"),
                &snap,
                tacit_core::SnapshotKind::Full,
                SystemTime::now(),
            )?;
            dao::upsert_doc(
                conn,
                &dao::DocRecord {
                    doc_id: doc_id.clone(),
                    kind: kind.to_string(),
                    current_frontier: frontier,
                    updated_at: SystemTime::now(),
                    current_snapshot_id: None,
                },
            )?;
            Ok(())
        })?;
        self.metas.lock().insert(doc_id, Arc::new(meta));
        Ok(())
    }

    /// 打开文档（从 store 恢复或返回已缓存的 MetaDoc）。
    pub fn open_doc(&self, doc_id: &DocId) -> CoreResult<Arc<MetaDoc>> {
        // 先查内存
        if let Some(meta) = self.metas.lock().get(doc_id) {
            return Ok(meta.clone());
        }
        // 从 store 恢复
        let conn = self.store.conn();
        let _doc_rec = dao::get_doc(&conn, doc_id)?
            .ok_or_else(|| CoreError::DocNotFound(doc_id.to_string()))?;
        // Restore the MetaDoc from *its own* snapshot row ("meta"). 0.2 used the most
        // recent snapshot of the document regardless of its id, which after a restart
        // could be a block snapshot: the document then lost its block list until a
        // peer re-sent the MetaDoc (and a device offline at restart could not render it).
        let meta = if let Some((blob, _, _)) =
            dao::get_snapshot(&conn, doc_id, &CheckpointId::new("meta"))?
        {
            MetaDoc::from_snapshot(doc_id.clone(), &self.peer_id, &blob)?
        } else {
            // 无 snapshot，创建空 MetaDoc
            MetaDoc::new(doc_id.clone(), &self.peer_id)?
        };
        let meta = Arc::new(meta);
        self.metas.lock().insert(doc_id.clone(), meta.clone());
        Ok(meta)
    }

    /// 创建新 block。
    ///
    /// 事务边界：先创建并持久化 BlockDoc 初始状态，再更新 MetaDoc 引用。
    /// 这样即便崩溃，最多留下可恢复的悬挂引用，而不会丢掉 block 初始数据。
    pub fn create_block(
        &self,
        doc_id: &DocId,
        block_id: BlockId,
        kind: BlockKind,
    ) -> CoreResult<()> {
        let meta = self.open_doc(doc_id)?;
        // 1. 创建 BlockDoc 并导出初始 snapshot
        let block = BlockDoc::new(block_id.clone(), kind, &self.peer_id)?;
        let snap = block.export_snapshot()?;
        // 2. 更新 MetaDoc（内存操作，不持锁）
        meta.add_block(block_id.clone(), kind)?;
        let meta_snap = meta.export_snapshot()?;
        let frontier = meta.frontier()?;
        // 3. 预取 doc kind（避免在持锁期间再次获取锁导致死锁）
        let doc_kind = self.doc_kind(doc_id)?;
        // 4. 在单事务中原子写入：block snapshot + meta snapshot + doc frontier
        self.store.transaction(|conn| {
            dao::insert_snapshot(
                conn,
                doc_id,
                &CheckpointId::new(block_id.as_str()),
                &snap,
                tacit_core::SnapshotKind::Full,
                SystemTime::now(),
            )?;
            dao::insert_snapshot(
                conn,
                doc_id,
                &CheckpointId::new("meta"),
                &meta_snap,
                tacit_core::SnapshotKind::Full,
                SystemTime::now(),
            )?;
            dao::upsert_doc(
                conn,
                &dao::DocRecord {
                    doc_id: doc_id.clone(),
                    kind: doc_kind,
                    current_frontier: frontier,
                    updated_at: SystemTime::now(),
                    current_snapshot_id: None,
                },
            )?;
            Ok(())
        })?;
        // 5. 放入 cache
        self.cache_insert(doc_id, &block_id, Arc::new(block))?;
        Ok(())
    }

    /// 获取 block（从 cache 或 store 恢复）。
    pub fn get_block(&self, doc_id: &DocId, block_id: &BlockId) -> CoreResult<Arc<BlockDoc>> {
        // 先查 cache
        if let Some(block) = self.cache_get(doc_id, block_id) {
            return Ok(block);
        }
        // 从 store 恢复：按 block_id 精确查找 snapshot（避免误读 meta snapshot）
        let conn = self.store.conn();
        let snapshot = dao::get_snapshot(&conn, doc_id, &CheckpointId::new(block_id.as_str()))?;
        drop(conn);
        // 从 MetaDoc 查找 block kind（MetaDoc 是 block 存在性的唯一事实来源）
        let registered = match self.open_doc(doc_id) {
            Ok(meta) => meta
                .list_blocks()?
                .into_iter()
                .find(|b| b.block_id == *block_id)
                .map(|b| b.kind),
            Err(CoreError::DocNotFound(_)) => None,
            Err(e) => return Err(e),
        };
        let not_found = || CoreError::BlockNotFound {
            doc_id: doc_id.to_string(),
            block_id: block_id.to_string(),
        };
        let block = match (snapshot, registered) {
            (Some((blob, _, _)), kind) => BlockDoc::from_snapshot(
                block_id.clone(),
                kind.unwrap_or(BlockKind::Text),
                &self.peer_id,
                &blob,
            )?,
            // MetaDoc 已登记但还没有任何内容（远端新建的空 block）：实例化为空 block。
            (None, Some(kind)) => BlockDoc::new(block_id.clone(), kind, &self.peer_id)?,
            (None, None) => return Err(not_found()),
        };
        let block = Arc::new(block);
        self.cache_insert(doc_id, block_id, block.clone())?;
        Ok(block)
    }

    /// 应用本地编辑到 block。
    ///
    /// 写放大优化：仅更新 frontier（轻量 DB 写），block snapshot 延迟到 flush_dirty_blocks 时批量写入。
    /// 调用方应在同步前或定期调用 flush_dirty_blocks 确保持久化。
    pub fn apply_local_edit(
        &self,
        doc_id: &DocId,
        block_id: &BlockId,
        edit_bytes: &[u8],
    ) -> CoreResult<ApplyResult> {
        let block = self.get_block(doc_id, block_id)?;
        let result = block.apply_edit(edit_bytes)?;
        // 更新 doc frontier（轻量 DB 写，仅更新 frontier 记录）
        let meta = self.open_doc(doc_id)?;
        let meta_frontier = meta.frontier()?;
        let mut frontier = meta_frontier;
        frontier.merge(&result.new_frontier);
        // 预取 doc kind（避免在持锁期间再次获取锁导致死锁）
        let doc_kind = self.doc_kind(doc_id)?;
        // 仅更新 frontier，不写 block snapshot（延迟到 flush）
        self.store.transaction(|conn| {
            dao::upsert_doc(
                conn,
                &dao::DocRecord {
                    doc_id: doc_id.clone(),
                    kind: doc_kind,
                    current_frontier: frontier,
                    updated_at: SystemTime::now(),
                    current_snapshot_id: None,
                },
            )?;
            Ok(())
        })?;
        // 标记 block 为脏（待 flush）
        self.dirty_blocks
            .lock()
            .insert((doc_id.clone(), block_id.clone()));
        Ok(result)
    }

    /// 刷新所有脏 block：批量持久化 snapshot 并清空脏标记。
    ///
    /// 应在同步前或定期调用，确保编辑不丢失。
    /// 返回刷新的 block 数量。
    pub fn flush_dirty_blocks(&self) -> CoreResult<usize> {
        let dirty: Vec<(DocId, BlockId)> = {
            let mut dirty = self.dirty_blocks.lock();
            if dirty.is_empty() {
                return Ok(0);
            }
            dirty.drain().collect()
        };

        let count = dirty.len();
        if count == 0 {
            return Ok(0);
        }

        // 批量写入所有脏 block 的 snapshot
        self.store.transaction(|conn| {
            for (doc_id, block_id) in &dirty {
                if let Some(block) = self.cache_get(doc_id, block_id) {
                    let snap = block.export_snapshot()?;
                    dao::insert_snapshot(
                        conn,
                        doc_id,
                        &CheckpointId::new(block_id.as_str()),
                        &snap,
                        tacit_core::SnapshotKind::Full,
                        SystemTime::now(),
                    )?;
                }
            }
            Ok(())
        })?;

        tracing::debug!(flushed = count, "已刷新脏 block snapshot");
        Ok(count)
    }

    /// 检查是否有未持久化的脏 block。
    pub fn has_dirty_blocks(&self) -> bool {
        !self.dirty_blocks.lock().is_empty()
    }

    /// 导入远端 block delta/snapshot。
    pub fn import_block(
        &self,
        doc_id: &DocId,
        block_id: &BlockId,
        bytes: &[u8],
    ) -> CoreResult<ImportResult> {
        let (block, newly_created) = match self.get_block(doc_id, block_id) {
            Ok(b) => (b, false),
            Err(CoreError::BlockNotFound { .. }) => {
                // 远端新建的 block：只有 MetaDoc 已登记过它，才按登记的类型在本地实例化。
                // 未登记的 block 返回 BlockNotFound，由 PendingBlockFetch 在 meta 同步后重拉。
                let kind = self
                    .open_doc(doc_id)?
                    .list_blocks()?
                    .into_iter()
                    .find(|b| b.block_id == *block_id)
                    .map(|b| b.kind)
                    .ok_or_else(|| CoreError::BlockNotFound {
                        doc_id: doc_id.to_string(),
                        block_id: block_id.to_string(),
                    })?;
                let block = Arc::new(BlockDoc::new(block_id.clone(), kind, &self.peer_id)?);
                (block, true)
            }
            Err(e) => return Err(e),
        };
        let result = block.import(bytes)?;
        if newly_created {
            if !result.changed {
                // 空导入不落地，避免为不存在的数据创建空 block。
                return Ok(result);
            }
            self.cache_insert(doc_id, block_id, block.clone())?;
        }
        if result.changed {
            // 持久化更新后的 snapshot
            let snap = block.export_snapshot()?;
            let conn = self.store.conn();
            dao::insert_snapshot(
                &conn,
                doc_id,
                &CheckpointId::new(block_id.as_str()),
                &snap,
                tacit_core::SnapshotKind::Full,
                SystemTime::now(),
            )?;
        }
        Ok(result)
    }

    /// 批量导入多个 block delta/snapshot。
    ///
    /// 在单个事务中持久化所有变更的 block snapshot，减少事务开销。
    /// 适用于大量 block 追赶场景（如长时间离线后恢复）。
    ///
    /// 返回每个 block 的导入结果，顺序与输入一致。
    pub fn import_blocks_batch(
        &self,
        doc_id: &DocId,
        blocks: &[(BlockId, Vec<u8>)],
    ) -> CoreResult<Vec<ImportResult>> {
        // 1. 逐个导入 delta（CRDT 操作，不涉及 I/O）
        //    同时保存旧 snapshot，以便任意阶段失败时回滚内存状态
        //    使用 HashMap 去重：同一 block 在批次中出现多次时，只保留最终 snapshot
        let mut results = Vec::with_capacity(blocks.len());
        let mut changed_blocks: std::collections::HashMap<BlockId, Vec<u8>> =
            std::collections::HashMap::new();
        // rollback_list 记录所有「尝试过导入」的 block_id。
        // 回滚时直接清除缓存条目，无需保存旧 snapshot。
        let mut rollback_list: Vec<BlockId> = Vec::new();

        // 闭包：回滚已变更的 block 内存状态
        // 事务已回滚，DB 仍保持正确的历史状态，直接清除缓存条目即可，
        // 下次访问时从 DB 重新加载。
        // 回滚会丢弃缓存中的 BlockDoc：先把脏 block 落盘，避免回滚吞掉未持久化的本地编辑。
        self.flush_dirty_blocks()?;
        let rollback_memory = |targets: &[BlockId]| {
            for block_id in targets {
                self.cache_remove(doc_id, block_id);
                tracing::debug!(block_id = %block_id, "已清除缓存以回滚内存状态");
            }
        };

        // 内存导入阶段：若中途任一 block 导入或导出失败，回滚所有已尝试的 block
        for (block_id, bytes) in blocks {
            let block = match self.get_block(doc_id, block_id) {
                Ok(b) => b,
                Err(e) => {
                    tracing::error!(
                        doc_id = %doc_id, error = %e,
                        "批量导入获取 block 失败，正在回滚已变更的内存状态"
                    );
                    rollback_memory(&rollback_list);
                    return Err(e);
                }
            };
            // 在 import 之前就记录，确保即使 import 失败也能回滚
            rollback_list.push(block_id.clone());

            let result = match block.import(bytes) {
                Ok(r) => r,
                Err(e) => {
                    tracing::error!(
                        doc_id = %doc_id, error = %e,
                        "批量导入 CRDT 内存导入失败，正在回滚已变更的内存状态"
                    );
                    rollback_memory(&rollback_list);
                    return Err(e);
                }
            };
            if result.changed {
                let new_snap = match block.export_snapshot() {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::error!(
                            doc_id = %doc_id, error = %e,
                            "导出 snapshot 失败，正在回滚已变更的内存状态"
                        );
                        rollback_memory(&rollback_list);
                        return Err(e);
                    }
                };
                // 仅保留最新 snapshot（同 block 多次出现时覆盖）
                changed_blocks.insert(block_id.clone(), new_snap);
            }
            results.push(result);
        }

        // 2. 在单个事务中批量持久化所有变更的 snapshot（每个 block 仅写一次）
        if !changed_blocks.is_empty() {
            if let Err(e) = self.store.transaction(|conn| {
                for (block_id, snap) in &changed_blocks {
                    dao::insert_snapshot(
                        conn,
                        doc_id,
                        &CheckpointId::new(block_id.as_str()),
                        snap,
                        tacit_core::SnapshotKind::Full,
                        SystemTime::now(),
                    )?;
                }
                Ok(())
            }) {
                // DB 写入失败：用 rollback_list 回滚所有已导入的 block
                tracing::error!(
                    doc_id = %doc_id, error = %e,
                    "批量导入 DB 写入失败，正在回滚内存状态"
                );
                rollback_memory(&rollback_list);
                return Err(e);
            }
            tracing::debug!(
                doc_id = %doc_id,
                total = blocks.len(),
                changed = changed_blocks.len(),
                "批量导入完成"
            );
        }

        Ok(results)
    }

    /// 导入远端 MetaDoc delta/snapshot。
    pub fn import_meta(&self, doc_id: &DocId, bytes: &[u8]) -> CoreResult<ImportResult> {
        let (meta, is_new) = match self.open_doc(doc_id) {
            Ok(m) => (m, false),
            // 其他设备创建的文档：先在内存里导入，确认内容有效后再落地。
            Err(CoreError::DocNotFound(_)) => {
                (Arc::new(MetaDoc::new(doc_id.clone(), &self.peer_id)?), true)
            }
            Err(e) => return Err(e),
        };
        let result = meta.import(bytes)?;
        if result.changed {
            // 持久化 meta snapshot
            let snap = meta.export_snapshot()?;
            let frontier = meta.frontier()?;
            // 预取 doc kind（避免在持锁期间再次获取锁导致死锁）
            let doc_kind = if is_new {
                meta.doc_kind().unwrap_or_else(|| "unknown".to_string())
            } else {
                self.doc_kind(doc_id)?
            };
            // 在单事务中原子写入 meta snapshot + doc frontier
            self.store.transaction(|conn| {
                dao::insert_snapshot(
                    conn,
                    doc_id,
                    &CheckpointId::new("meta"),
                    &snap,
                    tacit_core::SnapshotKind::Full,
                    SystemTime::now(),
                )?;
                dao::upsert_doc(
                    conn,
                    &dao::DocRecord {
                        doc_id: doc_id.clone(),
                        kind: doc_kind,
                        current_frontier: frontier,
                        updated_at: SystemTime::now(),
                        current_snapshot_id: None,
                    },
                )?;
                Ok(())
            })?;
            if is_new {
                tracing::info!(doc = %doc_id, "从远端创建本地文档");
                self.metas
                    .lock()
                    .entry(doc_id.clone())
                    .or_insert_with(|| meta.clone());
            }
        }
        Ok(result)
    }

    /// 导出 block 自指定 frontier 之后的 delta。
    pub fn export_block_delta(
        &self,
        doc_id: &DocId,
        block_id: &BlockId,
        since: &Frontier,
    ) -> CoreResult<Vec<u8>> {
        let block = self.get_block(doc_id, block_id)?;
        block.export_delta_since(since)
    }

    /// 导出 MetaDoc 自指定 frontier 之后的 delta。
    pub fn export_meta_delta(&self, doc_id: &DocId, since: &Frontier) -> CoreResult<Vec<u8>> {
        let meta = self.open_doc(doc_id)?;
        meta.export_delta_since(since)
    }

    /// 导出 block 完整 snapshot。
    pub fn export_block_snapshot(&self, doc_id: &DocId, block_id: &BlockId) -> CoreResult<Vec<u8>> {
        let block = self.get_block(doc_id, block_id)?;
        block.export_snapshot()
    }

    /// 导出 MetaDoc 完整 snapshot。
    pub fn export_meta_snapshot(&self, doc_id: &DocId) -> CoreResult<Vec<u8>> {
        let meta = self.open_doc(doc_id)?;
        meta.export_snapshot()
    }

    /// 导出 block 的 shallow snapshot（用于 stale 追赶）。
    pub fn export_block_shallow(
        &self,
        doc_id: &DocId,
        block_id: &BlockId,
        at: &Frontier,
    ) -> CoreResult<Vec<u8>> {
        let block = self.get_block(doc_id, block_id)?;
        block.export_shallow_snapshot(at)
    }

    /// 获取 MetaDoc 当前 frontier。
    pub fn meta_frontier(&self, doc_id: &DocId) -> CoreResult<Frontier> {
        let meta = self.open_doc(doc_id)?;
        meta.frontier()
    }

    /// Complete version vector of the MetaDoc.
    pub fn meta_vv(&self, doc_id: &DocId) -> CoreResult<Frontier> {
        Ok(self.open_doc(doc_id)?.version_vector())
    }

    /// Complete version vector of a block.
    ///
    /// Uses the cached `BlockDoc` when present; otherwise decodes only the oplog header
    /// of the persisted snapshot, so computing digests for every block does not churn
    /// the LRU cache. (Dirty blocks are always cached: a dirty block is flushed before
    /// it can be evicted, so the persisted snapshot of an uncached block is current.)
    /// A block registered in the MetaDoc without any content yields an empty vector.
    pub fn block_vv(&self, doc_id: &DocId, block_id: &BlockId) -> CoreResult<Frontier> {
        if let Some(block) = self.cache_get(doc_id, block_id) {
            return Ok(block.version_vector());
        }
        let snapshot = {
            let conn = self.store.conn();
            dao::get_snapshot(&conn, doc_id, &CheckpointId::new(block_id.as_str()))?
        };
        if let Some((blob, _, _)) = snapshot {
            if let Ok(vv) = tacit_crdt::snapshot_version_vector(&blob) {
                return Ok(vv);
            }
        }
        // Not decodable from the header (or no snapshot yet): fall back to loading it.
        Ok(self.get_block(doc_id, block_id)?.version_vector())
    }

    /// Version-vector digest of a document: MetaDoc vv and the vv of every active
    /// block, sorted by block id.
    pub fn doc_digest(&self, doc_id: &DocId) -> CoreResult<(Frontier, Vec<(BlockId, Frontier)>)> {
        let meta_vv = self.meta_vv(doc_id)?;
        let mut blocks = Vec::new();
        for b in self.list_active_blocks(doc_id)? {
            let vv = match self.block_vv(doc_id, &b.block_id) {
                Ok(vv) => vv,
                Err(CoreError::BlockNotFound { .. }) => Frontier::new(),
                Err(e) => return Err(e),
            };
            blocks.push((b.block_id, vv));
        }
        blocks.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
        Ok((meta_vv, blocks))
    }

    /// Hash of [`Self::doc_digest`]: equal hashes mean (up to a 2^-64 collision) that
    /// both devices hold exactly the same operations for the MetaDoc and every active
    /// block. Deterministic across devices and platforms.
    pub fn digest_hash(meta_vv: &Frontier, blocks: &[(BlockId, Frontier)]) -> u64 {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"tacit-digest-v1\0");
        let canon = meta_vv.to_canonical_string();
        h.update((canon.len() as u64).to_be_bytes());
        h.update(canon.as_bytes());
        h.update((blocks.len() as u64).to_be_bytes());
        for (id, vv) in blocks {
            let c = vv.to_canonical_string();
            h.update((id.as_str().len() as u64).to_be_bytes());
            h.update(id.as_str().as_bytes());
            h.update((c.len() as u64).to_be_bytes());
            h.update(c.as_bytes());
        }
        let out = h.finalize();
        u64::from_be_bytes(out[..8].try_into().unwrap_or([0; 8]))
    }

    /// 获取 block 当前 frontier。
    pub fn block_frontier(&self, doc_id: &DocId, block_id: &BlockId) -> CoreResult<Frontier> {
        let block = self.get_block(doc_id, block_id)?;
        block.frontier()
    }

    /// 列出文档的所有 block（含已删除）。
    pub fn list_blocks(&self, doc_id: &DocId) -> CoreResult<Vec<BlockRecord>> {
        let meta = self.open_doc(doc_id)?;
        meta.list_blocks()
    }

    /// 列出所有文档的 ID。
    ///
    /// 供首屏恢复冷文档追赶阶段遍历所有文档使用。
    pub fn list_doc_ids(&self) -> CoreResult<Vec<DocId>> {
        let conn = self.store.conn();
        let docs = dao::list_docs(&conn)?;
        Ok(docs.into_iter().map(|d| d.doc_id).collect())
    }

    /// 列出文档的活跃 block（未删除）。
    pub fn list_active_blocks(&self, doc_id: &DocId) -> CoreResult<Vec<BlockRecord>> {
        let meta = self.open_doc(doc_id)?;
        meta.list_active_blocks()
    }

    /// 软删除 block。
    pub fn soft_delete_block(&self, doc_id: &DocId, block_id: &BlockId) -> CoreResult<()> {
        let meta = self.open_doc(doc_id)?;
        meta.soft_delete(block_id)?;
        let frontier = meta.frontier()?;
        // 持久化 MetaDoc snapshot（确保删除状态可恢复）
        let meta_snap = meta.export_snapshot()?;
        // 预取 doc kind（避免在持锁期间再次获取锁导致死锁）
        let doc_kind = self.doc_kind(doc_id)?;
        self.store.transaction(|conn| {
            dao::insert_snapshot(
                conn,
                doc_id,
                &CheckpointId::new("meta"),
                &meta_snap,
                tacit_core::SnapshotKind::Full,
                SystemTime::now(),
            )?;
            dao::upsert_doc(
                conn,
                &dao::DocRecord {
                    doc_id: doc_id.clone(),
                    kind: doc_kind,
                    current_frontier: frontier,
                    updated_at: SystemTime::now(),
                    current_snapshot_id: None,
                },
            )?;
            Ok(())
        })?;
        Ok(())
    }

    /// 获取文档渲染模型：返回视口内 block 的渲染数据。
    ///
    /// 若 `viewport` 为 None，返回所有活跃 block。
    /// 用于 UI 层渲染文档内容。
    pub fn get_render_model(
        &self,
        doc_id: &DocId,
        viewport: Option<tacit_core::Viewport>,
    ) -> CoreResult<tacit_core::RenderModel> {
        let blocks = self.list_active_blocks(doc_id)?;
        let selected: Vec<_> = match viewport {
            Some(vp) => blocks
                .into_iter()
                .skip(vp.start_block)
                .take(vp.block_count)
                .collect(),
            None => blocks,
        };
        let mut renders = Vec::with_capacity(selected.len());
        for block_rec in selected {
            let block = self.get_block(doc_id, &block_rec.block_id)?;
            let render_bytes = block.export_render_bytes()?;
            renders.push(tacit_core::BlockRender {
                block_id: block_rec.block_id,
                kind: block_rec.kind,
                render_bytes: bytes::Bytes::from(render_bytes),
            });
        }
        Ok(tacit_core::RenderModel {
            doc_id: doc_id.clone(),
            blocks: renders,
        })
    }

    /// 启动冷 block snapshot 后台 GC task。
    ///
    /// 定期清理 `BlockDocCache.cold` 中过期的 snapshot，防止内存无限增长。
    ///
    /// - `max_age`：冷 snapshot 最大保留时间（超过则被清理）。
    /// - `interval`：GC 执行间隔。
    ///
    /// 返回 `JoinHandle`，调用方可通过 `abort()` 停止 GC。
    ///
    /// # 示例
    /// ```ignore
    /// let doc_store = Arc::new(DocStore::new(...));
    /// let _gc = doc_store.spawn_cold_gc(Duration::from_secs(300), Duration::from_secs(60));
    /// ```
    pub fn spawn_cold_gc(
        self: &Arc<Self>,
        max_age: Duration,
        interval: Duration,
    ) -> tokio::task::JoinHandle<()> {
        let weak_this = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                // 使用弱引用：当 DocStore 的所有强引用释放后，upgrade 失败，退出循环。
                // 避免后台任务无限持有 Arc 导致内存泄漏。
                if let Some(this) = weak_this.upgrade() {
                    let cleaned = this.cache.cleanup_stale_cold(max_age);
                    if cleaned > 0 {
                        debug!(cleaned, "冷 block GC 清理完成");
                    }
                } else {
                    debug!("DocStore 已释放，停止冷 block GC 后台任务");
                    break;
                }
            }
        })
    }
}
