//! Version-vector reconciliation: delta-on-reconnect, anti-entropy and multi-hop
//! forwarding.
//!
//! # Protocol
//!
//! * **On connect** both sides send a [`SyncDigest`] per document: the complete
//!   version vector (vv) of the MetaDoc and of every active block. The receiver
//!   pushes exactly what the sender is missing (`UpdatesSince(sender vv)`); it never
//!   pulls, because the sender does the same with our digest. A peer whose vv is
//!   empty, or older than a shallow root, gets a snapshot instead of a delta.
//! * **Anti-entropy**: every `anti_entropy_interval` each side sends
//!   [`DigestHashes`] (one 64-bit hash per document). On a mismatch the receiver
//!   answers with its digest and `reply = true`; the peer then pushes what we lack
//!   and replies with its own digest, so one round repairs both directions. Lost
//!   frames (for example during the duplicate-connection grace period) therefore
//!   heal without a reconnect.
//! * **Multi-hop**: an import that changed local state is forwarded to the other
//!   online peers (not back to the source). In a non-fully-connected topology data
//!   flows along every path; anti-entropy is the backstop.
//!
//! The receiver never infers anything from the *absence* of a block in a digest:
//! blocks we hold that the peer has not registered reach it through the MetaDoc
//! (registered-but-empty blocks are fetched by the pending-fetch queue), and blocks
//! it holds that we lack are pushed by the peer when it processes *our* digest.
//!
//! All recorded peer vectors are lower bounds of what the peer holds, so a delta
//! exported from them may be redundant but is never missing operations.

use std::time::{Duration, Instant};

use tacit_core::{BlockId, CoreError, CoreResult, DocId, Frontier, FrontierOps, PeerId, Priority};
use tacit_transport::{
    BlockVersion, ControlMsg, DigestHashes, DocHash, PathPreference, SyncDigest,
};
use tracing::{debug, warn};

use super::{DefaultSyncEngine, SyncAction};
use crate::doc_store::DocStore;

impl DefaultSyncEngine {
    /// Queue a digest of every local document for `peer`.
    ///
    /// The first digest after a (re)connect needs no reply: the peer sends its own
    /// digest on connect as well (or answers ours, see [`Self::handle_sync_digest`]).
    /// A later explicit sync asks for a reply so that it is bidirectional.
    pub(super) fn send_all_digests(&self, peer_id: &PeerId) -> CoreResult<()> {
        let reply = !self.digest_sent.lock().insert(peer_id.clone());
        let docs = self.doc_store.list_doc_ids()?;
        for doc_id in docs {
            if let Err(e) = self.send_digest(peer_id, &doc_id, reply) {
                if is_fatal(&e) {
                    return Err(e);
                }
                warn!(peer = %peer_id, doc = %doc_id, error = %e, "building digest failed");
            }
        }
        // Store-and-forward entries only name (doc, block); the digest exchange above
        // reconciles from actual state, so every pending entry for this peer is
        // superseded. Without this, the sync_log grows forever on the runtime path.
        if let Ok(records) = self.store_forward.list_undelivered(peer_id) {
            if !records.is_empty() {
                let ids: Vec<&str> = records.iter().map(|r| r.entry_id.as_str()).collect();
                if let Err(e) = self
                    .store_forward
                    .mark_delivered_and_acknowledged_batch(&ids)
                {
                    debug!(peer = %peer_id, error = %e, "marking superseded sync_log entries failed");
                }
            }
        }
        self.schedule_anti_entropy(peer_id, self.config.anti_entropy_initial_delay);
        Ok(())
    }

    /// Queue the digest of one document for `peer`.
    pub(super) fn send_digest(
        &self,
        peer_id: &PeerId,
        doc_id: &DocId,
        reply: bool,
    ) -> CoreResult<()> {
        let (meta_vv, blocks) = self.doc_store.doc_digest(doc_id)?;
        let blocks = blocks
            .into_iter()
            .map(|(id, vv)| BlockVersion { block_id: id.0, vv })
            .collect();
        for (i, mut part) in SyncDigest::split(doc_id.clone(), meta_vv, blocks, false)
            .into_iter()
            .enumerate()
        {
            // Ask for a reply once per document, not once per part.
            part.reply = reply && i == 0;
            self.push_action(SyncAction::SendControl {
                peer_id: peer_id.clone(),
                msg: ControlMsg::SyncDigest(part),
                priority: Priority::High,
            });
        }
        Ok(())
    }

    /// Process a peer's digest: push whatever it is missing.
    pub fn handle_sync_digest(&self, peer_id: &PeerId, digest: &SyncDigest) -> CoreResult<()> {
        // The peer started a reconciliation we have not answered yet (e.g. only one
        // side observed the connection): send ours, so it can push what we lack.
        if !self.digest_sent.lock().contains(peer_id) {
            self.send_all_digests(peer_id)?;
        }
        let doc_id = &digest.doc_id;
        let local_meta_vv = match self.doc_store.meta_vv(doc_id) {
            Ok(vv) => vv,
            Err(CoreError::DocNotFound(_)) => {
                // A document we have never seen: ask for its MetaDoc (snapshot). Its
                // blocks are then fetched by the pending-fetch queue on import.
                if !digest.meta_vv.is_empty() {
                    self.push_action(SyncAction::RequestDelta {
                        peer_id: peer_id.clone(),
                        doc_id: doc_id.clone(),
                        block_id: None,
                        since: Frontier::new(),
                        priority: Priority::High,
                    });
                }
                return Ok(());
            }
            Err(e) => return Err(e),
        };

        // Record what the peer holds (exact at the time it was sent: a lower bound now).
        {
            let mut states = self.peer_states.lock();
            if let Some(s) = states.get_mut(peer_id) {
                s.meta_frontiers
                    .insert(doc_id.clone(), digest.meta_vv.clone());
                for b in &digest.blocks {
                    s.block_frontiers.insert(
                        (doc_id.clone(), BlockId::new(b.block_id.clone())),
                        b.vv.clone(),
                    );
                }
            }
        }

        if !digest.meta_vv.covers(&local_meta_vv) {
            let bytes = export_or_snapshot(
                &digest.meta_vv,
                || self.doc_store.export_meta_delta(doc_id, &digest.meta_vv),
                || self.doc_store.export_meta_snapshot(doc_id),
            )?;
            self.push_data(peer_id, doc_id, None, bytes);
        }

        for b in &digest.blocks {
            let block_id = BlockId::new(b.block_id.clone());
            let local_vv = match self.doc_store.block_vv(doc_id, &block_id) {
                Ok(vv) => vv,
                // Not registered here yet: it arrives with the MetaDoc.
                Err(CoreError::BlockNotFound { .. }) => continue,
                Err(e) => return Err(e),
            };
            tracing::trace!(
                peer = %peer_id, doc = %doc_id, block = %block_id,
                local = %local_vv.to_canonical_string(), remote = %b.vv.to_canonical_string(),
                "digest compare"
            );
            if local_vv.is_empty() || b.vv.covers(&local_vv) {
                continue;
            }
            let bytes = export_or_snapshot(
                &b.vv,
                || self.doc_store.export_block_delta(doc_id, &block_id, &b.vv),
                || self.doc_store.export_block_snapshot(doc_id, &block_id),
            )?;
            self.push_data(peer_id, doc_id, Some(block_id), bytes);
        }

        if digest.reply {
            self.send_digest(peer_id, doc_id, false)?;
        }
        Ok(())
    }

    /// Run due anti-entropy rounds: send [`DigestHashes`] to every online peer whose
    /// round is due. Hashes are computed once per call and shared by all due peers.
    pub fn anti_entropy_tick(&self, now: Instant) -> CoreResult<()> {
        if self.config.anti_entropy_interval.is_zero() {
            return Ok(());
        }
        let due: Vec<PeerId> = {
            let online = self.online_peers();
            let mut sched = self.anti_entropy_due.lock();
            let mut due = Vec::new();
            for p in online {
                let at = sched
                    .entry(p.clone())
                    .or_insert(now + self.config.anti_entropy_initial_delay);
                if *at <= now {
                    *at = now + jitter(self.config.anti_entropy_interval);
                    due.push(p);
                }
            }
            due
        };
        if due.is_empty() {
            return Ok(());
        }
        let hashes = self.local_digest_hashes()?;
        let parts = DigestHashes::split(hashes);
        for peer in due {
            for part in &parts {
                self.push_action(SyncAction::SendControl {
                    peer_id: peer.clone(),
                    msg: ControlMsg::DigestHashes(part.clone()),
                    priority: Priority::Low,
                });
            }
        }
        Ok(())
    }

    /// Process an anti-entropy probe.
    pub fn handle_digest_hashes(&self, peer_id: &PeerId, msg: &DigestHashes) -> CoreResult<()> {
        for DocHash { doc_id, hash } in &msg.docs {
            match self.doc_store.doc_digest(doc_id) {
                Ok((meta_vv, blocks)) => {
                    if DocStore::digest_hash(&meta_vv, &blocks) == *hash {
                        // The peer holds exactly what we hold: record it so local edits
                        // go out as minimal deltas.
                        let mut states = self.peer_states.lock();
                        if let Some(s) = states.get_mut(peer_id) {
                            s.meta_frontiers.insert(doc_id.clone(), meta_vv);
                            for (b, vv) in blocks {
                                s.block_frontiers.insert((doc_id.clone(), b), vv);
                            }
                        }
                    } else {
                        debug!(peer = %peer_id, doc = %doc_id, "anti-entropy: digest mismatch");
                        self.send_digest(peer_id, doc_id, true)?;
                    }
                }
                Err(CoreError::DocNotFound(_)) => {
                    self.push_action(SyncAction::RequestDelta {
                        peer_id: peer_id.clone(),
                        doc_id: doc_id.clone(),
                        block_id: None,
                        since: Frontier::new(),
                        priority: Priority::Low,
                    });
                }
                Err(e) if is_fatal(&e) => return Err(e),
                Err(e) => {
                    warn!(peer = %peer_id, doc = %doc_id, error = %e, "anti-entropy digest failed")
                }
            }
        }
        Ok(())
    }

    /// Digest hash of every local document.
    pub fn local_digest_hashes(&self) -> CoreResult<Vec<DocHash>> {
        let mut out = Vec::new();
        for doc_id in self.doc_store.list_doc_ids()? {
            match self.doc_store.doc_digest(&doc_id) {
                Ok((meta_vv, blocks)) => out.push(DocHash {
                    hash: DocStore::digest_hash(&meta_vv, &blocks),
                    doc_id,
                }),
                Err(e) if is_fatal(&e) => return Err(e),
                Err(e) => warn!(doc = %doc_id, error = %e, "digest hash failed"),
            }
        }
        Ok(out)
    }

    /// Forward a change imported from `source` to every other online peer
    /// (multi-hop propagation). Uses each peer's recorded vector as the delta base.
    pub(super) fn forward_remote_change(
        &self,
        doc_id: &DocId,
        block_id: Option<&BlockId>,
        source: &PeerId,
    ) -> CoreResult<()> {
        if !self.config.forward_remote_changes {
            return Ok(());
        }
        let targets: Vec<(PeerId, Frontier)> = {
            let states = self.peer_states.lock();
            states
                .iter()
                .filter(|(p, s)| s.online && *p != source)
                .map(|(p, s)| {
                    let base = match block_id {
                        Some(b) => s
                            .block_frontiers
                            .get(&(doc_id.clone(), b.clone()))
                            .cloned()
                            .unwrap_or_default(),
                        None => s.meta_frontiers.get(doc_id).cloned().unwrap_or_default(),
                    };
                    (p.clone(), base)
                })
                .collect()
        };
        if targets.is_empty() {
            return Ok(());
        }
        let local_vv = match block_id {
            Some(b) => self.doc_store.block_vv(doc_id, b)?,
            None => self.doc_store.meta_vv(doc_id)?,
        };
        for (peer, base) in targets {
            if !base.is_empty() && base.covers(&local_vv) {
                continue;
            }
            let bytes = match block_id {
                Some(b) => export_or_snapshot(
                    &base,
                    || self.doc_store.export_block_delta(doc_id, b, &base),
                    || self.doc_store.export_block_snapshot(doc_id, b),
                )?,
                None => export_or_snapshot(
                    &base,
                    || self.doc_store.export_meta_delta(doc_id, &base),
                    || self.doc_store.export_meta_snapshot(doc_id),
                )?,
            };
            self.push_data(&peer, doc_id, block_id.cloned(), bytes);
        }
        Ok(())
    }

    pub(super) fn schedule_anti_entropy(&self, peer_id: &PeerId, after: Duration) {
        self.anti_entropy_due
            .lock()
            .insert(peer_id.clone(), Instant::now() + after);
    }

    fn push_data(
        &self,
        peer_id: &PeerId,
        doc_id: &DocId,
        block_id: Option<BlockId>,
        bytes: Vec<u8>,
    ) {
        self.push_action(SyncAction::SendData {
            peer_id: peer_id.clone(),
            doc_id: doc_id.clone(),
            block_id,
            bytes,
            priority: Priority::High,
            path: PathPreference::Any,
            entry_id: None,
        });
    }
}

/// Export a delta from `base`, falling back to a snapshot when `base` is empty, when
/// the delta cannot be produced (e.g. `base` predates a shallow root) or is empty.
fn export_or_snapshot(
    base: &Frontier,
    delta: impl FnOnce() -> CoreResult<Vec<u8>>,
    snapshot: impl FnOnce() -> CoreResult<Vec<u8>>,
) -> CoreResult<Vec<u8>> {
    if base.is_empty() {
        return snapshot();
    }
    match delta() {
        Ok(b) if !b.is_empty() => Ok(b),
        Ok(_) => snapshot(),
        Err(e) if is_fatal(&e) => Err(e),
        Err(e) => {
            debug!(error = %e, "delta export failed, sending snapshot");
            snapshot()
        }
    }
}

fn is_fatal(e: &CoreError) -> bool {
    matches!(e, CoreError::Store(_) | CoreError::Internal(_))
}

/// ±20 % jitter so that devices do not probe in lock-step.
fn jitter(d: Duration) -> Duration {
    let pct = 80 + (rand_u32() % 41);
    d * pct / 100
}

fn rand_u32() -> u32 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0),
    );
    h.finish() as u32
}
