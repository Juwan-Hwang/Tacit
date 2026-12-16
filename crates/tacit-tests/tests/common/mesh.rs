//! In-memory multi-node network for reconciliation tests.
//!
//! Every frame goes through the real wire codec (`encode_control` /
//! `encode_data_frame` → `decode_authenticated_frame`), so control-frame size limits
//! and decoding are exercised exactly as on QUIC/relay. Links can be brought up and
//! down (with `PeerOnline` / `PeerOffline` events and loss of in-flight frames), and
//! frames can be dropped at random while a link stays up.

#![allow(dead_code)]

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use parking_lot::Mutex;
use tacit_core::{
    BlockId, BlockKind, ChangeEnvelope, CoreError, CoreResult, DataFrame, DocId, NetworkType,
    PeerId, PeerRecord, Priority, TrustState,
};
use tacit_session::SyncSession;
use tacit_store::Store;
use tacit_sync::{DefaultSyncEngine, DocStore, EngineConfig, SyncEngine};
use tacit_transport::{ControlMsg, PathPreference, SyncTransport, TransportEvent};

pub fn pid(n: u64) -> PeerId {
    PeerId(n.to_string())
}

/// Deterministic xorshift RNG (no external dependency, reproducible failures).
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    pub fn chance(&mut self, p: f64) -> bool {
        (self.next() % 1_000_000) as f64 / 1_000_000.0 < p
    }
}

enum Item {
    Frame { from: PeerId, bytes: Vec<u8> },
    Online(PeerId),
    Offline(PeerId),
}

#[derive(Default)]
pub struct Stats {
    pub data_frames: AtomicU64,
    pub data_bytes: AtomicU64,
    pub control_frames: AtomicU64,
    pub control_bytes: AtomicU64,
    pub dropped: AtomicU64,
}

impl Stats {
    pub fn reset(&self) {
        for c in [
            &self.data_frames,
            &self.data_bytes,
            &self.control_frames,
            &self.control_bytes,
            &self.dropped,
        ] {
            c.store(0, Ordering::SeqCst);
        }
    }
    pub fn data_bytes(&self) -> u64 {
        self.data_bytes.load(Ordering::SeqCst)
    }
}

pub struct Hub {
    queues: Mutex<HashMap<PeerId, VecDeque<Item>>>,
    links: Mutex<BTreeSet<(PeerId, PeerId)>>,
    drop_rate: Mutex<f64>,
    rng: Mutex<Rng>,
    pub stats: Stats,
}

fn key(a: &PeerId, b: &PeerId) -> (PeerId, PeerId) {
    if a <= b {
        (a.clone(), b.clone())
    } else {
        (b.clone(), a.clone())
    }
}

impl Hub {
    pub fn new(seed: u64) -> Arc<Self> {
        Arc::new(Self {
            queues: Mutex::new(HashMap::new()),
            links: Mutex::new(BTreeSet::new()),
            drop_rate: Mutex::new(0.0),
            rng: Mutex::new(Rng::new(seed)),
            stats: Stats::default(),
        })
    }

    pub fn is_linked(&self, a: &PeerId, b: &PeerId) -> bool {
        self.links.lock().contains(&key(a, b))
    }

    pub fn link(&self, a: &PeerId, b: &PeerId) {
        if self.links.lock().insert(key(a, b)) {
            let mut q = self.queues.lock();
            q.entry(a.clone())
                .or_default()
                .push_back(Item::Online(b.clone()));
            q.entry(b.clone())
                .or_default()
                .push_back(Item::Online(a.clone()));
        }
    }

    /// Bring a link down: both ends see `PeerOffline` and frames in flight on it are lost.
    pub fn unlink(&self, a: &PeerId, b: &PeerId) {
        if self.links.lock().remove(&key(a, b)) {
            let mut q = self.queues.lock();
            for (me, other) in [(a, b), (b, a)] {
                let queue = q.entry(me.clone()).or_default();
                queue.retain(|it| !matches!(it, Item::Frame { from, .. } if from == other));
                queue.push_back(Item::Offline(other.clone()));
            }
        }
    }

    pub fn set_drop_rate(&self, p: f64) {
        *self.drop_rate.lock() = p;
    }

    fn send(&self, from: &PeerId, to: &PeerId, bytes: Vec<u8>, data: bool) -> CoreResult<()> {
        if !self.is_linked(from, to) {
            return Err(CoreError::Transport(format!("{from} -> {to}: no link")));
        }
        if data {
            self.stats.data_frames.fetch_add(1, Ordering::SeqCst);
            self.stats
                .data_bytes
                .fetch_add(bytes.len() as u64, Ordering::SeqCst);
        } else {
            self.stats.control_frames.fetch_add(1, Ordering::SeqCst);
            self.stats
                .control_bytes
                .fetch_add(bytes.len() as u64, Ordering::SeqCst);
        }
        let p = *self.drop_rate.lock();
        if p > 0.0 && self.rng.lock().chance(p) {
            // Lost on the wire, but the sender believes it was sent (like a frame lost
            // in a connection that is torn down right after the write).
            self.stats.dropped.fetch_add(1, Ordering::SeqCst);
            return Ok(());
        }
        self.queues
            .lock()
            .entry(to.clone())
            .or_default()
            .push_back(Item::Frame {
                from: from.clone(),
                bytes,
            });
        Ok(())
    }

    fn pop(&self, me: &PeerId) -> Option<Item> {
        self.queues.lock().get_mut(me).and_then(|q| q.pop_front())
    }

    pub fn in_flight(&self) -> usize {
        self.queues.lock().values().map(|q| q.len()).sum()
    }
}

pub struct MeshTransport {
    me: PeerId,
    hub: Arc<Hub>,
}

#[async_trait]
impl SyncTransport for MeshTransport {
    async fn send_data(
        &self,
        peer_id: &PeerId,
        frame: DataFrame,
        _priority: Priority,
        _path: PathPreference,
    ) -> CoreResult<()> {
        let bytes = tacit_transport::encode_data_frame(&frame)
            .map_err(|e| CoreError::Transport(e.to_string()))?;
        self.hub.send(&self.me, peer_id, bytes, true)
    }

    async fn send_control(
        &self,
        peer_id: &PeerId,
        msg: ControlMsg,
        _priority: Priority,
    ) -> CoreResult<()> {
        // A control message that does not fit a frame is a protocol bug: fail loudly.
        let bytes = tacit_transport::encode_control(&msg, 0)
            .unwrap_or_else(|e| panic!("control message does not encode: {e}: {msg:?}"));
        self.hub.send(&self.me, peer_id, bytes, false)
    }

    async fn reconnect_peer(&self, _peer_id: &PeerId) -> CoreResult<()> {
        Ok(())
    }

    async fn notify_network_changed(&self, _online: bool, _net: NetworkType) -> CoreResult<()> {
        Ok(())
    }
}

/// (doc id, digest hash, [(block id, rendered text)])
pub type DocState = (String, u64, Vec<(String, String)>);

pub struct Node {
    pub id: PeerId,
    pub ds: Arc<DocStore>,
    pub engine: Arc<DefaultSyncEngine>,
    pub session: SyncSession,
}

impl Node {
    /// Create a local document with the given blocks.
    pub fn create_doc(&self, doc: &str, blocks: &[&str]) {
        let doc_id = DocId::new(doc);
        self.ds.create_doc(doc_id.clone(), "note").unwrap();
        self.notify(&doc_id, None);
        for b in blocks {
            self.create_block(doc, b);
        }
    }

    pub fn create_block(&self, doc: &str, block: &str) {
        let doc_id = DocId::new(doc);
        self.ds
            .create_block(&doc_id, BlockId::new(block), BlockKind::Text)
            .unwrap();
        self.notify(&doc_id, None);
    }

    /// Append text to a block, the way `TacitEngine::apply_user_edit` does.
    pub fn edit(&self, doc: &str, block: &str, text: &str) {
        let doc_id = DocId::new(doc);
        let block_id = BlockId::new(block);
        let r = self
            .ds
            .apply_local_edit(&doc_id, &block_id, text.as_bytes())
            .unwrap();
        self.engine
            .on_local_change(
                doc_id.clone(),
                ChangeEnvelope {
                    doc_id,
                    block_id: Some(block_id),
                    delta: bytes::Bytes::copy_from_slice(text.as_bytes()),
                    frontier: r.new_frontier,
                },
            )
            .unwrap();
    }

    fn notify(&self, doc_id: &DocId, block: Option<BlockId>) {
        let frontier = self.ds.meta_frontier(doc_id).unwrap();
        self.engine
            .on_local_change(
                doc_id.clone(),
                ChangeEnvelope {
                    doc_id: doc_id.clone(),
                    block_id: block,
                    delta: bytes::Bytes::new(),
                    frontier,
                },
            )
            .unwrap();
    }

    pub fn text(&self, doc: &str, block: &str) -> String {
        let b = self
            .ds
            .get_block(&DocId::new(doc), &BlockId::new(block))
            .unwrap();
        String::from_utf8(b.export_render_bytes().unwrap()).unwrap()
    }

    /// Full observable state: docs → (meta digest hash, block id → rendered text).
    pub fn state(&self) -> Vec<DocState> {
        let mut docs = self.ds.list_doc_ids().unwrap();
        docs.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        docs.into_iter()
            .map(|d| {
                let (meta_vv, blocks) = self.ds.doc_digest(&d).unwrap();
                let hash = DocStore::digest_hash(&meta_vv, &blocks);
                let texts = blocks
                    .iter()
                    .map(|(b, _)| {
                        let blk = self.ds.get_block(&d, b).unwrap();
                        (
                            b.as_str().to_string(),
                            String::from_utf8_lossy(&blk.export_render_bytes().unwrap())
                                .into_owned(),
                        )
                    })
                    .collect();
                (d.as_str().to_string(), hash, texts)
            })
            .collect()
    }
}

pub struct Mesh {
    pub hub: Arc<Hub>,
    pub nodes: Vec<Node>,
    rt: tokio::runtime::Runtime,
}

pub fn fast_config(peer: PeerId) -> EngineConfig {
    EngineConfig {
        peer_id: peer,
        anti_entropy_interval: Duration::from_millis(40),
        anti_entropy_initial_delay: Duration::from_millis(10),
        ..Default::default()
    }
}

impl Mesh {
    /// `n` nodes (peer ids 1..=n) that all trust each other; no links yet.
    pub fn new(n: u64, seed: u64, config: impl Fn(PeerId) -> EngineConfig) -> Self {
        let hub = Hub::new(seed);
        let mut nodes = Vec::new();
        for i in 1..=n {
            let store = Store::open_memory().unwrap();
            let ds = Arc::new(DocStore::new(pid(i), store, 64));
            for j in 1..=n {
                if j != i {
                    let conn = ds.store().conn();
                    tacit_store::dao::upsert_peer(
                        &conn,
                        &PeerRecord {
                            peer_id: pid(j),
                            device_pubkey: format!("{j:064x}"),
                            capabilities: Default::default(),
                            trust_state: TrustState::Trusted,
                            anchor_priority: 0,
                            last_seen_at: std::time::SystemTime::now(),
                            last_endpoint: None,
                            nat_capability: tacit_core::NatCapability::Unknown,
                            relay_hint: None,
                            success_ema: 1.0,
                            rotation_seq: 0,
                        },
                    )
                    .unwrap();
                }
            }
            let engine = Arc::new(DefaultSyncEngine::new(ds.clone(), config(pid(i))));
            let transport = Arc::new(MeshTransport {
                me: pid(i),
                hub: hub.clone(),
            });
            let session = SyncSession::new(engine.clone(), transport);
            nodes.push(Node {
                id: pid(i),
                ds,
                engine,
                session,
            });
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        Self { hub, nodes, rt }
    }

    pub fn node(&self, n: u64) -> &Node {
        &self.nodes[(n - 1) as usize]
    }

    pub fn link(&self, a: u64, b: u64) {
        self.hub.link(&pid(a), &pid(b));
    }

    pub fn unlink(&self, a: u64, b: u64) {
        self.hub.unlink(&pid(a), &pid(b));
    }

    /// One round: every node drives its outbound queue, then handles its inbox.
    pub fn step(&self) {
        for n in &self.nodes {
            self.rt.block_on(n.session.drive_outbound()).unwrap();
        }
        for n in &self.nodes {
            while let Some(item) = self.hub.pop(&n.id) {
                let ev = match item {
                    Item::Online(p) => TransportEvent::PeerOnline { peer_id: p },
                    Item::Offline(p) => TransportEvent::PeerOffline { peer_id: p },
                    Item::Frame { from, bytes } => {
                        tacit_transport::decode_authenticated_frame(&from, &bytes)
                            .expect("every frame on the wire must decode")
                    }
                };
                n.session.handle_transport_event(ev).unwrap();
            }
            let _ = n.session.drain_events();
        }
    }

    /// Run until nothing is in flight or queued (bounded).
    pub fn run_quiet(&self, max_rounds: usize) {
        for _ in 0..max_rounds {
            self.step();
            if self.hub.in_flight() == 0
                && self.nodes.iter().all(|n| n.engine.pending_actions() == 0)
            {
                return;
            }
        }
    }

    /// States of all nodes are identical (docs, digests and rendered content).
    pub fn converged(&self) -> bool {
        let first = self.nodes[0].state();
        self.nodes.iter().skip(1).all(|n| n.state() == first)
    }

    /// Keep stepping (anti-entropy runs on wall-clock timers) until all nodes have the
    /// same state or `timeout` elapses. Returns whether they converged.
    pub fn settle(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            self.run_quiet(50);
            if self.hub.in_flight() == 0 && self.converged() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        self.converged()
    }

    pub fn dump(&self) -> String {
        self.nodes
            .iter()
            .map(|n| format!("{}: {:?}", n.id, n.state()))
            .collect::<Vec<_>>()
            .join("\n")
    }
}
