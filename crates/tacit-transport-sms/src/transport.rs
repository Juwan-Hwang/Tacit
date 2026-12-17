//! [`SmsTransport`]: sessions, reliability, ordering, cost caps and the
//! [`SyncTransport`] implementation.
//!
//! # Layers (outbound)
//!
//! 1. A Tacit frame (data or control) gets an `(epoch, seq)` header
//!    ([`crate::ordering`]).
//! 2. It is sealed by the peer's [`SecureSession`] (hybrid Noise, timestamped
//!    handshake binding, replay window; see `tacit_link::secure`).
//! 3. The sealed message is cut into segments ([`crate::codec`]) under a random
//!    message id; each segment is one SMS (data SMS, or base64 text fallback).
//! 4. The message stays in flight until the receiver ACKs it. Without an ACK it
//!    is sent again after `retransmit_timeout`, doubling each time, at most
//!    `max_retransmits` times; a NACK makes the sender repeat only the missing
//!    segments at once.
//!
//! # Presence
//!
//! A peer is *online* on SMS while its session is established and an
//! authenticated message arrived within `idle_timeout`. Nothing happens on its
//! own: [`SmsTransport::probe`] (called by the node when SMS is the last resort)
//! starts a handshake, or sends one encrypted ping over an existing session.
//! Sessions are kept for `session_lifetime`, so re-announcing costs one SMS
//! each way rather than a handshake (≈ 4 messages of ≈ 10 SMS each).
//!
//! # Cost and abuse limits
//!
//! - Outbound SMS (every segment, retransmissions and ACKs included) are capped
//!   per hour and per day in total, and per hour per peer. When the budget is
//!   exhausted, sends fail and retransmissions wait.
//! - Frames above the message size cap and (unless allowed) low-priority frames
//!   are refused; the sync engine catches up on a better path later.
//! - Inbound SMS are accepted only from numbers mapped to a device that is
//!   still trusted; everything else is dropped unread. Per sender, inbound SMS
//!   and handshake starts are rate limited, reassembly is bounded, and nothing
//!   is ever sent in reply to a message that did not authenticate (no RESETs,
//!   no ACKs for garbage).

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use parking_lot::Mutex;
use tacit_core::{CoreError, CoreResult, DataFrame, NetworkType, PeerId, Priority};
use tacit_crypto::{DeviceIdentity, NonceCache, PeerAuthorizer};
use tacit_link::{
    secure::{MAX_BODY, SEAL_OVERHEAD},
    Binding, MessageKind, PadPolicy, SecureSession, SessionConfig, SessionOutput, SessionRole,
};
use tacit_transport::{
    decode_authenticated_frame, encode_control, encode_data_frame, ControlMsg, PathPreference,
    SyncTransport, TransportEvent,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::codec::{self, Segment};
use crate::host::{normalize_number, SmsHost, SmsPayload};
use crate::limits::{Budget, Window};
use crate::ordering::{self, Reorder, SEQ_HEADER};
use crate::reassembly::{Push, Reassembler, ReassemblyLimits};

/// Noise prologue label of SMS sessions.
pub const SMS_SESSION_LABEL: &[u8] = b"tacit-sms-noise";
/// Default application port of data SMS.
pub const DEFAULT_DATA_PORT: u16 = 7464;
/// First byte of a handshake-initiation link message (`HS1`).
const LINK_HS1: u8 = 0x02;
const HOUR: Duration = Duration::from_secs(3600);
const DAY: Duration = Duration::from_secs(86_400);

/// How segments are carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SmsEncoding {
    /// Port-addressed binary SMS (133 segment bytes per SMS).
    #[default]
    Data,
    /// Base64 text SMS behind a prefix (117 segment bytes per SMS); for
    /// carriers or devices without data SMS. Visible in the messaging app.
    Text,
}

impl SmsEncoding {
    /// Segment bytes per SMS.
    pub fn capacity(self) -> usize {
        match self {
            Self::Data => codec::DATA_SMS_CAPACITY,
            Self::Text => codec::TEXT_SMS_CAPACITY,
        }
    }
}

/// SMS transport settings. The defaults are deliberately frugal.
#[derive(Debug, Clone)]
pub struct SmsConfig {
    /// Device group; must match the peers' (part of the Noise prologue).
    pub group_id: String,
    /// Carrier encoding of outbound segments (inbound accepts both).
    pub encoding: SmsEncoding,
    /// Application port of data SMS.
    pub data_port: u16,
    /// Segments per message at most (≤ [`codec::MAX_SEGMENTS`]); bounds the
    /// largest frame.
    pub max_segments: usize,
    /// Outbound SMS per hour, all peers.
    pub max_per_hour: usize,
    /// Outbound SMS per day, all peers.
    pub max_per_day: usize,
    /// Outbound SMS per hour to one peer.
    pub max_per_peer_per_hour: usize,
    /// Inbound SMS accepted per hour from one sender.
    pub inbound_per_sender_per_hour: usize,
    /// Handshake initiations accepted per hour from one sender.
    pub handshakes_per_sender_per_hour: usize,
    /// Least time between two handshakes this side starts with one peer.
    pub handshake_min_interval: Duration,
    /// Least time between two presence pings to one peer.
    pub probe_min_interval: Duration,
    /// A peer is offline after this long without an authenticated message.
    pub idle_timeout: Duration,
    /// Session keys are discarded after this long.
    pub session_lifetime: Duration,
    /// A handshake that does not complete within this time is abandoned.
    pub handshake_timeout: Duration,
    /// Accepted age of a handshake initiation (timestamp anti-replay window).
    pub replay_window: Duration,
    /// First retransmission after this long without an ACK.
    pub retransmit_timeout: Duration,
    /// Retransmissions of one message at most.
    pub max_retransmits: u32,
    /// ACKs are batched for this long.
    pub ack_delay: Duration,
    /// A partial message that waited this long is NACKed.
    pub nack_after: Duration,
    /// NACKs per partial message at most.
    pub max_nacks: u32,
    /// Pause between two outbound SMS (carrier pacing).
    pub send_interval: Duration,
    /// Unacknowledged messages per peer at most.
    pub max_in_flight_per_peer: usize,
    /// Carry `Priority::Low` frames (catch-up, checkpoints) too.
    pub allow_low_priority: bool,
    /// Out-of-order messages held per peer.
    pub reorder_window: usize,
    /// A gap in the message order is skipped after this long.
    pub reorder_timeout: Duration,
    /// Reassembly limits.
    pub reassembly: ReassemblyLimits,
    /// Capacity of the event channel returned by [`SmsTransport::start`].
    pub event_queue: usize,
    /// Received SMS waiting to be processed at most.
    pub inbound_queue: usize,
    /// Outbound SMS waiting for the host at most.
    pub send_queue: usize,
    /// Timer resolution (retransmissions, ACK batching, expiry).
    pub tick: Duration,
}

impl Default for SmsConfig {
    fn default() -> Self {
        Self {
            group_id: String::new(),
            encoding: SmsEncoding::Data,
            data_port: DEFAULT_DATA_PORT,
            max_segments: 16,
            max_per_hour: 60,
            max_per_day: 200,
            max_per_peer_per_hour: 40,
            inbound_per_sender_per_hour: 300,
            handshakes_per_sender_per_hour: 2,
            handshake_min_interval: Duration::from_secs(15 * 60),
            probe_min_interval: Duration::from_secs(2 * 3600),
            idle_timeout: Duration::from_secs(3600),
            session_lifetime: DAY,
            handshake_timeout: Duration::from_secs(30 * 60),
            replay_window: Duration::from_secs(6 * 3600),
            retransmit_timeout: Duration::from_secs(120),
            max_retransmits: 3,
            ack_delay: Duration::from_secs(5),
            nack_after: Duration::from_secs(60),
            max_nacks: 2,
            send_interval: Duration::from_millis(300),
            max_in_flight_per_peer: 16,
            allow_low_priority: false,
            reorder_window: 32,
            reorder_timeout: Duration::from_secs(10 * 60),
            reassembly: ReassemblyLimits::default(),
            event_queue: 256,
            inbound_queue: 256,
            send_queue: 256,
            tick: Duration::from_secs(1),
        }
    }
}

impl SmsConfig {
    fn validate(&self) -> CoreResult<()> {
        let bad = |m: &str| Err(CoreError::Config(format!("SMS: {m}")));
        if self.max_segments == 0 || self.max_segments > codec::MAX_SEGMENTS {
            return bad("max_segments must be in 1..=64");
        }
        if self.max_per_hour == 0 || self.max_per_day == 0 || self.max_per_peer_per_hour == 0 {
            return bad("SMS budgets must be > 0");
        }
        if self.max_segments > self.max_per_peer_per_hour.min(self.max_per_hour) {
            return bad("a single message must fit in the hourly budgets");
        }
        if self.retransmit_timeout.is_zero()
            || self.tick.is_zero()
            || self.idle_timeout.is_zero()
            || self.handshake_timeout.is_zero()
        {
            return bad("timeouts must be > 0");
        }
        if self.event_queue == 0 || self.inbound_queue == 0 || self.send_queue == 0 {
            return bad("queues must be > 0");
        }
        if self.max_in_flight_per_peer == 0 {
            return bad("max_in_flight_per_peer must be > 0");
        }
        if self.max_body() <= SEQ_HEADER {
            return bad("max_segments too small for any frame");
        }
        Ok(())
    }

    fn per_segment(&self) -> usize {
        codec::payload_per_segment(self.encoding.capacity())
    }

    /// Largest sealed-message body (frame + ordering header).
    fn max_body(&self) -> usize {
        (self.max_segments * self.per_segment())
            .saturating_sub(SEAL_OVERHEAD)
            .min(MAX_BODY)
    }

    /// Largest Tacit frame the transport carries.
    pub fn max_frame(&self) -> usize {
        self.max_body().saturating_sub(SEQ_HEADER)
    }
}

/// A monotonically increasing counter.
#[derive(Debug, Default)]
struct Counter(AtomicU64);

impl Counter {
    fn inc(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
    fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

#[derive(Debug, Default)]
struct Stats {
    sms_sent: Counter,
    sms_received: Counter,
    messages_sent: Counter,
    messages_delivered: Counter,
    frames_in: Counter,
    frames_out: Counter,
    retransmits: Counter,
    gave_up: Counter,
    budget_refusals: Counter,
    unknown_sender: Counter,
    rate_limited: Counter,
    malformed: Counter,
    duplicates: Counter,
    handshakes_started: Counter,
    sessions_established: Counter,
    send_errors: Counter,
    inbound_dropped: Counter,
}

/// Snapshot of the transport's counters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SmsStats {
    /// SMS handed to the host.
    pub sms_sent: u64,
    /// SMS received from mapped numbers.
    pub sms_received: u64,
    /// Link messages sent (first transmissions).
    pub messages_sent: u64,
    /// Link messages reassembled and accepted.
    pub messages_delivered: u64,
    /// Tacit frames delivered to the engine.
    pub frames_in: u64,
    /// Tacit frames sent.
    pub frames_out: u64,
    /// Messages (or their missing segments) sent again.
    pub retransmits: u64,
    /// Messages given up on after `max_retransmits`.
    pub gave_up: u64,
    /// Sends refused or postponed because a budget was exhausted.
    pub budget_refusals: u64,
    /// SMS from numbers not mapped to a trusted device.
    pub unknown_sender: u64,
    /// SMS dropped by a per-sender rate limit.
    pub rate_limited: u64,
    /// Undecodable segments or frames.
    pub malformed: u64,
    /// Duplicate segments or messages.
    pub duplicates: u64,
    /// Handshakes this side started.
    pub handshakes_started: u64,
    /// Sessions that became usable.
    pub sessions_established: u64,
    /// SMS the host refused to send.
    pub send_errors: u64,
    /// Received SMS dropped because the inbound queue was full.
    pub inbound_dropped: u64,
    /// SMS still allowed by the hourly/daily budget now.
    pub budget_remaining: u64,
    /// Peers online on SMS now.
    pub online: usize,
}

#[derive(Debug)]
struct OutMsg {
    segments: Vec<Vec<u8>>,
    attempts: u32,
    next_retry: Instant,
}

struct PeerState {
    number: String,
    session: Option<SecureSession>,
    online: bool,
    last_auth: Option<Instant>,
    last_handshake: Option<Instant>,
    last_probe: Option<Instant>,
    tx_epoch: u32,
    tx_seq: u32,
    reorder: Reorder,
    pending_acks: Vec<u32>,
    ack_due: Option<Instant>,
    accepted: VecDeque<u32>,
    accepted_set: HashSet<u32>,
    in_flight: HashMap<u32, OutMsg>,
    budget: Budget,
    inbound: Window,
    handshakes_in: Window,
}

impl PeerState {
    fn new(number: String, cfg: &SmsConfig) -> Self {
        Self {
            number,
            session: None,
            online: false,
            last_auth: None,
            last_handshake: None,
            last_probe: None,
            tx_epoch: rand::random(),
            tx_seq: 0,
            reorder: Reorder::new(cfg.reorder_window, cfg.reorder_timeout),
            pending_acks: Vec::new(),
            ack_due: None,
            accepted: VecDeque::new(),
            accepted_set: HashSet::new(),
            in_flight: HashMap::new(),
            budget: Budget::new(&[(cfg.max_per_peer_per_hour, HOUR)]),
            inbound: Window::new(cfg.inbound_per_sender_per_hour, HOUR),
            handshakes_in: Window::new(cfg.handshakes_per_sender_per_hour, HOUR),
        }
    }

    fn established(&self) -> bool {
        self.session.as_ref().is_some_and(|s| s.is_established())
    }

    fn remember_accepted(&mut self, id: u32) {
        if self.accepted_set.insert(id) {
            self.accepted.push_back(id);
            while self.accepted.len() > 256 {
                if let Some(old) = self.accepted.pop_front() {
                    self.accepted_set.remove(&old);
                }
            }
        }
    }
}

struct State {
    peers: HashMap<PeerId, PeerState>,
    by_number: HashMap<String, PeerId>,
    budget: Budget,
    reassembly: Reassembler<PeerId>,
}

type Outbox = std::sync::mpsc::SyncSender<Option<(String, SmsPayload)>>;

struct Shared {
    cfg: SmsConfig,
    identity: Arc<DeviceIdentity>,
    authorizer: Arc<dyn PeerAuthorizer>,
    nonces: Arc<NonceCache>,
    state: Mutex<State>,
    outbox: Outbox,
    inbound: mpsc::Sender<(String, SmsPayload)>,
    events: mpsc::Sender<TransportEvent>,
    cancel: CancellationToken,
    stats: Stats,
    sender_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

/// SMS sync transport. Cheap to clone. See the [module docs](self).
#[derive(Clone)]
pub struct SmsTransport {
    shared: Arc<Shared>,
}

impl SmsTransport {
    /// Start the transport on `host`. Returns the transport and its event
    /// stream (presence and received frames).
    pub fn start(
        cfg: SmsConfig,
        host: Arc<dyn SmsHost>,
        identity: Arc<DeviceIdentity>,
        authorizer: Arc<dyn PeerAuthorizer>,
    ) -> CoreResult<(Self, mpsc::Receiver<TransportEvent>)> {
        cfg.validate()?;
        let caps = host.capabilities();
        let usable = match cfg.encoding {
            SmsEncoding::Data => caps.data,
            SmsEncoding::Text => caps.text,
        };
        if !usable {
            return Err(CoreError::Config(format!(
                "SMS: the host cannot send {:?} SMS",
                cfg.encoding
            )));
        }
        let (ev_tx, ev_rx) = mpsc::channel(cfg.event_queue);
        let (in_tx, in_rx) = mpsc::channel(cfg.inbound_queue);
        let (out_tx, out_rx) = std::sync::mpsc::sync_channel(cfg.send_queue);
        let shared = Arc::new(Shared {
            nonces: Arc::new(NonceCache::with_window(cfg.replay_window)),
            state: Mutex::new(State {
                peers: HashMap::new(),
                by_number: HashMap::new(),
                budget: Budget::new(&[(cfg.max_per_hour, HOUR), (cfg.max_per_day, DAY)]),
                reassembly: Reassembler::new(cfg.reassembly.clone()),
            }),
            cfg,
            identity,
            authorizer,
            outbox: out_tx,
            inbound: in_tx,
            events: ev_tx,
            cancel: CancellationToken::new(),
            stats: Stats::default(),
            sender_thread: Mutex::new(None),
        });
        let thread = {
            let shared = Arc::downgrade(&shared);
            let interval = shared
                .upgrade()
                .map_or(Duration::ZERO, |s| s.cfg.send_interval);
            std::thread::Builder::new()
                .name("tacit-sms-send".into())
                .spawn(move || sender_loop(host, out_rx, interval, shared))
                .map_err(|e| CoreError::Internal(format!("SMS: cannot start sender: {e}")))?
        };
        *shared.sender_thread.lock() = Some(thread);
        tokio::spawn(worker(shared.clone(), in_rx));
        info!(encoding = ?shared.cfg.encoding, max_frame = shared.cfg.max_frame(), "SMS transport started");
        Ok((Self { shared }, ev_rx))
    }

    /// Map a trusted device to its phone number (from pairing). Replaces an
    /// earlier number of that device.
    pub fn set_peer_number(&self, peer: PeerId, number: &str) -> CoreResult<()> {
        let number = normalize_number(number)
            .ok_or_else(|| CoreError::Config(format!("SMS: invalid phone number {number:?}")))?;
        let mut st = self.shared.state.lock();
        if let Some(other) = st.by_number.get(&number) {
            if *other != peer {
                return Err(CoreError::Config(
                    "SMS: that number belongs to another device".into(),
                ));
            }
        }
        if let Some(old) = st.peers.get(&peer).map(|p| p.number.clone()) {
            st.by_number.remove(&old);
        }
        st.by_number.insert(number.clone(), peer.clone());
        let cfg = &self.shared.cfg;
        match st.peers.get_mut(&peer) {
            Some(p) => p.number = number,
            None => {
                st.peers.insert(peer, PeerState::new(number, cfg));
            }
        }
        Ok(())
    }

    /// Forget a device's number (and its session).
    pub fn remove_peer_number(&self, peer: &PeerId) {
        let was_online = {
            let mut st = self.shared.state.lock();
            let Some(p) = st.peers.remove(peer) else {
                return;
            };
            st.by_number.remove(&p.number);
            st.reassembly.forget(peer);
            p.online
        };
        if was_online {
            self.shared.emit_now(TransportEvent::PeerOffline {
                peer_id: peer.clone(),
            });
        }
    }

    /// Hand a received SMS to the transport (host callback; never blocks).
    /// Returns `true` if it looked like a Tacit SMS (right port, or text with
    /// the Tacit prefix) and was queued; the host should not show those to the
    /// user. Malformed or unauthorised ones are still dropped later.
    pub fn on_sms_received(&self, from: &str, payload: SmsPayload) -> bool {
        let ours = match &payload {
            SmsPayload::Data { port, .. } => *port == self.shared.cfg.data_port,
            SmsPayload::Text(t) => t.trim_start().starts_with(codec::TEXT_PREFIX),
        };
        if !ours || self.shared.cancel.is_cancelled() {
            return false;
        }
        if self
            .shared
            .inbound
            .try_send((from.to_string(), payload))
            .is_err()
        {
            self.shared.stats.inbound_dropped.inc();
            debug!("SMS inbound queue full; dropping an SMS");
        }
        true
    }

    /// Make `peer` reachable over SMS if it is not: start a handshake, or send
    /// one encrypted ping over an existing session. Rate limited by
    /// `handshake_min_interval` / `probe_min_interval`; a no-op while online.
    pub fn probe(&self, peer: &PeerId) -> CoreResult<()> {
        let now = Instant::now();
        let mut st = self.shared.state.lock();
        let State { peers, budget, .. } = &mut *st;
        let p = peers
            .get_mut(peer)
            .ok_or_else(|| CoreError::PeerNotFound(format!("no SMS number for {peer}")))?;
        if p.online {
            return Ok(());
        }
        if !self.shared.authorizer.is_trusted_peer(peer) {
            return Err(CoreError::PeerNotFound(format!("{peer} is not trusted")));
        }
        if p.established() {
            if p.last_probe.is_some_and(|t| {
                now.saturating_duration_since(t) < self.shared.cfg.probe_min_interval
            }) {
                return Ok(());
            }
            p.last_probe = Some(now);
            let ping = match p.session.as_mut() {
                Some(s) => s.seal_kind(MessageKind::Ping, &[])?,
                None => return Ok(()),
            };
            debug!(peer = %peer, "SMS presence ping");
            return self.shared.send_link(p, budget, ping, now);
        }
        if p.session.as_ref().is_some_and(|s| s.is_handshaking())
            || p.last_handshake.is_some_and(|t| {
                now.saturating_duration_since(t) < self.shared.cfg.handshake_min_interval
            })
        {
            return Ok(());
        }
        p.last_handshake = Some(now);
        let msgs = {
            let s = self.shared.session_for(peer, p)?;
            s.initiate(now)?
        };
        self.shared.stats.handshakes_started.inc();
        info!(peer = %peer, "SMS handshake started");
        for m in msgs {
            self.shared.send_link(p, budget, m, now)?;
        }
        Ok(())
    }

    /// Whether `peer` is online on SMS.
    pub fn is_online(&self, peer: &PeerId) -> bool {
        self.shared
            .state
            .lock()
            .peers
            .get(peer)
            .is_some_and(|p| p.online)
    }

    /// Peers online on SMS.
    pub fn online_peers(&self) -> Vec<PeerId> {
        let mut v: Vec<PeerId> = self
            .shared
            .state
            .lock()
            .peers
            .iter()
            .filter(|(_, p)| p.online)
            .map(|(k, _)| k.clone())
            .collect();
        v.sort();
        v
    }

    /// Whether a number is configured for `peer`.
    pub fn has_number(&self, peer: &PeerId) -> bool {
        self.shared.state.lock().peers.contains_key(peer)
    }

    /// Discard the session with `peer` (revocation, user request). The number
    /// stays mapped; a later [`Self::probe`] starts a new handshake.
    pub fn forget_session(&self, peer: &PeerId) {
        let was_online = {
            let mut st = self.shared.state.lock();
            st.reassembly.forget(peer);
            match st.peers.get_mut(peer) {
                Some(p) => {
                    p.session = None;
                    p.in_flight.clear();
                    p.pending_acks.clear();
                    p.ack_due = None;
                    std::mem::replace(&mut p.online, false)
                }
                None => false,
            }
        };
        if was_online {
            self.shared.emit_now(TransportEvent::PeerOffline {
                peer_id: peer.clone(),
            });
        }
    }

    /// Discard every session (after a revocation): the next use of each peer
    /// runs a fresh handshake. Returns the number of sessions discarded.
    pub fn rekey_all(&self) -> usize {
        let peers: Vec<PeerId> = self
            .shared
            .state
            .lock()
            .peers
            .iter()
            .filter(|(_, p)| p.session.is_some())
            .map(|(k, _)| k.clone())
            .collect();
        for p in &peers {
            self.forget_session(p);
        }
        peers.len()
    }

    /// Counter snapshot.
    pub fn stats(&self) -> SmsStats {
        let s = &self.shared.stats;
        let (remaining, online) = {
            let mut st = self.shared.state.lock();
            let online = st.peers.values().filter(|p| p.online).count();
            (st.budget.remaining(Instant::now()) as u64, online)
        };
        SmsStats {
            sms_sent: s.sms_sent.get(),
            sms_received: s.sms_received.get(),
            messages_sent: s.messages_sent.get(),
            messages_delivered: s.messages_delivered.get(),
            frames_in: s.frames_in.get(),
            frames_out: s.frames_out.get(),
            retransmits: s.retransmits.get(),
            gave_up: s.gave_up.get(),
            budget_refusals: s.budget_refusals.get(),
            unknown_sender: s.unknown_sender.get(),
            rate_limited: s.rate_limited.get(),
            malformed: s.malformed.get(),
            duplicates: s.duplicates.get(),
            handshakes_started: s.handshakes_started.get(),
            sessions_established: s.sessions_established.get(),
            send_errors: s.send_errors.get(),
            inbound_dropped: s.inbound_dropped.get(),
            budget_remaining: remaining,
            online,
        }
    }

    /// Largest Tacit frame this transport carries.
    pub fn max_frame(&self) -> usize {
        self.shared.cfg.max_frame()
    }

    /// Stop: no more SMS are sent or processed. Sessions are dropped without a
    /// goodbye (a Close would cost an SMS per peer). Idempotent.
    pub async fn shutdown(&self) {
        if self.shared.cancel.is_cancelled() {
            return;
        }
        self.shared.cancel.cancel();
        let _ = self.shared.outbox.try_send(None);
        let thread = self.shared.sender_thread.lock().take();
        if let Some(t) = thread {
            let _ = tokio::task::spawn_blocking(move || t.join()).await;
        }
        info!("SMS transport stopped");
    }

    fn send_frame(&self, peer: &PeerId, frame: &[u8]) -> CoreResult<()> {
        if frame.len() > self.shared.cfg.max_frame() {
            return Err(CoreError::Transport(format!(
                "frame of {} bytes exceeds the SMS limit of {}",
                frame.len(),
                self.shared.cfg.max_frame()
            )));
        }
        if self.shared.cancel.is_cancelled() {
            return Err(CoreError::Transport("SMS transport stopped".into()));
        }
        let now = Instant::now();
        let mut st = self.shared.state.lock();
        let State { peers, budget, .. } = &mut *st;
        let p = peers
            .get_mut(peer)
            .filter(|p| p.online)
            .ok_or_else(|| CoreError::Transport(format!("{peer} is not reachable over SMS")))?;
        let body = ordering::wrap(p.tx_epoch, p.tx_seq, frame);
        let sealed = p
            .session
            .as_mut()
            .ok_or_else(|| CoreError::Transport("SMS session gone".into()))?
            .seal(&body)?;
        self.shared.send_link(p, budget, sealed, now)?;
        p.tx_seq = p.tx_seq.wrapping_add(1);
        self.shared.stats.frames_out.inc();
        Ok(())
    }
}

impl Shared {
    fn emit_now(&self, ev: TransportEvent) {
        if self.events.try_send(ev).is_err() {
            warn!("SMS event queue full; dropping a presence event");
        }
    }

    fn session_for<'a>(
        &self,
        peer: &PeerId,
        p: &'a mut PeerState,
    ) -> CoreResult<&'a mut SecureSession> {
        if p.session.is_none() {
            let per = self.cfg.per_segment();
            let cfg = SessionConfig {
                label: SMS_SESSION_LABEL,
                group_id: self.cfg.group_id.clone(),
                binding: Binding::Timestamped(self.nonces.clone()),
                handshake_timeout: self.cfg.handshake_timeout,
                max_body: self.cfg.max_body(),
                // Fill the last segment: its bytes are paid for anyway.
                pad: PadPolicy::Align {
                    unit: per,
                    offset: SEAL_OVERHEAD - tacit_link::secure::PLAINTEXT_HEADER,
                },
                previous_key_grace: self.cfg.handshake_timeout,
                resets: false,
            };
            p.session = Some(SecureSession::new(
                self.identity.clone(),
                self.authorizer.clone(),
                cfg,
                SessionRole::Either,
                Some(peer.clone()),
            )?);
        }
        p.session
            .as_mut()
            .ok_or_else(|| CoreError::Internal("SMS session missing".into()))
    }

    /// Budget check + enqueue of `n` SMS to `number`.
    fn enqueue(
        &self,
        p: &mut PeerState,
        budget: &mut Budget,
        segments: &[&[u8]],
        now: Instant,
    ) -> bool {
        let n = segments.len();
        if budget.remaining(now) < n || p.budget.remaining(now) < n {
            self.stats.budget_refusals.inc();
            return false;
        }
        budget.try_take(n, now);
        p.budget.try_take(n, now);
        for seg in segments {
            let payload = match self.cfg.encoding {
                SmsEncoding::Data => SmsPayload::Data {
                    port: self.cfg.data_port,
                    bytes: seg.to_vec(),
                },
                SmsEncoding::Text => match codec::to_text(seg) {
                    Some(t) => SmsPayload::Text(t),
                    None => {
                        self.stats.malformed.inc();
                        continue;
                    }
                },
            };
            if self
                .outbox
                .try_send(Some((p.number.clone(), payload)))
                .is_err()
            {
                self.stats.send_errors.inc();
                warn!("SMS send queue full; an SMS was dropped (it will be retransmitted)");
            }
        }
        true
    }

    /// Send one link message reliably.
    fn send_link(
        &self,
        p: &mut PeerState,
        budget: &mut Budget,
        msg: Vec<u8>,
        now: Instant,
    ) -> CoreResult<()> {
        if p.in_flight.len() >= self.cfg.max_in_flight_per_peer {
            return Err(CoreError::Transport("SMS link to peer is congested".into()));
        }
        let mut msg_id: u32 = rand::random();
        while p.in_flight.contains_key(&msg_id) {
            msg_id = rand::random();
        }
        let segments = codec::split(
            msg_id,
            &msg,
            self.cfg.encoding.capacity(),
            self.cfg.max_segments,
        )
        .ok_or_else(|| CoreError::Transport("message too large for SMS".into()))?;
        let refs: Vec<&[u8]> = segments.iter().map(Vec::as_slice).collect();
        if !self.enqueue(p, budget, &refs, now) {
            return Err(CoreError::Transport("SMS budget exhausted".into()));
        }
        self.stats.messages_sent.inc();
        p.in_flight.insert(
            msg_id,
            OutMsg {
                segments,
                attempts: 0,
                next_retry: now + self.cfg.retransmit_timeout,
            },
        );
        Ok(())
    }

    fn send_control_segment(
        &self,
        p: &mut PeerState,
        budget: &mut Budget,
        seg: &[u8],
        now: Instant,
    ) {
        let _ = self.enqueue(p, budget, &[seg], now);
    }

    /// Process one received SMS; returns events for the engine.
    fn on_sms(&self, from: &str, payload: SmsPayload, out: &mut Vec<TransportEvent>) {
        let Some(number) = normalize_number(from) else {
            self.stats.unknown_sender.inc();
            return;
        };
        let now = Instant::now();
        let mut st = self.state.lock();
        let Some(peer) = st.by_number.get(&number).cloned() else {
            self.stats.unknown_sender.inc();
            debug!("SMS from an unmapped number dropped");
            return;
        };
        if !self.authorizer.is_trusted_peer(&peer) {
            self.stats.unknown_sender.inc();
            return;
        }
        let bytes = match payload {
            SmsPayload::Data { port, bytes } if port == self.cfg.data_port => bytes,
            SmsPayload::Data { .. } => return,
            SmsPayload::Text(t) => match codec::from_text(&t) {
                Ok(b) => b,
                Err(_) => return,
            },
        };
        let State {
            peers,
            budget,
            reassembly,
            ..
        } = &mut *st;
        let Some(p) = peers.get_mut(&peer) else {
            return;
        };
        if !p.inbound.try_take(1, now) {
            self.stats.rate_limited.inc();
            return;
        }
        self.stats.sms_received.inc();
        let seg = match codec::decode(&bytes) {
            Ok(s) => s,
            Err(e) => {
                self.stats.malformed.inc();
                debug!(peer = %peer, error = %e, "malformed SMS segment");
                return;
            }
        };
        match seg {
            Segment::Ack(ids) => {
                for id in ids {
                    p.in_flight.remove(&id);
                }
            }
            Segment::Nack {
                msg_id, received, ..
            } => {
                let Some(m) = p.in_flight.get(&msg_id) else {
                    return;
                };
                if received.len() != m.segments.len() {
                    return;
                }
                let missing: Vec<Vec<u8>> = m
                    .segments
                    .iter()
                    .zip(received.iter())
                    .filter(|(_, r)| !**r)
                    .map(|(s, _)| s.clone())
                    .collect();
                if missing.is_empty() {
                    p.in_flight.remove(&msg_id);
                    return;
                }
                let refs: Vec<&[u8]> = missing.iter().map(Vec::as_slice).collect();
                if self.enqueue(p, budget, &refs, now) {
                    self.stats.retransmits.inc();
                    if let Some(m) = p.in_flight.get_mut(&msg_id) {
                        m.next_retry = now + self.cfg.retransmit_timeout;
                    }
                }
            }
            Segment::Data {
                msg_id,
                index,
                count,
                payload,
            } => match reassembly.push(peer.clone(), msg_id, index, count, payload, now) {
                Push::Incomplete => {}
                Push::Duplicate => {
                    self.stats.duplicates.inc();
                    // Our ACK was probably lost: repeat it (only for messages
                    // that were accepted, so garbage never costs an SMS).
                    if p.accepted_set.contains(&msg_id) && !p.pending_acks.contains(&msg_id) {
                        p.pending_acks.push(msg_id);
                        p.ack_due.get_or_insert(now + self.cfg.ack_delay);
                    }
                }
                Push::Complete(msg) => {
                    self.on_link_message(&peer, p, budget, msg_id, msg, now, out);
                }
            },
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_link_message(
        &self,
        peer: &PeerId,
        p: &mut PeerState,
        budget: &mut Budget,
        msg_id: u32,
        msg: Vec<u8>,
        now: Instant,
        out: &mut Vec<TransportEvent>,
    ) {
        if msg.first() == Some(&LINK_HS1) && !p.handshakes_in.try_take(1, now) {
            self.stats.rate_limited.inc();
            debug!(peer = %peer, "SMS handshake rate limit hit");
            return;
        }
        let o: SessionOutput = match self.session_for(peer, p) {
            Ok(s) => s.handle(&msg, now),
            Err(e) => {
                warn!(peer = %peer, error = %e, "cannot create SMS session");
                return;
            }
        };
        let accepted =
            o.authenticated || o.established || !o.replies.is_empty() || !o.delivered.is_empty();
        if accepted {
            self.stats.messages_delivered.inc();
            p.remember_accepted(msg_id);
            p.pending_acks.push(msg_id);
            p.ack_due.get_or_insert(now + self.cfg.ack_delay);
        }
        for r in o.replies {
            if let Err(e) = self.send_link(p, budget, r, now) {
                debug!(peer = %peer, error = %e, "SMS reply not sent");
            }
        }
        if o.established {
            self.stats.sessions_established.inc();
            // Each session starts a new ordered stream.
            p.tx_epoch = rand::random();
            p.tx_seq = 0;
            info!(peer = %peer, "SMS session established");
        }
        if o.established || o.authenticated {
            p.last_auth = Some(now);
            if !p.online {
                p.online = true;
                out.push(TransportEvent::PeerOnline {
                    peer_id: peer.clone(),
                });
            }
        }
        for d in o.delivered {
            let Some((epoch, seq, body)) = ordering::unwrap(&d) else {
                self.stats.malformed.inc();
                continue;
            };
            for frame in p.reorder.push(epoch, seq, body.to_vec(), now) {
                self.deliver(peer, &frame, out);
            }
        }
        if o.rekey_requested {
            if let Some(s) = p.session.as_mut() {
                match s.initiate(now) {
                    Ok(msgs) => {
                        for m in msgs {
                            let _ = self.send_link(p, budget, m, now);
                        }
                    }
                    Err(e) => debug!(peer = %peer, error = %e, "SMS rekey not started"),
                }
            }
        }
        if o.unknown_session
            && !p.established()
            && !p.session.as_ref().is_some_and(|s| s.is_handshaking())
        {
            // The peer kept a session we lost (restart): start a new one, rate limited.
            let allowed = p.last_handshake.is_none_or(|t| {
                now.saturating_duration_since(t) >= self.cfg.handshake_min_interval
            });
            if allowed {
                p.last_handshake = Some(now);
                if let Some(s) = p.session.as_mut() {
                    if let Ok(msgs) = s.initiate(now) {
                        self.stats.handshakes_started.inc();
                        for m in msgs {
                            let _ = self.send_link(p, budget, m, now);
                        }
                    }
                }
            }
        }
        if o.closed || o.rejected || o.lost {
            if o.rejected {
                warn!(peer = %peer, "SMS handshake rejected");
            }
            p.session = None;
            p.in_flight.clear();
            if std::mem::replace(&mut p.online, false) {
                out.push(TransportEvent::PeerOffline {
                    peer_id: peer.clone(),
                });
            }
        }
    }

    fn deliver(&self, peer: &PeerId, frame: &[u8], out: &mut Vec<TransportEvent>) {
        match decode_authenticated_frame(peer, frame) {
            Ok(ev) => {
                self.stats.frames_in.inc();
                out.push(ev);
            }
            Err(e) => {
                self.stats.malformed.inc();
                debug!(peer = %peer, error = %e, "undecodable frame over SMS");
            }
        }
    }

    /// Timers: ACK batches, NACKs, retransmissions, ordering gaps, idle and
    /// session expiry.
    fn tick(&self, out: &mut Vec<TransportEvent>) {
        let now = Instant::now();
        let mut st = self.state.lock();
        let State {
            peers,
            budget,
            reassembly,
            ..
        } = &mut *st;
        reassembly.expire(now);
        for due in reassembly.due_nacks(now, self.cfg.nack_after, self.cfg.max_nacks) {
            if let (Some(p), Some(seg)) = (
                peers.get_mut(&due.sender),
                codec::encode_nack(due.msg_id, &due.received),
            ) {
                self.send_control_segment(p, budget, &seg, now);
            }
        }
        for (peer, p) in peers.iter_mut() {
            // ACKs.
            let full = p.pending_acks.len() >= codec::MAX_ACK_IDS;
            if !p.pending_acks.is_empty() && (full || p.ack_due.is_some_and(|t| t <= now)) {
                let take = p.pending_acks.len().min(codec::MAX_ACK_IDS);
                let ids: Vec<u32> = p.pending_acks.drain(..take).collect();
                let seg = codec::encode_ack(&ids);
                self.send_control_segment(p, budget, &seg, now);
                p.ack_due = (!p.pending_acks.is_empty()).then_some(now);
            }
            // Retransmissions.
            let due: Vec<u32> = p
                .in_flight
                .iter()
                .filter(|(_, m)| m.next_retry <= now)
                .map(|(k, _)| *k)
                .collect();
            for id in due {
                let Some(m) = p.in_flight.get(&id) else {
                    continue;
                };
                if m.attempts >= self.cfg.max_retransmits {
                    p.in_flight.remove(&id);
                    self.stats.gave_up.inc();
                    debug!(peer = %peer, msg = id, "SMS message given up");
                    continue;
                }
                let segs = m.segments.clone();
                let refs: Vec<&[u8]> = segs.iter().map(Vec::as_slice).collect();
                let sent = self.enqueue(p, budget, &refs, now);
                if let Some(m) = p.in_flight.get_mut(&id) {
                    if sent {
                        m.attempts += 1;
                        self.stats.retransmits.inc();
                        let backoff = 1u32 << m.attempts.min(6);
                        m.next_retry = now + self.cfg.retransmit_timeout * backoff;
                    } else {
                        // Budget exhausted: wait, without using up an attempt.
                        m.next_retry = now + self.cfg.retransmit_timeout;
                    }
                }
            }
            // Ordering gaps.
            for frame in p.reorder.tick(now) {
                self.deliver(peer, &frame, out);
            }
            // Session timers.
            if let Some(s) = p.session.as_mut() {
                s.on_tick(now);
            }
            let expired = p
                .session
                .as_ref()
                .and_then(|s| s.established_at())
                .is_some_and(|t| now.saturating_duration_since(t) >= self.cfg.session_lifetime);
            if expired {
                debug!(peer = %peer, "SMS session expired");
                p.session = None;
                p.in_flight.clear();
            }
            let idle = p
                .last_auth
                .is_none_or(|t| now.saturating_duration_since(t) >= self.cfg.idle_timeout);
            if p.online && (idle || !p.established()) {
                p.online = false;
                out.push(TransportEvent::PeerOffline {
                    peer_id: peer.clone(),
                });
            }
        }
    }
}

/// Hands queued SMS to the host, paced by `interval`.
fn sender_loop(
    host: Arc<dyn SmsHost>,
    rx: std::sync::mpsc::Receiver<Option<(String, SmsPayload)>>,
    interval: Duration,
    shared: std::sync::Weak<Shared>,
) {
    while let Ok(Some((to, payload))) = rx.recv() {
        let res = host.send(&to, payload);
        if let Some(s) = shared.upgrade() {
            if s.cancel.is_cancelled() {
                break;
            }
            match res {
                Ok(()) => s.stats.sms_sent.inc(),
                Err(e) => {
                    s.stats.send_errors.inc();
                    warn!(error = %e, "the host failed to send an SMS");
                }
            }
        } else {
            break;
        }
        if !interval.is_zero() {
            std::thread::sleep(interval);
        }
    }
    debug!("SMS sender stopped");
}

async fn worker(shared: Arc<Shared>, mut inbound: mpsc::Receiver<(String, SmsPayload)>) {
    let mut tick = tokio::time::interval(shared.cfg.tick);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let mut events = Vec::new();
        tokio::select! {
            _ = shared.cancel.cancelled() => break,
            msg = inbound.recv() => {
                let Some((from, payload)) = msg else { break };
                shared.on_sms(&from, payload, &mut events);
            }
            _ = tick.tick() => shared.tick(&mut events),
        }
        for ev in events {
            tokio::select! {
                _ = shared.cancel.cancelled() => return,
                r = shared.events.send(ev) => if r.is_err() { return },
            }
        }
    }
    debug!("SMS worker stopped");
}

#[async_trait]
impl SyncTransport for SmsTransport {
    async fn send_data(
        &self,
        peer_id: &PeerId,
        frame: DataFrame,
        priority: Priority,
        _path: PathPreference,
    ) -> CoreResult<()> {
        if priority == Priority::Low && !self.shared.cfg.allow_low_priority {
            return Err(CoreError::Transport(
                "low-priority frames are not sent over SMS".into(),
            ));
        }
        let bytes = encode_data_frame(&frame).map_err(|e| CoreError::Transport(e.to_string()))?;
        self.send_frame(peer_id, &bytes)
    }

    async fn send_control(
        &self,
        peer_id: &PeerId,
        msg: ControlMsg,
        priority: Priority,
    ) -> CoreResult<()> {
        if priority == Priority::Low && !self.shared.cfg.allow_low_priority {
            return Err(CoreError::Transport(
                "low-priority frames are not sent over SMS".into(),
            ));
        }
        let bytes = encode_control(&msg, 0).map_err(|e| CoreError::Transport(e.to_string()))?;
        self.send_frame(peer_id, &bytes)
    }

    async fn reconnect_peer(&self, _peer_id: &PeerId) -> CoreResult<()> {
        // SMS has no connections; presence is driven by `probe`.
        Ok(())
    }

    async fn notify_network_changed(&self, _online: bool, _net: NetworkType) -> CoreResult<()> {
        Ok(())
    }
}
