//! The per-link driver: GATT packets ⇄ ARQ stream ⇄ framed secure-session
//! messages ⇄ Tacit frames.
//!
//! ```text
//! GATT value  = one ARQ packet                  (tacit_link::arq)
//! ARQ stream  = len(u32 BE) ‖ session message   (tacit_link::framing)
//! session msg = HELLO / HS1-3 / DATA / RESET    (tacit_link::secure, interactive binding)
//! DATA body   = more(u8: 0 last, 1 more) ‖ chunk of an encoded Tacit frame
//! ```
//!
//! Frames larger than one chunk are split; chunks of one frame are sent back to
//! back and the stream is ordered, so reassembly is a single bounded buffer.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tacit_core::PeerId;
use tacit_link::{encode_frame, ArqConfig, Deframer, MessageKind, ReliableStream, SecureSession};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::backend::{BleLink, LinkRole};
use crate::transport::{DialGuard, Registration, Shared};

/// Largest ATT payload a link may use (ATT MTU 517 − 3).
pub const MAX_ATT_PAYLOAD: usize = 514;

/// Plaintext bytes per DATA message (one padding bucket minus headers).
pub(crate) const CHUNK: usize = 16 * 1024 - tacit_link::secure::PLAINTEXT_HEADER - 1;

/// Frames are taken from the peer queue only while less than this many bytes
/// are written but unacknowledged, so frames wait in the transport's per-peer
/// queue (which survives a link being replaced) rather than in a link's buffers.
pub(crate) const LOW_WATER: usize = 2 * CHUNK;

/// Largest framed session message on the stream.
pub(crate) const MAX_STREAM_MESSAGE: usize = 20 * 1024;

/// Padding buckets of BLE session plaintexts.
pub(crate) const PAD_BUCKETS: [usize; 5] = [64, 256, 1024, 4096, 16 * 1024];

/// Per-link timing and buffer parameters.
#[derive(Debug, Clone)]
pub(crate) struct LinkParams {
    pub arq: ArqConfig,
    pub keepalive: Duration,
    pub idle_timeout: Duration,
    pub auth_timeout: Duration,
    pub rekey_interval: Duration,
    pub close_grace: Duration,
    pub max_frame: usize,
}

/// Commands from the transport to one link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LinkCtl {
    /// Run a new handshake (central) or ask the central to (peripheral).
    Rekey,
    /// Close gracefully.
    Close,
    /// Another link to the same peer replaces this one: deliver what is in
    /// flight, then close.
    Handover,
}

/// Longest a link being replaced keeps flushing while the peer still answers.
const MAX_HANDOVER: Duration = Duration::from_secs(60);

/// A link that is closing.
#[derive(Debug, Clone, Copy)]
struct Closing {
    started: Instant,
    grace: Duration,
    /// Replaced by another link: keep going while the peer makes progress.
    handover: bool,
}

impl Closing {
    fn new(grace: Duration, handover: bool) -> Self {
        Self {
            started: Instant::now(),
            grace,
            handover,
        }
    }

    /// When the link gives up on a graceful close. A hand-over lasts while the
    /// peer keeps answering (a large frame on a small MTU takes a while), up to
    /// [`MAX_HANDOVER`]; any other close lasts `grace`.
    fn deadline(&self, last_rx: Instant) -> Instant {
        let base = self.started + self.grace;
        if self.handover {
            base.max(last_rx + self.grace)
                .min(self.started + MAX_HANDOVER)
        } else {
            base
        }
    }
}

/// What the transport keeps about an authenticated link.
#[derive(Debug, Clone)]
pub(crate) struct LinkHandle {
    pub link_id: u64,
    pub role: LinkRole,
    pub ctl: mpsc::Sender<LinkCtl>,
}

/// Outbound frames of one peer. Owned by the transport, so frames queued while
/// a duplicate link is replaced are sent on the surviving link.
///
/// A link that pulls from the queue keeps the receiver locked until it exits.
/// A link being replaced therefore finishes the frame it is sending, flushes it
/// and completes the close handshake before the surviving link sends anything:
/// no frame is cut off by the hand-over and frames arrive in queue order.
#[derive(Debug)]
pub(crate) struct PeerQueue {
    pub tx: mpsc::Sender<Vec<u8>>,
    pub rx: Arc<tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>>,
}

/// A link's exclusive hold on its peer's outbound queue.
type Sender = tokio::sync::OwnedMutexGuard<mpsc::Receiver<Vec<u8>>>;

impl PeerQueue {
    pub(crate) fn new(cap: usize) -> Self {
        let (tx, rx) = mpsc::channel(cap.max(1));
        Self {
            tx,
            rx: Arc::new(tokio::sync::Mutex::new(rx)),
        }
    }
}

/// Wait for the next outbound frame, taking the queue first if needed.
async fn pull(q: Option<&Arc<PeerQueue>>, sender: &mut Option<Sender>) -> Option<Vec<u8>> {
    let Some(q) = q else {
        return std::future::pending().await;
    };
    if sender.is_none() {
        *sender = Some(q.rx.clone().lock_owned().await);
    }
    match sender.as_mut() {
        Some(r) => r.recv().await,
        None => None,
    }
}

/// The next outbound frame if one is ready and the queue is free.
fn try_pull(q: Option<&Arc<PeerQueue>>, sender: &mut Option<Sender>) -> Option<Vec<u8>> {
    if sender.is_none() {
        *sender = q.and_then(|q| q.rx.clone().try_lock_owned().ok());
    }
    sender.as_mut().and_then(|r| r.try_recv().ok())
}

/// Why a link ended (for logs and stats).
#[derive(Debug)]
enum End {
    Closed,
    PeerClosed,
    BackendGone,
    Unauthorized,
    AuthTimeout,
    Idle,
    Protocol(String),
    Arq(String),
    Replaced,
}

impl std::fmt::Display for End {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Closed => f.write_str("closed"),
            Self::PeerClosed => f.write_str("closed by peer"),
            Self::BackendGone => f.write_str("connection lost"),
            Self::Unauthorized => f.write_str("peer not authorized"),
            Self::AuthTimeout => f.write_str("authentication timed out"),
            Self::Idle => f.write_str("peer silent"),
            Self::Protocol(m) => write!(f, "protocol violation: {m}"),
            Self::Arq(m) => write!(f, "link failure: {m}"),
            Self::Replaced => f.write_str("duplicate link"),
        }
    }
}

/// Run one link until it ends. Never panics; every exit path cleans up.
pub(crate) async fn run_link(
    shared: Arc<Shared>,
    link: BleLink,
    mut session: SecureSession,
    params: Arc<LinkParams>,
    mut dial_guard: Option<DialGuard>,
) {
    let BleLink {
        id: link_id,
        role,
        device,
        mtu,
        tx,
        mut rx,
        close,
    } = link;
    let mtu = mtu.min(MAX_ATT_PAYLOAD);
    let arq_cfg = ArqConfig {
        mtu,
        ..params.arq.clone()
    };
    let mut arq = match ReliableStream::new(arq_cfg) {
        Ok(a) => a,
        Err(e) => {
            warn!(link = link_id, %device, error = %e, "BLE link unusable");
            close.cancel();
            shared.link_ended(link_id, role, None, false).await;
            return;
        }
    };
    debug!(link = link_id, %device, ?role, mtu, "BLE link opened");
    let mut deframer = Deframer::new(MAX_STREAM_MESSAGE);
    let mut stash: VecDeque<u8> = VecDeque::new();
    let mut queue: Option<Arc<PeerQueue>> = None;
    let (ctl_tx, mut ctl_rx) = mpsc::channel::<LinkCtl>(8);
    let mut current: Option<(Vec<u8>, usize)> = None;
    let mut reassembly: Vec<u8> = Vec::new();
    let mut pending_pkt: Option<Vec<u8>> = None;
    let started = Instant::now();
    let mut last_rx = started;
    let mut last_ping: Option<Instant> = None;
    let mut registered: Option<PeerId> = None;
    let mut closing: Option<Closing> = None;
    // Our Close message is sealed (after the frame in progress) / the peer's arrived.
    let mut close_sealed = false;
    let mut peer_closed = false;
    let mut sender: Option<Sender> = None;
    let mut replaced = false;
    let mut ever_authenticated = false;

    if role == LinkRole::Central {
        match session.initiate(started) {
            Ok(msgs) => push_messages(&mut stash, msgs),
            Err(e) => {
                warn!(link = link_id, error = %e, "cannot start BLE handshake");
                close.cancel();
                shared.link_ended(link_id, role, None, false).await;
                return;
            }
        }
    }

    let end = loop {
        let now = Instant::now();
        // Feed the ARQ from the stash, then from the outbound frame queue.
        if !stash.is_empty() {
            let n = arq.write(stash.make_contiguous());
            stash.drain(..n);
        }
        // A closing link finishes the frame in progress but takes no new one.
        while stash.is_empty() && session.is_established() {
            if current.is_none() && (closing.is_some() || arq.backlog() >= LOW_WATER) {
                break;
            }
            if current.is_none() {
                match try_pull(queue.as_ref(), &mut sender) {
                    Some(f) => current = Some((f, 0)),
                    None => break,
                }
            }
            let Some((frame, off)) = current.as_mut() else {
                break;
            };
            let end = (*off + CHUNK).min(frame.len());
            let more = end < frame.len();
            let mut body = Vec::with_capacity(1 + end - *off);
            body.push(u8::from(more));
            body.extend_from_slice(&frame[*off..end]);
            match session.seal(&body) {
                Ok(m) => push_messages(&mut stash, vec![m]),
                Err(e) => {
                    warn!(link = link_id, error = %e, "sealing failed; dropping frame");
                    current = None;
                    break;
                }
            }
            *off = end;
            if !more {
                current = None;
                shared.stats.frames_out.inc();
            }
            let n = arq.write(stash.make_contiguous());
            stash.drain(..n);
        }
        if let Some(c) = closing {
            let deadline = c.deadline(last_rx);
            let established = session.is_established();
            if established && current.is_none() && !close_sealed {
                if let Ok(m) = session.seal_kind(MessageKind::Close, &[]) {
                    push_messages(&mut stash, vec![m]);
                    let n = arq.write(stash.make_contiguous());
                    stash.drain(..n);
                }
                close_sealed = true;
            }
            // Close the stream once both sides said Close and ours is
            // acknowledged: everything either side sent before has arrived.
            let done = !established || (close_sealed && peer_closed);
            if done && stash.is_empty() && arq.is_flushed() {
                arq.close();
            } else if now >= deadline {
                break End::Closed;
            }
        }
        if pending_pkt.is_none() {
            pending_pkt = arq.poll_transmit(now);
        }
        if let Some(e) = arq.error() {
            if pending_pkt.is_none() {
                break match e {
                    tacit_link::ArqError::Closed => End::Closed,
                    tacit_link::ArqError::ClosedByPeer => End::PeerClosed,
                    other => End::Arq(other.to_string()),
                };
            }
        }

        // Timers.
        let mut deadline = now + Duration::from_secs(3600);
        for d in [
            arq.poll_timeout(),
            session.next_deadline(),
            closing.map(|c| c.deadline(last_rx)),
        ]
        .into_iter()
        .flatten()
        {
            deadline = deadline.min(d);
        }
        if session.is_established() {
            let ping_at = last_ping.map_or(last_rx, |p| p.max(last_rx)) + params.keepalive;
            deadline = deadline.min(ping_at).min(last_rx + params.idle_timeout);
        } else {
            deadline = deadline.min(started + params.auth_timeout);
        }
        let deadline = deadline.max(now);
        let can_pull = current.is_none()
            && stash.is_empty()
            && closing.is_none()
            && session.is_established()
            && arq.backlog() < LOW_WATER;

        tokio::select! {
            biased;
            _ = close.cancelled() => break End::BackendGone,
            _ = shared.cancel.cancelled(), if closing.is_none_or(|c| c.handover) => {
                // Shutting down: no hand-over, just the close grace.
                begin_close(&mut closing, &params, false);
                continue;
            }
            permit = tx.reserve(), if pending_pkt.is_some() => {
                match permit {
                    Ok(p) => {
                        if let Some(pkt) = pending_pkt.take() {
                            p.send(pkt);
                        }
                    }
                    Err(_) => break End::BackendGone,
                }
            }
            pkt = rx.recv() => {
                let Some(pkt) = pkt else { break End::BackendGone };
                let now = Instant::now();
                // Closed states surface through arq.error() at the top of the loop.
                match arq.on_packet(&pkt, now) {
                    // Any well-formed packet shows the link is alive (a long
                    // one-way transfer delays the encrypted pong behind the data).
                    Ok(()) => last_rx = now,
                    Err(tacit_link::ArqError::Malformed) => {
                        debug!(link = link_id, "malformed BLE packet ignored");
                    }
                    Err(_) => {}
                }
                let bytes = arq.read(usize::MAX);
                if bytes.is_empty() {
                    continue;
                }
                deframer.push(&bytes);
                let mut stop = None;
                loop {
                    let msg = match deframer.next_message() {
                        Ok(Some(m)) => m,
                        Ok(None) => break,
                        Err(e) => {
                            stop = Some(End::Protocol(e.to_string()));
                            break;
                        }
                    };
                    let out = session.handle(&msg, now);
                    push_messages(&mut stash, out.replies);
                    if out.authenticated {
                        last_rx = now;
                    }
                    if out.rejected {
                        stop = Some(End::Unauthorized);
                        break;
                    }
                    if out.established {
                        ever_authenticated = true;
                        if registered.is_none() {
                            let Some(peer) = session.peer().cloned() else {
                                stop = Some(End::Protocol("established without a peer".into()));
                                break;
                            };
                            let handle = LinkHandle {
                                link_id,
                                role,
                                ctl: ctl_tx.clone(),
                            };
                            let registration = shared.register(&peer, handle).await;
                            dial_guard.take();
                            match registration {
                                Registration::Active(q) => {
                                    queue = Some(q);
                                    info!(link = link_id, peer = %peer, ?role, mtu, "BLE link authenticated");
                                    registered = Some(peer);
                                }
                                Registration::Duplicate => {
                                    // The peer may already send on this link;
                                    // take that, then close it gracefully.
                                    replaced = true;
                                    registered = Some(peer);
                                    if closing.is_none() {
                                        begin_close(&mut closing, &params, true);
                                    }
                                }
                                Registration::Untrusted => {
                                    stop = Some(End::Unauthorized);
                                    break;
                                }
                            }
                        } else {
                            debug!(link = link_id, "BLE link rekeyed");
                        }
                    }
                    if out.rekey_requested && role == LinkRole::Central {
                        if let Ok(m) = session.initiate(now) {
                            push_messages(&mut stash, m);
                        }
                    }
                    if out.lost {
                        stop = Some(End::PeerClosed);
                        break;
                    }
                    if out.closed {
                        // Answer with our own Close after what we still send.
                        peer_closed = true;
                        if closing.is_none() {
                            begin_close(&mut closing, &params, true);
                        }
                    }
                    for body in out.delivered {
                        let Some((&more, chunk)) = body.split_first() else {
                            continue;
                        };
                        if reassembly.len() + chunk.len() > params.max_frame {
                            stop = Some(End::Protocol("frame exceeds the size limit".into()));
                            break;
                        }
                        reassembly.extend_from_slice(chunk);
                        if more == 0 {
                            let frame = std::mem::take(&mut reassembly);
                            if let Some(peer) = &registered {
                                shared.stats.frames_in.inc();
                                shared.deliver(peer, &frame).await;
                            }
                        }
                    }
                    if stop.is_some() {
                        break;
                    }
                }
                if let Some(s) = stop {
                    break s;
                }
            }
            ctl = ctl_rx.recv() => {
                match ctl {
                    Some(LinkCtl::Rekey) => {
                        let now = Instant::now();
                        match role {
                            LinkRole::Central => match session.initiate(now) {
                                Ok(m) => push_messages(&mut stash, m),
                                Err(e) => debug!(link = link_id, error = %e, "rekey not started"),
                            },
                            LinkRole::Peripheral => {
                                if let Ok(m) = session.seal_kind(MessageKind::RekeyRequest, &[]) {
                                    push_messages(&mut stash, vec![m]);
                                }
                            }
                        }
                    }
                    Some(LinkCtl::Handover) => {
                        if closing.is_none() {
                            begin_close(&mut closing, &params, true);
                        }
                    }
                    Some(LinkCtl::Close) | None => {
                        if closing.is_none_or(|c| c.handover) {
                            begin_close(&mut closing, &params, false);
                        }
                    }
                }
            }
            frame = pull(queue.as_ref(), &mut sender), if can_pull && queue.is_some() => {
                if let Some(f) = frame {
                    current = Some((f, 0));
                }
            }
            _ = tokio::time::sleep_until(deadline.into()) => {
                let now = Instant::now();
                arq.on_timeout(now);
                session.on_tick(now);
                if !session.is_established() {
                    if now >= started + params.auth_timeout {
                        break End::AuthTimeout;
                    }
                    continue;
                }
                if now >= last_rx + params.idle_timeout {
                    break End::Idle;
                }
                let ping_due = last_ping.map_or(last_rx, |p| p.max(last_rx)) + params.keepalive;
                if now >= ping_due && closing.is_none() {
                    if let Ok(m) = session.seal_kind(MessageKind::Ping, &[]) {
                        push_messages(&mut stash, vec![m]);
                    }
                    last_ping = Some(now);
                }
                if role == LinkRole::Central
                    && !session.is_handshaking()
                    && session
                        .established_at()
                        .is_some_and(|t| now >= t + params.rekey_interval)
                {
                    if let Ok(m) = session.initiate(now) {
                        debug!(link = link_id, "periodic BLE rekey");
                        push_messages(&mut stash, m);
                    }
                }
            }
        }
    };

    let end = match end {
        End::Closed | End::PeerClosed if replaced => End::Replaced,
        other => other,
    };
    // Best effort: push out whatever the ARQ still has (CLOSE packet included).
    while let Some(p) = pending_pkt
        .take()
        .or_else(|| arq.poll_transmit(Instant::now()))
    {
        if tx.try_send(p).is_err() {
            break;
        }
    }
    close.cancel();
    let stats = arq.stats();
    shared.stats.retransmits.add(stats.retransmitted);
    shared
        .stats
        .packets_out
        .add(stats.data_sent + stats.acks_sent);
    shared.stats.packets_in.add(stats.received);
    match &end {
        End::Closed | End::PeerClosed | End::Replaced => {
            debug!(link = link_id, peer = ?registered, reason = %end, "BLE link closed")
        }
        _ => {
            info!(link = link_id, peer = ?registered, reason = %end, srtt = ?arq.srtt(), "BLE link ended")
        }
    }
    if matches!(end, End::Unauthorized | End::AuthTimeout) {
        shared.stats.auth_failures.inc();
    }
    shared
        .link_ended(link_id, role, registered, ever_authenticated)
        .await;
}

/// Start closing: the Close message follows the frame in progress, and the link
/// gives up after `close_grace` (see [`Closing::deadline`] for a hand-over).
fn begin_close(closing: &mut Option<Closing>, params: &LinkParams, handover: bool) {
    *closing = Some(Closing::new(params.close_grace, handover));
}

fn push_messages(stash: &mut VecDeque<u8>, msgs: Vec<Vec<u8>>) {
    for m in msgs {
        if let Some(f) = encode_frame(&m) {
            stash.extend(f);
        }
    }
}
