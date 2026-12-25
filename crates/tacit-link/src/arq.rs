//! Reliable, ordered, flow-controlled byte stream over a lossy packet pipe (sans-IO).
//!
//! GATT writes-without-response and notifications are usually delivered in
//! order, but platform stacks drop them when their queues overflow and links
//! break without warning, so the BLE transport does not rely on them being
//! reliable. [`ReliableStream`] is a small selective-repeat ARQ:
//!
//! ```text
//! DATA  0x01 | seq(u16 BE) | ack(u16 BE) | wnd(u16 BE) | payload (1..=mtu-7 bytes)
//! ACK   0x02 | ack(u16 BE) | wnd(u16 BE) | sack(u32 BE)
//! CLOSE 0x03
//! ```
//!
//! - `seq` numbers packets (wrapping); `ack` is the next sequence number the
//!   sender of the packet expects (cumulative); `wnd` is how many packets from
//!   `ack` on the receiver will accept (flow control: it shrinks when the
//!   application does not read).
//! - The receiver buffers out-of-order packets inside its window and acks after
//!   two packets or after `ack_delay`, immediately when a packet arrives out of
//!   order.
//! - Bit `i` of `sack` says packet `ack + 1 + i` arrived (selective ack); the
//!   sender retransmits holes below the highest selectively acked packet once
//!   they have been outstanding for a round trip.
//! - The sender retransmits the oldest unacknowledged packet when its timer
//!   (RFC 6298 estimator, Karn's rule, exponential backoff reset by new acks)
//!   expires, and on three duplicate acks. With a zero window it keeps one packet in flight as a
//!   window probe. The stream fails after `max_retransmits` consecutive timeouts
//!   without hearing anything from the peer.
//! - Memory is bounded: `send_buffer` bytes on the sending side, `recv_buffer`
//!   (+ one window of out-of-order packets) on the receiving side.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

const P_DATA: u8 = 0x01;
const P_ACK: u8 = 0x02;
const P_CLOSE: u8 = 0x03;
/// Header of a DATA packet.
pub const DATA_HEADER: usize = 7;
/// Smallest usable MTU (the ATT default of 23 minus the 3-byte ATT header).
pub const MIN_MTU: usize = 20;
/// Largest window (keeps sequence comparisons unambiguous).
pub const MAX_WINDOW: u16 = 1024;

/// Stream parameters.
#[derive(Debug, Clone)]
pub struct ArqConfig {
    /// Largest packet the pipe carries (for GATT: negotiated ATT MTU − 3).
    pub mtu: usize,
    /// Packets in flight / accepted out of order (1..=[`MAX_WINDOW`]).
    pub max_window: u16,
    /// Bytes [`ReliableStream::write`] accepts that are not acknowledged yet.
    pub send_buffer: usize,
    /// Received in-order bytes held until the application reads them.
    pub recv_buffer: usize,
    /// Retransmission timeout before the first RTT sample.
    pub initial_rto: Duration,
    /// Lower bound of the retransmission timeout.
    pub min_rto: Duration,
    /// Upper bound of the retransmission timeout (and of backoff).
    pub max_rto: Duration,
    /// Consecutive timeouts without any packet from the peer before failing.
    pub max_retransmits: u32,
    /// Delay of a standalone ACK.
    pub ack_delay: Duration,
}

impl Default for ArqConfig {
    fn default() -> Self {
        Self {
            mtu: 182,
            max_window: 32,
            send_buffer: 256 * 1024,
            recv_buffer: 256 * 1024,
            initial_rto: Duration::from_millis(1000),
            min_rto: Duration::from_millis(200),
            max_rto: Duration::from_secs(8),
            max_retransmits: 8,
            ack_delay: Duration::from_millis(20),
        }
    }
}

/// Why a stream stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArqError {
    /// The configuration is unusable.
    Config(String),
    /// A packet could not be parsed (it was ignored).
    Malformed,
    /// The peer stopped answering.
    TimedOut,
    /// The peer closed the stream.
    ClosedByPeer,
    /// This side closed the stream.
    Closed,
}

impl std::fmt::Display for ArqError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(s) => write!(f, "invalid ARQ configuration: {s}"),
            Self::Malformed => f.write_str("malformed packet"),
            Self::TimedOut => f.write_str("peer stopped answering"),
            Self::ClosedByPeer => f.write_str("closed by peer"),
            Self::Closed => f.write_str("closed"),
        }
    }
}

impl std::error::Error for ArqError {}

/// Counters for telemetry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ArqStats {
    /// DATA packets sent for the first time.
    pub data_sent: u64,
    /// DATA packets retransmitted.
    pub retransmitted: u64,
    /// Standalone ACKs sent.
    pub acks_sent: u64,
    /// Valid packets received.
    pub received: u64,
    /// DATA packets received out of order or duplicated.
    pub out_of_order: u64,
    /// Malformed packets ignored.
    pub malformed: u64,
}

struct Segment {
    seq: u16,
    data: Vec<u8>,
    sent_at: Instant,
    retransmitted: bool,
    sacked: bool,
}

/// One end of a reliable stream. See the [module docs](self).
pub struct ReliableStream {
    cfg: ArqConfig,
    payload_max: usize,
    // sender
    send_q: VecDeque<u8>,
    inflight: VecDeque<Segment>,
    inflight_bytes: usize,
    next_seq: u16,
    peer_wnd: u16,
    retransmit: VecDeque<u16>,
    rto: Duration,
    base_rto: Duration,
    srtt: Option<Duration>,
    rttvar: Duration,
    rto_deadline: Option<Instant>,
    dup_acks: u8,
    timeouts: u32,
    // receiver
    rcv_next: u16,
    reorder: HashMap<u16, Vec<u8>>,
    reorder_bytes: usize,
    ready: VecDeque<u8>,
    ack_pending: bool,
    ack_now: bool,
    ack_deadline: Option<Instant>,
    unacked_rx: u8,
    last_adv_wnd: u16,
    // state
    close_requested: bool,
    close_sent: bool,
    error: Option<ArqError>,
    stats: ArqStats,
}

impl std::fmt::Debug for ReliableStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReliableStream")
            .field("mtu", &self.cfg.mtu)
            .field("inflight", &self.inflight.len())
            .field("queued", &self.send_q.len())
            .field("ready", &self.ready.len())
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

fn dist(from: u16, to: u16) -> u16 {
    to.wrapping_sub(from)
}

impl ReliableStream {
    /// New stream. Both ends start at sequence number 0.
    pub fn new(cfg: ArqConfig) -> Result<Self, ArqError> {
        if cfg.mtu < MIN_MTU {
            return Err(ArqError::Config(format!("mtu must be ≥ {MIN_MTU}")));
        }
        if cfg.max_window == 0 || cfg.max_window > MAX_WINDOW {
            return Err(ArqError::Config(format!(
                "max_window must be in 1..={MAX_WINDOW}"
            )));
        }
        if cfg.min_rto.is_zero() || cfg.min_rto > cfg.max_rto || cfg.max_retransmits == 0 {
            return Err(ArqError::Config("invalid retransmission timers".into()));
        }
        let payload_max = cfg.mtu - DATA_HEADER;
        if cfg.recv_buffer < payload_max || cfg.send_buffer < payload_max {
            return Err(ArqError::Config("buffers must hold one packet".into()));
        }
        let rto = cfg.initial_rto.clamp(cfg.min_rto, cfg.max_rto);
        let last_adv_wnd = cfg.max_window;
        Ok(Self {
            payload_max,
            send_q: VecDeque::new(),
            inflight: VecDeque::new(),
            inflight_bytes: 0,
            next_seq: 0,
            peer_wnd: cfg.max_window,
            retransmit: VecDeque::new(),
            rto,
            base_rto: rto,
            srtt: None,
            rttvar: Duration::ZERO,
            rto_deadline: None,
            dup_acks: 0,
            timeouts: 0,
            rcv_next: 0,
            reorder: HashMap::new(),
            reorder_bytes: 0,
            ready: VecDeque::new(),
            ack_pending: false,
            ack_now: false,
            ack_deadline: None,
            unacked_rx: 0,
            last_adv_wnd,
            close_requested: false,
            close_sent: false,
            error: None,
            stats: ArqStats::default(),
            cfg,
        })
    }

    /// The configuration.
    pub fn config(&self) -> &ArqConfig {
        &self.cfg
    }

    /// Counters.
    pub fn stats(&self) -> ArqStats {
        self.stats
    }

    /// Smoothed round-trip time, once measured.
    pub fn srtt(&self) -> Option<Duration> {
        self.srtt
    }

    /// Why the stream stopped, if it did.
    pub fn error(&self) -> Option<&ArqError> {
        self.error.as_ref()
    }

    /// Whether the stream is still usable.
    pub fn is_open(&self) -> bool {
        self.error.is_none() && !self.close_requested
    }

    /// Bytes [`Self::write`] would accept now.
    pub fn send_capacity(&self) -> usize {
        if !self.is_open() {
            return 0;
        }
        self.cfg
            .send_buffer
            .saturating_sub(self.send_q.len() + self.inflight_bytes)
    }

    /// Bytes written but not yet acknowledged (queued + in flight).
    pub fn backlog(&self) -> usize {
        self.send_q.len() + self.inflight_bytes
    }

    /// Whether everything written has been acknowledged.
    pub fn is_flushed(&self) -> bool {
        self.send_q.is_empty() && self.inflight.is_empty()
    }

    /// Queue bytes for sending; returns how many were accepted (backpressure).
    pub fn write(&mut self, data: &[u8]) -> usize {
        let n = data.len().min(self.send_capacity());
        self.send_q.extend(&data[..n]);
        n
    }

    /// Bytes ready to read.
    pub fn readable(&self) -> usize {
        self.ready.len()
    }

    /// Read up to `max` in-order bytes.
    pub fn read(&mut self, max: usize) -> Vec<u8> {
        let n = max.min(self.ready.len());
        let out: Vec<u8> = self.ready.drain(..n).collect();
        if n > 0 {
            // Window update when the window grew noticeably since the last advert.
            let w = self.adv_window();
            if self.last_adv_wnd < w && (self.last_adv_wnd == 0 || w - self.last_adv_wnd >= 4) {
                self.ack_pending = true;
                self.ack_now = true;
            }
        }
        out
    }

    /// Request a graceful close: a CLOSE packet is sent (best effort) and the
    /// stream stops accepting writes.
    pub fn close(&mut self) {
        self.close_requested = true;
    }

    fn adv_window(&self) -> u16 {
        let used = self.ready.len() + self.reorder_bytes;
        let free = self.cfg.recv_buffer.saturating_sub(used);
        let pkts = free / self.payload_max;
        u16::try_from(pkts)
            .unwrap_or(u16::MAX)
            .min(self.cfg.max_window)
    }

    /// Feed one packet from the peer.
    pub fn on_packet(&mut self, pkt: &[u8], now: Instant) -> Result<(), ArqError> {
        if let Some(e) = &self.error {
            return Err(e.clone());
        }
        let Some((&t, body)) = pkt.split_first() else {
            self.stats.malformed += 1;
            return Err(ArqError::Malformed);
        };
        match t {
            P_DATA if body.len() > 6 && pkt.len() <= self.cfg.mtu => {
                let seq = u16::from_be_bytes([body[0], body[1]]);
                let ack = u16::from_be_bytes([body[2], body[3]]);
                let wnd = u16::from_be_bytes([body[4], body[5]]);
                self.stats.received += 1;
                self.timeouts = 0;
                self.on_ack(ack, wnd, true, now);
                self.on_data(seq, &body[6..]);
                Ok(())
            }
            P_ACK if body.len() == 8 => {
                let ack = u16::from_be_bytes([body[0], body[1]]);
                let wnd = u16::from_be_bytes([body[2], body[3]]);
                let sack = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
                self.stats.received += 1;
                self.timeouts = 0;
                self.on_ack(ack, wnd, false, now);
                self.on_sack(ack, sack, now);
                Ok(())
            }
            P_CLOSE if body.is_empty() => {
                self.stats.received += 1;
                self.error = Some(ArqError::ClosedByPeer);
                Ok(())
            }
            _ => {
                self.stats.malformed += 1;
                Err(ArqError::Malformed)
            }
        }
    }

    fn on_ack(&mut self, ack: u16, wnd: u16, carried_data: bool, now: Instant) {
        let una = self
            .inflight
            .front()
            .map(|s| s.seq)
            .unwrap_or(self.next_seq);
        let advance = dist(una, ack);
        if usize::from(advance) > self.inflight.len() {
            // Acks something never sent (or very old): ignore the ack part.
            return;
        }
        let prev_wnd = self.peer_wnd;
        self.peer_wnd = wnd.min(MAX_WINDOW);
        if advance == 0 {
            if !carried_data && !self.inflight.is_empty() && prev_wnd == self.peer_wnd {
                self.dup_acks = self.dup_acks.saturating_add(1);
                if self.dup_acks == 3 {
                    if let Some(s) = self.inflight.front() {
                        let seq = s.seq;
                        if !self.retransmit.contains(&seq) {
                            self.retransmit.push_back(seq);
                        }
                    }
                }
            }
            return;
        }
        self.dup_acks = 0;
        // RTT sample: the youngest newly acknowledged packet that was neither
        // retransmitted (Karn) nor already selectively acked — older ones may have
        // waited behind a hole and would inflate the estimate.
        let mut sample: Option<Duration> = None;
        for _ in 0..advance {
            if let Some(s) = self.inflight.pop_front() {
                self.inflight_bytes -= s.data.len();
                if !s.retransmitted && !s.sacked {
                    let r = now.saturating_duration_since(s.sent_at);
                    sample = Some(sample.map_or(r, |x| x.min(r)));
                }
                self.retransmit.retain(|q| *q != s.seq);
            }
        }
        if let Some(r) = sample {
            self.update_rtt(r);
        }
        // New data acknowledged: undo the exponential backoff.
        self.rto = self.base_rto;
        self.rto_deadline = if self.inflight.is_empty() {
            None
        } else {
            Some(now + self.rto)
        };
    }

    fn update_rtt(&mut self, r: Duration) {
        match self.srtt {
            None => {
                self.srtt = Some(r);
                self.rttvar = r / 2;
            }
            Some(s) => {
                let diff = s.abs_diff(r);
                self.rttvar = (self.rttvar * 3 + diff) / 4;
                self.srtt = Some((s * 7 + r) / 8);
            }
        }
        let srtt = self.srtt.unwrap_or(r);
        self.base_rto = (srtt + (self.rttvar * 4).max(Duration::from_millis(10)))
            .clamp(self.cfg.min_rto, self.cfg.max_rto);
        self.rto = self.base_rto;
    }

    fn on_sack(&mut self, ack: u16, sack: u32, now: Instant) {
        // Only meaningful relative to the current cumulative ack (a stale, reordered
        // ACK must not mark the wrong packets).
        if sack == 0 || self.inflight.front().map(|s| s.seq) != Some(ack) {
            return;
        }
        // Bit i covers `una + 1 + i` (the ack just processed equals una).
        let mut highest = None;
        let mut sample: Option<Duration> = None;
        for (i, seg) in self.inflight.iter_mut().enumerate().skip(1).take(32) {
            if sack & (1u32 << (i - 1)) != 0 {
                if !seg.sacked && !seg.retransmitted {
                    let r = now.saturating_duration_since(seg.sent_at);
                    sample = Some(sample.map_or(r, |x| x.min(r)));
                }
                seg.sacked = true;
                highest = Some(i);
            }
        }
        if let Some(r) = sample {
            self.update_rtt(r);
        }
        let Some(highest) = highest else { return };
        let min_age = self.srtt.unwrap_or(self.base_rto);
        let mut holes = Vec::new();
        for seg in self.inflight.iter().take(highest) {
            if !seg.sacked && now.saturating_duration_since(seg.sent_at) >= min_age {
                holes.push(seg.seq);
            }
        }
        for seq in holes {
            if !self.retransmit.contains(&seq) {
                self.retransmit.push_back(seq);
            }
        }
    }

    fn sack_bits(&self) -> u32 {
        let mut bits = 0u32;
        for i in 0..32u16 {
            if self
                .reorder
                .contains_key(&self.rcv_next.wrapping_add(1 + i))
            {
                bits |= 1 << i;
            }
        }
        bits
    }

    fn on_data(&mut self, seq: u16, payload: &[u8]) {
        let off = dist(self.rcv_next, seq);
        let wnd = self.adv_window().max(1);
        if off >= wnd {
            // Duplicate (already delivered, offset wraps high) or beyond the window.
            self.stats.out_of_order += 1;
            self.ack_pending = true;
            self.ack_now = true;
            return;
        }
        if self.ready.len() + self.reorder_bytes + payload.len() > self.cfg.recv_buffer {
            // Window probe while the application is not reading: drop it, but
            // answer so the sender knows we are alive and still full.
            self.ack_pending = true;
            self.ack_now = true;
            return;
        }
        if off > 0 {
            self.stats.out_of_order += 1;
            if !self.reorder.contains_key(&seq) {
                self.reorder_bytes += payload.len();
                self.reorder.insert(seq, payload.to_vec());
            }
            self.ack_pending = true;
            self.ack_now = true;
            return;
        }
        self.ready.extend(payload);
        self.rcv_next = self.rcv_next.wrapping_add(1);
        while let Some(p) = self.reorder.remove(&self.rcv_next) {
            self.reorder_bytes -= p.len();
            self.ready.extend(&p);
            self.rcv_next = self.rcv_next.wrapping_add(1);
            self.ack_now = true;
        }
        self.ack_pending = true;
        self.unacked_rx = self.unacked_rx.saturating_add(1);
        if self.unacked_rx >= 2 {
            self.ack_now = true;
        }
    }

    /// Next packet to hand to the pipe, if any. Call until it returns `None`.
    pub fn poll_transmit(&mut self, now: Instant) -> Option<Vec<u8>> {
        if self.error.is_some() {
            return None;
        }
        // Retransmissions first.
        while let Some(seq) = self.retransmit.pop_front() {
            let ack = self.rcv_next;
            let wnd = self.adv_window();
            if let Some(s) = self.inflight.iter_mut().find(|s| s.seq == seq && !s.sacked) {
                s.retransmitted = true;
                s.sent_at = now;
                let pkt = data_packet(seq, ack, wnd, &s.data);
                self.stats.retransmitted += 1;
                self.after_ack_sent(wnd);
                if self.rto_deadline.is_none() {
                    self.rto_deadline = Some(now + self.rto);
                }
                return Some(pkt);
            }
        }
        // New data inside the peer's window (one packet as a probe when it is 0).
        let allowed = usize::from(self.peer_wnd.max(1));
        if !self.send_q.is_empty() && self.inflight.len() < allowed {
            let n = self.send_q.len().min(self.payload_max);
            let data: Vec<u8> = self.send_q.drain(..n).collect();
            let seq = self.next_seq;
            self.next_seq = self.next_seq.wrapping_add(1);
            let ack = self.rcv_next;
            let wnd = self.adv_window();
            let pkt = data_packet(seq, ack, wnd, &data);
            self.inflight_bytes += data.len();
            self.inflight.push_back(Segment {
                seq,
                data,
                sent_at: now,
                retransmitted: false,
                sacked: false,
            });
            if self.rto_deadline.is_none() {
                self.rto_deadline = Some(now + self.rto);
            }
            self.stats.data_sent += 1;
            self.after_ack_sent(wnd);
            return Some(pkt);
        }
        if self.ack_pending && (self.ack_now || self.ack_deadline.is_some_and(|d| d <= now)) {
            let wnd = self.adv_window();
            let mut pkt = Vec::with_capacity(9);
            pkt.push(P_ACK);
            pkt.extend_from_slice(&self.rcv_next.to_be_bytes());
            pkt.extend_from_slice(&wnd.to_be_bytes());
            pkt.extend_from_slice(&self.sack_bits().to_be_bytes());
            self.stats.acks_sent += 1;
            self.after_ack_sent(wnd);
            return Some(pkt);
        }
        if self.ack_pending && self.ack_deadline.is_none() {
            self.ack_deadline = Some(now + self.cfg.ack_delay);
        }
        if self.close_requested && !self.close_sent && self.inflight.is_empty() {
            self.close_sent = true;
            self.error = Some(ArqError::Closed);
            return Some(vec![P_CLOSE]);
        }
        None
    }

    fn after_ack_sent(&mut self, wnd: u16) {
        self.ack_pending = false;
        self.ack_now = false;
        self.ack_deadline = None;
        self.unacked_rx = 0;
        self.last_adv_wnd = wnd;
    }

    /// Earliest instant at which [`Self::on_timeout`] must run.
    pub fn poll_timeout(&self) -> Option<Instant> {
        if self.error.is_some() {
            return None;
        }
        match (self.rto_deadline, self.ack_deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Handle expired timers.
    pub fn on_timeout(&mut self, now: Instant) {
        if self.error.is_some() {
            return;
        }
        if self.ack_deadline.is_some_and(|d| d <= now) {
            self.ack_now = true;
        }
        if let Some(d) = self.rto_deadline {
            if d <= now {
                self.timeouts += 1;
                if self.timeouts > self.cfg.max_retransmits {
                    self.error = Some(ArqError::TimedOut);
                    return;
                }
                if let Some(s) = self.inflight.iter().find(|s| !s.sacked) {
                    let seq = s.seq;
                    if !self.retransmit.contains(&seq) {
                        self.retransmit.push_front(seq);
                    }
                }
                self.rto = (self.rto * 2).min(self.cfg.max_rto);
                self.rto_deadline = if self.inflight.is_empty() {
                    None
                } else {
                    Some(now + self.rto)
                };
            }
        }
    }
}

fn data_packet(seq: u16, ack: u16, wnd: u16, data: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(DATA_HEADER + data.len());
    p.push(P_DATA);
    p.extend_from_slice(&seq.to_be_bytes());
    p.extend_from_slice(&ack.to_be_bytes());
    p.extend_from_slice(&wnd.to_be_bytes());
    p.extend_from_slice(data);
    p
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use rand::rngs::StdRng;
    use rand::{RngExt, SeedableRng};

    struct Net {
        rng: StdRng,
        loss: f64,
        reorder: f64,
        dup: f64,
    }

    /// Run two streams over a simulated pipe until `data` has crossed from a to b.
    fn transfer(cfg: ArqConfig, data: &[u8], net: &mut Net, read_chunk: usize) -> Vec<u8> {
        let mut a = ReliableStream::new(cfg.clone()).unwrap();
        let mut b = ReliableStream::new(cfg).unwrap();
        let mut now = Instant::now();
        let mut written = 0;
        let mut got = Vec::new();
        // (deliver_at, to_b, packet)
        let mut wire: Vec<(Instant, bool, Vec<u8>)> = Vec::new();
        for _ in 0..2_000_000 {
            if got.len() == data.len() && a.is_flushed() {
                break;
            }
            written += a.write(&data[written..]);
            for (s, to_b) in [(&mut a, true), (&mut b, false)] {
                while let Some(p) = s.poll_transmit(now) {
                    if net.rng.random_bool(net.loss) {
                        continue;
                    }
                    let delay = if net.rng.random_bool(net.reorder) {
                        Duration::from_millis(net.rng.random_range(5..80))
                    } else {
                        Duration::from_millis(5)
                    };
                    if net.rng.random_bool(net.dup) {
                        wire.push((now + delay * 2, to_b, p.clone()));
                    }
                    wire.push((now + delay, to_b, p));
                }
            }
            got.extend(b.read(read_chunk));
            // advance time to next event
            let next_wire = wire.iter().map(|w| w.0).min();
            let next_t = [next_wire, a.poll_timeout(), b.poll_timeout()]
                .into_iter()
                .flatten()
                .min();
            match next_t {
                Some(t) if t > now => now = t,
                Some(_) => {}
                None => now += Duration::from_millis(1),
            }
            let (due, rest): (Vec<_>, Vec<_>) = wire.drain(..).partition(|w| w.0 <= now);
            wire = rest;
            for (_, to_b, p) in due {
                let _ = if to_b {
                    b.on_packet(&p, now)
                } else {
                    a.on_packet(&p, now)
                };
            }
            a.on_timeout(now);
            b.on_timeout(now);
            assert!(a.error().is_none(), "sender failed: {:?}", a.error());
        }
        got
    }

    fn small_cfg() -> ArqConfig {
        ArqConfig {
            mtu: 23,
            max_window: 8,
            send_buffer: 4096,
            recv_buffer: 512,
            ..ArqConfig::default()
        }
    }

    #[test]
    fn lossless_transfer() {
        let data: Vec<u8> = (0..20_000u32).map(|i| (i * 7) as u8).collect();
        let mut net = Net {
            rng: StdRng::seed_from_u64(1),
            loss: 0.0,
            reorder: 0.0,
            dup: 0.0,
        };
        assert_eq!(transfer(small_cfg(), &data, &mut net, usize::MAX), data);
    }

    #[test]
    fn lossy_reordering_transfer_with_slow_reader() {
        let data: Vec<u8> = (0..30_000u32).map(|i| (i * 13) as u8).collect();
        let mut net = Net {
            rng: StdRng::seed_from_u64(7),
            loss: 0.15,
            reorder: 0.3,
            dup: 0.05,
        };
        assert_eq!(transfer(small_cfg(), &data, &mut net, 10), data);
    }

    #[test]
    fn sequence_wraparound() {
        let cfg = ArqConfig {
            mtu: 20,
            ..small_cfg()
        };
        // 13-byte payloads → > 65536 packets wraps the u16 sequence space.
        let data: Vec<u8> = (0..(13 * 70_000u32)).map(|i| (i % 251) as u8).collect();
        let mut net = Net {
            rng: StdRng::seed_from_u64(3),
            loss: 0.01,
            reorder: 0.05,
            dup: 0.0,
        };
        assert_eq!(transfer(cfg, &data, &mut net, usize::MAX), data);
    }

    #[test]
    fn peer_silence_times_out() {
        let mut a = ReliableStream::new(small_cfg()).unwrap();
        let mut now = Instant::now();
        a.write(b"hello");
        for _ in 0..100 {
            while a.poll_transmit(now).is_some() {}
            if let Some(t) = a.poll_timeout() {
                now = t;
            }
            a.on_timeout(now);
            if a.error().is_some() {
                break;
            }
        }
        assert_eq!(a.error(), Some(&ArqError::TimedOut));
        assert_eq!(a.send_capacity(), 0);
    }

    #[test]
    fn backpressure_bounds_buffers() {
        let mut a = ReliableStream::new(small_cfg()).unwrap();
        assert_eq!(a.write(&vec![0u8; 10_000]), 4096);
        assert_eq!(a.write(b"x"), 0);
    }

    #[test]
    fn zero_window_is_probed_not_failed() {
        let cfg = small_cfg();
        let mut a = ReliableStream::new(cfg.clone()).unwrap();
        let mut b = ReliableStream::new(cfg).unwrap();
        let mut now = Instant::now();
        a.write(&vec![1u8; 4000]);
        // b never reads for a long time: a must keep probing and not fail.
        for _ in 0..2000 {
            while let Some(p) = a.poll_transmit(now) {
                let _ = b.on_packet(&p, now);
            }
            while let Some(p) = b.poll_transmit(now) {
                let _ = a.on_packet(&p, now);
            }
            now += Duration::from_millis(50);
            a.on_timeout(now);
            b.on_timeout(now);
        }
        assert!(a.error().is_none());
        assert!(b.readable() <= 512);
        // Reader drains: transfer completes.
        let mut got = b.read(usize::MAX);
        for _ in 0..20_000 {
            while let Some(p) = a.poll_transmit(now) {
                let _ = b.on_packet(&p, now);
            }
            while let Some(p) = b.poll_transmit(now) {
                let _ = a.on_packet(&p, now);
            }
            got.extend(b.read(usize::MAX));
            if got.len() == 4000 {
                break;
            }
            now += Duration::from_millis(5);
            a.on_timeout(now);
            b.on_timeout(now);
        }
        assert_eq!(got, vec![1u8; 4000]);
    }

    #[test]
    fn close_handshake() {
        let mut a = ReliableStream::new(small_cfg()).unwrap();
        let mut b = ReliableStream::new(small_cfg()).unwrap();
        let now = Instant::now();
        a.close();
        let p = a.poll_transmit(now).unwrap();
        b.on_packet(&p, now).unwrap();
        assert_eq!(b.error(), Some(&ArqError::ClosedByPeer));
        assert_eq!(a.error(), Some(&ArqError::Closed));
    }

    #[test]
    fn malformed_packets_ignored() {
        let mut b = ReliableStream::new(small_cfg()).unwrap();
        let now = Instant::now();
        for p in [&[][..], &[9], &[1, 0], &[2, 0, 0], &[3, 1], &[1; 40][..]] {
            assert!(b.on_packet(p, now).is_err());
        }
        assert!(b.error().is_none());
        // ack for data never sent is ignored
        b.on_packet(&[2, 0, 50, 0, 8, 0, 0, 0, 0], now).unwrap();
        assert!(b.is_flushed());
    }

    #[test]
    fn bad_config_rejected() {
        assert!(ReliableStream::new(ArqConfig {
            mtu: 10,
            ..ArqConfig::default()
        })
        .is_err());
        assert!(ReliableStream::new(ArqConfig {
            max_window: 0,
            ..ArqConfig::default()
        })
        .is_err());
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(24))]
        #[test]
        fn delivers_exactly_once_in_order(
            seed in any::<u64>(),
            len in 1usize..6000,
            loss in 0.0f64..0.25,
            reorder in 0.0f64..0.5,
            mtu in 20usize..200,
            window in 1u16..40,
            read_chunk in 1usize..400,
        ) {
            let cfg = ArqConfig { mtu, max_window: window, send_buffer: 2048, recv_buffer: 1024.max(mtu), max_retransmits: 16, ..ArqConfig::default() };
            let data: Vec<u8> = (0..len).map(|i| (i as u64 ^ seed) as u8).collect();
            let mut net = Net { rng: StdRng::seed_from_u64(seed), loss, reorder, dup: 0.05 };
            prop_assert_eq!(transfer(cfg, &data, &mut net, read_chunk), data);
        }

        #[test]
        fn arbitrary_packets_never_panic(pkts in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..64), 0..64)) {
            let mut s = ReliableStream::new(small_cfg()).unwrap();
            let now = Instant::now();
            s.write(b"abc");
            for p in pkts {
                let _ = s.on_packet(&p, now);
                while s.poll_transmit(now).is_some() {}
                s.on_timeout(now);
            }
        }
    }
}
