//! In-order delivery of a sender's messages despite SMS reordering.
//!
//! Every application message carries `(epoch, seq)`: `epoch` is chosen at random
//! by the sender for each new outbound stream, `seq` counts from 0. The receiver
//! delivers in `seq` order, holds at most `window` early messages, and skips a
//! gap that stays open longer than `gap_timeout` (the sender gave up on it; the
//! sync engine's anti-entropy repairs whatever it carried). Messages of a stream
//! that was replaced are delivered at once, without ordering.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// Header of an application message: epoch (u32 BE) and seq (u32 BE).
pub const SEQ_HEADER: usize = 8;

/// Prefix `body` with `(epoch, seq)`.
pub fn wrap(epoch: u32, seq: u32, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(SEQ_HEADER + body.len());
    v.extend_from_slice(&epoch.to_be_bytes());
    v.extend_from_slice(&seq.to_be_bytes());
    v.extend_from_slice(body);
    v
}

/// Split an application message into `(epoch, seq, body)`.
pub fn unwrap(msg: &[u8]) -> Option<(u32, u32, &[u8])> {
    if msg.len() < SEQ_HEADER {
        return None;
    }
    let epoch = u32::from_be_bytes([msg[0], msg[1], msg[2], msg[3]]);
    let seq = u32::from_be_bytes([msg[4], msg[5], msg[6], msg[7]]);
    Some((epoch, seq, &msg[SEQ_HEADER..]))
}

/// Reorder buffer for one sender.
#[derive(Debug)]
pub struct Reorder {
    window: usize,
    gap_timeout: Duration,
    epoch: Option<u32>,
    retired: Vec<u32>,
    next: u32,
    held: BTreeMap<u32, Vec<u8>>,
    gap_since: Option<Instant>,
    skipped: u64,
}

impl Reorder {
    /// New buffer.
    pub fn new(window: usize, gap_timeout: Duration) -> Self {
        Self {
            window: window.max(1),
            gap_timeout,
            epoch: None,
            retired: Vec::new(),
            next: 0,
            held: BTreeMap::new(),
            gap_since: None,
            skipped: 0,
        }
    }

    /// Messages skipped over (gaps given up on).
    pub fn skipped(&self) -> u64 {
        self.skipped
    }

    /// Messages held waiting for a gap.
    pub fn held(&self) -> usize {
        self.held.len()
    }

    /// Accept one message; returns the bodies now deliverable, in order.
    pub fn push(&mut self, epoch: u32, seq: u32, body: Vec<u8>, now: Instant) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        match self.epoch {
            Some(e) if e == epoch => {}
            _ if self.retired.contains(&epoch) => {
                out.push(body);
                return out;
            }
            prev => {
                // A new stream: flush the old one and start over.
                out.extend(std::mem::take(&mut self.held).into_values());
                if let Some(p) = prev {
                    self.retired.push(p);
                    if self.retired.len() > 4 {
                        self.retired.remove(0);
                    }
                }
                self.epoch = Some(epoch);
                self.next = 0;
                self.gap_since = None;
            }
        }
        if seq < self.next {
            return out; // already delivered
        }
        if seq == self.next {
            out.push(body);
            self.next = self.next.wrapping_add(1);
            self.drain_ready(&mut out, now);
        } else {
            self.held.entry(seq).or_insert(body);
            self.gap_since.get_or_insert(now);
            while self.held.len() > self.window {
                self.skip_gap(&mut out, now);
            }
        }
        self.poll(now, &mut out);
        out
    }

    /// Give up on gaps older than the timeout; returns deliverable bodies.
    pub fn tick(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        self.poll(now, &mut out);
        out
    }

    fn poll(&mut self, now: Instant, out: &mut Vec<Vec<u8>>) {
        // Each round delivers at least one held message, so this terminates.
        while !self.held.is_empty()
            && self
                .gap_since
                .is_some_and(|t| now.saturating_duration_since(t) >= self.gap_timeout)
        {
            self.skip_gap(out, now);
        }
        if self.held.is_empty() {
            self.gap_since = None;
        }
    }

    fn skip_gap(&mut self, out: &mut Vec<Vec<u8>>, now: Instant) {
        let Some((&first, _)) = self.held.first_key_value() else {
            self.gap_since = None;
            return;
        };
        self.skipped += u64::from(first.wrapping_sub(self.next));
        self.next = first;
        self.drain_ready(out, now);
    }

    fn drain_ready(&mut self, out: &mut Vec<Vec<u8>>, now: Instant) {
        while let Some(b) = self.held.remove(&self.next) {
            out.push(b);
            self.next = self.next.wrapping_add(1);
        }
        // Remaining messages wait behind a new gap.
        self.gap_since = (!self.held.is_empty()).then_some(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b(n: u8) -> Vec<u8> {
        vec![n]
    }

    #[test]
    fn wrap_roundtrip() {
        let m = wrap(7, 9, b"hi");
        assert_eq!(unwrap(&m), Some((7, 9, &b"hi"[..])));
        assert_eq!(unwrap(&[1, 2]), None);
    }

    #[test]
    fn delivers_in_order() {
        let mut r = Reorder::new(8, Duration::from_secs(60));
        let now = Instant::now();
        assert!(r.push(1, 2, b(2), now).is_empty());
        assert!(r.push(1, 1, b(1), now).is_empty());
        assert_eq!(r.push(1, 0, b(0), now), vec![b(0), b(1), b(2)]);
        assert!(r.push(1, 1, b(1), now).is_empty(), "duplicate dropped");
        assert_eq!(r.push(1, 3, b(3), now), vec![b(3)]);
    }

    #[test]
    fn skips_gaps_after_timeout_or_overflow() {
        let mut r = Reorder::new(2, Duration::from_secs(10));
        let t0 = Instant::now();
        assert!(r.push(1, 1, b(1), t0).is_empty());
        assert_eq!(r.tick(t0 + Duration::from_secs(11)), vec![b(1)]);
        assert_eq!(r.skipped(), 1);
        assert!(r.push(1, 4, b(4), t0).is_empty());
        assert!(r.push(1, 5, b(5), t0).is_empty());
        assert_eq!(
            r.push(1, 6, b(6), t0),
            vec![b(4), b(5), b(6)],
            "window overflow"
        );
    }

    #[test]
    fn new_epoch_restarts_and_old_epoch_passes_through() {
        let mut r = Reorder::new(8, Duration::from_secs(60));
        let now = Instant::now();
        assert_eq!(r.push(1, 0, b(0), now), vec![b(0)]);
        assert!(r.push(1, 2, b(2), now).is_empty());
        assert_eq!(r.push(2, 0, b(9), now), vec![b(2), b(9)]);
        assert_eq!(r.push(1, 5, b(5), now), vec![b(5)], "retired epoch");
        assert_eq!(r.push(2, 1, b(10), now), vec![b(10)]);
    }
}
