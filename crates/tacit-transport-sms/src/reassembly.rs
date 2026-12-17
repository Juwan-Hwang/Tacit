//! Bounded reassembly of segmented messages, with duplicate suppression.
//!
//! Limits (all enforced before anything is buffered):
//!
//! - partial messages per sender and in total, and the bytes they hold;
//! - a partial message that does not complete within `timeout` is dropped;
//! - when a limit is reached the **oldest** partial message (of that sender
//!   first) is evicted, so a flood cannot pin memory;
//! - the ids of recently completed messages are remembered per sender
//!   (`recent_ids`), so a retransmitted copy is recognised and not delivered
//!   twice.

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::Hash;
use std::time::{Duration, Instant};

/// Reassembly limits.
#[derive(Debug, Clone)]
pub struct ReassemblyLimits {
    /// Partial messages one sender may have.
    pub max_partial_per_sender: usize,
    /// Partial messages in total.
    pub max_partial_total: usize,
    /// Bytes held by partial messages in total.
    pub max_bytes_total: usize,
    /// A partial message older than this is dropped.
    pub timeout: Duration,
    /// Completed message ids remembered per sender.
    pub recent_ids: usize,
}

impl Default for ReassemblyLimits {
    fn default() -> Self {
        Self {
            max_partial_per_sender: 8,
            max_partial_total: 64,
            max_bytes_total: 256 * 1024,
            timeout: Duration::from_secs(15 * 60),
            recent_ids: 512,
        }
    }
}

/// Result of adding one segment.
#[derive(Debug, PartialEq, Eq)]
pub enum Push {
    /// Stored; the message is not complete yet.
    Incomplete,
    /// The message is complete.
    Complete(Vec<u8>),
    /// The segment belongs to a message already completed (or is a repeat of a
    /// segment already held).
    Duplicate,
}

#[derive(Debug)]
struct Partial {
    parts: Vec<Option<Vec<u8>>>,
    received: usize,
    bytes: usize,
    first: Instant,
    last_nack: Option<Instant>,
    nacks: u32,
}

#[derive(Debug, Default)]
struct Recent {
    order: VecDeque<u32>,
    set: HashSet<u32>,
}

impl Recent {
    fn insert(&mut self, id: u32, cap: usize) {
        if self.set.insert(id) {
            self.order.push_back(id);
            while self.order.len() > cap {
                if let Some(old) = self.order.pop_front() {
                    self.set.remove(&old);
                }
            }
        }
    }
}

/// A partial message whose NACK is due.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NackDue<K> {
    /// Sender.
    pub sender: K,
    /// Message id.
    pub msg_id: u32,
    /// Which segments arrived.
    pub received: Vec<bool>,
}

/// Reassembles messages from many senders.
#[derive(Debug)]
pub struct Reassembler<K: Eq + Hash + Clone> {
    limits: ReassemblyLimits,
    partial: HashMap<(K, u32), Partial>,
    bytes: usize,
    recent: HashMap<K, Recent>,
    evicted: u64,
}

impl<K: Eq + Hash + Clone> Reassembler<K> {
    /// Empty reassembler.
    pub fn new(limits: ReassemblyLimits) -> Self {
        Self {
            limits,
            partial: HashMap::new(),
            bytes: 0,
            recent: HashMap::new(),
            evicted: 0,
        }
    }

    /// Bytes held by partial messages.
    pub fn buffered_bytes(&self) -> usize {
        self.bytes
    }

    /// Partial messages held.
    pub fn partial_count(&self) -> usize {
        self.partial.len()
    }

    /// Partial messages evicted or expired so far.
    pub fn evicted(&self) -> u64 {
        self.evicted
    }

    /// Whether `msg_id` from `sender` was completed recently.
    pub fn was_completed(&self, sender: &K, msg_id: u32) -> bool {
        self.recent
            .get(sender)
            .is_some_and(|r| r.set.contains(&msg_id))
    }

    /// Add one segment.
    pub fn push(
        &mut self,
        sender: K,
        msg_id: u32,
        index: u8,
        count: u8,
        payload: Vec<u8>,
        now: Instant,
    ) -> Push {
        if self.was_completed(&sender, msg_id) {
            return Push::Duplicate;
        }
        let (idx, cnt) = (usize::from(index), usize::from(count));
        if cnt == 0 || idx >= cnt {
            return Push::Duplicate;
        }
        if cnt == 1 {
            self.complete(&sender, msg_id);
            return Push::Complete(payload);
        }
        let key = (sender.clone(), msg_id);
        // A different segment count for a known id: the old partial is garbage.
        if self.partial.get(&key).is_some_and(|p| p.parts.len() != cnt) {
            self.remove(&key);
        }
        if !self.partial.contains_key(&key) {
            self.make_room(&sender, payload.len());
            self.partial.insert(
                key.clone(),
                Partial {
                    parts: vec![None; cnt],
                    received: 0,
                    bytes: 0,
                    first: now,
                    last_nack: None,
                    nacks: 0,
                },
            );
        } else if self.bytes + payload.len() > self.limits.max_bytes_total {
            self.make_room(&sender, payload.len());
            if !self.partial.contains_key(&key) {
                // Evicted itself while making room: start again.
                return self.push(sender, msg_id, index, count, payload, now);
            }
        }
        let Some(p) = self.partial.get_mut(&key) else {
            return Push::Incomplete;
        };
        if p.parts[idx].is_some() {
            return Push::Duplicate;
        }
        p.bytes += payload.len();
        self.bytes += payload.len();
        p.parts[idx] = Some(payload);
        p.received += 1;
        if p.received < cnt {
            return Push::Incomplete;
        }
        let Some(p) = self.partial.remove(&key) else {
            return Push::Incomplete;
        };
        self.bytes -= p.bytes;
        self.complete(&sender, msg_id);
        let mut msg = Vec::with_capacity(p.bytes);
        for part in p.parts.into_iter().flatten() {
            msg.extend_from_slice(&part);
        }
        Push::Complete(msg)
    }

    fn complete(&mut self, sender: &K, msg_id: u32) {
        let cap = self.limits.recent_ids.max(1);
        self.recent
            .entry(sender.clone())
            .or_default()
            .insert(msg_id, cap);
    }

    fn remove(&mut self, key: &(K, u32)) {
        if let Some(p) = self.partial.remove(key) {
            self.bytes -= p.bytes;
        }
    }

    fn oldest(&self, sender: Option<&K>) -> Option<(K, u32)> {
        self.partial
            .iter()
            .filter(|((s, _), _)| sender.is_none_or(|x| x == s))
            .min_by_key(|(_, p)| p.first)
            .map(|(k, _)| k.clone())
    }

    fn make_room(&mut self, sender: &K, incoming: usize) {
        loop {
            let per_sender = self.partial.keys().filter(|(s, _)| s == sender).count();
            let victim = if per_sender >= self.limits.max_partial_per_sender {
                self.oldest(Some(sender))
            } else if self.partial.len() >= self.limits.max_partial_total
                || (self.bytes + incoming > self.limits.max_bytes_total && !self.partial.is_empty())
            {
                self.oldest(Some(sender)).or_else(|| self.oldest(None))
            } else {
                None
            };
            match victim {
                Some(k) => {
                    self.remove(&k);
                    self.evicted += 1;
                }
                None => return,
            }
        }
    }

    /// Drop partial messages older than the timeout; returns how many.
    pub fn expire(&mut self, now: Instant) -> usize {
        let timeout = self.limits.timeout;
        let old: Vec<(K, u32)> = self
            .partial
            .iter()
            .filter(|(_, p)| now.saturating_duration_since(p.first) >= timeout)
            .map(|(k, _)| k.clone())
            .collect();
        for k in &old {
            self.remove(k);
        }
        self.evicted += old.len() as u64;
        old.len()
    }

    /// Partial messages that have waited at least `after` since they started
    /// (or since their last NACK) and have had fewer than `max_nacks` NACKs.
    /// Marks them as NACKed at `now`.
    pub fn due_nacks(&mut self, now: Instant, after: Duration, max_nacks: u32) -> Vec<NackDue<K>> {
        let mut out = Vec::new();
        for ((sender, msg_id), p) in self.partial.iter_mut() {
            let since = p.last_nack.unwrap_or(p.first);
            if p.nacks < max_nacks && now.saturating_duration_since(since) >= after {
                p.nacks += 1;
                p.last_nack = Some(now);
                out.push(NackDue {
                    sender: sender.clone(),
                    msg_id: *msg_id,
                    received: p.parts.iter().map(Option::is_some).collect(),
                });
            }
        }
        out
    }

    /// Forget everything about `sender`.
    pub fn forget(&mut self, sender: &K) {
        let keys: Vec<(K, u32)> = self
            .partial
            .keys()
            .filter(|(s, _)| s == sender)
            .cloned()
            .collect();
        for k in &keys {
            self.remove(k);
        }
        self.recent.remove(sender);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r() -> Reassembler<u8> {
        Reassembler::new(ReassemblyLimits::default())
    }

    #[test]
    fn reorder_and_duplicates() {
        let mut a = r();
        let now = Instant::now();
        assert_eq!(a.push(1, 5, 2, 3, b"c".to_vec(), now), Push::Incomplete);
        assert_eq!(a.push(1, 5, 2, 3, b"c".to_vec(), now), Push::Duplicate);
        assert_eq!(a.push(1, 5, 0, 3, b"a".to_vec(), now), Push::Incomplete);
        assert_eq!(
            a.push(1, 5, 1, 3, b"b".to_vec(), now),
            Push::Complete(b"abc".to_vec())
        );
        assert_eq!(a.push(1, 5, 1, 3, b"b".to_vec(), now), Push::Duplicate);
        assert_eq!(a.buffered_bytes(), 0);
        // Same id from another sender is a different message.
        assert_eq!(
            a.push(2, 5, 0, 1, b"x".to_vec(), now),
            Push::Complete(b"x".to_vec())
        );
    }

    #[test]
    fn limits_evict_the_oldest() {
        let mut a = Reassembler::new(ReassemblyLimits {
            max_partial_per_sender: 2,
            max_partial_total: 3,
            max_bytes_total: 10,
            ..ReassemblyLimits::default()
        });
        let t0 = Instant::now();
        a.push(1, 1, 0, 2, vec![0; 3], t0);
        a.push(1, 2, 0, 2, vec![0; 3], t0 + Duration::from_secs(1));
        a.push(1, 3, 0, 2, vec![0; 3], t0 + Duration::from_secs(2));
        assert_eq!(a.partial_count(), 2, "per-sender cap");
        a.push(2, 1, 0, 2, vec![0; 3], t0 + Duration::from_secs(3));
        assert!(a.buffered_bytes() <= 10);
        a.push(3, 1, 0, 2, vec![0; 9], t0 + Duration::from_secs(4));
        assert!(
            a.buffered_bytes() <= 10,
            "byte cap holds: {}",
            a.buffered_bytes()
        );
        assert!(a.evicted() >= 2);
    }

    #[test]
    fn expiry_and_nacks() {
        let mut a = r();
        let t0 = Instant::now();
        a.push(1, 9, 0, 3, b"a".to_vec(), t0);
        assert!(a.due_nacks(t0, Duration::from_secs(5), 2).is_empty());
        let due = a.due_nacks(t0 + Duration::from_secs(6), Duration::from_secs(5), 2);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].received, vec![true, false, false]);
        assert!(a
            .due_nacks(t0 + Duration::from_secs(7), Duration::from_secs(5), 2)
            .is_empty());
        assert_eq!(
            a.due_nacks(t0 + Duration::from_secs(12), Duration::from_secs(5), 2)
                .len(),
            1
        );
        assert!(a
            .due_nacks(t0 + Duration::from_secs(30), Duration::from_secs(5), 2)
            .is_empty());
        assert_eq!(a.expire(t0 + Duration::from_secs(16 * 60)), 1);
        assert_eq!(a.partial_count(), 0);
    }

    #[test]
    fn changed_count_restarts_the_message() {
        let mut a = r();
        let now = Instant::now();
        a.push(1, 4, 0, 3, b"a".to_vec(), now);
        assert_eq!(a.push(1, 4, 1, 2, b"y".to_vec(), now), Push::Incomplete);
        assert_eq!(
            a.push(1, 4, 0, 2, b"x".to_vec(), now),
            Push::Complete(b"xy".to_vec())
        );
    }
}
