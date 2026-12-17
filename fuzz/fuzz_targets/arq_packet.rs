//! ARQ byte stream (`tacit_link::arq`): two streams over a channel the input
//! controls (loss, duplication, reordering, time). With an honest but lossy
//! channel the receiver gets exactly a prefix of what was written, in order,
//! and everything once the channel heals; with injected garbage nothing panics
//! and buffers stay bounded.
#![no_main]

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use tacit_link::{ArqConfig, ReliableStream};

const BUF: usize = 4096;

fn cfg(mtu: usize) -> ArqConfig {
    ArqConfig {
        mtu,
        max_window: 8,
        send_buffer: BUF,
        recv_buffer: BUF,
        initial_rto: Duration::from_millis(40),
        min_rto: Duration::from_millis(10),
        max_rto: Duration::from_millis(160),
        max_retransmits: 40,
        ack_delay: Duration::from_millis(5),
    }
}

fn drain(s: &mut ReliableStream, q: &mut VecDeque<Vec<u8>>, now: Instant) {
    while let Some(p) = s.poll_transmit(now) {
        if q.len() < 256 {
            q.push_back(p);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let [mode, mtu, len_hi, len_lo, ops @ ..] = data else {
        return;
    };
    let hostile = mode & 1 == 1;
    let c = cfg(20 + usize::from(*mtu % 100));
    let (Ok(mut a), Ok(mut b)) = (ReliableStream::new(c.clone()), ReliableStream::new(c)) else {
        return;
    };
    let total = (usize::from(*len_hi) << 8 | usize::from(*len_lo)) % (3 * BUF);
    let payload: Vec<u8> = (0..total).map(|i| (i * 7 + i / 251) as u8).collect();
    let mut written = 0usize;
    let mut received: Vec<u8> = Vec::new();
    let (mut a2b, mut b2a) = (VecDeque::new(), VecDeque::new());
    let mut now = Instant::now();
    let mut i = 0;
    while i < ops.len() {
        let op = ops[i];
        i += 1;
        match op % 9 {
            0 => written += a.write(&payload[written..]),
            1 => drain(&mut a, &mut a2b, now),
            2 => drain(&mut b, &mut b2a, now),
            3 => {
                if let Some(p) = a2b.pop_front() {
                    let _ = b.on_packet(&p, now);
                }
                if let Some(p) = b2a.pop_front() {
                    let _ = a.on_packet(&p, now);
                }
            }
            4 => {
                a2b.pop_front();
            }
            5 => {
                if let Some(p) = a2b.front().cloned() {
                    a2b.push_back(p); // duplicate, delivered later (reordered)
                }
                if a2b.len() >= 2 {
                    a2b.swap(0, 1);
                }
            }
            6 => {
                now += Duration::from_millis(u64::from(op >> 3) + 1);
                a.on_timeout(now);
                b.on_timeout(now);
            }
            7 => {
                b2a.pop_front();
            }
            _ => {
                if hostile {
                    let n = usize::from(op >> 4).min(ops.len() - i);
                    let junk = &ops[i..i + n];
                    i += n;
                    let _ = b.on_packet(junk, now);
                    let _ = a.on_packet(junk, now);
                }
            }
        }
        received.extend(b.read(usize::MAX));
        assert!(b.readable() <= BUF);
        // Under injected garbage the (unauthenticated) link layer may accept
        // forged segments, so only an honest channel bounds what is read by
        // what was written; authenticity is the secure session's job.
        if !hostile {
            assert!(received.len() <= written);
            assert_eq!(
                &received[..],
                &payload[..received.len()],
                "corrupted or reordered"
            );
        }
    }
    if hostile {
        return;
    }
    // Heal the channel: everything written must arrive, unless a side gave up.
    for _ in 0..5000 {
        if a.error().is_some() || b.error().is_some() {
            return;
        }
        written += a.write(&payload[written..]);
        drain(&mut a, &mut a2b, now);
        while let Some(p) = a2b.pop_front() {
            let _ = b.on_packet(&p, now);
        }
        drain(&mut b, &mut b2a, now);
        while let Some(p) = b2a.pop_front() {
            let _ = a.on_packet(&p, now);
        }
        received.extend(b.read(usize::MAX));
        if written == payload.len() && received.len() == payload.len() {
            break;
        }
        now += Duration::from_millis(5);
        a.on_timeout(now);
        b.on_timeout(now);
    }
    if a.error().is_none() && b.error().is_none() {
        assert_eq!(received, payload, "stream incomplete after healing");
    }
});
