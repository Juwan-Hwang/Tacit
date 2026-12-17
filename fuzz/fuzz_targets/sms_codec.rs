//! SMS segment codec, reassembly and ordering (`tacit-transport-sms`):
//! arbitrary segments and texts never panic; split messages reassemble exactly
//! once in any arrival order with duplicates; reassembly memory stays bounded;
//! the reorder buffer never holds more than its window.
#![no_main]

use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use tacit_transport_sms::codec::{self, Segment};
use tacit_transport_sms::ordering::Reorder;
use tacit_transport_sms::reassembly::{Push, Reassembler, ReassemblyLimits};

fuzz_target!(|data: &[u8]| {
    let [sel, cap, rest @ ..] = data else {
        return;
    };
    // Arbitrary input as a segment and as a text SMS.
    if let Ok(seg) = codec::decode(rest) {
        match &seg {
            Segment::Ack(ids) => assert_eq!(codec::encode_ack(ids), rest),
            Segment::Nack {
                msg_id, received, ..
            } => {
                let again = codec::encode_nack(*msg_id, received).expect("nack");
                assert_eq!(codec::decode(&again).expect("decode"), seg);
            }
            Segment::Data { index, count, .. } => assert!(index < count),
        }
    }
    let _ = codec::from_text(&String::from_utf8_lossy(rest));
    if rest.len() <= codec::TEXT_SMS_CAPACITY {
        let t = codec::to_text(rest).expect("fits");
        assert!(t.len() <= codec::TEXT_SMS_CHARS);
        assert_eq!(codec::from_text(&t).expect("roundtrip"), rest);
    }

    let now = Instant::now();
    match sel % 3 {
        0 => {
            // Split and reassemble in an input-chosen order with duplicates.
            let capacity = codec::DATA_HEADER + 1 + usize::from(*cap % 140);
            let Some(segs) = codec::split(0xabcd, rest, capacity, codec::MAX_SEGMENTS) else {
                return;
            };
            let mut r = Reassembler::new(ReassemblyLimits::default());
            let mut done = 0;
            let order: Vec<usize> = rest
                .iter()
                .map(|b| usize::from(*b) % segs.len())
                .chain(0..segs.len())
                .collect();
            for i in order {
                let Ok(Segment::Data {
                    msg_id,
                    index,
                    count,
                    payload,
                }) = codec::decode(&segs[i])
                else {
                    panic!("own segment did not decode");
                };
                if let Push::Complete(m) = r.push(1u8, msg_id, index, count, payload, now) {
                    assert_eq!(m, rest);
                    done += 1;
                }
            }
            assert_eq!(done, 1, "completed {done} times");
        }
        1 => {
            // Garbage segments from many senders against tight limits.
            let limits = ReassemblyLimits {
                max_partial_per_sender: 3,
                max_partial_total: 8,
                max_bytes_total: 2048,
                timeout: Duration::from_secs(60),
                recent_ids: 16,
            };
            let mut r = Reassembler::new(limits.clone());
            for (k, c) in rest.chunks(8).enumerate() {
                if c.len() < 4 {
                    break;
                }
                let count = c[2] % 8 + 1;
                let _ = r.push(
                    c[0] % 5,
                    u32::from(c[1] % 16),
                    c[3] % count,
                    count,
                    c.to_vec(),
                    now + Duration::from_secs(k as u64),
                );
                assert!(r.partial_count() <= limits.max_partial_total);
                assert!(r.buffered_bytes() <= limits.max_bytes_total + 8);
            }
            r.expire(now + Duration::from_secs(10_000));
            assert_eq!(r.partial_count(), 0);
        }
        _ => {
            let window = usize::from(*cap % 16) + 1;
            let mut o = Reorder::new(window, Duration::from_secs(5));
            for (k, c) in rest.chunks(3).enumerate() {
                if c.len() < 3 {
                    break;
                }
                let t = now + Duration::from_millis(u64::from(c[2]) * 50 * k as u64);
                let _ = o.push(u32::from(c[0] % 3), u32::from(c[1] % 40), c.to_vec(), t);
                assert!(o.held() <= window);
            }
        }
    }
});
