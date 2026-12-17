//! SMS segment codec: how one link message is cut into SMS and how the pieces
//! are recognised again. Pure functions, no state.
//!
//! # Segment formats (version 1)
//!
//! Every segment starts with `ver_kind = (1 << 4) | kind`:
//!
//! ```text
//! DATA  ver_kind(0x10) msg_id(u32 BE) index(u8) count(u8) payload
//! ACK   ver_kind(0x11) n(u8, 1..=MAX_ACK_IDS) msg_id(u32 BE) × n
//! NACK  ver_kind(0x12) msg_id(u32 BE) count(u8) received_bitmap(ceil(count/8))
//! ```
//!
//! - `msg_id` is random per message and sender; `index < count ≤ MAX_SEGMENTS`.
//! - ACK confirms completely received messages; NACK lists which segments of a
//!   partially received message arrived (bit `i` of byte `i / 8`, LSB first), so
//!   the sender repeats only the missing ones.
//!
//! # Carriers
//!
//! - **Data SMS** (port-addressed binary SMS, Android `sendDataMessage`): one
//!   segment per SMS, at most [`DATA_SMS_CAPACITY`] bytes (140 bytes of user data
//!   minus the 7-byte port-addressing header the platform adds).
//! - **Text fallback** (for carriers or devices without data SMS): the segment as
//!   standard base64 behind the [`TEXT_PREFIX`], at most 160 GSM-7 characters
//!   ([`TEXT_SMS_CAPACITY`] = 117 segment bytes). Every character used is in the
//!   GSM 03.38 basic alphabet, so the message is never sent as UCS-2.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;

/// Format version.
pub const VERSION: u8 = 1;
const K_DATA: u8 = 0;
const K_ACK: u8 = 1;
const K_NACK: u8 = 2;

/// DATA segment header bytes.
pub const DATA_HEADER: usize = 1 + 4 + 1 + 1;
/// Largest number of segments one message may have.
pub const MAX_SEGMENTS: usize = 64;
/// Largest number of message ids in one ACK.
pub const MAX_ACK_IDS: usize = 24;
/// Segment bytes in one data SMS.
pub const DATA_SMS_CAPACITY: usize = 133;
/// Prefix of text-fallback SMS.
pub const TEXT_PREFIX: &str = "TC1:";
/// GSM-7 characters in one single-part text SMS.
pub const TEXT_SMS_CHARS: usize = 160;
/// Segment bytes in one text-fallback SMS (156 base64 characters).
pub const TEXT_SMS_CAPACITY: usize = (TEXT_SMS_CHARS - TEXT_PREFIX.len()) / 4 * 3;

/// One decoded segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Segment {
    /// A piece of a message.
    Data {
        /// Message id.
        msg_id: u32,
        /// Position of this piece.
        index: u8,
        /// Number of pieces.
        count: u8,
        /// The bytes.
        payload: Vec<u8>,
    },
    /// These messages arrived completely.
    Ack(Vec<u32>),
    /// Which segments of a message arrived so far.
    Nack {
        /// Message id.
        msg_id: u32,
        /// Number of pieces.
        count: u8,
        /// `received[i]`: segment `i` arrived.
        received: Vec<bool>,
    },
}

/// Why a segment could not be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecError {
    /// Empty or truncated.
    Truncated,
    /// Unknown version or kind.
    Unknown,
    /// Field values out of range.
    Invalid,
    /// Not a Tacit text message (missing prefix) or bad base64.
    NotTacit,
}

impl std::fmt::Display for CodecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Truncated => "truncated SMS segment",
            Self::Unknown => "unknown SMS segment version or kind",
            Self::Invalid => "invalid SMS segment",
            Self::NotTacit => "not a Tacit SMS",
        })
    }
}

impl std::error::Error for CodecError {}

/// Segment payload bytes per SMS for a carrier capacity.
pub fn payload_per_segment(capacity: usize) -> usize {
    capacity.saturating_sub(DATA_HEADER)
}

/// Number of segments `len` message bytes need.
pub fn segments_for(len: usize, capacity: usize) -> usize {
    let per = payload_per_segment(capacity).max(1);
    len.div_ceil(per).max(1)
}

/// Cut a message into DATA segments of at most `capacity` bytes each. `None` if
/// the capacity is too small or the message needs more than `max_segments`
/// (≤ [`MAX_SEGMENTS`]).
pub fn split(
    msg_id: u32,
    msg: &[u8],
    capacity: usize,
    max_segments: usize,
) -> Option<Vec<Vec<u8>>> {
    let per = payload_per_segment(capacity);
    if per == 0 {
        return None;
    }
    let count = segments_for(msg.len(), capacity);
    if count > max_segments.min(MAX_SEGMENTS) {
        return None;
    }
    let count_u8 = u8::try_from(count).ok()?;
    let mut out = Vec::with_capacity(count);
    let mut chunks: Vec<&[u8]> = msg.chunks(per).collect();
    if chunks.is_empty() {
        chunks.push(&[]);
    }
    for (i, chunk) in chunks.into_iter().enumerate() {
        let mut s = Vec::with_capacity(DATA_HEADER + chunk.len());
        s.push((VERSION << 4) | K_DATA);
        s.extend_from_slice(&msg_id.to_be_bytes());
        s.push(u8::try_from(i).ok()?);
        s.push(count_u8);
        s.extend_from_slice(chunk);
        out.push(s);
    }
    Some(out)
}

/// Encode an ACK (at most [`MAX_ACK_IDS`] ids are taken).
pub fn encode_ack(ids: &[u32]) -> Vec<u8> {
    let ids = &ids[..ids.len().min(MAX_ACK_IDS)];
    let mut s = Vec::with_capacity(2 + ids.len() * 4);
    s.push((VERSION << 4) | K_ACK);
    s.push(ids.len() as u8);
    for id in ids {
        s.extend_from_slice(&id.to_be_bytes());
    }
    s
}

/// Encode a NACK. `received.len()` is the message's segment count.
pub fn encode_nack(msg_id: u32, received: &[bool]) -> Option<Vec<u8>> {
    let count = u8::try_from(received.len()).ok()?;
    if count == 0 || received.len() > MAX_SEGMENTS {
        return None;
    }
    let mut s = vec![(VERSION << 4) | K_NACK];
    s.extend_from_slice(&msg_id.to_be_bytes());
    s.push(count);
    let mut bitmap = vec![0u8; received.len().div_ceil(8)];
    for (i, r) in received.iter().enumerate() {
        if *r {
            bitmap[i / 8] |= 1 << (i % 8);
        }
    }
    s.extend_from_slice(&bitmap);
    Some(s)
}

/// Decode one segment.
pub fn decode(buf: &[u8]) -> Result<Segment, CodecError> {
    let (&vk, rest) = buf.split_first().ok_or(CodecError::Truncated)?;
    if vk >> 4 != VERSION {
        return Err(CodecError::Unknown);
    }
    match vk & 0x0f {
        K_DATA => {
            if rest.len() < DATA_HEADER - 1 {
                return Err(CodecError::Truncated);
            }
            let msg_id = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
            let (index, count) = (rest[4], rest[5]);
            if count == 0 || usize::from(count) > MAX_SEGMENTS || index >= count {
                return Err(CodecError::Invalid);
            }
            Ok(Segment::Data {
                msg_id,
                index,
                count,
                payload: rest[6..].to_vec(),
            })
        }
        K_ACK => {
            let (&n, ids) = rest.split_first().ok_or(CodecError::Truncated)?;
            let n = usize::from(n);
            if n == 0 || n > MAX_ACK_IDS {
                return Err(CodecError::Invalid);
            }
            if ids.len() != n * 4 {
                return Err(CodecError::Truncated);
            }
            Ok(Segment::Ack(
                ids.as_chunks::<4>()
                    .0
                    .iter()
                    .map(|c| u32::from_be_bytes(*c))
                    .collect(),
            ))
        }
        K_NACK => {
            if rest.len() < 5 {
                return Err(CodecError::Truncated);
            }
            let msg_id = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
            let count = rest[4];
            let c = usize::from(count);
            if c == 0 || c > MAX_SEGMENTS {
                return Err(CodecError::Invalid);
            }
            let bitmap = &rest[5..];
            if bitmap.len() != c.div_ceil(8) {
                return Err(CodecError::Truncated);
            }
            let received = (0..c)
                .map(|i| bitmap[i / 8] & (1 << (i % 8)) != 0)
                .collect();
            Ok(Segment::Nack {
                msg_id,
                count,
                received,
            })
        }
        _ => Err(CodecError::Unknown),
    }
}

/// Wrap a segment for the text fallback. `None` if it does not fit one SMS.
pub fn to_text(segment: &[u8]) -> Option<String> {
    if segment.len() > TEXT_SMS_CAPACITY {
        return None;
    }
    let mut s = String::with_capacity(TEXT_SMS_CHARS);
    s.push_str(TEXT_PREFIX);
    STANDARD.encode_string(segment, &mut s);
    Some(s)
}

/// Unwrap a text-fallback SMS. Texts without the prefix are not Tacit's.
pub fn from_text(text: &str) -> Result<Vec<u8>, CodecError> {
    let body = text
        .trim()
        .strip_prefix(TEXT_PREFIX)
        .ok_or(CodecError::NotTacit)?;
    if body.len() > TEXT_SMS_CHARS {
        return Err(CodecError::NotTacit);
    }
    STANDARD.decode(body).map_err(|_| CodecError::NotTacit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_and_decode_roundtrip() {
        let msg: Vec<u8> = (0..1000u32).map(|i| i as u8).collect();
        let segs = split(7, &msg, DATA_SMS_CAPACITY, MAX_SEGMENTS).unwrap();
        assert_eq!(segs.len(), segments_for(msg.len(), DATA_SMS_CAPACITY));
        let mut back = Vec::new();
        for (i, s) in segs.iter().enumerate() {
            assert!(s.len() <= DATA_SMS_CAPACITY);
            match decode(s).unwrap() {
                Segment::Data {
                    msg_id,
                    index,
                    count,
                    payload,
                } => {
                    assert_eq!(
                        (msg_id, usize::from(index), usize::from(count)),
                        (7, i, segs.len())
                    );
                    back.extend(payload);
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!(back, msg);
    }

    #[test]
    fn empty_message_is_one_segment() {
        let segs = split(1, &[], DATA_SMS_CAPACITY, 4).unwrap();
        assert_eq!(segs.len(), 1);
    }

    #[test]
    fn too_many_segments_is_refused() {
        assert!(split(1, &[0u8; 1000], DATA_SMS_CAPACITY, 4).is_none());
        assert!(split(1, &[0u8; 10], DATA_HEADER, 4).is_none());
    }

    #[test]
    fn ack_and_nack_roundtrip() {
        assert_eq!(
            decode(&encode_ack(&[1, 2, 3])).unwrap(),
            Segment::Ack(vec![1, 2, 3])
        );
        let ids: Vec<u32> = (0..100).collect();
        match decode(&encode_ack(&ids)).unwrap() {
            Segment::Ack(v) => assert_eq!(v.len(), MAX_ACK_IDS),
            other => panic!("unexpected {other:?}"),
        }
        let rx = vec![
            true, false, true, true, false, false, false, false, true, false,
        ];
        let n = encode_nack(9, &rx).unwrap();
        assert_eq!(
            decode(&n).unwrap(),
            Segment::Nack {
                msg_id: 9,
                count: 10,
                received: rx
            }
        );
    }

    #[test]
    fn text_fallback_fits_one_gsm7_sms() {
        let seg = vec![0xffu8; TEXT_SMS_CAPACITY];
        let t = to_text(&seg).unwrap();
        assert!(t.len() <= TEXT_SMS_CHARS);
        assert!(t
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+/=:".contains(c)));
        assert_eq!(from_text(&t).unwrap(), seg);
        assert!(to_text(&[0u8; TEXT_SMS_CAPACITY + 1]).is_none());
        assert_eq!(from_text("see you at 8"), Err(CodecError::NotTacit));
        assert_eq!(from_text("TC1:@@@"), Err(CodecError::NotTacit));
    }

    #[test]
    fn malformed_input_is_rejected() {
        assert_eq!(decode(&[]), Err(CodecError::Truncated));
        assert_eq!(decode(&[0x20]), Err(CodecError::Unknown));
        assert_eq!(decode(&[0x1f]), Err(CodecError::Unknown));
        assert_eq!(decode(&[0x10, 0, 0, 0, 1, 3, 3]), Err(CodecError::Invalid));
        assert_eq!(decode(&[0x10, 0, 0, 0, 1, 0, 0]), Err(CodecError::Invalid));
        assert_eq!(decode(&[0x11, 2, 0, 0, 0, 1]), Err(CodecError::Truncated));
        assert_eq!(decode(&[0x12, 0, 0, 0, 1, 9]), Err(CodecError::Truncated));
    }
}
