//! Length-prefixed messages over a byte stream.
//!
//! ```text
//! frame = len(u32 BE) || message     (0 < len ≤ max_message)
//! ```

use std::collections::VecDeque;

/// Bytes of the length prefix.
pub const FRAME_HEADER: usize = 4;

/// Framing violations. Any of them means the stream is corrupt and must be closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FramingError {
    /// The peer announced a message larger than the limit (or an empty one).
    BadLength(u32),
}

impl std::fmt::Display for FramingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadLength(n) => write!(f, "invalid frame length {n}"),
        }
    }
}

impl std::error::Error for FramingError {}

/// Frame one message. `None` if it is empty or longer than `u32::MAX`.
pub fn encode_frame(msg: &[u8]) -> Option<Vec<u8>> {
    let len = u32::try_from(msg.len()).ok().filter(|l| *l > 0)?;
    let mut out = Vec::with_capacity(FRAME_HEADER + msg.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(msg);
    Some(out)
}

/// Incremental decoder. Memory is bounded by `max_message + FRAME_HEADER` plus
/// whatever the caller pushes between two calls to [`Deframer::next_message`].
#[derive(Debug)]
pub struct Deframer {
    buf: VecDeque<u8>,
    max_message: usize,
    failed: bool,
}

impl Deframer {
    /// Decoder accepting messages of up to `max_message` bytes.
    pub fn new(max_message: usize) -> Self {
        Self {
            buf: VecDeque::new(),
            max_message,
            failed: false,
        }
    }

    /// Append received stream bytes.
    pub fn push(&mut self, bytes: &[u8]) {
        if !self.failed {
            self.buf.extend(bytes);
        }
    }

    /// Bytes buffered but not yet returned.
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    /// Next complete message, `Ok(None)` if more bytes are needed.
    pub fn next_message(&mut self) -> Result<Option<Vec<u8>>, FramingError> {
        if self.failed {
            return Err(FramingError::BadLength(0));
        }
        if self.buf.len() < FRAME_HEADER {
            return Ok(None);
        }
        let mut hdr = [0u8; FRAME_HEADER];
        for (i, b) in self.buf.iter().take(FRAME_HEADER).enumerate() {
            hdr[i] = *b;
        }
        let len = u32::from_be_bytes(hdr);
        let ulen = usize::try_from(len).unwrap_or(usize::MAX);
        if len == 0 || ulen > self.max_message {
            self.failed = true;
            self.buf.clear();
            return Err(FramingError::BadLength(len));
        }
        if self.buf.len() < FRAME_HEADER + ulen {
            return Ok(None);
        }
        self.buf.drain(..FRAME_HEADER);
        Ok(Some(self.buf.drain(..ulen).collect()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn rejects_oversize_and_empty() {
        let mut d = Deframer::new(10);
        d.push(&11u32.to_be_bytes());
        assert_eq!(d.next_message(), Err(FramingError::BadLength(11)));
        let mut d = Deframer::new(10);
        d.push(&0u32.to_be_bytes());
        assert!(d.next_message().is_err());
        assert!(encode_frame(&[]).is_none());
    }

    proptest! {
        #[test]
        fn roundtrip_any_split(
            msgs in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 1..200), 1..20),
            cut in 1usize..64,
        ) {
            let stream: Vec<u8> = msgs.iter().flat_map(|m| encode_frame(m).unwrap()).collect();
            let mut d = Deframer::new(200);
            let mut got = Vec::new();
            for chunk in stream.chunks(cut) {
                d.push(chunk);
                while let Some(m) = d.next_message().unwrap() {
                    got.push(m);
                }
            }
            prop_assert_eq!(got, msgs);
        }
    }
}
