//! Length-prefixed message framing (`tacit_link::framing`): any split of a
//! valid stream yields the original messages; arbitrary bytes never panic and
//! never make the decoder hold more than one message plus one pushed chunk.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tacit_link::{encode_frame, Deframer, FRAME_HEADER};

fuzz_target!(|data: &[u8]| {
    let [max, cut, rest @ ..] = data else {
        return;
    };
    let max_message = usize::from(*max) * 8 + 1;
    let cut = usize::from(*cut).max(1);

    // Raw bytes.
    let mut d = Deframer::new(max_message);
    for chunk in rest.chunks(cut) {
        d.push(chunk);
        loop {
            match d.next_message() {
                Ok(Some(m)) => assert!(!m.is_empty() && m.len() <= max_message),
                Ok(None) => break,
                Err(_) => break,
            }
        }
        assert!(d.buffered() <= max_message + FRAME_HEADER + chunk.len());
    }

    // Valid stream: messages carved out of the input, re-split at `cut`.
    let mut msgs: Vec<Vec<u8>> = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        let n = (usize::from(rest[i]) % max_message)
            .max(1)
            .min(rest.len() - i);
        msgs.push(rest[i..i + n].to_vec());
        i += n;
    }
    let stream: Vec<u8> = msgs
        .iter()
        .flat_map(|m| encode_frame(m).unwrap_or_default())
        .collect();
    let mut d = Deframer::new(max_message);
    let mut got = Vec::new();
    for chunk in stream.chunks(cut) {
        d.push(chunk);
        while let Ok(Some(m)) = d.next_message() {
            got.push(m);
        }
    }
    assert_eq!(got, msgs);
    assert_eq!(d.buffered(), 0);
});
