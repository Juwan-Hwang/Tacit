//! Fuzz every wire-frame decoder: none of them may panic on hostile input,
//! and anything that decodes must re-encode to bytes that decode identically.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tacit_core::{ControlFrame, DataFrameWire, DiscoveryFrame, PeerId, Tlv};
use tacit_transport::frame_codec;

fuzz_target!(|data: &[u8]| {
    if let Ok(f) = DiscoveryFrame::decode(data) {
        let again = DiscoveryFrame::decode(&f.encode()).expect("discovery round-trip");
        assert_eq!(again.encode(), f.encode());
    }
    if let Ok(f) = ControlFrame::decode(data) {
        if let Ok(bytes) = f.encode() {
            let again = ControlFrame::decode(&bytes).expect("control round-trip");
            assert_eq!(again.encode().ok(), Some(bytes));
        }
    }
    if let Ok(f) = DataFrameWire::decode(data) {
        if let Ok(bytes) = f.encode() {
            let again = DataFrameWire::decode(&bytes).expect("data round-trip");
            assert_eq!(again.encode().ok(), Some(bytes));
        }
    }
    let _ = Tlv::decode_all(data);
    let _ = frame_codec::decode_control(data);
    let _ = frame_codec::decode_data(data);
    let _ = frame_codec::decode_discovery(data);
    let peer = PeerId::new("fuzz-peer");
    let _ = frame_codec::decode_authenticated_frame(&peer, data);
});
