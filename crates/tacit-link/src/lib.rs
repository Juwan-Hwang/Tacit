//! Tacit-link: the transport-independent security and reliability layer shared by
//! Tacit's packet transports (BLE, SMS).
//!
//! - [`secure`]: [`SecureSession`], one mutually authenticated, encrypted session
//!   between this device and one paired device, built on the same hybrid Noise
//!   handshake as the relay end-to-end path (`Noise_XXpsk3` + ML-KEM-768).
//!   Messages carry explicit nonces and are checked against a sliding replay
//!   window, so loss and reordering never desynchronise a session.
//! - [`arq`]: [`ReliableStream`], a reliable, ordered, flow-controlled byte stream
//!   over a lossy packet pipe with a small MTU (a GATT characteristic).
//! - [`framing`]: length-prefixed messages on top of a byte stream.
//! - [`replay`]: the sliding replay window.
//!
//! Everything here is sans-IO: callers feed bytes and the current [`std::time::Instant`]
//! in and get bytes out, which keeps the state machines deterministic, testable
//! and fuzzable.

#![deny(missing_docs)]
#![forbid(unsafe_code)]

pub mod arq;
pub mod framing;
pub mod replay;
pub mod secure;

pub use arq::{ArqConfig, ArqError, ArqStats, ReliableStream};
pub use framing::{encode_frame, Deframer, FramingError, FRAME_HEADER};
pub use replay::ReplayWindow;
pub use secure::{
    Binding, MessageKind, PadPolicy, SecureSession, SessionConfig, SessionOutput, SessionRole,
};
