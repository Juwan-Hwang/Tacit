//! Tacit-transport-sms: SMS as the **last-resort** sync path.
//!
//! When two paired devices have no direct, Bluetooth or relay path for a long
//! time but both have a phone number, small changes can still travel by SMS.
//! The path is off by default (the `sms` cargo feature of `tacit-session` /
//! `tacit-ffi` and the node's SMS setting) because every SMS costs money and
//! exposes metadata to carriers.
//!
//! | Layer | Module |
//! |---|---|
//! | presence, cost caps, abuse limits, [`SyncTransport`](tacit_transport::SyncTransport) | [`transport`] |
//! | hybrid Noise session (timestamped handshake binding), replay window | `tacit_link::secure` |
//! | in-order delivery | [`ordering`] |
//! | ACK/NACK, retransmission, reassembly, duplicate suppression | [`transport`], [`reassembly`] |
//! | segment formats (data SMS, base64 text fallback) | [`codec`] |
//! | the host app's SMS stack | [`host`] |
//!
//! [`loopback`] simulates a carrier (loss, duplication, reordering) for tests.
//!
//! **Status: experimental.** Tested end to end over a simulated carrier, but not
//! yet verified on real SIMs or carrier networks.

#![deny(missing_docs)]
#![forbid(unsafe_code)]

pub mod codec;
pub mod host;
pub mod limits;
pub mod loopback;
pub mod ordering;
pub mod reassembly;
pub mod transport;

pub use host::{normalize_number, SmsCapabilities, SmsHost, SmsPayload};
pub use loopback::{CarrierConditions, LoopbackSmsHost, SmsNetwork, SmsSink};
pub use reassembly::ReassemblyLimits;
pub use transport::{
    SmsConfig, SmsEncoding, SmsStats, SmsTransport, DEFAULT_DATA_PORT, SMS_SESSION_LABEL,
};
