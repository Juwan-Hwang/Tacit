//! Tacit-transport-relay：经不可信 relay 的端到端认证加密同步通道。
//!
//! 当两台设备无法直连（不同 NAT、蜂窝网络等）时，`SyncNode` 经 relay 回退同步。
//! relay 只负责按设备身份路由密文，**看不到也无法篡改同步内容**。
//!
//! - [`server`]：relay 服务端（准入、路由、限流、周期清理）。
//! - [`client`]：[`RelayTransport`]，实现 [`tacit_transport::SyncTransport`]。
//! - [`e2e`]：穿过 relay 的 Noise_XX 设备认证 + 显式 nonce 传输加密（sans-IO）。
//! - [`admission`]：准入证明（群组 HMAC + 设备签名 + nonce 防重放）。
//! - [`protocol`]：二进制线协议（有界、无 panic 解码）。

#![deny(missing_docs)]

pub mod admission;
pub mod client;
pub mod e2e;
pub mod protocol;
pub mod server;

pub use admission::{
    generate_proof, verify_proof, verify_proof_with_replay, AdmissionNonceCache, AdmissionProof,
};
pub use client::{RelayClientConfig, RelayTransport};
pub use e2e::{E2eManager, E2eOutput};
pub use protocol::{ForwardStatus, RelayMessage, RelayTier, ALPN_RELAY};
pub use server::{RelayServer, RelayServerConfig};
