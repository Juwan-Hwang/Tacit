//! Tacit-transport-quic：经设备双向认证的 LAN/WAN QUIC 传输。
//!
//! - [`QuicTransport`]：实现 [`tacit_transport::SyncTransport`]，单 endpoint 同时监听与拨号。
//! - [`auth`]：TLS 1.3 之上、通过 TLS exporter 通道绑定的 Noise_XX 设备认证。
//! - [`config`]：rustls/quinn 配置（ALPN `tacit/1`、TLS 1.3 only）。
//!
//! 安全模型见仓库根目录的 `SECURITY.md` 与 `docs/THREAT_MODEL.md`。

#![deny(missing_docs)]

pub mod auth;
pub mod config;
pub mod pairing;
pub mod transport;

pub use auth::{AuthenticatedPeer, PeerAuthorizer};
pub use config::{
    build_transport_config, generate_self_signed_cert, make_client_config, make_peer_client_config,
    make_peer_client_config_alpn, make_peer_server_config, make_peer_server_config_alpn,
    make_server_config, make_transport_config, tls_provider, ALPN_TACIT,
};
pub use pairing::{pair_connect, PairingChannel, PairingListener, ALPN_PAIRING};
pub use transport::{InboundEvent, QuicTransport, QuicTransportConfig};
