//! Tacit-crypto：设备身份与加密。
//!
//! 职责：
//! - 设备公钥身份（Ed25519）。
//! - 签名与验签。
//! - Noise 握手（基于 snow，Noise_XX 模式）。
//! - session key 管理。
//!
//! v1.0 安全模型：设备公钥即身份，群组内预信任所有已配对设备公钥。

#![deny(missing_docs)]

pub mod authorizer;
pub mod identity;
pub mod kem;
pub mod noise;
pub mod pairing;
pub mod secret_storage;
pub mod session;
pub mod signature;

pub use authorizer::PeerAuthorizer;
pub use identity::{verify_static_binding, DeviceIdentity, PeerPubkey, StaticKeypair};
pub use noise::{
    HandshakeResult, NoiseHandshake, NoiseRole, NonceCache, StatelessHandshakeResult,
    StatelessTransport,
};
pub use pairing::{
    compute_binding_digest, compute_pairing_transcript, confirm_sas_code, derive_sas_code,
    format_sas_code, generate_binding_salt, validate_payload_structure, PairingPayload,
    PairingRole, PairingSession, SAS_DIGITS,
};
/// 仅在桌面平台（macOS / Windows / Linux）上导出 KeyringStorage。
/// `keyring` crate 的 target-specific 依赖只在桌面平台声明，
/// 在 iOS/Android 上启用 feature 会导致未解析的 crate 引用。
#[cfg(all(
    feature = "keyring",
    any(target_os = "macos", target_os = "windows", target_os = "linux")
))]
pub use secret_storage::KeyringStorage;
pub use secret_storage::{
    deserialize_identity, serialize_identity, InMemoryStorage, SecretStorage,
};

pub use session::Session;
pub use signature::{sign, verify};
