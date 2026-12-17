//! Mapping authenticated device keys to trusted peers.
//!
//! Every transport (QUIC, relay, BLE, SMS) runs a handshake that proves possession
//! of a device's Ed25519 identity; the [`PeerAuthorizer`] then decides whether that
//! key belongs to a paired device.

use tacit_core::PeerId;

/// 把经过认证的对端设备公钥映射为受信任的 `PeerId`。
///
/// 返回 `None` 表示拒绝该设备（未配对、已撤销、未知）。实现必须比较**完整的**
/// 32 字节公钥，不能只比较 `PeerId`。
pub trait PeerAuthorizer: Send + Sync + 'static {
    /// 授权检查。
    fn authorize(&self, ed25519_pubkey: &[u8; 32]) -> Option<PeerId>;

    /// 是否值得主动与该 PeerId 建立会话（例如经 relay 得知其在线时）。
    ///
    /// 这只是**优化提示**，不是安全边界：真正的授权仍由握手后的
    /// [`authorize`](Self::authorize) 基于完整公钥完成。默认返回 `true`。
    fn is_trusted_peer(&self, _peer_id: &PeerId) -> bool {
        true
    }
}

impl<F> PeerAuthorizer for F
where
    F: Fn(&[u8; 32]) -> Option<PeerId> + Send + Sync + 'static,
{
    fn authorize(&self, ed25519_pubkey: &[u8; 32]) -> Option<PeerId> {
        self(ed25519_pubkey)
    }
}
