//! QUIC 链路的设备双向认证。
//!
//! # 设计
//!
//! 设备之间没有 PKI。QUIC/TLS 1.3 使用每进程临时自签证书，只提供机密性与完整性；
//! **身份认证**在 TLS 建立后，于连接上的第一条双向流内运行 Noise_XX 完成：
//!
//! ```text
//! prologue = "tacit-quic-noise-v1" || u8(PROTOCOL_VERSION)
//!            || u16(len(group_id)) || group_id
//!            || TLS-Exporter("EXPORTER-tacit-noise-binding", ctx="", 32 bytes)
//! ```
//!
//! - Noise_XX 的静态密钥由设备 Ed25519 身份签名绑定（`binding_proof`），握手结束后
//!   双方得到对方经过证明的 Ed25519 公钥。
//! - prologue 中的 TLS exporter 是**通道绑定**：中间人若分别与两端建立 TLS，
//!   两侧 exporter 不同，Noise 握手必然失败。旧握手消息也无法在新连接上重放，
//!   所以这里使用不依赖时钟的 [`NoiseHandshake::responder_channel_bound`]。
//! - 握手成功后，由 [`PeerAuthorizer`] 判断对端公钥是否属于已配对（Trusted）设备，
//!   并把它映射为 `PeerId`。未授权的连接以 [`CLOSE_UNAUTHORIZED`] 关闭。
//!
//! 响应方授权通过后再写回 1 字节确认（`0x01`），拨号方收到确认才视为连接建立；
//! 被拒绝的拨号方会因连接被关闭而得到明确的错误。
//!
//! 每条握手消息带 2 字节长度前缀，上限 [`MAX_HANDSHAKE_MESSAGE_LEN`]；
//! 整个认证过程受超时约束，防止慢速攻击占用连接槽位。

use std::sync::Arc;
use std::time::Duration;

use quinn::{Connection, RecvStream, SendStream};
use tacit_core::{CoreError, CoreResult, PeerId};
use tacit_crypto::noise::MAX_HANDSHAKE_MESSAGE_LEN;
use tacit_crypto::{DeviceIdentity, NoiseHandshake, NonceCache};

/// 关闭码：正常关闭。
pub const CLOSE_NORMAL: u32 = 0;
/// 关闭码：认证失败或对端未被授权。
pub const CLOSE_UNAUTHORIZED: u32 = 1;
/// 关闭码：与同一设备的另一条连接重复，按确定性规则保留另一条。
pub const CLOSE_DUPLICATE: u32 = 2;
/// 关闭码：本端正在关闭。
pub const CLOSE_SHUTDOWN: u32 = 3;
/// 关闭码：协议错误（超时、畸形握手等）。
pub const CLOSE_PROTOCOL: u32 = 4;

const PROLOGUE_LABEL: &[u8] = b"tacit-quic-noise-v1";
/// 响应方授权通过后写回的确认字节。
const AUTH_ACCEPTED: u8 = 0x01;
const EXPORTER_LABEL: &[u8] = b"EXPORTER-tacit-noise-binding";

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

/// 认证结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedPeer {
    /// 授权器返回的 PeerId。
    pub peer_id: PeerId,
    /// 对端 Ed25519 公钥（已通过 Noise + binding_proof 验证）。
    pub ed25519_pubkey: [u8; 32],
}

/// 本端身份及握手参数。
pub(crate) struct LocalAuth {
    pub identity: Arc<DeviceIdentity>,
    pub group_id: Vec<u8>,
    pub timeout: Duration,
}

impl LocalAuth {
    fn prologue(&self, conn: &Connection) -> CoreResult<Vec<u8>> {
        let mut binding = [0u8; 32];
        conn.export_keying_material(&mut binding, EXPORTER_LABEL, b"")
            .map_err(|_| CoreError::Crypto("TLS exporter 不可用，无法做通道绑定".into()))?;
        let group_len = u16::try_from(self.group_id.len())
            .map_err(|_| CoreError::Config("group_id 过长".into()))?;
        let mut p = Vec::with_capacity(PROLOGUE_LABEL.len() + 3 + self.group_id.len() + 32);
        p.extend_from_slice(PROLOGUE_LABEL);
        p.push(tacit_core::frame::PROTOCOL_VERSION);
        p.extend_from_slice(&group_len.to_be_bytes());
        p.extend_from_slice(&self.group_id);
        p.extend_from_slice(&binding);
        Ok(p)
    }

    fn local_binding(&self) -> ([u8; 32], [u8; 64]) {
        (
            self.identity.public_key(),
            *self.identity.binding_proof(),
        )
    }
}

async fn write_msg(send: &mut SendStream, msg: &[u8]) -> CoreResult<()> {
    let len = u16::try_from(msg.len())
        .map_err(|_| CoreError::Crypto("握手消息过长".into()))?;
    send.write_all(&len.to_be_bytes())
        .await
        .map_err(|e| CoreError::Transport(format!("写握手消息失败: {e}")))?;
    send.write_all(msg)
        .await
        .map_err(|e| CoreError::Transport(format!("写握手消息失败: {e}")))
}

async fn read_msg(recv: &mut RecvStream) -> CoreResult<Vec<u8>> {
    let mut len = [0u8; 2];
    recv.read_exact(&mut len)
        .await
        .map_err(|e| CoreError::Transport(format!("读握手消息失败: {e}")))?;
    let len = usize::from(u16::from_be_bytes(len));
    if len == 0 || len > MAX_HANDSHAKE_MESSAGE_LEN {
        return Err(CoreError::Crypto(format!("握手消息长度非法: {len}")));
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf)
        .await
        .map_err(|e| CoreError::Transport(format!("读握手消息失败: {e}")))?;
    Ok(buf)
}

fn authorize(
    authorizer: &dyn PeerAuthorizer,
    local: &LocalAuth,
    remote_key: [u8; 32],
) -> CoreResult<AuthenticatedPeer> {
    if remote_key == local.identity.public_key() {
        return Err(CoreError::Crypto("对端使用了本机身份（连接到自己？）".into()));
    }
    let peer_id = authorizer.authorize(&remote_key).ok_or_else(|| {
        CoreError::Crypto(format!(
            "设备 {} 未配对或已被撤销，拒绝连接",
            hex::encode(remote_key)
        ))
    })?;
    Ok(AuthenticatedPeer {
        peer_id,
        ed25519_pubkey: remote_key,
    })
}

/// 作为发起方（拨号方）认证连接。
pub(crate) async fn authenticate_outbound(
    conn: &Connection,
    local: &LocalAuth,
    authorizer: &dyn PeerAuthorizer,
) -> CoreResult<AuthenticatedPeer> {
    let fut = async {
        let prologue = local.prologue(conn)?;
        // 发起方的 nonce cache 不会被使用（只有 responder 校验时间戳），
        // 这里给一个局部实例即可。
        let mut hs = NoiseHandshake::initiator(
            &local.identity.static_keypair().private,
            &prologue,
            Arc::new(NonceCache::new()),
            local.local_binding(),
        )?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| CoreError::Transport(format!("打开认证流失败: {e}")))?;
        let m1 = hs.step(None)?;
        write_msg(&mut send, &m1).await?;
        let m2 = read_msg(&mut recv).await?;
        let m3 = hs.step(Some(&m2))?;
        write_msg(&mut send, &m3).await?;
        send.finish()
            .map_err(|e| CoreError::Transport(format!("结束认证流失败: {e}")))?;
        let result = hs.into_transport()?;
        let peer = authorize(authorizer, local, result.remote_ed25519_pubkey)?;
        // 等待响应方的授权确认：没有它，拨号方无法区分“握手成功”和
        // “握手成功但对端拒绝了我”（对端随后才关闭连接）。
        let mut ack = [0u8; 1];
        recv.read_exact(&mut ack).await.map_err(|_| {
            CoreError::Crypto("对端拒绝了本设备（未配对或已撤销）".into())
        })?;
        if ack[0] != AUTH_ACCEPTED {
            return Err(CoreError::Crypto("对端返回了未知的认证确认".into()));
        }
        Ok(peer)
    };
    tokio::time::timeout(local.timeout, fut)
        .await
        .map_err(|_| CoreError::Transport("认证握手超时".into()))?
}

/// 作为响应方（接受方）认证连接。
pub(crate) async fn authenticate_inbound(
    conn: &Connection,
    local: &LocalAuth,
    authorizer: &dyn PeerAuthorizer,
) -> CoreResult<AuthenticatedPeer> {
    let fut = async {
        let prologue = local.prologue(conn)?;
        let mut hs = NoiseHandshake::responder_channel_bound(
            &local.identity.static_keypair().private,
            &prologue,
            local.local_binding(),
        )?;
        let (mut send, mut recv) = conn
            .accept_bi()
            .await
            .map_err(|e| CoreError::Transport(format!("等待认证流失败: {e}")))?;
        let m1 = read_msg(&mut recv).await?;
        let m2 = hs.step(Some(&m1))?;
        write_msg(&mut send, &m2).await?;
        let m3 = read_msg(&mut recv).await?;
        hs.step(Some(&m3))?;
        let result = hs.into_transport()?;
        let peer = authorize(authorizer, local, result.remote_ed25519_pubkey)?;
        send.write_all(&[AUTH_ACCEPTED])
            .await
            .map_err(|e| CoreError::Transport(format!("写认证确认失败: {e}")))?;
        let _ = send.finish();
        Ok(peer)
    };
    tokio::time::timeout(local.timeout, fut)
        .await
        .map_err(|_| CoreError::Transport("认证握手超时".into()))?
}
