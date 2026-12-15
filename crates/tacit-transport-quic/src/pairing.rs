//! 网络配对通道：把 [`tacit_crypto::PairingSession`]（扫码 + SAS）跑在 QUIC 上。
//!
//! 配对时双方还不互相信任，因此不能走同步链路（同步链路只接受已配对设备）。
//! 发起方（展示二维码的已有设备）临时监听一个**独立**的配对端点
//! （ALPN `tacit-pair/2`），把地址放进二维码的 `bootstrap_hints`；响应方（扫码的新
//! 设备）连接它：
//!
//! ```text
//! TLS 1.3（临时证书，仅机密性）
//!   └─ Noise_XX，prologue = "tacit-pair-noise-v2" || group || TLS-Exporter(32)
//!        → 双方得到对方经身份绑定证明的 Ed25519 公钥
//!        → 响应方核对：发起方公钥 == 二维码里的公钥（光学信道，可信）
//! R → I : PROOF(32) || R 的同步地址(可选)          # 证明 R 扫过二维码（知道盐）
//! I     : verify_responder_proof(R 公钥, PROOF)
//! I → R : ACCEPT || I 的同步地址(可选)
//! 双方显示 6 位 SAS（覆盖双方公钥），用户目视比对
//! 双方 → : DECISION(1=确认 / 0=拒绝)              # 双方都确认才算配对成功
//! ```
//!
//! 只有本机用户确认**且**收到对端的确认后，调用方才应把对端加入信任集合。
//! 通道由 TLS exporter 绑定，中间人无法在两段 TLS 之间转接 Noise 握手。

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use quinn::{Connection, Endpoint, RecvStream, SendStream};
use tacit_core::{CoreError, CoreResult};
use tacit_crypto::noise::MAX_HANDSHAKE_MESSAGE_LEN;
use tacit_crypto::{DeviceIdentity, NoiseHandshake, NonceCache, PairingSession};

use crate::config::{
    build_transport_config, make_peer_client_config_alpn, make_peer_server_config_alpn,
};

/// 配对端点 ALPN。
pub const ALPN_PAIRING: &[u8] = b"tacit-pair/2";
const PROLOGUE_LABEL: &[u8] = b"tacit-pair-noise-v2";
const EXPORTER_LABEL: &[u8] = b"EXPORTER-tacit-pair-binding";
const MAX_MSG: usize = 512;
const MSG_PROOF: u8 = 1;
const MSG_ACCEPT: u8 = 2;
const MSG_DECISION: u8 = 3;

fn transport_config() -> CoreResult<Arc<quinn::TransportConfig>> {
    let mut t = build_transport_config(30, 10)?;
    t.max_concurrent_bidi_streams(quinn::VarInt::from_u32(1));
    t.max_concurrent_uni_streams(quinn::VarInt::from_u32(0));
    Ok(Arc::new(t))
}

fn prologue(conn: &Connection, group_id: &str) -> CoreResult<Vec<u8>> {
    let mut binding = [0u8; 32];
    conn.export_keying_material(&mut binding, EXPORTER_LABEL, b"")
        .map_err(|_| CoreError::Crypto("TLS exporter 不可用".into()))?;
    let g = group_id.as_bytes();
    let len = u16::try_from(g.len()).map_err(|_| CoreError::Config("group_id 过长".into()))?;
    let mut p = Vec::with_capacity(PROLOGUE_LABEL.len() + 2 + g.len() + 32);
    p.extend_from_slice(PROLOGUE_LABEL);
    p.extend_from_slice(&len.to_be_bytes());
    p.extend_from_slice(g);
    p.extend_from_slice(&binding);
    Ok(p)
}

async fn write_frame(send: &mut SendStream, msg: &[u8]) -> CoreResult<()> {
    let len = u16::try_from(msg.len()).map_err(|_| CoreError::Transport("配对消息过长".into()))?;
    send.write_all(&len.to_be_bytes())
        .await
        .map_err(|e| CoreError::Transport(format!("写配对消息失败: {e}")))?;
    send.write_all(msg)
        .await
        .map_err(|e| CoreError::Transport(format!("写配对消息失败: {e}")))
}

async fn read_frame(recv: &mut RecvStream, max: usize) -> CoreResult<Vec<u8>> {
    let mut len = [0u8; 2];
    recv.read_exact(&mut len)
        .await
        .map_err(|e| CoreError::Transport(format!("读配对消息失败: {e}")))?;
    let len = usize::from(u16::from_be_bytes(len));
    if len == 0 || len > max {
        return Err(CoreError::Transport(format!("配对消息长度非法: {len}")));
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf)
        .await
        .map_err(|e| CoreError::Transport(format!("读配对消息失败: {e}")))?;
    Ok(buf)
}

fn local_binding(id: &DeviceIdentity) -> ([u8; 32], [u8; 64]) {
    (id.public_key(), *id.binding_proof())
}

fn encode_addr(tag: u8, head: &[u8], addr: Option<SocketAddr>) -> Vec<u8> {
    let mut m = vec![tag];
    m.extend_from_slice(head);
    if let Some(a) = addr {
        m.extend_from_slice(a.to_string().as_bytes());
    }
    m
}

fn decode_addr(bytes: &[u8]) -> Option<SocketAddr> {
    std::str::from_utf8(bytes).ok()?.parse().ok()
}

/// 已认证、已交换证明的配对通道。等待双方用户比对 SAS。
pub struct PairingChannel {
    /// 响应方自建的客户端 endpoint：必须与连接同生命周期。
    _endpoint: Option<Endpoint>,
    conn: Connection,
    send: SendStream,
    recv: RecvStream,
    session: PairingSession,
    remote_pubkey: [u8; 32],
    remote_addr_hint: Option<SocketAddr>,
}

impl std::fmt::Debug for PairingChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairingChannel")
            .field("remote_pubkey", &hex::encode(self.remote_pubkey))
            .finish_non_exhaustive()
    }
}

impl PairingChannel {
    /// 要展示给用户比对的 6 位 SAS。
    pub fn sas_display(&self) -> CoreResult<String> {
        self.session.sas_display()
    }

    /// 对端 Ed25519 公钥（已认证）。
    pub fn remote_pubkey(&self) -> [u8; 32] {
        self.remote_pubkey
    }

    /// 对端告知的同步监听地址（若有）。
    pub fn remote_sync_addr(&self) -> Option<SocketAddr> {
        self.remote_addr_hint
    }

    /// 群组标识（响应方应以此作为自己的 group_id）。
    pub fn group_id(&self) -> &str {
        self.session.group_id()
    }

    /// 提交本机用户的决定并等待对端决定。
    ///
    /// 返回 `Ok(true)` 当且仅当**双方**都确认 SAS 一致；此时调用方才能信任对端。
    pub async fn finish(mut self, accept: bool, timeout: Duration) -> CoreResult<bool> {
        if accept {
            let sas = self.session.sas_code()?;
            self.session.confirm(sas)?;
        }
        let res = tokio::time::timeout(timeout, async {
            write_frame(&mut self.send, &[MSG_DECISION, u8::from(accept)]).await?;
            let _ = self.send.finish();
            let m = read_frame(&mut self.recv, MAX_MSG).await?;
            match m.as_slice() {
                [MSG_DECISION, 1] => Ok(true),
                [MSG_DECISION, 0] => Ok(false),
                _ => Err(CoreError::Transport("配对决定消息非法".into())),
            }
        })
        .await
        .map_err(|_| CoreError::Transport("等待对端确认超时".into()))?;
        // 等对端读完我们的决定（流被完整确认）再关闭，避免 CONNECTION_CLOSE 丢弃在途数据。
        let _ = tokio::time::timeout(Duration::from_secs(2), self.send.stopped()).await;
        self.conn.close(0u32.into(), b"pairing done");
        if let Some(ep) = &self._endpoint {
            let _ = tokio::time::timeout(Duration::from_secs(1), ep.wait_idle()).await;
        }
        Ok(accept && res?)
    }
}

/// 发起方的配对监听器。
pub struct PairingListener {
    endpoint: Endpoint,
}

impl PairingListener {
    /// 绑定配对端点。
    pub fn bind(listen: SocketAddr) -> CoreResult<Self> {
        let server = make_peer_server_config_alpn(transport_config()?, ALPN_PAIRING)?;
        let endpoint = Endpoint::server(server, listen)
            .map_err(|e| CoreError::Transport(format!("绑定配对端点失败: {e}")))?;
        Ok(Self { endpoint })
    }

    /// 实际监听地址（写入二维码的 bootstrap_hints）。
    pub fn local_addr(&self) -> CoreResult<SocketAddr> {
        self.endpoint
            .local_addr()
            .map_err(|e| CoreError::Transport(format!("获取配对地址失败: {e}")))
    }

    /// 等待一台持有二维码的设备完成认证与证明交换。
    ///
    /// 证明无效的连接被丢弃，继续等待，直到超时或会话过期。
    pub async fn accept(
        &self,
        identity: &DeviceIdentity,
        mut session: PairingSession,
        my_sync_addr: Option<SocketAddr>,
        timeout: Duration,
    ) -> CoreResult<PairingChannel> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if session.is_expired() {
                return Err(CoreError::Crypto("配对会话已过期".into()));
            }
            let incoming = tokio::time::timeout_at(deadline, self.endpoint.accept())
                .await
                .map_err(|_| CoreError::Transport("等待配对超时".into()))?
                .ok_or_else(|| CoreError::Transport("配对端点已关闭".into()))?;
            let attempt = async {
                let conn = incoming
                    .await
                    .map_err(|e| CoreError::Transport(format!("配对连接失败: {e}")))?;
                let r = responder_side(&conn, identity, &mut session, my_sync_addr).await;
                if r.is_err() {
                    conn.close(1u32.into(), b"pairing rejected");
                }
                r.map(|(send, recv, key, hint)| (conn, send, recv, key, hint))
            };
            match tokio::time::timeout_at(deadline, attempt).await {
                Ok(Ok((conn, send, recv, remote_pubkey, remote_addr_hint))) => {
                    return Ok(PairingChannel {
                        _endpoint: Some(self.endpoint.clone()),
                        conn,
                        send,
                        recv,
                        session,
                        remote_pubkey,
                        remote_addr_hint,
                    })
                }
                Ok(Err(e)) => tracing::warn!(error = %e, "配对尝试失败，继续等待"),
                Err(_) => return Err(CoreError::Transport("等待配对超时".into())),
            }
        }
    }

    /// 关闭配对端点。
    pub fn close(&self) {
        self.endpoint.close(0u32.into(), b"pairing closed");
    }
}

/// 发起方（二维码展示方）在 QUIC 上作为 Noise 响应方。
async fn responder_side(
    conn: &Connection,
    identity: &DeviceIdentity,
    session: &mut PairingSession,
    my_sync_addr: Option<SocketAddr>,
) -> CoreResult<(SendStream, RecvStream, [u8; 32], Option<SocketAddr>)> {
    let prologue = prologue(conn, session.group_id())?;
    let mut hs = NoiseHandshake::responder_channel_bound(
        &identity.static_keypair().private,
        &prologue,
        local_binding(identity),
    )?;
    let (mut send, mut recv) = conn
        .accept_bi()
        .await
        .map_err(|e| CoreError::Transport(format!("等待配对流失败: {e}")))?;
    let m1 = read_frame(&mut recv, MAX_HANDSHAKE_MESSAGE_LEN).await?;
    write_frame(&mut send, &hs.step(Some(&m1))?).await?;
    let m3 = read_frame(&mut recv, MAX_HANDSHAKE_MESSAGE_LEN).await?;
    hs.step(Some(&m3))?;
    let remote = hs.into_transport()?.remote_ed25519_pubkey;
    let proof_msg = read_frame(&mut recv, MAX_MSG).await?;
    let (tag, rest) = proof_msg
        .split_first()
        .ok_or_else(|| CoreError::Transport("空配对消息".into()))?;
    if *tag != MSG_PROOF || rest.len() < 32 {
        return Err(CoreError::Transport("配对证明消息非法".into()));
    }
    let (proof, addr) = rest.split_at(32);
    session.verify_responder_proof(&remote, proof)?;
    write_frame(&mut send, &encode_addr(MSG_ACCEPT, &[], my_sync_addr)).await?;
    Ok((send, recv, remote, decode_addr(addr)))
}

/// 响应方（扫码方）：连接二维码里的配对地址，认证发起方并提交证明。
pub async fn pair_connect(
    addr: SocketAddr,
    identity: &DeviceIdentity,
    qr_json: &str,
    my_sync_addr: Option<SocketAddr>,
    timeout: Duration,
) -> CoreResult<PairingChannel> {
    let session = PairingSession::responder_from_qr(qr_json, &identity.public_key())?;
    let bind: SocketAddr = if addr.is_ipv6() {
        SocketAddr::from(([0u16; 8], 0))
    } else {
        SocketAddr::from(([0u8; 4], 0))
    };
    let endpoint = Endpoint::client(bind)
        .map_err(|e| CoreError::Transport(format!("创建配对 endpoint 失败: {e}")))?;
    let client = make_peer_client_config_alpn(transport_config()?, ALPN_PAIRING)?;
    let fut = async {
        let conn = endpoint
            .connect_with(client, addr, "tacit")
            .map_err(|e| CoreError::Transport(format!("发起配对连接失败: {e}")))?
            .await
            .map_err(|e| CoreError::Transport(format!("配对连接失败: {e}")))?;
        let prologue = prologue(&conn, session.group_id())?;
        let mut hs = NoiseHandshake::initiator(
            &identity.static_keypair().private,
            &prologue,
            Arc::new(NonceCache::new()),
            local_binding(identity),
        )?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| CoreError::Transport(format!("打开配对流失败: {e}")))?;
        write_frame(&mut send, &hs.step(None)?).await?;
        let m2 = read_frame(&mut recv, MAX_HANDSHAKE_MESSAGE_LEN).await?;
        write_frame(&mut send, &hs.step(Some(&m2))?).await?;
        let remote = hs.into_transport()?.remote_ed25519_pubkey;
        // 光学信道给出的发起方公钥必须与网络上认证出的公钥一致。
        if remote.as_slice() != session.initiator_pubkey() {
            conn.close(1u32.into(), b"wrong initiator");
            return Err(CoreError::Crypto(
                "配对地址上的设备不是二维码中的设备（可能存在中间人）".into(),
            ));
        }
        let proof = session.responder_proof()?;
        write_frame(&mut send, &encode_addr(MSG_PROOF, &proof, my_sync_addr)).await?;
        let accept = read_frame(&mut recv, MAX_MSG).await?;
        let (tag, rest) = accept
            .split_first()
            .ok_or_else(|| CoreError::Transport("空配对消息".into()))?;
        if *tag != MSG_ACCEPT {
            return Err(CoreError::Transport("发起方拒绝了配对证明".into()));
        }
        Ok(PairingChannel {
            _endpoint: Some(endpoint.clone()),
            conn,
            send,
            recv,
            session,
            remote_pubkey: remote,
            remote_addr_hint: decode_addr(rest),
        })
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| CoreError::Transport("配对超时".into()))?
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn setup() -> (
        Arc<DeviceIdentity>,
        Arc<DeviceIdentity>,
        PairingListener,
        PairingSession,
        String,
    ) {
        let i = Arc::new(DeviceIdentity::generate().unwrap());
        let r = Arc::new(DeviceIdentity::generate().unwrap());
        let listener = PairingListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listener.local_addr().unwrap();
        let qr = PairingSession::initiator(
            "grp".into(),
            i.public_key().to_vec(),
            vec![addr.to_string()],
        )
        .unwrap();
        let json = qr.qr_json().unwrap();
        (i, r, listener, qr, json)
    }

    #[tokio::test]
    async fn full_pairing_both_confirm() {
        let (i, r, listener, session, json) = setup().await;
        let addr = listener.local_addr().unwrap();
        let sync_i: SocketAddr = "127.0.0.1:1111".parse().unwrap();
        let sync_r: SocketAddr = "127.0.0.1:2222".parse().unwrap();
        let ii = i.clone();
        let acc = tokio::spawn(async move {
            listener
                .accept(&ii, session, Some(sync_i), Duration::from_secs(10))
                .await
        });
        let ch_r = pair_connect(addr, &r, &json, Some(sync_r), Duration::from_secs(10))
            .await
            .unwrap();
        let ch_i = acc.await.unwrap().unwrap();
        assert_eq!(ch_i.sas_display().unwrap(), ch_r.sas_display().unwrap());
        assert_eq!(ch_i.remote_pubkey(), r.public_key());
        assert_eq!(ch_r.remote_pubkey(), i.public_key());
        assert_eq!(ch_i.remote_sync_addr(), Some(sync_r));
        assert_eq!(ch_r.remote_sync_addr(), Some(sync_i));
        let (a, b) = tokio::join!(
            ch_i.finish(true, Duration::from_secs(5)),
            ch_r.finish(true, Duration::from_secs(5))
        );
        assert!(a.unwrap() && b.unwrap());
    }

    #[tokio::test]
    async fn one_side_rejects() {
        let (i, r, listener, session, json) = setup().await;
        let addr = listener.local_addr().unwrap();
        let ii = i.clone();
        let acc = tokio::spawn(async move {
            listener
                .accept(&ii, session, None, Duration::from_secs(10))
                .await
        });
        let ch_r = pair_connect(addr, &r, &json, None, Duration::from_secs(10))
            .await
            .unwrap();
        let ch_i = acc.await.unwrap().unwrap();
        let (a, b) = tokio::join!(
            ch_i.finish(true, Duration::from_secs(5)),
            ch_r.finish(false, Duration::from_secs(5))
        );
        assert!(!a.unwrap());
        assert!(!b.unwrap());
    }

    #[tokio::test]
    async fn wrong_initiator_detected() {
        // 二维码声称的发起方公钥与实际监听者不同（被替换的二维码 / 中间人）。
        let (_i, r, listener, _s, _json) = setup().await;
        let impostor = DeviceIdentity::generate().unwrap();
        let addr = listener.local_addr().unwrap();
        let other = DeviceIdentity::generate().unwrap();
        let fake_qr = PairingSession::initiator("grp".into(), other.public_key().to_vec(), vec![])
            .unwrap()
            .qr_json()
            .unwrap();
        let session =
            PairingSession::initiator("grp".into(), impostor.public_key().to_vec(), vec![])
                .unwrap();
        tokio::spawn(async move {
            let _ = listener
                .accept(&impostor, session, None, Duration::from_secs(5))
                .await;
        });
        let err = pair_connect(addr, &r, &fake_qr, None, Duration::from_secs(5)).await;
        assert!(err.is_err());
    }

    #[tokio::test]
    async fn responder_without_qr_secret_rejected() {
        // 攻击者知道发起方公钥与地址，但没看到二维码（不知道盐）。
        let (i, r, listener, session, json) = setup().await;
        let addr = listener.local_addr().unwrap();
        let ii = i.clone();
        let acc = tokio::spawn(async move {
            listener
                .accept(&ii, session, None, Duration::from_secs(3))
                .await
        });
        // 用同一公钥、不同盐伪造二维码
        let mut forged: serde_json::Value = serde_json::from_str(&json).unwrap();
        forged["binding_salt"] = serde_json::Value::String("00".repeat(16));
        let forged = forged.to_string();
        let res = pair_connect(addr, &r, &forged, None, Duration::from_secs(3)).await;
        assert!(res.is_err(), "伪造证明的响应方必须被拒绝");
        assert!(acc.await.unwrap().is_err());
    }
}
