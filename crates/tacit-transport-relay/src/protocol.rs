//! Relay 线协议（二进制）。
//!
//! 客户端与 relay 之间只有**一条**双向 QUIC 流：
//!
//! - 客户端 → relay：`Register`（必须是第一条）、`Forward`、`Ping`；
//! - relay → 客户端：`RegisterOk` / `RegisterDenied`、`ForwardResult`、`Incoming`、
//!   `PeerOnline` / `PeerOffline`、`Pong`。
//!
//! 单流保证顺序（不需要应用层重排），每条消息为
//! `u32 BE 长度 || tag(u8) || body`，长度上限 [`MAX_RELAY_MESSAGE`]。
//!
//! relay 只能看到路由元数据（发送方/接收方 PeerId、长度、时间）；
//! `Forward.data` / `Incoming.data` 是端到端 Noise 密文（见 [`crate::e2e`]）。
//!
//! 所有解码都是有界、无 panic 的：任何畸形输入都返回错误。

use tacit_core::{CoreError, CoreResult, PeerId};

use crate::admission::{AdmissionProof, PROOF_LEN};

/// relay 连接的 ALPN。
pub const ALPN_RELAY: &[u8] = b"tacit-relay/1";

/// 单条 relay 消息（tag + body）上限：足够容纳一个最大帧的 E2E 密文分片。
pub const MAX_RELAY_MESSAGE: usize = 80 * 1024;
/// 单次转发的数据上限。
pub const MAX_FORWARD_DATA: usize = 72 * 1024;
/// PeerId 字符串长度上限。
pub const MAX_PEER_ID_LEN: usize = 128;
/// 原因字符串长度上限。
const MAX_REASON_LEN: usize = 512;

/// Relay 服务层级（规范第 14 节）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(u8)]
pub enum RelayTier {
    /// Tier 1：用户桌面 Anchor。
    Desktop = 1,
    /// Tier 2：社区志愿者。
    Community = 2,
    /// Tier 3：公共服务。
    #[default]
    Public = 3,
}

impl RelayTier {
    /// 路由优先级数值（越小越优先）。
    pub fn routing_priority(&self) -> u8 {
        match self {
            Self::Desktop => 0,
            Self::Community => 1,
            Self::Public => 2,
        }
    }

    /// 是否值得长期信任（用于决定是否缓存 peer 列表等）。
    pub fn is_trusted(&self) -> bool {
        matches!(self, Self::Desktop | Self::Community)
    }
}

/// 转发结果状态码。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ForwardStatus {
    /// 已交给目标连接的发送队列。
    Ok = 0,
    /// 目标不在线。
    Offline = 1,
    /// 发送方被限流。
    RateLimited = 2,
    /// 目标发送队列已满。
    Congested = 3,
    /// 请求非法（过大、未注册等）。
    Rejected = 4,
}

impl ForwardStatus {
    fn from_u8(v: u8) -> CoreResult<Self> {
        Ok(match v {
            0 => Self::Ok,
            1 => Self::Offline,
            2 => Self::RateLimited,
            3 => Self::Congested,
            4 => Self::Rejected,
            _ => return Err(proto_err("未知 ForwardStatus")),
        })
    }
}

/// Relay 协议消息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayMessage {
    /// 注册（连接上的第一条消息）。
    Register(AdmissionProof),
    /// 注册成功。
    RegisterOk,
    /// 注册失败（随后关闭连接）。
    RegisterDenied {
        /// Why registration was refused.
        reason: String,
    },
    /// 请求转发。`id` 由客户端分配，用于匹配 `ForwardResult`。
    Forward {
        /// Request identifier chosen by the client.
        id: u64,
        /// Destination device.
        target: PeerId,
        /// End-to-end encrypted payload.
        data: Vec<u8>,
    },
    /// 转发结果。
    ForwardResult {
        /// Request identifier chosen by the client.
        id: u64,
        /// Outcome.
        status: ForwardStatus,
    },
    /// 收到其他 peer 经 relay 转发的数据（`from` 由 relay 根据注册身份填写）。
    Incoming {
        /// Sender, as registered at the relay.
        from: PeerId,
        /// End-to-end encrypted payload.
        data: Vec<u8>,
    },
    /// 同一 relay 上有 peer 上线。
    PeerOnline {
        /// Device (peer) this refers to.
        peer_id: PeerId,
    },
    /// 同一 relay 上有 peer 下线。
    PeerOffline {
        /// Device (peer) this refers to.
        peer_id: PeerId,
    },
    /// 心跳。
    Ping(u64),
    /// 心跳响应。
    Pong(u64),
}

const T_REGISTER: u8 = 1;
const T_REGISTER_OK: u8 = 2;
const T_REGISTER_DENIED: u8 = 3;
const T_FORWARD: u8 = 4;
const T_FORWARD_RESULT: u8 = 5;
const T_INCOMING: u8 = 6;
const T_PEER_ONLINE: u8 = 7;
const T_PEER_OFFLINE: u8 = 8;
const T_PING: u8 = 9;
const T_PONG: u8 = 10;

fn proto_err(msg: &str) -> CoreError {
    CoreError::Transport(format!("relay 协议错误: {msg}"))
}

fn put_peer(out: &mut Vec<u8>, p: &PeerId) -> CoreResult<()> {
    let b = p.as_str().as_bytes();
    if b.is_empty() || b.len() > MAX_PEER_ID_LEN {
        return Err(proto_err("PeerId 长度非法"));
    }
    out.push(b.len() as u8);
    out.extend_from_slice(b);
    Ok(())
}

struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> CoreResult<&'a [u8]> {
        if self.b.len() < n {
            return Err(proto_err("消息截断"));
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Ok(h)
    }
    fn u8(&mut self) -> CoreResult<u8> {
        Ok(self.take(1)?[0])
    }
    fn u64(&mut self) -> CoreResult<u64> {
        let s = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(s);
        Ok(u64::from_be_bytes(a))
    }
    fn peer(&mut self) -> CoreResult<PeerId> {
        let n = usize::from(self.u8()?);
        if n == 0 || n > MAX_PEER_ID_LEN {
            return Err(proto_err("PeerId 长度非法"));
        }
        let s = std::str::from_utf8(self.take(n)?).map_err(|_| proto_err("PeerId 非 UTF-8"))?;
        Ok(PeerId::new(s))
    }
    fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.b)
    }
    fn finish(&self) -> CoreResult<()> {
        if self.b.is_empty() {
            Ok(())
        } else {
            Err(proto_err("消息尾部有多余字节"))
        }
    }
}

impl RelayMessage {
    /// 编码为 `tag || body`（不含长度前缀）。
    pub fn encode(&self) -> CoreResult<Vec<u8>> {
        let mut out = Vec::new();
        match self {
            Self::Register(p) => {
                out.push(T_REGISTER);
                out.extend_from_slice(&p.to_bytes());
            }
            Self::RegisterOk => out.push(T_REGISTER_OK),
            Self::RegisterDenied { reason } => {
                out.push(T_REGISTER_DENIED);
                let r = reason.as_bytes();
                let mut end = r.len().min(MAX_REASON_LEN);
                while !reason.is_char_boundary(end) {
                    end -= 1;
                }
                out.extend_from_slice(&r[..end]);
            }
            Self::Forward { id, target, data } => {
                if data.len() > MAX_FORWARD_DATA {
                    return Err(proto_err("转发数据过大"));
                }
                out.push(T_FORWARD);
                out.extend_from_slice(&id.to_be_bytes());
                put_peer(&mut out, target)?;
                out.extend_from_slice(data);
            }
            Self::ForwardResult { id, status } => {
                out.push(T_FORWARD_RESULT);
                out.extend_from_slice(&id.to_be_bytes());
                out.push(*status as u8);
            }
            Self::Incoming { from, data } => {
                if data.len() > MAX_FORWARD_DATA {
                    return Err(proto_err("转发数据过大"));
                }
                out.push(T_INCOMING);
                put_peer(&mut out, from)?;
                out.extend_from_slice(data);
            }
            Self::PeerOnline { peer_id } => {
                out.push(T_PEER_ONLINE);
                put_peer(&mut out, peer_id)?;
            }
            Self::PeerOffline { peer_id } => {
                out.push(T_PEER_OFFLINE);
                put_peer(&mut out, peer_id)?;
            }
            Self::Ping(n) => {
                out.push(T_PING);
                out.extend_from_slice(&n.to_be_bytes());
            }
            Self::Pong(n) => {
                out.push(T_PONG);
                out.extend_from_slice(&n.to_be_bytes());
            }
        }
        if out.len() > MAX_RELAY_MESSAGE {
            return Err(proto_err("消息过大"));
        }
        Ok(out)
    }

    /// 解码 `tag || body`。
    pub fn decode(b: &[u8]) -> CoreResult<Self> {
        if b.len() > MAX_RELAY_MESSAGE {
            return Err(proto_err("消息过大"));
        }
        let mut r = Reader { b };
        let msg = match r.u8()? {
            T_REGISTER => Self::Register(AdmissionProof::from_bytes(r.take(PROOF_LEN)?)?),
            T_REGISTER_OK => Self::RegisterOk,
            T_REGISTER_DENIED => {
                let rest = r.rest();
                if rest.len() > MAX_REASON_LEN {
                    return Err(proto_err("原因过长"));
                }
                Self::RegisterDenied {
                    reason: String::from_utf8_lossy(rest).into_owned(),
                }
            }
            T_FORWARD => {
                let id = r.u64()?;
                let target = r.peer()?;
                let data = r.rest();
                if data.len() > MAX_FORWARD_DATA {
                    return Err(proto_err("转发数据过大"));
                }
                Self::Forward {
                    id,
                    target,
                    data: data.to_vec(),
                }
            }
            T_FORWARD_RESULT => {
                let id = r.u64()?;
                let status = ForwardStatus::from_u8(r.u8()?)?;
                Self::ForwardResult { id, status }
            }
            T_INCOMING => {
                let from = r.peer()?;
                let data = r.rest();
                if data.len() > MAX_FORWARD_DATA {
                    return Err(proto_err("转发数据过大"));
                }
                Self::Incoming {
                    from,
                    data: data.to_vec(),
                }
            }
            T_PEER_ONLINE => Self::PeerOnline { peer_id: r.peer()? },
            T_PEER_OFFLINE => Self::PeerOffline { peer_id: r.peer()? },
            T_PING => Self::Ping(r.u64()?),
            T_PONG => Self::Pong(r.u64()?),
            _ => return Err(proto_err("未知消息类型")),
        };
        r.finish()?;
        Ok(msg)
    }
}

/// 从异步流读取一条长度前缀消息。流正常结束返回 `Ok(None)`。
pub async fn read_message<R>(r: &mut R) -> CoreResult<Option<RelayMessage>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut len = [0u8; 4];
    match r.read_exact(&mut len).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(CoreError::Transport(format!("读取 relay 消息失败: {e}"))),
    }
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > MAX_RELAY_MESSAGE {
        return Err(proto_err("消息长度非法"));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)
        .await
        .map_err(|e| CoreError::Transport(format!("读取 relay 消息失败: {e}")))?;
    RelayMessage::decode(&buf).map(Some)
}

/// 写一条长度前缀消息。
pub async fn write_message<W>(w: &mut W, msg: &RelayMessage) -> CoreResult<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    let body = msg.encode()?;
    let mut buf = Vec::with_capacity(4 + body.len());
    buf.extend_from_slice(&(body.len() as u32).to_be_bytes());
    buf.extend_from_slice(&body);
    w.write_all(&buf)
        .await
        .map_err(|e| CoreError::Transport(format!("写 relay 消息失败: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> Vec<RelayMessage> {
        let id = tacit_crypto::DeviceIdentity::generate().unwrap();
        vec![
            RelayMessage::Register(crate::admission::generate_proof(&id, b"s").unwrap()),
            RelayMessage::RegisterOk,
            RelayMessage::RegisterDenied {
                reason: "nope".into(),
            },
            RelayMessage::Forward {
                id: 7,
                target: PeerId::new("abc"),
                data: vec![1, 2, 3],
            },
            RelayMessage::ForwardResult {
                id: 7,
                status: ForwardStatus::Congested,
            },
            RelayMessage::Incoming {
                from: PeerId::new("x"),
                data: vec![],
            },
            RelayMessage::PeerOnline {
                peer_id: PeerId::new("p"),
            },
            RelayMessage::PeerOffline {
                peer_id: PeerId::new("p"),
            },
            RelayMessage::Ping(1),
            RelayMessage::Pong(2),
        ]
    }

    #[test]
    fn roundtrip_all() {
        for m in all() {
            let b = m.encode().unwrap();
            assert_eq!(RelayMessage::decode(&b).unwrap(), m);
        }
    }

    #[test]
    fn rejects_truncation_and_trailing() {
        for m in all() {
            let b = m.encode().unwrap();
            if !matches!(
                m,
                RelayMessage::RegisterDenied { .. }
                    | RelayMessage::Forward { .. }
                    | RelayMessage::Incoming { .. }
            ) {
                let mut extra = b.clone();
                extra.push(0);
                assert!(RelayMessage::decode(&extra).is_err(), "{m:?}");
            }
            if b.len() > 1 && !matches!(m, RelayMessage::RegisterDenied { .. }) {
                // 截断到只剩 tag 的变体都必须失败（Forward/Incoming 截断 peer 也失败）
                assert!(RelayMessage::decode(&b[..1]).is_err(), "{m:?}");
            }
        }
        assert!(RelayMessage::decode(&[]).is_err());
        assert!(RelayMessage::decode(&[0xff]).is_err());
    }

    #[test]
    fn rejects_oversized() {
        let m = RelayMessage::Forward {
            id: 1,
            target: PeerId::new("t"),
            data: vec![0; MAX_FORWARD_DATA + 1],
        };
        assert!(m.encode().is_err());
        assert!(RelayMessage::decode(&vec![T_FORWARD; MAX_RELAY_MESSAGE + 1]).is_err());
    }

    #[test]
    fn tier_priority() {
        assert!(RelayTier::Desktop.routing_priority() < RelayTier::Public.routing_priority());
        assert!(RelayTier::Community.is_trusted());
        assert!(!RelayTier::Public.is_trusted());
    }

    #[tokio::test]
    async fn stream_roundtrip() {
        let msgs = all();
        let (mut a, mut b) = tokio::io::duplex(1 << 20);
        for m in &msgs {
            write_message(&mut a, m).await.unwrap();
        }
        drop(a);
        let mut got = Vec::new();
        while let Some(m) = read_message(&mut b).await.unwrap() {
            got.push(m);
        }
        assert_eq!(got, msgs);
    }
}
