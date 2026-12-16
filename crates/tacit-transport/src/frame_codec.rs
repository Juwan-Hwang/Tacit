//! 协议帧编解码。
//!
//! 将 ControlMsg / DataFrame 编码为 v1.0 规范第 13 节定义的二进制帧格式，
//! 以及从二进制帧解码。
//!
//! 编解码使用 tacit_core::frame 中定义的 DiscoveryFrame / ControlFrame / DataFrameWire。

use tacit_core::{
    ControlFrame, ControlType, DataFrameKind, DataFrameWire, DiscoveryFrame, FrameError, Tlv,
};
use tacit_core::{DocId, PeerId};

use crate::control::{
    DigestHashes, IntroducePeer, KeyRotateNotice, NeedRanges, PeerAnnouncement, RelayHints,
    RevokePeer, SignedRevocation, SyncDigest, TransportHints,
};
use crate::ControlMsg as CMsg;

/// 最大允许的帧大小（16 MiB），防止恶意对端发送超大帧导致内存耗尽。
pub const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024;

/// 将 ControlMsg 编码为 ControlFrame 二进制格式。
pub fn encode_control(msg: &CMsg, session_id: u64) -> Result<Vec<u8>, FrameError> {
    let (ctrl_type, payload) = control_msg_to_tlv(msg)?;
    let frame = ControlFrame::new(ctrl_type, session_id, payload);
    frame.encode()
}

/// 从二进制数据解码 ControlMsg。
///
/// 超过 [`MAX_FRAME_SIZE`] 的帧返回 [`FrameError::FrameTooLarge`]。
pub fn decode_control(data: &[u8]) -> Result<(CMsg, u64), FrameError> {
    if data.len() > MAX_FRAME_SIZE {
        return Err(FrameError::FrameTooLarge(data.len()));
    }
    let frame = ControlFrame::decode(data)?;
    let msg = tlv_to_control_msg(frame.ctrl_type, &frame.payload)?;
    Ok((msg, frame.session_id))
}

/// 把领域模型 [`tacit_core::DataFrame`] 编码为线上帧（各传输共用）。
pub fn encode_data_frame(frame: &tacit_core::DataFrame) -> Result<Vec<u8>, FrameError> {
    encode_data(
        &frame.doc_id,
        &frame.actor_id,
        frame.seq,
        frame.kind,
        &frame.payload,
        tacit_core::BatchFlag::Single,
        [0u8; 8],
    )
}

/// 把一条经过认证的入站帧解码为 [`crate::TransportEvent`]（各传输共用）。
///
/// `peer` 必须是传输层**认证出的**对端身份：Data 帧中对端自述的 `actor_id`
/// 不可信，会被覆盖为 `peer`。无法解码返回错误。
pub fn decode_authenticated_frame(
    peer: &PeerId,
    buf: &[u8],
) -> Result<crate::TransportEvent, FrameError> {
    if buf.len() > MAX_FRAME_SIZE {
        return Err(FrameError::FrameTooLarge(buf.len()));
    }
    if let Ok(wire) = decode_data(buf) {
        let mut frame = wire.to_data_frame();
        frame.actor_id = peer.clone();
        return Ok(crate::TransportEvent::Data {
            peer_id: peer.clone(),
            frame,
        });
    }
    let (msg, _sid) = decode_control(buf)?;
    Ok(crate::TransportEvent::Control {
        peer_id: peer.clone(),
        msg,
    })
}

/// 将 DataFrame（领域模型）编码为 DataFrameWire 二进制格式。
pub fn encode_data(
    doc_id: &DocId,
    actor_id: &PeerId,
    seq: u32,
    kind: DataFrameKind,
    payload: &[u8],
    batch_flag: tacit_core::BatchFlag,
    ref_id: [u8; 8],
) -> Result<Vec<u8>, FrameError> {
    let frame = DataFrameWire::new(
        doc_id,
        actor_id,
        seq,
        kind,
        bytes::Bytes::copy_from_slice(payload),
        batch_flag,
        ref_id,
    );
    frame.encode()
}

/// 从二进制数据解码为 DataFrameWire。
///
/// 超过 [`MAX_FRAME_SIZE`] 的帧返回 [`FrameError::FrameTooLarge`]。
pub fn decode_data(data: &[u8]) -> Result<DataFrameWire, FrameError> {
    if data.len() > MAX_FRAME_SIZE {
        return Err(FrameError::FrameTooLarge(data.len()));
    }
    DataFrameWire::decode(data)
}

/// 编码 DiscoveryFrame 为二进制格式。
pub fn encode_discovery(
    group_id: &str,
    device_id: &str,
    caps: tacit_core::AnchorCapabilities,
) -> Vec<u8> {
    let frame = DiscoveryFrame::from_presence(group_id, device_id, caps);
    frame.encode()
}

/// 从二进制数据解码 DiscoveryFrame。
pub fn decode_discovery(data: &[u8]) -> Result<DiscoveryFrame, FrameError> {
    DiscoveryFrame::decode(data)
}

/// 将 ControlMsg 转为 (ControlType, TLV payload)。
///
/// 序列化失败时返回 `FrameError`，不静默吞掉错误。
fn control_msg_to_tlv(msg: &CMsg) -> Result<(ControlType, Vec<u8>), FrameError> {
    match msg {
        CMsg::Capabilities(ann) => {
            let json = serialize_msg(ann)?;
            Ok((
                ControlType::Capabilities,
                Tlv::encode(ControlType::Capabilities as u8, &json)?,
            ))
        }
        CMsg::KnownCheckpoint {
            peer_id,
            doc_id,
            checkpoint,
            frontier,
        } => {
            let json = serde_json::json!({
                "peer_id": peer_id.as_str(),
                "doc_id": doc_id.as_str(),
                "checkpoint": checkpoint.as_ref().map(|c| c.as_str()),
                "frontier": frontier,
            });
            let bytes = serialize_msg(&json)?;
            Ok((
                ControlType::KnownCheckpoint,
                Tlv::encode(ControlType::KnownCheckpoint as u8, &bytes)?,
            ))
        }
        CMsg::AckSummary(ack) => {
            let json = serialize_msg(ack)?;
            Ok((
                ControlType::AckSummary,
                Tlv::encode(ControlType::AckSummary as u8, &json)?,
            ))
        }
        CMsg::NeedRanges(ranges) => {
            let json = serialize_msg(ranges)?;
            Ok((
                ControlType::NeedRanges,
                Tlv::encode(ControlType::NeedRanges as u8, &json)?,
            ))
        }
        CMsg::SyncIntent { peer_id, doc_id } => {
            let json = serde_json::json!({
                "peer_id": peer_id.as_str(),
                "doc_id": doc_id.as_str(),
            });
            let bytes = serialize_msg(&json)?;
            Ok((
                ControlType::SyncIntent,
                Tlv::encode(ControlType::SyncIntent as u8, &bytes)?,
            ))
        }
        CMsg::TransportHints(hints) => {
            let json = serialize_msg(hints)?;
            Ok((
                ControlType::TransportHints,
                Tlv::encode(ControlType::TransportHints as u8, &json)?,
            ))
        }
        CMsg::RelayHints(hints) => {
            let json = serialize_msg(hints)?;
            Ok((
                ControlType::RelayHints,
                Tlv::encode(ControlType::RelayHints as u8, &json)?,
            ))
        }
        CMsg::Introduce(intro) => {
            let json = serialize_msg(intro)?;
            Ok((
                ControlType::Introduce,
                Tlv::encode(ControlType::Introduce as u8, &json)?,
            ))
        }
        CMsg::Revoke(revoke) => {
            let json = serialize_msg(revoke)?;
            Ok((
                ControlType::Revoke,
                Tlv::encode(ControlType::Revoke as u8, &json)?,
            ))
        }
        CMsg::KeyRotate(rotate) => {
            let json = serialize_msg(rotate)?;
            Ok((
                ControlType::KeyRotate,
                Tlv::encode(ControlType::KeyRotate as u8, &json)?,
            ))
        }
        CMsg::SyncDigest(d) => {
            let json = serialize_msg(d)?;
            Ok((
                ControlType::SyncDigest,
                Tlv::encode(ControlType::SyncDigest as u8, &json)?,
            ))
        }
        CMsg::DigestHashes(d) => {
            let json = serialize_msg(d)?;
            Ok((
                ControlType::DigestHashes,
                Tlv::encode(ControlType::DigestHashes as u8, &json)?,
            ))
        }
        CMsg::SignedRevocation(r) => {
            let json = serialize_msg(r)?;
            Ok((
                ControlType::SignedRevocation,
                Tlv::encode(ControlType::SignedRevocation as u8, &json)?,
            ))
        }
        CMsg::GroupKey(k) => {
            let json = serialize_msg(k)?;
            Ok((
                ControlType::GroupKey,
                Tlv::encode(ControlType::GroupKey as u8, &json)?,
            ))
        }
    }
}

/// 序列化辅助函数，序列化失败时返回 `FrameError::Serialize` 而非静默吞掉。
fn serialize_msg<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, FrameError> {
    serde_json::to_vec(value).map_err(|e| {
        tracing::error!(error = %e, "ControlMsg 序列化失败");
        FrameError::Serialize(e.to_string())
    })
}

/// 将 (ControlType, TLV payload) 转为 ControlMsg。
///
/// 反序列化失败时返回 `FrameError`，不静默使用默认值。
fn tlv_to_control_msg(ctrl_type: ControlType, payload: &[u8]) -> Result<CMsg, FrameError> {
    let entries = Tlv::decode_all(payload)?;
    // 严格：控制帧必须恰好携带一个 TLV，且类型与帧头一致。
    let value = match entries.as_slice() {
        [(t, v)] if *t == ctrl_type as u8 => v.as_slice(),
        [(t, _)] => {
            return Err(FrameError::Deserialize(format!(
                "TLV 类型 {t} 与控制帧类型 {} 不一致",
                ctrl_type as u8
            )))
        }
        other => {
            return Err(FrameError::Deserialize(format!(
                "控制帧必须恰好包含 1 个 TLV，实际 {}",
                other.len()
            )))
        }
    };
    match ctrl_type {
        ControlType::Capabilities => {
            let ann: PeerAnnouncement = serde_json::from_slice(value)
                .map_err(|e| FrameError::Deserialize(e.to_string()))?;
            Ok(CMsg::Capabilities(ann))
        }
        ControlType::KnownCheckpoint => {
            let json: serde_json::Value = serde_json::from_slice(value)
                .map_err(|e| FrameError::Deserialize(e.to_string()))?;
            let peer_id_str = json["peer_id"]
                .as_str()
                .ok_or_else(|| FrameError::Deserialize("missing peer_id".into()))?;
            let doc_id_str = json["doc_id"]
                .as_str()
                .ok_or_else(|| FrameError::Deserialize("missing doc_id".into()))?;
            let peer_id = PeerId::new(peer_id_str);
            let doc_id = DocId::new(doc_id_str);
            let checkpoint = json["checkpoint"]
                .as_str()
                .map(tacit_core::CheckpointId::new);
            let frontier: tacit_core::Frontier =
                serde_json::from_value(json["frontier"].clone())
                    .map_err(|e| FrameError::Deserialize(e.to_string()))?;
            Ok(CMsg::KnownCheckpoint {
                peer_id,
                doc_id,
                checkpoint,
                frontier,
            })
        }
        ControlType::AckSummary => {
            let ack: tacit_core::AckSummary = serde_json::from_slice(value)
                .map_err(|e| FrameError::Deserialize(e.to_string()))?;
            Ok(CMsg::AckSummary(ack))
        }
        ControlType::NeedRanges => {
            let ranges: NeedRanges = serde_json::from_slice(value)
                .map_err(|e| FrameError::Deserialize(e.to_string()))?;
            Ok(CMsg::NeedRanges(ranges))
        }
        ControlType::SyncIntent => {
            let json: serde_json::Value = serde_json::from_slice(value)
                .map_err(|e| FrameError::Deserialize(e.to_string()))?;
            let peer_id_str = json["peer_id"]
                .as_str()
                .ok_or_else(|| FrameError::Deserialize("missing peer_id".into()))?;
            let doc_id_str = json["doc_id"]
                .as_str()
                .ok_or_else(|| FrameError::Deserialize("missing doc_id".into()))?;
            let peer_id = PeerId::new(peer_id_str);
            let doc_id = DocId::new(doc_id_str);
            Ok(CMsg::SyncIntent { peer_id, doc_id })
        }
        ControlType::TransportHints => {
            let hints: TransportHints = serde_json::from_slice(value)
                .map_err(|e| FrameError::Deserialize(e.to_string()))?;
            Ok(CMsg::TransportHints(hints))
        }
        ControlType::RelayHints => {
            let hints: RelayHints = serde_json::from_slice(value)
                .map_err(|e| FrameError::Deserialize(e.to_string()))?;
            Ok(CMsg::RelayHints(hints))
        }
        ControlType::Introduce => {
            let intro: IntroducePeer = serde_json::from_slice(value)
                .map_err(|e| FrameError::Deserialize(e.to_string()))?;
            Ok(CMsg::Introduce(intro))
        }
        ControlType::Revoke => {
            let revoke: RevokePeer = serde_json::from_slice(value)
                .map_err(|e| FrameError::Deserialize(e.to_string()))?;
            Ok(CMsg::Revoke(revoke))
        }
        ControlType::KeyRotate => {
            let rotate: KeyRotateNotice = serde_json::from_slice(value)
                .map_err(|e| FrameError::Deserialize(e.to_string()))?;
            Ok(CMsg::KeyRotate(rotate))
        }
        ControlType::SyncDigest => {
            let d: SyncDigest = serde_json::from_slice(value)
                .map_err(|e| FrameError::Deserialize(e.to_string()))?;
            Ok(CMsg::SyncDigest(d))
        }
        ControlType::DigestHashes => {
            let d: DigestHashes = serde_json::from_slice(value)
                .map_err(|e| FrameError::Deserialize(e.to_string()))?;
            Ok(CMsg::DigestHashes(d))
        }
        ControlType::SignedRevocation => {
            let r: SignedRevocation = serde_json::from_slice(value)
                .map_err(|e| FrameError::Deserialize(e.to_string()))?;
            Ok(CMsg::SignedRevocation(r))
        }
        ControlType::GroupKey => {
            let k: crate::control::GroupKeyUpdate = serde_json::from_slice(value)
                .map_err(|e| FrameError::Deserialize(e.to_string()))?;
            Ok(CMsg::GroupKey(k))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tacit_core::{AckSummary, AnchorCapabilities, Frontier};

    #[test]
    fn encode_decode_control_ack() {
        let ack = AckSummary {
            peer_id: PeerId::new("1"),
            doc_id: DocId::new("d1"),
            ack_checkpoint: None,
            ack_frontier: Frontier::new(),
            updated_at: std::time::SystemTime::now(),
            version_override: None,
        };
        let msg = CMsg::AckSummary(ack);
        let encoded = encode_control(&msg, 42).unwrap();
        let (decoded, sid) = decode_control(&encoded).unwrap();
        assert_eq!(sid, 42);
        assert!(matches!(decoded, CMsg::AckSummary(_)));
    }

    #[test]
    fn encode_decode_control_capabilities() {
        let ann = PeerAnnouncement {
            peer_id: PeerId::new("1"),
            capabilities: AnchorCapabilities {
                can_anchor: true,
                ..Default::default()
            },
            frontier: Frontier::new(),
        };
        let msg = CMsg::Capabilities(ann);
        let encoded = encode_control(&msg, 1).unwrap();
        let (decoded, _) = decode_control(&encoded).unwrap();
        assert!(matches!(decoded, CMsg::Capabilities(_)));
    }

    #[test]
    fn encode_decode_data_frame() {
        let doc_id = DocId::new("doc1");
        let actor_id = PeerId::new("42");
        let encoded = encode_data(
            &doc_id,
            &actor_id,
            99,
            DataFrameKind::Delta,
            b"hello",
            tacit_core::BatchFlag::Single,
            [0u8; 8],
        )
        .unwrap();
        let decoded = decode_data(&encoded).unwrap();
        assert_eq!(decoded.seq, 99);
        assert_eq!(decoded.payload.as_ref(), b"hello");
        assert_eq!(decoded.batch_flag(), tacit_core::BatchFlag::Single);
    }

    #[test]
    fn encode_decode_discovery() {
        let caps = AnchorCapabilities {
            can_anchor: true,
            can_relay: true,
            persistent: false,
        };
        let encoded = encode_discovery("group1", "device1", caps);
        let decoded = decode_discovery(&encoded).unwrap();
        assert_eq!(decoded.capabilities(), caps);
    }

    #[test]
    fn encode_decode_transport_hints() {
        let hints = TransportHints {
            peer_id: PeerId::new("1"),
            preferred_path: "lan".to_string(),
            mtu: Some(1200),
        };
        let msg = CMsg::TransportHints(hints);
        let encoded = encode_control(&msg, 7).unwrap();
        let (decoded, sid) = decode_control(&encoded).unwrap();
        assert_eq!(sid, 7);
        match decoded {
            CMsg::TransportHints(h) => {
                assert_eq!(h.preferred_path, "lan");
                assert_eq!(h.mtu, Some(1200));
            }
            _ => panic!("期望 TransportHints"),
        }
    }

    #[test]
    fn encode_decode_relay_hints() {
        let hints = RelayHints {
            peer_id: PeerId::new("1"),
            relay_addr: "relay.example.com:443".to_string(),
            requires_auth: true,
        };
        let msg = CMsg::RelayHints(hints);
        let encoded = encode_control(&msg, 3).unwrap();
        let (decoded, _) = decode_control(&encoded).unwrap();
        match decoded {
            CMsg::RelayHints(h) => {
                assert_eq!(h.relay_addr, "relay.example.com:443");
                assert!(h.requires_auth);
            }
            _ => panic!("期望 RelayHints"),
        }
    }

    #[test]
    fn encode_decode_introduce() {
        let intro = IntroducePeer {
            introducer: PeerId::new("1"),
            introduced_peer: PeerId::new("2"),
            introduced_pubkey_hex: "abcdef0123456789".to_string(),
            endpoint: Some("192.168.1.10:8080".to_string()),
        };
        let msg = CMsg::Introduce(intro);
        let encoded = encode_control(&msg, 5).unwrap();
        let (decoded, _) = decode_control(&encoded).unwrap();
        match decoded {
            CMsg::Introduce(i) => {
                assert_eq!(i.introduced_peer, PeerId::new("2"));
                assert_eq!(i.introduced_pubkey_hex, "abcdef0123456789");
                assert_eq!(i.endpoint, Some("192.168.1.10:8080".to_string()));
            }
            _ => panic!("期望 Introduce"),
        }
    }

    #[test]
    fn encode_decode_revoke() {
        let revoke = RevokePeer {
            revoker: PeerId::new("1"),
            revoked_peer: PeerId::new("2"),
            reason: "compromised".to_string(),
        };
        let msg = CMsg::Revoke(revoke);
        let encoded = encode_control(&msg, 9).unwrap();
        let (decoded, _) = decode_control(&encoded).unwrap();
        match decoded {
            CMsg::Revoke(r) => {
                assert_eq!(r.revoked_peer, PeerId::new("2"));
                assert_eq!(r.reason, "compromised");
            }
            _ => panic!("期望 Revoke"),
        }
    }

    #[test]
    fn encode_decode_key_rotate() {
        let rotate = KeyRotateNotice {
            peer_id: PeerId::new("1"),
            new_pubkey_hex: "deadbeef".to_string(),
            rotation_seq: 42,
            signature: vec![0u8; 64],
        };
        let msg = CMsg::KeyRotate(rotate);
        let encoded = encode_control(&msg, 11).unwrap();
        let (decoded, _) = decode_control(&encoded).unwrap();
        match decoded {
            CMsg::KeyRotate(k) => {
                assert_eq!(k.new_pubkey_hex, "deadbeef");
                assert_eq!(k.rotation_seq, 42);
            }
            _ => panic!("期望 KeyRotate"),
        }
    }

    fn big_vv(n: usize) -> Frontier {
        Frontier::from_iter((0..n).map(|i| {
            (
                PeerId::new((u64::MAX - i as u64).to_string()),
                1_000_000 + i as u64,
            )
        }))
    }

    #[test]
    fn sync_digest_roundtrip_and_split_fits_control_frame() {
        use crate::control::{BlockVersion, SyncDigest};
        // 5000 blocks with 4 writers each: far more than one control frame.
        let blocks: Vec<BlockVersion> = (0..5000)
            .map(|i| BlockVersion {
                block_id: format!("block-{i:06}-with-a-longish-uuid-like-suffix"),
                vv: big_vv(4),
            })
            .collect();
        let parts = SyncDigest::split(DocId::new("doc"), big_vv(8), blocks.clone(), true);
        assert!(parts.len() > 1);
        let mut seen = Vec::new();
        for p in &parts {
            assert_eq!(p.meta_vv, big_vv(8));
            assert!(p.reply);
            let enc = encode_control(&CMsg::SyncDigest(p.clone()), 0).expect("part fits a frame");
            let (dec, _) = decode_control(&enc).unwrap();
            match dec {
                CMsg::SyncDigest(d) => seen.extend(d.blocks),
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!(seen, blocks, "parts are disjoint and complete, in order");
        // Empty doc still produces one part.
        let one = SyncDigest::split(DocId::new("e"), Frontier::new(), vec![], false);
        assert_eq!(one.len(), 1);
        assert!(one[0].blocks.is_empty());
    }

    #[test]
    fn digest_hashes_roundtrip_and_split() {
        use crate::control::{DigestHashes, DocHash};
        let docs: Vec<DocHash> = (0..4000)
            .map(|i| DocHash {
                doc_id: DocId::new(format!("doc-{i}-0123456789abcdef")),
                hash: u64::MAX - i,
            })
            .collect();
        let parts = DigestHashes::split(docs.clone());
        assert!(parts.len() > 1);
        let mut seen = Vec::new();
        for p in parts {
            let enc = encode_control(&CMsg::DigestHashes(p), 0).unwrap();
            match decode_control(&enc).unwrap().0 {
                CMsg::DigestHashes(d) => seen.extend(d.docs),
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!(seen, docs);
        assert!(DigestHashes::split(vec![]).is_empty());
    }

    #[test]
    fn signed_revocation_roundtrip_and_message_binding() {
        use crate::control::SignedRevocation;
        let r = SignedRevocation {
            signer: PeerId::new("1"),
            signer_pubkey_hex: "aa".into(),
            target: PeerId::new("2"),
            target_pubkey_hex: "bb".into(),
            lamport: 7,
            reason: "lost".into(),
            signature: vec![9; 64],
        };
        let enc = encode_control(&CMsg::SignedRevocation(r.clone()), 0).unwrap();
        assert_eq!(
            decode_control(&enc).unwrap().0,
            CMsg::SignedRevocation(r.clone())
        );
        // Every field is bound into the signed message (length-prefixed, so no
        // ambiguity between adjacent fields).
        let mut other = r.clone();
        other.signer = PeerId::new("12");
        other.target = PeerId::new("");
        assert_ne!(r.message(), other.message());
        let mut t = r.clone();
        t.lamport = 8;
        assert_ne!(r.message(), t.message());
    }
}
