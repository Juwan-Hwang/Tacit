//! Revocation sync: verify, store, apply and gossip [`SignedRevocation`]s.
//!
//! The decision which records take effect lives in [`crate::revocation`]; this
//! module checks records against what this device knows (signer key, target key),
//! persists them, turns the effective set into trust-state changes and forwards new
//! records to the other online trusted peers (multi-hop).

use std::collections::{HashMap, HashSet};

use tacit_core::{CoreError, CoreResult, PeerId, Priority, TrustState};
use tacit_crypto::identity::DeviceIdentity;
use tacit_transport::{ControlMsg, SignedRevocation};
use tracing::{info, warn};

use super::{DefaultSyncEngine, SyncAction};
use crate::revocation::{effective_edges, RevocationEdge};

/// Upper bound on stored records (one per signer/target pair, so this is far
/// beyond any realistic device group).
pub const MAX_REVOCATIONS: u64 = 4096;
/// Largest accepted Lamport timestamp (2^48): far beyond any honest clock, and keeps
/// the stored clock clear of SQLite's 64-bit integer limit however it is merged.
pub const MAX_LAMPORT: u64 = 1 << 48;
/// Upper bound on the free-form reason.
pub const MAX_REASON_BYTES: usize = 256;

fn parse_pubkey(hex_str: &str) -> CoreResult<[u8; 32]> {
    let v = hex::decode(hex_str)
        .map_err(|e| CoreError::Crypto(format!("invalid public key hex: {e}")))?;
    v.as_slice()
        .try_into()
        .map_err(|_| CoreError::Crypto("public key must be 32 bytes".into()))
}

impl DefaultSyncEngine {
    /// Register this device's Ed25519 public key (needed to verify our own records
    /// when peers gossip them back).
    pub fn set_local_pubkey(&self, pubkey: &[u8; 32]) {
        *self.local_pubkey_hex.lock() = Some(hex::encode(pubkey));
    }

    /// Revoke `target` on behalf of the user: sign a [`SignedRevocation`] with this
    /// device's key, apply it locally and gossip it to every online trusted peer
    /// (who forward it further). Returns the record.
    pub fn revoke_device_signed(
        &self,
        identity: &DeviceIdentity,
        target: &PeerId,
        reason: &str,
    ) -> CoreResult<SignedRevocation> {
        if identity.peer_id() != *self.peer_id() {
            return Err(CoreError::Config(
                "identity does not belong to this engine".into(),
            ));
        }
        if target == self.peer_id() {
            return Err(CoreError::Config("cannot revoke this device".into()));
        }
        self.set_local_pubkey(&identity.public_key());
        let target_pubkey_hex = {
            let conn = self.doc_store.store().conn();
            tacit_store::dao::get_peer(&conn, target)?
                .map(|r| r.device_pubkey)
                .filter(|k| !k.is_empty())
                .ok_or_else(|| CoreError::PeerNotFound(target.to_string()))?
        };
        let mut reason = reason.to_string();
        while reason.len() > MAX_REASON_BYTES {
            reason.pop();
        }
        let signer = self.peer_id().clone();
        let signer_pubkey_hex = hex::encode(identity.public_key());
        let lamport = {
            let conn = self.doc_store.store().conn();
            tacit_store::dao::lamport_tick(&conn)?
        };
        let msg = SignedRevocation::signing_bytes(
            &signer,
            &signer_pubkey_hex,
            target,
            &target_pubkey_hex,
            lamport,
            &reason,
        );
        let rec = SignedRevocation {
            signer,
            signer_pubkey_hex,
            target: target.clone(),
            target_pubkey_hex,
            lamport,
            reason,
            signature: tacit_crypto::sign(identity, &msg).to_vec(),
        };
        self.ingest_revocation(&rec, None)?;
        // Forward exclusion: the revoked device still knows the current group key
        // (and the relay admission secret derived from it); move the group on.
        self.rotate_group_key()?;
        Ok(rec)
    }

    /// Process a revocation record received from `from` (`None` = created locally).
    ///
    /// The record is accepted only if its signer is this device or a peer this device
    /// trusts or used to trust (Trusted or Revoked) **with the same public key**, the
    /// signature verifies, and the target key matches what this device knows about
    /// the target (if anything). Accepted records are stored (newest per
    /// signer/target), the effective set is recomputed and applied, and a new record
    /// is forwarded to every other online trusted peer.
    ///
    /// Returns `true` if the record was new. Invalid records return an error (the
    /// session layer logs and drops them).
    pub fn ingest_revocation(
        &self,
        rec: &SignedRevocation,
        from: Option<&PeerId>,
    ) -> CoreResult<bool> {
        if rec.reason.len() > MAX_REASON_BYTES {
            return Err(CoreError::Sync("revocation reason too long".into()));
        }
        if rec.signature.len() != 64 {
            return Err(CoreError::Crypto(
                "revocation signature must be 64 bytes".into(),
            ));
        }
        if rec.lamport == 0 || rec.lamport > MAX_LAMPORT {
            return Err(CoreError::Sync(
                "revocation Lamport timestamp out of range".into(),
            ));
        }
        if rec.signer == rec.target {
            return Err(CoreError::Sync(
                "self-revocation records are not accepted".into(),
            ));
        }
        let signer_key = parse_pubkey(&rec.signer_pubkey_hex)?;
        parse_pubkey(&rec.target_pubkey_hex)?;
        let me = self.peer_id().clone();
        let local_pk = self.local_pubkey_hex.lock().clone();
        let json = serde_json::to_string(rec)
            .map_err(|e| CoreError::Internal(format!("serialize revocation: {e}")))?;

        let is_new = {
            let conn = self.doc_store.store().conn();
            // Signer: this device, or a peer we know with exactly this key.
            if rec.signer == me {
                match &local_pk {
                    Some(pk) if pk.eq_ignore_ascii_case(&rec.signer_pubkey_hex) => {}
                    _ => {
                        return Err(CoreError::Crypto(
                            "revocation claims to be ours but the key does not match".into(),
                        ))
                    }
                }
            } else {
                let known = tacit_store::dao::get_peer(&conn, &rec.signer)?;
                match known {
                    Some(p)
                        if p.trust_state != TrustState::Pending
                            && p.device_pubkey.eq_ignore_ascii_case(&rec.signer_pubkey_hex) => {}
                    _ => {
                        return Err(CoreError::PeerNotFound(format!(
                            "revocation signer {} is not a known device with that key",
                            rec.signer
                        )))
                    }
                }
            }
            tacit_crypto::verify(&rec.message(), &rec.signature, &signer_key)?;
            // Lamport merge: anything this device does from now on is ordered after
            // this record (in particular a later re-pairing of its target).
            tacit_store::dao::lamport_observe(&conn, rec.lamport)?;
            // Target: if we know it, the key must match (a record for another key
            // under the same id is bogus).
            if rec.target == me {
                if let Some(pk) = &local_pk {
                    if !pk.eq_ignore_ascii_case(&rec.target_pubkey_hex) {
                        return Err(CoreError::Crypto("revocation target key mismatch".into()));
                    }
                }
            } else if let Some(t) = tacit_store::dao::get_peer(&conn, &rec.target)? {
                if !t.device_pubkey.is_empty()
                    && !t.device_pubkey.eq_ignore_ascii_case(&rec.target_pubkey_hex)
                {
                    return Err(CoreError::Crypto("revocation target key mismatch".into()));
                }
            }
            match tacit_store::dao::get_revocation_lamport(&conn, &rec.signer, &rec.target)? {
                Some(at) if at >= rec.lamport => false,
                Some(_) => {
                    tacit_store::dao::upsert_revocation(
                        &conn,
                        &rec.signer,
                        &rec.target,
                        rec.lamport,
                        &json,
                    )?;
                    true
                }
                None => {
                    if tacit_store::dao::count_revocations(&conn)? >= MAX_REVOCATIONS {
                        return Err(CoreError::Sync("too many revocation records".into()));
                    }
                    tacit_store::dao::upsert_revocation(
                        &conn,
                        &rec.signer,
                        &rec.target,
                        rec.lamport,
                        &json,
                    )?;
                    true
                }
            }
        };
        if !is_new {
            return Ok(false);
        }
        info!(
            signer = %rec.signer, target = %rec.target, from = ?from,
            "accepted signed revocation"
        );
        self.apply_revocations()?;
        // Gossip: everyone online except where it came from, its signer and its target.
        for peer in self.online_peers() {
            if Some(&peer) == from || peer == rec.signer || peer == rec.target {
                continue;
            }
            self.push_action(SyncAction::SendControl {
                peer_id: peer,
                msg: ControlMsg::SignedRevocation(rec.clone()),
                priority: Priority::Medium,
            });
        }
        Ok(true)
    }

    /// All stored revocation records.
    pub fn revocations(&self) -> CoreResult<Vec<SignedRevocation>> {
        let rows = {
            let conn = self.doc_store.store().conn();
            tacit_store::dao::list_revocations(&conn)?
        };
        Ok(rows
            .iter()
            .filter_map(|j| serde_json::from_str(j).ok())
            .collect())
    }

    /// Send every stored record to `peer` (on (re)connection), so a device that was
    /// offline when a revocation happened still learns about it. Records targeting
    /// `peer` itself are not sent.
    pub fn announce_revocations(&self, peer: &PeerId) -> CoreResult<()> {
        for rec in self.revocations()? {
            if rec.target == *peer {
                continue;
            }
            self.push_action(SyncAction::SendControl {
                peer_id: peer.clone(),
                msg: ControlMsg::SignedRevocation(rec),
                priority: Priority::Medium,
            });
        }
        Ok(())
    }

    /// Recompute the effective revocation set and bring trust states in line:
    /// effectively revoked peers are revoked (disconnected, rejected at auth); peers
    /// revoked only by records that are no longer effective are trusted again.
    fn apply_revocations(&self) -> CoreResult<()> {
        let records = self.revocations()?;
        let me = self.peer_id().clone();
        let (floors, peers) = {
            let conn = self.doc_store.store().conn();
            let mut floors = HashMap::new();
            for r in &records {
                if !floors.contains_key(&r.target) {
                    floors.insert(
                        r.target.clone(),
                        tacit_store::dao::get_trust_start(&conn, &r.target)?,
                    );
                }
            }
            (floors, tacit_store::dao::list_peers(&conn)?)
        };
        let edges: Vec<RevocationEdge> = records
            .iter()
            .map(|r| RevocationEdge {
                signer: r.signer.clone(),
                target: r.target.clone(),
                lamport: r.lamport,
            })
            .collect();
        let eff = effective_edges(&edges, |p| floors.get(p).copied().unwrap_or(0), &me);
        let revoked: HashSet<&PeerId> = edges
            .iter()
            .zip(&eff)
            .filter(|(_, ok)| **ok)
            .map(|(e, _)| &e.target)
            .collect();
        let targeted: HashSet<&PeerId> = edges.iter().map(|e| &e.target).collect();
        for p in peers {
            if p.peer_id == me {
                continue;
            }
            match p.trust_state {
                TrustState::Trusted if revoked.contains(&p.peer_id) => {
                    info!(peer = %p.peer_id, "revoking device (signed revocation)");
                    self.handle_revoke(&p.peer_id, "signed revocation")?;
                }
                TrustState::Revoked
                    if targeted.contains(&p.peer_id) && !revoked.contains(&p.peer_id) =>
                {
                    // Revoked only by records that turned out to be void (their signer
                    // had been revoked earlier): converge with the rest of the group.
                    warn!(peer = %p.peer_id, "revocation no longer effective, trusting device again");
                    self.restore_trust(&p.peer_id)?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn restore_trust(&self, peer_id: &PeerId) -> CoreResult<()> {
        {
            let conn = self.doc_store.store().conn();
            tacit_store::dao::set_trust_state(&conn, peer_id, TrustState::Trusted)?;
        }
        self.untrusted_cache.lock().remove(peer_id);
        self.peer_states
            .lock()
            .entry(peer_id.clone())
            .or_insert_with(|| super::PeerSyncState {
                known_frontier: Default::default(),
                last_seen: std::time::SystemTime::now(),
                online: false,
                block_frontiers: Default::default(),
                meta_frontiers: Default::default(),
            });
        self.push_action(SyncAction::EmitEvent(
            tacit_core::CoreEvent::PeerTrustRestored {
                peer_id: peer_id.clone(),
            },
        ));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tacit_store::Store;

    use super::*;
    use crate::{DocStore, EngineConfig};

    struct Dev {
        id: DeviceIdentity,
        engine: DefaultSyncEngine,
    }

    impl Dev {
        fn new() -> Self {
            let id = DeviceIdentity::generate().unwrap();
            let ds = Arc::new(DocStore::new(
                id.peer_id(),
                Store::open_memory().unwrap(),
                8,
            ));
            let engine = DefaultSyncEngine::new(
                ds,
                EngineConfig {
                    peer_id: id.peer_id(),
                    ..Default::default()
                },
            );
            engine.set_local_pubkey(&id.public_key());
            Self { id, engine }
        }
        fn pid(&self) -> PeerId {
            self.id.peer_id()
        }
        fn hex(&self) -> String {
            hex::encode(self.id.public_key())
        }
        fn trust(&self, other: &Dev) {
            self.engine
                .upgrade_peer_trust(&other.pid(), &other.hex())
                .unwrap();
        }
        fn online(&self, other: &Dev) {
            assert!(self.engine.mark_peer_online(&other.pid()));
        }
        fn trusts(&self, other: &Dev) -> bool {
            self.engine.is_peer_trusted(&other.pid())
                && self
                    .engine
                    .authorize_device_key(&other.id.public_key())
                    .is_some()
        }
        fn state(&self, other: &Dev) -> TrustState {
            let conn = self.engine.doc_store.store().conn();
            tacit_store::dao::get_peer(&conn, &other.pid())
                .unwrap()
                .unwrap()
                .trust_state
        }
        fn drain(&self) -> Vec<SyncAction> {
            self.engine.drain_actions()
        }
    }

    /// Every device trusts every other one.
    fn group(n: usize) -> Vec<Dev> {
        let devs: Vec<Dev> = (0..n).map(|_| Dev::new()).collect();
        for a in &devs {
            for b in &devs {
                if a.pid() != b.pid() {
                    a.trust(b);
                }
            }
        }
        devs
    }

    fn sign(signer: &Dev, target: &Dev, at: u64, reason: &str) -> SignedRevocation {
        let msg = SignedRevocation::signing_bytes(
            &signer.pid(),
            &signer.hex(),
            &target.pid(),
            &target.hex(),
            at,
            reason,
        );
        SignedRevocation {
            signer: signer.pid(),
            signer_pubkey_hex: signer.hex(),
            target: target.pid(),
            target_pubkey_hex: target.hex(),
            lamport: at,
            reason: reason.into(),
            signature: tacit_crypto::sign(&signer.id, &msg).to_vec(),
        }
    }

    /// Issue times after every trust start in the test.
    fn t(k: u64) -> u64 {
        static BASE: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
        *BASE.get_or_init(|| 1_000_000) + k
    }

    fn sent_revocations(actions: &[SyncAction]) -> Vec<(PeerId, PeerId)> {
        actions
            .iter()
            .filter_map(|a| match a {
                SyncAction::SendControl {
                    peer_id,
                    msg: ControlMsg::SignedRevocation(r),
                    ..
                } => Some((peer_id.clone(), r.target.clone())),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn local_revoke_applies_and_gossips_to_online_peers() {
        let g = group(4);
        let (a, b, c, x) = (&g[0], &g[1], &g[2], &g[3]);
        a.online(b);
        a.online(x);
        let rec = a
            .engine
            .revoke_device_signed(&a.id, &x.pid(), "lost phone")
            .unwrap();
        assert_eq!(rec.signer, a.pid());
        assert!(!a.trusts(x));
        assert_eq!(a.state(x), TrustState::Revoked);
        assert!(a.trusts(b) && a.trusts(c));
        let acts = a.drain();
        // Sent to the online peer b only: not to x (the target), not to c (offline).
        assert_eq!(sent_revocations(&acts), vec![(b.pid(), x.pid())]);
        assert!(acts.iter().any(|a| matches!(
            a,
            SyncAction::EmitEvent(tacit_core::CoreEvent::PeerRevoked { peer_id }) if *peer_id == x.pid()
        )));
        assert_eq!(a.engine.revocations().unwrap(), vec![rec]);
    }

    fn sent_group_keys(actions: &[SyncAction]) -> Vec<(PeerId, tacit_transport::GroupKeyUpdate)> {
        actions
            .iter()
            .filter_map(|a| match a {
                SyncAction::SendControl {
                    peer_id,
                    msg: ControlMsg::GroupKey(k),
                    ..
                } => Some((peer_id.clone(), k.clone())),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn local_revoke_rotates_group_key_to_remaining_peers_only() {
        let g = group(4);
        let (a, b, c, x) = (&g[0], &g[1], &g[2], &g[3]);
        a.online(b);
        a.online(x);
        a.engine.revoke_device_signed(&a.id, &x.pid(), "").unwrap();
        let acts = a.drain();
        let keys = sent_group_keys(&acts);
        assert_eq!(keys.len(), 1, "{acts:?}");
        assert_eq!(keys[0].0, b.pid(), "never to the revoked device");
        assert_eq!(keys[0].1.epoch, 1);
        let ga = a.engine.group_key().unwrap().unwrap();
        assert_eq!(hex::encode(&*ga.key), keys[0].1.key_hex);
        assert!(acts.iter().any(|e| matches!(
            e,
            SyncAction::EmitEvent(tacit_core::CoreEvent::GroupKeyRotated { epoch: 1 })
        )));

        // b accepts it from a, forwards it to its other online peer c, not back to a.
        b.online(a);
        b.online(c);
        assert!(b.engine.ingest_group_key(&keys[0].1, &a.pid()).unwrap());
        let fwd = sent_group_keys(&b.drain());
        assert_eq!(
            fwd.iter().map(|(p, _)| p.clone()).collect::<Vec<_>>(),
            vec![c.pid()]
        );
        assert_eq!(
            b.engine.group_key().unwrap().unwrap().admission_secrets()[0],
            ga.admission_secrets()[0]
        );
        // Duplicate: no change, nothing sent.
        assert!(!b.engine.ingest_group_key(&keys[0].1, &a.pid()).unwrap());
        assert!(sent_group_keys(&b.drain()).is_empty());
        // The key carries x in its exclusion list...
        assert_eq!(keys[0].1.excluded, vec![x.pid()]);
        // ...so c, which has not seen the revocation yet and still trusts x, takes the
        // key but never hands it to x, and refuses keys coming from x.
        c.online(b);
        c.online(x);
        assert!(c.trusts(x));
        assert!(c.engine.ingest_group_key(&keys[0].1, &b.pid()).unwrap());
        let fwd = sent_group_keys(&c.drain());
        assert!(fwd.iter().all(|(p, _)| *p != x.pid()), "{fwd:?}");
        c.engine.announce_group_key(&x.pid()).unwrap();
        assert!(sent_group_keys(&c.drain()).is_empty());
        assert!(c.engine.ingest_group_key(&keys[0].1, &x.pid()).is_err());
    }

    #[test]
    fn concurrent_rotations_converge_on_the_higher_key() {
        let g = group(3);
        let (a, b, _c) = (&g[0], &g[1], &g[2]);
        a.engine.rotate_group_key().unwrap();
        b.engine.rotate_group_key().unwrap();
        a.online(b);
        b.online(a);
        a.drain();
        b.drain();
        let ka = a.engine.group_key().unwrap().unwrap();
        let kb = b.engine.group_key().unwrap().unwrap();
        assert_eq!((ka.epoch, kb.epoch), (1, 1));
        let ua = tacit_transport::GroupKeyUpdate {
            epoch: 1,
            key_hex: hex::encode(&*ka.key),
            excluded: vec![],
        };
        let ub = tacit_transport::GroupKeyUpdate {
            epoch: 1,
            key_hex: hex::encode(&*kb.key),
            excluded: vec![],
        };
        let a_took = a.engine.ingest_group_key(&ub, &b.pid()).unwrap();
        let b_took = b.engine.ingest_group_key(&ua, &a.pid()).unwrap();
        assert!(a_took ^ b_took, "exactly one side adopts the other's key");
        // The side that kept its key answered the other with it.
        let a_now = a.engine.group_key().unwrap().unwrap();
        let b_now = b.engine.group_key().unwrap().unwrap();
        assert_eq!(*a_now.key, *b_now.key);
        let replies = if a_took {
            sent_group_keys(&b.drain())
        } else {
            sent_group_keys(&a.drain())
        };
        assert_eq!(replies.len(), 1);
    }

    #[test]
    fn malformed_group_key_rejected() {
        let g = group(2);
        let (a, b) = (&g[0], &g[1]);
        for u in [
            tacit_transport::GroupKeyUpdate {
                epoch: 0,
                key_hex: hex::encode([1u8; 32]),
                excluded: vec![],
            },
            tacit_transport::GroupKeyUpdate {
                epoch: 1,
                key_hex: hex::encode([1u8; 16]),
                excluded: vec![],
            },
            tacit_transport::GroupKeyUpdate {
                epoch: 1,
                key_hex: "zz".into(),
                excluded: vec![],
            },
        ] {
            assert!(b.engine.ingest_group_key(&u, &a.pid()).is_err());
        }
        assert!(b.engine.group_key().unwrap().is_none());
    }

    #[test]
    fn received_revocation_is_applied_forwarded_and_deduplicated() {
        let g = group(4);
        let (a, b, c, x) = (&g[0], &g[1], &g[2], &g[3]);
        b.online(a);
        b.online(c);
        b.online(x);
        let rec = sign(a, x, t(1), "stolen");
        assert!(b.engine.ingest_revocation(&rec, Some(&a.pid())).unwrap());
        assert!(!b.trusts(x));
        // Forwarded to c only (not back to the sender, not to the target).
        assert_eq!(sent_revocations(&b.drain()), vec![(c.pid(), x.pid())]);
        // The same record again (gossip loop / re-announcement) is a no-op.
        assert!(!b.engine.ingest_revocation(&rec, Some(&c.pid())).unwrap());
        assert!(sent_revocations(&b.drain()).is_empty());
        // An older record for the same pair is ignored too.
        let older = sign(a, x, t(0), "stolen");
        assert!(!b.engine.ingest_revocation(&older, Some(&c.pid())).unwrap());
    }

    #[test]
    fn invalid_records_are_rejected() {
        let g = group(3);
        let (a, b, x) = (&g[0], &g[1], &g[2]);
        let stranger = Dev::new();
        // Tampered after signing.
        let mut r = sign(a, x, t(1), "r");
        r.reason = "other".into();
        assert!(b.engine.ingest_revocation(&r, Some(&a.pid())).is_err());
        // Unknown signer.
        let r = sign(&stranger, x, t(1), "r");
        assert!(b.engine.ingest_revocation(&r, Some(&a.pid())).is_err());
        // Signer id with a different key (key substitution).
        let mut r = sign(&stranger, x, t(1), "r");
        r.signer = a.pid();
        let msg = r.message();
        r.signature = tacit_crypto::sign(&stranger.id, &msg).to_vec();
        assert!(b.engine.ingest_revocation(&r, Some(&a.pid())).is_err());
        // Target key does not match the device b knows under that id.
        let mut r = sign(a, x, t(1), "r");
        r.target_pubkey_hex = stranger.hex();
        let msg = r.message();
        r.signature = tacit_crypto::sign(&a.id, &msg).to_vec();
        assert!(b.engine.ingest_revocation(&r, Some(&a.pid())).is_err());
        // A record claiming to be b's own but signed by another key.
        let mut r = sign(&stranger, x, t(1), "r");
        r.signer = b.pid();
        r.signer_pubkey_hex = stranger.hex();
        let msg = r.message();
        r.signature = tacit_crypto::sign(&stranger.id, &msg).to_vec();
        assert!(b.engine.ingest_revocation(&r, Some(&a.pid())).is_err());
        // Oversized reason, bad signature length.
        let r = sign(a, x, t(1), &"x".repeat(MAX_REASON_BYTES + 1));
        assert!(b.engine.ingest_revocation(&r, Some(&a.pid())).is_err());
        let mut r = sign(a, x, t(1), "r");
        r.signature.pop();
        assert!(b.engine.ingest_revocation(&r, Some(&a.pid())).is_err());
        // Nothing was stored or applied.
        assert!(b.engine.revocations().unwrap().is_empty());
        assert!(b.trusts(x) && b.trusts(a));
    }

    #[test]
    fn mutual_revocation_revokes_both_in_either_order() {
        for a_first in [true, false] {
            let g = group(3);
            let (a, b, c) = (&g[0], &g[1], &g[2]);
            let ab = sign(a, b, t(5), "a revokes b");
            let ba = sign(b, a, t(9), "b revokes a");
            let (first, second) = if a_first { (&ab, &ba) } else { (&ba, &ab) };
            c.engine.ingest_revocation(first, None).unwrap();
            c.engine.ingest_revocation(second, None).unwrap();
            assert!(!c.trusts(a) && !c.trusts(b), "a_first={a_first}");
        }
    }

    #[test]
    fn revoked_device_cannot_revoke_others() {
        let g = group(4);
        let (a, b, c, x) = (&g[0], &g[1], &g[2], &g[3]);
        c.engine
            .ingest_revocation(&sign(a, b, t(5), ""), None)
            .unwrap();
        // b (revoked at t5) later tries to revoke x: stored but void.
        c.engine
            .ingest_revocation(&sign(b, x, t(10), ""), None)
            .unwrap();
        assert!(!c.trusts(b));
        assert!(c.trusts(x));
    }

    #[test]
    fn late_earlier_revocation_restores_devices_revoked_by_a_void_record() {
        // c first hears b's revocation of x, then that a had revoked b before that:
        // b's record is void, x is trusted again (same outcome as the other order).
        let g = group(4);
        let (a, b, c, x) = (&g[0], &g[1], &g[2], &g[3]);
        c.engine
            .ingest_revocation(&sign(b, x, t(10), ""), None)
            .unwrap();
        assert!(!c.trusts(x));
        c.drain();
        c.engine
            .ingest_revocation(&sign(a, b, t(5), ""), None)
            .unwrap();
        assert!(!c.trusts(b));
        assert!(c.trusts(x));
        assert_eq!(c.state(x), TrustState::Trusted);
        assert!(c.drain().iter().any(|a| matches!(
            a,
            SyncAction::EmitEvent(tacit_core::CoreEvent::PeerTrustRestored { peer_id }) if *peer_id == x.pid()
        )));
    }

    #[test]
    fn re_pairing_voids_older_revocations_but_not_newer_ones() {
        let g = group(3);
        let (a, b, x) = (&g[0], &g[1], &g[2]);
        let old = sign(a, x, t(1), "");
        b.engine.ingest_revocation(&old, None).unwrap();
        assert!(!b.trusts(x));
        // The user re-pairs x on b later. upgrade_peer_trust moves the floor to
        // "now"; the record times in this test are in the future, so pin the floor
        // to a point between the old and the new record.
        b.trust(x);
        {
            let conn = b.engine.doc_store.store().conn();
            tacit_store::dao::set_trust_start(&conn, &x.pid(), t(2)).unwrap();
        }
        assert!(b.trusts(x));
        // The old record gossiped again changes nothing.
        assert!(!b.engine.ingest_revocation(&old, None).unwrap());
        assert!(b.trusts(x));
        // A record issued after the re-pairing applies.
        b.engine
            .ingest_revocation(&sign(a, x, t(3), ""), None)
            .unwrap();
        assert!(!b.trusts(x));
    }

    #[test]
    fn re_pairing_after_seeing_a_record_restores_trust_without_any_clock() {
        // The signer's counter is far ahead (in the old wall-clock design this was a
        // signer whose clock ran fast, which kept the re-paired device revoked until
        // the local clock caught up). Causal order makes the re-pairing win at once.
        let g = group(3);
        let (a, b, x) = (&g[0], &g[1], &g[2]);
        let rec = sign(a, x, 900_000_000, "");
        assert!(b.engine.ingest_revocation(&rec, None).unwrap());
        assert!(!b.trusts(x));
        b.trust(x); // real re-pairing path: floor = Lamport tick after the merge
        let floor = {
            let conn = b.engine.doc_store.store().conn();
            tacit_store::dao::get_trust_start(&conn, &x.pid()).unwrap()
        };
        assert!(
            floor > rec.lamport,
            "floor {floor} must follow the seen record"
        );
        assert!(b.trusts(x));
        // Re-gossip of the old record changes nothing.
        assert!(!b.engine.ingest_revocation(&rec, None).unwrap());
        assert!(b.trusts(x));
        // A record a issues afterwards (its clock merged ours via gossip) applies.
        let later = sign(a, x, floor + 1, "");
        assert!(b.engine.ingest_revocation(&later, None).unwrap());
        assert!(!b.trusts(x));
    }

    #[test]
    fn locally_issued_record_follows_everything_seen() {
        let g = group(3);
        let (a, b, x) = (&g[0], &g[1], &g[2]);
        // b has seen a high timestamp from a; its own next record must be ordered after it.
        b.engine
            .ingest_revocation(&sign(a, x, 5_000, ""), None)
            .unwrap();
        let own = b.engine.revoke_device_signed(&b.id, &a.pid(), "").unwrap();
        assert!(own.lamport > 5_000);
    }

    #[test]
    fn out_of_range_lamport_rejected() {
        let g = group(3);
        let (a, b, x) = (&g[0], &g[1], &g[2]);
        assert!(b
            .engine
            .ingest_revocation(&sign(a, x, 0, ""), None)
            .is_err());
        assert!(b
            .engine
            .ingest_revocation(&sign(a, x, MAX_LAMPORT + 1, ""), None)
            .is_err());
        assert!(b.trusts(x));
    }

    #[test]
    fn upgrade_sets_trust_start_only_when_trust_is_new() {
        let g = group(2);
        let (a, x) = (&g[0], &g[1]);
        let start = {
            let conn = a.engine.doc_store.store().conn();
            tacit_store::dao::get_trust_start(&conn, &x.pid()).unwrap()
        };
        assert!(start > 0);
        a.trust(x); // already trusted: floor unchanged
        let again = {
            let conn = a.engine.doc_store.store().conn();
            tacit_store::dao::get_trust_start(&conn, &x.pid()).unwrap()
        };
        assert_eq!(start, again);
    }

    #[test]
    fn record_issued_before_pairing_is_void_on_arrival() {
        let g = group(3);
        let (a, b, x) = (&g[0], &g[1], &g[2]);
        let floor = {
            let conn = b.engine.doc_store.store().conn();
            tacit_store::dao::get_trust_start(&conn, &x.pid()).unwrap()
        };
        let rec = sign(a, x, floor - 1, "from an earlier pairing");
        assert!(b.engine.ingest_revocation(&rec, None).unwrap());
        assert!(b.trusts(x));
    }

    #[test]
    fn announce_sends_everything_except_records_about_the_receiver() {
        let g = group(4);
        let (a, b, c, x) = (&g[0], &g[1], &g[2], &g[3]);
        a.engine.revoke_device_signed(&a.id, &x.pid(), "").unwrap();
        a.engine
            .ingest_revocation(&sign(b, c, t(1), ""), None)
            .unwrap();
        a.drain();
        a.engine.announce_revocations(&b.pid()).unwrap();
        let mut sent = sent_revocations(&a.drain());
        sent.sort();
        let mut want = vec![(b.pid(), x.pid()), (b.pid(), c.pid())];
        want.sort();
        assert_eq!(sent, want);
        a.engine.announce_revocations(&c.pid()).unwrap();
        assert_eq!(sent_revocations(&a.drain()), vec![(c.pid(), x.pid())]);
    }

    #[test]
    fn records_about_this_device_are_kept_but_not_applied_to_itself() {
        let g = group(2);
        let (a, b) = (&g[0], &g[1]);
        assert!(b
            .engine
            .ingest_revocation(&sign(a, b, t(1), ""), Some(&a.pid()))
            .unwrap());
        assert_eq!(b.engine.revocations().unwrap().len(), 1);
        assert!(b.trusts(a));
    }

    #[test]
    fn multi_hop_chain_propagates_to_every_device() {
        // a - b - c - d in a line; all trust x; a revokes x.
        let g = group(5);
        let chain = &g[..4];
        let x = &g[4];
        for w in chain.windows(2) {
            w[0].online(&w[1]);
            w[1].online(&w[0]);
        }
        chain[0]
            .engine
            .revoke_device_signed(&chain[0].id, &x.pid(), "")
            .unwrap();
        // Deliver queued gossip hop by hop until quiescent.
        let mut rounds = 0;
        loop {
            let mut moved = false;
            for (i, d) in chain.iter().enumerate() {
                for act in d.drain() {
                    if let SyncAction::SendControl {
                        peer_id,
                        msg: ControlMsg::SignedRevocation(r),
                        ..
                    } = act
                    {
                        let to = chain.iter().find(|n| n.pid() == peer_id).unwrap();
                        to.engine
                            .ingest_revocation(&r, Some(&chain[i].pid()))
                            .unwrap();
                        moved = true;
                    }
                }
            }
            rounds += 1;
            if !moved || rounds > 10 {
                break;
            }
        }
        assert!(rounds <= 5, "gossip did not settle: {rounds}");
        for d in chain {
            assert!(!d.trusts(x), "{} still trusts x", d.pid());
        }
    }
}
