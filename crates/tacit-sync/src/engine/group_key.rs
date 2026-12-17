//! Group key rotation: forward exclusion of revoked devices.
//!
//! The only secret every device of a group shares is the relay admission secret.
//! A revoked device keeps knowing it, so revocation alone does not keep it off the
//! relay. To exclude it from then on, the device that revokes another generates a
//! fresh 32-byte **group key** at the next epoch and sends it to every device it
//! still trusts, over their authenticated, encrypted links (never to revoked
//! devices). Receivers forward it to their other trusted peers (multi-hop) and
//! re-announce it on every (re)connection, like revocation records, so devices that
//! were offline catch up. Concurrent rotations converge on the highest
//! `(epoch, SHA-256(key))`.
//!
//! The relay admission secret is derived from the key
//! ([`relay_admission_secret`]). The node re-registers with it immediately (falling
//! back to the previous secrets while the relay does not accept it yet) and the
//! host is told via [`CoreEvent::GroupKeyRotated`] so the relay operator installs
//! the new secret and retires the old ones; the relay then evicts connections that
//! registered with a retired secret.
//!
//! Every key carries the set of devices it must never reach (the revoked devices
//! its sender knows of). Messages can overtake each other, so a device may receive
//! the new key before the revocation record; the exclusion list keeps it from
//! forwarding the key to the revoked device in that window.
//!
//! What this cannot do: data a revoked device already synced stays on it. Revocation
//! only stops *future* access.

use std::collections::BTreeSet;

use sha2::{Digest, Sha256};
use tacit_core::{CoreError, CoreEvent, CoreResult, PeerId, Priority, TrustState};
use tacit_transport::{ControlMsg, GroupKeyUpdate};
use tracing::{debug, info};
use zeroize::Zeroizing;

use super::{DefaultSyncEngine, SyncAction};

/// Group key length.
pub const GROUP_KEY_LEN: usize = 32;
/// Upper bound on the exclusion list carried with a key.
pub const MAX_EXCLUDED: usize = 1024;

/// Relay admission secret derived from a group key.
pub fn relay_admission_secret(group_key: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut h = Sha256::new();
    h.update(b"tacit-relay-admission-secret-v1");
    h.update(group_key);
    Zeroizing::new(h.finalize().to_vec())
}

fn rank(epoch: u64, key: &[u8]) -> (u64, [u8; 32]) {
    (epoch, Sha256::digest(key).into())
}

/// Current group key of a device.
#[derive(Clone)]
pub struct GroupKey {
    /// Rotation counter.
    pub epoch: u64,
    /// The key.
    pub key: Zeroizing<Vec<u8>>,
    /// The key it replaced (relay admission fallback).
    pub previous: Option<Zeroizing<Vec<u8>>>,
}

impl std::fmt::Debug for GroupKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupKey")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

impl GroupKey {
    /// Relay admission secrets to try, newest first.
    pub fn admission_secrets(&self) -> Vec<Vec<u8>> {
        let mut v = vec![relay_admission_secret(&self.key).to_vec()];
        if let Some(p) = &self.previous {
            v.push(relay_admission_secret(p).to_vec());
        }
        v
    }
}

impl DefaultSyncEngine {
    /// Current group key (`None` until the first rotation).
    pub fn group_key(&self) -> CoreResult<Option<GroupKey>> {
        let conn = self.doc_store.store().conn();
        Ok(
            tacit_store::dao::get_group_key(&conn)?.map(|(epoch, key, prev)| GroupKey {
                epoch,
                key: Zeroizing::new(key),
                previous: prev.map(Zeroizing::new),
            }),
        )
    }

    /// Devices excluded from the current group key.
    pub fn group_key_excluded(&self) -> CoreResult<BTreeSet<PeerId>> {
        let conn = self.doc_store.store().conn();
        let json = tacit_store::dao::get_group_key_excluded(&conn)?;
        serde_json::from_str(&json)
            .map_err(|e| CoreError::Store(format!("corrupt group key exclusion list: {e}")))
    }

    /// Locally revoked devices.
    fn revoked_peer_ids(&self) -> CoreResult<BTreeSet<PeerId>> {
        let conn = self.doc_store.store().conn();
        Ok(tacit_store::dao::list_peers(&conn)?
            .into_iter()
            .filter(|p| p.trust_state == TrustState::Revoked)
            .map(|p| p.peer_id)
            .collect())
    }

    /// Generate the next group key, store it and send it to every online trusted
    /// peer. Called after this device revokes another. Returns the new epoch.
    pub fn rotate_group_key(&self) -> CoreResult<u64> {
        let key: Zeroizing<[u8; GROUP_KEY_LEN]> = Zeroizing::new(rand::random());
        let excluded = self.revoked_peer_ids()?;
        let json = to_json(&excluded)?;
        let epoch = {
            let conn = self.doc_store.store().conn();
            let epoch = tacit_store::dao::get_group_key(&conn)?
                .map_or(0, |(e, _, _)| e)
                .checked_add(1)
                .ok_or_else(|| CoreError::Internal("group key epoch overflow".into()))?;
            tacit_store::dao::set_group_key(&conn, epoch, &key[..], &json)?;
            epoch
        };
        info!(epoch, excluded = excluded.len(), "rotated group key");
        self.after_group_key_change(epoch, &key[..], &excluded, None);
        Ok(epoch)
    }

    /// Process a group key received from `from` (the session layer only passes
    /// updates from trusted peers). Returns `true` if it replaced ours.
    ///
    /// The sender's exclusion list is merged into ours either way. An older key
    /// is answered with ours so the sender converges.
    pub fn ingest_group_key(&self, update: &GroupKeyUpdate, from: &PeerId) -> CoreResult<bool> {
        debug!(from = %from, epoch = update.epoch, "group key update received");
        if !self.is_peer_trusted(from) {
            return Err(CoreError::Sync("group key from an untrusted peer".into()));
        }
        let key = Zeroizing::new(
            hex::decode(&update.key_hex)
                .map_err(|e| CoreError::Crypto(format!("invalid group key hex: {e}")))?,
        );
        if key.len() != GROUP_KEY_LEN || update.epoch == 0 {
            return Err(CoreError::Crypto("malformed group key update".into()));
        }
        if update.excluded.len() > MAX_EXCLUDED {
            return Err(CoreError::Sync("group key exclusion list too long".into()));
        }
        let mut excluded = self.group_key_excluded()?;
        if excluded.contains(from) {
            return Err(CoreError::Sync("group key from an excluded device".into()));
        }
        excluded.extend(update.excluded.iter().cloned());
        excluded.extend(self.revoked_peer_ids()?);
        excluded.remove(self.peer_id());
        let json = to_json(&excluded)?;
        let ours = {
            let conn = self.doc_store.store().conn();
            let current = tacit_store::dao::get_group_key(&conn)?;
            match &current {
                Some((e, k, _)) if rank(*e, k) >= rank(update.epoch, &key) => {
                    tacit_store::dao::set_group_key_excluded(&conn, &json)?;
                    Some((*e, Zeroizing::new(k.clone())))
                }
                _ => {
                    tacit_store::dao::set_group_key(&conn, update.epoch, &key, &json)?;
                    None
                }
            }
        };
        if let Some((e, k)) = ours {
            if rank(e, &k) > rank(update.epoch, &key) {
                self.send_group_key(from, e, &k, &excluded);
            }
            return Ok(false);
        }
        info!(epoch = update.epoch, from = %from, "accepted group key");
        self.after_group_key_change(update.epoch, &key, &excluded, Some(from));
        Ok(true)
    }

    /// Send our group key (if any) to `peer` on (re)connection.
    pub fn announce_group_key(&self, peer: &PeerId) -> CoreResult<()> {
        if let Some(g) = self.group_key()? {
            let excluded = self.group_key_excluded()?;
            self.send_group_key(peer, g.epoch, &g.key, &excluded);
        }
        Ok(())
    }

    fn send_group_key(&self, peer: &PeerId, epoch: u64, key: &[u8], excluded: &BTreeSet<PeerId>) {
        if excluded.contains(peer) || !self.is_peer_trusted(peer) {
            debug!(peer = %peer, "not sending the group key to an excluded or untrusted device");
            return;
        }
        debug!(peer = %peer, epoch, "sending group key");
        self.push_action(SyncAction::SendControl {
            peer_id: peer.clone(),
            msg: ControlMsg::GroupKey(GroupKeyUpdate {
                epoch,
                key_hex: hex::encode(key),
                excluded: excluded.iter().cloned().collect(),
            }),
            priority: Priority::Medium,
        });
    }

    fn after_group_key_change(
        &self,
        epoch: u64,
        key: &[u8],
        excluded: &BTreeSet<PeerId>,
        from: Option<&PeerId>,
    ) {
        for peer in self.online_peers() {
            if Some(&peer) != from {
                self.send_group_key(&peer, epoch, key, excluded);
            }
        }
        self.push_action(SyncAction::EmitEvent(CoreEvent::GroupKeyRotated { epoch }));
    }
}

fn to_json(set: &BTreeSet<PeerId>) -> CoreResult<String> {
    serde_json::to_string(set).map_err(|e| CoreError::Internal(format!("serialize: {e}")))
}
