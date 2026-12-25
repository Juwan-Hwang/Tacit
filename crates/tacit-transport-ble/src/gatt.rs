//! The Tacit GATT service and advertisement format.
//!
//! # Service
//!
//! | Item | UUID | Properties |
//! |---|---|---|
//! | Tacit service | [`SERVICE_UUID`] `339a0c27-edfc-4e88-9c76-834b361c82c1` | primary |
//! | RX characteristic (central → peripheral) | [`RX_CHAR_UUID`] `2ec67b90-c98c-4e8b-9190-d4cdc753f8f5` | write without response, write |
//! | TX characteristic (peripheral → central) | [`TX_CHAR_UUID`] `736feb3d-45e1-42d2-beaa-07ba55e77cb2` | notify |
//!
//! A central connects, requests the largest ATT MTU the platform allows,
//! subscribes to TX (CCCD write) and from then on writes link packets to RX and
//! receives link packets as TX notifications. Every value is one packet of the
//! [`tacit_link::arq`] protocol, at most ATT MTU − 3 bytes long.
//!
//! # Advertisement
//!
//! A device advertises (connectable, undirected) the service UUID in the
//! advertising data and a 16-byte **rotating tag** in one of two encodings:
//!
//! - as a second 128-bit service UUID (scan response), used by Linux, Android
//!   and Apple platforms (CoreBluetooth only lets apps advertise service UUIDs
//!   and a local name);
//! - as service data of the Tacit service UUID, used by Windows (its GATT
//!   service provider only advertises the service UUID plus service data).
//!
//! Scanners accept both. The tag is
//! `HMAC-SHA256(key = advertiser's Ed25519 public key, "tacit-ble\0" ‖ epoch(u64 BE))[..16]`
//! with 10-minute epochs, so only devices that already know the public key (paired
//! devices) can recognise it, and it cannot be linked across epochs by anyone
//! else. Unrecognised advertisements are ignored; a device never connects to
//! a device it has not paired with.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

/// The Tacit GATT service (RFC 4122 byte order).
pub const SERVICE_UUID: [u8; 16] = uuid_bytes(0x339a0c27_edfc_4e88_9c76_834b361c82c1);
/// RX characteristic: central writes link packets here.
pub const RX_CHAR_UUID: [u8; 16] = uuid_bytes(0x2ec67b90_c98c_4e8b_9190_d4cdc753f8f5);
/// TX characteristic: the peripheral notifies link packets here.
pub const TX_CHAR_UUID: [u8; 16] = uuid_bytes(0x736feb3d_45e1_42d2_beaa_07ba55e77cb2);
/// Client Characteristic Configuration descriptor (Bluetooth SIG, 0x2902).
pub const CCCD_UUID: [u8; 16] = uuid_bytes(0x00002902_0000_1000_8000_00805f9b34fb);

/// Shortest tag prefix a scanner accepts.
pub const MIN_TAG_PREFIX: usize = 8;

/// Default rotation period of the advertised tag.
pub const DEFAULT_TAG_EPOCH: Duration = Duration::from_secs(600);

const TAG_LABEL: &[u8] = b"tacit-ble\0";

const fn uuid_bytes(v: u128) -> [u8; 16] {
    v.to_be_bytes()
}

/// Canonical lower-case hyphenated string of a UUID given in RFC 4122 byte order.
pub fn uuid_string(b: &[u8; 16]) -> String {
    let h = hex::encode(b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// Parse a UUID string (with or without hyphens, any case) into RFC 4122 bytes.
/// 16-bit and 32-bit short forms are expanded with the Bluetooth base UUID.
pub fn parse_uuid(s: &str) -> Option<[u8; 16]> {
    let h: String = s.chars().filter(|c| *c != '-').collect();
    let full = match h.len() {
        4 => format!("0000{h}00001000800000805f9b34fb"),
        8 => format!("{h}00001000800000805f9b34fb"),
        32 => h,
        _ => return None,
    };
    let v = hex::decode(full).ok()?;
    v.try_into().ok()
}

/// Epoch number of `now` for a rotation period of `epoch`.
pub fn epoch_at(now: SystemTime, epoch: Duration) -> u64 {
    let secs = now
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    secs / epoch.as_secs().max(1)
}

/// The advertised tag of the device with Ed25519 key `pubkey` in `epoch`.
pub fn tag(pubkey: &[u8; 32], epoch: u64) -> [u8; 16] {
    // HMAC accepts keys of any length; `new_from_slice` cannot fail here.
    let mut mac = match <Hmac<Sha256> as KeyInit>::new_from_slice(pubkey) {
        Ok(m) => m,
        Err(_) => return [0u8; 16],
    };
    mac.update(TAG_LABEL);
    mac.update(&epoch.to_be_bytes());
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

/// Precomputed tags of the trusted devices for the epochs around "now"
/// (previous, current, next: covers clock skew and the rotation boundary).
#[derive(Debug, Clone)]
pub struct TagMatcher<T> {
    epoch: u64,
    entries: Vec<([u8; 16], T)>,
}

impl<T: Clone> TagMatcher<T> {
    /// Build the matcher for `epoch` from `(id, public key)` pairs.
    pub fn new(trusted: &[(T, [u8; 32])], epoch: u64) -> Self {
        let mut entries = Vec::with_capacity(trusted.len() * 3);
        for (id, key) in trusted {
            for e in [epoch.wrapping_sub(1), epoch, epoch.wrapping_add(1)] {
                entries.push((tag(key, e), id.clone()));
            }
        }
        Self { epoch, entries }
    }

    /// The epoch the matcher was built for.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Which trusted device advertised one of `candidates`, if any. A candidate
    /// matches when it equals the first 8–16 bytes of a tag (advertisements that
    /// cannot carry a full 128-bit value carry a prefix). Constant-time per entry.
    pub fn find(&self, candidates: &[Vec<u8>]) -> Option<T> {
        for c in candidates {
            if c.len() < MIN_TAG_PREFIX || c.len() > 16 || c[..] == SERVICE_UUID[..] {
                continue;
            }
            for (t, id) in &self.entries {
                if bool::from(t[..c.len()].ct_eq(c)) {
                    return Some(id.clone());
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_strings_roundtrip() {
        assert_eq!(
            uuid_string(&SERVICE_UUID),
            "339a0c27-edfc-4e88-9c76-834b361c82c1"
        );
        assert_eq!(parse_uuid(&uuid_string(&TX_CHAR_UUID)), Some(TX_CHAR_UUID));
        assert_eq!(parse_uuid("2902"), Some(CCCD_UUID));
        assert_eq!(parse_uuid("00002902"), Some(CCCD_UUID));
        assert_eq!(parse_uuid("zz"), None);
        assert_eq!(
            parse_uuid("339A0C27EDFC4E889C76834B361C82C1"),
            Some(SERVICE_UUID)
        );
    }

    #[test]
    fn tags_rotate_and_match_only_known_keys() {
        let k1 = [1u8; 32];
        let k2 = [2u8; 32];
        assert_ne!(tag(&k1, 5), tag(&k1, 6));
        assert_ne!(tag(&k1, 5), tag(&k2, 5));
        let m = TagMatcher::new(&[("a", k1)], 100);
        let v = |t: [u8; 16]| t.to_vec();
        assert_eq!(m.find(&[v(tag(&k1, 100))]), Some("a"));
        assert_eq!(m.find(&[v(tag(&k1, 99))]), Some("a"), "previous epoch");
        assert_eq!(m.find(&[v(tag(&k1, 101))]), Some("a"), "skewed clock");
        assert_eq!(m.find(&[v(tag(&k1, 102))]), None);
        assert_eq!(m.find(&[v(tag(&k2, 100))]), None);
        assert_eq!(m.find(&[v(SERVICE_UUID)]), None);
        assert_eq!(m.find(&[v(SERVICE_UUID), v(tag(&k1, 100))]), Some("a"));
        assert_eq!(m.find(&[tag(&k1, 100)[..10].to_vec()]), Some("a"), "prefix");
        assert_eq!(m.find(&[tag(&k1, 100)[..7].to_vec()]), None, "too short");
        assert_eq!(m.find(&[vec![0u8; 17]]), None);
    }

    #[test]
    fn epochs() {
        let t = UNIX_EPOCH + Duration::from_secs(1_200);
        assert_eq!(epoch_at(t, DEFAULT_TAG_EPOCH), 2);
    }
}
