//! LAN discovery over mDNS / DNS-SD.
//!
//! Each node advertises `_tacit._udp.local.` with its QUIC port and a TXT record
//! `t=<tag>`, where `tag = HMAC-SHA256(device Ed25519 public key, "tacit-lan-v1" ‖ epoch)`
//! truncated to 16 bytes. Only devices that already know the public key (i.e. paired
//! devices) can recognise the tag; to everybody else on the network it is a random
//! value that changes every epoch (10 minutes by default), together with a random
//! instance name, so the advertisement is not a stable device identifier.
//!
//! Discovery is only an address hint: a match adds a dial target for an
//! **already trusted** peer, and the connection itself is still mutually
//! authenticated (TLS + Noise over the full Ed25519 key, see `tacit-transport-quic`).
//! Unpaired devices are never dialled.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

/// DNS-SD service type.
pub const SERVICE_TYPE: &str = "_tacit._udp.local.";
/// TXT key carrying the rotating tag.
pub const TAG_KEY: &str = "t";

/// LAN discovery settings.
#[derive(Debug, Clone)]
pub struct LanDiscoveryConfig {
    /// UDP port of the mDNS daemon (5353 in production; tests use another port to
    /// stay isolated from the host's responder).
    pub mdns_port: u16,
    /// Rotation period of the advertised tag and instance name.
    pub epoch: Duration,
}

impl Default for LanDiscoveryConfig {
    fn default() -> Self {
        Self {
            mdns_port: 5353,
            epoch: Duration::from_secs(600),
        }
    }
}

/// Epoch number for `now`.
pub fn epoch_at(now: SystemTime, epoch: Duration) -> u64 {
    let secs = now
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    secs / epoch.as_secs().max(1)
}

/// Advertised tag of the device with `pubkey` in `epoch` (32 hex characters).
pub fn tag(pubkey: &[u8; 32], epoch: u64) -> String {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(pubkey).expect("HMAC accepts any key length");
    mac.update(b"tacit-lan-v1\0");
    mac.update(&epoch.to_be_bytes());
    hex::encode(&mac.finalize().into_bytes()[..16])
}

/// Find which trusted key produced `advertised` in the current or previous epoch
/// (the previous one covers clock skew and the rotation boundary).
pub fn match_tag<'a, T>(
    advertised: &str,
    trusted: &'a [(T, [u8; 32])],
    epoch: u64,
) -> Option<&'a T> {
    trusted.iter().find_map(|(id, key)| {
        let hit = [epoch, epoch.wrapping_sub(1), epoch.wrapping_add(1)]
            .iter()
            .any(|e| constant_time_eq(tag(key, *e).as_bytes(), advertised.as_bytes()));
        hit.then_some(id)
    })
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Pick the address to dial among those a peer advertised: a routable IPv4
/// address first, then a global/unique-local IPv6 address, then loopback (only
/// meaningful when both nodes run on one host). Link-local IPv6 needs a scope id
/// and is skipped.
pub fn pick_address(addrs: impl IntoIterator<Item = IpAddr>, port: u16) -> Option<SocketAddr> {
    let mut best: Option<(u8, IpAddr)> = None;
    for ip in addrs {
        let rank = match ip {
            IpAddr::V4(v4) if v4.is_unspecified() || v4.is_multicast() => continue,
            IpAddr::V4(v4) if v4.is_loopback() => 3,
            IpAddr::V4(v4) if v4.is_link_local() => 2,
            IpAddr::V4(_) => 0,
            IpAddr::V6(v6) if v6.is_unspecified() || v6.is_multicast() => continue,
            IpAddr::V6(v6) if v6.is_loopback() => 4,
            IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80 => continue,
            IpAddr::V6(_) => 1,
        };
        if best.is_none_or(|(r, cur)| rank < r || (rank == r && ip < cur)) {
            best = Some((rank, ip));
        }
    }
    best.map(|(_, ip)| SocketAddr::new(ip, port))
}

/// Random DNS label (instance / host name), rotated with the tag.
pub fn random_label() -> String {
    format!("tacit-{}", hex::encode(rand::random::<[u8; 6]>()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tag_is_keyed_and_rotates() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        assert_eq!(tag(&a, 5).len(), 32);
        assert_eq!(tag(&a, 5), tag(&a, 5));
        assert_ne!(tag(&a, 5), tag(&a, 6), "rotates every epoch");
        assert_ne!(tag(&a, 5), tag(&b, 5), "depends on the key");
    }

    #[test]
    fn matching_only_trusted_keys_and_adjacent_epochs() {
        let trusted = vec![("alice", [1u8; 32]), ("bob", [2u8; 32])];
        assert_eq!(
            match_tag(&tag(&[2u8; 32], 100), &trusted, 100),
            Some(&"bob")
        );
        assert_eq!(match_tag(&tag(&[2u8; 32], 99), &trusted, 100), Some(&"bob"));
        assert_eq!(
            match_tag(&tag(&[2u8; 32], 101), &trusted, 100),
            Some(&"bob")
        );
        assert_eq!(
            match_tag(&tag(&[2u8; 32], 97), &trusted, 100),
            None,
            "stale tag"
        );
        assert_eq!(
            match_tag(&tag(&[3u8; 32], 100), &trusted, 100),
            None,
            "unpaired"
        );
        assert_eq!(match_tag("garbage", &trusted, 100), None);
    }

    #[test]
    fn epoch_math() {
        let t = UNIX_EPOCH + Duration::from_secs(1_200);
        assert_eq!(epoch_at(t, Duration::from_secs(600)), 2);
        assert_eq!(epoch_at(t, Duration::ZERO), 1_200);
    }

    #[test]
    fn address_preference() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(
            pick_address([ip("127.0.0.1"), ip("192.168.1.5"), ip("fe80::1")], 9),
            Some("192.168.1.5:9".parse().unwrap())
        );
        assert_eq!(
            pick_address([ip("127.0.0.1"), ip("2001:db8::1")], 9),
            Some("[2001:db8::1]:9".parse().unwrap())
        );
        assert_eq!(
            pick_address([ip("127.0.0.1")], 9),
            Some("127.0.0.1:9".parse().unwrap())
        );
        assert_eq!(pick_address([ip("fe80::1"), ip("0.0.0.0")], 9), None);
    }
}
