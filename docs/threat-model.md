# Tacit threat model (v0.3)

This document states what Tacit 0.3 protects, against whom, and — just as
importantly — what it does **not** protect. If the code does less than this
document claims, that is a security bug; please report it (see
[`SECURITY.md`](../SECURITY.md)).

## System and trust model

- One user owns a small group of devices (phone, laptop, …). Each device has
  an Ed25519 identity key; its `PeerId` is derived from the public key.
- Devices become trusted only through **pairing**: face to face, by scanning a
  QR code and confirming the same 6-digit SAS on both screens. Every paired
  device is fully trusted by every other (there are no roles or per-document
  permissions inside a group).
- Devices talk directly over QUIC (LAN or WAN) or, when no direct path
  exists, through an optional **relay** that forwards opaque messages.
- The relay is *not* trusted with content. It is trusted to be available and
  is expected to see routing metadata (below).

## Assets

1. Document content (Loro CRDT updates and snapshots).
2. Device private keys (Ed25519 signing key, X25519 static key).
3. Group membership (which keys are trusted).
4. Integrity and convergence of the replicated state.

## Adversaries considered

| Adversary | Capabilities | What Tacit guarantees |
|---|---|---|
| Passive network observer | Sees all packets on LAN/WAN | Content is encrypted (TLS 1.3 on QUIC; Noise E2E through the relay). |
| Active network attacker / MITM | Can intercept, modify, inject, replay, drop | Cannot impersonate a paired device: QUIC connections run Noise_XX with a prologue bound to the TLS exporter, so a MITM terminating TLS separately on each side makes the handshake fail. Unpaired keys are rejected after the handshake. Replayed handshakes on a new connection fail (fresh exporter). Can always **deny service** by dropping traffic. |
| Malicious or compromised relay | Sees and controls every relayed byte | Cannot read or forge content: relayed data is device-to-device Noise_XX + ChaCha20-Poly1305 with explicit nonces and a 128-message sliding replay window. Cannot register as another device: routing IDs are derived from the device signing key and admission requires an Ed25519 signature. **Can** drop, delay, or reorder messages, and **sees metadata** (below). |
| Outsider without the group relay secret | Can reach the relay | Rejected at admission (group HMAC + device signature + timestamp + nonce, replay cache that fails closed when full). |
| Attacker during pairing | Nearby, may relay the pairing connection | Must get both users to confirm matching 6-digit SAS codes; the SAS covers both devices' public keys, so a MITM succeeds with probability ~10⁻⁶ per attempt. The responder proves it saw the QR code. |
| Device on the same LAN | Sees mDNS traffic (when LAN discovery is on) | Learns that *a* Tacit device is present (`_tacit._udp.local.`, random instance name). The TXT tag is HMAC-SHA256(device public key, 10-minute epoch), so it cannot be linked across epochs or to a device without knowing its public key. A recognised tag only adds a dial target for an already paired device; the connection is still mutually authenticated. |
| Stolen / compromised paired device | Holds a trusted key | Can read everything already synced and everything synced until it is revoked. Once any paired device revokes it, the signed revocation spreads to all devices that know the revoker (multi-hop, also to devices that were offline), which disconnect it and reject it at authentication. It cannot revoke others after its own revocation (except the mutual case below), cannot forge revocations from other devices, and cannot backdate a revocation of a device to before that device was (re-)paired. |
| Hostile peer bytes | Sends malformed frames | All decoders are bounds-checked and fuzzed; reassembly buffers are capped (snapshot reassembly: 16 checkpoints, 16K chunks, 256 MiB; relay E2E: 4 partial messages, max frame size). |

## Explicit limits (not protected in v0.3)

- **The relay sees routing metadata.** For every relayed message it learns the
  source and destination routing IDs (stable per device, derived from the
  signing key), message size, timing, and when each device is online. It can
  therefore infer the size of a group, which devices belong together, and
  activity patterns. There is no padding, cover traffic, or mixing.
- **Clock assumptions.** Relay admission proofs are accepted within ±60 s
  (`proof_max_age_secs`) and relay E2E Noise handshakes within ±60 s of the
  responder's clock; devices whose clocks are off by more cannot use the
  relay. Replay inside the window is blocked by in-memory nonce caches; since
  0.3 the relay also rejects every proof issued before it started
  (`reject_proofs_before_start`, default on), so a restart no longer reopens a
  replay window. Revocation records carry the signer's wall-clock time and the
  re-pairing floor compares it with the receiver's clock (see below). Direct
  QUIC does not depend on clocks.
- **Sizes on the wire.** Reconnects send version-vector deltas (0.3), but a
  peer that has nothing yet, or whose state predates a shallow snapshot root,
  receives full snapshots. A network observer or the relay sees message sizes
  and timing.
- **Multi-hop goes through trusted devices only.** Changes and revocations
  are forwarded by paired devices to their other online peers (0.3), so a
  group converges when its devices are connected through any chain of direct
  or relayed links. There is no forwarding through a second relay and no
  onion routing; a forwarding device sees the content (it is a group member
  anyway).
- **No post-quantum protection.** All key agreement is X25519 and all
  signatures are Ed25519. Traffic recorded today could be decrypted by a
  future quantum adversary ("harvest now, decrypt later").
- **Data at rest is encrypted only with the opt-in `sqlcipher` feature.** By
  default the SQLite database is plaintext; anyone who can read the file reads
  all documents (use platform file encryption). With `tacit-ffi/sqlcipher`
  (or `sqlcipher-vendored-openssl`) and `KeyStorage::Secure`, the database is
  encrypted with SQLCipher under a random 256-bit key held in the same secure
  storage as the device keys; existing plaintext databases are migrated.
  Losing the secure-storage entry makes the database unreadable (no recovery
  key; re-pair to restore from other devices). The migration replaces the
  plaintext file atomically, but the flash blocks it occupied are not wiped
  (not achievable from user space on SSD/flash).
- **Key storage depends on the platform.** With `KeyStorage::Secure`, private
  keys live in the OS keychain (macOS Keychain, Windows Credential Manager,
  Linux Secret Service) or a host-provided store (iOS Keychain / Android
  Keystore via `ForeignSecretStorage`). With plain SQLite storage they are in
  the database in plaintext. Keys are not hardware-bound unless the host's
  store is.
- **Revocation (0.3) is best effort and has these rules and limits:**
  - A revoked device keeps the data it already synced; revocation stops future
    sync only. The group relay secret is not rotated.
  - A device honours a revocation only if it knows the signer's public key
    (the signer is or was a paired device of its own). Records travel only
    through trusted devices; a device not connected (directly or via other
    devices) to anyone who holds the record keeps trusting the revoked device.
  - **Mutual revocation:** if A revokes B and B revokes A, every other device
    that receives both records revokes both, regardless of timestamps — Tacit
    cannot tell which one is the thief. The user re-pairs the device they still
    hold. A device that receives only one of the two records (for example
    because the other signer was already cut off and no third device forwards
    it) revokes only that record's target; a revoked peer's connection stays
    open for a 2 s grace (`revocation_grace`) so a record it had in flight still
    arrives.
  - **Timestamps are chosen by the signer.** A stolen device can backdate its
    revocation of another device, but not to before its own (earliest
    effective) revocation and not to before the target was (re-)paired on the
    receiving device. A receiver whose clock is behind the signer's may treat a
    fresh revocation as issued after a re-pairing that actually came later.
  - Revocations whose signer turns out to have been revoked earlier are void,
    and a device revoked only by void records is trusted again (so all devices
    converge on the same set). This can re-trust a device that a stale record
    had revoked.
  - Re-pairing restores trust only on the devices that re-pair with (or are
    re-introduced to) the device; others keep it revoked.
- **Denial of service.** A network attacker or the relay can block sync. The
  relay enforces connection limits and per-connection rate limits, but a
  determined attacker with many source addresses can exhaust it.
- **Traffic analysis on direct QUIC.** Packet sizes and timing are visible to
  an on-path observer.
- **Experimental transports.** BLE is not a data path: only the presence/OOB
  codec exists, BLE presence frames are unauthenticated hints, and the BlueZ
  backend is not wired into `SyncNode`. The SMS codec is experimental and not
  on the authenticated sync path.

## Cryptographic summary

| Purpose | Construction |
|---|---|
| Device identity | Ed25519; `PeerId` derived from public key |
| X25519 static key | bound to Ed25519 identity by signature (`binding_proof`) |
| Direct link | QUIC / TLS 1.3 (ephemeral self-signed certs) + Noise_XX on the first stream, prologue includes TLS exporter (channel binding) |
| Relay link | QUIC / TLS 1.3 to the relay with pinned relay certificate; admission v2 = HMAC-SHA256(group secret) + Ed25519 signature + timestamp + 16-byte nonce |
| Relay E2E | Noise_XX (25519, ChaChaPoly, SHA256) → stateless transport with explicit `session_id ‖ counter` nonces, 128-entry replay window |
| Revocation | `SignedRevocation`: Ed25519 over a domain-separated (`tacit-revocation-v1`), length-prefixed message of signer id/key, target id/key, issue time, reason |
| LAN discovery tag | HMAC-SHA256(key = device public key, msg = epoch number), truncated to 16 bytes, 10-minute epochs |
| Data at rest (opt-in) | SQLCipher 4 defaults (AES-256-CBC + HMAC-SHA512 per page, WAL included), raw 256-bit random key (no passphrase KDF) in secure storage |
| Pairing | QR payload + Noise over a dedicated QUIC endpoint (ALPN `tacit-pair/2`), 6-digit SAS by rejection sampling over a transcript covering both keys |
