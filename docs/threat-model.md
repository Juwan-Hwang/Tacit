# Tacit threat model (v0.2)

This document states what Tacit 0.2 protects, against whom, and — just as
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
| Hostile peer bytes | Sends malformed frames | All decoders are bounds-checked and fuzzed; reassembly buffers are capped (snapshot reassembly: 16 checkpoints, 16K chunks, 256 MiB; relay E2E: 4 partial messages, max frame size). |

## Explicit limits (not protected in v0.2)

- **The relay sees routing metadata.** For every relayed message it learns the
  source and destination routing IDs (stable per device, derived from the
  signing key), message size, timing, and when each device is online. It can
  therefore infer the size of a group, which devices belong together, and
  activity patterns. There is no padding, cover traffic, or mixing.
- **Clock-skew assumption (60 s).** Freshness checks that cannot use channel
  binding rely on wall-clock time: relay admission proofs are accepted within
  ±60 s (`proof_max_age_secs`, default 60) and relay E2E Noise handshakes are
  accepted within ±60 s of the responder's clock. Devices whose clocks are off
  by more than that cannot use the relay. Within the window, replay is blocked
  by nonce caches, which are in-memory: a relay restart clears its cache, so a
  captured admission proof can be replayed against a freshly restarted relay
  within its 60 s validity (it still only registers the original device, and
  content stays end-to-end encrypted). Direct QUIC does not depend on clocks.
- **Full block snapshots on reconnect.** When a peer comes back online,
  changes queued for it are resent as full snapshots of each changed block
  (meta-document changes are sent as deltas when the peer's frontier is
  known). This costs bandwidth proportional to block size, not edit size, and
  reveals block sizes to a network observer / relay. Correctness is not
  affected.
- **No multi-hop routing.** Two devices sync only when they have a direct QUIC
  path or share a relay. There is no store-and-forward through a third device
  or a second relay; there is no onion routing.
- **No post-quantum protection.** All key agreement is X25519 and all
  signatures are Ed25519. Traffic recorded today could be decrypted by a
  future quantum adversary ("harvest now, decrypt later").
- **No forward secrecy for data at rest.** The SQLite database is not
  encrypted by Tacit. Anyone who can read the database file reads all
  documents. Use platform file encryption or SQLCipher in the host app.
- **Key storage depends on the platform.** With `KeyStorage::Secure`, private
  keys live in the OS keychain (macOS Keychain, Windows Credential Manager,
  Linux Secret Service) or a host-provided store (iOS Keychain / Android
  Keystore via `ForeignSecretStorage`). With plain SQLite storage they are in
  the database in plaintext. Keys are not hardware-bound unless the host's
  store is.
- **A compromised paired device is fully trusted** until it is revoked on the
  other devices (`revoke_device`). Revocation is local to each device; there is
  no group-wide revocation broadcast, and a revoked device keeps any data it
  already synced. There is no post-compromise key rotation for the group relay
  secret.
- **Denial of service.** A network attacker or the relay can block sync. The
  relay enforces connection limits and per-connection rate limits, but a
  determined attacker with many source addresses can exhaust it.
- **Traffic analysis on direct QUIC.** Packet sizes and timing are visible to
  an on-path observer.
- **Experimental transports.** The BLE presence and SMS transports are not on
  the authenticated sync path; BLE presence frames are unauthenticated hints
  only, and the SMS codec is experimental.

## Cryptographic summary

| Purpose | Construction |
|---|---|
| Device identity | Ed25519; `PeerId` derived from public key |
| X25519 static key | bound to Ed25519 identity by signature (`binding_proof`) |
| Direct link | QUIC / TLS 1.3 (ephemeral self-signed certs) + Noise_XX on the first stream, prologue includes TLS exporter (channel binding) |
| Relay link | QUIC / TLS 1.3 to the relay with pinned relay certificate; admission v2 = HMAC-SHA256(group secret) + Ed25519 signature + timestamp + 16-byte nonce |
| Relay E2E | Noise_XX (25519, ChaChaPoly, SHA256) → stateless transport with explicit `session_id ‖ counter` nonces, 128-entry replay window |
| Pairing | QR payload + Noise over a dedicated QUIC endpoint (ALPN `tacit-pair/2`), 6-digit SAS by rejection sampling over a transcript covering both keys |
