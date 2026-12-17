# Tacit threat model

This document states what Tacit protects, against whom, and — just as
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
- Devices talk directly over QUIC (LAN or WAN), over **Bluetooth LE** when
  enabled (`NodeConfig::ble`, off by default) and nearby, through an optional
  **relay** that forwards opaque messages, and — as a last resort, only when
  built with the `sms` feature and enabled — over **SMS**.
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
| Passive network observer, including one that records traffic for a future quantum computer | Sees all packets on LAN/WAN | Content is encrypted twice on direct links (TLS 1.3 with X25519MLKEM768 only, plus the hybrid Noise session) and end to end through the relay (hybrid Noise). Every key exchange combines X25519 with ML-KEM-768, so recorded traffic stays confidential unless both are broken. |
| Active network attacker / MITM | Can intercept, modify, inject, replay, drop | Cannot impersonate a paired device: QUIC connections run Noise_XX with a prologue bound to the TLS exporter, so a MITM terminating TLS separately on each side makes the handshake fail. Unpaired keys are rejected after the handshake. Replayed handshakes on a new connection fail (fresh exporter). Can always **deny service** by dropping traffic. |
| Malicious or compromised relay | Sees and controls every relayed byte | Cannot read or forge content: relayed data is device-to-device hybrid Noise (X25519 + ML-KEM-768) + ChaCha20-Poly1305 with explicit nonces and a 128-message sliding replay window. Cannot register as another device: routing IDs are derived from the device signing key and admission requires an Ed25519 signature. **Can** drop, delay, or reorder messages, and **sees metadata** (below). After a revocation the relay operator retires the old admission secret and the relay evicts every connection that still uses it. |
| Outsider without the group relay secret | Can reach the relay | Rejected at admission (group HMAC + device signature + timestamp + nonce, replay cache that fails closed when full). |
| Attacker during pairing | Nearby, may relay the pairing connection | Must get both users to confirm matching 6-digit SAS codes; the SAS covers both devices' public keys, so a MITM succeeds with probability ~10⁻⁶ per attempt. The responder proves it saw the QR code. |
| Device on the same LAN | Sees mDNS traffic (when LAN discovery is on) | Learns that *a* Tacit device is present (`_tacit._udp.local.`, random instance name). The TXT tag is HMAC-SHA256(device public key, 10-minute epoch), so it cannot be linked across epochs or to a device without knowing its public key. A recognised tag only adds a dial target for an already paired device; the connection is still mutually authenticated. |
| Stolen / compromised paired device | Holds a trusted key and the current group key | Can read everything already synced and everything synced until it is revoked; **data it already holds cannot be taken back**. Once any paired device revokes it, the signed revocation spreads to all devices that know the revoker (multi-hop, also to devices that were offline), which disconnect it and reject it at authentication. The revoking device rotates the group key and sends the new one only to devices it still trusts, so the revoked device loses relay admission once the operator retires the old secret; remaining links are re-keyed. It cannot revoke others after its own revocation (except the mutual case below), cannot forge revocations from other devices, and cannot order a revocation before a re-pairing it had already observed (Lamport timestamps). |
| Hostile peer bytes | Sends malformed frames | All decoders are bounds-checked and fuzzed; reassembly buffers are capped (snapshot reassembly: 16 checkpoints, 16K chunks, 256 MiB; relay E2E: 4 partial messages, max frame size; BLE: ARQ buffers 256 KiB each way, stream messages 20 KiB; SMS: 8 partial messages per sender, 64 and 256 KiB in total). |
| Nearby radio observer (BLE on) | Receives advertisements and GATT traffic | Learns that *a* Tacit device is in range (the service UUID is fixed) and its advertising address as the platform randomises it. The 16-byte tag is HMAC-SHA256(device public key, 10-minute epoch), so without the public key it cannot be linked across epochs or to a device. GATT traffic is ARQ packets carrying a hybrid-Noise session (Tacit does not rely on BLE pairing or link-layer encryption), padded to 64 B … 16 KiB buckets; timing and the number of packets remain visible. |
| Active BLE attacker | Replays advertisements, connects, floods, relays radio traffic | A replayed tag (valid for at most the neighbouring epochs) only makes a device try to connect; the handshake fails without the paired key, and attempts back off. Handshakes are bound to fresh HELLO nonces from both sides, so recorded handshakes never complete on a new link. Inbound links must authenticate within 15 s, at most 2 unauthenticated and 6 total; flooding can deny the BLE path, nothing more. Relaying radio traffic between two distant paired devices only extends their range; the session stays end-to-end authenticated. |
| Carrier or SMS network observer (SMS on) | Sees every SMS, can inject and spoof sender numbers | Content is a hybrid-Noise session; handshakes carry a timestamp and nonce accepted once within a 6 h window. Carriers **see the metadata**: both phone numbers, timing, the number of SMS (≈ message size in 126-byte segments), and that they are Tacit data SMS (port 7464) or `TC1:` texts. A spoofed paired number can inject garbage (dropped, never answered), replay old handshakes (each answered by a handshake reply, at most 2 per hour per number, never completing), forge ACKs (messages then lost until anti-entropy repairs them) or NACKs (retransmissions, inside the budget). SMS from numbers not mapped to a trusted device are dropped unread. |
| Cost abuse (SMS on) | A compromised paired device, a spoofer, or a sync storm | Every outbound SMS — data, retransmissions, ACKs, NACKs, handshakes — counts against hourly and daily budgets (default 60 / hour and 200 / day in total, 40 / hour per device); when they are spent, SMS sends fail until the window moves. Frames above ≈ 1.9 KiB and low-priority frames (catch-up, checkpoints) never go over SMS, and the node starts SMS for a device only after 30 min without any other path and a local change in that time. The worst case is the configured daily budget, every day. |

## Explicit limits

- **The relay sees routing metadata.** For every relayed message it learns the
  source and destination routing IDs, which are stable per device (derived
  from the signing key) and never rotate, plus timing and when each device is
  online. Payloads are padded to size buckets (256 B, 1 KiB, 4 KiB, 16 KiB,
  max fragment), so the relay learns the bucket and the fragment count of large
  messages, not exact sizes. Optional cover traffic
  (`RelayClientConfig::cover_traffic`, off by default) hides idle periods at a
  bandwidth and battery cost. The relay can still infer group size, which
  devices belong together, and activity patterns. Hiding this would need relay
  identity rotation with anonymous credentials (for example blind-signed
  one-time admission tokens) and mixing; Tacit has none of these.
- **Clock assumptions.** Relay admission proofs are accepted within ±60 s
  (`proof_max_age_secs`) and relay E2E Noise handshakes within ±60 s of the
  responder's clock; devices whose clocks are off by more cannot use the
  relay. Replay inside the window is blocked by in-memory nonce caches, and
  the relay rejects every proof issued before it started
  (`reject_proofs_before_start`, default on). Revocation ordering uses Lamport
  clocks, not wall clocks. Direct QUIC does not depend on clocks.
- **Sizes and timing on direct links.** A peer that has nothing yet, or whose
  state predates a shallow snapshot root, receives full snapshots; otherwise
  reconnects send version-vector deltas. Direct QUIC traffic is not padded, so
  an on-path observer sees packet sizes and timing.
- **Multi-hop goes through trusted devices only.** Changes, revocations and
  group keys are forwarded by paired devices to their other online peers, so a
  group converges when its devices are connected through any chain of direct
  or relayed links. There is no onion routing; a forwarding device sees the
  content (it is a group member anyway).
- **Post-quantum scope.** Key exchange is hybrid everywhere (TLS
  X25519MLKEM768, Noise + ML-KEM-768). Authentication is classical: identity
  signatures are Ed25519 and Noise static keys are X25519. A future quantum
  adversary could impersonate devices in new sessions but cannot decrypt
  recorded ones.
- **Data at rest is encrypted only with the opt-in `sqlcipher` feature.** By
  default the SQLite database is plaintext; anyone who can read the file reads
  all documents (use platform file encryption). With `tacit-ffi/sqlcipher`
  (or `sqlcipher-vendored-openssl`) and `KeyStorage::Secure`, the database is
  created encrypted with SQLCipher under a random 256-bit key held in the same
  secure storage as the device keys. A plaintext database is refused in that
  mode and never converted. Losing the secure-storage entry makes the database
  unreadable (no recovery key; re-pair to restore from other devices).
- **Key storage depends on the platform.** With `KeyStorage::Secure`, private
  keys live in the OS keychain (macOS Keychain, Windows Credential Manager,
  Linux Secret Service) or a host-provided store (iOS Keychain / Android
  Keystore via `ForeignSecretStorage`). With
  `KeyStorage::InsecurePlaintextDatabase` they are in the database in
  plaintext. The mode is fixed when the database is created. Keys are not
  hardware-bound unless the host's store is.
- **Revocation rules and limits:**
  - **Already-synced data cannot be clawed back.** A revoked device keeps
    every document it received before the revocation reached the devices it
    talks to; revocation and key rotation only stop future access.
  - A device honours a revocation only if it knows the signer's public key
    (the signer is or was a paired device of its own). Records travel only
    through trusted devices; a device not connected (directly or via other
    devices) to anyone who holds the record keeps trusting the revoked device.
  - **Relay exclusion needs the operator.** The relay accepts every secret in
    its list. Until the operator installs the rotated secret and removes the
    old one (`tacit-relay` re-reads its secret file every 2 s), a revoked device
    can still register and reach devices that have not yet received the
    revocation. Devices that have it reject the revoked device in the E2E
    handshake regardless.
  - **Mutual revocation:** if A revokes B and B revokes A, every other device
    that receives both records revokes both, regardless of timestamps — Tacit
    cannot tell which one is the thief. The user re-pairs the device they still
    hold. A device that receives only one of the two records revokes only that
    record's target; a revoked peer's connection stays open for a 2 s grace
    (`revocation_grace`) so a record it had in flight still arrives.
  - **Lamport timestamps are chosen by the signer.** A stolen device can pick a
    low timestamp for a revocation of another device, but not one below its
    own earliest effective revocation, and not one below the target's
    trust-start floor on a receiver that had seen the thief's clock before.
    Concurrent events are ordered arbitrarily but identically on every device.
  - Revocations whose signer turns out to have been revoked earlier are void,
    and a device revoked only by void records is trusted again (so all devices
    converge on the same set). This can re-trust a device that a stale record
    had revoked.
  - Re-pairing restores trust only on the devices that re-pair with (or are
    re-introduced to) the device; others keep it revoked.
- **Denial of service.** A network attacker or the relay can block sync. The
  relay enforces connection limits and per-connection rate limits, but a
  determined attacker with many source addresses can exhaust it.
- **BLE proximity tracking.** BLE tags are derived from the device's
  long-term public key. Anyone who knows that key — every paired device, and
  **every revoked device**, which keeps the old keys it learnt — can compute
  the tag for any epoch and so recognise the device's advertisements: it learns
  when the device is within radio range, for as long as BLE is enabled and the
  identity key is unchanged. Revocation does not stop this. Platforms whose
  advertising address does not rotate defeat the rotating tag for everyone
  (on Linux, enable `Privacy = device` in BlueZ). Turn BLE off where proximity
  must not be observable.
- **SMS metadata and cost.** Using SMS tells the carriers (and anyone with
  access to the SMS network, including lawful intercept) which phone numbers
  belong to one Tacit group, when they sync and roughly how much. Phone numbers
  come from the host app and travel outside Tacit's pairing. SMS sender IDs are
  spoofable; see the table above for what a spoofer can do. SMS costs money
  within the configured budgets. The SMS path exists only in builds with the
  `sms` feature and only when the host enables it; text-fallback SMS are
  visible in the user's messaging app.
- **Per-platform permissions and limits.**
  - **Android:** BLE needs `BLUETOOTH_SCAN`, `BLUETOOTH_CONNECT`,
    `BLUETOOTH_ADVERTISE` (Android 12+) or `ACCESS_FINE_LOCATION` (11 and
    older), granted at run time; background scanning and advertising need a
    foreground service. SMS needs `SEND_SMS` and `RECEIVE_SMS`, which Google Play
    restricts to qualifying apps.
  - **iOS:** `NSBluetoothAlwaysUsageDescription`; background operation needs the
    `bluetooth-central` and `bluetooth-peripheral` background modes. A
    backgrounded iOS app advertises its service UUIDs only in Apple's
    "overflow area", where the tag is not visible to other devices, and scans
    only with a service filter at a reduced rate: a backgrounded iOS device is
    found only while its peer runs in the foreground (existing links stay up).
    iOS has no API to send or receive SMS programmatically, so there is no SMS
    path on iOS.
  - **macOS:** `NSBluetoothAlwaysUsageDescription`, and the
    `com.apple.security.device.bluetooth` entitlement for sandboxed apps. Until
    access is granted the backend reports the adapter as off.
  - **Windows:** Windows 10 1803+ with a radio and driver that support the
    peripheral role (2004+ for advertising with service data); packaged apps
    declare the `bluetooth` capability. The system chooses the advertising
    interval.
  - **Linux:** `bluetoothd` ≥ 5.50 and permission to use it over the system bus
    (usually group `bluetooth`); controllers limited to legacy 31-byte
    advertisements carry a 10-byte tag prefix.
- **No real radio or SIM in CI.** The BLE and SMS protocols are tested end to
  end over simulated media (loss, reordering, duplication, disconnects); the
  platform BLE backends and the Android reference hosts are compiled in CI but
  have not been exercised against real radios or SIMs there.

## Cryptographic summary

| Purpose | Construction |
|---|---|
| Device identity | Ed25519; `PeerId` derived from public key |
| X25519 static key | bound to Ed25519 identity by signature (`binding_proof`) |
| TLS (all endpoints) | rustls + AWS-LC, TLS 1.3 only, key exchange X25519MLKEM768 only |
| Noise (all handshakes) | `Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s`; `psk3` = SHA-256 of an ML-KEM-768 shared secret exchanged inside messages 1–2 |
| Direct link | QUIC / TLS 1.3 (ephemeral self-signed certs) + hybrid Noise on the first stream, prologue includes TLS exporter (channel binding); QUIC key update after revocations |
| Relay link | QUIC / TLS 1.3 to the relay with pinned relay certificate; admission = HMAC-SHA256(admission secret) + Ed25519 signature + timestamp + 16-byte nonce; several accepted secrets during rotation |
| Relay E2E | hybrid Noise → stateless ChaCha20-Poly1305 with explicit `session_id ‖ counter` nonces, 128-entry replay window, size-bucket padding, optional cover traffic |
| Revocation | `SignedRevocation`: Ed25519 over a domain-separated (`tacit-revocation-lamport`), length-prefixed message of signer id/key, target id/key, Lamport timestamp, reason |
| Group key | 32 random bytes per epoch, sent only to trusted devices with an exclusion list; relay admission secret = SHA-256(label ‖ key) |
| LAN discovery tag | HMAC-SHA256(key = device public key, msg = epoch number), truncated to 16 bytes, 10-minute epochs |
| BLE discovery tag | HMAC-SHA256(key = device public key, `"tacit-ble\0"` ‖ epoch(u64 BE)), first 16 bytes, 10-minute epochs |
| BLE / SMS link | hybrid Noise (labels `tacit-ble-noise` / `tacit-sms-noise`, group in the prologue; BLE binds both sides' fresh HELLO nonces, SMS a timestamp + nonce) → stateless ChaCha20-Poly1305 with explicit `session_id ‖ counter` nonces and a 128-entry replay window; rekey with a confirm step |
| Data at rest (opt-in) | SQLCipher 4 defaults (AES-256-CBC + HMAC-SHA512 per page, WAL included), raw 256-bit random key (no passphrase KDF) in secure storage |
| Pairing | QR payload + Noise over a dedicated QUIC endpoint (ALPN `tacit-pair/1`), 6-digit SAS by rejection sampling over a transcript covering both keys |
