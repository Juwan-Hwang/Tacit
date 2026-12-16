# Tacit wire protocol

This document describes the protocol as it is implemented on `main`. There is
exactly one protocol: no versions, no negotiation, no fallback. Every format
below carries a fixed identifier (frame version byte `1`, ALPN strings, Noise
prologue labels); a peer that sends anything else is rejected.

Source of truth is the code; the module named in each section has the exact
layouts and bounds.

## 1. Layers

```
 application (TacitEngine / SyncEngine)
   └─ frames: Data / Control                       tacit-core::frame, tacit-transport
        ├─ direct: QUIC + TLS 1.3 + hybrid Noise   tacit-transport-quic
        └─ relay:  QUIC + TLS 1.3 to the relay      tacit-transport-relay
                   + device-to-device hybrid Noise E2E
 pairing: QR code + QUIC + hybrid Noise + 6-digit SAS   tacit-crypto::pairing, tacit-transport-quic::pairing
 LAN discovery: mDNS with a keyed rotating tag           tacit-session::discovery
```

## 2. Cryptographic primitives

| Use | Construction |
|---|---|
| Device identity | Ed25519 key pair; `PeerId` = domain-separated hash of the public key (`tacit-peer-id-v1`), a Loro-compatible `u64` |
| Static DH key | X25519, bound to the identity by an Ed25519 signature over `"tacit-static-binding-v1" ‖ x25519_pub` (`binding_proof`, 64 bytes, mandatory) |
| TLS | rustls with the AWS-LC provider, TLS 1.3 only, key exchange group **X25519MLKEM768 only** (no classical fallback) |
| Noise | `Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s` with an ML-KEM-768 encapsulation inside the handshake (§3) |
| Relay admission | HMAC-SHA256 under the group admission secret + Ed25519 signature (§6.2) |
| Revocation | Ed25519 signature over a length-prefixed record with a Lamport timestamp (§8) |
| Group key | 32 random bytes; relay admission secret = `SHA-256("tacit-relay-admission-secret-v1" ‖ key)` (§9) |
| At rest (opt-in) | SQLCipher 4 defaults, raw random 256-bit key in platform secure storage |

## 3. Hybrid Noise handshake

`tacit-crypto::noise`. Three messages, XX pattern, with the ML-KEM shared
secret installed as the `psk3` key before message 3:

```
1. I → R: e            payload = replay(24) ‖ identity(96) ‖ ML-KEM-768 ek(1184)
2. R → I: e, ee, s, es payload (encrypted) = identity(96) ‖ ML-KEM-768 ct(1088)
3. I → R: s, se, psk   psk = SHA-256("tacit-noise-hybrid-mlkem768-psk3-v1" ‖ ek ‖ ct ‖ ss)
```

- `identity(96)` = Ed25519 public key (32) ‖ `binding_proof` (64). Each side
  checks the proof against the Noise static key it received.
- The transport keys depend on both X25519 and ML-KEM-768. `ek` and `ct` are in
  the Noise transcript, so replacing either fails the handshake.
  Authentication remains classical (Ed25519/X25519).
- `replay(24)` = timestamp (8) ‖ random nonce (16). Responders without channel
  binding (the relay E2E path) accept it within ±60 s and remember nonces;
  channel-bound responders (direct QUIC, pairing) do not depend on clocks.
- Every handshake message is length-prefixed (u16) and bounded; empty payloads
  are rejected.

## 4. Frames

`tacit-core::frame`. Big-endian, bounds-checked decoders, magic `"TC"`
(`0x54 0x43`), version byte `1`.

### 4.1 Data frame

```
magic(2) | version(1) | flags(1)
| doc_id_len(1) | doc_id(n) | actor_id_len(1) | actor_id(m)
| seq(4) | kind(1) | payload_len(4) | payload(p)
| ref(8) | sig_len(2) | sig(s)
```

- `flags` low 2 bits: batch flag (single / start / middle / end).
- `kind`: delta, snapshot chunk, batch middle. Payloads are Loro updates or
  shallow-snapshot chunks.
- No per-frame MAC: integrity comes from the TLS session (direct) or the relay
  E2E AEAD.
- Frame size is capped by `tacit_transport::MAX_FRAME_SIZE`; snapshot
  reassembly is capped at 16 checkpoints, 16K chunks and 256 MiB.

### 4.2 Control frame

```
magic(2) | version(1) | ctrl_type(1) | session_id(8) | payload_len(2) | payload(n)
```

Payloads are JSON (`tacit-transport::control`). Types:

| # | Type | Purpose |
|---|---|---|
| 1 | Capabilities | sent on connect; triggers revocation / group-key announcement |
| 2 | KnownCheckpoint | last checkpoint a peer has |
| 3 | AckSummary | per-document acknowledgements (GC watermarks) |
| 4 | NeedRanges | request for missing data |
| 5 | TransportHints | address hints |
| 6 | RelayHints | relay hints |
| 7 | Introduce | introduce a device to another |
| 8 | Revoke | local revoke intent (internal) |
| 9 | KeyRotate | identity key rotation (signed by the old key) |
| 10 | SyncIntent | why a sync was requested |
| 11 | SyncDigest | per-document version vectors (delta on reconnect) |
| 12 | DigestHashes | compact digest hashes (periodic anti-entropy probe) |
| 13 | SignedRevocation | revocation record (§8) |
| 14 | GroupKey | group key update with exclusion list (§9) |

### 4.3 Discovery frame

```
magic(2) | version(1) | group_id(4) | device_id(8) | capability_bits(2) | checksum(2)
```

Used only by the BLE presence codec (not a data path, see §10).

## 5. Direct links (QUIC)

`tacit-transport-quic`.

- One QUIC endpoint per node, ALPN `tacit/1`, ephemeral self-signed
  certificate. The certificate is not trusted for identity; TLS provides
  confidentiality and the exporter for channel binding.
- On the first bidirectional stream the devices run the hybrid Noise handshake
  with

  ```
  prologue = "tacit-quic-noise-v1" ‖ u8(1) ‖ u16(len(group_id)) ‖ group_id
             ‖ TLS-Exporter("EXPORTER-tacit-noise-binding", "", 32)
  ```

  A MITM that terminates TLS separately on each side produces different
  exporters, so the handshake fails.
- The responder checks the peer's Ed25519 key against its trusted set and
  writes one confirmation byte `0x01`; otherwise it closes the connection
  with the "unauthorized" code. No data stream is read before this.
- Each frame then travels on its own unidirectional stream as
  `u32 BE length ‖ frame`. Frame order across streams is not guaranteed; CRDT
  import is order-independent.
- Simultaneous dials converge on the connection opened by the smaller
  `PeerId`.
- After a revocation the node forces a QUIC key update on every remaining
  link.

## 6. Relay

`tacit-transport-relay`. The relay is untrusted for content.

### 6.1 Relay link protocol

QUIC to the relay with a pinned relay certificate, ALPN `tacit-relay/1`, one
bidirectional stream. Each message is `u32 BE length ‖ tag(1) ‖ body`, at most
80 KiB.

- client → relay: `Register(proof)` (must be first), `Forward{id, target, data}`, `Ping`
- relay → client: `RegisterOk` / `RegisterDenied`, `ForwardResult{id, status}`,
  `Incoming{from, data}`, `PeerOnline` / `PeerOffline`, `Pong`

`from` is filled in by the relay from the registered identity, so a client
cannot spoof it.

### 6.2 Admission

```
msg       = "tacit-relay-admission" ‖ device_pubkey(32) ‖ timestamp_ms(i64 BE) ‖ nonce(16)
group_tag = HMAC-SHA256(admission_secret, msg)
signature = Ed25519(device_key, msg)
```

The relay accepts a proof if the tag verifies under **any** currently accepted
admission secret, the signature verifies, the timestamp is within ±60 s, the
proof is not older than the relay's start time, and the nonce is new (bounded
cache, fails closed when full). The routing `PeerId` is derived from the
public key. The relay records which secret each connection used; when the
operator replaces the secret list, connections admitted with a removed secret
are closed (close code 3) and cannot register again.

### 6.3 End-to-end layer

`tacit-transport-relay::e2e`. Inside `Forward.data` / `Incoming.data`:

```
0x01 HS1 ‖ noise   0x02 HS2 ‖ noise   0x03 HS3 ‖ noise
0x10 DATA ‖ session_id(8) ‖ counter(8 BE) ‖ ciphertext
     plaintext = msg_id(8) ‖ frag_idx(2) ‖ frag_count(2) ‖ chunk_len(2) ‖ chunk ‖ zero padding
0x20 RESET ‖ session_id(8)
```

- Handshake: hybrid Noise with prologue
  `"tacit-relay-noise-v1" ‖ u8(1) ‖ u16(len(group)) ‖ group`; the
  authenticated key must belong to a trusted device and map to the `PeerId`
  the relay claims as sender.
- Transport: stateless ChaCha20-Poly1305 with explicit
  `session_id ‖ counter` nonces and a 128-message sliding replay window, so
  loss and reordering do not desynchronise the session.
- Fragmentation: chunks up to 60 KiB, reassembly bounded (4 partial
  messages per session).
- **Padding:** every plaintext is zero-padded to the next of 256, 1024,
  4096, 16384 bytes or the maximum fragment size.
- **Cover traffic (opt-in, `RelayClientConfig::cover_traffic`):** empty
  padded messages sent at a fixed interval to every session; receivers drop
  them after authentication. Off by default.
- `rekey_sessions()` drops every E2E session and re-registers; all sessions
  are re-established with fresh handshakes (used after a revocation and on
  group key rotation).

## 7. Pairing

`tacit-crypto::pairing`, `tacit-transport-quic::pairing`.

1. The initiator shows a QR code with JSON
   `{group_id, initiator_pubkey, binding_salt(16), bootstrap_hints, timestamp}`
   (valid for 5 minutes, all fields bounded).
2. The responder connects to a dedicated QUIC endpoint (ALPN `tacit-pair/1`)
   and runs the hybrid Noise handshake with prologue
   `"tacit-pair-noise-v1" ‖ group ‖ TLS-Exporter(32)`.
3. The responder sends `HMAC(binding_salt, transcript)` to prove it scanned
   the code; the initiator checks that the authenticated key matches.
4. Both screens show a 6-digit SAS derived (by rejection sampling, no modulo
   bias) from a transcript covering both public keys; the user confirms on
   both devices.

All comparisons are constant-time.

## 8. Revocation

`tacit-sync::revocation`, `tacit-sync::engine::revocation_sync`.

```
signed = "tacit-revocation-lamport\0"
         ‖ len‖signer ‖ len‖signer_pubkey_hex ‖ len‖target ‖ len‖target_pubkey_hex
         ‖ lamport(u64 BE) ‖ len‖reason          (len = u32 BE)
```

- Every device keeps a persistent Lamport clock for trust events: issuing a
  record or (re)starting to trust a peer ticks it; verifying a record merges
  the record's timestamp (`clock = max(clock, ts)`). No wall clock is used.
- Records are idempotent, gossiped to all trusted devices, forwarded across
  hops and re-announced on every connection.
- Which records take effect is a pure function of the record set and the
  local trust-start floors (same set → same decision, any arrival order):
  1. a record below the local trust-start floor of its target is void
     (re-pairing restores a device);
  2. a record whose signer was revoked by an effective record with a smaller
     timestamp is void;
  3. except mutual revocation: A→B and B→A revoke both;
  4. a device's own records always apply locally (subject to rule 1).
- A revoked peer's connection is kept for a 2 s grace so a record it had in
  flight still arrives, then closed.

## 9. Group key rotation

`tacit-sync::engine::group_key`.

- The device that revokes another generates a fresh 32-byte group key at
  `epoch + 1` and sends `GroupKey{epoch, key, excluded}` to every device it
  still trusts, over the authenticated links. `excluded` lists every revoked
  device the sender knows of; no device ever sends the key to an excluded or
  untrusted peer.
- Receivers adopt the highest `(epoch, SHA-256(key))`, forward it, and
  re-announce it on every connection.
- The node derives the new relay admission secret, re-registers with it
  (falling back to the previous one while the relay does not accept it yet),
  re-keys its relay E2E sessions and QUIC links, and emits
  `CoreEvent::GroupKeyRotated`. The host passes the new secret to the relay
  operator, who installs it next to the old one and retires the old one once
  `admission_secret_usage()` shows every remaining device moved; the relay then
  evicts connections that still use the old secret. `tacit-relay` reloads a
  multi-line secret file every 2 s for this.

## 10. Out of scope

- **BLE data path.** `btleplug`, the only cross-platform Rust BLE library,
  implements the central role only; a device cannot advertise a GATT service
  and accept connections, so two Tacit devices cannot talk BLE to each other
  through it. Only the presence/OOB codec and a BlueZ presence scanner exist;
  they are not part of the sync runtime.
- **SMS.** The data-SMS codec is experimental and not on the authenticated
  sync path.
- **Relay metadata.** See [threat-model.md](threat-model.md): the relay
  still sees stable routing identities, padded sizes, timing and online state.
