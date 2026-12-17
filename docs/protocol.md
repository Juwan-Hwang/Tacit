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
        ├─ BLE:    GATT ⇄ ARQ stream ⇄ link session (hybrid Noise)   tacit-transport-ble, tacit-link
        ├─ relay:  QUIC + TLS 1.3 to the relay      tacit-transport-relay
        │          + device-to-device hybrid Noise E2E
        └─ SMS:    segments ⇄ link session (hybrid Noise, timestamped)  tacit-transport-sms, tacit-link
 pairing: QR code + QUIC + hybrid Noise + 6-digit SAS   tacit-crypto::pairing, tacit-transport-quic::pairing
 LAN discovery: mDNS with a keyed rotating tag           tacit-session::discovery
 BLE discovery: advertised keyed rotating tag           tacit-transport-ble::gatt
```

A node sends each frame on the most preferred path that reaches the peer —
direct, then BLE, then relay — and tries the next one when a send fails. SMS
is used only while no other path reaches the peer (§12.6). The engine sees a
peer online while any path is up (`tacit-session::multipath`).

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

A codec kept in `tacit-core`; no transport sends it. BLE discovery uses the
rotating tag of §11.2.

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

## 10. Link layer for packet transports

`tacit-link`. Shared by BLE and SMS; sans-IO state machines.

### 10.1 Secure session

`tacit-link::secure`. One session per pair of devices on one carrier.

```
0x01 HELLO  nonce(32)                                  (interactive binding only)
0x02 HS1    hybrid Noise message 1 (§3)
0x03 HS2    hybrid Noise message 2
0x04 HS3    hybrid Noise message 3
0x10 DATA   session_id(8) ‖ counter(u64 BE) ‖ ciphertext
            plaintext = kind(1) ‖ len(u32 BE) ‖ body ‖ zero padding
0x20 RESET  session_id(8)                              (BLE only)
```

- Prologue: `label ‖ 0x00 ‖ u16(len(group_id)) ‖ group_id`, with label
  `tacit-ble-noise` (BLE) or `tacit-sms-noise` (SMS).
- **Interactive binding (BLE):** both sides first exchange a fresh 32-byte
  HELLO nonce; the prologue is extended with `initiator_nonce ‖
  responder_nonce`, so a recorded handshake can never complete on a new link
  and no clock is involved. When both sides may initiate, the smaller nonce
  stays initiator.
- **Timestamped binding (SMS):** no HELLO; HS1 carries the §3 `replay(24)`
  field (timestamp + nonce), which the responder accepts once within its
  replay window (6 h by default for SMS, which can be delayed for hours).
- After the handshake the authenticated Ed25519 key must belong to a trusted
  device and, when the session was opened for a specific device, be that
  device.
- `session_id` = first 8 bytes of the handshake hash. Each direction uses its
  counter as the explicit nonce of a stateless ChaCha20-Poly1305 transport;
  the receiver checks it against a 128-entry sliding replay window, so loss
  and reordering never desynchronise a session.
- `kind`: 0 application data, 1 ping, 2 pong, 3 confirm, 4 close, 5 rekey
  request.
- **Rekey:** a new handshake can run on an established session. The responder
  switches to the new keys and sends `confirm`; the initiator switches only
  after receiving it. Replaced keys still decrypt for a grace period (10 s on
  BLE, the handshake timeout on SMS).
- **Padding:** BLE pads plaintexts to the next of 64, 256, 1024, 4096,
  16384 bytes; SMS pads so that the sealed message fills its last SMS segment.
- `RESET` ("unknown session") is sent and honoured on BLE only. On SMS a reply
  costs money and senders can be spoofed, so unknown sessions are never
  answered with a RESET.

### 10.2 ARQ byte stream

`tacit-link::arq`. A reliable, ordered, flow-controlled byte stream over a
lossy packet pipe (one packet per GATT value):

```
DATA  0x01 ‖ seq(u16 BE) ‖ ack(u16 BE) ‖ wnd(u16 BE) ‖ payload (1..=mtu−7 bytes)
ACK   0x02 ‖ ack(u16 BE) ‖ wnd(u16 BE) ‖ sack(u32 BE)
CLOSE 0x03
```

- `ack` is cumulative (next expected `seq`), `wnd` the number of packets the
  receiver accepts from `ack` on (flow control), bit `i` of `sack` means packet
  `ack + 1 + i` arrived. Windows are at most 1024 packets (32 by default).
- Retransmission: RFC 6298 timer with Karn's rule and exponential backoff,
  fast retransmit on three duplicate ACKs, selective retransmission of holes
  below the highest SACKed packet; a zero window keeps one probe in flight. The
  stream fails after `max_retransmits` consecutive timeouts.
- Send and receive buffers are bounded (256 KiB each by default).

### 10.3 Framing

`tacit-link::framing`. Messages on a byte stream are `len(u32 BE) ‖ message`
with `0 < len ≤ max_message`; a length outside that range ends the stream.

## 11. Bluetooth LE

`tacit-transport-ble`. Both devices act as GATT server (peripheral) and client
(central) at the same time.

### 11.1 GATT service

| Item | UUID | Properties |
|---|---|---|
| Tacit service | `339a0c27-edfc-4e88-9c76-834b361c82c1` | primary |
| RX characteristic (central → peripheral) | `2ec67b90-c98c-4e8b-9190-d4cdc753f8f5` | write, write without response |
| TX characteristic (peripheral → central) | `736feb3d-45e1-42d2-beaa-07ba55e77cb2` | notify (CCCD `0x2902`) |

A central connects, requests ATT MTU 517, discovers the service, subscribes
to TX, then writes packets to RX and receives packets as TX notifications.
Each characteristic value is exactly one ARQ packet (§10.2) of at most
ATT MTU − 3 bytes (514 at most).

### 11.2 Advertisement and tag

A device advertises (connectable, undirected) the service UUID and a 16-byte
rotating tag:

```
epoch = floor(unix_seconds / 600)
tag   = HMAC-SHA256(key = advertiser's Ed25519 public key, "tacit-ble\0" ‖ epoch(u64 BE))[..16]
```

- Linux, Android and Apple advertise the tag as a second 128-bit service UUID
  (scan response); Windows advertises it as service data of the Tacit service
  UUID. Scanners accept both, and any prefix of ≥ 8 bytes of a tag.
- Scanners precompute the tags of their trusted devices for the previous,
  current and next epoch (clock skew, rotation boundary) and compare in
  constant time. Advertisements with an unknown tag are ignored: a device
  never connects to a device it has not paired with.
- A device advertises only while some trusted device has no BLE link to it,
  and scans in duty-cycled windows (4 s by default; pause 20 s doubling to
  300 s while nothing wanted is found) only while some trusted device that has
  no direct QUIC connection also has no BLE link.

### 11.3 Link

```
GATT value  = one ARQ packet                          (§10.2)
ARQ stream  = len(u32 BE) ‖ session message            (§10.3, ≤ 20 KiB)
session msg = HELLO / HS1-3 / DATA / RESET              (§10.1, interactive binding)
DATA body   = more(u8: 0 last, 1 more) ‖ chunk of an encoded Tacit frame (≤ 16 KiB)
```

- The central initiates the handshake; the peripheral can only ask for a
  rekey. An inbound link must authenticate within 15 s; at most 2
  unauthenticated and 6 total links exist at a time.
- When both devices connect to each other, the device with the smaller
  `PeerId` dials first; if two links come up, the one whose central has the
  smaller `PeerId` is kept. The other link is closed gracefully: it still
  delivers what arrives on it, finishes the frame it is sending, sends CLOSE
  and waits for the peer's CLOSE before the ARQ stream ends (it gives up after
  2 s without hearing from the peer, and after 60 s in any case); only then
  does the kept link start sending the peer's queued frames, so the hand-over
  neither cuts a frame nor reorders frames.
- Keepalive: an encrypted ping after 10 s of silence; the link is dropped after
  35 s without authenticated traffic. The central rekeys every hour and on
  every revocation.
- Connection attempts back off exponentially (2 s … 300 s, ±20 % jitter).

## 12. SMS

`tacit-transport-sms`. A last-resort path, off by default (§12.6).

### 12.1 Segments

```
DATA  0x10 ‖ msg_id(u32 BE) ‖ index(u8) ‖ count(u8) ‖ payload
ACK   0x11 ‖ n(u8, 1..=24) ‖ msg_id(u32 BE) × n
NACK  0x12 ‖ msg_id(u32 BE) ‖ count(u8) ‖ received bitmap (ceil(count/8) bytes, bit i = segment i)
```

The first byte is `version(4 bits) = 1 ‖ kind(4 bits)`. `msg_id` is random per
message; `index < count ≤ 64`.

### 12.2 Carriers

- **Data SMS:** one segment per port-addressed binary SMS, application port
  7464 by default, at most 133 segment bytes (140 bytes of user data minus the
  7-byte port header).
- **Text fallback:** `"TC1:" ‖ base64(segment)` (standard alphabet with
  padding), at most 160 characters, all in the GSM 03.38 basic alphabet, so
  117 segment bytes per SMS. Texts without the prefix are not Tacit's.

### 12.3 Messages

Each message is one secure-session message (§10.1, timestamped binding,
either side may initiate). Application bodies carry an ordering header:

```
DATA body = epoch(u32 BE) ‖ seq(u32 BE) ‖ encoded Tacit frame
```

`epoch` is random per session and direction, `seq` counts from 0. Message size
is capped by the segment limit (16 segments by default, about 1.9 KiB of
frame); larger frames and low-priority frames are refused.

### 12.4 Reliability

- The receiver ACKs a message once it is complete **and** the session
  accepted it (authenticated it or answered a handshake step); ACKs are
  batched for 5 s, up to 24 ids per SMS. Repeated copies of accepted messages
  are re-ACKed; garbage never gets an answer.
- The sender repeats an unacknowledged message after 120 s, doubling, at most
  3 times. A partial message that waited 60 s is NACKed (at most twice); the
  sender then repeats only the missing segments.
- Reassembly keeps at most 8 partial messages per sender, 64 in total and
  256 KiB, and drops partial messages after 15 minutes; the ids of the last
  512 completed messages per sender suppress duplicates.
- Delivery is in `seq` order per `epoch`; at most 32 early messages are held
  and a gap is skipped after 10 minutes (anti-entropy repairs it).

### 12.5 Limits

Outbound (every SMS counts, including retransmissions and ACKs): 60 per hour
and 200 per day in total, 40 per hour per device; a pause of 300 ms between
SMS. Inbound: only numbers mapped to a device that is still trusted are read
(everything else is dropped unparsed), at most 300 SMS per hour per sender and
2 handshake initiations per hour per sender. All defaults are configurable.

### 12.6 When SMS is used

A peer is online on SMS while its session is established and an authenticated
message arrived within the last hour; sessions are kept for 24 hours. The node
starts SMS for a device (handshake, or one encrypted ping over a kept session)
only when the device has had no direct, BLE or relay path for
`offline_after` (30 minutes by default) **and** a local change was made during
that outage; at most one handshake per 15 minutes and one ping per 2 hours per
device. While any other path reaches the device, no frame goes over SMS.

## 13. Out of scope

- **Relay metadata.** See [threat-model.md](threat-model.md): the relay
  still sees stable routing identities, padded sizes, timing and online state.
