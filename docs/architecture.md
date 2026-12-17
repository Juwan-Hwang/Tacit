# Tacit architecture

Wire formats are specified in [protocol.md](protocol.md).

Tacit is a library: the host application (desktop, iOS, Android) embeds it
through `tacit-ffi` (Rust API + UniFFI bindings for Kotlin/Swift/Python).
There is no Tacit server; the optional relay only forwards ciphertext.

## Layers

```
host app (UI, OS permissions, lifecycle)
        │  UniFFI / Rust API
┌───────▼──────────────────────────────────────────────────────────┐
│ tacit-ffi      TacitEngine: documents, blocks, identity, pairing, │
│                network start/stop, CommandBus/EventBus            │
├──────────────────────────────────────────────────────────────────┤
│ tacit-session  SyncSession (engine ↔ transport wiring),           │
│                SyncNode (runtime), N-path MultiPathTransport,     │
│                PathTracker, LAN discovery (mDNS, opt-in)          │
├──────────────────────────────────────────────────────────────────┤
│ tacit-sync     SyncEngine, DocStore, PeerRegistry, store-and-     │
│                forward, dependency wait queue, dual-watermark GC, │
│                digests / anti-entropy, revocation rules           │
├───────────────┬──────────────────┬───────────────────────────────┤
│ tacit-crdt    │ tacit-store      │ tacit-crypto                  │
│ Loro wrapper, │ SQLite (WAL):    │ identity, hybrid Noise (ML-KEM│
│ MetaDoc,      │ identity, peers, │ -768), pairing, secret storage│
│ BlockDoc, LRU,│ acks, snapshots, │ (keyring / host-injected)     │
│ version vecs  │ revocations;     │                               │
│               │ opt. SQLCipher   │                               │
├───────────────┴──────────────────┴───────────────────────────────┤
│ tacit-transport        SyncTransport trait, frame codec,          │
│                        multiplexer, snapshot reassembly           │
│ tacit-transport-quic   authenticated QUIC + pairing endpoint      │
│ tacit-transport-relay  relay server/client + device E2E           │
│ tacit-relay            standalone relay binary (+ Dockerfile)     │
│ tacit-link             link sessions (hybrid Noise), replay       │
│                        window, ARQ byte stream, framing           │
│ tacit-transport-ble    BLE GATT transport: tag discovery, both    │
│                        roles; backends: BlueZ, CoreBluetooth,     │
│                        WinRT, host-driven (Android), simulated    │
│ tacit-transport-sms    SMS last-resort transport (off by default) │
├──────────────────────────────────────────────────────────────────┤
│ tacit-core     IDs, frames, Frontier, HLC, events, errors         │
└──────────────────────────────────────────────────────────────────┘
```

## Data model

- A **document** has a Meta-Document (a Loro doc) that records its blocks,
  their order, kind (text, todo list, settings, log) and soft-delete state.
- Each **block** is an independent Loro document. Blocks sync independently,
  so a large document does not have to be exchanged as one unit.
- Every edit lands in the local store first (`apply_user_edit`) and is
  replicated asynchronously; there is no read or write that waits for the
  network. Block snapshots are written behind: dirty blocks are flushed at
  least every 2 s while the network runs, on `flush()` / `ffi_flush()` (call it
  when the app goes to the background), on `stop_network` and when the engine
  is dropped.
- With the opt-in `sqlcipher` feature and `KeyStorage::Secure`, the database
  is SQLCipher-encrypted with a random 256-bit key kept in secure storage
  (only the key's name is stored next to the database, in `<db>.keyid`).
  The database is created encrypted; an existing plaintext database is
  refused in this mode, and there is no conversion in either direction.
- The schema has a single version (`PRAGMA user_version = 1`); a database
  with any other version is refused. There are no migrations.
- Compaction uses Loro shallow snapshots gated by a **dual watermark**: the
  hard frontier (intersection of all active devices' acks) and the soft
  frontier (ignoring devices that have been stale for longer than the
  configured threshold).

## Identity and trust

- `DeviceIdentity` = Ed25519 signing key + X25519 static key bound to it by a
  signature. `PeerId` is derived from the Ed25519 public key.
- Private keys live in a `SecretStorage` (`KeyStorage::Secure`): the OS
  keychain on desktop (`keyring` feature, on by default) or a host-provided
  `ForeignSecretStorage` on mobile. SQLite keeps only the public identity and
  a per-database `secret_ref`. `KeyStorage::InsecurePlaintextDatabase`
  (explicit opt-in) keeps the keys in SQLite instead; the mode is fixed when
  the database is created.
- The trusted set is stored in the peer registry. Pairing adds a device
  after both users confirm the 6-digit SAS and records its **trust start**
  as a Lamport timestamp.
- `revoke_device` signs a `SignedRevocation` and gossips it (see
  *Revocation sync* below); `trusted_devices()` lists the current set.

## Network runtime

`TacitEngine::start_network(NetworkConfig)` starts a `SyncNode`:

1. One UDP socket / QUIC endpoint (ALPN `tacit/1`) listens and dials.
2. Each connection runs TLS 1.3 (X25519MLKEM768 only) with an ephemeral
   certificate, then the hybrid Noise handshake (XXpsk3 + ML-KEM-768) on its
   first bidirectional stream with the TLS exporter in the prologue.
   The responder checks the peer's full Ed25519 key against the trusted set
   and acknowledges with one byte; duplicate connections to the same device
   are resolved deterministically.
3. An **inbound thread** feeds transport events to
   `SyncSession::handle_transport_event` in arrival order (engine calls are
   synchronous and may touch SQLite, so they are kept off async workers).
4. An **outbound loop** wakes on local changes, inbound events and timers and
   calls `drive_outbound`, which turns `SyncAction`s into frames.
5. A **dial scheduler** reconnects to known addresses of trusted peers with
   jittered exponential backoff. Addresses are persisted, so a restarted
   device reconnects on its own.
6. `shutdown` flushes the outbound queue, closes the endpoint and writes dirty
   blocks to disk.

With `NodeConfig::lan_discovery`, the node also advertises and browses
`_tacit._udp.local.` over mDNS. The TXT record carries
HMAC-SHA256(own public key, 10-minute epoch) and the instance name is random
per epoch; a node that recognises the tag of a *trusted* key adds that address
as a dial target (preferring addresses on a shared subnet). Unpaired devices
are never dialled. If the mDNS daemon cannot start, the node runs without it.

### Paths

Every transport of a node is one *path*; `MultiPathTransport` combines them
into the single `SyncTransport` the engine drives. Paths in order of
preference:

| Path | Enabled by | Transport |
|---|---|---|
| direct | always | `QuicTransport` |
| BLE | `NodeConfig::ble` (off by default) | `BleTransport` |
| relay | `NetworkConfig.relay` / `NodeConfig::relay` | `RelayTransport` |
| SMS | cargo feature `sms` **and** `NodeConfig::sms` (both off by default) | `SmsTransport` |

- A send uses the first path that reaches the peer (a matching
  `PathPreference` moves its path first) and tries the next reachable path if
  it fails. SMS is considered only when no other path reaches the peer.
- `PathTracker` keeps one bit per path per peer: the engine sees `PeerOnline`
  when the first path comes up and `PeerOffline` when the last goes down, so
  path changes (Wi-Fi lost while BLE stays up) are invisible to it.
- The events of all non-QUIC paths are merged into one bounded channel that the
  inbound thread reads next to QUIC's, so events from every path reach the
  engine in arrival order on one thread.
- Revocation closes the revoked device on every path; after the grace period
  every remaining session on every path is re-keyed (QUIC key update, new relay
  E2E sessions, new BLE handshakes, SMS sessions discarded), and BLE rebuilds
  its tag matcher at once.

### Bluetooth LE

`BleTransport` runs on a `BleBackend`, the only platform-specific part:

| Backend | Platform | Enabled by |
|---|---|---|
| `BluezBackend` | Linux (BlueZ over D-Bus) | feature `bluez` (`tacit-ffi`: `ble-bluez`) |
| `CoreBluetoothBackend` | macOS, iOS | feature `corebluetooth` (`ble-corebluetooth`) |
| `WinRtBackend` | Windows | feature `winrt` (`ble-winrt`) |
| `HostBleBackend` | Android or any host-driven stack | always; FFI `ForeignBleHost` + `BleHostBridge` |
| `LoopbackBackend` | simulated medium for tests | always |

A backend registers the GATT service, advertises, scans and opens/accepts GATT
connections; each connection becomes a `BleLink` (a bounded packet pipe and a
cancellation token). Everything above is shared: the discovery policy
(rotating keyed tag, duty-cycled scanning with backoff, dial tie-break), one
link driver task per connection (ARQ stream → framed link-session messages →
Tacit frames, keepalive, idle timeout, periodic rekey) and a per-peer frame
queue that survives a link being replaced. The node wants a BLE link to a
peer only while it has no direct QUIC connection to it; a direct connection
dropping makes BLE scan at once.

The CoreBluetooth backend keeps every Objective-C object on one serial
dispatch queue (the only `unsafe impl Send` in the crate, documented there);
the WinRT and BlueZ backends use the platforms' async APIs directly. Android
apps drive their own stack through `ForeignBleHost` (reference Kotlin in
`bindings/android/`).

### SMS

`SmsTransport` is the last resort for devices that are apart for a long time
without internet. The host sends and receives the SMS (`SmsHost`; FFI
`ForeignSmsHost` + `ffi_sms_received`; reference Kotlin with `SmsManager` and a
`BroadcastReceiver` in `bindings/android/`); Tacit does the rest: a link
session per device with a timestamped handshake, segmenting into data SMS or a
base64 text fallback, ACK/NACK retransmission, bounded reassembly, duplicate
suppression, in-order delivery, and hourly/daily cost caps. Received SMS are
read only from numbers mapped to a trusted device. The node starts SMS for a
device only after it has had no other path for `offline_after` and a local
change was made meanwhile; low-priority and oversized frames never go over
SMS. Numbers come from the host (`SmsNodeConfig::peer_numbers`,
`set_peer_phone`); they are not stored by Tacit.

## Sync protocol

Frames (`tacit-core::frame`, `PROTOCOL_VERSION = 1`):

- **Control**: `magic(2) | version(1) | ctrl_type(1) | session_id(8) | payload_len(2) | payload`
- **Data**: `magic(2) | version(1) | flags(1) | doc_id_len(1) | doc_id | actor_id_len(1) | actor_id | seq(4) | kind(1) | payload_len(4) | payload | ref(8) | sig_len(2) | sig`

Decoding is strict (version must match, no trailing bytes) and never panics.
The receiver overrides the self-declared `actor_id` with the authenticated
peer identity.

Flow when two devices connect:

1. Both sides mark the peer online, re-announce every stored revocation
   record and the current group key, and send a **SyncDigest** per document: the MetaDoc's and every
   block's complete version vector (split so each part fits one control
   frame).
2. Each side compares the peer's digest with its own and pushes exactly the
   operations the peer lacks (**delta-on-reconnect**); a full snapshot is sent
   only when the peer has nothing for that document/block or its vector
   predates a shallow snapshot root. MetaDoc data goes first; block data that
   arrives before the MetaDoc update that registers it schedules a fetch
   instead of being dropped.
3. Live edits are pushed as deltas from the per-document vector recorded for
   the peer. Recorded vectors are only ever lower bounds (learnt from digests
   and from data the peer sent), and are forgotten when the peer goes offline.
4. **Anti-entropy**: every 30 s (jittered) each side sends a `DigestHashes`
   probe (one 64-bit hash of the digest per document); a mismatch triggers a
   full digest exchange, so frames lost on a live connection heal without a
   reconnect.
5. **Multi-hop**: changes imported from one peer are forwarded to the other
   online peers, so a line/ring/star of devices converges; anti-entropy is the
   backstop. Superseded store-and-forward entries are retired after a digest
   exchange.
6. Acks update the watermarks that gate compaction.

Large snapshots are chunked and reassembled with hard limits (16 pending
checkpoints, 16K chunks, 256 MiB).

## Revocation sync

`revoke_device(peer)` creates a `SignedRevocation` (signer id and key, target
id and key, Lamport timestamp, reason; Ed25519 over a domain-separated message),
stores it, applies it and sends it to every online trusted peer. Every device
that accepts a new record forwards it to its other online peers, and every
device re-announces all stored records whenever a trusted peer connects, so
devices that were offline or not directly connected learn about it.

A record is accepted only if its signer is this device or a peer it knows
(trusted or revoked, not pending) **with the same public key**, the signature
verifies, and the target key matches the known key. One record per
(signer, target) is kept, the newest wins; at most 4096 records.

Which records take effect is decided by a pure function of the record set
(`tacit_sync::revocation::effective_edges`), so devices holding the same
records agree regardless of arrival order:

Every device keeps a persistent Lamport clock for trust events (issuing a
record or starting to trust a peer ticks it; verifying a record merges the
record's timestamp), so "before" and "after" below never depend on wall clocks.

1. a record with a timestamp below this device's trust start for the target
   is void (re-pairing restores a device);
2. a record signed by a device that was itself effectively revoked earlier is
   void, **except** that revocations by the record's own target are ignored
   when checking this — so mutual revocation (A revokes B, B revokes A) revokes
   both;
3. this device's own records always apply locally.

Effectively revoked peers are set to `Revoked`, dropped from sync state and
rejected by the transport authorizers; `SyncNode` stops dialling them and
closes their connections after `revocation_grace` (2 s), during which only
signed revocation records from them are processed. Peers revoked only by
records that turn out to be void are trusted again (`PeerTrustRestored`).
Records about this device itself are stored and forwarded but never applied
to it. Data the revoked device already received stays with it.

## Group key rotation

After revoking a device, the revoker generates a new 32-byte group key at the
next epoch and sends it (`ControlType::GroupKey`) only to devices it still
trusts, with the list of revoked devices that must never receive it. Devices
forward and re-announce it like revocation records; concurrent rotations
converge on the highest `(epoch, SHA-256(key))`. The relay admission secret is
derived from the key: each node re-registers with it (keeping the previous
secret as a fallback), re-keys its relay E2E sessions and forces a QUIC key
update on its direct links, and the host gets `CoreEvent::GroupKeyRotated`
(`ffi_group_key_epoch`, `ffi_relay_admission_secret_hex`). The relay accepts a
list of secrets (`tacit-relay` re-reads a multi-line secret file every 2 s);
removing the old one evicts every connection admitted with it.

## Relay

- Server (`RelayServer`): QUIC, ALPN `tacit-relay/1`, one bidirectional stream
  per client, binary length-prefixed protocol (`RelayMessage`: Register,
  Forward, Incoming, PeerOnline/Offline, Ping/Pong…), message size limits,
  connection limit, per-connection token-bucket rate limit and periodic
  cleanup of stale state.
- Admission: group HMAC + Ed25519 device signature + timestamp (±60 s) +
  nonce, with a bounded anti-replay cache that fails closed when full; proofs
  issued before the relay started are rejected, so a restart does not reopen
  a replay window. The routing ID is derived from the signing key.
- `tacit-relay` is a standalone server binary (flags or `TACIT_RELAY_*`
  environment variables, `init` / `print-cert` subcommands, graceful shutdown
  on SIGINT/SIGTERM) with a Dockerfile.
- Client (`RelayTransport`): pins the relay certificate; runs `E2eManager`
  for each peer: hybrid Noise handshake carried in relay messages, then a
  stateless transport with explicit `session_id ‖ counter` nonces and a
  128-message replay window, so loss and reordering never desynchronise the
  channel. Messages larger than one relay frame are fragmented (60 KiB
  chunks, at most 4 partial messages per session). Every fragment is padded to
  a size bucket; optional cover traffic sends empty padded messages at a fixed
  interval.

## Testing

- Unit tests in every crate; property tests (proptest) for convergence.
- In-memory multi-node network over the real wire codec
  (`tacit-session/tests/convergence.rs`): reconnect delta size, lost-frame
  healing via anti-entropy, line/ring/star topologies, randomized partitions
  and loss.
- End-to-end tests over real sockets: `tacit-tests/tests/network_sync.rs`
  (two/three engines over QUIC, relay fallback, pairing, restart and catch-up,
  LAN discovery, revocation propagation across hops, mutual revocation,
  re-pairing),
  `tacit-transport-quic/tests/auth_transport.rs`,
  `tacit-transport-relay/tests/relay_e2e.rs`, stress tests for the relay.
- BLE end to end over the simulated medium (MTU, loss, jitter, disconnects):
  `tacit-transport-ble/tests/loopback.rs` (transport) and
  `tacit-tests/tests/ble_sync.rs` (`TacitEngine`s whose only path is BLE:
  sync both ways, direct → BLE failover, lossy medium, revocation, unpaired
  devices).
- SMS end to end over a simulated carrier (loss, duplication, reordering):
  `tacit-transport-sms/tests/loopback.rs` (handshake, text fallback, exactly
  once in order, cost caps, garbage and replays, untrusted senders, presence,
  restart) and `tacit-tests/tests/sms_sync.rs` (last-resort escalation and
  sync through `TacitEngine`, SMS unused while a direct path is up).
- cargo-fuzz targets in `fuzz/`: frame decoding, pairing payloads, relay
  protocol, relay E2E input, a full relay E2E session, the hybrid Noise
  handshake, the ARQ stream, message framing, the link secure session, and the
  SMS codec / reassembly / ordering. Each runs 60 s on every push and longer
  in the nightly workflow.
- CI builds and lints the CoreBluetooth backend for macOS, iOS and the iOS
  simulator, the WinRT backend on Windows, `tacit-ffi` with SMS for Android,
  and compiles the Kotlin reference hosts against the generated bindings and
  `android.jar`. No CI runner has a Bluetooth radio or a SIM: the platform
  backends are built, not exercised.
- Android emulator (x86_64) and iOS simulator CI jobs run the test binaries of
  the crypto, store (with SQLCipher), QUIC, relay and FFI crates on the
  device.
- Criterion benchmarks (`cargo bench -p tacit-sync`): `sync_benchmarks`
  (queues, watermarks, CRDT edits) and `sync_store` (delta vs snapshot catch-up,
  digests, flush, cold reopen, revocation rules). Not gated in CI.
