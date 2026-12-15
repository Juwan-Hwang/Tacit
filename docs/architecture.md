# Tacit architecture (v0.2)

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
│                SyncNode (runtime), MultiPathTransport, PathTracker│
├──────────────────────────────────────────────────────────────────┤
│ tacit-sync     SyncEngine, DocStore, PeerRegistry, store-and-     │
│                forward, dependency wait queue, dual-watermark GC  │
├───────────────┬──────────────────┬───────────────────────────────┤
│ tacit-crdt    │ tacit-store      │ tacit-crypto                  │
│ Loro wrapper, │ SQLite (WAL):    │ identity, Noise, pairing v2,  │
│ MetaDoc,      │ identity, peers, │ secret storage (keyring /     │
│ BlockDoc, LRU │ acks, snapshots  │ host-injected)                │
├───────────────┴──────────────────┴───────────────────────────────┤
│ tacit-transport        SyncTransport trait, frame codec,          │
│                        multiplexer, snapshot reassembly           │
│ tacit-transport-quic   authenticated QUIC + pairing endpoint      │
│ tacit-transport-relay  relay v2 server/client + device E2E        │
│ tacit-transport-ble    presence hints (mock, BlueZ) — not a data  │
│                        path                                       │
│ tacit-transport-sms    experimental codec — not a data path       │
├──────────────────────────────────────────────────────────────────┤
│ tacit-core     IDs, frames (v2), Frontier, HLC, events, errors    │
└──────────────────────────────────────────────────────────────────┘
```

## Data model

- A **document** has a Meta-Document (a Loro doc) that records its blocks,
  their order, kind (text, todo list, settings, log) and soft-delete state.
- Each **block** is an independent Loro document. Blocks sync independently,
  so a large document does not have to be exchanged as one unit.
- Every edit lands in the local store first (`apply_user_edit`) and is
  replicated asynchronously; there is no read or write that waits for the
  network.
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
  a per-database `secret_ref`. Opening a 0.1.x database migrates plaintext
  keys into secure storage (write → read back → verify → delete).
- The trusted set is stored in the peer registry. Pairing v2 adds a device
  after both users confirm the 6-digit SAS; `revoke_device` removes it.

## Network runtime

`TacitEngine::start_network(NetworkConfig)` starts a `SyncNode`:

1. One UDP socket / QUIC endpoint (ALPN `tacit/2`) listens and dials.
2. Each connection runs TLS 1.3 with an ephemeral certificate, then Noise_XX
   on its first bidirectional stream with the TLS exporter in the prologue.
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

If `NetworkConfig.relay` is set, a `RelayTransport` is added and wrapped with
the QUIC transport in a `MultiPathTransport`: sends go direct when a QUIC
connection exists and fall back to the relay otherwise. `PathTracker` reports
a peer online when its first path comes up and offline when its last path goes
down, so path changes are invisible to the engine.

## Sync protocol

Frames (`tacit-core::frame`, `PROTOCOL_VERSION = 2`):

- **Discovery**: `magic(2) | version(1) | group_id(4) | device_id(8) | capability_bits(2) | crc16(2)`
- **Control**: `magic(2) | version(1) | ctrl_type(1) | session_id(8) | payload_len(2) | payload`
- **Data**: `magic(2) | version(1) | flags(1) | doc_id_len(1) | doc_id | actor_id_len(1) | actor_id | seq(4) | kind(1) | payload_len(4) | payload | ref(8) | sig_len(2) | sig`

Decoding is strict (version must match, no trailing bytes) and never panics.
The receiver overrides the self-declared `actor_id` with the authenticated
peer identity.

Flow when two devices connect:

1. Exchange capabilities / peer summaries (frontiers).
2. Push/pull the Meta-Document first (delta from the peer's known frontier,
   snapshot if unknown).
3. Pull blocks on demand. Block data that arrives before the MetaDoc update
   that registers it schedules a fetch instead of being dropped; newly
   registered empty blocks are fetched from every online peer, with a
   background retry (10 s interval, bounded attempts).
4. Changes made while a peer was offline are queued in **store-and-forward**
   and resent when it comes back (changed blocks as full block snapshots,
   meta-document as delta when possible).
5. Acks update the watermarks that gate compaction.

Large snapshots are chunked and reassembled with hard limits (16 pending
checkpoints, 16K chunks, 256 MiB).

## Relay v2

- Server (`RelayServer`): QUIC, ALPN `tacit-relay/2`, one bidirectional stream
  per client, binary length-prefixed protocol (`RelayMessage`: Register,
  Forward, Incoming, PeerOnline/Offline, Ping/Pong…), message size limits,
  connection limit, per-connection token-bucket rate limit and periodic
  cleanup of stale state.
- Admission: group HMAC + Ed25519 device signature + timestamp (±60 s) +
  nonce, with a bounded anti-replay cache that fails closed when full. The
  routing ID is derived from the signing key.
- Client (`RelayTransport`): pins the relay certificate; runs `E2eManager`
  for each peer: Noise_XX handshake carried in relay messages, then a
  stateless transport with explicit `session_id ‖ counter` nonces and a
  128-message replay window, so loss and reordering never desynchronise the
  channel. Messages larger than one relay frame are fragmented (60 KiB
  chunks, at most 4 partial messages per peer).

## Testing

- Unit tests in every crate; property tests (proptest) for convergence.
- End-to-end tests over real sockets: `tacit-tests/tests/network_sync.rs`
  (two/three engines over QUIC, relay fallback, pairing, restart and catch-up),
  `tacit-transport-quic/tests/auth_transport.rs`,
  `tacit-transport-relay/tests/relay_e2e.rs`, stress tests for the relay.
- cargo-fuzz targets in `fuzz/` for frame decoding, relay protocol, relay E2E
  input and pairing payloads.
