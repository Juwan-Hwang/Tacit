# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/) (pre-1.0: minor bumps may break).

## [0.3.0] - 2026-12-16

0.3.0 makes sync efficient and self-healing (deltas instead of snapshots on
reconnect, anti-entropy, multi-hop), fixes two data-loss bugs, adds LAN
discovery, a standalone relay server, optional database encryption and
group-wide revocation.

**Upgrade all devices of a group together.** The frame format (v2) is
unchanged and 0.2 peers ignore the new control messages, but mixed 0.2/0.3
groups are not tested: 0.3 reconnect catch-up relies on digests that a 0.2
peer never answers. Databases are migrated in place (new tables only).

### Fixed (data loss)

- **Local edits lost when the engine was dropped.** Edits are written behind
  (batched), and only the network loop flushed them: an engine that never
  started the network, or was dropped between flushes, lost every edit since
  the last flush. `TacitEngine` now flushes on drop, the network loop flushes
  at least every 2 s, and `flush()` / `ffi_flush()` let the host flush when the
  app goes to the background.
- **Documents lost their block list after a restart.** `open_doc` restored the
  Meta-Document from the newest snapshot row of the document, which was
  usually a *block* snapshot, so after a restart the document showed no blocks
  until a peer re-sent the Meta-Document. It is now restored from its own row.

### Added

- **Delta sync on reconnect.** Devices exchange per-document version-vector
  digests (`SyncDigest`, control type 11) and send exactly the operations the
  other side lacks; full snapshots only when the peer has nothing or its
  vector predates a shallow root. Replaces the full-snapshot push of every
  changed block. Complete version vectors in `tacit-crdt`
  (`version_vector()`, `snapshot_version_vector()`); exporting from a vector
  older than a shallow root now fails instead of producing an unusable update.
- **Anti-entropy.** Every 30 s (jittered) peers compare digest hashes
  (`DigestHashes`, control type 12) and exchange full digests on mismatch, so
  frames lost on a live connection heal without reconnecting.
- **Multi-hop forwarding.** Changes imported from one peer are forwarded to
  the other online peers; line, ring and star topologies converge.
  Superseded store-and-forward entries are retired after a digest exchange.
- **Revocation sync.** `revoke_device` signs a `SignedRevocation` (control
  type 13; Ed25519 over a domain-separated message) that is gossiped to every
  paired device, forwarded across hops and re-announced on every connection,
  so devices that were offline learn it too. Receivers verify signer and
  target keys, then disconnect the device and reject it at authentication.
  Order-independent rules: revocations issued before a device was (re-)paired
  are void; a revoked device cannot revoke others afterwards; mutual
  revocation revokes both; a device revoked only by void records is trusted
  again (`CoreEvent::PeerTrustRestored`). New `trusted_devices()` /
  `ffi_trusted_devices()`, `NodeConfig::revocation_grace`.
- **LAN discovery** (opt-in, `NodeConfig::lan_discovery`): mDNS
  `_tacit._udp.local.` with a TXT tag HMAC-SHA256(device public key, epoch)
  rotated every 10 minutes together with a random instance name; only trusted
  devices are dialled.
- **`tacit-relay` server binary** with flags / `TACIT_RELAY_*` environment
  configuration, `init` and `print-cert` subcommands, graceful shutdown, and a
  Dockerfile.
- **Relay start-time floor**: admission proofs issued before the relay started
  are rejected, closing the replay window a restart used to reopen
  (`RelayServerConfig::reject_proofs_before_start`, default on).
  `RelayServer::shutdown(grace)`.
- **SQLCipher encryption at rest** (opt-in features `tacit-store/sqlcipher`,
  `tacit-store/sqlcipher-vendored-openssl`, `tacit-ffi/sqlcipher`,
  `tacit-ffi/sqlcipher-vendored-openssl`). With `KeyStorage::Secure` the
  database key is a random 256-bit key in secure storage (its name in
  `<db>.keyid`); plaintext databases are migrated and verified before the
  atomic swap.
- Criterion benchmarks `tacit-sync/benches/sync_store.rs` (catch-up delta vs
  snapshot, digests, flush, cold reopen, revocation rules); not a CI gate.
- Tests: in-memory multi-node network over the real wire codec (reconnect
  traffic, lost-frame healing with a control experiment, topologies,
  randomized partitions/loss), restart regression, durability, SQLCipher
  store/engine tests, LAN discovery end to end, revocation rule tests over all
  arrival permutations, revocation engine tests and network tests (propagation
  across hops and to late devices, mutual revocation, re-pairing).
- CI: SQLCipher tests on Linux (system and vendored OpenSSL), Android builds
  with vendored OpenSSL, iOS builds with CommonCrypto, relay Docker image
  smoke test; CI also runs on `improve/**` branches.

### Changed

- New tables `revocations` and `peer_trust_start`; pairing records the time a
  device became trusted.
- `SignedRevocation` frames are accepted from a connection whose peer was
  revoked a moment ago (they are self-authenticating), and a device revoked
  by a gossiped record keeps its connection for `revocation_grace` (2 s) so a
  concurrent revocation it sent still arrives. Local revocations disconnect
  immediately.
- `cargo deny` allows the SQLite "blessing" and WTFPL licenses for
  `sqlcipher-src` only.

### Known limitations

- BLE is still not a data path (presence/OOB codec and BlueZ presence backend
  only); not done in 0.3.
- Revocation stops future sync only; a revoked device keeps what it already
  has, the group relay secret is not rotated, and a device honours a
  revocation only if it knows the revoking device's key. See
  `docs/threat-model.md`.
- No post-quantum cryptography; the relay sees routing metadata.

## [0.2.0] - 2026-12-16

0.2.0 is the first release in which two devices actually sync over a real
network. 0.1.x shipped the engine, the CRDT layer and transport building
blocks, but the QUIC path could not deliver data end to end (frame IDs were
hashed and irreversible), connections were not authenticated, and the relay
end-to-end channel broke permanently on the first lost or reordered message.

**Every wire protocol and the on-disk identity format changed. 0.1.x and 0.2.0
devices cannot talk to each other; upgrade all devices of a group together.**

### Added

- `SyncNode` (`tacit-session`): runs a `SyncSession` on a real authenticated
  QUIC endpoint — inbound handler thread, outbound loop, jittered exponential
  reconnect to known peer addresses, graceful shutdown that flushes dirty
  blocks.
- `MultiPathTransport`: direct QUIC first, relay fallback; path switches are
  invisible to the engine (`PathTracker` reports online on the first path and
  offline on the last).
- `TacitEngine` network API: `start_network` / `stop_network`,
  `add_trusted_device`, `revoke_device`, `connect_peer`,
  `forget_peer_address`, `network_status`, optional relay endpoint
  (`NetworkConfig.relay`), plus UniFFI wrappers.
- Network pairing (`begin_pairing` / `wait_pairing_peer` / `join_pairing` /
  `finish_pairing` / `cancel_pairing`) over a dedicated QUIC endpoint
  (ALPN `tacit-pair/2`).
- Device private keys in platform secure storage (`KeyStorage::Secure`:
  macOS Keychain, Windows Credential Manager, Linux Secret Service, or a
  host-injected `SecretStorage` / `ForeignSecretStorage` on iOS/Android).
- Relay v2 server and client (`tacit-transport-relay`), with device-to-device
  Noise_XX and an explicit-nonce transport through the relay.
- End-to-end test suite over real sockets (`tacit-tests/tests/network_sync.rs`,
  `tacit-transport-relay/tests/relay_e2e.rs`,
  `tacit-transport-quic/tests/auth_transport.rs`), `two_device_sync` example,
  cargo-fuzz targets (`fuzz/`) for frame decoding, the relay protocol and
  admission proofs, relay E2E input, and pairing QR payloads.
- CI on Linux, Windows and macOS (fmt, clippy `-D warnings`, tests), an MSRV
  job, Android (`arm64-v8a`, `x86_64`) and iOS (`aarch64-apple-ios`, simulator)
  builds of `tacit-ffi`, `cargo deny`, and a fuzz build + smoke run.
- `SECURITY.md`, `docs/threat-model.md`, `docs/architecture.md`; README
  rewritten to describe what actually works.

### Changed (breaking)

- **Frame v2** (`PROTOCOL_VERSION = 2`, ALPN `tacit/2`): Data Frame `doc_id`
  / `actor_id` are length-prefixed raw UTF-8 instead of 8-byte SHA-256
  truncations. All decoders are bounds-checked and never panic on hostile
  input. (Based on PR #171.)
- **PeerId** is derived from the device's Ed25519 public key
  (`PeerPubkey::to_peer_id`) and is no longer a host-supplied string.
- **QUIC authentication**: after the TLS 1.3 handshake both sides run
  Noise_XX on the first bidirectional stream with a prologue bound to the TLS
  exporter; only devices in the trusted set are accepted. Previously the
  inbound peer id was a hash of the remote address and nothing was
  authenticated.
- **Pairing v2**: the SAS is 6 digits (rejection sampling, no modulo bias) and
  covers *both* devices' public keys; the responder proves it scanned the QR
  code; both users must confirm. v1's 4-digit SAS did not cover the
  responder's key.
- **Relay v2** (ALPN `tacit-relay/2`): new binary protocol, admission proof
  v2 = group HMAC + Ed25519 device signature + timestamp + nonce (anti-replay
  cache, fail-closed when full). Routing IDs are derived from the signing key,
  so a client cannot register as another device.
- **Relay E2E transport** uses explicit `session_id || counter` nonces with a
  sliding replay window instead of the stateful Noise counter.
- **Identity storage schema**: `device_identity` stores the public identity
  and a per-database `secret_ref`; private-key columns are `NULL` once keys
  live in secure storage.
- Workspace license metadata is `MIT` (matching `LICENSE`); the previous
  `MIT OR Apache-2.0` declaration had no Apache license text behind it.
- MSRV is Rust 1.89 (declared as `rust-version` and checked in CI; it was
  previously declared as 1.96 without being tested).
- Dependencies: rusqlite 0.31 → 0.44 (bundled SQLite 3.54.x), quinn-proto
  0.11.19, rustls 0.23.49, snow 0.10.x, tokio, zstd, serde_json updated for
  RustSec advisories. `cargo deny check` is clean (one documented ignore).

### Fixed

- Block data that overtakes the MetaDoc update registering the block is no
  longer lost: the engine schedules a fetch from the sender and, for newly
  registered empty blocks, from every online peer.
- DocStore cache keyed per document; dirty blocks are flushed before eviction;
  documents and blocks created remotely are instantiated with their kind.
- SQLite transactions no longer use `try_lock` on the connection guard.
- Snapshot reassembly is bounded (pending checkpoints, chunk count and bytes).
- Panics reachable from untrusted input or poisoned locks removed (BLE
  out-of-band payload parsing, SMS transport, multiplexer, session GC).

### Known limitations

See `docs/threat-model.md`. In short: the relay sees routing metadata; relay
paths assume clocks within ±60 s; reconnect catch-up resends changed blocks as
full snapshots; LAN discovery (mDNS/BLE) is not wired into the runtime; no
multi-hop routing, no post-quantum cryptography, no encryption at rest.

### Removed

- The 0.1.x relay transport (`relay_transport.rs`) and its stateful Noise
  session, including the counter-based implicit rekey proposed in PR #171
  (it could not survive message loss and is unnecessary with explicit nonces).

### Migration from 0.1.x

1. Upgrade every device in a group at the same time; mixed groups will not
   connect (ALPN and frame version mismatch fail at the TLS handshake).
2. Open the existing database with `TacitEngine::open_with_storage(path,
   KeyStorage::Secure(..))` (or `platform_secret_storage`). On first open the
   plaintext private keys are written to secure storage, read back and
   verified, and only then removed from SQLite. If any step fails, the
   plaintext copy is kept and the migration retries on the next start.
3. The device's PeerId changes (it is now derived from its public key), so
   devices must be **paired again** with the v2 pairing flow. Document data
   is preserved.
4. Relay operators must deploy the v2 relay server; clients need the relay
   certificate (pinned) and the group relay secret (≥ 16 bytes).

## [0.1.0]

Initial development release: CRDT engine (Loro), Meta-Document / BlockDoc
model, SQLite store, dual-watermark GC, transport abstractions.

[0.3.0]: https://github.com/Juwan-Hwang/Tacit/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/Juwan-Hwang/Tacit/compare/024d4e1...v0.2.0
