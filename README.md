# Tacit

A local-first, end-to-end encrypted sync engine for one user's devices.

Writes land locally and never wait for the network. Devices that the user has
paired face to face sync over authenticated QUIC — on the LAN or across the
internet — and fall back to an untrusted relay when no direct path exists.
Conflicts are resolved by CRDTs ([Loro](https://github.com/loro-dev/loro)).

[![CI](https://github.com/Juwan-Hwang/Tacit/actions/workflows/ci.yml/badge.svg)](https://github.com/Juwan-Hwang/Tacit/actions/workflows/ci.yml)

## Status

**0.2.0 — pre-1.0, suitable for integration and evaluation.** This is the
first release in which two devices actually sync over a real network; it is
covered by end-to-end tests over real sockets on Linux, macOS and Windows, and
the FFI crate builds for Android and iOS in CI. Wire protocols and on-disk
formats may still change before 1.0, and the code has not had an external
security audit. 0.1.x is not wire-compatible (see [CHANGELOG](CHANGELOG.md)).

What works:

- Local-first documents made of independently synced blocks (text, todo
  list, settings, log), with a Meta-Document for order, kind and soft delete.
- Pairing: QR code + 6-digit SAS confirmed on both devices, over a dedicated
  QUIC endpoint.
- Direct sync over QUIC with mutual device authentication (Noise_XX bound to
  the TLS session); only paired devices are accepted.
- Relay fallback with device-to-device end-to-end encryption; the relay
  forwards ciphertext and cannot impersonate devices. Direct ↔ relay path
  switches are transparent.
- Offline edits are queued and delivered on reconnect; devices reconnect to
  known addresses by themselves after restarts.
- Device private keys in the OS keychain (macOS, Windows, Linux Secret
  Service) or a host-provided store on iOS/Android.
- Compaction with Loro shallow snapshots and a dual-watermark GC.

Not yet (see [threat model](docs/threat-model.md) for the security side):

- LAN discovery is not wired into the runtime: peers are reached through
  addresses learned during pairing, `connect_peer`, or the relay. BLE presence
  and mDNS frame codecs exist but are not on the sync path.
- Reconnect catch-up resends changed blocks as full block snapshots, not
  deltas.
- No multi-hop routing, no post-quantum cryptography, no database encryption
  at rest (use platform file encryption or SQLCipher in the host).
- No standalone relay binary yet; host `tacit_transport_relay::RelayServer`
  in your own process.
- The SMS transport is an experimental codec only.

## Quick start

Requirements: Rust **1.89** or newer (MSRV, checked in CI). On Linux the
default `keyring` feature needs `libdbus-1-dev` and `pkg-config`.

```bash
cargo build --workspace
cargo test --workspace

# Two devices syncing over QUIC on localhost, including an offline/restart
# catch-up:
cargo run -p tacit-ffi --example two_device_sync
```

### Using the engine

```rust
use std::sync::Arc;
use tacit_ffi::{KeyStorage, NetworkConfig, TacitEngine};

// Production: platform secure storage for the device keys
// (tacit_ffi::platform_secret_storage, or a host SecretStorage on mobile).
let keys = Arc::new(tacit_crypto::InMemoryStorage::new());
let engine = TacitEngine::open_with_storage("device.db", KeyStorage::Secure(keys))?;

// Local-first editing: never waits for the network.
engine.create_document("journal".into(), "note".into())?;
engine.create_block("journal".into(), "today".into(), "text".into())?;
engine.apply_user_edit("journal".into(), "today".into(), b"Hello".to_vec())?;

// Pair once (QR + SAS): begin_pairing / join_pairing / wait_pairing_peer /
// finish_pairing. Then start networking; sync runs in the background.
let addr = engine.start_network(NetworkConfig {
    listen_addr: "0.0.0.0:0".parse()?,
    group_id: "my-devices".into(),
    relay: None, // Some(RelayEndpoint { addr, cert_der, secret }) for fallback
    node: None,
})?;
println!("listening on {addr}; status: {:?}", engine.network_status()?);
```

Bindings for Kotlin, Swift and Python are generated with UniFFI:
`cargo run -p tacit-bindgen -- --help`.

### Mobile builds

```bash
# Android (needs the NDK and cargo-ndk)
cargo ndk -t arm64-v8a --platform 24 build -p tacit-ffi --release
# iOS (on macOS)
rustup target add aarch64-apple-ios
IPHONEOS_DEPLOYMENT_TARGET=13.0 cargo build -p tacit-ffi --target aarch64-apple-ios --release
```

On mobile the host must provide key storage (`ForeignSecretStorage` backed by
iOS Keychain / Android Keystore), request network permissions, and pause or
resume the network with the app lifecycle.

## Crates

| Crate | Role |
|---|---|
| `tacit-core` | IDs, wire frames (v2), Frontier, HLC, events, errors |
| `tacit-crdt` | Loro wrapper, Meta-Document, BlockDoc, LRU cache |
| `tacit-store` | SQLite (WAL): identity, peers, acks, snapshots, checkpoints |
| `tacit-crypto` | Ed25519 identity, Noise, pairing v2 / SAS, secret storage |
| `tacit-transport` | `SyncTransport` trait, frame codec, multiplexer, reassembly |
| `tacit-transport-quic` | Authenticated QUIC transport and pairing endpoint |
| `tacit-transport-relay` | Relay v2 server and client, device-to-device E2E |
| `tacit-transport-ble` | BLE presence hints (mock and BlueZ backends) |
| `tacit-transport-sms` | Data-SMS codec (experimental) |
| `tacit-sync` | SyncEngine, DocStore, store-and-forward, GC |
| `tacit-session` | `SyncSession`, `SyncNode` runtime, multipath transport |
| `tacit-ffi` | `TacitEngine` API, UniFFI exports |
| `tacit-bindgen` | UniFFI binding generator CLI |
| `tacit-tests` | Integration, network end-to-end, convergence, security, stress tests |

Design details: [docs/architecture.md](docs/architecture.md).

## Security summary

- Device identity is an Ed25519 key; trust is established only by pairing
  with a 6-digit SAS that covers both devices' keys.
- Direct links: QUIC/TLS 1.3 plus Noise_XX with TLS-exporter channel binding;
  unpaired or revoked devices are rejected.
- Relay links: the relay is untrusted. Admission needs the group secret and a
  device signature (with anti-replay); content is end-to-end encrypted between
  devices with a replay window.
- The relay does see routing metadata (who talks to whom, sizes, timing,
  online state), relay paths assume clocks within ±60 s, and there is no
  post-quantum protection. Read [docs/threat-model.md](docs/threat-model.md)
  before relying on Tacit.
- All wire decoders are bounds-checked and fuzzed (`fuzz/`); `cargo deny`
  runs in CI.

Report vulnerabilities privately — see [SECURITY.md](SECURITY.md).

## Development

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
cargo +nightly fuzz run frame_decode     # needs cargo-fuzz
```

CI runs all of the above on Linux, Windows and macOS, plus an MSRV check and
Android/iOS builds of `tacit-ffi`.

## License

MIT — Copyright (c) 2026 Juwan Hwang. See [LICENSE](LICENSE).
