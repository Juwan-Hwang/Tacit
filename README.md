# Tacit

A local-first, end-to-end encrypted sync engine for one user's devices.

Writes land locally and never wait for the network. Devices that the user has
paired face to face sync over authenticated QUIC — on the LAN or across the
internet — over Bluetooth LE when they are near each other without a network,
through an untrusted relay when no direct path exists, and, as an opt-in last
resort, over SMS.
Conflicts are resolved by CRDTs ([Loro](https://github.com/loro-dev/loro)).

[![CI](https://github.com/Juwan-Hwang/Tacit/actions/workflows/ci.yml/badge.svg)](https://github.com/Juwan-Hwang/Tacit/actions/workflows/ci.yml)

## Status

Tacit is published on [crates.io](https://crates.io/crates/tacit-core)
(current release 0.1.1); `main` may be ahead of the latest release. Devices
sync over a real network, with end-to-end tests over real sockets on Linux,
macOS and Windows, and the core crates' tests also run on an Android emulator
and an iOS simulator in CI (including SQLCipher). Wire formats and the
on-disk schema are fixed identifiers with no negotiation and no migrations:
when they change, all devices change together and databases start fresh. The
protocol is specified in [docs/protocol.md](docs/protocol.md).

What works:

- Local-first documents made of independently synced blocks (text, todo
  list, settings, log), with a Meta-Document for order, kind and soft delete.
  Local edits are persisted at least every 2 s while the network runs, on
  `flush()`, on `stop_network` and when the engine is dropped.
- Pairing: QR code + 6-digit SAS confirmed on both devices, over a dedicated
  QUIC endpoint.
- **Hybrid post-quantum key exchange everywhere**: TLS 1.3 restricted to
  X25519MLKEM768, and every Noise handshake (direct, pairing, relay E2E) is
  `XXpsk3` with an ML-KEM-768 secret as the PSK.
- Direct sync over QUIC with mutual device authentication (Noise bound to
  the TLS session); only paired devices are accepted.
- **Delta sync**: on reconnect devices exchange version-vector digests and
  send only the operations the other side lacks; periodic **anti-entropy**
  heals frames lost on a live connection; changes are **forwarded across
  hops**, so devices that are not directly connected still converge.
- **LAN discovery** (opt-in, `NodeConfig::lan_discovery`): paired devices
  find each other over mDNS with a rotating keyed tag; unpaired devices are
  never dialled.
- Relay fallback with device-to-device end-to-end encryption; the relay
  forwards padded ciphertext (optional cover traffic) and cannot impersonate
  devices. Standalone **`tacit-relay`** server binary and Dockerfile.
- **Bluetooth LE** (opt-in, `NodeConfig::ble`): paired devices find each other
  by a rotating keyed tag and sync over a GATT link (both devices act as
  central and peripheral) carrying a hybrid-Noise session over a reliable ARQ
  stream. Backends: BlueZ (Linux), CoreBluetooth (macOS/iOS), WinRT
  (Windows), and a host-driven backend for Android (Kotlin reference in
  `bindings/android/`).
- **SMS as a last resort** (cargo feature `sms` + `NodeConfig::sms`, both off
  by default): segmented data SMS or a base64 text fallback, ACK/NACK
  retransmission, in-order delivery, a hybrid-Noise session with a timestamped
  handshake, hourly/daily cost caps and abuse limits. Used only after a device
  has had no other path for a while and something changed locally.
- **Multipath**: direct → BLE → relay → SMS, chosen per frame; path changes
  are invisible to the engine, which sees a device online while any path is
  up.
- **Revocation sync**: `revoke_device` signs a revocation that spreads to all
  paired devices (also across hops and to devices that were offline), which
  disconnect the revoked device and reject it from then on. Ordering uses
  Lamport clocks; conflict rules cover mutual revocation and re-pairing.
- **Group key rotation** after a revocation: a new key reaches only the
  remaining devices, the relay admission secret derived from it replaces the
  old one (the relay evicts connections that used the retired secret), and
  remaining links are re-keyed.
- Device private keys in the OS keychain (macOS, Windows, Linux Secret
  Service) or a host-provided store on iOS/Android.
- **Database encryption at rest** (opt-in `sqlcipher` feature): SQLCipher
  with a random key kept in secure storage.
- Compaction with Loro shallow snapshots and a dual-watermark GC.

Limits (details in the [threat model](docs/threat-model.md)):

- Revocation cannot take back data a device already synced, and is honoured
  only by devices that know the revoking device. Excluding a revoked device
  from the relay needs the relay operator to retire the old admission secret.
- The relay still sees stable per-device routing IDs, padded sizes, timing and
  online state; hiding them would need relay identity rotation with anonymous
  credentials, which Tacit does not have.
- Authentication is classical (Ed25519 / X25519); only key exchange is
  post-quantum.
- BLE advertisements let anyone who knows a device's public key — including
  devices revoked later — notice when it is nearby; SMS exposes phone numbers,
  timing and volume to carriers and costs money within the configured caps.
  iOS limits background BLE discovery and has no SMS API.
- The BLE and SMS protocols are tested end to end over simulated media; the
  platform BLE backends and the Android reference hosts are built in CI but
  have not run against real radios or SIMs there.

## Quick start

Requirements: Rust **1.101** or newer (MSRV, checked in CI). On Linux the
default `keyring` feature talks to the Secret Service over D-Bus in pure Rust,
so it needs no system libraries; the optional BlueZ backend (`ble-bluez`) needs
`libdbus-1-dev` and `pkg-config`.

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

LAN discovery: pass `node: Some(tacit_session::NodeConfig { lan_discovery:
Some(Default::default()), ..Default::default() })`.

Bluetooth LE: set `NodeConfig::ble` to a `tacit_session::BleNodeConfig` with
a backend (`tacit_transport_ble::BluezBackend`, `CoreBluetoothBackend`,
`WinRtBackend` behind the `bluez` / `corebluetooth` / `winrt` features, or a
`HostBleBackend` driven by the app). Through the FFI, set
`FfiNetworkConfig.ble`; with `native = true` the backend compiled in by
`tacit-ffi`'s `ble-bluez` / `ble-corebluetooth` / `ble-winrt` feature is used,
otherwise register a `BleHostBridge` with `ffi_set_ble_host` first.

SMS: build with `--features sms`, register an SMS host (`ffi_set_sms_host`,
or `SmsNodeConfig::host` in Rust), set `FfiNetworkConfig.sms` /
`NodeConfig::sms` with the trusted devices' phone numbers, and pass every
received SMS to `ffi_sms_received`. See `bindings/android/README.md` for the
Android manifest entries and permissions. Revoke a device with
`engine.revoke_device(&peer_id)`; `engine.trusted_devices()` lists the current
set. Call `engine.flush()` when the app moves to the background.

Encryption at rest: build `tacit-ffi` with `--features sqlcipher` (system
OpenSSL `libcrypto` on Linux/Windows/Android, CommonCrypto on Apple) or
`--features sqlcipher-vendored-openssl` (builds OpenSSL; recommended for
Android), and open the engine with `KeyStorage::Secure`.

Bindings for Kotlin, Swift and Python are generated with UniFFI:
`cargo run -p tacit-bindgen -- --help`.

- **iOS / macOS (Swift)**: `bindings/ios/` is a Swift Package with the
  generated Swift bindings (committed), a script that builds `tacit-ffi` for
  iOS, the iOS Simulator and macOS into `TacitFFI.xcframework`, and XCTest
  tests run in CI on macOS and an iOS Simulator. See
  [bindings/ios/README.md](bindings/ios/README.md).
- **Android (Kotlin)**: `bindings/android/` holds the Kotlin reference hosts
  for BLE and SMS; the Kotlin bindings are generated at build time. See
  [bindings/android/README.md](bindings/android/README.md).

BLE and SMS are experimental in every binding. BLE on iOS has not been
verified on real hardware, and iOS has no SMS API.

### Mobile builds

```bash
# Android (needs the NDK and cargo-ndk)
cargo ndk -t arm64-v8a --platform 24 build -p tacit-ffi --release
# ... with database encryption
ANDROID_NDK_ROOT=$ANDROID_NDK_HOME cargo ndk -t arm64-v8a --platform 24 build -p tacit-ffi --features sqlcipher-vendored-openssl --release
# iOS (on macOS)
rustup target add aarch64-apple-ios
IPHONEOS_DEPLOYMENT_TARGET=13.0 cargo build -p tacit-ffi --target aarch64-apple-ios --release
# iOS + iOS Simulator + macOS XCFramework for the Swift Package (on macOS)
bindings/ios/scripts/build-xcframework.sh
```

### Relay server

```bash
cargo install --path crates/tacit-relay      # or: docker build -f crates/tacit-relay/Dockerfile .
tacit-relay init --cert relay-cert.der --key relay-key.der
tacit-relay print-cert --cert relay-cert.der # certificate clients pin
echo <hex admission secret> > secrets.txt     # ffi_relay_admission_secret_hex()
tacit-relay --listen 0.0.0.0:4433 --secret-file secrets.txt
```

The secret file holds one hex secret per line and is re-read when it changes.
After a revocation the devices emit `GroupKeyRotated`: add the new secret as a
line, and remove the old one once the relay's log ("connections per admission
secret") shows no connection left on it — the relay then evicts whoever still
uses it.

`tacit-relay --help` lists all options (limits, timeouts; each also settable
through a `TACIT_RELAY_*` environment variable).

On mobile the host must provide key storage (`ForeignSecretStorage` backed by
iOS Keychain / Android Keystore), request network permissions, and pause or
resume the network with the app lifecycle.

## Crates

| Crate | Role |
|---|---|
| `tacit-core` | IDs, wire frames, Frontier, HLC, events, errors |
| `tacit-crdt` | Loro wrapper, Meta-Document, BlockDoc, version vectors, LRU cache |
| `tacit-store` | SQLite (WAL): identity, peers, acks, snapshots, checkpoints, revocations; optional SQLCipher |
| `tacit-crypto` | Ed25519 identity, hybrid Noise + ML-KEM-768, pairing / SAS, secret storage |
| `tacit-transport` | `SyncTransport` trait, frame codec, multiplexer, reassembly |
| `tacit-transport-quic` | Authenticated QUIC transport and pairing endpoint |
| `tacit-transport-relay` | Relay server and client, device-to-device E2E, padding, cover traffic |
| `tacit-relay` | Standalone relay server binary |
| `tacit-link` | Link-layer session (hybrid Noise, replay window, rekey), ARQ byte stream, framing for BLE and SMS |
| `tacit-transport-ble` | BLE transport: tag discovery, GATT links; BlueZ, CoreBluetooth, WinRT, host-driven and simulated backends |
| `tacit-transport-sms` | SMS last-resort transport: segment codec, reliability, cost caps, simulated carrier |
| `tacit-sync` | SyncEngine, DocStore, digests / anti-entropy, store-and-forward, revocation rules, group key rotation, GC |
| `tacit-session` | `SyncSession`, `SyncNode` runtime, N-path multipath transport, LAN discovery |
| `tacit-ffi` | `TacitEngine` API, UniFFI exports |
| `tacit-bindgen` | UniFFI binding generator CLI |
| `tacit-tests` | Integration, network end-to-end, convergence, security, stress tests |

Design details: [docs/architecture.md](docs/architecture.md); wire protocol:
[docs/protocol.md](docs/protocol.md).

## Security summary

- Device identity is an Ed25519 key; trust is established only by pairing
  with a 6-digit SAS that covers both devices' keys.
- Direct links: QUIC/TLS 1.3 (X25519MLKEM768 only) plus hybrid Noise with
  TLS-exporter channel binding; unpaired or revoked devices are rejected.
  Revocations are signed and synced to every paired device, and trigger a
  group key rotation.
- Data at rest is plaintext SQLite unless the `sqlcipher` feature is on.
- BLE and SMS links: the same hybrid Noise handshake, with fresh nonces from
  both sides (BLE) or a timestamp and nonce (SMS) against replay; only paired
  devices are ever connected to, and SMS from unknown numbers are dropped
  unread.
- Relay links: the relay is untrusted. Admission needs the group secret and a
  device signature (with anti-replay); content is end-to-end encrypted between
  devices with a replay window.
- The relay does see routing metadata (who talks to whom, padded sizes,
  timing, online state) and relay paths assume clocks within ±60 s. Read
  [docs/threat-model.md](docs/threat-model.md) before relying on Tacit.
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
cargo bench -p tacit-sync                # criterion benchmarks (not gated)
```

CI runs fmt, clippy (default and all features), tests on Linux, Windows and
macOS, SQLCipher tests, an MSRV check, Android/iOS builds of `tacit-ffi`
(with and without SQLCipher), builds of the BLE backends for macOS, iOS,
Windows and Android (with SMS), a Kotlin compile of the Android reference
hosts, the Swift Package (XCFramework build, a check that the committed Swift
bindings are current, `swift test` on macOS and the XCTest suite on an iOS
simulator), test binaries on an Android emulator and an iOS simulator, `cargo
deny`, a relay Docker image smoke test and a 60 s fuzz smoke run per target; a
nightly workflow fuzzes longer.

## License

MIT — Copyright (c) 2026 Juwan Hwang. See [LICENSE](LICENSE).
