# tacit-ffi

The Tacit engine API, exposed to Kotlin and Swift through [UniFFI](https://github.com/mozilla/uniffi-rs) and usable directly from Rust (`TacitEngine`): local-first documents and blocks, pairing (QR + SAS), networking, and an event bridge to the host app.

## Features

- `keyring` (default): keep device keys in the desktop platform keychain (macOS Keychain, Windows Credential Manager, Linux Secret Service).
- `sqlcipher`, `sqlcipher-vendored-openssl`: encrypt the database at rest.
- `ble-bluez`, `ble-corebluetooth`, `ble-winrt`: native BLE backends (experimental).
- `sms`: SMS as a last-resort path (experimental, off by default).

See the [repository README](https://github.com/Juwan-Hwang/Tacit#readme) for a quick start.

## Part of Tacit

This crate is one layer of [Tacit](https://github.com/Juwan-Hwang/Tacit), a
local-first, end-to-end encrypted sync engine for one user's devices. Most
applications depend on [`tacit-ffi`](https://crates.io/crates/tacit-ffi) (the
engine API) rather than on this crate directly. The architecture, protocol and
threat model are documented in the repository's `docs/` directory.

Wire formats and the on-disk schema are fixed identifiers with no negotiation
or migrations in 0.x: all of a user's devices must run the same version.

## License

MIT. See [LICENSE](https://github.com/Juwan-Hwang/Tacit/blob/main/LICENSE).
