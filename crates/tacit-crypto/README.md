# tacit-crypto

Device identity and cryptography for Tacit: Ed25519 device keys and signatures, hybrid post-quantum Noise handshakes (`XXpsk3` with an ML-KEM-768 secret as the PSK), session keys, and pluggable secret storage for device keys.

## Features

- `keyring`: store device keys in the platform keychain (macOS Keychain, Windows Credential Manager, Linux secret-service; the latter needs `libdbus-1-dev` and `pkg-config` to build).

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
