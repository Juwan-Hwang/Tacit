# tacit-store

SQLite persistence for Tacit: a single WAL connection, DAOs for peers, acks, snapshots, checkpoints and per-block sync state, atomic snapshot installs and zstd-compressed blobs.

## Features

- `sqlcipher`: encrypt the database at rest with SQLCipher (bundled; needs OpenSSL's libcrypto on Linux/Android/Windows).
- `sqlcipher-vendored-openssl`: the same, building OpenSSL from source.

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
