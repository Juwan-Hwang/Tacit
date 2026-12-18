# tacit-transport-quic

Direct LAN/WAN transport for Tacit over QUIC ([quinn](https://github.com/quinn-rs/quinn)): TLS 1.3 restricted to X25519MLKEM768, mutual device authentication with Noise bound to the TLS session, and the face-to-face pairing endpoint. Only paired devices are accepted.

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
