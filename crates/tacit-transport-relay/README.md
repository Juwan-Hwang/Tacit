# tacit-transport-relay

Relay fallback for Tacit when two devices have no direct path: the relay server (admission, routing, rate limits) and the `RelayTransport` client. Devices run an end-to-end hybrid-Noise session through the relay, which only routes padded ciphertext by device identity and can neither read nor forge sync traffic.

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
