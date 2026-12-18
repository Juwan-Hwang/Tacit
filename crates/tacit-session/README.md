# tacit-session

Wires the Tacit sync engine to its transports and provides the networked `SyncNode` runtime: direct QUIC, relay fallback, BLE and (feature `sms`) SMS as a multipath set chosen per frame, plus opt-in mDNS LAN discovery of paired devices.

## Features

- `sms`: enable SMS as a last-resort path (experimental; also needs `NodeConfig::sms`).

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
