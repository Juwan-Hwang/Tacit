# tacit-transport-sms

> **Experimental.** The SMS path is tested end to end over a simulated
> carrier (loss, duplication, reordering), but **it has not been verified on
> real SIMs or carrier networks yet**. Every SMS costs money and exposes phone
> numbers, timing and volume to carriers; the path is off by default and
> bounded by hourly/daily cost caps.

SMS as the last-resort sync path for Tacit: segmented data SMS or a base64 text fallback, ACK/NACK retransmission, in-order delivery, a hybrid-Noise session with a timestamped handshake, and hourly/daily cost caps and abuse limits. The host app supplies its SMS stack through the `SmsHost` trait.

Enable it through the `sms` feature of `tacit-session` / `tacit-ffi` plus the node's SMS setting; both are off by default.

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
