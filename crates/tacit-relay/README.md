# tacit-relay

Standalone relay server for Tacit. It forwards end-to-end encrypted frames between a user's devices when they have no direct path; it sees only padded ciphertext and stable per-device routing IDs. The repository has a Dockerfile (`crates/tacit-relay/Dockerfile`, built from the repository root).

## Install

```bash
cargo install tacit-relay
tacit-relay --help
```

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
