# tacit-transport-ble

> **Experimental.** The BLE protocol (discovery, GATT link, hybrid-Noise
> session, ARQ stream) is tested end to end over a simulated radio medium, and
> the native backends are compiled in CI, but **none of it has been verified on
> real radios yet**. Expect bugs on real hardware; do not rely on BLE as your
> only sync path.

Bluetooth Low Energy sync transport for Tacit. Paired devices find each other by a rotating keyed tag and sync over a GATT link (both devices act as central and peripheral) that carries a hybrid-Noise session over a reliable ARQ stream.

## Backends and features

- default: platform-neutral transport, a simulated `LoopbackBackend` for tests and a `HostBleBackend` driven by the host app (Android; Kotlin reference in the repository's `bindings/android/`).
- `bluez`: Linux, BlueZ over D-Bus (needs `libdbus-1-dev` at build time and `bluetoothd` at run time).
- `corebluetooth`: macOS / iOS, CoreBluetooth.
- `winrt`: Windows, WinRT Bluetooth LE APIs.

The docs.rs build documents the default feature set only.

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
