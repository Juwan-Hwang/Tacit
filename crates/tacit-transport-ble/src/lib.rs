//! Tacit-transport-ble: Bluetooth Low Energy as an authenticated sync path.
//!
//! Two paired devices in radio range sync over a GATT connection without any
//! network infrastructure. Both devices act as central **and** peripheral; the
//! layers are:
//!
//! | Layer | Module |
//! |---|---|
//! | discovery (rotating keyed tag), connection policy, duty-cycled scanning | [`transport`], [`gatt`] |
//! | hybrid Noise session (same handshake as the relay E2E path), replay window, rekey | [`tacit_link::secure`] |
//! | length-prefixed messages | [`tacit_link::framing`] |
//! | reliable ordered byte stream, flow control, retransmission | [`tacit_link::arq`] |
//! | GATT packets (one characteristic value = one packet) | [`backend`] |
//!
//! Backends:
//!
//! - [`loopback`]: simulated medium (MTU, loss, reordering, disconnects) for tests;
//! - [`host`]: the host app drives its own BLE stack through callbacks (Android);
//! - `bluez` feature, Linux: BlueZ over D-Bus (`bluer`);
//! - `corebluetooth` feature, macOS/iOS: `CBCentralManager` + `CBPeripheralManager`;
//! - `winrt` feature, Windows: `GattServiceProvider`, `BluetoothLEAdvertisementWatcher`,
//!   `GattSession`.
//!
//! **Status: experimental.** Tested end to end over a simulated radio medium and
//! built for every native backend in CI, but not yet verified on real radios.

#![deny(missing_docs)]

pub mod backend;
pub mod gatt;
pub mod host;
mod link;
pub mod loopback;
pub mod transport;

#[cfg(all(feature = "corebluetooth", target_vendor = "apple"))]
pub mod apple;
#[cfg(all(feature = "bluez", target_os = "linux"))]
pub mod bluez;
#[cfg(all(feature = "winrt", target_os = "windows"))]
pub mod winrt;

pub use backend::{
    Advertisement, BackendEvent, BleBackend, BleLink, DeviceHandle, LinkRole, RadioMode, ScanParams,
};
pub use host::{BleHost, HostBleBackend};
pub use link::MAX_ATT_PAYLOAD;
pub use loopback::{LinkConditions, LoopbackBackend, LoopbackMedium};
pub use transport::{BleConfig, BlePeers, BleStats, BleTransport, BLE_SESSION_LABEL};

#[cfg(all(feature = "corebluetooth", target_vendor = "apple"))]
pub use apple::CoreBluetoothBackend;
#[cfg(all(feature = "bluez", target_os = "linux"))]
pub use bluez::BluezBackend;
#[cfg(all(feature = "winrt", target_os = "windows"))]
pub use winrt::WinRtBackend;
