//! Bluetooth LE for the host app: settings, the host-driven backend
//! (Android), and the native backends compiled in by cargo features.
//!
//! Two ways to give the node a BLE stack:
//!
//! - **Native** (`FfiBleConfig::native = true`): the backend built into this
//!   library by a cargo feature — `ble-bluez` (Linux), `ble-corebluetooth`
//!   (macOS / iOS), `ble-winrt` (Windows). Nothing to implement in the host.
//! - **Host-driven** (Android, or any platform whose BLE stack is only
//!   reachable from the host language): the host implements [`ForeignBleHost`],
//!   wraps it in a [`BleHostBridge`] and registers it with
//!   `TacitEngine::ffi_set_ble_host` before starting the network. Its BLE
//!   callbacks go to the bridge's `on_*` methods. A reference Kotlin
//!   implementation is in `bindings/android/`.
//!
//! Everything above the radio (discovery policy, encryption, authentication,
//! reliability) runs in Rust either way.

use std::sync::Arc;

use tacit_core::{CoreError, CoreResult};
use tacit_transport_ble::{BleBackend, BleConfig, BleHost, HostBleBackend, RadioMode};

/// Advertising / scanning duty cycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiRadioMode {
    /// Lowest power (advertising ≈ 1 s, scan window ≈ 10 %).
    LowPower,
    /// Medium (≈ 250 ms, ≈ 25 %).
    Balanced,
    /// Fastest discovery (≈ 100 ms, continuous scan). Use briefly.
    LowLatency,
}

impl From<FfiRadioMode> for RadioMode {
    fn from(m: FfiRadioMode) -> Self {
        match m {
            FfiRadioMode::LowPower => Self::LowPower,
            FfiRadioMode::Balanced => Self::Balanced,
            FfiRadioMode::LowLatency => Self::LowLatency,
        }
    }
}

/// BLE path settings (FFI).
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiBleConfig {
    /// Use the native backend compiled into the library instead of a
    /// registered [`BleHostBridge`].
    pub native: bool,
    /// Advertising duty cycle.
    pub advertise_mode: FfiRadioMode,
    /// Scanning duty cycle while a scan window is open.
    pub scan_mode: FfiRadioMode,
    /// Simultaneous BLE links at most (0 = default).
    pub max_links: u32,
}

impl FfiBleConfig {
    pub(crate) fn to_config(&self) -> BleConfig {
        let mut c = BleConfig {
            advertise_mode: self.advertise_mode.into(),
            scan_mode: self.scan_mode.into(),
            ..BleConfig::default()
        };
        if self.max_links > 0 {
            c.max_links = self.max_links as usize;
        }
        c
    }
}

/// An advertisement the host should broadcast.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiBleAdvertisement {
    /// The Tacit service UUID (canonical string form).
    pub service_uuid: String,
    /// The rotating tag, advertised as a second 128-bit service UUID.
    pub tag_uuid: String,
    /// Duty cycle.
    pub mode: FfiRadioMode,
}

/// A scan the host should run.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiBleScan {
    /// Report only advertisements carrying this service UUID.
    pub service_uuid: String,
    /// Duty cycle.
    pub mode: FfiRadioMode,
}

fn mode_from_code(c: u8) -> FfiRadioMode {
    match c {
        2 => FfiRadioMode::LowLatency,
        1 => FfiRadioMode::Balanced,
        _ => FfiRadioMode::LowPower,
    }
}

/// What Rust asks of the host's BLE stack. Every method must return quickly
/// (they are called on Tacit's network threads); results of asynchronous
/// operations go to the [`BleHostBridge`] callbacks. String results: empty =
/// success, otherwise a short error.
///
/// Contract (the same as `tacit_transport_ble::host`):
///
/// - `start_gatt_server`: add the Tacit service (RX characteristic: write and
///   write-without-response; TX characteristic: notify, with CCCD). When a
///   central subscribes to TX, call `on_central_subscribed` with the negotiated
///   ATT MTU − 3 and use the returned link id for that central. RX writes go to
///   `on_packet`; a disconnect to `on_link_closed`.
/// - `set_advertising` / `set_scanning`: start, change or (with `None`) stop.
///   Scan results go to `on_discovered`.
/// - `connect(device, link_id)`: connect as central, request MTU 517, discover
///   the service, enable TX notifications, then `on_link_opened` (or
///   `on_connect_failed`). TX notifications go to `on_packet`.
/// - `send_packet`: write RX (central) or notify TX (peripheral); return
///   `false` while the stack is busy and call `on_ready` when it can take the
///   next packet.
/// - `close_link`: disconnect (do not call `on_link_closed` for it).
#[uniffi::export(with_foreign)]
pub trait ForeignBleHost: Send + Sync {
    /// Register the Tacit GATT service.
    fn start_gatt_server(&self) -> String;
    /// Start, change or stop (`None`) advertising.
    fn set_advertising(&self, adv: Option<FfiBleAdvertisement>) -> String;
    /// Start, change or stop (`None`) scanning.
    fn set_scanning(&self, scan: Option<FfiBleScan>) -> String;
    /// Connect to `device` as central; complete with `on_link_opened` /
    /// `on_connect_failed` for `link_id`.
    fn connect(&self, device: String, link_id: u64) -> String;
    /// Send one packet on a link; `false` = busy, retry after `on_ready`.
    fn send_packet(&self, link_id: u64, packet: Vec<u8>) -> bool;
    /// Disconnect one link.
    fn close_link(&self, link_id: u64);
    /// Stop advertising, scanning and the GATT server; disconnect everything.
    fn stop(&self);
}

fn result(s: String) -> Result<(), String> {
    if s.is_empty() {
        Ok(())
    } else {
        Err(s)
    }
}

struct ForeignBleAdapter(Arc<dyn ForeignBleHost>);

impl BleHost for ForeignBleAdapter {
    fn start_gatt_server(&self) -> Result<(), String> {
        result(self.0.start_gatt_server())
    }
    fn set_advertising(&self, adv: Option<(String, String, u8)>) -> Result<(), String> {
        result(
            self.0
                .set_advertising(adv.map(|(service_uuid, tag_uuid, m)| FfiBleAdvertisement {
                    service_uuid,
                    tag_uuid,
                    mode: mode_from_code(m),
                })),
        )
    }
    fn set_scanning(&self, scan: Option<(String, u8)>) -> Result<(), String> {
        result(
            self.0
                .set_scanning(scan.map(|(service_uuid, m)| FfiBleScan {
                    service_uuid,
                    mode: mode_from_code(m),
                })),
        )
    }
    fn connect(&self, device: String, link_id: u64) -> Result<(), String> {
        result(self.0.connect(device, link_id))
    }
    fn send_packet(&self, link_id: u64, packet: Vec<u8>) -> bool {
        self.0.send_packet(link_id, packet)
    }
    fn close_link(&self, link_id: u64) {
        self.0.close_link(link_id);
    }
    fn stop(&self) {
        self.0.stop();
    }
}

/// The host's BLE stack as seen by Tacit, plus the callbacks the host calls.
/// All `on_*` methods are non-blocking and may be called from any thread.
#[derive(uniffi::Object)]
pub struct BleHostBridge {
    backend: HostBleBackend,
}

#[uniffi::export]
impl BleHostBridge {
    /// Wrap the host's implementation.
    #[uniffi::constructor]
    pub fn new(host: Arc<dyn ForeignBleHost>) -> Arc<Self> {
        Arc::new(Self {
            backend: HostBleBackend::new(Arc::new(ForeignBleAdapter(host))),
        })
    }

    /// An advertisement was seen: every advertised 128-bit service UUID (as
    /// strings) and the service data of the Tacit service UUID, if any.
    pub fn on_discovered(
        &self,
        device: String,
        service_uuids: Vec<String>,
        service_data: Option<Vec<u8>>,
        rssi: Option<i16>,
    ) {
        self.backend
            .on_discovered(device, service_uuids, service_data, rssi);
    }

    /// A central subscribed to TX on our GATT server; returns its link id.
    pub fn on_central_subscribed(&self, device: String, mtu: u32) -> u64 {
        self.backend.on_central_subscribed(device, mtu)
    }

    /// A `connect` completed; `mtu` is the negotiated ATT MTU − 3.
    pub fn on_link_opened(&self, link_id: u64, mtu: u32) {
        self.backend.on_link_opened(link_id, mtu);
    }

    /// A `connect` failed.
    pub fn on_connect_failed(&self, link_id: u64, reason: String) {
        self.backend.on_connect_failed(link_id, reason);
    }

    /// A packet arrived on a link (RX write or TX notification).
    pub fn on_packet(&self, link_id: u64, packet: Vec<u8>) {
        self.backend.on_packet(link_id, packet);
    }

    /// The stack can take the next packet on this link.
    pub fn on_ready(&self, link_id: u64) {
        self.backend.on_ready(link_id);
    }

    /// A link disconnected.
    pub fn on_link_closed(&self, link_id: u64) {
        self.backend.on_link_closed(link_id);
    }

    /// The adapter was switched on/off, or Bluetooth permission changed.
    pub fn on_adapter_changed(&self, powered: bool) {
        self.backend.on_adapter_changed(powered);
    }
}

impl BleHostBridge {
    pub(crate) fn backend(&self) -> Arc<dyn BleBackend> {
        Arc::new(self.backend.clone())
    }
}

/// The native backend compiled into this library, if any.
pub(crate) fn native_backend() -> CoreResult<Arc<dyn BleBackend>> {
    #[cfg(all(feature = "ble-bluez", target_os = "linux"))]
    {
        return Ok(Arc::new(tacit_transport_ble::BluezBackend::new()));
    }
    #[cfg(all(feature = "ble-corebluetooth", target_vendor = "apple"))]
    {
        return Ok(Arc::new(tacit_transport_ble::CoreBluetoothBackend::new()));
    }
    #[cfg(all(feature = "ble-winrt", target_os = "windows"))]
    {
        return Ok(Arc::new(tacit_transport_ble::WinRtBackend::new()));
    }
    #[allow(unreachable_code)]
    Err(CoreError::Config(
        "no native BLE backend in this build (features ble-bluez / ble-corebluetooth / ble-winrt)"
            .into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;

    #[derive(Default)]
    struct Recorder {
        calls: Mutex<Vec<String>>,
    }

    impl ForeignBleHost for Recorder {
        fn start_gatt_server(&self) -> String {
            self.calls.lock().push("gatt".into());
            String::new()
        }
        fn set_advertising(&self, adv: Option<FfiBleAdvertisement>) -> String {
            self.calls
                .lock()
                .push(format!("adv {:?}", adv.map(|a| a.mode)));
            String::new()
        }
        fn set_scanning(&self, scan: Option<FfiBleScan>) -> String {
            self.calls.lock().push(format!("scan {}", scan.is_some()));
            "denied".into()
        }
        fn connect(&self, device: String, link_id: u64) -> String {
            self.calls
                .lock()
                .push(format!("connect {device} {link_id}"));
            String::new()
        }
        fn send_packet(&self, _link_id: u64, _packet: Vec<u8>) -> bool {
            true
        }
        fn close_link(&self, link_id: u64) {
            self.calls.lock().push(format!("close {link_id}"));
        }
        fn stop(&self) {
            self.calls.lock().push("stop".into());
        }
    }

    #[test]
    fn adapter_maps_modes_and_errors() {
        let rec = Arc::new(Recorder::default());
        let a = ForeignBleAdapter(rec.clone());
        assert!(a.start_gatt_server().is_ok());
        assert!(a.set_advertising(Some(("s".into(), "t".into(), 2))).is_ok());
        assert_eq!(a.set_scanning(Some(("s".into(), 0))), Err("denied".into()));
        a.close_link(4);
        let calls = rec.calls.lock().clone();
        assert_eq!(
            calls,
            vec![
                "gatt".to_string(),
                "adv Some(LowLatency)".into(),
                "scan true".into(),
                "close 4".into()
            ]
        );
    }

    #[test]
    fn config_conversion() {
        let c = FfiBleConfig {
            native: false,
            advertise_mode: FfiRadioMode::Balanced,
            scan_mode: FfiRadioMode::LowLatency,
            max_links: 3,
        }
        .to_config();
        assert_eq!(c.advertise_mode, RadioMode::Balanced);
        assert_eq!(c.scan_mode, RadioMode::LowLatency);
        assert_eq!(c.max_links, 3);
    }

    #[test]
    fn bridge_wraps_the_host() {
        let bridge = BleHostBridge::new(Arc::new(Recorder::default()));
        assert_eq!(bridge.backend().name(), "host");
        // Callbacks before the network starts are ignored without panicking.
        bridge.on_packet(1, vec![1, 2, 3]);
        bridge.on_ready(1);
        bridge.on_link_closed(1);
        bridge.on_adapter_changed(true);
    }
}
