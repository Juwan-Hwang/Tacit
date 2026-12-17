//! The platform interface: what a BLE stack must provide to Tacit.
//!
//! A backend owns the radio: it runs the GATT server of the
//! [Tacit service](crate::gatt) (peripheral role), advertises, scans and opens
//! GATT client connections (central role). Each connection — in either role — is
//! handed to the transport as a [`BleLink`]: a bounded packet pipe plus a
//! cancellation token. Everything above (reliability, encryption,
//! authentication, discovery policy) is platform independent.
//!
//! Backends: [`crate::loopback`] (simulated, for tests), [`crate::host`]
//! (driven by the host app through callbacks, used on Android), and behind
//! cargo features `bluez` (Linux), `corebluetooth` (macOS/iOS) and `winrt`
//! (Windows).

use std::time::Duration;

use async_trait::async_trait;
use tacit_core::CoreResult;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Platform handle of a remote device: a Bluetooth address on Linux, Android
/// and Windows, the `CBPeripheral` identifier on Apple platforms. Valid only for
/// the backend that produced it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DeviceHandle(pub String);

impl std::fmt::Display for DeviceHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// This device's role on a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinkRole {
    /// We connected to the peer's GATT server.
    Central,
    /// The peer connected to our GATT server.
    Peripheral,
}

/// Power/latency trade-off of advertising and scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RadioMode {
    /// Lowest duty cycle (advertising interval ≈ 1 s; scan window ≈ 10 %).
    #[default]
    LowPower,
    /// Medium duty cycle (≈ 250 ms; ≈ 25 %).
    Balanced,
    /// Highest duty cycle (≈ 100 ms; continuous scanning). Use briefly.
    LowLatency,
}

/// What to advertise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advertisement {
    /// The Tacit service UUID.
    pub service: [u8; 16],
    /// The current rotating tag (see [`crate::gatt`]).
    pub tag: [u8; 16],
    /// Duty cycle.
    pub mode: RadioMode,
}

/// How to scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanParams {
    /// Only report advertisements carrying this service UUID (hardware
    /// filtering where the platform supports it).
    pub service: [u8; 16],
    /// Duty cycle.
    pub mode: RadioMode,
}

/// Something the backend reports.
#[derive(Debug)]
pub enum BackendEvent {
    /// An advertisement carrying the Tacit service UUID.
    Discovered {
        /// Handle to pass to [`BleBackend::connect`].
        device: DeviceHandle,
        /// Values that may carry the tag: every advertised 128-bit service UUID
        /// (RFC 4122 byte order) and the service data of the Tacit service. A
        /// candidate matches a tag when it is a prefix of it of ≥ 8 bytes.
        candidates: Vec<Vec<u8>>,
        /// Received signal strength, if known.
        rssi: Option<i16>,
    },
    /// A central connected to our GATT server and subscribed to TX.
    Accepted(BleLink),
    /// The adapter was switched on or off (or permission was granted/revoked).
    AdapterChanged {
        /// Whether the radio is usable.
        powered: bool,
    },
}

/// One GATT connection, in either role, as a packet pipe.
///
/// - `tx`: packets to the peer (bounded; the backend writes them as RX writes
///   or TX notifications and takes the next one only when the platform stack
///   can accept it, so a full channel is backpressure);
/// - `rx`: packets from the peer; it ends when the connection is gone;
/// - `close`: cancelled by either side to tear the connection down.
#[derive(Debug)]
pub struct BleLink {
    /// Backend-unique link id (for logs).
    pub id: u64,
    /// Our role.
    pub role: LinkRole,
    /// The remote device.
    pub device: DeviceHandle,
    /// Largest packet the link carries (negotiated ATT MTU − 3).
    pub mtu: usize,
    /// Outgoing packets.
    pub tx: mpsc::Sender<Vec<u8>>,
    /// Incoming packets.
    pub rx: mpsc::Receiver<Vec<u8>>,
    /// Teardown signal, shared with the backend.
    pub close: CancellationToken,
}

/// A BLE stack able to act as both central and peripheral.
///
/// Methods are called from the transport's tasks; implementations must not
/// block the async runtime (platform calls that block go to a dedicated thread).
/// Events are delivered with `try_send`: when the transport falls behind,
/// discovery results are dropped rather than queued without bound.
#[async_trait]
pub trait BleBackend: Send + Sync + 'static {
    /// Short name for logs ("bluez", "corebluetooth", "winrt", "host", "loopback").
    fn name(&self) -> &'static str;

    /// Register the GATT service (peripheral role) and start reporting events.
    /// Called once.
    async fn start(&self, events: mpsc::Sender<BackendEvent>) -> CoreResult<()>;

    /// Start, change or (with `None`) stop advertising.
    async fn set_advertising(&self, adv: Option<Advertisement>) -> CoreResult<()>;

    /// Start, change or (with `None`) stop scanning.
    async fn set_scanning(&self, scan: Option<ScanParams>) -> CoreResult<()>;

    /// Connect to `device` as central: connect, negotiate the MTU, discover the
    /// service and subscribe to TX, all within `timeout`.
    async fn connect(&self, device: &DeviceHandle, timeout: Duration) -> CoreResult<BleLink>;

    /// Stop advertising and scanning, close every link and unregister the
    /// service.
    async fn stop(&self);
}

/// Capacity of a link's packet channels (packets). Small on purpose: the ARQ
/// window, not the channel, absorbs bursts.
pub const LINK_CHANNEL: usize = 16;

/// Build the two ends of a link pipe: returns the transport-facing [`BleLink`]
/// and the backend-facing `(packets to send, sender for received packets)`.
pub fn link_pair(
    id: u64,
    role: LinkRole,
    device: DeviceHandle,
    mtu: usize,
    close: CancellationToken,
) -> (BleLink, mpsc::Receiver<Vec<u8>>, mpsc::Sender<Vec<u8>>) {
    let (out_tx, out_rx) = mpsc::channel(LINK_CHANNEL);
    let (in_tx, in_rx) = mpsc::channel(LINK_CHANNEL * 4);
    (
        BleLink {
            id,
            role,
            device,
            mtu,
            tx: out_tx,
            rx: in_rx,
            close,
        },
        out_rx,
        in_tx,
    )
}
