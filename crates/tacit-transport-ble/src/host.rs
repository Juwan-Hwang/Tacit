//! A backend driven by the host application (Android, or any platform whose
//! BLE stack is only reachable from the host language).
//!
//! Rust calls the host through [`BleHost`]; the host reports what its stack
//! does by calling the `on_*` methods of [`HostBleBackend`] from any thread.
//! Every `on_*` method is non-blocking.
//!
//! Contract (see `bindings/android/` for a reference Kotlin implementation):
//!
//! - `start_gatt_server`: add the Tacit service (RX: write + write without
//!   response; TX: notify + CCCD). When a central subscribes to TX, call
//!   [`HostBleBackend::on_central_subscribed`] with the negotiated MTU − 3 and
//!   use the returned link id for that central from then on. RX writes go to
//!   [`HostBleBackend::on_packet`]; a disconnect to
//!   [`HostBleBackend::on_link_closed`].
//! - `set_advertising` / `set_scanning`: start/stop as described in
//!   [`crate::gatt`]; scan results go to [`HostBleBackend::on_discovered`].
//! - `connect(device, link_id)`: connect as central, request MTU 517, discover
//!   the service, enable TX notifications, then call
//!   [`HostBleBackend::on_link_opened`] (or [`HostBleBackend::on_connect_failed`]).
//!   TX notifications go to `on_packet`.
//! - `send_packet(link_id, packet)`: write to RX (central) or notify TX
//!   (peripheral). Return `false` if the stack is busy (a write or notification
//!   is still pending); call [`HostBleBackend::on_ready`] when it can take the
//!   next packet.
//! - `close_link(link_id)`: disconnect. Do not call `on_link_closed` for it.
//!
//! Host methods must return quickly: they are called on the async runtime.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use tacit_core::{CoreError, CoreResult};
use tokio::sync::{mpsc, oneshot, Notify};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::backend::{
    link_pair, Advertisement, BackendEvent, BleBackend, BleLink, DeviceHandle, LinkRole, RadioMode,
    ScanParams,
};
use crate::gatt::{parse_uuid, uuid_string, SERVICE_UUID};

/// What Rust asks of the host's BLE stack. See the [module docs](self).
pub trait BleHost: Send + Sync + 'static {
    /// Register the Tacit GATT service.
    fn start_gatt_server(&self) -> Result<(), String>;
    /// Advertise `service_uuid` + `tag_uuid` (strings, canonical form), or stop
    /// when `None`. `mode` is 0 = low power, 1 = balanced, 2 = low latency.
    fn set_advertising(&self, adv: Option<(String, String, u8)>) -> Result<(), String>;
    /// Scan for `service_uuid`, or stop when `None`. `mode` as above.
    fn set_scanning(&self, scan: Option<(String, u8)>) -> Result<(), String>;
    /// Connect as central; complete with `on_link_opened` / `on_connect_failed`.
    fn connect(&self, device: String, link_id: u64) -> Result<(), String>;
    /// Send one packet; `false` = busy, retry after `on_ready`.
    fn send_packet(&self, link_id: u64, packet: Vec<u8>) -> bool;
    /// Disconnect one link.
    fn close_link(&self, link_id: u64);
    /// Stop advertising, scanning and the GATT server; disconnect everything.
    fn stop(&self);
}

struct HostLink {
    inbound: mpsc::Sender<Vec<u8>>,
    close: CancellationToken,
    ready: Arc<Notify>,
}

#[derive(Default)]
struct State {
    events: Option<mpsc::Sender<BackendEvent>>,
    links: HashMap<u64, HostLink>,
    pending: HashMap<u64, (DeviceHandle, oneshot::Sender<Result<usize, String>>)>,
}

/// [`BleBackend`] over a [`BleHost`]. Cheap to clone.
#[derive(Clone)]
pub struct HostBleBackend {
    host: Arc<dyn BleHost>,
    state: Arc<Mutex<State>>,
    next_id: Arc<AtomicU64>,
}

fn mode_code(m: RadioMode) -> u8 {
    match m {
        RadioMode::LowPower => 0,
        RadioMode::Balanced => 1,
        RadioMode::LowLatency => 2,
    }
}

impl HostBleBackend {
    /// Wrap a host implementation.
    pub fn new(host: Arc<dyn BleHost>) -> Self {
        Self {
            host,
            state: Arc::new(Mutex::new(State::default())),
            next_id: Arc::new(AtomicU64::new(1)),
        }
    }

    fn emit(&self, ev: BackendEvent) {
        let tx = self.state.lock().events.clone();
        if let Some(tx) = tx {
            if tx.try_send(ev).is_err() {
                debug!("BLE host event dropped (transport busy or stopped)");
            }
        }
    }

    /// An advertisement was seen. `service_uuids` are the advertised 128-bit
    /// service UUIDs as strings; `service_data` is the service data of the Tacit
    /// service UUID, if present.
    pub fn on_discovered(
        &self,
        device: String,
        service_uuids: Vec<String>,
        service_data: Option<Vec<u8>>,
        rssi: Option<i16>,
    ) {
        let uuids: Vec<[u8; 16]> = service_uuids.iter().filter_map(|s| parse_uuid(s)).collect();
        if !uuids.contains(&SERVICE_UUID) && service_data.is_none() {
            return;
        }
        let mut candidates: Vec<Vec<u8>> = uuids
            .into_iter()
            .filter(|u| *u != SERVICE_UUID)
            .map(|u| u.to_vec())
            .collect();
        if let Some(d) = service_data {
            candidates.push(d.into_iter().take(16).collect());
        }
        candidates.truncate(8);
        self.emit(BackendEvent::Discovered {
            device: DeviceHandle(device),
            candidates,
            rssi,
        });
    }

    fn open_link(&self, id: u64, role: LinkRole, device: DeviceHandle, mtu: usize) -> BleLink {
        let close = CancellationToken::new();
        let (link, mut out_rx, in_tx) = link_pair(id, role, device, mtu, close.clone());
        let ready = Arc::new(Notify::new());
        self.state.lock().links.insert(
            id,
            HostLink {
                inbound: in_tx,
                close: close.clone(),
                ready: ready.clone(),
            },
        );
        let host = self.host.clone();
        let state = self.state.clone();
        tokio::spawn(async move {
            'outer: loop {
                let pkt = tokio::select! {
                    _ = close.cancelled() => break,
                    p = out_rx.recv() => match p { Some(p) => p, None => break },
                };
                loop {
                    let notified = ready.notified();
                    if host.send_packet(id, pkt.clone()) {
                        break;
                    }
                    // Busy: wait for on_ready (or poll, in case a notification is lost).
                    tokio::select! {
                        _ = close.cancelled() => break 'outer,
                        _ = notified => {}
                        _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                    }
                }
            }
            if state.lock().links.remove(&id).is_some() {
                host.close_link(id);
            }
        });
        link
    }

    /// A central connected to our GATT server and subscribed to TX. Returns the
    /// link id to use for this central.
    pub fn on_central_subscribed(&self, device: String, mtu: u32) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mtu = usize::try_from(mtu).unwrap_or(20).max(20);
        let link = self.open_link(id, LinkRole::Peripheral, DeviceHandle(device), mtu);
        self.emit(BackendEvent::Accepted(link));
        id
    }

    /// A `connect` request completed: the link is ready with this packet size
    /// (ATT MTU − 3).
    pub fn on_link_opened(&self, link_id: u64, mtu: u32) {
        let pending = self.state.lock().pending.remove(&link_id);
        match pending {
            Some((_, tx)) => {
                let _ = tx.send(Ok(usize::try_from(mtu).unwrap_or(20).max(20)));
            }
            None => {
                // Timed out meanwhile.
                self.host.close_link(link_id);
            }
        }
    }

    /// A `connect` request failed.
    pub fn on_connect_failed(&self, link_id: u64, reason: String) {
        if let Some((_, tx)) = self.state.lock().pending.remove(&link_id) {
            let _ = tx.send(Err(reason));
        }
    }

    /// A packet arrived on a link (RX write or TX notification).
    pub fn on_packet(&self, link_id: u64, packet: Vec<u8>) {
        let tx = self
            .state
            .lock()
            .links
            .get(&link_id)
            .map(|l| l.inbound.clone());
        if let Some(tx) = tx {
            // A full channel drops the packet; the link protocol retransmits.
            let _ = tx.try_send(packet);
        }
    }

    /// The stack can take the next packet on this link.
    pub fn on_ready(&self, link_id: u64) {
        if let Some(l) = self.state.lock().links.get(&link_id) {
            l.ready.notify_one();
        }
    }

    /// A link disconnected.
    pub fn on_link_closed(&self, link_id: u64) {
        let l = self.state.lock().links.remove(&link_id);
        if let Some(l) = l {
            l.close.cancel();
        }
        self.on_connect_failed(link_id, "disconnected".into());
    }

    /// The adapter was switched on/off or permissions changed.
    pub fn on_adapter_changed(&self, powered: bool) {
        self.emit(BackendEvent::AdapterChanged { powered });
    }
}

#[async_trait]
impl BleBackend for HostBleBackend {
    fn name(&self) -> &'static str {
        "host"
    }

    async fn start(&self, events: mpsc::Sender<BackendEvent>) -> CoreResult<()> {
        self.state.lock().events = Some(events);
        self.host
            .start_gatt_server()
            .map_err(|e| CoreError::Transport(format!("host GATT server: {e}")))
    }

    async fn set_advertising(&self, adv: Option<Advertisement>) -> CoreResult<()> {
        let arg = adv.map(|a| {
            (
                uuid_string(&a.service),
                uuid_string(&a.tag),
                mode_code(a.mode),
            )
        });
        self.host
            .set_advertising(arg)
            .map_err(|e| CoreError::Transport(format!("host advertising: {e}")))
    }

    async fn set_scanning(&self, scan: Option<ScanParams>) -> CoreResult<()> {
        let arg = scan.map(|s| (uuid_string(&s.service), mode_code(s.mode)));
        self.host
            .set_scanning(arg)
            .map_err(|e| CoreError::Transport(format!("host scanning: {e}")))
    }

    async fn connect(&self, device: &DeviceHandle, timeout: Duration) -> CoreResult<BleLink> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.state.lock().pending.insert(id, (device.clone(), tx));
        if let Err(e) = self.host.connect(device.0.clone(), id) {
            self.state.lock().pending.remove(&id);
            return Err(CoreError::Transport(format!("host connect: {e}")));
        }
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(Ok(mtu))) => Ok(self.open_link(id, LinkRole::Central, device.clone(), mtu)),
            Ok(Ok(Err(e))) => Err(CoreError::Transport(format!("connect to {device}: {e}"))),
            Ok(Err(_)) => Err(CoreError::Transport(
                "host dropped the connect request".into(),
            )),
            Err(_) => {
                self.state.lock().pending.remove(&id);
                self.host.close_link(id);
                warn!(%device, "BLE connect timed out");
                Err(CoreError::Transport(format!(
                    "connect to {device} timed out"
                )))
            }
        }
    }

    async fn stop(&self) {
        let links: Vec<CancellationToken> = {
            let mut st = self.state.lock();
            st.events = None;
            st.pending.clear();
            st.links.drain().map(|(_, l)| l.close).collect()
        };
        for c in links {
            c.cancel();
        }
        self.host.stop();
    }
}
