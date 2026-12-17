//! Linux backend: BlueZ over D-Bus (`bluer`), both roles.
//!
//! - **Peripheral**: a GATT application with the Tacit service; RX and TX use
//!   BlueZ's socket-based `AcquireWrite` / `AcquireNotify`, so every packet is
//!   one datagram on a Unix socket (no D-Bus round trip per packet) and a full
//!   socket buffer is natural backpressure. A link starts when a central
//!   subscribes to TX; RX writes of the same device are attached to it.
//! - **Advertising**: `LEAdvertisingManager1`, connectable, with the service UUID
//!   and the tag as a second service UUID. Controllers limited to 31-byte legacy
//!   advertisements cannot carry both; then the tag goes into the service data
//!   of the Tacit service, truncated to 10 bytes (scanners accept prefixes of ≥ 8
//!   bytes).
//! - **Scanning**: an LE discovery session with duplicate reporting; advertised
//!   service UUIDs and service data are read from the device objects.
//! - **Central**: `Device.Connect`, service resolution, `AcquireNotify` on TX and
//!   `AcquireWrite` on RX.
//!
//! Requirements: `bluetoothd` running (≥ 5.50; `--experimental` is not needed),
//! the user allowed to talk to it over the system bus (group `bluetooth` on most
//! distributions), and the adapter powered. Enable LE privacy
//! (`Privacy = device` in `/etc/bluetooth/main.conf`) so the controller uses
//! rotating resolvable private addresses; otherwise the public address is a
//! stable identifier that defeats the rotating tag.

use std::collections::{BTreeSet, HashMap};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bluer::adv::{Advertisement as BzAdvertisement, AdvertisementHandle, Type as AdvType};
use bluer::gatt::local::{
    characteristic_control, Application, ApplicationHandle, Characteristic,
    CharacteristicControlEvent, CharacteristicNotify, CharacteristicNotifyMethod,
    CharacteristicWrite, CharacteristicWriteMethod, Service,
};
use bluer::gatt::{CharacteristicReader, CharacteristicWriter};
use bluer::{
    Adapter, AdapterEvent, AdapterProperty, Address, DiscoveryFilter, DiscoveryTransport, Session,
    Uuid,
};
use futures::StreamExt;
use parking_lot::Mutex;
use tacit_core::{CoreError, CoreResult};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::backend::{
    link_pair, Advertisement, BackendEvent, BleBackend, BleLink, DeviceHandle, LinkRole, RadioMode,
    ScanParams,
};
use crate::gatt::{RX_CHAR_UUID, SERVICE_UUID, TX_CHAR_UUID};

fn err(ctx: &str, e: impl std::fmt::Display) -> CoreError {
    CoreError::Transport(format!("BlueZ {ctx}: {e}"))
}

fn uuid(b: &[u8; 16]) -> Uuid {
    Uuid::from_bytes(*b)
}

fn intervals(mode: RadioMode) -> (Duration, Duration) {
    match mode {
        RadioMode::LowPower => (Duration::from_millis(1000), Duration::from_millis(1200)),
        RadioMode::Balanced => (Duration::from_millis(250), Duration::from_millis(300)),
        RadioMode::LowLatency => (Duration::from_millis(100), Duration::from_millis(150)),
    }
}

#[derive(Default)]
struct State {
    adapter: Option<Adapter>,
    events: Option<mpsc::Sender<BackendEvent>>,
    app: Option<ApplicationHandle>,
    adv: Option<AdvertisementHandle>,
    scan: Option<CancellationToken>,
    /// Peripheral links by remote address (RX readers are attached to them).
    inbound: HashMap<Address, (u64, mpsc::Sender<Vec<u8>>, CancellationToken)>,
    /// RX readers that arrived before the TX subscription of their device.
    early_readers: HashMap<Address, CharacteristicReader>,
    links: Vec<CancellationToken>,
}

/// BlueZ backend. See the [module docs](self).
#[derive(Clone, Default)]
pub struct BluezBackend {
    state: Arc<Mutex<State>>,
    next_id: Arc<AtomicU64>,
    cancel: CancellationToken,
}

impl BluezBackend {
    /// A backend on the default adapter (opened by `start`).
    pub fn new() -> Self {
        Self::default()
    }

    fn adapter(&self) -> CoreResult<Adapter> {
        self.state
            .lock()
            .adapter
            .clone()
            .ok_or_else(|| CoreError::Transport("BlueZ backend not started".into()))
    }

    fn emit(&self, ev: BackendEvent) {
        let tx = self.state.lock().events.clone();
        if let Some(tx) = tx {
            let _ = tx.try_send(ev);
        }
    }

    fn next_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Wire a writer/reader pair to a fresh link pipe.
    fn wire(
        &self,
        role: LinkRole,
        addr: Address,
        writer: CharacteristicWriter,
        reader: Option<CharacteristicReader>,
        mtu: usize,
    ) -> (BleLink, mpsc::Sender<Vec<u8>>) {
        let id = self.next_id();
        let close = CancellationToken::new();
        let (link, mut out_rx, in_tx) =
            link_pair(id, role, DeviceHandle(addr.to_string()), mtu, close.clone());
        self.state.lock().links.push(close.clone());
        // Outgoing: one datagram per packet; `send` waits for socket space.
        let c = close.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = c.cancelled() => break,
                    closed = writer.closed() => {
                        debug!(link = id, ?closed, "BlueZ write side closed");
                        break;
                    }
                    p = out_rx.recv() => {
                        let Some(p) = p else { break };
                        if let Err(e) = writer.send(&p).await {
                            debug!(link = id, error = %e, "BlueZ send failed");
                            break;
                        }
                    }
                }
            }
            c.cancel();
        });
        if let Some(r) = reader {
            spawn_reader(id, r, in_tx.clone(), close.clone());
        }
        (link, in_tx)
    }

    async fn serve(&self, adapter: &Adapter) -> CoreResult<()> {
        let (rx_control, rx_handle) = characteristic_control();
        let (tx_control, tx_handle) = characteristic_control();
        let app = Application {
            services: vec![Service {
                uuid: uuid(&SERVICE_UUID),
                primary: true,
                characteristics: vec![
                    Characteristic {
                        uuid: uuid(&RX_CHAR_UUID),
                        write: Some(CharacteristicWrite {
                            write: true,
                            write_without_response: true,
                            method: CharacteristicWriteMethod::Io,
                            ..Default::default()
                        }),
                        control_handle: rx_handle,
                        ..Default::default()
                    },
                    Characteristic {
                        uuid: uuid(&TX_CHAR_UUID),
                        notify: Some(CharacteristicNotify {
                            notify: true,
                            method: CharacteristicNotifyMethod::Io,
                            ..Default::default()
                        }),
                        control_handle: tx_handle,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }],
            ..Default::default()
        };
        let handle = adapter
            .serve_gatt_application(app)
            .await
            .map_err(|e| err("GATT application", e))?;
        self.state.lock().app = Some(handle);

        let me = self.clone();
        let cancel = self.cancel.clone();
        tokio::spawn(async move {
            let mut rx_control = Box::pin(rx_control);
            let mut tx_control = Box::pin(tx_control);
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    ev = rx_control.next() => match ev {
                        Some(CharacteristicControlEvent::Write(req)) => {
                            let addr = req.device_address();
                            match req.accept() {
                                Ok(reader) => me.attach_reader(addr, reader),
                                Err(e) => debug!(error = %e, "BlueZ: RX accept failed"),
                            }
                        }
                        Some(CharacteristicControlEvent::Notify(_)) => {}
                        None => break,
                    },
                    ev = tx_control.next() => match ev {
                        Some(CharacteristicControlEvent::Notify(writer)) => me.on_subscribed(writer),
                        Some(CharacteristicControlEvent::Write(req)) => {
                            req.reject(bluer::gatt::local::ReqError::NotSupported)
                        }
                        None => break,
                    },
                }
            }
            debug!("BlueZ GATT control stopped");
        });
        Ok(())
    }

    fn on_subscribed(&self, writer: CharacteristicWriter) {
        let addr = writer.device_address();
        // A notification socket carries ATT_MTU − 3 bytes per value.
        let mtu = writer.mtu().saturating_sub(3).max(20);
        let early = self.state.lock().early_readers.remove(&addr);
        let (link, in_tx) = self.wire(LinkRole::Peripheral, addr, writer, early, mtu);
        let close = link.close.clone();
        let id = link.id;
        if let Some((_, _, old)) = self
            .state
            .lock()
            .inbound
            .insert(addr, (id, in_tx, close.clone()))
        {
            old.cancel();
        }
        let st = self.state.clone();
        tokio::spawn(async move {
            close.cancelled().await;
            let mut g = st.lock();
            if g.inbound.get(&addr).is_some_and(|(i, _, _)| *i == id) {
                g.inbound.remove(&addr);
            }
        });
        debug!(link = id, %addr, mtu, "BlueZ: central subscribed");
        self.emit(BackendEvent::Accepted(link));
    }

    fn attach_reader(&self, addr: Address, reader: CharacteristicReader) {
        let target = self
            .state
            .lock()
            .inbound
            .get(&addr)
            .map(|(id, tx, c)| (*id, tx.clone(), c.clone()));
        match target {
            Some((id, tx, close)) => spawn_reader(id, reader, tx, close),
            None => {
                let mut g = self.state.lock();
                if g.early_readers.len() < 16 {
                    g.early_readers.insert(addr, reader);
                }
            }
        }
    }
}

fn spawn_reader(
    id: u64,
    reader: CharacteristicReader,
    tx: mpsc::Sender<Vec<u8>>,
    close: CancellationToken,
) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = close.cancelled() => break,
                r = reader.recv() => match r {
                    Ok(p) if p.is_empty() => break,
                    // Dropped when full: the link protocol retransmits.
                    Ok(p) => { let _ = tx.try_send(p); }
                    Err(e) => {
                        debug!(link = id, error = %e, "BlueZ read side closed");
                        break;
                    }
                },
            }
        }
        close.cancel();
    });
}

fn candidates_of(uuids: &[Uuid], service_data: &HashMap<Uuid, Vec<u8>>) -> Option<Vec<Vec<u8>>> {
    let s = uuid(&SERVICE_UUID);
    let has = uuids.contains(&s) || service_data.contains_key(&s);
    if !has {
        return None;
    }
    let mut out: Vec<Vec<u8>> = uuids
        .iter()
        .filter(|u| **u != s)
        .map(|u| u.as_bytes().to_vec())
        .collect();
    if let Some(d) = service_data.get(&s) {
        out.push(d.clone());
    }
    out.truncate(8);
    Some(out)
}

#[async_trait]
impl BleBackend for BluezBackend {
    fn name(&self) -> &'static str {
        "bluez"
    }

    async fn start(&self, events: mpsc::Sender<BackendEvent>) -> CoreResult<()> {
        let session = Session::new().await.map_err(|e| err("session", e))?;
        let adapter = session
            .default_adapter()
            .await
            .map_err(|e| err("adapter", e))?;
        if !adapter.is_powered().await.unwrap_or(false) {
            adapter
                .set_powered(true)
                .await
                .map_err(|e| err("power on", e))?;
        }
        {
            let mut g = self.state.lock();
            g.adapter = Some(adapter.clone());
            g.events = Some(events);
        }
        self.serve(&adapter).await?;
        // Adapter power changes (rfkill, user switch).
        let me = self.clone();
        let cancel = self.cancel.clone();
        match adapter.events().await {
            Ok(stream) => {
                tokio::spawn(async move {
                    let mut stream = Box::pin(stream);
                    loop {
                        tokio::select! {
                            _ = cancel.cancelled() => break,
                            ev = stream.next() => match ev {
                                Some(AdapterEvent::PropertyChanged(AdapterProperty::Powered(p))) => {
                                    me.emit(BackendEvent::AdapterChanged { powered: p });
                                }
                                Some(_) => {}
                                None => break,
                            },
                        }
                    }
                });
            }
            Err(e) => warn!(error = %e, "BlueZ: no adapter events"),
        }
        info!(adapter = adapter.name(), "BlueZ backend started");
        Ok(())
    }

    async fn set_advertising(&self, adv: Option<Advertisement>) -> CoreResult<()> {
        let old = self.state.lock().adv.take();
        drop(old);
        let Some(a) = adv else { return Ok(()) };
        let adapter = self.adapter()?;
        let (min, max) = intervals(a.mode);
        let base = BzAdvertisement {
            advertisement_type: AdvType::Peripheral,
            discoverable: Some(true),
            min_interval: Some(min),
            max_interval: Some(max),
            ..Default::default()
        };
        let full = BzAdvertisement {
            service_uuids: BTreeSet::from([uuid(&a.service), uuid(&a.tag)]),
            ..base.clone()
        };
        let handle = match adapter.advertise(full).await {
            Ok(h) => h,
            Err(e) => {
                debug!(error = %e, "BlueZ: two-UUID advertisement refused; using service data");
                let compact = BzAdvertisement {
                    service_data: [(uuid(&a.service), a.tag[..10].to_vec())]
                        .into_iter()
                        .collect(),
                    ..base
                };
                adapter
                    .advertise(compact)
                    .await
                    .map_err(|e| err("advertise", e))?
            }
        };
        self.state.lock().adv = Some(handle);
        Ok(())
    }

    async fn set_scanning(&self, scan: Option<ScanParams>) -> CoreResult<()> {
        if let Some(old) = self.state.lock().scan.take() {
            old.cancel();
        }
        let Some(_params) = scan else { return Ok(()) };
        let adapter = self.adapter()?;
        adapter
            .set_discovery_filter(DiscoveryFilter {
                transport: DiscoveryTransport::Le,
                duplicate_data: true,
                ..Default::default()
            })
            .await
            .map_err(|e| err("discovery filter", e))?;
        let stream = adapter
            .discover_devices_with_changes()
            .await
            .map_err(|e| err("discovery", e))?;
        let token = self.cancel.child_token();
        self.state.lock().scan = Some(token.clone());
        let me = self.clone();
        tokio::spawn(async move {
            let mut stream = Box::pin(stream);
            loop {
                let ev = tokio::select! {
                    _ = token.cancelled() => break,
                    ev = stream.next() => match ev { Some(e) => e, None => break },
                };
                let AdapterEvent::DeviceAdded(addr) = ev else {
                    continue;
                };
                let Ok(dev) = adapter.device(addr) else {
                    continue;
                };
                let uuids: Vec<Uuid> = dev
                    .uuids()
                    .await
                    .ok()
                    .flatten()
                    .map(|s| s.into_iter().collect())
                    .unwrap_or_default();
                let sd = dev.service_data().await.ok().flatten().unwrap_or_default();
                let Some(candidates) = candidates_of(&uuids, &sd) else {
                    continue;
                };
                let rssi = dev.rssi().await.ok().flatten();
                me.emit(BackendEvent::Discovered {
                    device: DeviceHandle(addr.to_string()),
                    candidates,
                    rssi,
                });
            }
            // Dropping the stream ends the discovery session.
        });
        Ok(())
    }

    async fn connect(&self, device: &DeviceHandle, timeout: Duration) -> CoreResult<BleLink> {
        let adapter = self.adapter()?;
        let addr = Address::from_str(&device.0).map_err(|e| err("address", e))?;
        let fut = async {
            let dev = adapter.device(addr).map_err(|e| err("device", e))?;
            if !dev.is_connected().await.unwrap_or(false) {
                dev.connect().await.map_err(|e| err("connect", e))?;
            }
            // Wait for GATT service resolution.
            while !dev.is_services_resolved().await.unwrap_or(false) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let mut rx_char = None;
            let mut tx_char = None;
            for s in dev.services().await.map_err(|e| err("services", e))? {
                if s.uuid().await.ok() != Some(uuid(&SERVICE_UUID)) {
                    continue;
                }
                for c in s
                    .characteristics()
                    .await
                    .map_err(|e| err("characteristics", e))?
                {
                    match c.uuid().await.ok() {
                        Some(u) if u == uuid(&RX_CHAR_UUID) => rx_char = Some(c),
                        Some(u) if u == uuid(&TX_CHAR_UUID) => tx_char = Some(c),
                        _ => {}
                    }
                }
            }
            let (Some(rx_char), Some(tx_char)) = (rx_char, tx_char) else {
                let _ = dev.disconnect().await;
                return Err(CoreError::Transport(format!("{addr} has no Tacit service")));
            };
            // Subscribe first (the peripheral creates its link on subscription).
            let reader = tx_char.notify_io().await.map_err(|e| err("subscribe", e))?;
            let writer = rx_char
                .write_io()
                .await
                .map_err(|e| err("acquire write", e))?;
            Ok::<_, CoreError>((dev, reader, writer))
        };
        let (dev, reader, writer) = match tokio::time::timeout(timeout, fut).await {
            Ok(r) => r?,
            Err(_) => {
                if let Ok(d) = adapter.device(addr) {
                    let _ = d.disconnect().await;
                }
                return Err(CoreError::Transport(format!("connect to {addr} timed out")));
            }
        };
        let mtu = writer.mtu().min(reader.mtu().saturating_sub(3)).max(20);
        let (link, _) = self.wire(LinkRole::Central, addr, writer, Some(reader), mtu);
        // Disconnect when the link is closed by either side.
        let close = link.close.clone();
        tokio::spawn(async move {
            close.cancelled().await;
            let _ = dev.disconnect().await;
        });
        debug!(%addr, mtu, "BlueZ: connected as central");
        Ok(link)
    }

    async fn stop(&self) {
        self.cancel.cancel();
        let (links, adv, app) = {
            let mut g = self.state.lock();
            g.events = None;
            g.inbound.clear();
            g.early_readers.clear();
            (std::mem::take(&mut g.links), g.adv.take(), g.app.take())
        };
        for l in links {
            l.cancel();
        }
        drop(adv);
        drop(app);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidates_from_either_encoding() {
        let tag = [7u8; 16];
        let both = candidates_of(&[uuid(&SERVICE_UUID), uuid(&tag)], &HashMap::new()).unwrap();
        assert_eq!(both, vec![tag.to_vec()]);
        let sd = HashMap::from([(uuid(&SERVICE_UUID), tag[..10].to_vec())]);
        assert_eq!(candidates_of(&[], &sd).unwrap(), vec![tag[..10].to_vec()]);
        assert!(candidates_of(&[uuid(&tag)], &HashMap::new()).is_none());
    }
}
