//! Windows backend: WinRT Bluetooth LE APIs, both roles.
//!
//! - **Peripheral**: `GattServiceProvider` with the Tacit service. RX
//!   (`GattLocalCharacteristic`, write + write without response) delivers
//!   `WriteRequested` events; TX (notify) tracks `SubscribedClientsChanged` — a
//!   new subscriber is a new link, keyed by its `GattSession` device id — and
//!   sends with `NotifyValueForSubscribedClientAsync`, one notification at a
//!   time per link (the awaited completion is the pacing).
//! - **Advertising**: `GattServiceProvider::StartAdvertisingWithParameters`,
//!   connectable and discoverable, with the tag as service data of the Tacit
//!   service (Windows 10 2004 or later). The advertising interval is chosen by
//!   the system; `RadioMode` has no effect here.
//! - **Scanning**: `BluetoothLEAdvertisementWatcher` in active mode (the scan
//!   response may carry the tag); 128-bit service UUIDs and service data are
//!   read from each advertisement.
//! - **Central**: `BluetoothLEDevice::FromBluetoothAddressAsync`, a
//!   `GattSession` with `MaintainConnection`, uncached service discovery, a CCCD
//!   write to enable TX notifications, and writes without response to RX.
//!
//! Requirements: Windows 10 1803+ (peripheral role needs a radio and driver
//! that report `IsPeripheralRoleSupported`); packaged apps declare the
//! `bluetooth` device capability. No `unsafe` is needed.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use tacit_core::{CoreError, CoreResult};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use windows::core::GUID;
use windows::Devices::Bluetooth::Advertisement::{
    BluetoothLEAdvertisementReceivedEventArgs, BluetoothLEAdvertisementWatcher,
    BluetoothLEAdvertisementWatcherStoppedEventArgs, BluetoothLEScanningMode,
};
use windows::Devices::Bluetooth::GenericAttributeProfile::{
    GattCharacteristic, GattCharacteristicProperties,
    GattClientCharacteristicConfigurationDescriptorValue, GattCommunicationStatus,
    GattLocalCharacteristic, GattLocalCharacteristicParameters, GattProtectionLevel,
    GattServiceProvider, GattServiceProviderAdvertisingParameters, GattSession,
    GattSubscribedClient, GattValueChangedEventArgs, GattWriteOption, GattWriteRequestedEventArgs,
};
use windows::Devices::Bluetooth::{
    BluetoothAdapter, BluetoothCacheMode, BluetoothConnectionStatus, BluetoothError,
    BluetoothLEDevice,
};
use windows::Foundation::TypedEventHandler;
use windows::Storage::Streams::{DataReader, DataWriter, IBuffer};

use crate::backend::{
    link_pair, Advertisement, BackendEvent, BleBackend, BleLink, DeviceHandle, LinkRole, ScanParams,
};
use crate::gatt::{RX_CHAR_UUID, SERVICE_UUID, TX_CHAR_UUID};

fn err(ctx: &str, e: impl std::fmt::Display) -> CoreError {
    CoreError::Transport(format!("WinRT {ctx}: {e}"))
}

fn guid(b: &[u8; 16]) -> GUID {
    GUID::from_u128(u128::from_be_bytes(*b))
}

fn guid_bytes(g: &GUID) -> [u8; 16] {
    g.to_u128().to_be_bytes()
}

fn to_buffer(bytes: &[u8]) -> windows::core::Result<IBuffer> {
    let w = DataWriter::new()?;
    w.WriteBytes(bytes)?;
    w.DetachBuffer()
}

fn from_buffer(buf: &IBuffer) -> windows::core::Result<Vec<u8>> {
    let len = buf.Length()? as usize;
    let mut v = vec![0u8; len];
    if len > 0 {
        DataReader::FromBuffer(buf)?.ReadBytes(&mut v)?;
    }
    Ok(v)
}

/// Peripheral-role link state.
struct InboundLink {
    id: u64,
    inbound: mpsc::Sender<Vec<u8>>,
    close: CancellationToken,
}

#[derive(Default)]
struct State {
    events: Option<mpsc::Sender<BackendEvent>>,
    provider: Option<GattServiceProvider>,
    rx: Option<GattLocalCharacteristic>,
    tx: Option<GattLocalCharacteristic>,
    watcher: Option<BluetoothLEAdvertisementWatcher>,
    /// Subscribed centrals by GATT session device id.
    inbound: HashMap<String, InboundLink>,
    links: Vec<CancellationToken>,
}

/// WinRT backend. See the [module docs](self).
#[derive(Clone)]
pub struct WinRtBackend {
    state: Arc<Mutex<State>>,
    next_id: Arc<AtomicU64>,
    rt: Arc<Mutex<Option<tokio::runtime::Handle>>>,
}

impl Default for WinRtBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl WinRtBackend {
    /// A backend on the default adapter (opened by `start`).
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(State::default())),
            next_id: Arc::new(AtomicU64::new(1)),
            rt: Arc::new(Mutex::new(None)),
        }
    }

    fn emit(&self, ev: BackendEvent) {
        let tx = self.state.lock().events.clone();
        if let Some(tx) = tx {
            let _ = tx.try_send(ev);
        }
    }

    fn spawn<F: std::future::Future<Output = ()> + Send + 'static>(&self, f: F) {
        if let Some(h) = self.rt.lock().clone() {
            h.spawn(f);
        }
    }

    async fn serve(&self) -> CoreResult<()> {
        let res = GattServiceProvider::CreateAsync(guid(&SERVICE_UUID))
            .map_err(|e| err("service provider", e))?
            .await
            .map_err(|e| err("service provider", e))?;
        if res.Error().map_err(|e| err("service provider", e))? != BluetoothError::Success {
            return Err(CoreError::Transport(
                "WinRT: GATT service provider unavailable (peripheral role unsupported?)".into(),
            ));
        }
        let provider = res
            .ServiceProvider()
            .map_err(|e| err("service provider", e))?;
        let service = provider.Service().map_err(|e| err("local service", e))?;

        let rx_params = GattLocalCharacteristicParameters::new().map_err(|e| err("params", e))?;
        rx_params
            .SetCharacteristicProperties(
                GattCharacteristicProperties::Write
                    | GattCharacteristicProperties::WriteWithoutResponse,
            )
            .map_err(|e| err("params", e))?;
        rx_params
            .SetWriteProtectionLevel(GattProtectionLevel::Plain)
            .map_err(|e| err("params", e))?;
        let rx = service
            .CreateCharacteristicAsync(guid(&RX_CHAR_UUID), &rx_params)
            .map_err(|e| err("RX characteristic", e))?
            .await
            .map_err(|e| err("RX characteristic", e))?
            .Characteristic()
            .map_err(|e| err("RX characteristic", e))?;

        let tx_params = GattLocalCharacteristicParameters::new().map_err(|e| err("params", e))?;
        tx_params
            .SetCharacteristicProperties(GattCharacteristicProperties::Notify)
            .map_err(|e| err("params", e))?;
        let tx = service
            .CreateCharacteristicAsync(guid(&TX_CHAR_UUID), &tx_params)
            .map_err(|e| err("TX characteristic", e))?
            .await
            .map_err(|e| err("TX characteristic", e))?
            .Characteristic()
            .map_err(|e| err("TX characteristic", e))?;

        // RX writes.
        let me = self.clone();
        rx.WriteRequested(&TypedEventHandler::<
            GattLocalCharacteristic,
            GattWriteRequestedEventArgs,
        >::new(move |_, args| {
            let Some(args) = args.as_ref() else {
                return Ok(());
            };
            let session_id = args.Session()?.DeviceId()?.Id()?.to_string_lossy();
            let deferral = args.GetDeferral()?;
            let op = args.GetRequestAsync()?;
            let me2 = me.clone();
            me.spawn(async move {
                if let Ok(req) = op.await {
                    if let Ok(v) = req.Value().and_then(|b| from_buffer(&b)) {
                        let tx = me2
                            .state
                            .lock()
                            .inbound
                            .get(&session_id)
                            .map(|l| l.inbound.clone());
                        if let Some(tx) = tx {
                            let _ = tx.try_send(v);
                        }
                    }
                    if req.Option().ok() == Some(GattWriteOption::WriteWithResponse) {
                        let _ = req.Respond();
                    }
                }
                let _ = deferral.Complete();
            });
            Ok(())
        }))
        .map_err(|e| err("WriteRequested", e))?;

        // TX subscriptions = links.
        let me = self.clone();
        tx.SubscribedClientsChanged(&TypedEventHandler::<
            GattLocalCharacteristic,
            windows::core::IInspectable,
        >::new(move |sender, _| {
            let Some(ch) = sender.as_ref() else {
                return Ok(());
            };
            me.sync_subscribers(ch)?;
            Ok(())
        }))
        .map_err(|e| err("SubscribedClientsChanged", e))?;

        let mut g = self.state.lock();
        g.provider = Some(provider);
        g.rx = Some(rx);
        g.tx = Some(tx);
        Ok(())
    }

    fn sync_subscribers(&self, ch: &GattLocalCharacteristic) -> windows::core::Result<()> {
        let mut current: HashMap<String, GattSubscribedClient> = HashMap::new();
        for c in ch.SubscribedClients()? {
            let id = c.Session()?.DeviceId()?.Id()?.to_string_lossy();
            current.insert(id, c);
        }
        let mut gone = Vec::new();
        {
            let mut g = self.state.lock();
            g.inbound.retain(|id, l| {
                let keep = current.contains_key(id);
                if !keep {
                    gone.push(l.close.clone());
                }
                keep
            });
        }
        for c in gone {
            c.cancel();
        }
        for (id, client) in current {
            if self.state.lock().inbound.contains_key(&id) {
                continue;
            }
            let mtu = usize::from(client.MaxNotificationSize().unwrap_or(20)).max(20);
            let link = self.peripheral_link(id, client, ch.clone(), mtu);
            self.emit(BackendEvent::Accepted(link));
        }
        Ok(())
    }

    fn peripheral_link(
        &self,
        id: String,
        client: GattSubscribedClient,
        tx_char: GattLocalCharacteristic,
        mtu: usize,
    ) -> BleLink {
        let link_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let close = CancellationToken::new();
        let (link, mut out_rx, in_tx) = link_pair(
            link_id,
            LinkRole::Peripheral,
            DeviceHandle(id.clone()),
            mtu,
            close.clone(),
        );
        {
            let mut g = self.state.lock();
            g.inbound.insert(
                id.clone(),
                InboundLink {
                    id: link_id,
                    inbound: in_tx,
                    close: close.clone(),
                },
            );
            g.links.push(close.clone());
        }
        let st = self.state.clone();
        self.spawn(async move {
            loop {
                let pkt = tokio::select! {
                    _ = close.cancelled() => break,
                    p = out_rx.recv() => match p { Some(p) => p, None => break },
                };
                // The buffer is not Send: build it and start the operation before
                // awaiting (the operation itself is agile).
                let op = to_buffer(&pkt)
                    .and_then(|buf| tx_char.NotifyValueForSubscribedClientAsync(&buf, &client));
                let sent = match op {
                    Ok(op) => op.await.map(|_| ()),
                    Err(e) => Err(e),
                };
                if let Err(e) = sent {
                    debug!(link = link_id, error = %e, "WinRT notify failed");
                    break;
                }
            }
            close.cancel();
            let mut g = st.lock();
            if g.inbound.get(&id).is_some_and(|l| l.id == link_id) {
                g.inbound.remove(&id);
            }
        });
        link
    }
}

fn advert_candidates(
    args: &BluetoothLEAdvertisementReceivedEventArgs,
) -> windows::core::Result<Option<Vec<Vec<u8>>>> {
    let adv = args.Advertisement()?;
    let uuids: Vec<[u8; 16]> = adv
        .ServiceUuids()?
        .into_iter()
        .map(|g| guid_bytes(&g))
        .collect();
    let mut data: Option<Vec<u8>> = None;
    for section in adv.DataSections()? {
        // 0x21: service data with a 128-bit UUID (little-endian on the air).
        if section.DataType()? != 0x21 {
            continue;
        }
        let raw = from_buffer(&section.Data()?)?;
        if raw.len() < 16 {
            continue;
        }
        let mut u = [0u8; 16];
        for (i, b) in raw[..16].iter().rev().enumerate() {
            u[i] = *b;
        }
        if u == SERVICE_UUID {
            data = Some(raw[16..].to_vec());
        }
    }
    if !uuids.contains(&SERVICE_UUID) && data.is_none() {
        return Ok(None);
    }
    let mut out: Vec<Vec<u8>> = uuids
        .into_iter()
        .filter(|u| *u != SERVICE_UUID)
        .map(|u| u.to_vec())
        .collect();
    out.extend(data);
    out.truncate(8);
    Ok(Some(out))
}

#[async_trait]
impl BleBackend for WinRtBackend {
    fn name(&self) -> &'static str {
        "winrt"
    }

    async fn start(&self, events: mpsc::Sender<BackendEvent>) -> CoreResult<()> {
        *self.rt.lock() = Some(tokio::runtime::Handle::current());
        self.state.lock().events = Some(events);
        let adapter = BluetoothAdapter::GetDefaultAsync()
            .map_err(|e| err("adapter", e))?
            .await
            .map_err(|e| err("no Bluetooth adapter", e))?;
        let central = adapter.IsCentralRoleSupported().unwrap_or(false);
        let peripheral = adapter.IsPeripheralRoleSupported().unwrap_or(false);
        info!(central, peripheral, "WinRT Bluetooth adapter");
        if !central {
            return Err(CoreError::Transport(
                "WinRT: the Bluetooth adapter does not support the LE central role".into(),
            ));
        }
        if peripheral {
            self.serve().await?;
        } else {
            warn!("WinRT: peripheral role unsupported; only connecting out");
        }
        Ok(())
    }

    async fn set_advertising(&self, adv: Option<Advertisement>) -> CoreResult<()> {
        let provider = self.state.lock().provider.clone();
        let Some(provider) = provider else {
            // Peripheral role unsupported: nothing to advertise.
            return Ok(());
        };
        let _ = provider.StopAdvertising();
        let Some(a) = adv else { return Ok(()) };
        let params =
            GattServiceProviderAdvertisingParameters::new().map_err(|e| err("advertising", e))?;
        params
            .SetIsConnectable(true)
            .and_then(|_| params.SetIsDiscoverable(true))
            .map_err(|e| err("advertising", e))?;
        let data = to_buffer(&a.tag).map_err(|e| err("advertising", e))?;
        if let Err(e) = params.SetServiceData(&data) {
            warn!(error = %e, "WinRT: service data unsupported (Windows older than 2004?)");
        }
        provider
            .StartAdvertisingWithParameters(&params)
            .map_err(|e| err("advertising", e))
    }

    async fn set_scanning(&self, scan: Option<ScanParams>) -> CoreResult<()> {
        let old = self.state.lock().watcher.take();
        if let Some(w) = old {
            let _ = w.Stop();
        }
        if scan.is_none() {
            return Ok(());
        }
        let w = BluetoothLEAdvertisementWatcher::new().map_err(|e| err("watcher", e))?;
        w.SetScanningMode(BluetoothLEScanningMode::Active)
            .map_err(|e| err("watcher", e))?;
        let me = self.clone();
        w.Received(&TypedEventHandler::<
            BluetoothLEAdvertisementWatcher,
            BluetoothLEAdvertisementReceivedEventArgs,
        >::new(move |_, args| {
            let Some(args) = args.as_ref() else {
                return Ok(());
            };
            if let Some(candidates) = advert_candidates(args)? {
                let addr = args.BluetoothAddress()?;
                me.emit(BackendEvent::Discovered {
                    device: DeviceHandle(format!("{addr:012x}")),
                    candidates,
                    rssi: args.RawSignalStrengthInDBm().ok(),
                });
            }
            Ok(())
        }))
        .map_err(|e| err("watcher", e))?;
        let me = self.clone();
        w.Stopped(&TypedEventHandler::<
            BluetoothLEAdvertisementWatcher,
            BluetoothLEAdvertisementWatcherStoppedEventArgs,
        >::new(move |_, args| {
            if let Some(args) = args.as_ref() {
                let e = args.Error()?;
                if e == BluetoothError::RadioNotAvailable || e == BluetoothError::DisabledByUser {
                    me.emit(BackendEvent::AdapterChanged { powered: false });
                }
            }
            Ok(())
        }))
        .map_err(|e| err("watcher", e))?;
        w.Start().map_err(|e| err("watcher start", e))?;
        self.state.lock().watcher = Some(w);
        Ok(())
    }

    async fn connect(&self, device: &DeviceHandle, timeout: Duration) -> CoreResult<BleLink> {
        let addr = u64::from_str_radix(&device.0, 16).map_err(|e| err("address", e))?;
        let fut = async {
            let dev = BluetoothLEDevice::FromBluetoothAddressAsync(addr)
                .map_err(|e| err("device", e))?
                .await
                .map_err(|e| err("device", e))?;
            let session = GattSession::FromDeviceIdAsync(
                &dev.BluetoothDeviceId().map_err(|e| err("device id", e))?,
            )
            .map_err(|e| err("session", e))?
            .await
            .map_err(|e| err("session", e))?;
            session
                .SetMaintainConnection(true)
                .map_err(|e| err("session", e))?;
            let services = dev
                .GetGattServicesForUuidWithCacheModeAsync(
                    guid(&SERVICE_UUID),
                    BluetoothCacheMode::Uncached,
                )
                .map_err(|e| err("services", e))?
                .await
                .map_err(|e| err("services", e))?;
            if services.Status().map_err(|e| err("services", e))?
                != GattCommunicationStatus::Success
            {
                return Err(CoreError::Transport(format!(
                    "{device}: service discovery failed"
                )));
            }
            let Some(service) = services
                .Services()
                .map_err(|e| err("services", e))?
                .into_iter()
                .next()
            else {
                return Err(CoreError::Transport(format!(
                    "{device} has no Tacit service"
                )));
            };
            let find = |u: [u8; 16]| {
                let service = service.clone();
                async move {
                    let r = service
                        .GetCharacteristicsForUuidWithCacheModeAsync(
                            guid(&u),
                            BluetoothCacheMode::Uncached,
                        )
                        .map_err(|e| err("characteristics", e))?
                        .await
                        .map_err(|e| err("characteristics", e))?;
                    r.Characteristics()
                        .map_err(|e| err("characteristics", e))?
                        .into_iter()
                        .next()
                        .ok_or_else(|| CoreError::Transport("Tacit characteristic missing".into()))
                }
            };
            let rx: GattCharacteristic = find(RX_CHAR_UUID).await?;
            let tx: GattCharacteristic = find(TX_CHAR_UUID).await?;
            let status = tx
                .WriteClientCharacteristicConfigurationDescriptorAsync(
                    GattClientCharacteristicConfigurationDescriptorValue::Notify,
                )
                .map_err(|e| err("subscribe", e))?
                .await
                .map_err(|e| err("subscribe", e))?;
            if status != GattCommunicationStatus::Success {
                return Err(CoreError::Transport(format!(
                    "{device}: subscription refused"
                )));
            }
            let mtu = usize::from(session.MaxPduSize().unwrap_or(23))
                .saturating_sub(3)
                .max(20);
            Ok::<_, CoreError>((dev, session, rx, tx, mtu))
        };
        let (dev, session, rx, tx, mtu) = tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| CoreError::Transport(format!("connect to {device} timed out")))??;

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let close = CancellationToken::new();
        let (link, mut out_rx, in_tx) =
            link_pair(id, LinkRole::Central, device.clone(), mtu, close.clone());
        self.state.lock().links.push(close.clone());
        // Notifications from the peer.
        let token = tx
            .ValueChanged(&TypedEventHandler::<
                GattCharacteristic,
                GattValueChangedEventArgs,
            >::new(move |_, args| {
                if let Some(args) = args.as_ref() {
                    let v = from_buffer(&args.CharacteristicValue()?)?;
                    let _ = in_tx.try_send(v);
                }
                Ok(())
            }))
            .map_err(|e| err("ValueChanged", e))?;
        // Connection loss.
        let c = close.clone();
        let status_token = dev
            .ConnectionStatusChanged(&TypedEventHandler::<
                BluetoothLEDevice,
                windows::core::IInspectable,
            >::new(move |d, _| {
                if let Some(d) = d.as_ref() {
                    if d.ConnectionStatus()? == BluetoothConnectionStatus::Disconnected {
                        c.cancel();
                    }
                }
                Ok(())
            }))
            .map_err(|e| err("ConnectionStatusChanged", e))?;
        // Writes, one at a time.
        let c = close.clone();
        self.spawn(async move {
            loop {
                let pkt = tokio::select! {
                    _ = c.cancelled() => break,
                    p = out_rx.recv() => match p { Some(p) => p, None => break },
                };
                let op = to_buffer(&pkt).and_then(|buf| {
                    rx.WriteValueWithOptionAsync(&buf, GattWriteOption::WriteWithoutResponse)
                });
                let w = match op {
                    Ok(op) => op.await,
                    Err(e) => Err(e),
                };
                match w {
                    Ok(GattCommunicationStatus::Success) => {}
                    Ok(s) => {
                        debug!(link = id, status = s.0, "WinRT write refused");
                        break;
                    }
                    Err(e) => {
                        debug!(link = id, error = %e, "WinRT write failed");
                        break;
                    }
                }
            }
            c.cancel();
            let _ = tx.RemoveValueChanged(token);
            let _ = dev.RemoveConnectionStatusChanged(status_token);
            let _ = session.SetMaintainConnection(false);
            let _ = session.Close();
            let _ = dev.Close();
        });
        debug!(device = %device, mtu, "WinRT: connected as central");
        Ok(link)
    }

    async fn stop(&self) {
        let (links, watcher, provider) = {
            let mut g = self.state.lock();
            g.events = None;
            g.inbound.clear();
            (
                std::mem::take(&mut g.links),
                g.watcher.take(),
                g.provider.take(),
            )
        };
        for l in links {
            l.cancel();
        }
        if let Some(w) = watcher {
            let _ = w.Stop();
        }
        if let Some(p) = provider {
            let _ = p.StopAdvertising();
        }
    }
}
