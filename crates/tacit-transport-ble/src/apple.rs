//! macOS / iOS backend: CoreBluetooth, both roles.
//!
//! - `CBPeripheralManager` publishes the Tacit service (RX: write + write
//!   without response; TX: notify) and advertises the service UUID plus the tag
//!   as a second service UUID (CoreBluetooth only advertises service UUIDs and a
//!   local name; it moves what does not fit into the scan response).
//! - `CBCentralManager` scans for the service UUID and connects as central:
//!   service and characteristic discovery, TX subscription, then writes without
//!   response, paced by `canSendWriteWithoutResponse` /
//!   `peripheralIsReadyToSendWriteWithoutResponse`.
//! - Peripheral-role sends use `updateValue:forCharacteristic:onSubscribedCentrals:`
//!   and resume on `peripheralManagerIsReadyToUpdateSubscribers:`.
//!
//! # Threading and `unsafe`
//!
//! Both managers deliver their delegate callbacks on one private serial dispatch
//! queue, and every call into CoreBluetooth is made on that queue
//! (`exec_async`). The Objective-C objects (`CBPeripheral`, characteristics,
//! managers) are not `Send`; they live in [`QueueState`], which is wrapped in
//! [`QueueBound`] — the only `unsafe impl` here — and is only ever touched from
//! that queue. Calls into Objective-C are `unsafe` because the generated
//! bindings mark them so; each call passes valid, retained objects.
//!
//! # Platform limits
//!
//! - **Permissions**: `NSBluetoothAlwaysUsageDescription` in Info.plist; on
//!   macOS also the `com.apple.security.device.bluetooth` entitlement for
//!   sandboxed apps. Until the user grants access the managers report
//!   `Unauthorized` and the backend reports the adapter as off.
//! - **iOS background**: with the `bluetooth-central` and
//!   `bluetooth-peripheral` background modes, scanning continues only with a
//!   service filter (used here) and at a reduced rate; advertised service UUIDs
//!   move to the "overflow area", which only iOS devices scanning in the
//!   foreground can see — the tag is not visible then, so a backgrounded iOS
//!   device is found only while its peer runs in the foreground (or already has
//!   a link). Links stay up in the background.
//! - A peripheral cannot disconnect a central in CoreBluetooth; closing a
//!   peripheral-role link stops using it and the central's keepalive drops it.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use dispatch2::{DispatchQueue, DispatchQueueAttr, DispatchRetained};
use objc2::rc::Retained;
use objc2::runtime::{AnyObject, ProtocolObject};
use objc2::{define_class, msg_send, AllocAnyThread, DefinedClass, Message};
use objc2_core_bluetooth::{
    CBATTError, CBATTRequest, CBAdvertisementDataOverflowServiceUUIDsKey,
    CBAdvertisementDataServiceDataKey, CBAdvertisementDataServiceUUIDsKey, CBAttribute,
    CBAttributePermissions, CBCentral, CBCentralManager, CBCentralManagerDelegate,
    CBCharacteristic, CBCharacteristicProperties, CBCharacteristicWriteType, CBManagerState,
    CBMutableCharacteristic, CBMutableService, CBPeripheral, CBPeripheralDelegate,
    CBPeripheralManager, CBPeripheralManagerDelegate, CBService, CBUUID,
};
use objc2_foundation::{
    NSArray, NSData, NSDictionary, NSError, NSNumber, NSObject, NSObjectProtocol, NSString,
};
use parking_lot::Mutex;
use tacit_core::{CoreError, CoreResult};
use tokio::sync::{mpsc, oneshot, Notify};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::backend::{
    link_pair, Advertisement, BackendEvent, BleBackend, BleLink, DeviceHandle, LinkRole, ScanParams,
};
use crate::gatt::{uuid_string, RX_CHAR_UUID, SERVICE_UUID, TX_CHAR_UUID};

/// Packets handed to the queue but not yet accepted by CoreBluetooth, per link.
const MAX_QUEUED: usize = 8;
/// Discovered peripherals remembered for `connect`.
const MAX_DISCOVERED: usize = 128;

/// Holds CoreBluetooth objects that must only be used on the backend's serial
/// dispatch queue.
struct QueueBound<T>(T);

// SAFETY: the wrapped value is only accessed from closures and delegate
// callbacks that run on the backend's single serial dispatch queue (see the
// module docs), so it is never used from two threads at once, and Objective-C
// reference counting itself is thread-safe.
unsafe impl<T> Send for QueueBound<T> {}
// SAFETY: as above; shared references never reach another thread's code path.
unsafe impl<T> Sync for QueueBound<T> {}

struct CentralLink {
    link_id: u64,
    peripheral: Retained<CBPeripheral>,
    rx: Option<Retained<CBCharacteristic>>,
    tx: Option<Retained<CBCharacteristic>>,
    connect: Option<oneshot::Sender<Result<usize, String>>>,
    out: VecDeque<Vec<u8>>,
    open: bool,
}

struct PeripheralLink {
    link_id: u64,
    central: Retained<CBCentral>,
    out: VecDeque<Vec<u8>>,
}

#[derive(Default)]
struct QueueState {
    central: Option<Retained<CBCentralManager>>,
    pmgr: Option<Retained<CBPeripheralManager>>,
    central_delegate: Option<Retained<CentralDelegate>>,
    periph_delegate: Option<Retained<PeripheralManagerDelegate>>,
    tx_char: Option<Retained<CBMutableCharacteristic>>,
    service_added: bool,
    discovered: HashMap<String, Retained<CBPeripheral>>,
    centrals: HashMap<String, CentralLink>,
    peripherals: HashMap<String, PeripheralLink>,
    want_adv: Option<Advertisement>,
    want_scan: Option<ScanParams>,
}

struct LinkIo {
    inbound: mpsc::Sender<Vec<u8>>,
    close: CancellationToken,
    queued: Arc<std::sync::atomic::AtomicUsize>,
    drained: Arc<Notify>,
}

struct Inner {
    queue: DispatchRetained<DispatchQueue>,
    q: Mutex<QueueBound<QueueState>>,
    events: Mutex<Option<mpsc::Sender<BackendEvent>>>,
    links: Mutex<HashMap<u64, LinkIo>>,
    next_id: AtomicU64,
}

impl Inner {
    fn emit(&self, ev: BackendEvent) {
        if let Some(tx) = self.events.lock().clone() {
            let _ = tx.try_send(ev);
        }
    }

    fn deliver(&self, link_id: u64, data: Vec<u8>) {
        if let Some(l) = self.links.lock().get(&link_id) {
            let _ = l.inbound.try_send(data);
        }
    }

    fn sent(&self, link_id: u64) {
        if let Some(l) = self.links.lock().get(&link_id) {
            let mut cur = l.queued.load(Ordering::Relaxed);
            while cur > 0 {
                match l.queued.compare_exchange_weak(
                    cur,
                    cur - 1,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break,
                    Err(v) => cur = v,
                }
            }
            l.drained.notify_one();
        }
    }

    fn close_link(&self, link_id: u64) {
        if let Some(l) = self.links.lock().remove(&link_id) {
            l.close.cancel();
        }
    }

    /// Run `f` on the CoreBluetooth queue.
    fn on_queue(self: &Arc<Self>, f: impl FnOnce(&Arc<Inner>) + Send + 'static) {
        let me = self.clone();
        self.queue.exec_async(move || f(&me));
    }
}

fn cbuuid(b: &[u8; 16]) -> Retained<CBUUID> {
    // SAFETY: a valid UUID string.
    unsafe { CBUUID::UUIDWithString(&NSString::from_str(&uuid_string(b))) }
}

fn uuid_bytes(u: &CBUUID) -> Vec<u8> {
    // SAFETY: plain getter on a valid object.
    unsafe { u.data() }.to_vec()
}

fn attr_uuid(a: &CBAttribute) -> Vec<u8> {
    // SAFETY: plain getter on a valid object.
    let u = unsafe { a.UUID() };
    uuid_bytes(&u)
}

fn device_id(p: &CBPeripheral) -> String {
    // SAFETY: plain getter on a valid object.
    unsafe { p.identifier() }.UUIDString().to_string()
}

fn central_id(c: &CBCentral) -> String {
    // SAFETY: plain getter on a valid object.
    unsafe { c.identifier() }.UUIDString().to_string()
}

fn state_on(s: CBManagerState) -> bool {
    s == CBManagerState::PoweredOn
}

// ── central role ─────────────────────────────────────────────────────────

define_class!(
    // SAFETY: NSObject has no subclassing requirements; no Drop impl.
    #[unsafe(super(NSObject))]
    #[name = "TacitBleCentralDelegate"]
    #[ivars = Arc<Inner>]
    struct CentralDelegate;

    unsafe impl NSObjectProtocol for CentralDelegate {}

    unsafe impl CBCentralManagerDelegate for CentralDelegate {
        #[unsafe(method(centralManagerDidUpdateState:))]
        fn did_update_state(&self, central: &CBCentralManager) {
            let inner = self.ivars();
            // SAFETY: getter.
            let on = state_on(unsafe { central.state() });
            info!(powered = on, "CoreBluetooth central state changed");
            inner.emit(BackendEvent::AdapterChanged { powered: on });
            if on {
                apply_scan(inner);
            }
        }

        #[unsafe(method(centralManager:didDiscoverPeripheral:advertisementData:RSSI:))]
        fn did_discover(
            &self,
            _central: &CBCentralManager,
            peripheral: &CBPeripheral,
            adv: &NSDictionary<NSString, AnyObject>,
            rssi: &NSNumber,
        ) {
            let inner = self.ivars();
            let candidates = advert_candidates(adv);
            if candidates.is_empty() {
                return;
            }
            let id = device_id(peripheral);
            {
                let mut g = inner.q.lock();
                if g.0.discovered.len() >= MAX_DISCOVERED && !g.0.discovered.contains_key(&id) {
                    g.0.discovered.clear();
                }
                g.0.discovered.insert(id.clone(), peripheral.retain());
            }
            inner.emit(BackendEvent::Discovered {
                device: DeviceHandle(id),
                candidates,
                rssi: Some(rssi.shortValue()),
            });
        }

        #[unsafe(method(centralManager:didConnectPeripheral:))]
        fn did_connect(&self, _central: &CBCentralManager, peripheral: &CBPeripheral) {
            let services = NSArray::from_retained_slice(&[cbuuid(&SERVICE_UUID)]);
            // SAFETY: valid peripheral and array.
            unsafe { peripheral.discoverServices(Some(&services)) };
        }

        #[unsafe(method(centralManager:didFailToConnectPeripheral:error:))]
        fn did_fail(&self, _central: &CBCentralManager, peripheral: &CBPeripheral, error: Option<&NSError>) {
            let reason = error.map_or_else(|| "connection failed".to_string(), |e| e.localizedDescription().to_string());
            fail_central(self.ivars(), &device_id(peripheral), reason);
        }

        #[unsafe(method(centralManager:didDisconnectPeripheral:error:))]
        fn did_disconnect(&self, _central: &CBCentralManager, peripheral: &CBPeripheral, _error: Option<&NSError>) {
            fail_central(self.ivars(), &device_id(peripheral), "disconnected".into());
        }
    }

    unsafe impl CBPeripheralDelegate for CentralDelegate {
        #[unsafe(method(peripheral:didDiscoverServices:))]
        fn did_discover_services(&self, peripheral: &CBPeripheral, error: Option<&NSError>) {
            let id = device_id(peripheral);
            if error.is_some() {
                fail_central(self.ivars(), &id, "service discovery failed".into());
                return;
            }
            // SAFETY: getters on valid objects.
            let services = unsafe { peripheral.services() }.map(|s| s.to_vec()).unwrap_or_default();
            let svc = services.into_iter().find(|s| attr_uuid(s) == SERVICE_UUID);
            match svc {
                Some(s) => {
                    let chars = NSArray::from_retained_slice(&[cbuuid(&RX_CHAR_UUID), cbuuid(&TX_CHAR_UUID)]);
                    // SAFETY: valid objects.
                    unsafe { peripheral.discoverCharacteristics_forService(Some(&chars), &s) };
                }
                None => fail_central(self.ivars(), &id, "no Tacit service".into()),
            }
        }

        #[unsafe(method(peripheral:didDiscoverCharacteristicsForService:error:))]
        fn did_discover_chars(&self, peripheral: &CBPeripheral, service: &CBService, error: Option<&NSError>) {
            let inner = self.ivars();
            let id = device_id(peripheral);
            if error.is_some() {
                fail_central(inner, &id, "characteristic discovery failed".into());
                return;
            }
            // SAFETY: getters on valid objects.
            let chars = unsafe { service.characteristics() }.map(|c| c.to_vec()).unwrap_or_default();
            let rx = chars.iter().find(|c| attr_uuid(c) == RX_CHAR_UUID).cloned();
            let tx = chars.iter().find(|c| attr_uuid(c) == TX_CHAR_UUID).cloned();
            let (Some(rx), Some(tx)) = (rx, tx) else {
                fail_central(inner, &id, "Tacit characteristics missing".into());
                return;
            };
            {
                let mut g = inner.q.lock();
                if let Some(l) = g.0.centrals.get_mut(&id) {
                    l.rx = Some(rx);
                    l.tx = Some(tx.clone());
                }
            }
            // SAFETY: valid objects.
            unsafe { peripheral.setNotifyValue_forCharacteristic(true, &tx) };
        }

        #[unsafe(method(peripheral:didUpdateNotificationStateForCharacteristic:error:))]
        fn did_update_notify(&self, peripheral: &CBPeripheral, characteristic: &CBCharacteristic, error: Option<&NSError>) {
            let inner = self.ivars();
            let id = device_id(peripheral);
            // SAFETY: getter.
            if attr_uuid(characteristic) != TX_CHAR_UUID {
                return;
            }
            if error.is_some() {
                fail_central(inner, &id, "subscription failed".into());
                return;
            }
            // SAFETY: getter.
            let mtu = unsafe {
                peripheral.maximumWriteValueLengthForType(CBCharacteristicWriteType::WithoutResponse)
            };
            let tx = {
                let mut g = inner.q.lock();
                g.0.centrals.get_mut(&id).and_then(|l| {
                    l.open = true;
                    l.connect.take()
                })
            };
            if let Some(tx) = tx {
                let _ = tx.send(Ok(mtu.max(20)));
            }
        }

        #[unsafe(method(peripheral:didUpdateValueForCharacteristic:error:))]
        fn did_update_value(&self, peripheral: &CBPeripheral, characteristic: &CBCharacteristic, error: Option<&NSError>) {
            if error.is_some() {
                return;
            }
            let inner = self.ivars();
            // SAFETY: getters.
            if attr_uuid(characteristic) != TX_CHAR_UUID {
                return;
            }
            let Some(data) = (unsafe { characteristic.value() }) else { return };
            let link = inner.q.lock().0.centrals.get(&device_id(peripheral)).map(|l| l.link_id);
            if let Some(link) = link {
                inner.deliver(link, data.to_vec());
            }
        }

        #[unsafe(method(peripheralIsReadyToSendWriteWithoutResponse:))]
        fn ready_to_write(&self, peripheral: &CBPeripheral) {
            pump_central(self.ivars(), &device_id(peripheral));
        }
    }
);

impl CentralDelegate {
    fn new(inner: Arc<Inner>) -> Retained<Self> {
        let this = Self::alloc().set_ivars(inner);
        // SAFETY: NSObject's designated initializer.
        unsafe { msg_send![super(this), init] }
    }
}

fn advert_candidates(adv: &NSDictionary<NSString, AnyObject>) -> Vec<Vec<u8>> {
    let mut uuids: Vec<Vec<u8>> = Vec::new();
    // SAFETY: the keys are valid static NSStrings.
    for key in unsafe {
        [
            CBAdvertisementDataServiceUUIDsKey,
            CBAdvertisementDataOverflowServiceUUIDsKey,
        ]
    } {
        if let Some(obj) = adv.objectForKey(key) {
            if let Ok(arr) = obj.downcast::<NSArray>() {
                for u in arr.to_vec() {
                    if let Ok(u) = u.downcast::<CBUUID>() {
                        uuids.push(uuid_bytes(&u));
                    }
                }
            }
        }
    }
    let mut data: Option<Vec<u8>> = None;
    // SAFETY: valid static key.
    if let Some(obj) = adv.objectForKey(unsafe { CBAdvertisementDataServiceDataKey }) {
        if let Ok(dict) = obj.downcast::<NSDictionary>() {
            let (keys, values) = dict.to_vecs();
            for (k, v) in keys.into_iter().zip(values) {
                if let (Ok(k), Ok(v)) = (k.downcast::<CBUUID>(), v.downcast::<NSData>()) {
                    if uuid_bytes(&k) == SERVICE_UUID {
                        data = Some(v.to_vec());
                    }
                }
            }
        }
    }
    let has_service = uuids.iter().any(|u| u[..] == SERVICE_UUID) || data.is_some();
    if !has_service {
        return Vec::new();
    }
    let mut out: Vec<Vec<u8>> = uuids
        .into_iter()
        .filter(|u| u[..] != SERVICE_UUID)
        .collect();
    out.extend(data);
    out.truncate(8);
    out
}

fn fail_central(inner: &Arc<Inner>, id: &str, reason: String) {
    let removed = inner.q.lock().0.centrals.remove(id);
    if let Some(mut l) = removed {
        debug!(device = id, %reason, "CoreBluetooth central link ended");
        if let Some(tx) = l.connect.take() {
            let _ = tx.send(Err(reason));
        }
        inner.close_link(l.link_id);
        let central = inner.q.lock().0.central.clone();
        if let Some(c) = central {
            // SAFETY: valid objects; cancelling an unconnected peripheral is a no-op.
            unsafe { c.cancelPeripheralConnection(&l.peripheral) };
        }
    }
}

/// Write queued packets while CoreBluetooth accepts writes without response.
fn pump_central(inner: &Arc<Inner>, id: &str) {
    loop {
        let (peripheral, rx, pkt, link_id) = {
            let mut g = inner.q.lock();
            let Some(l) = g.0.centrals.get_mut(id) else {
                return;
            };
            let (Some(rx), true) = (l.rx.clone(), l.open) else {
                return;
            };
            // SAFETY: getter.
            if !unsafe { l.peripheral.canSendWriteWithoutResponse() } {
                return;
            }
            let Some(pkt) = l.out.pop_front() else { return };
            (l.peripheral.clone(), rx, pkt, l.link_id)
        };
        let data = NSData::with_bytes(&pkt);
        // SAFETY: valid objects; packet ≤ maximumWriteValueLengthForType.
        unsafe {
            peripheral.writeValue_forCharacteristic_type(
                &data,
                &rx,
                CBCharacteristicWriteType::WithoutResponse,
            )
        };
        inner.sent(link_id);
    }
}

fn apply_scan(inner: &Arc<Inner>) {
    let (central, want) = {
        let g = inner.q.lock();
        (g.0.central.clone(), g.0.want_scan.clone())
    };
    let Some(c) = central else { return };
    // SAFETY: getters/calls on a valid manager.
    unsafe {
        if !state_on(c.state()) {
            return;
        }
        match want {
            Some(s) => {
                let services = NSArray::from_retained_slice(&[cbuuid(&s.service)]);
                c.scanForPeripheralsWithServices_options(Some(&services), None);
            }
            None => c.stopScan(),
        }
    }
}

// ── peripheral role ──────────────────────────────────────────────────────

define_class!(
    // SAFETY: NSObject has no subclassing requirements; no Drop impl.
    #[unsafe(super(NSObject))]
    #[name = "TacitBlePeripheralManagerDelegate"]
    #[ivars = Arc<Inner>]
    struct PeripheralManagerDelegate;

    unsafe impl NSObjectProtocol for PeripheralManagerDelegate {}

    unsafe impl CBPeripheralManagerDelegate for PeripheralManagerDelegate {
        #[unsafe(method(peripheralManagerDidUpdateState:))]
        fn did_update_state(&self, pm: &CBPeripheralManager) {
            let inner = self.ivars();
            // SAFETY: getter.
            let on = state_on(unsafe { pm.state() });
            info!(powered = on, "CoreBluetooth peripheral manager state changed");
            if on {
                add_service(inner);
                apply_adv(inner);
            }
        }

        #[unsafe(method(peripheralManager:didAddService:error:))]
        fn did_add_service(&self, _pm: &CBPeripheralManager, _service: &CBService, error: Option<&NSError>) {
            if let Some(e) = error {
                warn!(error = %e.localizedDescription(), "CoreBluetooth: adding the Tacit service failed");
            }
        }

        #[unsafe(method(peripheralManager:central:didSubscribeToCharacteristic:))]
        fn did_subscribe(&self, _pm: &CBPeripheralManager, central: &CBCentral, characteristic: &CBCharacteristic) {
            let inner = self.ivars();
            // SAFETY: getters.
            if attr_uuid(characteristic) != TX_CHAR_UUID {
                return;
            }
            let id = central_id(central);
            let mtu = unsafe { central.maximumUpdateValueLength() }.max(20);
            let link = new_link(inner, LinkRole::Peripheral, DeviceHandle(id.clone()), mtu);
            let old = inner.q.lock().0.peripherals.insert(
                id,
                PeripheralLink { link_id: link.id, central: central.retain(), out: VecDeque::new() },
            );
            if let Some(old) = old {
                inner.close_link(old.link_id);
            }
            inner.emit(BackendEvent::Accepted(link));
        }

        #[unsafe(method(peripheralManager:central:didUnsubscribeFromCharacteristic:))]
        fn did_unsubscribe(&self, _pm: &CBPeripheralManager, central: &CBCentral, _c: &CBCharacteristic) {
            let inner = self.ivars();
            let removed = inner.q.lock().0.peripherals.remove(&central_id(central));
            if let Some(l) = removed {
                inner.close_link(l.link_id);
            }
        }

        #[unsafe(method(peripheralManager:didReceiveWriteRequests:))]
        fn did_receive_writes(&self, pm: &CBPeripheralManager, requests: &NSArray<CBATTRequest>) {
            let inner = self.ivars();
            let reqs = requests.to_vec();
            for r in &reqs {
                // SAFETY: getters on valid requests.
                let (central, characteristic, value) = unsafe { (r.central(), r.characteristic(), r.value()) };
                if attr_uuid(&characteristic) != RX_CHAR_UUID {
                    continue;
                }
                let link = inner.q.lock().0.peripherals.get(&central_id(&central)).map(|l| l.link_id);
                if let (Some(link), Some(v)) = (link, value) {
                    inner.deliver(link, v.to_vec());
                }
            }
            if let Some(first) = reqs.first() {
                // SAFETY: responding once per callback, as CoreBluetooth requires
                // for writes with response (ignored for writes without response).
                unsafe { pm.respondToRequest_withResult(first, CBATTError::Success) };
            }
        }

        #[unsafe(method(peripheralManagerIsReadyToUpdateSubscribers:))]
        fn ready_to_update(&self, _pm: &CBPeripheralManager) {
            pump_peripheral(self.ivars());
        }
    }
);

impl PeripheralManagerDelegate {
    fn new(inner: Arc<Inner>) -> Retained<Self> {
        let this = Self::alloc().set_ivars(inner);
        // SAFETY: NSObject's designated initializer.
        unsafe { msg_send![super(this), init] }
    }
}

fn add_service(inner: &Arc<Inner>) {
    let pm = {
        let g = inner.q.lock();
        if g.0.service_added {
            return;
        }
        g.0.pmgr.clone()
    };
    let Some(pm) = pm else { return };
    // SAFETY: constructing CoreBluetooth objects with valid arguments.
    let (service, tx) = unsafe {
        let rx = CBMutableCharacteristic::initWithType_properties_value_permissions(
            CBMutableCharacteristic::alloc(),
            &cbuuid(&RX_CHAR_UUID),
            CBCharacteristicProperties::Write | CBCharacteristicProperties::WriteWithoutResponse,
            None,
            CBAttributePermissions::Writeable,
        );
        let tx = CBMutableCharacteristic::initWithType_properties_value_permissions(
            CBMutableCharacteristic::alloc(),
            &cbuuid(&TX_CHAR_UUID),
            CBCharacteristicProperties::Notify,
            None,
            CBAttributePermissions::Readable,
        );
        let service = CBMutableService::initWithType_primary(
            CBMutableService::alloc(),
            &cbuuid(&SERVICE_UUID),
            true,
        );
        let chars: Retained<NSArray<CBCharacteristic>> = NSArray::from_retained_slice(&[
            Retained::into_super(rx),
            Retained::into_super(tx.clone()),
        ]);
        service.setCharacteristics(Some(&chars));
        (service, tx)
    };
    // SAFETY: valid manager and service.
    unsafe { pm.addService(&service) };
    let mut g = inner.q.lock();
    g.0.tx_char = Some(tx);
    g.0.service_added = true;
}

fn apply_adv(inner: &Arc<Inner>) {
    let (pm, want) = {
        let g = inner.q.lock();
        (g.0.pmgr.clone(), g.0.want_adv.clone())
    };
    let Some(pm) = pm else { return };
    // SAFETY: calls on a valid manager with valid dictionaries.
    unsafe {
        if !state_on(pm.state()) {
            return;
        }
        pm.stopAdvertising();
        if let Some(a) = want {
            let uuids = NSArray::from_retained_slice(&[cbuuid(&a.service), cbuuid(&a.tag)]);
            let dict: Retained<NSDictionary<NSString, AnyObject>> = NSDictionary::from_slices(
                &[CBAdvertisementDataServiceUUIDsKey],
                &[&*Retained::into_super(Retained::into_super(uuids))],
            );
            pm.startAdvertising(Some(&dict));
        }
    }
}

/// Notify queued packets while CoreBluetooth has room.
fn pump_peripheral(inner: &Arc<Inner>) {
    let (pm, tx) = {
        let g = inner.q.lock();
        (g.0.pmgr.clone(), g.0.tx_char.clone())
    };
    let (Some(pm), Some(tx)) = (pm, tx) else {
        return;
    };
    let ids: Vec<String> = inner.q.lock().0.peripherals.keys().cloned().collect();
    for id in ids {
        loop {
            let (central, pkt, link_id) = {
                let mut g = inner.q.lock();
                let Some(l) = g.0.peripherals.get_mut(&id) else {
                    break;
                };
                let Some(pkt) = l.out.front().cloned() else {
                    break;
                };
                (l.central.clone(), pkt, l.link_id)
            };
            let data = NSData::with_bytes(&pkt);
            let to = NSArray::from_retained_slice(&[central]);
            // SAFETY: valid objects; packet ≤ maximumUpdateValueLength.
            let ok = unsafe {
                pm.updateValue_forCharacteristic_onSubscribedCentrals(&data, &tx, Some(&to))
            };
            if !ok {
                // Transmit queue full: resume in peripheralManagerIsReadyToUpdateSubscribers.
                return;
            }
            if let Some(l) = inner.q.lock().0.peripherals.get_mut(&id) {
                l.out.pop_front();
            }
            inner.sent(link_id);
        }
    }
}

// ── links ────────────────────────────────────────────────────────────────

fn new_link(inner: &Arc<Inner>, role: LinkRole, device: DeviceHandle, mtu: usize) -> BleLink {
    let id = inner.next_id.fetch_add(1, Ordering::Relaxed);
    let close = CancellationToken::new();
    let (link, mut out_rx, in_tx) = link_pair(id, role, device.clone(), mtu, close.clone());
    let queued = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let drained = Arc::new(Notify::new());
    inner.links.lock().insert(
        id,
        LinkIo {
            inbound: in_tx,
            close: close.clone(),
            queued: queued.clone(),
            drained: drained.clone(),
        },
    );
    let me = inner.clone();
    tokio::spawn(async move {
        loop {
            let pkt = tokio::select! {
                _ = close.cancelled() => break,
                p = out_rx.recv() => match p { Some(p) => p, None => break },
            };
            // Bound what sits on the dispatch queue.
            while queued.load(Ordering::Relaxed) >= MAX_QUEUED {
                tokio::select! {
                    _ = close.cancelled() => return finish(&me, id, role, device),
                    _ = drained.notified() => {}
                    _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                }
            }
            queued.fetch_add(1, Ordering::Relaxed);
            let dev = device.0.clone();
            me.on_queue(move |inner| {
                {
                    let mut g = inner.q.lock();
                    match role {
                        LinkRole::Central => {
                            if let Some(l) = g.0.centrals.get_mut(&dev) {
                                l.out.push_back(pkt);
                            }
                        }
                        LinkRole::Peripheral => {
                            if let Some(l) = g.0.peripherals.get_mut(&dev) {
                                l.out.push_back(pkt);
                            }
                        }
                    }
                }
                match role {
                    LinkRole::Central => pump_central(inner, &dev),
                    LinkRole::Peripheral => pump_peripheral(inner),
                }
            });
        }
        finish(&me, id, role, device);
    });
    link
}

fn finish(inner: &Arc<Inner>, id: u64, role: LinkRole, device: DeviceHandle) {
    inner.close_link(id);
    inner.on_queue(move |inner| match role {
        LinkRole::Central => fail_central(inner, &device.0, "closed".into()),
        LinkRole::Peripheral => {
            let mut g = inner.q.lock();
            if g.0
                .peripherals
                .get(&device.0)
                .is_some_and(|l| l.link_id == id)
            {
                g.0.peripherals.remove(&device.0);
            }
        }
    });
}

/// CoreBluetooth backend. See the [module docs](self).
#[derive(Clone)]
pub struct CoreBluetoothBackend {
    inner: Arc<Inner>,
}

impl Default for CoreBluetoothBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl CoreBluetoothBackend {
    /// Create the backend (managers are created by `start`).
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Inner {
                queue: DispatchQueue::new("tacit.ble.corebluetooth", DispatchQueueAttr::SERIAL),
                q: Mutex::new(QueueBound(QueueState::default())),
                events: Mutex::new(None),
                links: Mutex::new(HashMap::new()),
                next_id: AtomicU64::new(1),
            }),
        }
    }
}

#[async_trait]
impl BleBackend for CoreBluetoothBackend {
    fn name(&self) -> &'static str {
        "corebluetooth"
    }

    async fn start(&self, events: mpsc::Sender<BackendEvent>) -> CoreResult<()> {
        *self.inner.events.lock() = Some(events);
        let (tx, rx) = oneshot::channel();
        self.inner.on_queue(move |inner| {
            let cd = CentralDelegate::new(inner.clone());
            let pd = PeripheralManagerDelegate::new(inner.clone());
            // SAFETY: managers are created with delegates that live as long as
            // the backend (kept in QueueState) and with our serial queue.
            let (central, pmgr) = unsafe {
                (
                    CBCentralManager::initWithDelegate_queue(
                        CBCentralManager::alloc(),
                        Some(ProtocolObject::from_ref(&*cd)),
                        Some(&inner.queue),
                    ),
                    CBPeripheralManager::initWithDelegate_queue(
                        CBPeripheralManager::alloc(),
                        Some(ProtocolObject::from_ref(&*pd)),
                        Some(&inner.queue),
                    ),
                )
            };
            let mut g = inner.q.lock();
            g.0.central = Some(central);
            g.0.pmgr = Some(pmgr);
            g.0.central_delegate = Some(cd);
            g.0.periph_delegate = Some(pd);
            let _ = tx.send(());
        });
        rx.await
            .map_err(|_| CoreError::Transport("CoreBluetooth queue did not start".into()))?;
        info!("CoreBluetooth backend started");
        Ok(())
    }

    async fn set_advertising(&self, adv: Option<Advertisement>) -> CoreResult<()> {
        self.inner.on_queue(move |inner| {
            inner.q.lock().0.want_adv = adv;
            apply_adv(inner);
        });
        Ok(())
    }

    async fn set_scanning(&self, scan: Option<ScanParams>) -> CoreResult<()> {
        self.inner.on_queue(move |inner| {
            inner.q.lock().0.want_scan = scan;
            apply_scan(inner);
        });
        Ok(())
    }

    async fn connect(&self, device: &DeviceHandle, timeout: Duration) -> CoreResult<BleLink> {
        let (tx, rx) = oneshot::channel();
        let id = device.0.clone();
        self.inner.on_queue(move |inner| {
            let (central, peripheral, delegate) = {
                let g = inner.q.lock();
                (
                    g.0.central.clone(),
                    g.0.discovered.get(&id).cloned(),
                    g.0.central_delegate.clone(),
                )
            };
            let (Some(central), Some(p), Some(d)) = (central, peripheral, delegate) else {
                let _ = tx.send(Err("unknown device".to_string()));
                return;
            };
            {
                let mut g = inner.q.lock();
                if g.0.centrals.contains_key(&id) {
                    let _ = tx.send(Err("already connecting".to_string()));
                    return;
                }
                g.0.centrals.insert(
                    id.clone(),
                    CentralLink {
                        link_id: 0,
                        peripheral: p.clone(),
                        rx: None,
                        tx: None,
                        connect: Some(tx),
                        out: VecDeque::new(),
                        open: false,
                    },
                );
            }
            // SAFETY: valid objects; the delegate outlives the peripheral's use.
            unsafe {
                p.setDelegate(Some(ProtocolObject::from_ref(&*d)));
                central.connectPeripheral_options(&p, None);
            }
        });
        let res = tokio::time::timeout(timeout, rx).await;
        let mtu = match res {
            Ok(Ok(Ok(mtu))) => mtu,
            Ok(Ok(Err(e))) => {
                return Err(CoreError::Transport(format!("connect to {device}: {e}")))
            }
            Ok(Err(_)) => return Err(CoreError::Transport("connect request dropped".into())),
            Err(_) => {
                let id = device.0.clone();
                self.inner
                    .on_queue(move |inner| fail_central(inner, &id, "timed out".into()));
                return Err(CoreError::Transport(format!(
                    "connect to {device} timed out"
                )));
            }
        };
        let link = new_link(&self.inner, LinkRole::Central, device.clone(), mtu);
        let link_id = link.id;
        let id = device.0.clone();
        self.inner.on_queue(move |inner| {
            if let Some(l) = inner.q.lock().0.centrals.get_mut(&id) {
                l.link_id = link_id;
            }
        });
        Ok(link)
    }

    async fn stop(&self) {
        let links: Vec<CancellationToken> = self
            .inner
            .links
            .lock()
            .drain()
            .map(|(_, l)| l.close)
            .collect();
        for l in links {
            l.cancel();
        }
        *self.inner.events.lock() = None;
        self.inner.on_queue(|inner| {
            let (central, pmgr, peripherals) = {
                let mut g = inner.q.lock();
                g.0.want_adv = None;
                g.0.want_scan = None;
                let ps: Vec<Retained<CBPeripheral>> =
                    g.0.centrals.drain().map(|(_, l)| l.peripheral).collect();
                g.0.peripherals.clear();
                (g.0.central.clone(), g.0.pmgr.clone(), ps)
            };
            // SAFETY: calls on valid managers.
            unsafe {
                if let Some(c) = central {
                    c.stopScan();
                    for p in peripherals {
                        c.cancelPeripheralConnection(&p);
                    }
                }
                if let Some(pm) = pmgr {
                    pm.stopAdvertising();
                    pm.removeAllServices();
                }
            }
            inner.q.lock().0.service_added = false;
        });
    }
}
