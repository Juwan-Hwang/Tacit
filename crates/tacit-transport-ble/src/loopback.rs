//! In-memory BLE medium for tests: many simulated devices sharing one "air".
//!
//! Each [`LoopbackBackend`] plays both roles. Advertisements are delivered to
//! every scanning device every [`LinkConditions::adv_interval`]; connections
//! become a pair of links whose packets cross the medium with the configured
//! MTU, latency, jitter (which reorders packets), loss and forced
//! disconnections. Nothing here touches a real radio.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use rand::Rng;
use tacit_core::{CoreError, CoreResult};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::backend::{
    link_pair, Advertisement, BackendEvent, BleBackend, BleLink, DeviceHandle, LinkRole, ScanParams,
};

/// Impairments of the simulated medium.
#[derive(Debug, Clone)]
pub struct LinkConditions {
    /// Largest packet (ATT MTU − 3); larger packets are dropped.
    pub mtu: usize,
    /// Probability that a packet is lost.
    pub loss: f64,
    /// Base one-way latency.
    pub latency: Duration,
    /// Extra random delay in `0..jitter` (reorders packets).
    pub jitter: Duration,
    /// Close a link after this many packets crossed it (both directions).
    pub disconnect_after: Option<u64>,
    /// Probability that a connection attempt fails.
    pub connect_failure: f64,
    /// How often advertisements reach scanners.
    pub adv_interval: Duration,
}

impl Default for LinkConditions {
    fn default() -> Self {
        Self {
            mtu: 182,
            loss: 0.0,
            latency: Duration::from_millis(2),
            jitter: Duration::ZERO,
            disconnect_after: None,
            connect_failure: 0.0,
            adv_interval: Duration::from_millis(50),
        }
    }
}

#[derive(Default)]
struct Device {
    events: Option<mpsc::Sender<BackendEvent>>,
    advertising: Option<Advertisement>,
    scanning: Option<ScanParams>,
    powered: bool,
    links: Vec<CancellationToken>,
}

#[derive(Default)]
struct State {
    devices: HashMap<String, Device>,
    blocked: HashSet<(String, String)>,
    conditions: LinkConditions,
    /// (central, peripheral) → number of connection attempts.
    attempts: HashMap<(String, String), u64>,
}

/// The shared simulated air. Cheap to clone.
#[derive(Clone, Default)]
pub struct LoopbackMedium {
    state: Arc<Mutex<State>>,
    next_link: Arc<AtomicU64>,
    cancel: CancellationToken,
}

impl LoopbackMedium {
    /// New medium with the given conditions.
    pub fn new(conditions: LinkConditions) -> Self {
        let m = Self::default();
        m.state.lock().conditions = conditions;
        m
    }

    /// A backend for the device called `name` (its [`DeviceHandle`] on the air).
    pub fn backend(&self, name: &str) -> LoopbackBackend {
        self.state
            .lock()
            .devices
            .entry(name.to_string())
            .or_default();
        LoopbackBackend {
            medium: self.clone(),
            name: name.to_string(),
        }
    }

    /// Replace the impairments (applies to new packets and new links).
    pub fn set_conditions(&self, c: LinkConditions) {
        self.state.lock().conditions = c;
    }

    /// Current impairments.
    pub fn conditions(&self) -> LinkConditions {
        self.state.lock().conditions.clone()
    }

    /// Make `a` and `b` unable (or able again) to hear each other. Existing links
    /// between them are dropped.
    pub fn set_blocked(&self, a: &str, b: &str, blocked: bool) {
        let mut st = self.state.lock();
        let k1 = (a.to_string(), b.to_string());
        let k2 = (b.to_string(), a.to_string());
        if blocked {
            st.blocked.insert(k1);
            st.blocked.insert(k2);
        } else {
            st.blocked.remove(&k1);
            st.blocked.remove(&k2);
        }
        drop(st);
        if blocked {
            self.disconnect_all();
        }
    }

    /// Switch a device's radio on or off (off drops its links).
    pub fn set_powered(&self, name: &str, powered: bool) {
        let (events, links) = {
            let mut st = self.state.lock();
            let d = st.devices.entry(name.to_string()).or_default();
            d.powered = powered;
            let links = if powered {
                Vec::new()
            } else {
                std::mem::take(&mut d.links)
            };
            (d.events.clone(), links)
        };
        for l in links {
            l.cancel();
        }
        if let Some(ev) = events {
            let _ = ev.try_send(BackendEvent::AdapterChanged { powered });
        }
    }

    /// Drop every open link.
    pub fn disconnect_all(&self) {
        let links: Vec<CancellationToken> = {
            let mut st = self.state.lock();
            st.devices
                .values_mut()
                .flat_map(|d| std::mem::take(&mut d.links))
                .collect()
        };
        for l in links {
            l.cancel();
        }
    }

    /// Connection attempts made by `central` to `peripheral` so far.
    pub fn attempts(&self, central: &str, peripheral: &str) -> u64 {
        self.state
            .lock()
            .attempts
            .get(&(central.to_string(), peripheral.to_string()))
            .copied()
            .unwrap_or(0)
    }

    /// Number of open links (each connection counts twice, once per end).
    pub fn open_links(&self) -> usize {
        self.state
            .lock()
            .devices
            .values()
            .map(|d| d.links.iter().filter(|l| !l.is_cancelled()).count())
            .sum()
    }

    /// Stop the advertisement ticker of every backend.
    pub fn shutdown(&self) {
        self.cancel.cancel();
        self.disconnect_all();
    }

    fn can_hear(st: &State, a: &str, b: &str) -> bool {
        !st.blocked.contains(&(a.to_string(), b.to_string()))
    }
}

/// One simulated device. See [`LoopbackMedium`].
#[derive(Clone)]
pub struct LoopbackBackend {
    medium: LoopbackMedium,
    name: String,
}

impl LoopbackBackend {
    /// This device's handle on the air.
    pub fn handle(&self) -> DeviceHandle {
        DeviceHandle(self.name.clone())
    }
}

async fn advert_ticker(medium: LoopbackMedium, name: String) {
    loop {
        let interval = medium.state.lock().conditions.adv_interval;
        tokio::select! {
            _ = medium.cancel.cancelled() => break,
            _ = tokio::time::sleep(interval) => {}
        }
        let deliveries: Vec<(mpsc::Sender<BackendEvent>, BackendEvent)> = {
            let st = medium.state.lock();
            let Some(me) = st.devices.get(&name) else {
                break;
            };
            let (Some(scan), Some(events), true) = (&me.scanning, &me.events, me.powered) else {
                continue;
            };
            st.devices
                .iter()
                .filter(|(other, d)| {
                    **other != name && d.powered && LoopbackMedium::can_hear(&st, &name, other)
                })
                .filter_map(|(other, d)| {
                    let adv = d.advertising.as_ref()?;
                    (adv.service == scan.service).then(|| {
                        (
                            events.clone(),
                            BackendEvent::Discovered {
                                device: DeviceHandle(other.clone()),
                                candidates: vec![adv.service.to_vec(), adv.tag.to_vec()],
                                rssi: Some(-60),
                            },
                        )
                    })
                })
                .collect()
        };
        for (tx, ev) in deliveries {
            let _ = tx.try_send(ev);
        }
    }
}

/// Move packets from one end's outgoing channel to the other end's incoming one
/// through the impairments.
async fn pump(
    medium: LoopbackMedium,
    mut from: mpsc::Receiver<Vec<u8>>,
    to: mpsc::Sender<Vec<u8>>,
    close: CancellationToken,
    counter: Arc<AtomicU64>,
) {
    loop {
        let pkt = tokio::select! {
            _ = close.cancelled() => break,
            p = from.recv() => match p { Some(p) => p, None => break },
        };
        let c = medium.state.lock().conditions.clone();
        let n = counter.fetch_add(1, Ordering::Relaxed) + 1;
        if c.disconnect_after.is_some_and(|max| n >= max) {
            debug!("loopback: forced disconnect");
            close.cancel();
            break;
        }
        if pkt.len() > c.mtu {
            debug!(
                len = pkt.len(),
                mtu = c.mtu,
                "loopback: oversized packet dropped"
            );
            continue;
        }
        let (lost, delay) = {
            let mut rng = rand::thread_rng();
            let lost = c.loss > 0.0 && rng.gen_bool(c.loss.min(1.0));
            let extra = if c.jitter.is_zero() {
                Duration::ZERO
            } else {
                c.jitter.mul_f64(rng.gen::<f64>())
            };
            (lost, c.latency + extra)
        };
        if lost {
            continue;
        }
        let to = to.clone();
        let close = close.clone();
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            if !close.is_cancelled() {
                // A full receiver drops the packet, like a platform stack would.
                let _ = to.try_send(pkt);
            }
        });
    }
}

#[async_trait]
impl BleBackend for LoopbackBackend {
    fn name(&self) -> &'static str {
        "loopback"
    }

    async fn start(&self, events: mpsc::Sender<BackendEvent>) -> CoreResult<()> {
        {
            let mut st = self.medium.state.lock();
            let d = st.devices.entry(self.name.clone()).or_default();
            d.events = Some(events);
            d.powered = true;
        }
        tokio::spawn(advert_ticker(self.medium.clone(), self.name.clone()));
        Ok(())
    }

    async fn set_advertising(&self, adv: Option<Advertisement>) -> CoreResult<()> {
        let mut st = self.medium.state.lock();
        st.devices.entry(self.name.clone()).or_default().advertising = adv;
        Ok(())
    }

    async fn set_scanning(&self, scan: Option<ScanParams>) -> CoreResult<()> {
        let mut st = self.medium.state.lock();
        st.devices.entry(self.name.clone()).or_default().scanning = scan;
        Ok(())
    }

    async fn connect(&self, device: &DeviceHandle, timeout: Duration) -> CoreResult<BleLink> {
        let (cond, ok, peer_events) = {
            let mut st = self.medium.state.lock();
            *st.attempts
                .entry((self.name.clone(), device.0.clone()))
                .or_default() += 1;
            let cond = st.conditions.clone();
            let me_ok = st.devices.get(&self.name).is_some_and(|d| d.powered);
            let target = st.devices.get(&device.0);
            let ok = me_ok
                && LoopbackMedium::can_hear(&st, &self.name, &device.0)
                && target.is_some_and(|d| d.powered && d.advertising.is_some());
            let ev = target.and_then(|d| d.events.clone());
            (cond, ok, ev)
        };
        if !ok {
            tokio::time::sleep(timeout.min(Duration::from_millis(50))).await;
            return Err(CoreError::Transport(format!("{device} not reachable")));
        }
        let failed = cond.connect_failure > 0.0
            && rand::thread_rng().gen_bool(cond.connect_failure.min(1.0));
        if failed {
            tokio::time::sleep(cond.latency * 4).await;
            return Err(CoreError::Transport(format!(
                "connection to {device} failed"
            )));
        }
        let Some(peer_events) = peer_events else {
            return Err(CoreError::Transport(format!("{device} is not running")));
        };
        let close = CancellationToken::new();
        let id_c = self.medium.next_link.fetch_add(1, Ordering::Relaxed);
        let id_p = self.medium.next_link.fetch_add(1, Ordering::Relaxed);
        let (central, c_out, c_in) = link_pair(
            id_c,
            LinkRole::Central,
            device.clone(),
            cond.mtu,
            close.clone(),
        );
        let (periph, p_out, p_in) = link_pair(
            id_p,
            LinkRole::Peripheral,
            self.handle(),
            cond.mtu,
            close.clone(),
        );
        {
            let mut st = self.medium.state.lock();
            for n in [&self.name, &device.0] {
                if let Some(d) = st.devices.get_mut(n) {
                    d.links.retain(|l| !l.is_cancelled());
                    d.links.push(close.clone());
                }
            }
        }
        let counter = Arc::new(AtomicU64::new(0));
        tokio::spawn(pump(
            self.medium.clone(),
            c_out,
            p_in,
            close.clone(),
            counter.clone(),
        ));
        tokio::spawn(pump(
            self.medium.clone(),
            p_out,
            c_in,
            close.clone(),
            counter,
        ));
        tokio::time::sleep(cond.latency).await;
        if peer_events
            .try_send(BackendEvent::Accepted(periph))
            .is_err()
        {
            close.cancel();
            return Err(CoreError::Transport(format!("{device} is busy")));
        }
        Ok(central)
    }

    async fn stop(&self) {
        let links = {
            let mut st = self.medium.state.lock();
            match st.devices.get_mut(&self.name) {
                Some(d) => {
                    d.advertising = None;
                    d.scanning = None;
                    d.events = None;
                    std::mem::take(&mut d.links)
                }
                None => Vec::new(),
            }
        };
        for l in links {
            l.cancel();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::RadioMode;
    use crate::gatt::SERVICE_UUID;

    #[tokio::test]
    async fn discovery_connect_and_packets() {
        let m = LoopbackMedium::new(LinkConditions::default());
        let a = m.backend("a");
        let b = m.backend("b");
        let (ta, mut ra) = mpsc::channel(64);
        let (tb, mut rb) = mpsc::channel(64);
        a.start(ta).await.unwrap();
        b.start(tb).await.unwrap();
        b.set_advertising(Some(Advertisement {
            service: SERVICE_UUID,
            tag: [9; 16],
            mode: RadioMode::LowPower,
        }))
        .await
        .unwrap();
        a.set_scanning(Some(ScanParams {
            service: SERVICE_UUID,
            mode: RadioMode::LowPower,
        }))
        .await
        .unwrap();
        let ev = tokio::time::timeout(Duration::from_secs(2), ra.recv())
            .await
            .unwrap()
            .unwrap();
        let BackendEvent::Discovered {
            device, candidates, ..
        } = ev
        else {
            panic!("expected discovery")
        };
        assert_eq!(device, b.handle());
        assert!(candidates.contains(&vec![9; 16]));
        let mut link = a.connect(&device, Duration::from_secs(1)).await.unwrap();
        let BackendEvent::Accepted(mut pl) = rb.recv().await.unwrap() else {
            panic!("expected accept")
        };
        assert_eq!(pl.role, LinkRole::Peripheral);
        link.tx.send(b"ping".to_vec()).await.unwrap();
        assert_eq!(pl.rx.recv().await.unwrap(), b"ping");
        pl.tx.send(b"pong".to_vec()).await.unwrap();
        assert_eq!(link.rx.recv().await.unwrap(), b"pong");
        link.close.cancel();
        assert!(tokio::time::timeout(Duration::from_secs(1), pl.rx.recv())
            .await
            .unwrap()
            .is_none());
        assert_eq!(m.attempts("a", "b"), 1);
        m.shutdown();
    }

    #[tokio::test]
    async fn blocked_devices_cannot_connect() {
        let m = LoopbackMedium::new(LinkConditions::default());
        let a = m.backend("a");
        let b = m.backend("b");
        let (ta, _ra) = mpsc::channel(64);
        let (tb, _rb) = mpsc::channel(64);
        a.start(ta).await.unwrap();
        b.start(tb).await.unwrap();
        b.set_advertising(Some(Advertisement {
            service: SERVICE_UUID,
            tag: [1; 16],
            mode: RadioMode::LowPower,
        }))
        .await
        .unwrap();
        m.set_blocked("a", "b", true);
        assert!(a
            .connect(&b.handle(), Duration::from_millis(10))
            .await
            .is_err());
        m.set_blocked("a", "b", false);
        assert!(a
            .connect(&b.handle(), Duration::from_millis(10))
            .await
            .is_ok());
        m.shutdown();
    }
}
