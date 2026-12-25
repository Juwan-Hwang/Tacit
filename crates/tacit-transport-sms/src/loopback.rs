//! Simulated carrier network for tests: SMS between [`SmsTransport`]s with
//! configurable loss, duplication, latency and jitter (which reorders). No
//! modem or SIM is involved.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use rand::RngExt;

use crate::host::{normalize_number, SmsCapabilities, SmsHost, SmsPayload};
use crate::transport::SmsTransport;

/// Impairments of the simulated carrier.
#[derive(Debug, Clone)]
pub struct CarrierConditions {
    /// Probability that an SMS is lost.
    pub loss: f64,
    /// Probability that an SMS is delivered twice.
    pub duplicate: f64,
    /// Base delivery latency.
    pub latency: Duration,
    /// Extra random delay in `0..jitter` (reorders SMS).
    pub jitter: Duration,
    /// Whether data SMS are supported.
    pub data: bool,
    /// Whether text SMS are supported.
    pub text: bool,
}

impl Default for CarrierConditions {
    fn default() -> Self {
        Self {
            loss: 0.0,
            duplicate: 0.0,
            latency: Duration::from_millis(5),
            jitter: Duration::ZERO,
            data: true,
            text: true,
        }
    }
}

/// Where a simulated phone's received SMS go.
pub type SmsSink = Arc<dyn Fn(&str, SmsPayload) -> bool + Send + Sync>;

#[derive(Default)]
struct Net {
    phones: HashMap<String, SmsSink>,
    conditions: CarrierConditions,
    sent: HashMap<String, u64>,
    blocked: bool,
    log: Vec<(String, String, SmsPayload)>,
}

/// SMS kept by the capture log at most.
const LOG_CAP: usize = 10_000;

/// The simulated carrier. Cheap to clone.
#[derive(Clone)]
pub struct SmsNetwork {
    net: Arc<Mutex<Net>>,
    rt: tokio::runtime::Handle,
    delivered: Arc<AtomicU64>,
}

impl SmsNetwork {
    /// New network; must be created inside a tokio runtime (deliveries are
    /// scheduled on it).
    pub fn new(conditions: CarrierConditions) -> Self {
        Self {
            net: Arc::new(Mutex::new(Net {
                conditions,
                ..Net::default()
            })),
            rt: tokio::runtime::Handle::current(),
            delivered: Arc::new(AtomicU64::new(0)),
        }
    }

    /// A host (SIM) with phone number `number`.
    pub fn host(&self, number: &str) -> Arc<LoopbackSmsHost> {
        Arc::new(LoopbackSmsHost {
            number: normalize_number(number).unwrap_or_else(|| number.to_string()),
            network: self.clone(),
        })
    }

    /// Deliver SMS addressed to `number` to `transport`.
    pub fn attach(&self, number: &str, transport: &SmsTransport) {
        let t = transport.clone();
        self.attach_sink(number, Arc::new(move |from, p| t.on_sms_received(from, p)));
    }

    /// Deliver SMS addressed to `number` to `sink` (for example the FFI entry
    /// point the host app would call).
    pub fn attach_sink(&self, number: &str, sink: SmsSink) {
        let n = normalize_number(number).unwrap_or_else(|| number.to_string());
        self.net.lock().phones.insert(n, sink);
    }

    /// Change the impairments.
    pub fn set_conditions(&self, c: CarrierConditions) {
        self.net.lock().conditions = c;
    }

    /// Drop every SMS while `true` (no coverage).
    pub fn set_blocked(&self, blocked: bool) {
        self.net.lock().blocked = blocked;
    }

    /// SMS sent from `number` so far.
    pub fn sent_by(&self, number: &str) -> u64 {
        let n = normalize_number(number).unwrap_or_else(|| number.to_string());
        self.net.lock().sent.get(&n).copied().unwrap_or(0)
    }

    /// Every SMS sent so far as `(from, to, payload)` (first 10 000), as an
    /// eavesdropper on the carrier would see them.
    pub fn captured(&self) -> Vec<(String, String, SmsPayload)> {
        self.net.lock().log.clone()
    }

    /// SMS delivered so far (duplicates included).
    pub fn delivered(&self) -> u64 {
        self.delivered.load(Ordering::Relaxed)
    }

    /// Inject an SMS as if `from` had sent it to `to` (spoofing, garbage).
    pub fn inject(&self, from: &str, to: &str, payload: SmsPayload) {
        let n = normalize_number(to).unwrap_or_else(|| to.to_string());
        let target = self.net.lock().phones.get(&n).cloned();
        if let Some(t) = target {
            t(from, payload);
        }
    }

    fn send(&self, from: &str, to: &str, payload: SmsPayload) -> Result<(), String> {
        let to = normalize_number(to).ok_or("invalid number")?;
        let (target, c) = {
            let mut net = self.net.lock();
            *net.sent.entry(from.to_string()).or_default() += 1;
            if net.log.len() < LOG_CAP {
                net.log
                    .push((from.to_string(), to.clone(), payload.clone()));
            }
            let ok = match &payload {
                SmsPayload::Data { .. } => net.conditions.data,
                SmsPayload::Text(_) => net.conditions.text,
            };
            if !ok {
                return Err("not supported by the carrier".into());
            }
            if net.blocked {
                return Ok(());
            }
            (net.phones.get(&to).cloned(), net.conditions.clone())
        };
        let Some(target) = target else {
            return Ok(()); // unknown subscriber: silently lost, like a real network
        };
        let mut rng = rand::rng();
        if rng.random_bool(c.loss.clamp(0.0, 1.0)) {
            return Ok(());
        }
        let copies = if rng.random_bool(c.duplicate.clamp(0.0, 1.0)) {
            2
        } else {
            1
        };
        for _ in 0..copies {
            let jitter = if c.jitter.is_zero() {
                Duration::ZERO
            } else {
                c.jitter.mul_f64(rng.random::<f64>())
            };
            let delay = c.latency + jitter;
            let (t, from, p) = (target.clone(), from.to_string(), payload.clone());
            let delivered = self.delivered.clone();
            self.rt.spawn(async move {
                tokio::time::sleep(delay).await;
                delivered.fetch_add(1, Ordering::Relaxed);
                t(&from, p);
            });
        }
        Ok(())
    }
}

/// One simulated SIM.
pub struct LoopbackSmsHost {
    number: String,
    network: SmsNetwork,
}

impl LoopbackSmsHost {
    /// This SIM's number.
    pub fn number(&self) -> &str {
        &self.number
    }
}

impl SmsHost for LoopbackSmsHost {
    fn capabilities(&self) -> SmsCapabilities {
        let c = self.network.net.lock().conditions.clone();
        SmsCapabilities {
            data: c.data,
            text: c.text,
        }
    }

    fn send(&self, to: &str, payload: SmsPayload) -> Result<(), String> {
        self.network.send(&self.number, to, payload)
    }
}
