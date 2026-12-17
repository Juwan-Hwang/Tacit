//! [`BleTransport`]: discovery policy, link management and the
//! [`SyncTransport`] implementation.
//!
//! # Discovery and connection policy
//!
//! - **Advertising** carries the rotating tag of this device (see
//!   [`crate::gatt`]); the tag and advertisement are replaced at every epoch.
//!   Advertising stops while every trusted device already has a BLE link.
//! - **Scanning is duty-cycled**: scans of `scan_window` run only while some
//!   trusted device that [`BlePeers::wants_link`] has no BLE link. The pause
//!   between scans starts at `scan_interval_min` and doubles after every window
//!   that finds no wanted device, up to `scan_interval_max`; [`BleTransport::kick`]
//!   (network change, a peer going offline, the app coming to the foreground)
//!   resets it and scans at once.
//! - Advertisements whose tag does not belong to a trusted device are ignored:
//!   **unpaired devices are never connected to.**
//! - When both devices see each other, the one with the smaller `PeerId`
//!   connects first; the other waits `yield_delay` before trying itself. If both
//!   links come up anyway, the link whose central has the smaller `PeerId` is
//!   kept.
//! - Connection attempts back off exponentially (`reconnect_min` …
//!   `reconnect_max`, ±20 % jitter) per device; a link that authenticates resets
//!   the backoff.
//! - Inbound links (we are the peripheral) must authenticate within
//!   `handshake_timeout`; at most `max_unauthenticated` such links exist at a
//!   time and at most `max_links` links in total.
//!
//! # Link lifetime
//!
//! Every authenticated link sends an encrypted ping after `keepalive` of
//! silence and is dropped after `idle_timeout` without authenticated traffic.
//! The central re-keys a link every `rekey_interval`, and on
//! [`BleTransport::rekey_all`] (after a revocation).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use parking_lot::Mutex;
use tacit_core::{CoreError, CoreResult, DataFrame, NetworkType, PeerId, Priority};
use tacit_crypto::{DeviceIdentity, PeerAuthorizer};
use tacit_link::{ArqConfig, Binding, PadPolicy, SecureSession, SessionConfig, SessionRole};
use tacit_transport::{
    decode_authenticated_frame, encode_control, encode_data_frame, ControlMsg, PathPreference,
    SyncTransport, TransportEvent, MAX_FRAME_SIZE,
};
use tokio::sync::{mpsc, Notify};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::backend::{
    Advertisement, BackendEvent, BleBackend, BleLink, DeviceHandle, LinkRole, RadioMode, ScanParams,
};
use crate::gatt::{epoch_at, tag, TagMatcher, DEFAULT_TAG_EPOCH, SERVICE_UUID};
use crate::link::{run_link, LinkCtl, LinkHandle, LinkParams, PeerQueue, CHUNK, PAD_BUCKETS};

/// Noise prologue label of BLE sessions.
pub const BLE_SESSION_LABEL: &[u8] = b"tacit-ble-noise";

/// Which devices BLE should look for.
pub trait BlePeers: Send + Sync + 'static {
    /// The trusted devices and their Ed25519 public keys.
    fn trusted_keys(&self) -> Vec<(PeerId, [u8; 32])>;

    /// Whether a BLE link to `peer` is worth having now (for example: no direct
    /// QUIC connection exists). Existing links are kept either way.
    fn wants_link(&self, _peer: &PeerId) -> bool {
        true
    }
}

/// BLE transport settings.
#[derive(Debug, Clone)]
pub struct BleConfig {
    /// Device group; must match the peers' (part of the Noise prologue).
    pub group_id: String,
    /// Rotation period of the advertised tag.
    pub tag_epoch: Duration,
    /// Advertising duty cycle.
    pub advertise_mode: RadioMode,
    /// Scanning duty cycle while a scan window is open.
    pub scan_mode: RadioMode,
    /// Length of one scan window.
    pub scan_window: Duration,
    /// Shortest pause between scan windows.
    pub scan_interval_min: Duration,
    /// Longest pause between scan windows.
    pub scan_interval_max: Duration,
    /// Connect + MTU exchange + service discovery + subscription.
    pub connect_timeout: Duration,
    /// First retry delay after a failed connection.
    pub reconnect_min: Duration,
    /// Longest retry delay.
    pub reconnect_max: Duration,
    /// How long the device with the larger `PeerId` lets the other connect first.
    pub yield_delay: Duration,
    /// Links (both roles) at most.
    pub max_links: usize,
    /// Inbound links still handshaking at most.
    pub max_unauthenticated: usize,
    /// Ping after this long without hearing from the peer.
    pub keepalive: Duration,
    /// Drop the link after this long without authenticated traffic.
    pub idle_timeout: Duration,
    /// A new link must authenticate within this time.
    pub handshake_timeout: Duration,
    /// Central re-keys a link this often.
    pub rekey_interval: Duration,
    /// How long `send_*` waits for room in a link's queue.
    pub op_timeout: Duration,
    /// Frames queued per link.
    pub out_queue: usize,
    /// Capacity of the event channel returned by [`BleTransport::start`].
    pub event_queue: usize,
    /// ARQ parameters (`mtu` is taken from each link).
    pub arq: ArqConfig,
}

impl Default for BleConfig {
    fn default() -> Self {
        Self {
            group_id: String::new(),
            tag_epoch: DEFAULT_TAG_EPOCH,
            advertise_mode: RadioMode::LowPower,
            scan_mode: RadioMode::LowPower,
            scan_window: Duration::from_secs(4),
            scan_interval_min: Duration::from_secs(20),
            scan_interval_max: Duration::from_secs(300),
            connect_timeout: Duration::from_secs(15),
            reconnect_min: Duration::from_secs(2),
            reconnect_max: Duration::from_secs(300),
            yield_delay: Duration::from_secs(3),
            max_links: 6,
            max_unauthenticated: 2,
            keepalive: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(35),
            handshake_timeout: Duration::from_secs(15),
            rekey_interval: Duration::from_secs(3600),
            op_timeout: Duration::from_secs(10),
            out_queue: 64,
            event_queue: 256,
            arq: ArqConfig::default(),
        }
    }
}

impl BleConfig {
    fn validate(&self) -> CoreResult<()> {
        let bad = |m: &str| Err(CoreError::Config(format!("BLE: {m}")));
        if self.tag_epoch < Duration::from_secs(1) {
            return bad("tag_epoch must be ≥ 1 s");
        }
        if self.scan_window.is_zero()
            || self.scan_interval_min.is_zero()
            || self.scan_interval_min > self.scan_interval_max
        {
            return bad("invalid scan duty cycle");
        }
        if self.reconnect_min.is_zero() || self.reconnect_min > self.reconnect_max {
            return bad("reconnect_min must be > 0 and ≤ reconnect_max");
        }
        if self.max_links == 0 || self.max_unauthenticated == 0 {
            return bad("max_links and max_unauthenticated must be > 0");
        }
        if self.keepalive.is_zero() || self.idle_timeout <= self.keepalive {
            return bad("idle_timeout must exceed keepalive");
        }
        if self.out_queue == 0 || self.event_queue == 0 {
            return bad("queues must be > 0");
        }
        Ok(())
    }
}

/// A monotonically increasing counter.
#[derive(Debug, Default)]
pub struct Counter(AtomicU64);

impl Counter {
    pub(crate) fn inc(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
    pub(crate) fn add(&self, n: u64) {
        self.0.fetch_add(n, Ordering::Relaxed);
    }
    /// Current value.
    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

#[derive(Debug, Default)]
pub(crate) struct Stats {
    pub links_opened: Counter,
    pub links_authenticated: Counter,
    pub auth_failures: Counter,
    pub connect_failures: Counter,
    pub frames_in: Counter,
    pub frames_out: Counter,
    pub packets_in: Counter,
    pub packets_out: Counter,
    pub retransmits: Counter,
    pub ignored_adverts: Counter,
}

/// Snapshot of the transport's counters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BleStats {
    /// Links opened (both roles).
    pub links_opened: u64,
    /// Links that authenticated a paired device.
    pub links_authenticated: u64,
    /// Links dropped for failing or not finishing authentication.
    pub auth_failures: u64,
    /// Failed outgoing connection attempts.
    pub connect_failures: u64,
    /// Tacit frames received.
    pub frames_in: u64,
    /// Tacit frames sent.
    pub frames_out: u64,
    /// Link packets received (closed links).
    pub packets_in: u64,
    /// Link packets sent (closed links).
    pub packets_out: u64,
    /// Link packets retransmitted (closed links).
    pub retransmits: u64,
    /// Advertisements with a Tacit service UUID but no recognised tag.
    pub ignored_adverts: u64,
    /// Authenticated links now.
    pub connected: usize,
    /// Whether the adapter is usable.
    pub powered: bool,
    /// Whether a scan window is open.
    pub scanning: bool,
    /// Whether this device is advertising.
    pub advertising: bool,
}

fn saturating_dec(a: &AtomicUsize) {
    let mut cur = a.load(Ordering::Relaxed);
    while cur > 0 {
        match a.compare_exchange_weak(cur, cur - 1, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return,
            Err(v) => cur = v,
        }
    }
}

/// Outcome of [`Shared::register`].
pub(crate) enum Registration {
    /// The link is the peer's link and sends the peer's queued frames.
    Active(Arc<PeerQueue>),
    /// Another link to the same peer is preferred: this one delivers what the
    /// peer already sent on it, then closes gracefully.
    Duplicate,
    /// The peer is no longer trusted.
    Untrusted,
}

/// State shared by the transport handle, the discovery loop and link drivers.
pub(crate) struct Shared {
    pub cfg: BleConfig,
    pub identity: Arc<DeviceIdentity>,
    pub authorizer: Arc<dyn PeerAuthorizer>,
    pub peers_policy: Arc<dyn BlePeers>,
    pub backend: Arc<dyn BleBackend>,
    pub local: PeerId,
    pub links: Mutex<HashMap<PeerId, LinkHandle>>,
    pub queues: Mutex<HashMap<PeerId, Arc<PeerQueue>>>,
    pub unauthenticated: AtomicUsize,
    pub open_links: AtomicUsize,
    pub events: mpsc::Sender<TransportEvent>,
    pub cancel: CancellationToken,
    pub kick: Notify,
    pub stats: Stats,
    pub radio: Mutex<RadioState>,
    pub link_params: Arc<LinkParams>,
    /// Peers whose link authenticated since the dialer last looked (resets backoff).
    pub authenticated: Mutex<Vec<PeerId>>,
    /// Peers with an outgoing link still handshaking (no second dial meanwhile).
    pub dialing: Mutex<std::collections::HashSet<PeerId>>,
}

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct RadioState {
    pub powered: bool,
    pub scanning: bool,
    pub advertising: bool,
}

impl Shared {
    /// An authenticated link wants to become the link to `peer`. Returns the
    /// peer's outbound queue, or why the link must not carry outbound frames.
    pub(crate) async fn register(&self, peer: &PeerId, handle: LinkHandle) -> Registration {
        self.unauthenticated_done(handle.role);
        if !self.authorizer.is_trusted_peer(peer) {
            return Registration::Untrusted;
        }
        let preferred_central = std::cmp::min(&self.local, peer).clone();
        let central_of = |role: LinkRole| match role {
            LinkRole::Central => self.local.clone(),
            LinkRole::Peripheral => peer.clone(),
        };
        let (accept, replaced, first) = {
            let mut links = self.links.lock();
            match links.get(peer) {
                Some(old) => {
                    let new_pref = central_of(handle.role) == preferred_central;
                    let old_pref = central_of(old.role) == preferred_central;
                    if old_pref && !new_pref {
                        (false, None, false)
                    } else {
                        let old = links.insert(peer.clone(), handle);
                        (true, old, false)
                    }
                }
                None => {
                    links.insert(peer.clone(), handle);
                    (true, None, true)
                }
            }
        };
        if let Some(old) = replaced {
            debug!(peer = %peer, old_link = old.link_id, "replacing duplicate BLE link");
            let _ = old.ctl.try_send(LinkCtl::Handover);
        }
        if !accept {
            return Registration::Duplicate;
        }
        let queue = self
            .queues
            .lock()
            .entry(peer.clone())
            .or_insert_with(|| Arc::new(PeerQueue::new(self.cfg.out_queue)))
            .clone();
        {
            self.stats.links_authenticated.inc();
            self.authenticated.lock().push(peer.clone());
            if first {
                let _ = self
                    .events
                    .send(TransportEvent::PeerOnline {
                        peer_id: peer.clone(),
                    })
                    .await;
            }
        }
        Registration::Active(queue)
    }

    fn unauthenticated_done(&self, role: LinkRole) {
        if role == LinkRole::Peripheral {
            saturating_dec(&self.unauthenticated);
        }
    }

    /// A link driver exited.
    pub(crate) async fn link_ended(
        &self,
        link_id: u64,
        role: LinkRole,
        peer: Option<PeerId>,
        authenticated: bool,
    ) {
        saturating_dec(&self.open_links);
        if !authenticated {
            // An inbound link that never authenticated gives its slot back.
            self.unauthenticated_done(role);
        }

        let Some(peer) = peer else {
            return;
        };
        let removed = {
            let mut links = self.links.lock();
            if links.get(&peer).is_some_and(|h| h.link_id == link_id) {
                links.remove(&peer);
                // Frames still queued are stale once the peer is offline: the
                // engine re-syncs when it comes back.
                self.queues.lock().remove(&peer);
                true
            } else {
                false
            }
        };
        if removed {
            info!(peer = %peer, "BLE path down");
            let _ = self
                .events
                .send(TransportEvent::PeerOffline { peer_id: peer })
                .await;
            // Look for it again soon (it may have moved out of range briefly).
            self.kick.notify_one();
        }
    }

    /// Decode an authenticated frame and hand it to the engine.
    pub(crate) async fn deliver(&self, peer: &PeerId, frame: &[u8]) {
        match decode_authenticated_frame(peer, frame) {
            Ok(ev) => {
                let _ = self.events.send(ev).await;
            }
            Err(e) => debug!(peer = %peer, error = %e, "undecodable frame over BLE"),
        }
    }

    fn has_link(&self, peer: &PeerId) -> bool {
        self.links.lock().contains_key(peer)
    }

    fn session(&self, role: LinkRole, expected: Option<PeerId>) -> CoreResult<SecureSession> {
        SecureSession::new(
            self.identity.clone(),
            self.authorizer.clone(),
            SessionConfig {
                label: BLE_SESSION_LABEL,
                group_id: self.cfg.group_id.clone(),
                binding: Binding::Interactive,
                handshake_timeout: self.cfg.handshake_timeout,
                max_body: CHUNK + 1,
                pad: PadPolicy::Buckets(PAD_BUCKETS.to_vec()),
                previous_key_grace: Duration::from_secs(10),
                resets: true,
            },
            match role {
                LinkRole::Central => SessionRole::Initiator,
                LinkRole::Peripheral => SessionRole::Responder,
            },
            expected,
        )
    }

    fn spawn_link(
        self: &Arc<Self>,
        link: BleLink,
        expected: Option<PeerId>,
        guard: Option<DialGuard>,
    ) {
        let session = match self.session(link.role, expected) {
            Ok(s) => s,
            Err(e) => {
                warn!(error = %e, "cannot create BLE session");
                self.unauthenticated_done(link.role);
                link.close.cancel();
                return;
            }
        };
        self.open_links.fetch_add(1, Ordering::Relaxed);
        self.stats.links_opened.inc();
        tokio::spawn(run_link(
            self.clone(),
            link,
            session,
            self.link_params.clone(),
            guard,
        ));
    }
}

/// Marks a peer as being dialled until the outgoing link authenticates or ends.
pub(crate) struct DialGuard {
    shared: std::sync::Weak<Shared>,
    peer: PeerId,
}

impl DialGuard {
    fn new(shared: &Arc<Shared>, peer: PeerId) -> Self {
        shared.dialing.lock().insert(peer.clone());
        Self {
            shared: Arc::downgrade(shared),
            peer,
        }
    }
}

impl Drop for DialGuard {
    fn drop(&mut self) {
        if let Some(s) = self.shared.upgrade() {
            s.dialing.lock().remove(&self.peer);
        }
    }
}

/// BLE sync transport. Cheap to clone.
#[derive(Clone)]
pub struct BleTransport {
    shared: Arc<Shared>,
}

impl BleTransport {
    /// Start the transport on `backend`: registers the GATT service, then
    /// advertises, scans and connects according to the policy above.
    pub async fn start(
        cfg: BleConfig,
        backend: Arc<dyn BleBackend>,
        identity: Arc<DeviceIdentity>,
        authorizer: Arc<dyn PeerAuthorizer>,
        peers: Arc<dyn BlePeers>,
    ) -> CoreResult<(Self, mpsc::Receiver<TransportEvent>)> {
        cfg.validate()?;
        let (ev_tx, ev_rx) = mpsc::channel(cfg.event_queue);
        let link_params = Arc::new(LinkParams {
            arq: cfg.arq.clone(),
            keepalive: cfg.keepalive,
            idle_timeout: cfg.idle_timeout,
            auth_timeout: cfg.handshake_timeout,
            rekey_interval: cfg.rekey_interval,
            close_grace: Duration::from_secs(2),
            max_frame: MAX_FRAME_SIZE,
        });
        let shared = Arc::new(Shared {
            local: identity.peer_id(),
            cfg,
            identity,
            authorizer,
            peers_policy: peers,
            backend: backend.clone(),
            links: Mutex::new(HashMap::new()),
            queues: Mutex::new(HashMap::new()),
            unauthenticated: AtomicUsize::new(0),
            open_links: AtomicUsize::new(0),
            events: ev_tx,
            cancel: CancellationToken::new(),
            kick: Notify::new(),
            stats: Stats::default(),
            radio: Mutex::new(RadioState::default()),
            link_params,
            authenticated: Mutex::new(Vec::new()),
            dialing: Mutex::new(std::collections::HashSet::new()),
        });
        let (be_tx, be_rx) = mpsc::channel(256);
        backend.start(be_tx).await?;
        shared.radio.lock().powered = true;
        info!(backend = backend.name(), "BLE transport started");
        tokio::spawn(control_loop(shared.clone(), be_rx));
        Ok((Self { shared }, ev_rx))
    }

    /// Whether an authenticated BLE link to `peer` exists.
    pub fn is_connected(&self, peer: &PeerId) -> bool {
        self.shared.has_link(peer)
    }

    /// Peers with an authenticated BLE link.
    pub fn connected_peers(&self) -> Vec<PeerId> {
        let mut v: Vec<PeerId> = self.shared.links.lock().keys().cloned().collect();
        v.sort();
        v
    }

    /// Close the link to `peer` (revocation, user request).
    pub fn close_peer(&self, peer: &PeerId) {
        if let Some(h) = self.shared.links.lock().get(peer) {
            let _ = h.ctl.try_send(LinkCtl::Close);
        }
    }

    /// Re-key every link with a fresh handshake (after a revocation).
    pub fn rekey_all(&self) -> usize {
        let links = self.shared.links.lock();
        for h in links.values() {
            let _ = h.ctl.try_send(LinkCtl::Rekey);
        }
        links.len()
    }

    /// Scan now and reset the scan backoff (network change, a peer went offline
    /// on its other paths, the app came to the foreground).
    pub fn kick(&self) {
        self.shared.kick.notify_one();
    }

    /// Counter snapshot.
    pub fn stats(&self) -> BleStats {
        let s = &self.shared.stats;
        let r = *self.shared.radio.lock();
        BleStats {
            links_opened: s.links_opened.get(),
            links_authenticated: s.links_authenticated.get(),
            auth_failures: s.auth_failures.get(),
            connect_failures: s.connect_failures.get(),
            frames_in: s.frames_in.get(),
            frames_out: s.frames_out.get(),
            packets_in: s.packets_in.get(),
            packets_out: s.packets_out.get(),
            retransmits: s.retransmits.get(),
            ignored_adverts: s.ignored_adverts.get(),
            connected: self.shared.links.lock().len(),
            powered: r.powered,
            scanning: r.scanning,
            advertising: r.advertising,
        }
    }

    /// Close every link gracefully, stop the radio and the background tasks.
    pub async fn shutdown(&self) {
        if self.shared.cancel.is_cancelled() {
            return;
        }
        self.shared.cancel.cancel();
        // Links see the cancellation and send a Close; give them a moment.
        let deadline = Instant::now() + Duration::from_secs(2);
        while self.shared.open_links.load(Ordering::Relaxed) > 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        self.shared.backend.stop().await;
        info!("BLE transport stopped");
    }

    async fn send_frame(&self, peer: &PeerId, bytes: Vec<u8>) -> CoreResult<()> {
        if bytes.len() > MAX_FRAME_SIZE {
            return Err(CoreError::Transport("frame exceeds the size limit".into()));
        }
        if !self.shared.has_link(peer) {
            return Err(CoreError::Transport(format!("no BLE link to {peer}")));
        }
        let out = self
            .shared
            .queues
            .lock()
            .get(peer)
            .map(|q| q.tx.clone())
            .ok_or_else(|| CoreError::Transport(format!("no BLE link to {peer}")))?;
        match tokio::time::timeout(self.shared.cfg.op_timeout, out.send(bytes)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(CoreError::Transport(format!("BLE link to {peer} closed"))),
            Err(_) => Err(CoreError::Transport(format!(
                "BLE link to {peer} is congested"
            ))),
        }
    }
}

#[async_trait]
impl SyncTransport for BleTransport {
    async fn send_data(
        &self,
        peer_id: &PeerId,
        frame: DataFrame,
        _priority: Priority,
        _path: PathPreference,
    ) -> CoreResult<()> {
        let bytes = encode_data_frame(&frame).map_err(|e| CoreError::Transport(e.to_string()))?;
        self.send_frame(peer_id, bytes).await
    }

    async fn send_control(
        &self,
        peer_id: &PeerId,
        msg: ControlMsg,
        _priority: Priority,
    ) -> CoreResult<()> {
        let bytes = encode_control(&msg, 0).map_err(|e| CoreError::Transport(e.to_string()))?;
        self.send_frame(peer_id, bytes).await
    }

    async fn reconnect_peer(&self, peer_id: &PeerId) -> CoreResult<()> {
        self.close_peer(peer_id);
        self.kick();
        Ok(())
    }

    async fn notify_network_changed(&self, online: bool, _net: NetworkType) -> CoreResult<()> {
        // BLE does not depend on IP connectivity, but a change usually means the
        // device moved: look around again.
        if online {
            self.kick();
        }
        Ok(())
    }
}

#[derive(Debug)]
struct DialState {
    device: DeviceHandle,
    backoff: Duration,
    next_attempt: Instant,
    in_flight: bool,
}

/// ±20 % jitter.
fn jitter(d: Duration) -> Duration {
    let pct: u32 = rand::random::<u32>() % 41 + 80;
    d * pct / 100
}

struct Control {
    shared: Arc<Shared>,
    matcher: TagMatcher<PeerId>,
    matcher_built: Instant,
    trusted: Vec<(PeerId, [u8; 32])>,
    adv_epoch: Option<u64>,
    scan_until: Option<Instant>,
    next_scan: Instant,
    scan_interval: Duration,
    found_in_window: bool,
    dial: HashMap<PeerId, DialState>,
    radio_retry: Option<Instant>,
}

impl Control {
    fn refresh_trusted(&mut self, now: Instant) {
        let epoch = epoch_at(SystemTime::now(), self.shared.cfg.tag_epoch);
        if epoch != self.matcher.epoch()
            || now.saturating_duration_since(self.matcher_built) >= Duration::from_secs(15)
        {
            self.trusted = self.shared.peers_policy.trusted_keys();
            self.matcher = TagMatcher::new(&self.trusted, epoch);
            self.matcher_built = now;
            self.dial
                .retain(|p, _| self.trusted.iter().any(|(t, _)| t == p));
        }
    }

    fn wanted(&self) -> Vec<PeerId> {
        self.trusted
            .iter()
            .map(|(p, _)| p)
            .filter(|p| !self.shared.has_link(p) && self.shared.peers_policy.wants_link(p))
            .cloned()
            .collect()
    }

    async fn apply_radio(&mut self, now: Instant) {
        let powered = self.shared.radio.lock().powered;
        if self.radio_retry.is_some_and(|t| now < t) {
            return;
        }
        let mut failed = false;
        // Advertising: on while some trusted device lacks a BLE link.
        let want_adv = powered
            && !self.trusted.is_empty()
            && self.trusted.iter().any(|(p, _)| !self.shared.has_link(p));
        let epoch = epoch_at(SystemTime::now(), self.shared.cfg.tag_epoch);
        let advertising = self.shared.radio.lock().advertising;
        if want_adv && (self.adv_epoch != Some(epoch) || !advertising) {
            let adv = Advertisement {
                service: SERVICE_UUID,
                tag: tag(&self.shared.identity.public_key(), epoch),
                mode: self.shared.cfg.advertise_mode,
            };
            match self.shared.backend.set_advertising(Some(adv)).await {
                Ok(()) => {
                    self.adv_epoch = Some(epoch);
                    self.shared.radio.lock().advertising = true;
                    debug!(epoch, "BLE advertising (tag rotated)");
                }
                Err(e) => {
                    warn!(error = %e, "BLE advertising failed");
                    failed = true;
                }
            }
        } else if !want_adv && advertising {
            let _ = self.shared.backend.set_advertising(None).await;
            self.shared.radio.lock().advertising = false;
            self.adv_epoch = None;
        }
        // Scanning: duty-cycled while some wanted device lacks a link.
        let wanted = powered && !self.wanted().is_empty();
        let scanning = self.shared.radio.lock().scanning;
        if scanning {
            let over = self.scan_until.is_none_or(|t| now >= t);
            if over || !wanted {
                let _ = self.shared.backend.set_scanning(None).await;
                self.shared.radio.lock().scanning = false;
                self.scan_until = None;
                if !self.found_in_window {
                    self.scan_interval =
                        (self.scan_interval * 2).min(self.shared.cfg.scan_interval_max);
                }
                self.next_scan = now + jitter(self.scan_interval);
                debug!(next_in = ?self.scan_interval, "BLE scan window closed");
            }
        } else if wanted && now >= self.next_scan {
            let params = ScanParams {
                service: SERVICE_UUID,
                mode: self.shared.cfg.scan_mode,
            };
            match self.shared.backend.set_scanning(Some(params)).await {
                Ok(()) => {
                    self.shared.radio.lock().scanning = true;
                    self.scan_until = Some(now + self.shared.cfg.scan_window);
                    self.found_in_window = false;
                    debug!("BLE scan window opened");
                }
                Err(e) => {
                    warn!(error = %e, "BLE scanning failed");
                    failed = true;
                }
            }
        }
        if failed {
            // Permissions denied or adapter busy: retry later instead of spinning.
            self.radio_retry = Some(now + Duration::from_secs(30));
        } else {
            self.radio_retry = None;
        }
    }

    fn on_discovered(&mut self, device: DeviceHandle, candidates: &[Vec<u8>], now: Instant) {
        let Some(peer) = self.matcher.find(candidates) else {
            self.shared.stats.ignored_adverts.inc();
            return;
        };
        if self.shared.has_link(&peer) || !self.shared.peers_policy.wants_link(&peer) {
            return;
        }
        self.found_in_window = true;
        self.scan_interval = self.shared.cfg.scan_interval_min;
        let yield_first = self.shared.local > peer;
        let cfg = &self.shared.cfg;
        let st = self.dial.entry(peer.clone()).or_insert_with(|| DialState {
            device: device.clone(),
            backoff: cfg.reconnect_min,
            next_attempt: if yield_first {
                now + cfg.yield_delay
            } else {
                now
            },
            in_flight: false,
        });
        // Platforms rotate random addresses; always dial the latest one.
        st.device = device;
    }

    fn dial_due(&mut self, now: Instant) {
        let in_flight = self.dial.values().filter(|d| d.in_flight).count();
        let open = self.shared.open_links.load(Ordering::Relaxed);
        let mut budget = 2usize
            .saturating_sub(in_flight)
            .min(self.shared.cfg.max_links.saturating_sub(open + in_flight));
        for (peer, st) in self.dial.iter_mut() {
            if budget == 0 {
                break;
            }
            if st.in_flight
                || st.next_attempt > now
                || self.shared.has_link(peer)
                || self.shared.dialing.lock().contains(peer)
            {
                continue;
            }
            if !self.shared.peers_policy.wants_link(peer) {
                continue;
            }
            st.in_flight = true;
            budget -= 1;
            let shared = self.shared.clone();
            let peer = peer.clone();
            let device = st.device.clone();
            let guard = DialGuard::new(&self.shared, peer.clone());
            tokio::spawn(async move {
                debug!(peer = %peer, %device, "BLE connecting");
                let timeout = shared.cfg.connect_timeout;
                let res = tokio::select! {
                    _ = shared.cancel.cancelled() => return,
                    r = shared.backend.connect(&device, timeout) => r,
                };
                match res {
                    Ok(link) => shared.spawn_link(link, Some(peer), Some(guard)),
                    Err(e) => {
                        shared.stats.connect_failures.inc();
                        debug!(peer = %peer, %device, error = %e, "BLE connect failed");
                    }
                }
            });
            // Whatever happens, the next attempt waits for the backoff; a link that
            // authenticates resets it (see `Shared::register`).
            st.next_attempt = now + jitter(st.backoff);
            st.backoff = (st.backoff * 2).min(self.shared.cfg.reconnect_max);
        }
    }

    fn settle_dials(&mut self, now: Instant) {
        let done: Vec<PeerId> = std::mem::take(&mut *self.shared.authenticated.lock());
        for p in done {
            if let Some(st) = self.dial.get_mut(&p) {
                st.backoff = self.shared.cfg.reconnect_min;
            }
        }
        for st in self.dial.values_mut() {
            // A dial is "in flight" until its backoff window passes.
            if st.in_flight && now >= st.next_attempt {
                st.in_flight = false;
            }
        }
    }
}

async fn control_loop(shared: Arc<Shared>, mut events: mpsc::Receiver<BackendEvent>) {
    let now = Instant::now();
    let mut c = Control {
        matcher: TagMatcher::new(&[], 0),
        matcher_built: now,
        trusted: Vec::new(),
        adv_epoch: None,
        scan_until: None,
        next_scan: now,
        scan_interval: shared.cfg.scan_interval_min,
        found_in_window: false,
        dial: HashMap::new(),
        radio_retry: None,
        shared,
    };
    c.matcher_built = now - Duration::from_secs(3600);
    let tick = Duration::from_millis(250);
    loop {
        let now = Instant::now();
        c.refresh_trusted(now);
        c.settle_dials(now);
        c.apply_radio(now).await;
        c.dial_due(now);
        tokio::select! {
            _ = c.shared.cancel.cancelled() => break,
            _ = c.shared.kick.notified() => {
                c.scan_interval = c.shared.cfg.scan_interval_min;
                c.next_scan = Instant::now();
                c.matcher_built = Instant::now() - Duration::from_secs(3600);
            }
            ev = events.recv() => {
                let Some(ev) = ev else {
                    warn!("BLE backend event stream ended");
                    break;
                };
                let now = Instant::now();
                match ev {
                    BackendEvent::Discovered { device, candidates, .. } => {
                        c.on_discovered(device, &candidates, now);
                    }
                    BackendEvent::Accepted(link) => {
                        let open = c.shared.open_links.load(Ordering::Relaxed);
                        let pending = c.shared.unauthenticated.load(Ordering::Relaxed);
                        if open >= c.shared.cfg.max_links || pending >= c.shared.cfg.max_unauthenticated {
                            debug!(link = link.id, open, pending, "refusing inbound BLE link (limits)");
                            link.close.cancel();
                            continue;
                        }
                        // Released by `register` or, if it never authenticates, `link_ended`.
                        c.shared.unauthenticated.fetch_add(1, Ordering::Relaxed);
                        c.shared.spawn_link(link, None, None);
                    }
                    BackendEvent::AdapterChanged { powered } => {
                        info!(powered, "BLE adapter state changed");
                        let mut r = c.shared.radio.lock();
                        r.powered = powered;
                        if !powered {
                            r.scanning = false;
                            r.advertising = false;
                        }
                        drop(r);
                        c.adv_epoch = None;
                        c.next_scan = now;
                    }
                }
            }
            _ = tokio::time::sleep(tick) => {}
        }
    }
    let _ = c.shared.backend.set_scanning(None).await;
    let _ = c.shared.backend.set_advertising(None).await;
    debug!("BLE control loop stopped");
}
