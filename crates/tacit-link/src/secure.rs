//! One authenticated, encrypted session with one paired device (sans-IO).
//!
//! The handshake is the hybrid `Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s` +
//! ML-KEM-768 handshake of `tacit-crypto` (the same one QUIC and the relay
//! end-to-end path use). After it completes, [`PeerAuthorizer`] maps the peer's
//! Ed25519 identity to a paired [`PeerId`]; anything else is rejected.
//!
//! # Wire format
//!
//! ```text
//! 0x01 HELLO  nonce(32)                         (interactive binding only)
//! 0x02 HS1    noise message 1
//! 0x03 HS2    noise message 2
//! 0x04 HS3    noise message 3
//! 0x10 DATA   session_id(8) counter(u64 BE) ciphertext
//!             plaintext = kind(1) len(u32 BE) body zero-padding
//! 0x20 RESET  session_id(8)                      ("I do not know this session")
//! ```
//!
//! `session_id` is the first 8 bytes of the Noise handshake hash. Each direction
//! uses its own counter as the explicit nonce of a stateless ChaCha20-Poly1305
//! transport; the receiver checks it against a 128-entry [`ReplayWindow`], so
//! loss and reordering are tolerated and replays are rejected.
//!
//! # Replay protection of the handshake ([`Binding`])
//!
//! - [`Binding::Interactive`] (BLE): before the handshake both sides send a fresh
//!   32-byte nonce in a HELLO, and the Noise prologue includes both nonces. An
//!   old handshake can never complete on a new link, and no clocks are involved.
//! - [`Binding::Timestamped`] (SMS, a store-and-forward carrier with no round
//!   trip to spare): the initiator's first message carries a timestamp and a
//!   random nonce, which the responder checks against a [`NonceCache`] window.
//!
//! # Rekeying
//!
//! A new handshake can run on an established session at any time. The initiator
//! keeps sending with the old keys until the responder confirms the new ones;
//! the old keys stay valid for decryption for [`SessionConfig::previous_key_grace`],
//! so frames in flight during the switch are not lost.

use std::sync::Arc;
use std::time::{Duration, Instant};

use rand::RngCore;
use tacit_core::{CoreError, CoreResult, PeerId};
use tacit_crypto::{
    DeviceIdentity, NoiseHandshake, NonceCache, PeerAuthorizer, StatelessTransport,
};
use tracing::{debug, warn};

use crate::replay::ReplayWindow;

const T_HELLO: u8 = 0x01;
const T_HS1: u8 = 0x02;
const T_HS2: u8 = 0x03;
const T_HS3: u8 = 0x04;
const T_DATA: u8 = 0x10;
const T_RESET: u8 = 0x20;

/// Bytes of a HELLO nonce.
pub const HELLO_NONCE: usize = 32;
/// `DATA` header: type + session id + counter.
pub const DATA_HEADER: usize = 1 + 8 + 8;
/// AEAD tag.
pub const TAG_LEN: usize = 16;
/// Plaintext header: kind + body length.
pub const PLAINTEXT_HEADER: usize = 1 + 4;
/// Total per-message overhead of a sealed message (without padding).
pub const SEAL_OVERHEAD: usize = DATA_HEADER + TAG_LEN + PLAINTEXT_HEADER;
/// Largest body one sealed message can carry.
pub const MAX_BODY: usize = StatelessTransport::MAX_PLAINTEXT - PLAINTEXT_HEADER;

type SessionId = [u8; 8];

/// What a sealed message carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MessageKind {
    /// Application bytes, delivered in [`SessionOutput::delivered`].
    App = 0,
    /// Liveness probe; answered automatically with a [`MessageKind::Pong`].
    Ping = 1,
    /// Answer to a ping.
    Pong = 2,
    /// Sent by the responder after the handshake: the initiator only uses new
    /// keys once it has received an authenticated message under them.
    Confirm = 3,
    /// The peer is closing the session.
    Close = 4,
    /// The peer asks this side to run a new handshake (only the side allowed to
    /// initiate can).
    RekeyRequest = 5,
}

impl MessageKind {
    fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            0 => Self::App,
            1 => Self::Ping,
            2 => Self::Pong,
            3 => Self::Confirm,
            4 => Self::Close,
            5 => Self::RekeyRequest,
            _ => return None,
        })
    }
}

/// How the handshake is protected against replay.
#[derive(Clone)]
pub enum Binding {
    /// Exchange fresh nonces (HELLO) and bind the handshake to them. For links
    /// with a cheap round trip (BLE).
    Interactive,
    /// Timestamp + nonce in the first handshake message, checked against this
    /// cache's window. For store-and-forward carriers (SMS).
    Timestamped(Arc<NonceCache>),
}

impl std::fmt::Debug for Binding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Interactive => f.write_str("Interactive"),
            Self::Timestamped(c) => write!(f, "Timestamped({:?})", c.window()),
        }
    }
}

/// Size padding of sealed plaintexts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PadPolicy {
    /// No padding.
    None,
    /// Pad the plaintext to the smallest listed size that fits (sizes ascending);
    /// larger plaintexts are not padded.
    Buckets(Vec<usize>),
    /// Pad so that `plaintext + offset` is a multiple of `unit` (for carriers that
    /// bill per fixed-size unit, padding to the unit boundary is free).
    Align {
        /// Unit size in bytes (> 0).
        unit: usize,
        /// Bytes added around the plaintext before it is split into units.
        offset: usize,
    },
}

impl PadPolicy {
    fn target(&self, len: usize) -> usize {
        let t = match self {
            Self::None => len,
            Self::Buckets(b) => b.iter().copied().find(|s| *s >= len).unwrap_or(len),
            Self::Align { unit, offset } if *unit > 0 => {
                let total = len + offset;
                total.div_ceil(*unit) * unit - offset
            }
            Self::Align { .. } => len,
        };
        t.clamp(len, StatelessTransport::MAX_PLAINTEXT.max(len))
    }
}

/// Which side may start a handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRole {
    /// Starts handshakes, never answers one (a BLE central).
    Initiator,
    /// Answers handshakes, never starts one (a BLE peripheral; it asks the
    /// initiator to rekey with [`MessageKind::RekeyRequest`]).
    Responder,
    /// Either side may start; simultaneous starts are resolved deterministically
    /// (SMS).
    Either,
}

/// Session parameters. Both sides must use the same `label` and `group_id`.
#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// Domain-separation label of the carrier, part of the Noise prologue.
    pub label: &'static [u8],
    /// Device group; part of the prologue, so groups cannot talk to each other.
    pub group_id: String,
    /// Handshake replay protection.
    pub binding: Binding,
    /// A handshake that does not complete within this time is abandoned.
    pub handshake_timeout: Duration,
    /// Largest application body accepted by [`SecureSession::seal`] (≤ [`MAX_BODY`]).
    pub max_body: usize,
    /// Size padding.
    pub pad: PadPolicy,
    /// How long the keys replaced by a rekey still decrypt.
    pub previous_key_grace: Duration,
    /// Send RESET for unknown session ids and honour received ones. Off for
    /// carriers where every reply costs money and senders can be spoofed (SMS).
    pub resets: bool,
}

/// Result of feeding one message to [`SecureSession::handle`].
#[derive(Debug, Default)]
pub struct SessionOutput {
    /// Messages to send back to the peer, in order.
    pub replies: Vec<Vec<u8>>,
    /// Authenticated application messages.
    pub delivered: Vec<Vec<u8>>,
    /// A session (first or rekeyed) became usable.
    pub established: bool,
    /// An authenticated message arrived (the peer is alive).
    pub authenticated: bool,
    /// A pong arrived.
    pub pong: bool,
    /// The peer closed the session.
    pub closed: bool,
    /// The peer reset the current session; a new handshake is needed.
    pub lost: bool,
    /// A handshake completed but the peer is not a paired device (or not the
    /// expected one). The link should be dropped.
    pub rejected: bool,
    /// A DATA message for an unknown session arrived.
    pub unknown_session: bool,
    /// The peer asked this side to rekey.
    pub rekey_requested: bool,
}

struct Keys {
    id: SessionId,
    transport: StatelessTransport,
    send_ctr: u64,
    window: ReplayWindow,
    created: Instant,
}

enum Hs {
    Idle,
    /// Interactive initiator: HELLO sent.
    AwaitHello {
        local: [u8; HELLO_NONCE],
        started: Instant,
    },
    /// Interactive responder: HELLOs exchanged, waiting for HS1.
    AwaitHs1 {
        initiator: [u8; HELLO_NONCE],
        responder: [u8; HELLO_NONCE],
        started: Instant,
    },
    /// HS1 sent, waiting for HS2.
    Initiating {
        hs: Box<NoiseHandshake>,
        started: Instant,
    },
    /// HS2 sent, waiting for HS3.
    Responding {
        hs: Box<NoiseHandshake>,
        started: Instant,
    },
}

impl Hs {
    fn started(&self) -> Option<Instant> {
        match self {
            Self::Idle => None,
            Self::AwaitHello { started, .. }
            | Self::AwaitHs1 { started, .. }
            | Self::Initiating { started, .. }
            | Self::Responding { started, .. } => Some(*started),
        }
    }

    fn is_initiating(&self) -> bool {
        matches!(self, Self::AwaitHello { .. } | Self::Initiating { .. })
    }
}

/// One secure session with one peer. See the [module docs](self).
pub struct SecureSession {
    identity: Arc<DeviceIdentity>,
    authorizer: Arc<dyn PeerAuthorizer>,
    cfg: SessionConfig,
    role: SessionRole,
    local_peer: PeerId,
    expected: Option<PeerId>,
    peer: Option<PeerId>,
    prologue: Vec<u8>,
    hs: Hs,
    current: Option<Keys>,
    pending: Option<Keys>,
    previous: Option<(Keys, Instant)>,
}

impl std::fmt::Debug for SecureSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecureSession")
            .field("role", &self.role)
            .field("peer", &self.peer)
            .field("established", &self.current.is_some())
            .finish_non_exhaustive()
    }
}

impl SecureSession {
    /// New session. `expected` is the peer this session must end up with, when
    /// known in advance (a central that recognised a paired device's
    /// advertisement, an SMS number mapped to a device); the authenticated
    /// identity must match it.
    pub fn new(
        identity: Arc<DeviceIdentity>,
        authorizer: Arc<dyn PeerAuthorizer>,
        cfg: SessionConfig,
        role: SessionRole,
        expected: Option<PeerId>,
    ) -> CoreResult<Self> {
        if cfg.max_body == 0 || cfg.max_body > MAX_BODY {
            return Err(CoreError::Config(format!(
                "max_body must be in 1..={MAX_BODY}"
            )));
        }
        let g = cfg.group_id.as_bytes();
        let glen =
            u16::try_from(g.len()).map_err(|_| CoreError::Config("group_id too long".into()))?;
        let mut prologue = Vec::with_capacity(cfg.label.len() + 3 + g.len());
        prologue.extend_from_slice(cfg.label);
        prologue.push(0);
        prologue.extend_from_slice(&glen.to_be_bytes());
        prologue.extend_from_slice(g);
        Ok(Self {
            local_peer: identity.peer_id(),
            identity,
            authorizer,
            cfg,
            role,
            expected,
            peer: None,
            prologue,
            hs: Hs::Idle,
            current: None,
            pending: None,
            previous: None,
        })
    }

    /// The authenticated peer (set by the first successful handshake; a session
    /// never changes peers).
    pub fn peer(&self) -> Option<&PeerId> {
        self.peer.as_ref()
    }

    /// Whether application data can be sealed.
    pub fn is_established(&self) -> bool {
        self.current.is_some()
    }

    /// Whether a handshake is in progress.
    pub fn is_handshaking(&self) -> bool {
        !matches!(self.hs, Hs::Idle)
    }

    /// When the current keys were established.
    pub fn established_at(&self) -> Option<Instant> {
        self.current.as_ref().map(|k| k.created)
    }

    /// The configured role.
    pub fn role(&self) -> SessionRole {
        self.role
    }

    /// The session configuration.
    pub fn config(&self) -> &SessionConfig {
        &self.cfg
    }

    /// Earliest instant at which [`Self::on_tick`] has something to do.
    pub fn next_deadline(&self) -> Option<Instant> {
        let hs = self.hs.started().map(|s| s + self.cfg.handshake_timeout);
        let prev = self.previous.as_ref().map(|(_, t)| *t);
        match (hs, prev) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Expire stale handshakes and retired keys.
    pub fn on_tick(&mut self, now: Instant) {
        if let Some(s) = self.hs.started() {
            if now.saturating_duration_since(s) >= self.cfg.handshake_timeout {
                debug!(peer = ?self.peer, "handshake timed out");
                self.hs = Hs::Idle;
                self.pending = None;
            }
        }
        if self.previous.as_ref().is_some_and(|(_, t)| *t <= now) {
            self.previous = None;
        }
    }

    /// Start a handshake (or a rekey of an established session). Returns the
    /// messages to send; empty if one is already in progress.
    pub fn initiate(&mut self, now: Instant) -> CoreResult<Vec<Vec<u8>>> {
        if self.role == SessionRole::Responder {
            return Err(CoreError::Transport(
                "this side of the link does not initiate handshakes".into(),
            ));
        }
        self.on_tick(now);
        if !matches!(self.hs, Hs::Idle) {
            return Ok(Vec::new());
        }
        self.pending = None;
        match &self.cfg.binding {
            Binding::Interactive => {
                let mut local = [0u8; HELLO_NONCE];
                rand::thread_rng().fill_bytes(&mut local);
                self.hs = Hs::AwaitHello {
                    local,
                    started: now,
                };
                Ok(vec![prefixed(T_HELLO, &local)])
            }
            Binding::Timestamped(cache) => {
                let mut hs = NoiseHandshake::initiator(
                    &self.identity.static_keypair().private,
                    &self.prologue,
                    cache.clone(),
                    self.local_identity(),
                )?;
                let m1 = hs.step(None)?;
                self.hs = Hs::Initiating {
                    hs: Box::new(hs),
                    started: now,
                };
                Ok(vec![prefixed(T_HS1, &m1)])
            }
        }
    }

    /// Seal one application message.
    pub fn seal(&mut self, body: &[u8]) -> CoreResult<Vec<u8>> {
        self.seal_kind(MessageKind::App, body)
    }

    /// Seal a message of the given kind (pings, close, rekey requests).
    pub fn seal_kind(&mut self, kind: MessageKind, body: &[u8]) -> CoreResult<Vec<u8>> {
        if body.len() > self.cfg.max_body {
            return Err(CoreError::Transport(format!(
                "message of {} bytes exceeds the session limit of {}",
                body.len(),
                self.cfg.max_body
            )));
        }
        let pad = self.cfg.pad.clone();
        let keys = self
            .current
            .as_mut()
            .ok_or_else(|| CoreError::Transport("secure session not established".into()))?;
        seal_with(keys, kind, body, &pad)
    }

    /// Feed one received message. Malformed or unauthenticated input never
    /// panics; it is dropped (and logged at debug level).
    pub fn handle(&mut self, msg: &[u8], now: Instant) -> SessionOutput {
        let mut out = SessionOutput::default();
        self.on_tick(now);
        let Some((&tag, body)) = msg.split_first() else {
            return out;
        };
        let res = match tag {
            T_HELLO => self.on_hello(body, now, &mut out),
            T_HS1 => self.on_hs1(body, now, &mut out),
            T_HS2 => self.on_hs2(body, now, &mut out),
            T_HS3 => self.on_hs3(body, now, &mut out),
            T_DATA => self.on_data(body, now, &mut out),
            T_RESET => {
                self.on_reset(body, &mut out);
                Ok(())
            }
            _ => Err(CoreError::Transport(
                "unknown secure-session message".into(),
            )),
        };
        if let Err(e) = res {
            debug!(peer = ?self.peer, tag, error = %e, "dropped secure-session message");
        }
        out
    }

    fn local_identity(&self) -> ([u8; 32], [u8; 64]) {
        (self.identity.public_key(), *self.identity.binding_proof())
    }

    fn bound_prologue(&self, init: &[u8; HELLO_NONCE], resp: &[u8; HELLO_NONCE]) -> Vec<u8> {
        let mut p = self.prologue.clone();
        p.extend_from_slice(init);
        p.extend_from_slice(resp);
        p
    }

    fn may_respond(&self) -> bool {
        self.role != SessionRole::Initiator
    }

    fn on_hello(&mut self, body: &[u8], now: Instant, out: &mut SessionOutput) -> CoreResult<()> {
        if !matches!(self.cfg.binding, Binding::Interactive) {
            return Err(CoreError::Transport(
                "HELLO on a timestamped session".into(),
            ));
        }
        let remote: [u8; HELLO_NONCE] = body
            .try_into()
            .map_err(|_| CoreError::Transport("HELLO has the wrong length".into()))?;
        if let Hs::AwaitHello { local, .. } = &self.hs {
            let local = *local;
            // Our HELLO crossed theirs only if both may initiate; the smaller nonce
            // stays initiator.
            let stay_initiator = match self.role {
                SessionRole::Initiator => true,
                SessionRole::Either => local < remote,
                SessionRole::Responder => false,
            };
            if stay_initiator {
                let prologue = self.bound_prologue(&local, &remote);
                let mut hs = NoiseHandshake::initiator(
                    &self.identity.static_keypair().private,
                    &prologue,
                    Arc::new(NonceCache::new()),
                    self.local_identity(),
                )?;
                let m1 = hs.step(None)?;
                self.hs = Hs::Initiating {
                    hs: Box::new(hs),
                    started: now,
                };
                out.replies.push(prefixed(T_HS1, &m1));
                return Ok(());
            }
            if local == remote {
                self.hs = Hs::Idle;
                return Err(CoreError::Transport("HELLO nonce collision".into()));
            }
            // We lose the tie: our HELLO already serves as the answer.
            self.hs = Hs::AwaitHs1 {
                initiator: remote,
                responder: local,
                started: now,
            };
            return Ok(());
        }
        if !self.may_respond() {
            return Err(CoreError::Transport("unexpected HELLO".into()));
        }
        let mut local = [0u8; HELLO_NONCE];
        rand::thread_rng().fill_bytes(&mut local);
        self.hs = Hs::AwaitHs1 {
            initiator: remote,
            responder: local,
            started: now,
        };
        out.replies.push(prefixed(T_HELLO, &local));
        Ok(())
    }

    fn on_hs1(&mut self, body: &[u8], now: Instant, out: &mut SessionOutput) -> CoreResult<()> {
        let hs = match &self.cfg.binding {
            Binding::Interactive => {
                let Hs::AwaitHs1 {
                    initiator,
                    responder,
                    ..
                } = &self.hs
                else {
                    return Err(CoreError::Transport("unexpected HS1".into()));
                };
                let prologue = self.bound_prologue(initiator, responder);
                NoiseHandshake::responder_channel_bound(
                    &self.identity.static_keypair().private,
                    &prologue,
                    self.local_identity(),
                )?
            }
            Binding::Timestamped(cache) => {
                if !self.may_respond() {
                    return Err(CoreError::Transport("unexpected HS1".into()));
                }
                if self.hs.is_initiating() {
                    // Simultaneous start: the smaller PeerId stays initiator.
                    let keep = match (&self.expected, self.role) {
                        (Some(exp), SessionRole::Either) => self.local_peer < *exp,
                        _ => false,
                    };
                    if keep {
                        return Ok(());
                    }
                }
                NoiseHandshake::responder(
                    &self.identity.static_keypair().private,
                    &self.prologue,
                    cache.clone(),
                    self.local_identity(),
                )?
            }
        };
        let mut hs = hs;
        let m2 = match hs.step(Some(body)) {
            Ok(m) => m,
            Err(e) => {
                if matches!(self.hs, Hs::AwaitHs1 { .. }) {
                    self.hs = Hs::Idle;
                }
                return Err(e);
            }
        };
        self.pending = None;
        self.hs = Hs::Responding {
            hs: Box::new(hs),
            started: now,
        };
        out.replies.push(prefixed(T_HS2, &m2));
        Ok(())
    }

    fn on_hs2(&mut self, body: &[u8], now: Instant, out: &mut SessionOutput) -> CoreResult<()> {
        let Hs::Initiating { .. } = &self.hs else {
            return Err(CoreError::Transport("unexpected HS2".into()));
        };
        let Hs::Initiating { mut hs, started } = std::mem::replace(&mut self.hs, Hs::Idle) else {
            return Err(CoreError::Transport("unexpected HS2".into()));
        };
        let m3 = match hs.step(Some(body)) {
            Ok(m) => m,
            Err(e) => {
                // A forged HS2 must not kill a genuine handshake in progress.
                self.hs = Hs::Initiating { hs, started };
                return Err(e);
            }
        };
        match self.finish(*hs, now) {
            Ok(keys) => {
                self.pending = Some(keys);
                out.replies.push(prefixed(T_HS3, &m3));
                Ok(())
            }
            Err(e) => {
                out.rejected = true;
                Err(e)
            }
        }
    }

    fn on_hs3(&mut self, body: &[u8], now: Instant, out: &mut SessionOutput) -> CoreResult<()> {
        let Hs::Responding { .. } = &self.hs else {
            return Err(CoreError::Transport("unexpected HS3".into()));
        };
        let Hs::Responding { mut hs, started } = std::mem::replace(&mut self.hs, Hs::Idle) else {
            return Err(CoreError::Transport("unexpected HS3".into()));
        };
        if let Err(e) = hs.step(Some(body)) {
            self.hs = Hs::Responding { hs, started };
            return Err(e);
        }
        let mut keys = match self.finish(*hs, now) {
            Ok(k) => k,
            Err(e) => {
                out.rejected = true;
                return Err(e);
            }
        };
        let confirm = seal_with(&mut keys, MessageKind::Confirm, &[], &self.cfg.pad)?;
        self.install(keys, now);
        out.replies.push(confirm);
        out.established = true;
        out.authenticated = true;
        Ok(())
    }

    fn install(&mut self, keys: Keys, now: Instant) {
        if let Some(old) = self.current.replace(keys) {
            self.previous = Some((old, now + self.cfg.previous_key_grace));
        }
    }

    fn finish(&mut self, hs: NoiseHandshake, now: Instant) -> CoreResult<Keys> {
        let res = hs.into_stateless_transport()?;
        let key = res.remote_ed25519_pubkey;
        let Some(peer) = self.authorizer.authorize(&key) else {
            return Err(CoreError::Crypto(format!(
                "device {} is not paired (or was revoked)",
                hex::encode(key)
            )));
        };
        if let Some(exp) = &self.expected {
            if *exp != peer {
                warn!(expected = %exp, actual = %peer, "authenticated device is not the expected one");
                return Err(CoreError::Crypto("unexpected device on this link".into()));
            }
        }
        if let Some(prev) = &self.peer {
            if *prev != peer {
                warn!(previous = %prev, actual = %peer, "rekey presented another device");
                return Err(CoreError::Crypto("a session cannot change devices".into()));
            }
        }
        self.peer = Some(peer);
        let mut id = [0u8; 8];
        id.copy_from_slice(&res.handshake_hash[..8]);
        Ok(Keys {
            id,
            transport: res.transport,
            send_ctr: 0,
            window: ReplayWindow::default(),
            created: now,
        })
    }

    fn on_reset(&mut self, body: &[u8], out: &mut SessionOutput) {
        if !self.cfg.resets {
            return;
        }
        if self.current.as_ref().is_some_and(|k| k.id[..] == *body) {
            debug!(peer = ?self.peer, "peer reset the session");
            self.current = None;
            self.previous = None;
            out.lost = true;
        }
    }

    fn on_data(&mut self, body: &[u8], now: Instant, out: &mut SessionOutput) -> CoreResult<()> {
        if body.len() < 16 + TAG_LEN {
            return Err(CoreError::Transport("DATA too short".into()));
        }
        let (sid, rest) = body.split_at(8);
        let (ctr_b, ct) = rest.split_at(8);
        let mut c = [0u8; 8];
        c.copy_from_slice(ctr_b);
        let ctr = u64::from_be_bytes(c);

        enum Slot {
            Current,
            Pending,
            Previous,
        }
        let slot = if self.current.as_ref().is_some_and(|k| k.id[..] == *sid) {
            Slot::Current
        } else if self.pending.as_ref().is_some_and(|k| k.id[..] == *sid) {
            Slot::Pending
        } else if self
            .previous
            .as_ref()
            .is_some_and(|(k, _)| k.id[..] == *sid)
        {
            Slot::Previous
        } else {
            out.unknown_session = true;
            if self.cfg.resets {
                out.replies.push(prefixed(T_RESET, sid));
            }
            return Err(CoreError::Transport("unknown session".into()));
        };
        let keys = match slot {
            Slot::Current => self.current.as_mut(),
            Slot::Pending => self.pending.as_mut(),
            Slot::Previous => self.previous.as_mut().map(|(k, _)| k),
        }
        .ok_or_else(|| CoreError::Internal("session slot vanished".into()))?;
        if !keys.window.check(ctr) {
            return Err(CoreError::Crypto("replayed or too old message".into()));
        }
        let pt = keys.transport.decrypt(ctr, ct)?;
        keys.window.mark(ctr);
        if matches!(slot, Slot::Pending) {
            // First authenticated message under the new keys: switch to them.
            if let Some(k) = self.pending.take() {
                self.install(k, now);
            }
            out.established = true;
        }
        out.authenticated = true;
        if pt.len() < PLAINTEXT_HEADER {
            return Err(CoreError::Transport("plaintext too short".into()));
        }
        let kind = MessageKind::from_u8(pt[0])
            .ok_or_else(|| CoreError::Transport("unknown message kind".into()))?;
        let len = u32::from_be_bytes([pt[1], pt[2], pt[3], pt[4]]);
        let len = usize::try_from(len).unwrap_or(usize::MAX);
        let body = pt
            .get(PLAINTEXT_HEADER..PLAINTEXT_HEADER.saturating_add(len))
            .ok_or_else(|| CoreError::Transport("body length exceeds plaintext".into()))?;
        match kind {
            MessageKind::App => out.delivered.push(body.to_vec()),
            MessageKind::Ping => {
                if self.current.is_some() {
                    let pong = self.seal_kind(MessageKind::Pong, &[])?;
                    out.replies.push(pong);
                }
            }
            MessageKind::Pong => out.pong = true,
            MessageKind::Confirm => {}
            MessageKind::Close => out.closed = true,
            MessageKind::RekeyRequest => out.rekey_requested = true,
        }
        Ok(())
    }
}

fn seal_with(
    keys: &mut Keys,
    kind: MessageKind,
    body: &[u8],
    pad: &PadPolicy,
) -> CoreResult<Vec<u8>> {
    let len =
        u32::try_from(body.len()).map_err(|_| CoreError::Transport("message too large".into()))?;
    let natural = PLAINTEXT_HEADER + body.len();
    if natural > StatelessTransport::MAX_PLAINTEXT {
        return Err(CoreError::Transport("message too large".into()));
    }
    let target = pad.target(natural);
    let mut pt = Vec::with_capacity(target);
    pt.push(kind as u8);
    pt.extend_from_slice(&len.to_be_bytes());
    pt.extend_from_slice(body);
    pt.resize(target, 0);
    let ctr = keys.send_ctr;
    if ctr == u64::MAX {
        return Err(CoreError::Crypto("message counter exhausted; rekey".into()));
    }
    keys.send_ctr += 1;
    let ct = keys.transport.encrypt(ctr, &pt)?;
    let mut wire = Vec::with_capacity(DATA_HEADER + ct.len());
    wire.push(T_DATA);
    wire.extend_from_slice(&keys.id);
    wire.extend_from_slice(&ctr.to_be_bytes());
    wire.extend_from_slice(&ct);
    Ok(wire)
}

fn prefixed(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(1 + body.len());
    v.push(tag);
    v.extend_from_slice(body);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Allow(Vec<[u8; 32]>);
    impl PeerAuthorizer for Allow {
        fn authorize(&self, k: &[u8; 32]) -> Option<PeerId> {
            self.0
                .contains(k)
                .then(|| tacit_crypto::PeerPubkey(*k).to_peer_id())
        }
    }

    fn cfg(binding: Binding) -> SessionConfig {
        SessionConfig {
            label: b"tacit-test-link",
            group_id: "g".into(),
            binding,
            handshake_timeout: Duration::from_secs(10),
            max_body: 60_000,
            pad: PadPolicy::Buckets(vec![64, 256, 1024]),
            previous_key_grace: Duration::from_secs(5),
            resets: true,
        }
    }

    struct Pair {
        a: SecureSession,
        b: SecureSession,
        pa: PeerId,
        pb: PeerId,
    }

    fn pair(binding: Binding, ra: SessionRole, rb: SessionRole) -> Pair {
        let ia = Arc::new(DeviceIdentity::generate().unwrap());
        let ib = Arc::new(DeviceIdentity::generate().unwrap());
        let (pa, pb) = (ia.peer_id(), ib.peer_id());
        let a = SecureSession::new(
            ia.clone(),
            Arc::new(Allow(vec![ib.public_key()])),
            cfg(binding.clone()),
            ra,
            Some(pb.clone()),
        )
        .unwrap();
        let b = SecureSession::new(
            ib,
            Arc::new(Allow(vec![ia.public_key()])),
            cfg(binding),
            rb,
            None,
        )
        .unwrap();
        Pair { a, b, pa, pb }
    }

    /// Shuttle messages until both directions are quiet; returns what each side delivered.
    fn pump(p: &mut Pair, mut to_b: Vec<Vec<u8>>) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let now = Instant::now();
        let mut to_a = Vec::new();
        let (mut ga, mut gb) = (Vec::new(), Vec::new());
        for _ in 0..32 {
            if to_a.is_empty() && to_b.is_empty() {
                break;
            }
            for m in std::mem::take(&mut to_b) {
                let o = p.b.handle(&m, now);
                to_a.extend(o.replies);
                gb.extend(o.delivered);
            }
            for m in std::mem::take(&mut to_a) {
                let o = p.a.handle(&m, now);
                to_b.extend(o.replies);
                ga.extend(o.delivered);
            }
        }
        (ga, gb)
    }

    fn establish(p: &mut Pair) {
        let first = p.a.initiate(Instant::now()).unwrap();
        pump(p, first);
        assert!(p.a.is_established() && p.b.is_established());
        assert_eq!(p.a.peer(), Some(&p.pb));
        assert_eq!(p.b.peer(), Some(&p.pa));
    }

    #[test]
    fn interactive_roundtrip() {
        let mut p = pair(
            Binding::Interactive,
            SessionRole::Initiator,
            SessionRole::Responder,
        );
        establish(&mut p);
        let m = p.a.seal(b"hello").unwrap();
        let (_, gb) = pump(&mut p, vec![m]);
        assert_eq!(gb, vec![b"hello".to_vec()]);
        let back = p.b.seal(b"world").unwrap();
        let o = p.a.handle(&back, Instant::now());
        assert_eq!(o.delivered, vec![b"world".to_vec()]);
    }

    #[test]
    fn timestamped_roundtrip_and_tiebreak() {
        let cache_a = Arc::new(NonceCache::with_window(Duration::from_secs(1800)));
        let cache_b = Arc::new(NonceCache::with_window(Duration::from_secs(1800)));
        let ia = Arc::new(DeviceIdentity::generate().unwrap());
        let ib = Arc::new(DeviceIdentity::generate().unwrap());
        let (pa, pb) = (ia.peer_id(), ib.peer_id());
        let mut a = SecureSession::new(
            ia.clone(),
            Arc::new(Allow(vec![ib.public_key()])),
            cfg(Binding::Timestamped(cache_a)),
            SessionRole::Either,
            Some(pb.clone()),
        )
        .unwrap();
        let mut b = SecureSession::new(
            ib,
            Arc::new(Allow(vec![ia.public_key()])),
            cfg(Binding::Timestamped(cache_b)),
            SessionRole::Either,
            Some(pa.clone()),
        )
        .unwrap();
        let now = Instant::now();
        // Both start at once.
        let ha = a.initiate(now).unwrap();
        let hb = b.initiate(now).unwrap();
        let mut to_b: Vec<Vec<u8>> = ha;
        let mut to_a: Vec<Vec<u8>> = hb;
        for _ in 0..10 {
            for m in std::mem::take(&mut to_b) {
                to_a.extend(b.handle(&m, now).replies);
            }
            for m in std::mem::take(&mut to_a) {
                to_b.extend(a.handle(&m, now).replies);
            }
        }
        assert!(a.is_established() && b.is_established());
        let m = a.seal(b"x").unwrap();
        assert_eq!(b.handle(&m, now).delivered, vec![b"x".to_vec()]);
    }

    #[test]
    fn crossed_hellos_converge() {
        let mut p = pair(
            Binding::Interactive,
            SessionRole::Either,
            SessionRole::Either,
        );
        let now = Instant::now();
        let ha = p.a.initiate(now).unwrap();
        let hb = p.b.initiate(now).unwrap();
        let ob = p.b.handle(&ha[0], now);
        let oa = p.a.handle(&hb[0], now);
        let mut to_b = oa.replies;
        let mut to_a = ob.replies;
        for _ in 0..10 {
            for m in std::mem::take(&mut to_b) {
                to_a.extend(p.b.handle(&m, now).replies);
            }
            for m in std::mem::take(&mut to_a) {
                to_b.extend(p.a.handle(&m, now).replies);
            }
        }
        assert!(p.a.is_established() && p.b.is_established());
    }

    #[test]
    fn sizes_only_reveal_buckets() {
        let mut p = pair(
            Binding::Interactive,
            SessionRole::Initiator,
            SessionRole::Responder,
        );
        establish(&mut p);
        let x = p.a.seal(b"a").unwrap();
        let y = p.a.seal(&[7u8; 50]).unwrap();
        assert_eq!(x.len(), y.len());
        assert_eq!(x.len(), DATA_HEADER + 64 + TAG_LEN);
        let (_, gb) = pump(&mut p, vec![x, y]);
        assert_eq!(gb, vec![b"a".to_vec(), vec![7u8; 50]]);
    }

    #[test]
    fn align_padding_fills_units() {
        let pol = PadPolicy::Align {
            unit: 128,
            offset: DATA_HEADER + TAG_LEN,
        };
        for len in [5usize, 90, 100, 300] {
            let t = pol.target(len);
            assert!(t >= len);
            assert_eq!((t + DATA_HEADER + TAG_LEN) % 128, 0);
        }
    }

    #[test]
    fn replay_tamper_reorder() {
        let mut p = pair(
            Binding::Interactive,
            SessionRole::Initiator,
            SessionRole::Responder,
        );
        establish(&mut p);
        let now = Instant::now();
        let m1 = p.a.seal(b"1").unwrap();
        let m2 = p.a.seal(b"2").unwrap();
        assert_eq!(p.b.handle(&m2, now).delivered, vec![b"2".to_vec()]);
        assert_eq!(p.b.handle(&m1, now).delivered, vec![b"1".to_vec()]);
        assert!(p.b.handle(&m1, now).delivered.is_empty(), "replay");
        let mut t = p.a.seal(b"3").unwrap();
        let last = t.len() - 1;
        t[last] ^= 1;
        assert!(p.b.handle(&t, now).delivered.is_empty(), "tamper");
    }

    #[test]
    fn unauthorized_and_unexpected_rejected() {
        let ia = Arc::new(DeviceIdentity::generate().unwrap());
        let ib = Arc::new(DeviceIdentity::generate().unwrap());
        let ic = DeviceIdentity::generate().unwrap();
        // a trusts b but expects c on this link
        let mut a = SecureSession::new(
            ia.clone(),
            Arc::new(Allow(vec![ib.public_key()])),
            cfg(Binding::Interactive),
            SessionRole::Initiator,
            Some(ic.peer_id()),
        )
        .unwrap();
        let mut b = SecureSession::new(
            ib.clone(),
            Arc::new(Allow(vec![ia.public_key()])),
            cfg(Binding::Interactive),
            SessionRole::Responder,
            None,
        )
        .unwrap();
        let now = Instant::now();
        let mut to_b = a.initiate(now).unwrap();
        let mut rejected = false;
        for _ in 0..6 {
            let mut to_a = Vec::new();
            for m in std::mem::take(&mut to_b) {
                to_a.extend(b.handle(&m, now).replies);
            }
            for m in to_a {
                let o = a.handle(&m, now);
                rejected |= o.rejected;
                to_b.extend(o.replies);
            }
        }
        assert!(rejected && !a.is_established() && !b.is_established());

        // b does not trust a at all
        let mut a = SecureSession::new(
            ia.clone(),
            Arc::new(Allow(vec![ib.public_key()])),
            cfg(Binding::Interactive),
            SessionRole::Initiator,
            None,
        )
        .unwrap();
        let mut b = SecureSession::new(
            ib,
            Arc::new(Allow(vec![])),
            cfg(Binding::Interactive),
            SessionRole::Responder,
            None,
        )
        .unwrap();
        let mut to_b = a.initiate(now).unwrap();
        let mut b_rejected = false;
        for _ in 0..6 {
            let mut to_a = Vec::new();
            for m in std::mem::take(&mut to_b) {
                let o = b.handle(&m, now);
                b_rejected |= o.rejected;
                to_a.extend(o.replies);
            }
            for m in to_a {
                to_b.extend(a.handle(&m, now).replies);
            }
        }
        assert!(b_rejected);
        assert!(!a.is_established(), "initiator waits for confirmation");
        assert!(a.seal(b"x").is_err());
    }

    #[test]
    fn group_mismatch_fails() {
        let ia = Arc::new(DeviceIdentity::generate().unwrap());
        let ib = Arc::new(DeviceIdentity::generate().unwrap());
        let mut ca = cfg(Binding::Interactive);
        ca.group_id = "g1".into();
        let mut a = SecureSession::new(
            ia.clone(),
            Arc::new(Allow(vec![ib.public_key()])),
            ca,
            SessionRole::Initiator,
            None,
        )
        .unwrap();
        let mut b = SecureSession::new(
            ib,
            Arc::new(Allow(vec![ia.public_key()])),
            cfg(Binding::Interactive),
            SessionRole::Responder,
            None,
        )
        .unwrap();
        let now = Instant::now();
        let mut to_b = a.initiate(now).unwrap();
        for _ in 0..6 {
            let mut to_a = Vec::new();
            for m in std::mem::take(&mut to_b) {
                to_a.extend(b.handle(&m, now).replies);
            }
            for m in to_a {
                to_b.extend(a.handle(&m, now).replies);
            }
        }
        assert!(!a.is_established() && !b.is_established());
    }

    #[test]
    fn rekey_keeps_in_flight_messages() {
        let mut p = pair(
            Binding::Interactive,
            SessionRole::Initiator,
            SessionRole::Responder,
        );
        establish(&mut p);
        let now = Instant::now();
        let old_from_b = p.b.seal(b"old-b").unwrap();
        let old_from_a = p.a.seal(b"old-a").unwrap();
        let first = p.a.initiate(now).unwrap();
        pump(&mut p, first);
        assert!(p.a.is_established() && p.b.is_established());
        // Messages sealed under the old keys still decrypt during the grace period.
        assert_eq!(
            p.a.handle(&old_from_b, now).delivered,
            vec![b"old-b".to_vec()]
        );
        assert_eq!(
            p.b.handle(&old_from_a, now).delivered,
            vec![b"old-a".to_vec()]
        );
        // ...but not after it.
        let old2 = {
            // seal another under b's new keys to check they work
            p.b.seal(b"new").unwrap()
        };
        assert_eq!(p.a.handle(&old2, now).delivered, vec![b"new".to_vec()]);
        let later = now + Duration::from_secs(6);
        p.a.on_tick(later);
        assert!(p.a.previous.is_none());
    }

    #[test]
    fn responder_requests_rekey() {
        let mut p = pair(
            Binding::Interactive,
            SessionRole::Initiator,
            SessionRole::Responder,
        );
        establish(&mut p);
        assert!(p.b.initiate(Instant::now()).is_err());
        let req = p.b.seal_kind(MessageKind::RekeyRequest, &[]).unwrap();
        let o = p.a.handle(&req, Instant::now());
        assert!(o.rekey_requested);
    }

    #[test]
    fn ping_pong_close() {
        let mut p = pair(
            Binding::Interactive,
            SessionRole::Initiator,
            SessionRole::Responder,
        );
        establish(&mut p);
        let now = Instant::now();
        let ping = p.a.seal_kind(MessageKind::Ping, &[]).unwrap();
        let o = p.b.handle(&ping, now);
        assert!(o.authenticated && o.delivered.is_empty());
        let o = p.a.handle(&o.replies[0], now);
        assert!(o.pong);
        let close = p.b.seal_kind(MessageKind::Close, &[]).unwrap();
        assert!(p.a.handle(&close, now).closed);
    }

    #[test]
    fn reset_and_rehandshake() {
        let mut p = pair(
            Binding::Interactive,
            SessionRole::Initiator,
            SessionRole::Responder,
        );
        establish(&mut p);
        let now = Instant::now();
        // b loses its state
        let ib = p.b.identity.clone();
        let auth = p.b.authorizer.clone();
        p.b = SecureSession::new(
            ib,
            auth,
            cfg(Binding::Interactive),
            SessionRole::Responder,
            None,
        )
        .unwrap();
        let m = p.a.seal(b"x").unwrap();
        let o = p.b.handle(&m, now);
        assert!(o.unknown_session && o.replies.len() == 1);
        let o = p.a.handle(&o.replies[0], now);
        assert!(o.lost && !p.a.is_established());
        establish(&mut p);
    }

    #[test]
    fn stale_handshake_expires() {
        let mut p = pair(
            Binding::Interactive,
            SessionRole::Initiator,
            SessionRole::Responder,
        );
        let now = Instant::now();
        assert_eq!(p.a.initiate(now).unwrap().len(), 1);
        assert!(p.a.initiate(now).unwrap().is_empty(), "in progress");
        let later = now + Duration::from_secs(11);
        assert_eq!(
            p.a.initiate(later).unwrap().len(),
            1,
            "restarted after timeout"
        );
    }

    #[test]
    fn garbage_never_panics() {
        let mut p = pair(
            Binding::Interactive,
            SessionRole::Initiator,
            SessionRole::Responder,
        );
        establish(&mut p);
        let now = Instant::now();
        for len in 0..80 {
            for tag in [0u8, 1, 2, 3, 4, 0x10, 0x20, 0xff] {
                let mut v = vec![tag];
                v.extend((0..len).map(|i| (i * 37) as u8));
                let _ = p.b.handle(&v, now);
                let _ = p.a.handle(&v, now);
            }
        }
        assert!(p.a.is_established() && p.b.is_established());
        let m = p.a.seal(b"still").unwrap();
        assert_eq!(p.b.handle(&m, now).delivered, vec![b"still".to_vec()]);
    }

    #[test]
    fn oversized_body_refused() {
        let mut p = pair(
            Binding::Interactive,
            SessionRole::Initiator,
            SessionRole::Responder,
        );
        establish(&mut p);
        assert!(p.a.seal(&vec![0u8; 60_001]).is_err());
        assert!(p.a.seal(&vec![0u8; 60_000]).is_ok());
    }
}
