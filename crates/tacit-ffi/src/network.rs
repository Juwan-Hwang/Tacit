//! TacitEngine 的联网 API：启动/停止 [`SyncNode`]、配对设备管理、网络状态。
//!
//! 引擎自带一个小型多线程 tokio runtime（2 个 worker），只在 `start_network`
//! 后存在。所有网络 API 都是同步的、可以从任意线程（包括另一个 tokio runtime
//! 内部）调用：需要阻塞等待的操作会在独立线程上驱动内部 runtime，避免
//! "在 runtime 内 block_on" 的 panic。

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tacit_core::{CoreError, CoreResult, NetworkType, PeerId};
use tacit_crypto::PeerPubkey;
use tacit_session::{EventCallback, NodeConfig, NodeStatus, PathKind, RelayClientConfig, SyncNode};
use tacit_transport_quic::QuicTransportConfig;

use crate::engine::TacitEngine;
use crate::error::TacitFfiError;

/// 运行中的网络：内部 runtime + 节点。
pub(crate) struct NetHandle {
    runtime: tokio::runtime::Runtime,
    node: Arc<SyncNode>,
}

/// 联网配置（Rust API）。
#[derive(Debug, Clone)]
pub struct NetworkConfig {
    /// 监听地址，例如 `0.0.0.0:0`（随机端口）或 `0.0.0.0:47000`。
    pub listen_addr: SocketAddr,
    /// 群组标识：同一用户的所有设备必须一致（配对时由二维码传递）。
    pub group_id: String,
    /// relay 回退；`None` 表示只用直连。
    pub relay: Option<RelayEndpoint>,
    /// 进阶参数；`None` 使用默认值。
    pub node: Option<NodeConfig>,
}

/// relay 服务端信息（通常由用户自建的桌面 Anchor / 自托管 relay 提供）。
#[derive(Clone)]
pub struct RelayEndpoint {
    /// relay 地址。
    pub addr: SocketAddr,
    /// relay 服务端证书（DER）：客户端固定该证书，不信任任何 CA。
    pub cert_der: Vec<u8>,
    /// relay 准入共享密钥（≥ 16 字节）。
    pub secret: Vec<u8>,
}

impl std::fmt::Debug for RelayEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayEndpoint")
            .field("addr", &self.addr)
            .field("secret", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// 联网配置（FFI）。
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiNetworkConfig {
    /// 监听地址，例如 `"0.0.0.0:0"`。
    pub listen_addr: String,
    /// 群组标识。
    pub group_id: String,
    /// relay 地址（`ip:port`），不用 relay 时为 `None`。
    pub relay_addr: Option<String>,
    /// relay 证书（DER 的 hex）。
    pub relay_cert_der_hex: Option<String>,
    /// relay 准入密钥（hex）。
    pub relay_secret_hex: Option<String>,
    /// Bluetooth LE path (`None` = off). Unless `native` is set, a
    /// [`crate::BleHostBridge`] must be registered first (`ffi_set_ble_host`).
    pub ble: Option<crate::ble::FfiBleConfig>,
    /// SMS last-resort path (`None` = off). Needs a library built with the
    /// `sms` feature and a host registered with `ffi_set_sms_host`.
    pub sms: Option<crate::sms::FfiSmsConfig>,
}

/// 网络状态（FFI）。
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiNetworkStatus {
    /// 实际监听地址。
    pub local_addr: String,
    /// 已建立认证连接的设备 PeerId。
    pub connected_peers: Vec<String>,
    /// 已知拨号地址的设备 PeerId。
    pub known_peers: Vec<String>,
    /// 待发送动作数。
    pub pending_actions: u64,
    /// 经 relay 可达的设备 PeerId。
    pub relay_peers: Vec<String>,
    /// 是否已注册到 relay。
    pub relay_connected: bool,
    /// Devices with an authenticated BLE link.
    pub ble_peers: Vec<String>,
    /// Devices online over SMS.
    pub sms_peers: Vec<String>,
}

impl From<NodeStatus> for FfiNetworkStatus {
    fn from(s: NodeStatus) -> Self {
        Self {
            local_addr: s.local_addr.to_string(),
            connected_peers: s.connected_peers.into_iter().map(|p| p.0).collect(),
            known_peers: s.known_peers.into_iter().map(|p| p.0).collect(),
            pending_actions: s.pending_actions as u64,
            relay_peers: s.relay_peers.into_iter().map(|p| p.0).collect(),
            relay_connected: s.relay_connected,
            ble_peers: s.ble_peers.into_iter().map(|p| p.0).collect(),
            sms_peers: s.sms_peers.into_iter().map(|p| p.0).collect(),
        }
    }
}

/// 在独立线程上用内部 runtime 驱动 future，使调用方处于任何上下文都安全。
fn drive<T, F>(rt: &tokio::runtime::Runtime, fut: F) -> T
where
    F: std::future::Future<Output = T> + Send,
    T: Send,
{
    std::thread::scope(|s| {
        s.spawn(|| rt.block_on(fut))
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

fn parse_addr(addr: &str) -> CoreResult<SocketAddr> {
    addr.parse()
        .map_err(|e| CoreError::Config(format!("无效的地址 {addr:?}: {e}")))
}

impl TacitEngine {
    /// 启动网络：绑定 QUIC 端点并开始与已配对设备同步。返回实际监听地址。
    ///
    /// 只有 [`TacitEngine::open_with_storage`] 打开的（拥有设备身份的）引擎可以联网。
    pub fn start_network(&self, config: NetworkConfig) -> CoreResult<SocketAddr> {
        let identity = self.device_identity().cloned().ok_or_else(|| {
            CoreError::Config("该引擎没有设备身份，请使用 open_with_storage 打开".into())
        })?;
        let mut guard = self.net.lock();
        if guard.is_some() {
            return Err(CoreError::Config("网络已启动".into()));
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("tacit-net")
            .enable_all()
            .build()
            .map_err(|e| CoreError::Internal(format!("创建网络 runtime 失败: {e}")))?;
        let mut node_cfg = config.node.unwrap_or_default();
        node_cfg.quic = QuicTransportConfig {
            listen_addr: config.listen_addr,
            group_id: config.group_id,
            ..node_cfg.quic
        };
        if let Some(r) = config.relay {
            if r.secret.len() < 16 {
                return Err(CoreError::Config("relay 密钥至少 16 字节".into()));
            }
            node_cfg.relay = Some(RelayClientConfig::new(
                r.addr,
                rustls::pki_types::CertificateDer::from(r.cert_der),
                r.secret,
                node_cfg.quic.group_id.clone(),
            ));
        }
        let on_event: EventCallback = {
            let dispatcher = self.dispatcher_handle();
            let bus = self.event_bus().clone();
            Arc::new(move |ev| {
                dispatcher.dispatch(&ev);
                bus.publish(&ev);
            })
        };
        let engine = self.sync_engine().clone();
        let node = drive(
            &runtime,
            SyncNode::start(engine, identity, node_cfg, Some(on_event)),
        )?;
        let addr = node.local_addr()?;
        *guard = Some(NetHandle {
            runtime,
            node: Arc::new(node),
        });
        Ok(addr)
    }

    /// 优雅停止网络（冲刷出站队列、关闭连接、落盘）。未启动时为 no-op。
    pub fn stop_network(&self) -> CoreResult<()> {
        let handle = self.net.lock().take();
        if let Some(NetHandle { runtime, node }) = handle {
            drive(&runtime, async { node.shutdown().await });
            drop(node);
            // 在独立线程上销毁 runtime，避免调用方处于 async 上下文时 panic。
            std::thread::spawn(move || runtime.shutdown_timeout(Duration::from_secs(2)))
                .join()
                .map_err(|_| CoreError::Internal("关闭网络 runtime 时 panic".into()))?;
        }
        Ok(())
    }

    /// 网络是否已启动。
    pub fn is_network_running(&self) -> bool {
        self.net.lock().is_some()
    }

    fn node(&self) -> CoreResult<Arc<SyncNode>> {
        self.net
            .lock()
            .as_ref()
            .map(|h| h.node.clone())
            .ok_or_else(|| CoreError::Config("网络未启动，请先调用 start_network".into()))
    }

    /// 唤醒出站循环（本地编辑后调用；网络未启动时无操作）。
    pub(crate) fn wake_network(&self) {
        if let Some(h) = self.net.lock().as_ref() {
            h.node.notify_local_change();
        }
    }

    /// 把一台设备加入信任集合（配对完成后调用）。返回该设备的 PeerId。
    ///
    /// `ed25519_pubkey` 必须来自可信信道：扫码配对、经 SAS 确认的配对会话等。
    pub fn add_trusted_device(&self, ed25519_pubkey: &[u8]) -> CoreResult<PeerId> {
        let key = PeerPubkey::from_bytes(ed25519_pubkey)?;
        if self
            .device_identity()
            .is_some_and(|id| id.public_key() == key.0)
        {
            return Err(CoreError::Config("不能把本机加入信任集合".into()));
        }
        let peer_id = key.to_peer_id();
        self.sync_engine()
            .upgrade_peer_trust(&peer_id, &key.to_hex())?;
        Ok(peer_id)
    }

    /// 告诉节点去哪里找一台受信任设备（持久化，重启后自动重连）。
    pub fn connect_peer(&self, peer_id: &PeerId, addr: SocketAddr) -> CoreResult<()> {
        self.node()?.add_peer_address(peer_id.clone(), addr)
    }

    /// 停止直连某设备（不再拨号其地址并断开直连），relay 路径不受影响。
    pub fn forget_peer_address(&self, peer_id: &PeerId) -> CoreResult<()> {
        self.node()?.forget_peer_address(peer_id);
        Ok(())
    }

    /// 撤销一台设备：从信任集合移除并立即断开。
    ///
    /// With a device identity the revocation is signed and gossiped to every
    /// paired device (they disconnect it too, even ones that are offline now and
    /// learn about it on their next connection). Without one (test engines) it is
    /// local only.
    pub fn revoke_device(&self, peer_id: &PeerId) -> CoreResult<()> {
        match self.device_identity() {
            Some(id) => {
                self.sync_engine()
                    .revoke_device_signed(id, peer_id, "revoked by user")?;
            }
            None => self
                .sync_engine()
                .handle_revoke(peer_id, "revoked by user")?,
        }
        // Send the record to the other devices before cutting the revoked one off.
        self.wake_network();
        if let Ok(node) = self.node() {
            node.remove_peer(peer_id);
        }
        Ok(())
    }

    /// Current group key epoch (`0` before the first rotation).
    pub fn group_key_epoch(&self) -> CoreResult<u64> {
        Ok(self.sync_engine().group_key()?.map_or(0, |g| g.epoch))
    }

    /// Relay admission secret derived from the current group key (`None` before the
    /// first rotation, when the configured secret is still in use). Install it on
    /// the relay (and retire the old one) after a `GroupKeyRotated` event.
    pub fn relay_admission_secret(&self) -> CoreResult<Option<Vec<u8>>> {
        Ok(self
            .sync_engine()
            .group_key()?
            .map(|g| tacit_sync::relay_admission_secret(&g.key).to_vec()))
    }

    /// Devices this device currently trusts (paired and not revoked).
    pub fn trusted_devices(&self) -> CoreResult<Vec<PeerId>> {
        let mut v: Vec<PeerId> = self
            .sync_engine()
            .trusted_peers()?
            .into_iter()
            .map(|p| p.peer_id)
            .collect();
        v.sort();
        Ok(v)
    }

    /// 网络状态；未启动时返回 `None`。
    pub fn network_status(&self) -> CoreResult<Option<NodeStatus>> {
        match self.node() {
            Ok(n) => Ok(Some(n.status()?)),
            Err(_) => Ok(None),
        }
    }

    /// Hand an SMS received by the host app to the SMS path. Returns `true` if
    /// it was a Tacit SMS (the host should then not show it to the user).
    /// `false` when the SMS path is not running.
    #[cfg(feature = "sms")]
    pub fn sms_received(&self, from: &str, payload: tacit_transport_sms::SmsPayload) -> bool {
        match self.node() {
            Ok(n) => n.sms().is_some_and(|s| s.on_sms_received(from, payload)),
            Err(_) => false,
        }
    }

    /// Set a trusted device's phone number for the SMS path.
    #[cfg(feature = "sms")]
    pub fn set_peer_phone(&self, peer_id: &PeerId, number: &str) -> CoreResult<()> {
        self.node()?.set_peer_phone(peer_id.clone(), number)
    }

    /// The paths (direct, BLE, relay, SMS) each online device is reachable on, in
    /// order of preference.
    pub fn peer_paths(&self) -> CoreResult<Vec<(PeerId, Vec<PathKind>)>> {
        Ok(self.node()?.peer_paths())
    }

    /// 平台网络变化（如 Wi-Fi ↔ 蜂窝）：断开旧连接并立即重连。
    pub(crate) fn forward_network_change(&self, online: bool, net: NetworkType) -> CoreResult<()> {
        let rt_node = {
            let guard = self.net.lock();
            guard
                .as_ref()
                .map(|h| (h.runtime.handle().clone(), h.node.clone()))
        };
        if let Some((handle, node)) = rt_node {
            std::thread::scope(|s| {
                s.spawn(|| handle.block_on(node.notify_network_changed(online, net)))
                    .join()
                    .unwrap_or_else(|p| std::panic::resume_unwind(p))
            })?;
        }
        Ok(())
    }
}

#[uniffi::export]
impl TacitEngine {
    /// 启动网络，返回实际监听地址（`ip:port`）。
    pub fn ffi_start_network(&self, config: FfiNetworkConfig) -> Result<String, TacitFfiError> {
        let relay = match (
            config.relay_addr,
            config.relay_cert_der_hex,
            config.relay_secret_hex,
        ) {
            (None, None, None) => None,
            (Some(addr), Some(cert), Some(secret)) => Some(RelayEndpoint {
                addr: parse_addr(&addr)?,
                cert_der: hex::decode(cert.trim())
                    .map_err(|e| CoreError::Config(format!("relay 证书 hex 无效: {e}")))?,
                secret: hex::decode(secret.trim())
                    .map_err(|e| CoreError::Config(format!("relay 密钥 hex 无效: {e}")))?,
            }),
            _ => {
                return Err(CoreError::Config(
                    "relay_addr / relay_cert_der_hex / relay_secret_hex 必须同时提供".into(),
                )
                .into())
            }
        };
        let mut node = NodeConfig::default();
        if let Some(b) = &config.ble {
            let backend = if b.native {
                crate::ble::native_backend()?
            } else {
                self.ble_host
                    .lock()
                    .as_ref()
                    .map(|h| h.backend())
                    .ok_or_else(|| {
                        CoreError::Config(
                            "BLE enabled but no BLE host registered (ffi_set_ble_host)".into(),
                        )
                    })?
            };
            node.ble = Some(tacit_session::BleNodeConfig {
                backend,
                config: b.to_config(),
            });
        }
        if let Some(sc) = &config.sms {
            self.apply_sms_config(&mut node, sc)?;
        }
        let addr = self.start_network(NetworkConfig {
            listen_addr: parse_addr(&config.listen_addr)?,
            group_id: config.group_id,
            relay,
            node: Some(node),
        })?;
        Ok(addr.to_string())
    }

    /// 优雅停止网络。
    pub fn ffi_stop_network(&self) -> Result<(), TacitFfiError> {
        Ok(self.stop_network()?)
    }

    /// 本机 PeerId。
    pub fn ffi_peer_id(&self) -> String {
        self.peer_id().0.clone()
    }

    /// 加入受信任设备（参数为 64 字符 hex 的 Ed25519 公钥），返回其 PeerId。
    pub fn ffi_add_trusted_device(
        &self,
        ed25519_pubkey_hex: String,
    ) -> Result<String, TacitFfiError> {
        let bytes = hex::decode(ed25519_pubkey_hex.trim())
            .map_err(|e| CoreError::Config(format!("公钥 hex 无效: {e}")))?;
        Ok(self.add_trusted_device(&bytes)?.0)
    }

    /// 设置受信任设备的地址（`ip:port`）并开始连接。
    pub fn ffi_connect_peer(&self, peer_id: String, addr: String) -> Result<(), TacitFfiError> {
        Ok(self.connect_peer(&PeerId::new(peer_id), parse_addr(&addr)?)?)
    }

    /// Peer ids of the devices this device currently trusts.
    pub fn ffi_trusted_devices(&self) -> Result<Vec<String>, TacitFfiError> {
        Ok(self
            .trusted_devices()?
            .into_iter()
            .map(|p| p.as_str().to_string())
            .collect())
    }

    /// 撤销设备（签名后同步到所有已配对设备）。
    pub fn ffi_revoke_device(&self, peer_id: String) -> Result<(), TacitFfiError> {
        Ok(self.revoke_device(&PeerId::new(peer_id))?)
    }

    /// Current group key epoch (`0` before the first rotation).
    pub fn ffi_group_key_epoch(&self) -> Result<u64, TacitFfiError> {
        Ok(self.group_key_epoch()?)
    }

    /// Hex relay admission secret derived from the current group key, or `None`
    /// before the first rotation. After a device is revoked the group key rotates;
    /// write this value to the relay's secret file (the relay reloads it) and remove
    /// the old secret so the revoked device can no longer register.
    pub fn ffi_relay_admission_secret_hex(&self) -> Result<Option<String>, TacitFfiError> {
        Ok(self.relay_admission_secret()?.map(hex::encode))
    }

    /// 网络状态；未启动返回 `None`。
    pub fn ffi_network_status(&self) -> Result<Option<FfiNetworkStatus>, TacitFfiError> {
        Ok(self.network_status()?.map(Into::into))
    }

    /// Register the host-driven BLE stack (before `ffi_start_network`).
    pub fn ffi_set_ble_host(&self, bridge: Arc<crate::ble::BleHostBridge>) {
        *self.ble_host.lock() = Some(bridge);
    }

    /// Register the host SMS stack (before `ffi_start_network`).
    pub fn ffi_set_sms_host(&self, host: Arc<dyn crate::sms::ForeignSmsHost>) {
        *self.sms_host.lock() = Some(crate::sms::SmsHostSlot(host));
    }

    /// Hand a received SMS to Tacit. Returns `true` if it was a Tacit SMS (do
    /// not show it to the user); `false` otherwise or when the SMS path is off.
    pub fn ffi_sms_received(&self, from: String, payload: crate::sms::FfiSmsPayload) -> bool {
        #[cfg(feature = "sms")]
        {
            self.sms_received(&from, payload.into())
        }
        #[cfg(not(feature = "sms"))]
        {
            let _ = (from, payload);
            false
        }
    }

    /// Set a trusted device's phone number for the SMS path.
    pub fn ffi_set_peer_phone(&self, peer_id: String, number: String) -> Result<(), TacitFfiError> {
        #[cfg(feature = "sms")]
        {
            Ok(self.set_peer_phone(&PeerId::new(peer_id), &number)?)
        }
        #[cfg(not(feature = "sms"))]
        {
            let _ = (peer_id, number);
            Err(CoreError::Config("this build has no SMS support".into()).into())
        }
    }
}

impl TacitEngine {
    #[cfg(feature = "sms")]
    fn apply_sms_config(
        &self,
        node: &mut NodeConfig,
        sc: &crate::sms::FfiSmsConfig,
    ) -> CoreResult<()> {
        let host = self.sms_host.lock().clone().ok_or_else(|| {
            CoreError::Config("SMS enabled but no SMS host registered (ffi_set_sms_host)".into())
        })?;
        node.sms = Some(sc.to_node_config(&host));
        Ok(())
    }

    #[cfg(not(feature = "sms"))]
    fn apply_sms_config(
        &self,
        _node: &mut NodeConfig,
        _sc: &crate::sms::FfiSmsConfig,
    ) -> CoreResult<()> {
        Err(CoreError::Config(
            "this build has no SMS support (cargo feature `sms`)".into(),
        ))
    }
}
