//! 设备配对（扫码 + 6 位 SAS）的引擎 API。
//!
//! 流程（两台设备的用户都在场）：
//!
//! | 已有设备（发起方） | 新设备（响应方） |
//! |---|---|
//! | `begin_pairing()` → 显示二维码 | |
//! | `wait_pairing_peer()`（阻塞） | 扫码 → `join_pairing(qr)` |
//! | 显示返回的 SAS | 显示返回的 SAS |
//! | 用户比对一致 → `finish_pairing(true)` | 用户比对一致 → `finish_pairing(true)` |
//!
//! 只有**双方**都确认后 `finish_pairing` 才返回对端 PeerId 并把对端加入信任集合；
//! 若网络已启动且对端告知了同步地址，会立即开始连接。协议与安全性见
//! [`tacit_transport_quic::pairing`]。
//!
//! 响应方应使用二维码中的 `group_id`（[`TacitEngine::pairing_group_id`]）启动网络。

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tacit_core::{CoreError, CoreResult, PeerId};
use tacit_crypto::PairingSession;
use tacit_transport_quic::{pair_connect, PairingChannel, PairingListener};

use crate::engine::TacitEngine;
use crate::error::TacitFfiError;

/// 等待对端做出决定的最长时间（用户比对 SAS 需要时间）。
const DECISION_TIMEOUT: Duration = Duration::from_secs(120);

pub(crate) struct PairingState {
    runtime: tokio::runtime::Runtime,
    listener: Option<Arc<PairingListener>>,
    session: Option<PairingSession>,
    channel: Option<PairingChannel>,
    group_id: String,
}

fn new_runtime() -> CoreResult<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .thread_name("tacit-pair")
        .enable_all()
        .build()
        .map_err(|e| CoreError::Internal(format!("创建配对 runtime 失败: {e}")))
}

/// 在独立线程上用给定 runtime 驱动 future（调用方可处于任何上下文）。
fn drive<T: Send, F: std::future::Future<Output = T> + Send>(
    rt: &tokio::runtime::Runtime,
    fut: F,
) -> T {
    std::thread::scope(|s| {
        s.spawn(|| rt.block_on(fut))
            .join()
            .unwrap_or_else(|p| std::panic::resume_unwind(p))
    })
}

impl TacitEngine {
    fn require_identity(&self) -> CoreResult<Arc<tacit_crypto::DeviceIdentity>> {
        self.device_identity().cloned().ok_or_else(|| {
            CoreError::Config("该引擎没有设备身份，请使用 open_with_storage 打开".into())
        })
    }

    fn sync_addr(&self) -> Option<SocketAddr> {
        self.network_status().ok().flatten().map(|s| s.local_addr)
    }

    /// 发起方：开始配对，返回要显示为二维码的 JSON。
    ///
    /// `listen_addr`：配对端点监听地址；`advertise_addr`：写入二维码、响应方用来
    /// 连接的地址（监听 `0.0.0.0` 时必须提供本机局域网 IP）。`None` 时使用实际
    /// 监听地址。二维码 5 分钟内有效。
    pub fn begin_pairing(
        &self,
        group_id: &str,
        listen_addr: SocketAddr,
        advertise_ip: Option<std::net::IpAddr>,
    ) -> CoreResult<String> {
        let identity = self.require_identity()?;
        let runtime = new_runtime()?;
        let listener = drive(&runtime, async { PairingListener::bind(listen_addr) })?;
        let mut addr = listener.local_addr()?;
        if let Some(ip) = advertise_ip {
            addr.set_ip(ip);
        }
        let session = PairingSession::initiator(
            group_id.to_string(),
            identity.public_key().to_vec(),
            vec![addr.to_string()],
        )?;
        let qr = session.qr_json()?;
        *self.pairing.lock() = Some(PairingState {
            runtime,
            listener: Some(Arc::new(listener)),
            session: Some(session),
            channel: None,
            group_id: group_id.to_string(),
        });
        Ok(qr)
    }

    /// 发起方：阻塞等待扫码设备连接并通过证明校验，返回要显示的 6 位 SAS。
    pub fn wait_pairing_peer(&self, timeout: Duration) -> CoreResult<String> {
        let identity = self.require_identity()?;
        let my_addr = self.sync_addr();
        let mut st = self
            .pairing
            .lock()
            .take()
            .ok_or_else(|| CoreError::Config("没有进行中的配对，请先 begin_pairing".into()))?;
        let (Some(listener), Some(session)) = (st.listener.clone(), st.session.take()) else {
            return Err(CoreError::Config("当前配对不处于等待阶段".into()));
        };
        let res = drive(&st.runtime, async {
            listener.accept(&identity, session, my_addr, timeout).await
        });
        match res {
            Ok(ch) => {
                let sas = ch.sas_display()?;
                // 监听器随状态保留到 finish/cancel：关闭它会断开配对连接。
                st.channel = Some(ch);
                *self.pairing.lock() = Some(st);
                Ok(sas)
            }
            Err(e) => {
                listener.close();
                Err(e)
            }
        }
    }

    /// 响应方：扫码后调用，连接发起方并交换证明，返回要显示的 6 位 SAS。
    pub fn join_pairing(&self, qr_json: &str, timeout: Duration) -> CoreResult<String> {
        let identity = self.require_identity()?;
        let payload = tacit_crypto::PairingPayload::from_qr_json(qr_json)?;
        let addr: SocketAddr = payload
            .bootstrap_hints
            .iter()
            .find_map(|h| h.parse().ok())
            .ok_or_else(|| CoreError::Config("二维码中没有可用的配对地址".into()))?;
        let runtime = new_runtime()?;
        let my_addr = self.sync_addr();
        let ch = drive(&runtime, async {
            pair_connect(addr, &identity, qr_json, my_addr, timeout).await
        })?;
        let sas = ch.sas_display()?;
        *self.pairing.lock() = Some(PairingState {
            runtime,
            listener: None,
            session: None,
            group_id: ch.group_id().to_string(),
            channel: Some(ch),
        });
        Ok(sas)
    }

    /// 当前配对的群组标识（响应方应以此启动网络）。
    pub fn pairing_group_id(&self) -> Option<String> {
        self.pairing.lock().as_ref().map(|s| s.group_id.clone())
    }

    /// 提交用户的比对结果并等待对端决定。
    ///
    /// 双方都确认时：把对端加入信任集合；若网络已启动且知道对端同步地址，开始连接。
    /// 返回对端 PeerId；任一方拒绝返回 `Ok(None)`。
    pub fn finish_pairing(&self, accept: bool) -> CoreResult<Option<PeerId>> {
        let mut st = self
            .pairing
            .lock()
            .take()
            .ok_or_else(|| CoreError::Config("没有进行中的配对".into()))?;
        let ch = st
            .channel
            .take()
            .ok_or_else(|| CoreError::Config("配对尚未进入 SAS 比对阶段".into()))?;
        let key = ch.remote_pubkey();
        let addr = ch.remote_sync_addr();
        let both = drive(&st.runtime, async {
            ch.finish(accept, DECISION_TIMEOUT).await
        });
        std::thread::spawn(move || st.runtime.shutdown_timeout(Duration::from_secs(1)));
        if !both? {
            return Ok(None);
        }
        let peer = self.add_trusted_device(&key)?;
        if let Some(addr) = addr {
            if self.is_network_running() {
                if let Err(e) = self.connect_peer(&peer, addr) {
                    tracing::warn!(peer = %peer, error = %e, "配对后连接对端失败（稍后可手动连接）");
                }
            }
        }
        Ok(Some(peer))
    }

    /// 取消进行中的配对。
    pub fn cancel_pairing(&self) {
        if let Some(st) = self.pairing.lock().take() {
            if let Some(l) = &st.listener {
                l.close();
            }
            std::thread::spawn(move || st.runtime.shutdown_timeout(Duration::from_secs(1)));
        }
    }
}

#[uniffi::export]
impl TacitEngine {
    /// 发起方开始配对，返回二维码 JSON。`advertise_ip` 为空字符串时使用监听地址。
    pub fn ffi_begin_pairing(
        &self,
        group_id: String,
        listen_addr: String,
        advertise_ip: String,
    ) -> Result<String, TacitFfiError> {
        let listen: SocketAddr = listen_addr
            .parse()
            .map_err(|e| CoreError::Config(format!("无效地址 {listen_addr:?}: {e}")))?;
        let ip = if advertise_ip.trim().is_empty() {
            None
        } else {
            Some(
                advertise_ip
                    .trim()
                    .parse()
                    .map_err(|e| CoreError::Config(format!("无效 IP {advertise_ip:?}: {e}")))?,
            )
        };
        Ok(self.begin_pairing(&group_id, listen, ip)?)
    }

    /// 发起方等待扫码设备（阻塞），返回 SAS。
    pub fn ffi_wait_pairing_peer(&self, timeout_secs: u32) -> Result<String, TacitFfiError> {
        Ok(self.wait_pairing_peer(Duration::from_secs(u64::from(timeout_secs)))?)
    }

    /// 响应方加入配对（阻塞），返回 SAS。
    pub fn ffi_join_pairing(
        &self,
        qr_json: String,
        timeout_secs: u32,
    ) -> Result<String, TacitFfiError> {
        Ok(self.join_pairing(&qr_json, Duration::from_secs(u64::from(timeout_secs)))?)
    }

    /// 提交比对结果（阻塞等待对端），双方确认时返回对端 PeerId。
    pub fn ffi_finish_pairing(&self, accept: bool) -> Result<Option<String>, TacitFfiError> {
        Ok(self.finish_pairing(accept)?.map(|p| p.0))
    }

    /// 取消配对。
    pub fn ffi_cancel_pairing(&self) {
        self.cancel_pairing();
    }
}
