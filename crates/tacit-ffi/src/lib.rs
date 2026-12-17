//! Tacit-ffi：UniFFI API 与命令总线。
//!
//! 职责：
//! - 暴露同步外观、异步内核的 FFI API。
//! - 命令总线（CommandBus）：UI 线程发命令到 Rust 内部队列。
//! - 事件总线（EventBus）：CoreEvent 订阅/发布与过滤。
//! - 运行时监督器（RuntimeSupervisor）：管理后台任务生命周期。
//! - per-doc 执行器（DocExecutorRegistry）：串行处理同一文档的操作。
//! - 回调事件桥接：CoreEvent 转发到平台层监听器。
//! - 不返回 LoroDoc 指针，平台层只通过 doc_id 与 blob 交互。

#![deny(missing_docs)]

pub mod ble;
pub mod command_bus;
#[cfg(feature = "sqlcipher")]
pub mod db_key;
pub mod doc_executor;
pub mod engine;
pub mod error;
pub mod event_bus;
pub mod identity;
pub mod listener;
pub mod network;
pub mod pairing;
pub mod runtime;
pub mod secret_storage;
pub mod sms;
pub mod view;

pub use ble::{
    BleHostBridge, FfiBleAdvertisement, FfiBleConfig, FfiBleScan, FfiRadioMode, ForeignBleHost,
};
pub use command_bus::{Command, CommandBuffer, CommandBus, CommandBusError};
pub use doc_executor::{DocActor, DocExecutorRegistry};
pub use engine::{FfiKeyStorage, TacitEngine};
pub use error::TacitFfiError;
pub use event_bus::{EventBus, EventFilter, SubscriptionId};
pub use identity::{platform_secret_storage, KeyStorage};
pub use listener::{ForeignEventListener, TacitEventListener};
pub use network::{FfiNetworkConfig, FfiNetworkStatus, NetworkConfig, RelayEndpoint};
pub use runtime::{RuntimeConfig, RuntimeState, RuntimeSupervisor};
pub use secret_storage::ForeignSecretStorage;
pub use sms::{FfiPeerPhone, FfiSmsConfig, FfiSmsEncoding, FfiSmsPayload, ForeignSmsHost};
pub use view::{
    DocumentView, DocumentViewWithContent, FfiBlockContent, FfiRequestDeltaAction,
    FfiSendControlAction, FfiSendDataAction, FfiSyncAction, SyncStatus,
};

uniffi::setup_scaffolding!();
