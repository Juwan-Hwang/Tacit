//! SMS for the host app: settings and the host callback interface.
//!
//! The SMS path is a last resort and **off by default** twice over: this
//! library must be built with the `sms` cargo feature, and the network must be
//! started with `FfiNetworkConfig::sms` set. The host implements
//! [`ForeignSmsHost`] (sending), registers it with
//! `TacitEngine::ffi_set_sms_host` before starting the network, and hands every
//! received SMS to `TacitEngine::ffi_sms_received`. A reference Android
//! implementation (`SmsManager` + `BroadcastReceiver`) is in `bindings/android/`.
//! iOS offers no API to send or receive SMS programmatically, so the path is
//! Android-only in practice.

use std::sync::Arc;

/// One SMS (FFI).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSmsPayload {
    /// Port-addressed binary SMS.
    Data {
        /// Application port.
        port: u16,
        /// User data.
        bytes: Vec<u8>,
    },
    /// Text SMS.
    Text {
        /// The text.
        text: String,
    },
}

/// How outbound SMS are encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSmsEncoding {
    /// Port-addressed binary SMS (invisible to the user's messaging app).
    Data,
    /// Base64 text behind a `TC1:` prefix, for carriers without data SMS
    /// (visible in the messaging app).
    Text,
}

/// A trusted device's phone number.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPeerPhone {
    /// The device.
    pub peer_id: String,
    /// Its phone number (E.164 recommended).
    pub number: String,
}

/// SMS path settings (FFI). Zero values select the defaults.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiSmsConfig {
    /// Encoding of outbound SMS.
    pub encoding: FfiSmsEncoding,
    /// Application port of data SMS (0 = default 7464).
    pub data_port: u16,
    /// Outbound SMS per hour, all devices (0 = default 60).
    pub max_per_hour: u32,
    /// Outbound SMS per day, all devices (0 = default 200).
    pub max_per_day: u32,
    /// Outbound SMS per hour to one device (0 = default 40).
    pub max_per_peer_per_hour: u32,
    /// SMS is used for a device only after it has had no other path for this
    /// many seconds and a local change was made meanwhile (0 = default 1800).
    pub offline_after_secs: u64,
    /// Phone numbers of trusted devices.
    pub peers: Vec<FfiPeerPhone>,
}

/// Implemented by the host app to send SMS. Called from a dedicated thread,
/// one SMS at a time; must not wait for delivery.
#[uniffi::export(with_foreign)]
pub trait ForeignSmsHost: Send + Sync {
    /// Whether port-addressed binary SMS can be sent and received.
    fn supports_data(&self) -> bool;
    /// Whether text SMS can be sent and received.
    fn supports_text(&self) -> bool;
    /// Queue one SMS. Empty string = queued; otherwise a short error.
    fn send_sms(&self, to: String, payload: FfiSmsPayload) -> String;
}

/// The registered host, kept by the engine until the network starts.
#[derive(Clone)]
#[cfg_attr(not(feature = "sms"), allow(dead_code))]
pub(crate) struct SmsHostSlot(pub(crate) Arc<dyn ForeignSmsHost>);

#[cfg(feature = "sms")]
mod enabled {
    use super::*;
    use std::time::Duration;
    use tacit_core::PeerId;
    use tacit_session::SmsNodeConfig;
    use tacit_transport_sms::{SmsCapabilities, SmsConfig, SmsEncoding, SmsHost, SmsPayload};

    pub(crate) struct ForeignSmsAdapter(pub(crate) Arc<dyn ForeignSmsHost>);

    impl SmsHost for ForeignSmsAdapter {
        fn capabilities(&self) -> SmsCapabilities {
            SmsCapabilities {
                data: self.0.supports_data(),
                text: self.0.supports_text(),
            }
        }
        fn send(&self, to: &str, payload: SmsPayload) -> Result<(), String> {
            let r = self.0.send_sms(to.to_string(), payload.into());
            if r.is_empty() {
                Ok(())
            } else {
                Err(r)
            }
        }
    }

    impl From<SmsPayload> for FfiSmsPayload {
        fn from(p: SmsPayload) -> Self {
            match p {
                SmsPayload::Data { port, bytes } => Self::Data { port, bytes },
                SmsPayload::Text(text) => Self::Text { text },
            }
        }
    }

    impl From<FfiSmsPayload> for SmsPayload {
        fn from(p: FfiSmsPayload) -> Self {
            match p {
                FfiSmsPayload::Data { port, bytes } => Self::Data { port, bytes },
                FfiSmsPayload::Text { text } => Self::Text(text),
            }
        }
    }

    impl FfiSmsConfig {
        pub(crate) fn to_node_config(&self, host: &SmsHostSlot) -> SmsNodeConfig {
            let d = SmsConfig::default();
            let nz = |v: u32, def: usize| if v == 0 { def } else { v as usize };
            let config = SmsConfig {
                encoding: match self.encoding {
                    FfiSmsEncoding::Data => SmsEncoding::Data,
                    FfiSmsEncoding::Text => SmsEncoding::Text,
                },
                data_port: if self.data_port == 0 {
                    d.data_port
                } else {
                    self.data_port
                },
                max_per_hour: nz(self.max_per_hour, d.max_per_hour),
                max_per_day: nz(self.max_per_day, d.max_per_day),
                max_per_peer_per_hour: nz(self.max_per_peer_per_hour, d.max_per_peer_per_hour),
                ..d
            };
            SmsNodeConfig {
                host: Arc::new(ForeignSmsAdapter(host.0.clone())),
                config,
                peer_numbers: self
                    .peers
                    .iter()
                    .map(|p| (PeerId::new(&p.peer_id), p.number.clone()))
                    .collect(),
                offline_after: Duration::from_secs(if self.offline_after_secs == 0 {
                    1800
                } else {
                    self.offline_after_secs
                }),
                check_interval: Duration::from_secs(15),
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use parking_lot::Mutex;

        #[derive(Default)]
        struct Host(Mutex<Vec<(String, FfiSmsPayload)>>);

        impl ForeignSmsHost for Host {
            fn supports_data(&self) -> bool {
                true
            }
            fn supports_text(&self) -> bool {
                false
            }
            fn send_sms(&self, to: String, payload: FfiSmsPayload) -> String {
                if to == "+0" {
                    return "no service".into();
                }
                self.0.lock().push((to, payload));
                String::new()
            }
        }

        #[test]
        fn adapter_and_config() {
            let h = Arc::new(Host::default());
            let a = ForeignSmsAdapter(h.clone());
            assert_eq!(
                a.capabilities(),
                SmsCapabilities {
                    data: true,
                    text: false
                }
            );
            assert!(a
                .send(
                    "+1",
                    SmsPayload::Data {
                        port: 1,
                        bytes: vec![2]
                    }
                )
                .is_ok());
            assert_eq!(
                a.send("+0", SmsPayload::Text("x".into())),
                Err("no service".into())
            );
            assert_eq!(
                h.0.lock()[0],
                (
                    "+1".to_string(),
                    FfiSmsPayload::Data {
                        port: 1,
                        bytes: vec![2]
                    }
                )
            );
            let cfg = FfiSmsConfig {
                encoding: FfiSmsEncoding::Text,
                data_port: 0,
                max_per_hour: 10,
                max_per_day: 0,
                max_per_peer_per_hour: 0,
                offline_after_secs: 0,
                peers: vec![FfiPeerPhone {
                    peer_id: "p".into(),
                    number: "+1".into(),
                }],
            }
            .to_node_config(&SmsHostSlot(h));
            assert_eq!(cfg.config.max_per_hour, 10);
            assert_eq!(cfg.config.max_per_day, SmsConfig::default().max_per_day);
            assert_eq!(cfg.config.encoding, SmsEncoding::Text);
            assert_eq!(cfg.peer_numbers.len(), 1);
            assert_eq!(cfg.offline_after, Duration::from_secs(1800));
        }
    }
}
