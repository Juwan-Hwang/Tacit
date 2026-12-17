//! The host interface: the app sends and receives the SMS, Tacit does the rest.
//!
//! Sending SMS needs platform APIs and permissions only the host app has
//! (Android `SmsManager` with `SEND_SMS`; iOS offers no programmatic SMS at all).
//! The host implements [`SmsHost`] and hands every received SMS to
//! [`crate::SmsTransport::on_sms_received`]; a reference Android implementation
//! lives in `crates/tacit-transport-sms/android/`.

/// One SMS, as sent or received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmsPayload {
    /// A port-addressed binary SMS.
    Data {
        /// Destination port (application port addressing).
        port: u16,
        /// User data (≤ [`crate::codec::DATA_SMS_CAPACITY`] bytes when sent by Tacit).
        bytes: Vec<u8>,
    },
    /// A text SMS (≤ 160 GSM-7 characters when sent by Tacit).
    Text(String),
}

/// What the host's SMS stack can do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmsCapabilities {
    /// Port-addressed binary SMS can be sent and received.
    pub data: bool,
    /// Text SMS can be sent and received.
    pub text: bool,
}

/// Implemented by the host app.
///
/// [`SmsHost::send`] is called from a dedicated thread, one SMS at a time, at
/// the pace the transport's rate limits allow; it may block briefly (a JNI call)
/// but must not wait for delivery.
pub trait SmsHost: Send + Sync + 'static {
    /// What can be sent.
    fn capabilities(&self) -> SmsCapabilities;

    /// Queue one SMS to `to` (a phone number as configured with
    /// [`crate::SmsTransport::set_peer_number`]). `Err` with a short reason when
    /// the platform refused it (no permission, no service, airplane mode).
    fn send(&self, to: &str, payload: SmsPayload) -> Result<(), String>;
}

/// Normalise a phone number for comparison: keep digits and a leading `+`;
/// drop spaces, dashes, dots and parentheses. Returns `None` when nothing
/// plausible is left (fewer than 3 or more than 20 digits).
pub fn normalize_number(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let mut out = String::with_capacity(raw.len());
    for (i, c) in raw.chars().enumerate() {
        match c {
            '+' if i == 0 => out.push('+'),
            '0'..='9' => out.push(c),
            ' ' | '-' | '.' | '(' | ')' => {}
            _ => return None,
        }
    }
    let digits = out.chars().filter(char::is_ascii_digit).count();
    (3..=20).contains(&digits).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_normalise() {
        assert_eq!(
            normalize_number(" +1 (415) 555-0100 ").as_deref(),
            Some("+14155550100")
        );
        assert_eq!(
            normalize_number("138.0013.8000").as_deref(),
            Some("13800138000")
        );
        assert_eq!(normalize_number("12"), None);
        assert_eq!(normalize_number("1+2345"), None);
        assert_eq!(normalize_number("abc123456"), None);
    }
}
