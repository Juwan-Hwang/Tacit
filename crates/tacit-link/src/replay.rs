//! Sliding replay window over 64-bit message counters.

/// Number of counters behind the highest one that are still tracked.
pub const WINDOW: u64 = 128;

/// Accepts every counter at most once; counters more than [`WINDOW`] behind the
/// highest accepted one are rejected.
#[derive(Debug, Default, Clone)]
pub struct ReplayWindow {
    /// Highest accepted counter + 1 (0 = nothing accepted yet).
    top: u64,
    /// Bit `i` set = counter `top - 1 - i` was accepted.
    bits: u128,
}

impl ReplayWindow {
    /// Whether `n` would be accepted (not seen and not too old).
    pub fn check(&self, n: u64) -> bool {
        if n >= self.top {
            return true;
        }
        let back = self.top - 1 - n;
        back < WINDOW && self.bits & (1u128 << back) == 0
    }

    /// Record `n` as seen. Call only after the message authenticated.
    pub fn mark(&mut self, n: u64) {
        if n >= self.top {
            let shift = n - self.top + 1;
            self.bits = if shift >= WINDOW {
                0
            } else {
                self.bits << shift
            };
            self.bits |= 1;
            self.top = n.saturating_add(1);
        } else {
            let back = self.top - 1 - n;
            if back < WINDOW {
                self.bits |= 1u128 << back;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn semantics() {
        let mut w = ReplayWindow::default();
        assert!(w.check(0));
        w.mark(0);
        assert!(!w.check(0));
        w.mark(5);
        assert!(w.check(3));
        w.mark(3);
        assert!(!w.check(3));
        w.mark(1000);
        assert!(!w.check(5));
        assert!(w.check(999));
        w.mark(u64::MAX - 1);
        assert!(!w.check(u64::MAX - 1));
    }

    proptest! {
        /// Every counter is accepted at most once, in any order.
        #[test]
        fn at_most_once(seq in proptest::collection::vec(0u64..400, 1..300)) {
            let mut w = ReplayWindow::default();
            let mut accepted = std::collections::HashSet::new();
            for n in seq {
                if w.check(n) {
                    prop_assert!(accepted.insert(n), "counter {} accepted twice", n);
                    w.mark(n);
                }
            }
        }
    }
}
