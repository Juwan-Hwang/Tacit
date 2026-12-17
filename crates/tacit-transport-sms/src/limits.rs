//! Sliding-window rate limits (cost caps and abuse limits).

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// At most `limit` events in any window of `window`. Memory is bounded by
/// `limit` timestamps.
#[derive(Debug, Clone)]
pub struct Window {
    limit: usize,
    window: Duration,
    events: VecDeque<Instant>,
}

impl Window {
    /// New window; `limit == 0` allows nothing.
    pub fn new(limit: usize, window: Duration) -> Self {
        Self {
            limit,
            window,
            events: VecDeque::with_capacity(limit.min(1024)),
        }
    }

    fn prune(&mut self, now: Instant) {
        while self
            .events
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= self.window)
        {
            self.events.pop_front();
        }
    }

    /// How many more events fit now.
    pub fn remaining(&mut self, now: Instant) -> usize {
        self.prune(now);
        self.limit.saturating_sub(self.events.len())
    }

    /// Record `n` events if all of them fit; returns whether they did.
    pub fn try_take(&mut self, n: usize, now: Instant) -> bool {
        if self.remaining(now) < n {
            return false;
        }
        for _ in 0..n {
            self.events.push_back(now);
        }
        true
    }
}

/// A set of windows that must all admit an event (e.g. per hour and per day).
#[derive(Debug, Clone)]
pub struct Budget {
    windows: Vec<Window>,
}

impl Budget {
    /// Budget from `(limit, window)` pairs.
    pub fn new(windows: &[(usize, Duration)]) -> Self {
        Self {
            windows: windows.iter().map(|(l, w)| Window::new(*l, *w)).collect(),
        }
    }

    /// How many more events every window admits now.
    pub fn remaining(&mut self, now: Instant) -> usize {
        self.windows
            .iter_mut()
            .map(|w| w.remaining(now))
            .min()
            .unwrap_or(usize::MAX)
    }

    /// Take `n` from every window if all admit it.
    pub fn try_take(&mut self, n: usize, now: Instant) -> bool {
        if self.remaining(now) < n {
            return false;
        }
        for w in &mut self.windows {
            w.try_take(n, now);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_slides() {
        let mut w = Window::new(3, Duration::from_secs(10));
        let t0 = Instant::now();
        assert!(w.try_take(2, t0));
        assert!(!w.try_take(2, t0));
        assert!(w.try_take(1, t0 + Duration::from_secs(1)));
        assert_eq!(w.remaining(t0 + Duration::from_secs(5)), 0);
        assert_eq!(w.remaining(t0 + Duration::from_secs(10)), 2);
        assert_eq!(w.remaining(t0 + Duration::from_secs(11)), 3);
        assert!(!Window::new(0, Duration::from_secs(1)).try_take(1, t0));
    }

    #[test]
    fn budget_needs_every_window() {
        let mut b = Budget::new(&[(5, Duration::from_secs(10)), (7, Duration::from_secs(100))]);
        let t0 = Instant::now();
        assert!(b.try_take(5, t0));
        assert!(!b.try_take(1, t0));
        assert!(b.try_take(2, t0 + Duration::from_secs(10)));
        assert_eq!(
            b.remaining(t0 + Duration::from_secs(20)),
            0,
            "daily-style cap"
        );
        assert_eq!(b.remaining(t0 + Duration::from_secs(100)), 5);
    }
}
