//! Small time-window helpers shared by the detectors. All times are Unix
//! seconds as f64, taken from the events themselves (so pcap replays behave
//! exactly like live traffic).

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;

/// Timestamps of events within a sliding window.
#[derive(Debug, Clone, Default)]
pub struct EventWindow {
    times: VecDeque<f64>,
}

impl EventWindow {
    /// Records an event and returns how many fall inside `window` seconds.
    pub fn push(&mut self, now: f64, window: f64) -> usize {
        self.times.push_back(now);
        self.prune(now, window);
        self.times.len()
    }

    pub fn prune(&mut self, now: f64, window: f64) {
        while self.times.front().is_some_and(|&t| now - t > window) {
            self.times.pop_front();
        }
    }

    pub fn count(&self) -> usize {
        self.times.len()
    }

    pub fn last(&self) -> Option<f64> {
        self.times.back().copied()
    }

    pub fn first(&self) -> Option<f64> {
        self.times.front().copied()
    }

    pub fn clear(&mut self) {
        self.times.clear();
    }
}

/// Per-key "don't repeat this alert for N seconds".
#[derive(Debug, Clone)]
pub struct Cooldown<K> {
    last: HashMap<K, f64>,
    secs: f64,
}

impl<K: Hash + Eq + Clone> Cooldown<K> {
    pub fn new(secs: f64) -> Self {
        Cooldown { last: HashMap::new(), secs }
    }

    /// True if no alert for `key` fired within the cooldown; records `now` if so.
    pub fn ready(&mut self, key: &K, now: f64) -> bool {
        if self.is_ready(key, now) {
            self.last.insert(key.clone(), now);
            true
        } else {
            false
        }
    }

    /// Like [`ready`](Self::ready) but without recording.
    pub fn is_ready(&self, key: &K, now: f64) -> bool {
        self.last.get(key).is_none_or(|&t| now - t >= self.secs)
    }

    pub fn gc(&mut self, now: f64) {
        let secs = self.secs;
        self.last.retain(|_, t| now - *t < secs);
    }

    pub fn len(&self) -> usize {
        self.last.len()
    }

    pub fn is_empty(&self) -> bool {
        self.last.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_counts() {
        let mut w = EventWindow::default();
        assert_eq!(w.push(0.0, 10.0), 1);
        assert_eq!(w.push(5.0, 10.0), 2);
        assert_eq!(w.push(10.0, 10.0), 3);
        assert_eq!(w.push(10.5, 10.0), 3); // 0.0 fell out
        assert_eq!(w.first(), Some(5.0));
    }

    #[test]
    fn cooldown() {
        let mut c = Cooldown::new(60.0);
        assert!(c.ready(&"a", 0.0));
        assert!(!c.ready(&"a", 30.0));
        assert!(c.ready(&"b", 30.0));
        assert!(c.ready(&"a", 60.0));
        c.gc(200.0);
        assert!(c.is_empty());
    }
}
