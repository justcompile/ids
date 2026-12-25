//! Small time-window helpers shared by the detectors. All times are Unix
//! seconds as f64, taken from the events themselves (so pcap replays behave
//! exactly like live traffic).

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;

/// Most keys any one detector table holds. Tables are also pruned by time, but
/// a flood of spoofed addresses creates keys far faster than they expire.
pub const MAX_KEYS: usize = 100_000;
/// Most timestamps one [`EventWindow`] holds; far above any threshold.
const MAX_EVENTS: usize = 100_000;

/// Makes room in a full table before a new key goes in, by dropping the
/// quarter with the lowest `worth`. Does nothing below `max` entries, and
/// dropping many at once keeps the cost per insertion small.
pub fn make_room<K: Hash + Eq, V>(map: &mut HashMap<K, V>, max: usize, worth: impl Fn(&V) -> f64) {
    if map.len() < max {
        return;
    }
    let mut excess = map.len() - max * 3 / 4;
    let mut all: Vec<f64> = map.values().map(&worth).collect();
    let cutoff = *all.select_nth_unstable_by(excess - 1, f64::total_cmp).1;
    map.retain(|_, v| {
        let drop = excess > 0 && worth(v) <= cutoff;
        excess -= usize::from(drop);
        !drop
    });
}

/// Ranks entries for [`make_room`]: by `evidence` first (how far along a
/// detection is, up to 1000), then by how recent they are.
pub fn worth(evidence: usize, last: f64) -> f64 {
    evidence.min(1000) as f64 * 1e10 + last
}

/// Timestamps of events within a sliding window.
#[derive(Debug, Clone, Default)]
pub struct EventWindow {
    times: VecDeque<f64>,
}

impl EventWindow {
    /// Records an event and returns how many fall inside `window` seconds.
    pub fn push(&mut self, now: f64, window: f64) -> usize {
        if self.times.len() >= MAX_EVENTS {
            self.times.pop_front();
        }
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
            make_room(&mut self.last, MAX_KEYS, |t| *t);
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
    fn make_room_drops_the_least_worthy_quarter() {
        let mut m: HashMap<usize, f64> = (0..99).map(|i| (i, i as f64)).collect();
        make_room(&mut m, 100, |v| *v);
        assert_eq!(m.len(), 99, "not full yet");
        m.insert(99, 99.0);
        make_room(&mut m, 100, |v| *v);
        assert_eq!(m.len(), 75);
        assert!(m.keys().all(|k| *k >= 25));
        // Ties must not empty the table.
        let mut m: HashMap<usize, f64> = (0..100).map(|i| (i, 1.0)).collect();
        make_room(&mut m, 100, |v| *v);
        assert_eq!(m.len(), 75);
        assert!(worth(2, 0.0) > worth(1, 1.9e9), "evidence outranks recency");
    }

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
