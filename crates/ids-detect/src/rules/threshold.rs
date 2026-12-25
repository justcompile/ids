//! Per-rule rate control.
//!
//! * `type: threshold` – alert once per window, when the match count reaches `count`.
//! * `type: limit` – alert on the first `count` matches per window, then stay quiet.

use crate::window::{make_room, MAX_KEYS};
use serde::Deserialize;
use std::collections::HashMap;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Track {
    #[default]
    BySrc,
    ByDst,
    ByRule,
}

#[derive(Debug, Clone, Copy, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Threshold,
    Limit,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThresholdDef {
    pub count: u32,
    pub seconds: u64,
    #[serde(default)]
    pub track: Track,
    #[serde(default, rename = "type")]
    pub mode: Mode,
}

impl ThresholdDef {
    pub fn compile(self) -> anyhow::Result<Threshold> {
        if self.count == 0 || self.seconds == 0 {
            anyhow::bail!("threshold count and seconds must be > 0");
        }
        Ok(Threshold { count: self.count, seconds: self.seconds as f64, track: self.track, mode: self.mode })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Threshold {
    pub count: u32,
    pub seconds: f64,
    pub track: Track,
    pub mode: Mode,
}

#[derive(Debug, Clone)]
struct State {
    start: f64,
    count: u32,
    seconds: f64,
}

#[derive(Debug, Default)]
pub struct ThresholdTracker {
    state: HashMap<(String, Option<IpAddr>), State>,
}

impl ThresholdTracker {
    /// Records a match; returns the match count in the current window if an
    /// alert should be emitted.
    pub fn check(
        &mut self,
        rule_id: &str,
        t: &Threshold,
        src: Option<IpAddr>,
        dst: Option<IpAddr>,
        now: f64,
    ) -> Option<u32> {
        let key_ip = match t.track {
            Track::BySrc => src,
            Track::ByDst => dst,
            Track::ByRule => None,
        };
        let key = (rule_id.to_string(), key_ip);
        if !self.state.contains_key(&key) {
            make_room(&mut self.state, MAX_KEYS, |s| s.start);
        }
        let st = self.state.entry(key).or_insert(State { start: now, count: 0, seconds: t.seconds });
        if now - st.start > t.seconds {
            st.start = now;
            st.count = 0;
        }
        st.count += 1;
        let fire = match t.mode {
            Mode::Threshold => st.count == t.count,
            Mode::Limit => st.count <= t.count,
        };
        fire.then_some(st.count)
    }

    /// Forgets the windows of rules for which `keep` is false.
    pub fn retain_rules(&mut self, keep: impl Fn(&str) -> bool) {
        self.state.retain(|(rule, _), _| keep(rule));
    }

    pub fn gc(&mut self, now: f64) {
        self.state.retain(|_, s| now - s.start <= s.seconds);
    }

    pub fn len(&self) -> usize {
        self.state.len()
    }

    pub fn is_empty(&self) -> bool {
        self.state.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Option<IpAddr> {
        Some(s.parse().unwrap())
    }

    #[test]
    fn threshold_fires_once_per_window() {
        let t = ThresholdDef { count: 3, seconds: 10, track: Track::BySrc, mode: Mode::Threshold }.compile().unwrap();
        let mut tr = ThresholdTracker::default();
        let a = ip("1.1.1.1");
        assert_eq!(tr.check("r", &t, a, None, 0.0), None);
        assert_eq!(tr.check("r", &t, a, None, 1.0), None);
        assert_eq!(tr.check("r", &t, a, None, 2.0), Some(3));
        assert_eq!(tr.check("r", &t, a, None, 3.0), None);
        // A different source has its own counter.
        assert_eq!(tr.check("r", &t, ip("2.2.2.2"), None, 3.0), None);
        // New window.
        for s in [20.0, 21.0] {
            assert_eq!(tr.check("r", &t, a, None, s), None);
        }
        assert_eq!(tr.check("r", &t, a, None, 22.0), Some(3));
        tr.gc(100.0);
        assert!(tr.is_empty());
    }

    #[test]
    fn limit_caps_alerts() {
        let t = ThresholdDef { count: 2, seconds: 60, track: Track::ByRule, mode: Mode::Limit }.compile().unwrap();
        let mut tr = ThresholdTracker::default();
        let fired: Vec<_> = (0..5).map(|i| tr.check("r", &t, ip("1.1.1.1"), None, f64::from(i)).is_some()).collect();
        assert_eq!(fired, vec![true, true, false, false, false]);
    }

    #[test]
    fn invalid() {
        assert!(ThresholdDef { count: 0, seconds: 1, track: Track::BySrc, mode: Mode::Limit }.compile().is_err());
    }
}
