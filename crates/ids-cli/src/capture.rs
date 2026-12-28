//! Live capture on one or several interfaces, each on its own thread, into
//! one engine.
//!
//! Interfaces are named, or matched by a pattern (`br-*`), which also takes
//! in interfaces created later, such as a container's. Every 10 s the list
//! of interfaces is read again: new matches are captured, and a named
//! interface that went away (docker0 while Docker restarts) is opened again
//! when it is back. With more than one interface, copies of a packet seen
//! on several are dropped ([`Duplicates`]).

use crate::STOP;
use crossbeam_channel::{Sender, TrySendError};
use ids_core::config::Config;
use ids_core::util::{is_pattern, name_matches};
use ids_net::capture::live::{default_interface, list_interfaces, InterfaceInfo, LiveCapture};
use ids_net::dedup::Duplicates;
use ids_net::Packet;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// How often the list of interfaces is read again.
const RESCAN: Duration = Duration::from_secs(10);

/// Pseudo-interfaces that patterns never match: name them to capture them.
const PSEUDO: [&str; 7] = ["any", "nflog", "nfqueue", "dbus-*", "usbmon*", "bluetooth*", "lo*"];

/// Starts capturing on the interfaces `wanted` names (the config's if
/// empty, else the first usable one). Fails if a named interface cannot be
/// opened. Packets are dropped (and counted in `drops`) rather than holding
/// up capture when the engine falls behind.
pub fn spawn(
    cfg: &Config,
    wanted: &[String],
    tx: Sender<Packet>,
    drops: Arc<AtomicU64>,
) -> anyhow::Result<JoinHandle<()>> {
    let mut wanted: Vec<String> = if wanted.is_empty() { cfg.sensor.interface.clone() } else { wanted.to_vec() };
    if wanted.is_empty() {
        wanted.push(default_interface()?);
    }
    let several = wanted.len() > 1 || wanted.iter().any(|w| is_pattern(w));
    let mut m = Manager {
        cfg: cfg.sensor.clone(),
        wanted,
        tx,
        drops,
        dedup: several.then(|| Arc::new(Mutex::new(Duplicates::new()))),
        numbers: BTreeMap::new(),
        running: BTreeMap::new(),
        failing: BTreeSet::new(),
    };
    // Named interfaces must open now: a typo is better reported at once.
    let list = list_interfaces()?;
    for name in m.wanted.clone().iter().filter(|w| !is_pattern(w)) {
        if !list.iter().any(|i| &i.name == name) {
            anyhow::bail!("there is no interface {name} (`ids interfaces` lists them)");
        }
        m.open(name)?;
    }
    m.scan();
    if m.running.is_empty() {
        tracing::warn!("no interface matches {}: waiting for one", m.wanted.join(", "));
    }
    Ok(std::thread::Builder::new().name("ids-captures".into()).spawn(move || m.run())?)
}

struct Manager {
    cfg: ids_core::config::SensorConfig,
    wanted: Vec<String>,
    tx: Sender<Packet>,
    drops: Arc<AtomicU64>,
    /// Shared by the capture threads when there are several.
    dedup: Option<Arc<Mutex<Duplicates>>>,
    /// A number for each interface, for [`Duplicates`].
    numbers: BTreeMap<String, u16>,
    running: BTreeMap<String, Capture>,
    /// Interfaces that could not be opened, reported once.
    failing: BTreeSet<String>,
}

struct Capture {
    done: Arc<AtomicBool>,
    handle: JoinHandle<()>,
}

impl Manager {
    fn run(mut self) {
        let mut last_scan = Instant::now();
        while !STOP.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(200));
            if last_scan.elapsed() >= RESCAN {
                last_scan = Instant::now();
                self.reap();
                self.scan();
            }
        }
        for (_, c) in std::mem::take(&mut self.running) {
            let _ = c.handle.join();
        }
        if let Some(d) = &self.dedup {
            let n = d.lock().unwrap_or_else(|e| e.into_inner()).dropped;
            if n > 0 {
                tracing::info!("{n} copies of packets seen on more than one interface were left out");
            }
        }
    }

    /// Forgets captures that have ended.
    fn reap(&mut self) {
        let done: Vec<String> =
            self.running.iter().filter(|(_, c)| c.done.load(Ordering::Relaxed)).map(|(n, _)| n.clone()).collect();
        for name in done {
            if let Some(c) = self.running.remove(&name) {
                let _ = c.handle.join();
            }
        }
    }

    /// Opens what is wanted and not running: named interfaces that came
    /// back, and new ones matching a pattern.
    fn scan(&mut self) {
        let list = match list_interfaces() {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!("listing interfaces: {e:#}");
                return;
            }
        };
        for name in self.to_open(&list) {
            if let Err(e) = self.open(&name) {
                if self.failing.insert(name.clone()) {
                    tracing::warn!("{e:#}; trying again every {} s", RESCAN.as_secs());
                }
            }
        }
    }

    fn to_open(&self, list: &[InterfaceInfo]) -> Vec<String> {
        let mut names = BTreeSet::new();
        for w in &self.wanted {
            if is_pattern(w) {
                let fits = |i: &&InterfaceInfo| {
                    i.up && !i.loopback && name_matches(w, &i.name) && !PSEUDO.iter().any(|p| name_matches(p, &i.name))
                };
                names.extend(list.iter().filter(fits).map(|i| i.name.clone()));
            } else if list.iter().any(|i| &i.name == w) {
                names.insert(w.clone());
            }
        }
        names.retain(|n| !self.running.contains_key(n));
        names.into_iter().collect()
    }

    fn open(&mut self, name: &str) -> anyhow::Result<()> {
        let filter = self.cfg.filter_for(name).map(str::to_string);
        let mut cap = LiveCapture::open(name, filter.as_deref(), self.cfg.promiscuous, self.cfg.snaplen)?;
        let was_failing = self.failing.remove(name);
        tracing::info!(
            "capturing on {name}{}{}",
            filter.as_deref().map(|b| format!(" (filter: {b})")).unwrap_or_default(),
            if was_failing { " again" } else { "" }
        );
        let next = self.numbers.len() as u16;
        let number = *self.numbers.entry(name.to_string()).or_insert(next);
        let (tx, drops, dedup) = (self.tx.clone(), self.drops.clone(), self.dedup.clone());
        let done = Arc::new(AtomicBool::new(false));
        let d = done.clone();
        let iface = name.to_string();
        let named = self.wanted.iter().any(|w| w == name);
        let handle = std::thread::Builder::new().name(format!("ids-cap-{name}")).spawn(move || {
            let result = cap.run(&STOP, |p| {
                if let Some(dedup) = &dedup {
                    if dedup.lock().unwrap_or_else(|e| e.into_inner()).is_copy(number, &p) {
                        return;
                    }
                }
                match tx.try_send(p) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) => {
                        drops.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(TrySendError::Disconnected(_)) => STOP.store(true, Ordering::Relaxed),
                }
            });
            match result {
                Ok(s) => {
                    tracing::info!("capture on {iface} stopped: {} frames, {} kernel drops", s.frames, s.dropped)
                }
                // Usually the interface went away: a container stopped.
                Err(e) if named => tracing::warn!("capture on {iface} ended: {e:#}"),
                Err(e) => tracing::info!("capture on {iface} ended: {e:#}"),
            }
            d.store(true, Ordering::Relaxed);
        })?;
        self.running.insert(name.to_string(), Capture { done, handle });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(name: &str, up: bool) -> InterfaceInfo {
        InterfaceInfo { name: name.into(), description: None, addresses: vec![], up, loopback: name == "lo" }
    }

    #[test]
    fn opens_what_is_wanted_and_not_running() {
        let (tx, _rx) = crossbeam_channel::bounded(1);
        let m = Manager {
            cfg: Default::default(),
            wanted: vec!["eth0".into(), "docker0".into(), "br-*".into(), "veth*".into()],
            tx,
            drops: Default::default(),
            dedup: None,
            numbers: BTreeMap::new(),
            running: BTreeMap::new(),
            failing: BTreeSet::new(),
        };
        let list = [
            iface("lo", true),
            iface("eth0", true),
            iface("br-1a2b", true),
            iface("br-down", false),
            iface("veth9", true),
            iface("any", true),
        ];
        // docker0 is not there (yet); a pattern skips interfaces that are down.
        assert_eq!(m.to_open(&list), ["br-1a2b", "eth0", "veth9"]);
        let everything = Manager { wanted: vec!["*".into()], ..m };
        assert_eq!(everything.to_open(&list), ["br-1a2b", "eth0", "veth9"], "never lo or any");
    }
}
