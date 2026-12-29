//! Live capture on one or several interfaces, each on its own thread, into
//! one engine.
//!
//! Interfaces are named, or matched by a pattern (`br-*`), which also takes
//! in interfaces created later, such as a container's. The list of
//! interfaces is read again every 10 s, and on Linux as soon as the kernel
//! reports an interface added or changed: a pod's interface is captured
//! within a moment of appearing, usually before the pod's programs start. New
//! matches are captured, and a named interface that went away (docker0
//! while Docker restarts) is opened again when it is back. With more than
//! one interface, copies of a packet seen on several are dropped
//! ([`Duplicates`]).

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
        let links = LinkChanges::open();
        while !STOP.load(Ordering::Relaxed) {
            let changed = match &links {
                Some(l) => l.wait(Duration::from_millis(200)),
                None => {
                    std::thread::sleep(Duration::from_millis(200));
                    false
                }
            };
            if changed || last_scan.elapsed() >= RESCAN {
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

/// The kernel's reports of interfaces added, removed or changed (netlink,
/// `RTMGRP_LINK`), which need no privileges. Where they cannot be had, the
/// list is read every [`RESCAN`].
#[cfg(target_os = "linux")]
struct LinkChanges(std::os::fd::OwnedFd);

#[cfg(target_os = "linux")]
impl LinkChanges {
    fn open() -> Option<LinkChanges> {
        use std::os::fd::FromRawFd;
        // SAFETY: plain system calls on a socket this owns; `addr` is a
        // zeroed sockaddr_nl of the size passed.
        unsafe {
            let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE);
            if fd < 0 {
                tracing::debug!("netlink: {}", std::io::Error::last_os_error());
                return None;
            }
            let fd = std::os::fd::OwnedFd::from_raw_fd(fd);
            let mut addr: libc::sockaddr_nl = std::mem::zeroed();
            addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            addr.nl_groups = libc::RTMGRP_LINK as u32;
            let len = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
            if libc::bind(std::os::fd::AsRawFd::as_raw_fd(&fd), (&raw const addr).cast(), len) < 0 {
                tracing::debug!("netlink: {}", std::io::Error::last_os_error());
                return None;
            }
            Some(LinkChanges(fd))
        }
    }

    /// Waits up to `timeout` for reports, and reads them all: whether any
    /// came. Their content does not matter: the list is read again.
    fn wait(&self, timeout: Duration) -> bool {
        use std::os::fd::AsRawFd;
        let fd = self.0.as_raw_fd();
        let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        // SAFETY: one pollfd, as passed; recv into a buffer of the size given.
        unsafe {
            if libc::poll(&mut pfd, 1, timeout.as_millis() as libc::c_int) <= 0 {
                return false;
            }
            let mut buf = [0u8; 8192];
            loop {
                let n = libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT);
                // Reports that overflowed the socket's buffer (ENOBUFS) are
                // as good as reports.
                let more = n > 0 || (n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOBUFS));
                if !more {
                    break;
                }
            }
        }
        true
    }
}

#[cfg(not(target_os = "linux"))]
struct LinkChanges;

#[cfg(not(target_os = "linux"))]
impl LinkChanges {
    fn open() -> Option<LinkChanges> {
        None
    }

    fn wait(&self, _timeout: Duration) -> bool {
        false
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
