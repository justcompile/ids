//! Which process on this host opened each TCP connection, so the sensor can
//! name it in network alerts: from the kernel through eBPF (Linux 5.8 and
//! later with BTF), as the connection is made.
//!
//! The kernel side is `ebpf/src/bin/connect.rs`, built into
//! `bpf/connect.o` by `make ebpf`; see the comments there.

use crate::process::UserNames;
use ids_core::{Alert, AlertProcess, AlertSource};
use jiff::{SignedDuration, Timestamp};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, Instant};

// Must match `ebpf/src/bin/connect.rs`.
const KIND_START: u32 = 1;
const KIND_RESULT: u32 = 2;
const KIND_CLOSE: u32 = 3;
const TCP_CLOSE: u16 = 7;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
const SADDR_AT: usize = 40;
const DADDR_AT: usize = 56;
const COMM_AT: usize = 72;
const EXE_AT: usize = 88;
const EXE_LEN: usize = 64;
const GROUP_AT: usize = EXE_AT + EXE_LEN;
const GROUP_LEN: usize = 64;
const PARENT_AT: usize = GROUP_AT + GROUP_LEN;
const CONN_LEN: usize = PARENT_AT + GROUP_LEN;

/// Closed connections are remembered this long: some alerts come later
/// (a beacon is found after many connections).
const KEEP_CLOSED: SignedDuration = SignedDuration::from_secs(600);
/// And at most this many connections.
const MAX_CONNS: usize = 65_536;
/// An alert without ports names the latest process that connected between
/// the same two addresses this long before it.
const RECENT: SignedDuration = SignedDuration::from_secs(120);

/// What the kernel side reports.
#[derive(Debug, Clone, PartialEq)]
pub enum ConnEvent {
    /// A process is connecting. The local port is usually not chosen yet.
    Start {
        sk: u64,
        pid: u32,
        uid: u32,
        cgroup: u64,
        /// The last parts of the cgroup's path, such as
        /// `system.slice/nginx.service`.
        group: String,
        comm: String,
        exe: String,
        local: SocketAddr,
        remote: SocketAddr,
    },
    /// The other side answered, or the attempt failed: the local port.
    Result { sk: u64, local: SocketAddr, remote: SocketAddr, established: bool },
    /// A connection reported before has closed.
    Close { sk: u64 },
}

impl ConnEvent {
    pub fn parse(data: &[u8]) -> Option<ConnEvent> {
        if data.len() < CONN_LEN {
            return None;
        }
        let u16_at = |at: usize| u16::from_ne_bytes([data[at], data[at + 1]]);
        let u32_at = |at: usize| u32::from_ne_bytes(data[at..at + 4].try_into().unwrap());
        let u64_at = |at: usize| u64::from_ne_bytes(data[at..at + 8].try_into().unwrap());
        let sk = u64_at(16);
        let addr = |at: usize, port: u16| -> Option<SocketAddr> {
            let ip = match u16_at(12) {
                AF_INET => IpAddr::V4(Ipv4Addr::new(data[at], data[at + 1], data[at + 2], data[at + 3])),
                AF_INET6 => {
                    let v6 = Ipv6Addr::from(<[u8; 16]>::try_from(&data[at..at + 16]).ok()?);
                    v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4)
                }
                _ => return None,
            };
            Some(SocketAddr::new(ip, port))
        };
        // The local port in host order, the remote one in network order.
        let local = addr(SADDR_AT, u16_at(32));
        let remote = addr(DADDR_AT, u16::from_be(u16_at(34)));
        match u32_at(0) {
            KIND_START => Some(ConnEvent::Start {
                sk,
                pid: u32_at(4),
                uid: u32_at(8),
                cgroup: u64_at(24),
                group: {
                    let (leaf, parent) = (c_str(&data[GROUP_AT..PARENT_AT]), c_str(&data[PARENT_AT..CONN_LEN]));
                    if parent.is_empty() || leaf.is_empty() {
                        leaf
                    } else {
                        format!("{parent}/{leaf}")
                    }
                },
                comm: c_str(&data[COMM_AT..COMM_AT + 16]),
                exe: c_str(&data[EXE_AT..EXE_AT + EXE_LEN]),
                local: local?,
                remote: remote?,
            }),
            KIND_RESULT => {
                Some(ConnEvent::Result { sk, local: local?, remote: remote?, established: u16_at(14) != TCP_CLOSE })
            }
            KIND_CLOSE => Some(ConnEvent::Close { sk }),
            _ => None,
        }
    }
}

fn c_str(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

struct Conn {
    process: AlertProcess,
    /// Port 0 until the kernel has chosen it.
    local: SocketAddr,
    remote: SocketAddr,
    started: Timestamp,
    closed: Option<Timestamp>,
}

/// An alert's (local, remote) addresses and ports, one way round.
type Ends = ((IpAddr, Option<u16>), (IpAddr, Option<u16>));

/// Connections by the process that made them, and the lookup for alerts.
pub struct ConnTable {
    conns: HashMap<u64, Conn>,
    /// Open sockets, to their connection: the kernel reuses socket
    /// addresses.
    open: HashMap<u64, u64>,
    by_ports: HashMap<(SocketAddr, SocketAddr), u64>,
    next_id: u64,
    cgroups: Cgroups,
    users: Option<UserNames>,
    /// The user list is read again for an unknown user at most every 10 s.
    users_read: Option<Instant>,
    last_sweep: Timestamp,
}

impl ConnTable {
    pub fn new(cgroup_root: PathBuf) -> ConnTable {
        ConnTable {
            conns: HashMap::new(),
            open: HashMap::new(),
            by_ports: HashMap::new(),
            next_id: 0,
            cgroups: Cgroups::new(cgroup_root),
            users: UserNames::new().ok(),
            users_read: None,
            last_sweep: Timestamp::UNIX_EPOCH,
        }
    }

    pub fn len(&self) -> usize {
        self.conns.len()
    }

    pub fn is_empty(&self) -> bool {
        self.conns.is_empty()
    }

    pub fn apply(&mut self, ev: ConnEvent, now: Timestamp) {
        match ev {
            ConnEvent::Start { sk, pid, uid, cgroup, group, comm, exe, local, remote } => {
                let mut refreshed = self.users_read.is_some_and(|t| t.elapsed() < Duration::from_secs(10));
                let before = refreshed;
                let user = uid
                    .to_string()
                    .parse::<sysinfo::Uid>()
                    .ok()
                    .and_then(|uid| self.users.as_mut()?.name(&uid, &mut refreshed));
                if refreshed && !before {
                    self.users_read = Some(Instant::now());
                }
                let cgroup = self.cgroups.path(cgroup, &group);
                // The unit and container from the whole path where it is
                // known, else from the group's own name.
                let (unit, container) = unit_and_container(cgroup.as_deref().unwrap_or(&group));
                let process = AlertProcess {
                    pid,
                    name: comm,
                    exe: Some(exe).filter(|e| !e.is_empty()),
                    user,
                    unit,
                    container,
                    cgroup,
                    translated: false,
                };
                if let Some(old) = self.open.remove(&sk) {
                    self.close(old, now);
                }
                let id = self.next_id;
                self.next_id += 1;
                self.conns.insert(id, Conn { process, local, remote, started: now, closed: None });
                self.open.insert(sk, id);
                if local.port() != 0 {
                    self.by_ports.insert((local, remote), id);
                }
            }
            ConnEvent::Result { sk, local, remote, established } => {
                let Some(&id) = self.open.get(&sk) else { return };
                if let Some(c) = self.conns.get_mut(&id) {
                    c.local = local;
                    c.remote = remote;
                    self.by_ports.insert((local, remote), id);
                }
                if !established {
                    self.open.remove(&sk);
                    self.close(id, now);
                }
            }
            ConnEvent::Close { sk } => {
                if let Some(id) = self.open.remove(&sk) {
                    self.close(id, now);
                }
            }
        }
        if now.duration_since(self.last_sweep) >= SignedDuration::from_secs(10) || self.conns.len() > MAX_CONNS {
            self.sweep(now);
        }
    }

    fn close(&mut self, id: u64, now: Timestamp) {
        if let Some(c) = self.conns.get_mut(&id) {
            c.closed.get_or_insert(now);
        }
    }

    /// Forgets connections closed long ago, and the oldest beyond the limit.
    fn sweep(&mut self, now: Timestamp) {
        self.last_sweep = now;
        let cutoff = now - KEEP_CLOSED;
        self.conns.retain(|_, c| c.closed.is_none_or(|t| t >= cutoff));
        if self.conns.len() > MAX_CONNS {
            let mut ids: Vec<(Timestamp, u64)> = self.conns.iter().map(|(id, c)| (c.started, *id)).collect();
            ids.sort_unstable();
            for (_, id) in &ids[..ids.len() - MAX_CONNS] {
                self.conns.remove(id);
            }
        }
        let conns = &self.conns;
        self.by_ports.retain(|_, id| conns.contains_key(id));
        self.open.retain(|_, id| conns.contains_key(id));
    }

    /// The process on this host behind a network alert's connection, if
    /// this host made it.
    pub fn process_for(&self, alert: &Alert) -> Option<AlertProcess> {
        if alert.source != AlertSource::Network
            || alert.proto.as_deref().is_some_and(|p| !p.eq_ignore_ascii_case("tcp"))
        {
            return None;
        }
        let (src, dst) = (alert.src_ip?, alert.dst_ip?);
        let ends: [Ends; 2] =
            [((src, alert.src_port), (dst, alert.dst_port)), ((dst, alert.dst_port), (src, alert.src_port))];
        // Both ports: the connection itself.
        for ((lip, lport), (rip, rport)) in ends {
            if let (Some(lp), Some(rp)) = (lport, rport) {
                let key = (SocketAddr::new(lip, lp), SocketAddr::new(rip, rp));
                if let Some(c) = self.by_ports.get(&key).and_then(|id| self.conns.get(id)) {
                    return Some(c.process.clone());
                }
            }
        }
        // Otherwise the latest connection between the two addresses, to the
        // same remote port if there is one, open around the alert's time.
        // A connection whose local port is not known yet fits any.
        let ts = alert.timestamp;
        let around =
            |c: &Conn| c.started <= ts + SignedDuration::from_secs(2) && c.closed.is_none_or(|t| t >= ts - RECENT);
        let found = ends
            .iter()
            .flat_map(|&((lip, lport), (rip, rport))| {
                self.conns.iter().filter(move |(_, c)| {
                    c.local.ip() == lip
                        && c.remote.ip() == rip
                        && rport.is_none_or(|p| c.remote.port() == p)
                        && lport.is_none_or(|p| c.local.port() == 0 || c.local.port() == p)
                        && around(c)
                })
            })
            // The later of two started at once: ids grow.
            .max_by_key(|(id, c)| (c.started, **id))
            .map(|(_, c)| c.process.clone());
        found.or_else(|| self.redirected(&ends, around)).or_else(|| self.translated(alert, &ends))
    }

    /// A connection whose remote address was translated on its way, as one
    /// to a Kubernetes Service, seen going to the pod behind it: the same
    /// local address and port.
    fn redirected(&self, ends: &[Ends; 2], around: impl Fn(&Conn) -> bool + Copy) -> Option<AlertProcess> {
        let found = ends
            .iter()
            .filter_map(|&((lip, lport), _)| Some(SocketAddr::new(lip, lport.filter(|p| *p != 0)?)))
            .flat_map(|local| self.conns.iter().filter(move |(_, c)| c.local == local && around(c)))
            .max_by_key(|(id, c)| (c.started, **id));
        found.map(|(_, c)| AlertProcess { translated: true, ..c.process.clone() })
    }

    /// A connection whose local address was translated on its way out, as
    /// for a container on a bridge network: the same remote address and
    /// port around the alert's time, from one process only. Tried last: it
    /// is a guess.
    fn translated(&self, alert: &Alert, ends: &[Ends; 2]) -> Option<AlertProcess> {
        let ts = alert.timestamp;
        let mut found: Option<&Conn> = None;
        for &((lip, _), (rip, rport)) in ends {
            let Some(rport) = rport else { continue };
            let remote = SocketAddr::new(rip, rport);
            let fits = self.conns.values().filter(|c| {
                c.remote == remote
                    && c.local.ip() != lip
                    && c.started >= ts - RECENT
                    && c.started <= ts + SignedDuration::from_secs(2)
                    && c.closed.is_none_or(|t| t >= ts - SignedDuration::from_secs(5))
            });
            for c in fits {
                match found {
                    Some(f) if f.process.pid != c.process.pid => return None,
                    Some(f) if f.started >= c.started => {}
                    _ => found = Some(c),
                }
            }
        }
        found.map(|c| AlertProcess { translated: true, ..c.process.clone() })
    }
}

/// Control group paths by id: a cgroup's id is its directory's inode
/// number in the cgroup v2 file system.
struct Cgroups {
    root: PathBuf,
    paths: HashMap<u64, String>,
    /// The last two parts of the groups' paths, as the kernel names them.
    names: std::collections::HashSet<String>,
    last_scan: Option<Instant>,
}

impl Cgroups {
    fn new(root: PathBuf) -> Cgroups {
        Cgroups { root, paths: HashMap::new(), names: Default::default(), last_scan: None }
    }

    /// The path of control group `id`, whose own name is `name`. A group
    /// not seen before (a transient unit, a container just started) is
    /// looked for again at most every 5 s, unless its name is new too; it
    /// may be gone already.
    fn path(&mut self, id: u64, name: &str) -> Option<String> {
        if id == 0 {
            return None;
        }
        if !self.paths.contains_key(&id) {
            let new_name = !name.is_empty() && !self.names.contains(name);
            let due = self.last_scan.is_none_or(|t| t.elapsed() >= Duration::from_secs(5));
            let soon = self.last_scan.is_none_or(|t| t.elapsed() >= Duration::from_millis(100));
            if due || (new_name && soon) {
                self.scan();
            }
        }
        self.paths.get(&id).cloned()
    }

    fn scan(&mut self) {
        use std::os::unix::fs::MetadataExt;
        self.last_scan = Some(Instant::now());
        self.paths.clear();
        self.names.clear();
        let walk = walkdir::WalkDir::new(&self.root).max_depth(16).into_iter();
        for entry in walk.filter_entry(|e| e.file_type().is_dir()).flatten() {
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else { continue };
            let Ok(rel) = entry.path().strip_prefix(&self.root) else { continue };
            self.paths.insert(meta.ino(), format!("/{}", rel.to_string_lossy()));
            self.names.insert(last_two(rel));
        }
    }
}

/// `system.slice/nginx.service` for `/system.slice/nginx.service`.
fn last_two(path: &std::path::Path) -> String {
    let parts: Vec<_> = path.iter().map(|p| p.to_string_lossy()).collect();
    parts[parts.len().saturating_sub(2)..].join("/")
}

/// The systemd unit and the container a control group belongs to, such as
/// `/system.slice/nginx.service` or
/// `/system.slice/docker-<64 hex digits>.scope`.
fn unit_and_container(path: &str) -> (Option<String>, Option<String>) {
    let hex = |s: &str| s.bytes().all(|b| b.is_ascii_hexdigit());
    let is_id = |s: &str| s.len() == 64 && hex(s);
    let parts = || path.split('/').filter(|p| !p.is_empty());
    // docker-, cri-containerd-, crio-, libpod-<id>.scope; or a directory
    // named by the id (the cgroupfs driver).
    let container = parts().find_map(|part| {
        let id = part.strip_suffix(".scope").and_then(|s| s.rsplit_once('-')).map(|(_, id)| id);
        // The kernel's name for a group, cut short (`cri-containerd-` and
        // 48 digits): its start is the short id.
        let cut = (part.len() == GROUP_LEN - 1).then(|| part.rsplit_once('-')).flatten().map(|(_, id)| id);
        let cut = cut.filter(|id| id.len() >= 12 && hex(id));
        id.filter(|id| is_id(id)).or(cut).or(Some(part).filter(|p| is_id(p))).map(|id| id[..12].to_string())
    });
    // Inside a container, units are the container's own.
    let unit = container
        .is_none()
        .then(|| parts().rev().find(|p| p.ends_with(".service") || p.ends_with(".scope")).map(str::to_string))
        .flatten();
    (unit, container)
}

#[cfg(target_os = "linux")]
pub use monitor::ConnTracker;

/// Adds the process to a network alert, where it is known.
pub type Enricher = Box<dyn FnMut(&mut Alert) + Send>;

/// Names processes in network alerts, as `[sensor] processes` asks.
pub struct Tracking {
    #[cfg(target_os = "linux")]
    tracker: Option<ConnTracker>,
}

impl Tracking {
    pub fn start(mode: ids_core::config::Toggle) -> anyhow::Result<Tracking> {
        use ids_core::config::Toggle;
        #[cfg(target_os = "linux")]
        {
            if mode == Toggle::Off {
                return Ok(Tracking { tracker: None });
            }
            match ConnTracker::start() {
                Ok(t) => {
                    tracing::info!("naming the processes behind connections (eBPF)");
                    Ok(Tracking { tracker: Some(t) })
                }
                Err(e) if mode == Toggle::On => {
                    Err(e.context("eBPF connection monitor (sensor.processes = \"auto\" goes without)"))
                }
                Err(e) => {
                    tracing::warn!("network alerts will not name processes: {e:#}");
                    Ok(Tracking { tracker: None })
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            if mode == Toggle::On {
                anyhow::bail!("sensor.processes = true: naming processes needs eBPF, only available on Linux");
            }
            Ok(Tracking {})
        }
    }

    pub fn enricher(&self) -> Option<Enricher> {
        #[cfg(target_os = "linux")]
        if let Some(t) = &self.tracker {
            return Some(Box::new(t.enricher()));
        }
        None
    }
}

#[cfg(target_os = "linux")]
mod monitor {
    use super::*;
    use crate::ebpf::{Attached, Field};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;

    static OBJECT: &[u8] = aya::include_bytes_aligned!(concat!(env!("CARGO_MANIFEST_DIR"), "/bpf/connect.o"));

    const FIELDS: [Field; 17] = [
        ("SK_FAMILY", "sock", "__sk_common.skc_family", 2),
        ("SK_PROTOCOL", "sock", "sk_protocol", 2),
        ("SK_NUM", "sock", "__sk_common.skc_num", 2),
        ("SK_DPORT", "sock", "__sk_common.skc_dport", 2),
        ("SK_RCV_SADDR", "sock", "__sk_common.skc_rcv_saddr", 4),
        ("SK_DADDR", "sock", "__sk_common.skc_daddr", 4),
        ("SK_V6_RCV_SADDR", "sock", "__sk_common.skc_v6_rcv_saddr", 16),
        ("SK_V6_DADDR", "sock", "__sk_common.skc_v6_daddr", 16),
        ("TASK_MM", "task_struct", "mm", 8),
        ("MM_EXE_FILE", "mm_struct", "exe_file", 8),
        ("FILE_DENTRY", "file", "f_path.dentry", 8),
        ("DENTRY_NAME", "dentry", "d_name.name", 8),
        ("TASK_CGROUPS", "task_struct", "cgroups", 8),
        ("CSS_SET_DFL_CGRP", "css_set", "dfl_cgrp", 8),
        ("CGROUP_KN", "cgroup", "kn", 8),
        ("KERNFS_NODE_NAME", "kernfs_node", "name", 8),
        ("KERNFS_NODE_PARENT", "kernfs_node", "parent|__parent", 8),
    ];

    /// Keeps a [`ConnTable`] up to date from the kernel, on its own thread.
    pub struct ConnTracker {
        table: Arc<Mutex<ConnTable>>,
        stop: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl ConnTracker {
        /// Loads and attaches the program. Fails where the kernel is too
        /// old, has no BTF, or the process may not use eBPF.
        pub fn start() -> anyhow::Result<ConnTracker> {
            let mut bpf =
                Attached::load(OBJECT, &FIELDS, "ids_connect", "inet_sock_set_state", "CONN_EVENTS", "connections")?;
            let table = Arc::new(Mutex::new(ConnTable::new(PathBuf::from("/sys/fs/cgroup"))));
            let stop = Arc::new(AtomicBool::new(false));
            let (t, s) = (table.clone(), stop.clone());
            let handle = std::thread::Builder::new().name("ids-conns".into()).spawn(move || {
                while !s.load(Ordering::Relaxed) {
                    bpf.wait(Duration::from_millis(500));
                    let mut events = Vec::new();
                    while let Some(item) = bpf.events.next() {
                        events.extend(ConnEvent::parse(&item));
                    }
                    let now = Timestamp::now();
                    let mut table = t.lock().unwrap_or_else(|e| e.into_inner());
                    for ev in events {
                        tracing::trace!("connection: {ev:?}");
                        table.apply(ev, now);
                    }
                }
            })?;
            Ok(ConnTracker { table, stop, handle: Some(handle) })
        }

        /// Adds the process to a network alert, where it is known.
        pub fn enricher(&self) -> impl FnMut(&mut Alert) + Send + 'static {
            let table = self.table.clone();
            move |alert: &mut Alert| {
                if alert.process.is_none() {
                    alert.process = table.lock().unwrap_or_else(|e| e.into_inner()).process_for(alert);
                }
            }
        }
    }

    impl Drop for ConnTracker {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ids_core::{DetectionKind, Severity};

    fn raw(kind: u32, sk: u64, family: u16, state: u16, local: (&[u8], u16), remote: (&[u8], u16)) -> Vec<u8> {
        let mut d = vec![0u8; CONN_LEN];
        d[0..4].copy_from_slice(&kind.to_ne_bytes());
        d[4..8].copy_from_slice(&4242u32.to_ne_bytes());
        d[8..12].copy_from_slice(&1000u32.to_ne_bytes());
        d[12..14].copy_from_slice(&family.to_ne_bytes());
        d[14..16].copy_from_slice(&state.to_ne_bytes());
        d[16..24].copy_from_slice(&sk.to_ne_bytes());
        d[24..32].copy_from_slice(&77u64.to_ne_bytes());
        d[32..34].copy_from_slice(&local.1.to_ne_bytes());
        d[34..36].copy_from_slice(&remote.1.to_be().to_ne_bytes());
        d[SADDR_AT..SADDR_AT + local.0.len()].copy_from_slice(local.0);
        d[DADDR_AT..DADDR_AT + remote.0.len()].copy_from_slice(remote.0);
        d[COMM_AT..COMM_AT + 4].copy_from_slice(b"curl");
        d[EXE_AT..EXE_AT + 4].copy_from_slice(b"curl");
        d[GROUP_AT..GROUP_AT + 9].copy_from_slice(b"x.service");
        d[PARENT_AT..PARENT_AT + 12].copy_from_slice(b"system.slice");
        d
    }

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_the_kernel_events() {
        let start = raw(KIND_START, 9, AF_INET, 2, (&[10, 0, 0, 5], 0), (&[93, 184, 216, 34], 443));
        assert_eq!(
            ConnEvent::parse(&start),
            Some(ConnEvent::Start {
                sk: 9,
                pid: 4242,
                uid: 1000,
                cgroup: 77,
                group: "system.slice/x.service".into(),
                comm: "curl".into(),
                exe: "curl".into(),
                local: sa("10.0.0.5:0"),
                remote: sa("93.184.216.34:443"),
            })
        );
        let mapped = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 5];
        let v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let result = raw(KIND_RESULT, 9, AF_INET6, 1, (&mapped, 51000), (&v6, 443));
        assert_eq!(
            ConnEvent::parse(&result),
            Some(ConnEvent::Result {
                sk: 9,
                local: sa("10.0.0.5:51000"),
                remote: sa("[2001:db8::1]:443"),
                established: true
            })
        );
        let failed = raw(KIND_RESULT, 9, AF_INET, TCP_CLOSE, (&[10, 0, 0, 5], 51000), (&[1, 2, 3, 4], 22));
        assert!(matches!(ConnEvent::parse(&failed), Some(ConnEvent::Result { established: false, .. })));
        assert_eq!(
            ConnEvent::parse(&raw(KIND_CLOSE, 9, AF_INET, TCP_CLOSE, (&[], 0), (&[], 0))),
            Some(ConnEvent::Close { sk: 9 })
        );
        assert_eq!(ConnEvent::parse(&start[..CONN_LEN - 1]), None);
        assert_eq!(ConnEvent::parse(&raw(9, 9, AF_INET, 2, (&[], 0), (&[], 0))), None, "unknown kind");
        assert_eq!(ConnEvent::parse(&raw(KIND_START, 9, 1, 2, (&[], 0), (&[], 0))), None, "unknown family");
    }

    fn start(sk: u64, pid: u32, local: &str, remote: &str) -> ConnEvent {
        ConnEvent::Start {
            sk,
            pid,
            uid: u32::MAX - 7,
            cgroup: 1,
            group: "probe.service".into(),
            comm: format!("p{pid}"),
            exe: format!("exe{pid}"),
            local: sa(local),
            remote: sa(remote),
        }
    }

    fn alert(src: &str, dst: &str, ts: Timestamp) -> Alert {
        let (s, d) = (sa(src), sa(dst));
        let port = |p: u16| Some(p).filter(|p| *p != 0);
        let mut a = Alert::new(AlertSource::Network, DetectionKind::Signature, Severity::High, "T", "t")
            .src(s.ip(), port(s.port()))
            .dst(d.ip(), port(d.port()))
            .proto("tcp");
        a.timestamp = ts;
        a
    }

    fn table() -> ConnTable {
        ConnTable::new(PathBuf::from("/nonexistent"))
    }

    #[test]
    fn names_the_process_behind_a_connection() {
        let t0: Timestamp = "2026-12-28T10:00:00Z".parse().unwrap();
        let mut t = table();
        t.apply(start(1, 100, "10.0.0.5:0", "93.184.216.34:443"), t0);
        // Before the local port is known: the remote end and the time do.
        let a = alert("10.0.0.5:51000", "93.184.216.34:443", t0);
        let p = t.process_for(&a).unwrap();
        assert_eq!((p.pid, p.name.as_str(), p.exe.as_deref()), (100, "p100", Some("exe100")));
        // A group gone before it could be found: the unit from its name.
        assert_eq!((p.unit.as_deref(), p.cgroup), (Some("probe.service"), None));
        // Another process to the same place: each is named by its port.
        t.apply(start(2, 200, "10.0.0.5:0", "93.184.216.34:443"), t0);
        t.apply(
            ConnEvent::Result {
                sk: 1,
                local: sa("10.0.0.5:51000"),
                remote: sa("93.184.216.34:443"),
                established: true,
            },
            t0,
        );
        t.apply(
            ConnEvent::Result {
                sk: 2,
                local: sa("10.0.0.5:52000"),
                remote: sa("93.184.216.34:443"),
                established: true,
            },
            t0,
        );
        assert_eq!(t.process_for(&a).map(|p| p.pid), Some(100));
        assert_eq!(t.process_for(&alert("10.0.0.5:52000", "93.184.216.34:443", t0)).map(|p| p.pid), Some(200));
        // A reply, from the other side.
        assert_eq!(t.process_for(&alert("93.184.216.34:443", "10.0.0.5:52000", t0)).map(|p| p.pid), Some(200));
        // No ports (a scan): the latest between the two addresses.
        assert_eq!(t.process_for(&alert("10.0.0.5:0", "93.184.216.34:0", t0)).map(|p| p.pid), Some(200));
        // Not this host's, not TCP, not a network alert.
        assert_eq!(t.process_for(&alert("10.0.0.9:51000", "93.184.216.34:443", t0)), None);
        let mut udp = a.clone();
        udp.proto = Some("udp".into());
        assert_eq!(t.process_for(&udp), None);
        let mut host = a.clone();
        host.source = AlertSource::Host;
        assert_eq!(t.process_for(&host), None);
    }

    #[test]
    fn names_the_process_behind_a_connection_to_a_service() {
        let t0: Timestamp = "2026-12-28T10:00:00Z".parse().unwrap();
        let mut t = table();
        // A pod's connection to a Service's address, seen going to the pod
        // behind it; and another process's connection to that pod, which
        // must not be taken for it.
        t.apply(start(1, 100, "10.244.0.7:35546", "10.96.12.34:8080"), t0);
        t.apply(start(2, 200, "172.18.0.2:41000", "10.244.0.6:8080"), t0);
        let a = alert("10.244.0.7:35546", "10.244.0.6:8080", t0);
        let p = t.process_for(&a).unwrap();
        assert_eq!((p.pid, p.translated), (100, true));
        // And the reply.
        let reply = alert("10.244.0.6:8080", "10.244.0.7:35546", t0);
        assert_eq!(t.process_for(&reply).map(|p| p.pid), Some(100));
    }

    #[test]
    fn names_the_process_behind_a_translated_connection() {
        let t0: Timestamp = "2026-12-28T10:00:00Z".parse().unwrap();
        let mut t = table();
        // A container on a bridge, seen by the sensor after translation.
        t.apply(start(1, 100, "10.88.0.2:0", "192.168.64.1:8080"), t0);
        let a = alert("192.168.64.4:33416", "192.168.64.1:8080", t0);
        let p = t.process_for(&a).unwrap();
        assert_eq!((p.pid, p.translated), (100, true));
        // Not without the remote port, nor once it is long past.
        assert_eq!(t.process_for(&alert("192.168.64.4:0", "192.168.64.1:0", t0)), None);
        assert_eq!(t.process_for(&alert("192.168.64.4:33416", "192.168.64.1:8080", t0 + RECENT * 2)), None);
        // The same process again: still it. Another one too: neither.
        t.apply(start(2, 100, "10.88.0.2:0", "192.168.64.1:8080"), t0);
        assert_eq!(t.process_for(&a).map(|p| p.pid), Some(100));
        t.apply(start(3, 200, "10.88.0.3:0", "192.168.64.1:8080"), t0);
        assert_eq!(t.process_for(&a), None);
    }

    #[test]
    fn remembers_closed_connections_for_a_while() {
        let t0: Timestamp = "2026-12-28T10:00:00Z".parse().unwrap();
        let mut t = table();
        t.apply(start(1, 100, "10.0.0.5:0", "1.2.3.4:22"), t0);
        t.apply(
            ConnEvent::Result { sk: 1, local: sa("10.0.0.5:40000"), remote: sa("1.2.3.4:22"), established: false },
            t0,
        );
        // The kernel reuses the socket for another process.
        t.apply(start(1, 300, "10.0.0.5:0", "5.6.7.8:80"), t0);
        t.apply(ConnEvent::Close { sk: 1 }, t0 + SignedDuration::from_secs(1));
        let a = alert("10.0.0.5:40000", "1.2.3.4:22", t0 + SignedDuration::from_secs(60));
        assert_eq!(t.process_for(&a).map(|p| p.pid), Some(100));
        assert_eq!(t.process_for(&alert("10.0.0.5:0", "5.6.7.8:80", t0)).map(|p| p.pid), Some(300));
        // Ten minutes after closing, forgotten.
        let later = t0 + SignedDuration::from_secs(700);
        t.apply(ConnEvent::Close { sk: 99 }, later);
        assert!(t.is_empty());
        assert_eq!(t.process_for(&a), None);
    }

    #[test]
    fn keeps_a_bounded_number() {
        let t0: Timestamp = "2026-12-28T10:00:00Z".parse().unwrap();
        let mut t = table();
        for i in 0..(MAX_CONNS as u64 + 10) {
            t.apply(start(i, 1, "10.0.0.5:0", "1.2.3.4:80"), t0 + SignedDuration::from_millis(i as i64));
        }
        assert!(t.len() <= MAX_CONNS);
        assert!(t.open.len() <= MAX_CONNS && t.by_ports.len() <= MAX_CONNS);
    }

    #[test]
    fn reads_units_and_containers_from_cgroups() {
        let id = "3f2a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8";
        let cases = [
            ("/system.slice/nginx.service", Some("nginx.service"), None),
            ("/user.slice/user-1000.slice/session-3.scope", Some("session-3.scope"), None),
            (&format!("/system.slice/docker-{id}.scope") as &str, None, Some("3f2a1b2c3d4e")),
            (&format!("/kubepods.slice/kubepods-pod1.slice/cri-containerd-{id}.scope"), None, Some("3f2a1b2c3d4e")),
            (&format!("/docker/{id}"), None, Some("3f2a1b2c3d4e")),
            (&format!("/system.slice/docker-{id}.scope/init.scope"), None, Some("3f2a1b2c3d4e")),
            ("/", None, None),
            // As the kernel names a group the scan has not found: cut to
            // 63 bytes.
            (&format!("libpod-{id}.scope/container"), None, Some("3f2a1b2c3d4e")),
            (&format!("libpod-{id}.scope")[..63], None, Some("3f2a1b2c3d4e")),
            (
                &format!("kubelet-kubepods-besteffort-pod1.slice/{}", &format!("cri-containerd-{id}.scope")[..63]),
                None,
                Some("3f2a1b2c3d4e"),
            ),
            // Not cut: a name that happens to end in digits.
            ("system.slice/user-1000abcdef12.scope", Some("user-1000abcdef12.scope"), None),
            ("system.slice/nginx.service", Some("nginx.service"), None),
        ];
        for (path, unit, container) in cases {
            let (u, c) = unit_and_container(path);
            assert_eq!((u.as_deref(), c.as_deref()), (unit, container), "{path}");
        }
    }

    /// Loads the program into the running kernel: run as root with
    /// `cargo test -p ids-host -- --ignored ebpf` (as CI's eBPF job does).
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root and eBPF"]
    fn ebpf_names_the_process_behind_a_connection() {
        let tracker = ConnTracker::start().expect("starting the eBPF connection monitor");
        let mut enrich = tracker.enricher();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (local, remote) = (stream.local_addr().unwrap(), stream.peer_addr().unwrap());
        let mut a = alert(&local.to_string(), &remote.to_string(), Timestamp::now());
        let deadline = Instant::now() + Duration::from_secs(5);
        while a.process.is_none() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
            enrich(&mut a);
        }
        let p = a.process.expect("the connection was not reported");
        assert_eq!(p.pid, std::process::id());
        assert!(p.exe.as_deref().is_some_and(|e| e.starts_with("ids_host")), "exe {:?}", p.exe);
        assert_eq!(p.user.as_deref(), Some("root"));
        assert!(p.cgroup.is_some(), "cgroup");
        assert!(!p.translated);
    }

    #[test]
    fn finds_cgroups_by_inode() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("system.slice/nginx.service")).unwrap();
        let ino = std::fs::metadata(dir.path().join("system.slice/nginx.service")).unwrap().ino();
        let mut c = Cgroups::new(dir.path().to_path_buf());
        assert_eq!(c.path(ino, "system.slice/nginx.service").as_deref(), Some("/system.slice/nginx.service"));
        assert_eq!(c.path(std::fs::metadata(dir.path()).unwrap().ino(), "").as_deref(), Some("/"));
        assert_eq!(c.path(1, "system.slice/nginx.service"), None);
        // A new group, just after a scan: looked for at once, by its name.
        std::thread::sleep(Duration::from_millis(150));
        std::fs::create_dir_all(dir.path().join("system.slice/run-u7.service")).unwrap();
        let ino = std::fs::metadata(dir.path().join("system.slice/run-u7.service")).unwrap().ino();
        assert_eq!(c.path(ino, "system.slice/run-u7.service").as_deref(), Some("/system.slice/run-u7.service"));
        assert_eq!(last_two(std::path::Path::new("a/b/c")), "b/c");
        assert_eq!(last_two(std::path::Path::new("a")), "a");
    }
}
