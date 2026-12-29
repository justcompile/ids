//! Every program started, as it starts, from the kernel through eBPF
//! (Linux 5.8 and later with BTF, as root). Unlike polling, it sees programs
//! that run for an instant, with their arguments.
//!
//! The kernel side is `ebpf/` in the repository, built into `bpf/process.o`
//! by `make ebpf`; see the comments there.

use crate::btf::Btf;
use crate::cgroups::{Cgroups, Placement};
use crate::process::UserNames;
use anyhow::Context;
use aya::maps::{MapData, PerCpuArray, RingBuf};
use aya::programs::RawTracePoint;
use aya::{Ebpf, EbpfLoader};
use ids_core::HostEvent;
use jiff::Timestamp;
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

static OBJECT: &[u8] = aya::include_bytes_aligned!(concat!(env!("CARGO_MANIFEST_DIR"), "/bpf/process.o"));

// Must match `ebpf/src/main.rs`.
const KIND_EXEC: u32 = 1;
const FLAG_TRUNCATED: u32 = 1;
const ERR_AT: usize = 24;
const COMM_AT: usize = 32;
const FILENAME_AT: usize = 48;
const FILENAME_LEN: usize = 256;
const ARGS_AT: usize = FILENAME_AT + FILENAME_LEN;
const ARGS_LEN: usize = 4096;
const CGROUP_AT: usize = ARGS_AT + ARGS_LEN;
const EXEC_LEN: usize = CGROUP_AT + 8;

/// A field a program reads: the global it reads the offset from, the
/// structure, the field (a path, as in [`Btf::member`], or several
/// separated by `|` where kernels named it differently) and its size.
pub(crate) type Field = (&'static str, &'static str, &'static str, usize);

const KERNEL_FIELDS: [Field; 6] = [
    ("BPRM_FILENAME", "linux_binprm", "filename", 8),
    ("TASK_MM", "task_struct", "mm", 8),
    ("TASK_REAL_PARENT", "task_struct", "real_parent", 8),
    ("TASK_TGID", "task_struct", "tgid", 4),
    ("MM_ARG_START", "mm_struct", "arg_start", 8),
    ("MM_ARG_END", "mm_struct", "arg_end", 8),
];

/// An eBPF program attached to a raw tracepoint, with the ring buffer it
/// reports through and its count of events lost when that was full.
pub(crate) struct Attached {
    /// Owns the program: dropping it detaches it.
    _bpf: Ebpf,
    pub(crate) events: RingBuf<MapData>,
    drops: PerCpuArray<MapData, u64>,
    reported_drops: u64,
    last_drop_check: Instant,
    /// What is lost, for the warning: "program starts", "connections".
    what: &'static str,
}

impl Attached {
    /// Loads `object` with the offsets of `fields` in this kernel, and
    /// attaches `program` to `tracepoint`. The ring buffer is `ring`; lost
    /// events are counted in `DROPS`.
    pub(crate) fn load(
        object: &[u8],
        fields: &[Field],
        program: &str,
        tracepoint: &str,
        ring: &str,
        what: &'static str,
    ) -> anyhow::Result<Attached> {
        let raw = std::fs::read("/sys/kernel/btf/vmlinux").context("reading the kernel's BTF")?;
        let btf = Btf::parse(&raw).context("the kernel's BTF")?;
        let mut offsets: Vec<(&str, u32)> = Vec::new();
        for (global, strukt, member, size) in fields {
            let mut names = member.split('|');
            let first = btf.member(strukt, names.next().unwrap_or_default());
            let found = names.fold(first, |found, name| found.or_else(|e| btf.member(strukt, name).map_err(|_| e)));
            match found? {
                (offset, found) if found == *size => offsets.push((global, offset)),
                (_, found) => anyhow::bail!("{strukt}.{member} is {found} bytes, not {size}"),
            }
        }
        let mut loader = EbpfLoader::new();
        for (global, offset) in &offsets {
            loader.override_global(global, offset, true);
        }
        let mut bpf = loader.load(object).context("loading the eBPF object")?;
        let prog: &mut RawTracePoint =
            bpf.program_mut(program).with_context(|| format!("no program {program}"))?.try_into()?;
        prog.load().with_context(|| format!("loading {program}"))?;
        prog.attach(tracepoint).with_context(|| format!("attaching to {tracepoint}"))?;
        let events = RingBuf::try_from(bpf.take_map(ring).with_context(|| format!("no map {ring}"))?)?;
        let drops = PerCpuArray::try_from(bpf.take_map("DROPS").context("no map DROPS")?)?;
        Ok(Attached { _bpf: bpf, events, drops, reported_drops: 0, last_drop_check: Instant::now(), what })
    }

    /// Waits up to `timeout` for events, and warns every 10 s if some were
    /// lost.
    pub(crate) fn wait(&mut self, timeout: Duration) {
        let mut fds = libc::pollfd { fd: self.events.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid pollfd; the ring buffer outlives the call.
        unsafe { libc::poll(&mut fds, 1, timeout.as_millis() as libc::c_int) };
        if self.last_drop_check.elapsed() >= Duration::from_secs(10) {
            self.last_drop_check = Instant::now();
            let Ok(per_cpu) = self.drops.get(&0, 0) else { return };
            let total: u64 = per_cpu.iter().sum();
            if total > self.reported_drops {
                tracing::warn!(
                    "eBPF: {} {} lost because ids read them too slowly",
                    total - self.reported_drops,
                    self.what
                );
                self.reported_drops = total;
            }
        }
    }
}

pub struct ExecMonitor {
    bpf: Attached,
    users: UserNames,
    cgroups: Cgroups,
}

impl ExecMonitor {
    /// Loads and attaches the program. Fails where the kernel is too old,
    /// has no BTF, or the process may not use eBPF.
    pub fn start() -> anyhow::Result<ExecMonitor> {
        let bpf = Attached::load(OBJECT, &KERNEL_FIELDS, "ids_exec", "sched_process_exec", "EVENTS", "program starts")?;
        Ok(ExecMonitor { bpf, users: UserNames::new()?, cgroups: Cgroups::new("/sys/fs/cgroup".into()) })
    }

    /// Waits up to `timeout` for programs to start, and returns them.
    pub fn poll(&mut self, timeout: Duration) -> Vec<HostEvent> {
        self.bpf.wait(timeout);
        let mut out = Vec::new();
        let mut refreshed_users = false;
        let ExecMonitor { bpf, users, cgroups } = self;
        while let Some(item) = bpf.events.next() {
            let Some(exec) = Exec::parse(&item) else { continue };
            tracing::trace!("exec: {exec:?}");
            if exec.err != 0 {
                tracing::debug!("eBPF: pid {} reported in part (error {})", exec.pid, exec.err);
            }
            let uid = exec.uid.to_string().parse::<sysinfo::Uid>().ok();
            let user = uid.and_then(|uid| users.name(&uid, &mut refreshed_users));
            // By id in /sys/fs/cgroup. Not from /proc/PID: in a nested PID
            // namespace (a kind node), the kernel's PIDs are not those.
            let place = Placement::of(cgroups.path(exec.cgroup), "");
            out.push(exec.into_event(user, place));
        }
        out
    }
}

/// A program that started, as the kernel side reported it.
#[derive(Debug, PartialEq)]
struct Exec {
    pid: u32,
    ppid: u32,
    uid: u32,
    comm: String,
    filename: String,
    args: Vec<String>,
    truncated: bool,
    /// The kernel side could not read everything (an errno, negated).
    err: i32,
    cgroup: u64,
}

impl Exec {
    fn parse(data: &[u8]) -> Option<Exec> {
        if data.len() < EXEC_LEN || u32_at(data, 0)? != KIND_EXEC {
            return None;
        }
        let args_len = (u32_at(data, 16)? as usize).min(ARGS_LEN);
        let args = &data[ARGS_AT..ARGS_AT + args_len];
        Some(Exec {
            pid: u32_at(data, 4)?,
            ppid: u32_at(data, 8)?,
            uid: u32_at(data, 12)?,
            comm: c_str(&data[COMM_AT..COMM_AT + 16]),
            filename: c_str(&data[FILENAME_AT..FILENAME_AT + FILENAME_LEN]),
            args: args
                .strip_suffix(&[0])
                .unwrap_or(args)
                .split(|b| *b == 0)
                .filter(|_| !args.is_empty())
                .map(|a| String::from_utf8_lossy(a).into_owned())
                .collect(),
            truncated: u32_at(data, 20)? & FLAG_TRUNCATED != 0,
            err: u32_at(data, ERR_AT)? as i32,
            cgroup: u64::from_ne_bytes(data.get(CGROUP_AT..CGROUP_AT + 8)?.try_into().ok()?),
        })
    }

    fn into_event(self, user: Option<String>, place: Placement) -> HostEvent {
        let mut args = self.args;
        if self.truncated {
            args.push("...".into());
        }
        let pid = self.pid;
        // /proc/PID is this process only where ids shares the kernel's PID
        // namespace, as on a host or in a pod with hostPID on a real node; in
        // a kind node it is another one, or none.
        let proc = same_process(pid, &self.comm);
        HostEvent::ProcessStart {
            ts: Timestamp::now(),
            pid,
            ppid: Some(self.ppid).filter(|p| *p != 0).or_else(|| proc.then(|| proc_ppid(pid)).flatten()),
            name: if self.comm.is_empty() { base_name(&self.filename).to_string() } else { self.comm },
            // The kernel's path is relative for `./x`, and `/dev/fd/N` for
            // `fexecve` (as sudo does): /proc has the file, while the
            // program runs.
            exe: proc
                .then(|| std::fs::read_link(format!("/proc/{pid}/exe")).ok())
                .flatten()
                .map(|p| p.to_string_lossy().into_owned())
                .or(Some(self.filename).filter(|f| !f.is_empty())),
            cmdline: args.join(" "),
            user,
            cgroup: place.cgroup,
            unit: place.unit,
            container: place.container,
            pod_uid: place.pod_uid,
        }
    }
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

fn c_str(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn base_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Whether `/proc/PID` is the process the kernel reported, by its name.
fn same_process(pid: u32, comm: &str) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/comm")).is_ok_and(|c| c.trim_end_matches('\n') == comm)
}

/// The parent from `/proc`, if the kernel side could not read it.
fn proc_ppid(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // `pid (name) state ppid ...`; the name may contain spaces and ')'.
    stat.rsplit_once(')')?.1.split_whitespace().nth(1)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exec(pid: u32, ppid: u32, comm: &str, filename: &str, args: &[u8], flags: u32) -> Vec<u8> {
        let mut d = vec![0u8; EXEC_LEN];
        for (at, v) in [(0, KIND_EXEC), (4, pid), (8, ppid), (12, 1000), (16, args.len() as u32), (20, flags)] {
            d[at..at + 4].copy_from_slice(&v.to_ne_bytes());
        }
        d[COMM_AT..COMM_AT + comm.len()].copy_from_slice(comm.as_bytes());
        d[FILENAME_AT..FILENAME_AT + filename.len()].copy_from_slice(filename.as_bytes());
        d[ARGS_AT..ARGS_AT + args.len()].copy_from_slice(args);
        d
    }

    #[test]
    fn parses_programs_with_their_arguments() {
        let e = Exec::parse(&exec(42, 7, "curl", "/usr/bin/curl", b"curl\0-s\0http://x/a b\0", 0)).unwrap();
        assert_eq!(
            (e.pid, e.ppid, e.uid, e.comm.as_str(), e.filename.as_str()),
            (42, 7, 1000, "curl", "/usr/bin/curl")
        );
        assert_eq!(e.args, ["curl", "-s", "http://x/a b"]);
        let HostEvent::ProcessStart { cmdline, name, .. } = e.into_event(None, Placement::default()) else { panic!() };
        assert_eq!((cmdline.as_str(), name.as_str()), ("curl -s http://x/a b", "curl"));

        // Cut off at 4 KB, perhaps inside an argument.
        let e = Exec::parse(&exec(42, 7, "x", "/x", b"x\0aaaa", FLAG_TRUNCATED)).unwrap();
        assert_eq!(e.args, ["x", "aaaa"]);
        let HostEvent::ProcessStart { cmdline, .. } = e.into_event(None, Placement::default()) else { panic!() };
        assert_eq!(cmdline, "x aaaa ...");

        // No arguments; no name, so the file's.
        let e = Exec::parse(&exec(42, 7, "", "/opt/tool", b"", 0)).unwrap();
        assert!(e.args.is_empty());
        let HostEvent::ProcessStart { cmdline, name, .. } = e.into_event(None, Placement::default()) else { panic!() };
        assert_eq!((cmdline.as_str(), name.as_str()), ("", "tool"));
    }

    #[test]
    fn distrusts_lengths_and_sizes() {
        let mut d = exec(1, 0, "x", "x", b"x\0", 0);
        d[16..20].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert_eq!(Exec::parse(&d).unwrap().args[0], "x");
        assert_eq!(Exec::parse(&d[..EXEC_LEN - 1]), None);
        d[0] = 9;
        assert_eq!(Exec::parse(&d), None, "unknown kind");
    }

    /// Loads the committed object into this kernel. Needs root, so it only
    /// runs when asked: `cargo test -p ids-host -- --ignored` as root (CI's
    /// eBPF job does).
    #[test]
    #[ignore = "needs root and eBPF"]
    fn sees_programs_that_exit_at_once() {
        let mut m = ExecMonitor::start().expect("starting the eBPF monitor");
        let marker = format!("ids-ebpf-test-{}", std::process::id());
        let mut child = std::process::Command::new("/bin/sh").args(["-c", "exit 0", &marker]).spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            for ev in m.poll(Duration::from_millis(200)) {
                let HostEvent::ProcessStart { pid: p, ppid, cmdline, exe, user, cgroup, .. } = ev else { continue };
                if p == pid {
                    // The test's own group, found by the id the kernel sent.
                    let own = Placement::of_proc(std::process::id()).and_then(|p| p.cgroup);
                    assert!(own.is_some());
                    assert_eq!(cgroup, own, "cgroup");
                    assert_eq!(cmdline, format!("/bin/sh -c exit 0 {marker}"));
                    assert_eq!(ppid, Some(std::process::id()));
                    assert!(exe.is_some_and(|e| e.ends_with("sh")), "exe");
                    assert_eq!(user.as_deref(), Some("root"));
                    return;
                }
            }
        }
        panic!("pid {pid} was not reported");
    }

    #[test]
    fn reads_the_parent_from_proc() {
        assert_eq!(proc_ppid(std::process::id()), Some(std::os::unix::process::parent_id()));
        assert_eq!(base_name("/usr/bin/env"), "env");
        assert_eq!(c_str(b"ls\0\0junk"), "ls");
    }
}
