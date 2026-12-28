//! The kernel side of ids's connection monitor: which process opened each
//! outgoing TCP connection, so network alerts can name it.
//!
//! It runs on the `inet_sock_set_state` raw tracepoint, which TCP calls on
//! every change of state:
//!
//! - To `SYN_SENT`, inside `connect()`: the process is the current one. Its
//!   id, user, cgroup (its id and name), name and executable are reported
//!   with the address it connects to. The local port is not chosen yet.
//! - From `SYN_SENT`, when the other side answers (`ESTABLISHED`) or the
//!   attempt fails (`CLOSE`): the local port, now known.
//! - To `CLOSE`, for a connection reported before: so ids can forget it.
//!
//! The last two usually run while the kernel handles a packet, for no
//! process in particular, so they carry the socket and its addresses only.
//! Field offsets come from the kernel's BTF, set by ids when loading, as
//! for the process monitor.
#![no_std]
#![no_main]

use aya_ebpf::{
    cty::c_void,
    helpers::{bpf_get_current_cgroup_id, bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_task,
        bpf_get_current_uid_gid, generated as gen},
    macros::{map, raw_tracepoint},
    maps::{LruHashMap, PerCpuArray, RingBuf},
    programs::RawTracePointContext,
};
use ids_ebpf::{field, get};

const TCP_ESTABLISHED: u32 = 1;
const TCP_SYN_SENT: u32 = 2;
const TCP_CLOSE: u32 = 7;
const IPPROTO_TCP: u16 = 6;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

const KIND_START: u32 = 1;
const KIND_RESULT: u32 = 2;
const KIND_CLOSE: u32 = 3;
const EXE_LEN: usize = 64;
const NAME_LEN: usize = 64;

/// Must match `ids-host/src/connections.rs`.
#[repr(C)]
pub struct Conn {
    kind: u32,
    pid: u32,
    uid: u32,
    family: u16,
    /// The state the socket moves to.
    state: u16,
    /// The socket's address: the same for all events about it.
    sk: u64,
    cgroup: u64,
    /// The local port, in host order, and the remote one, in network order.
    sport: u16,
    dport: u16,
    _pad: u32,
    /// Local and remote addresses: IPv4 in the first 4 bytes.
    saddr: [u8; 16],
    daddr: [u8; 16],
    comm: [u8; 16],
    /// The executable's file name, which, unlike `comm`, a process cannot
    /// change.
    exe: [u8; EXE_LEN],
    /// The name of its cgroup, such as `nginx.service` or
    /// `docker-<id>.scope`, and of the cgroup above, as podman puts a
    /// container's processes in `libpod-<id>.scope/container`: the cgroup
    /// may be gone before ids can find it by its id.
    group: [u8; NAME_LEN],
    parent_group: [u8; NAME_LEN],
}

#[map]
static CONN_EVENTS: RingBuf = RingBuf::with_byte_size(1 << 20, 0);

/// Sockets reported at `SYN_SENT` and not closed yet.
#[map]
static TRACKED: LruHashMap<u64, u8> = LruHashMap::with_max_entries(65536, 0);

/// Events lost because the ring buffer was full, per CPU.
#[map]
static DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

// Set by ids when loading: offsets in `struct sock` (its `__sk_common`
// included)...
#[unsafe(no_mangle)]
static SK_FAMILY: u32 = 0;
#[unsafe(no_mangle)]
static SK_PROTOCOL: u32 = 0;
#[unsafe(no_mangle)]
static SK_NUM: u32 = 0;
#[unsafe(no_mangle)]
static SK_DPORT: u32 = 0;
#[unsafe(no_mangle)]
static SK_RCV_SADDR: u32 = 0;
#[unsafe(no_mangle)]
static SK_DADDR: u32 = 0;
#[unsafe(no_mangle)]
static SK_V6_RCV_SADDR: u32 = 0;
#[unsafe(no_mangle)]
static SK_V6_DADDR: u32 = 0;
// ...and from the task to its executable's name.
#[unsafe(no_mangle)]
static TASK_MM: u32 = 0;
#[unsafe(no_mangle)]
static MM_EXE_FILE: u32 = 0;
/// `file.f_path.dentry`.
#[unsafe(no_mangle)]
static FILE_DENTRY: u32 = 0;
/// `dentry.d_name.name`.
#[unsafe(no_mangle)]
static DENTRY_NAME: u32 = 0;
// ...and to its cgroup's name: `task->cgroups->dfl_cgrp->kn->name`.
#[unsafe(no_mangle)]
static TASK_CGROUPS: u32 = 0;
#[unsafe(no_mangle)]
static CSS_SET_DFL_CGRP: u32 = 0;
#[unsafe(no_mangle)]
static CGROUP_KN: u32 = 0;
#[unsafe(no_mangle)]
static KERNFS_NODE_NAME: u32 = 0;
/// `kernfs_node.parent` (`__parent` since Linux 6.15).
#[unsafe(no_mangle)]
static KERNFS_NODE_PARENT: u32 = 0;

/// `inet_sock_set_state(const struct sock *sk, int oldstate, int newstate)`.
#[raw_tracepoint(tracepoint = "inet_sock_set_state")]
pub fn ids_connect(ctx: RawTracePointContext) -> i32 {
    let sk: u64 = ctx.arg(0);
    let old = ctx.arg::<u64>(1) as u32;
    let new = ctx.arg::<u64>(2) as u32;
    let kind = if new == TCP_SYN_SENT {
        KIND_START
    } else if old == TCP_SYN_SENT && (new == TCP_ESTABLISHED || new == TCP_CLOSE) {
        KIND_RESULT
    } else if new == TCP_CLOSE && unsafe { TRACKED.get(&sk) }.is_some() {
        KIND_CLOSE
    } else {
        return 0;
    };
    // DCCP and SCTP sockets change state through here too.
    if unsafe { field::<u16>(sk, get(&SK_PROTOCOL)) } != Ok(IPPROTO_TCP) {
        return 0;
    }
    if kind == KIND_START {
        let _ = TRACKED.insert(&sk, &0, 0);
    } else if new == TCP_CLOSE {
        let _ = TRACKED.remove(&sk);
    }

    let Some(mut entry) = CONN_EVENTS.reserve::<Conn>(0) else {
        if let Some(n) = DROPS.get_ptr_mut(0) {
            unsafe { *n += 1 };
        }
        return 0;
    };
    let ev = entry.as_mut_ptr();
    unsafe {
        (*ev).kind = kind;
        (*ev).state = new as u16;
        (*ev).sk = sk;
        (*ev).pid = 0;
        (*ev).uid = 0;
        (*ev).cgroup = 0;
        (*ev)._pad = 0;
        (*ev).comm = [0; 16];
        (*ev).exe = [0; EXE_LEN];
        (*ev).group = [0; NAME_LEN];
        (*ev).parent_group = [0; NAME_LEN];
        (*ev).saddr = [0; 16];
        (*ev).daddr = [0; 16];
        let family = field::<u16>(sk, get(&SK_FAMILY)).unwrap_or(0);
        (*ev).family = family;
        (*ev).sport = field::<u16>(sk, get(&SK_NUM)).unwrap_or(0);
        (*ev).dport = field::<u16>(sk, get(&SK_DPORT)).unwrap_or(0);
        if family == AF_INET {
            (*ev).saddr = v4(field::<[u8; 4]>(sk, get(&SK_RCV_SADDR)).unwrap_or([0; 4]));
            (*ev).daddr = v4(field::<[u8; 4]>(sk, get(&SK_DADDR)).unwrap_or([0; 4]));
        } else if family == AF_INET6 {
            (*ev).saddr = field::<[u8; 16]>(sk, get(&SK_V6_RCV_SADDR)).unwrap_or([0; 16]);
            (*ev).daddr = field::<[u8; 16]>(sk, get(&SK_V6_DADDR)).unwrap_or([0; 16]);
        }
        if kind == KIND_START {
            (*ev).pid = (bpf_get_current_pid_tgid() >> 32) as u32;
            (*ev).uid = bpf_get_current_uid_gid() as u32;
            (*ev).cgroup = bpf_get_current_cgroup_id();
            (*ev).comm = bpf_get_current_comm().unwrap_or([0; 16]);
            let _ = exe_name(ev);
            let _ = cgroup_name(ev);
        }
    }
    entry.submit(0);
    0
}

fn v4(a: [u8; 4]) -> [u8; 16] {
    [a[0], a[1], a[2], a[3], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
}

/// `current->mm->exe_file->f_path.dentry->d_name.name`.
unsafe fn exe_name(ev: *mut Conn) -> Result<(), i32> {
    unsafe {
        let mm: u64 = field(bpf_get_current_task(), get(&TASK_MM))?;
        let file: u64 = field(mm, get(&MM_EXE_FILE))?;
        let dentry: u64 = field(file, get(&FILE_DENTRY))?;
        let name: u64 = field(dentry, get(&DENTRY_NAME))?;
        gen::bpf_probe_read_kernel_str((*ev).exe.as_mut_ptr() as *mut c_void, EXE_LEN as u32, name as *const c_void);
    }
    Ok(())
}

/// `current->cgroups->dfl_cgrp->kn->name`, and `kn->parent->name`.
unsafe fn cgroup_name(ev: *mut Conn) -> Result<(), i32> {
    unsafe {
        let set: u64 = field(bpf_get_current_task(), get(&TASK_CGROUPS))?;
        let cgroup: u64 = field(set, get(&CSS_SET_DFL_CGRP))?;
        let kn: u64 = field(cgroup, get(&CGROUP_KN))?;
        let name: u64 = field(kn, get(&KERNFS_NODE_NAME))?;
        gen::bpf_probe_read_kernel_str((*ev).group.as_mut_ptr() as *mut c_void, NAME_LEN as u32, name as *const c_void);
        let parent: u64 = field(kn, get(&KERNFS_NODE_PARENT))?;
        if parent != 0 {
            let name: u64 = field(parent, get(&KERNFS_NODE_NAME))?;
            gen::bpf_probe_read_kernel_str(
                (*ev).parent_group.as_mut_ptr() as *mut c_void,
                NAME_LEN as u32,
                name as *const c_void,
            );
        }
    }
    Ok(())
}

/// The kernel lets only GPL-compatible programs read kernel memory.
#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
