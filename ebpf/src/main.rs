//! The kernel side of ids's process monitor: every program started, with
//! its arguments, as it starts.
//!
//! It runs on `sched_process_exec`, which the kernel reports only once a
//! program has been loaded, in the new program: failed attempts (such as
//! `execvp` trying each directory in `PATH`) never appear. The path is the
//! kernel's copy. The arguments are read from the new process's memory,
//! where the kernel has just copied them: reading the caller's memory
//! instead, on the way into `execve`, fails for pages the caller has not
//! touched since it forked.
//!
//! It is a raw tracepoint, attached through `bpf()` alone: a tracepoint
//! needs `perf_event_open`, which Debian's kernels refuse without
//! `CAP_SYS_ADMIN`.
//!
//! Kernel structures differ between kernels, so ids finds where the fields
//! read here are in the kernel's BTF (`/sys/kernel/btf/vmlinux`) and sets
//! them below when loading. The same object then works on every kernel
//! since 5.8 (for the ring buffer).
#![no_std]
#![no_main]

use aya_ebpf::{
    cty::c_void,
    helpers::{bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_task, bpf_get_current_uid_gid,
        bpf_probe_read_kernel, generated as gen},
    macros::{map, raw_tracepoint},
    maps::{PerCpuArray, RingBuf},
    programs::RawTracePointContext,
};

const FILENAME_LEN: usize = 256;
/// The arguments are copied up to this many bytes.
const ARGS_LEN: usize = 4096;

const KIND_EXEC: u32 = 1;
const FLAG_TRUNCATED: u32 = 1;

/// Must match `ids-host/src/ebpf.rs`.
#[repr(C)]
pub struct Exec {
    kind: u32,
    pid: u32,
    ppid: u32,
    uid: u32,
    args_len: u32,
    flags: u32,
    /// The first error reading what follows, or 0.
    err: i32,
    _pad: u32,
    comm: [u8; 16],
    filename: [u8; FILENAME_LEN],
    /// Each argument followed by a NUL, as in `/proc/PID/cmdline`.
    args: [u8; ARGS_LEN],
}

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(4 << 20, 0);

/// Events lost because the ring buffer was full, per CPU.
#[map]
static DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

// Set by ids when loading.
#[unsafe(no_mangle)]
static BPRM_FILENAME: u32 = 0;
#[unsafe(no_mangle)]
static TASK_MM: u32 = 0;
#[unsafe(no_mangle)]
static TASK_REAL_PARENT: u32 = 0;
#[unsafe(no_mangle)]
static TASK_TGID: u32 = 0;
#[unsafe(no_mangle)]
static MM_ARG_START: u32 = 0;
#[unsafe(no_mangle)]
static MM_ARG_END: u32 = 0;

/// Reads a value set at load time, which the compiler must not assume.
fn get(v: &'static u32) -> usize {
    unsafe { core::ptr::read_volatile(v) as usize }
}

/// Reads a kernel value `offset` bytes into the structure at `base`.
unsafe fn field<T>(base: u64, offset: usize) -> Result<T, i32> {
    unsafe { bpf_probe_read_kernel((base as usize + offset) as *const T).map_err(|e| e as i32) }
}

/// `sched_process_exec(struct task_struct *p, pid_t old_pid, struct
/// linux_binprm *bprm)`, in the new program.
#[raw_tracepoint(tracepoint = "sched_process_exec")]
pub fn ids_exec(ctx: RawTracePointContext) -> i32 {
    let Some(mut entry) = EVENTS.reserve::<Exec>(0) else {
        if let Some(n) = DROPS.get_ptr_mut(0) {
            unsafe { *n += 1 };
        }
        return 0;
    };
    let bprm: u64 = ctx.arg(2);
    let ev = entry.as_mut_ptr();
    unsafe {
        (*ev).kind = KIND_EXEC;
        (*ev).pid = (bpf_get_current_pid_tgid() >> 32) as u32;
        (*ev).uid = bpf_get_current_uid_gid() as u32;
        (*ev).comm = bpf_get_current_comm().unwrap_or([0; 16]);
        (*ev).ppid = 0;
        (*ev).args_len = 0;
        (*ev).flags = 0;
        (*ev).err = 0;
        (*ev)._pad = 0;
        (*ev).filename[0] = 0;
        if let Err(e) = read(bprm, ev) {
            (*ev).err = e;
        }
    }
    entry.submit(0);
    0
}

unsafe fn read(bprm: u64, ev: *mut Exec) -> Result<(), i32> {
    unsafe {
        let filename: u64 = field(bprm, get(&BPRM_FILENAME))?;
        let n = gen::bpf_probe_read_kernel_str(
            (*ev).filename.as_mut_ptr() as *mut c_void,
            FILENAME_LEN as u32,
            filename as *const c_void,
        );
        if n < 0 {
            return Err(n as i32);
        }

        let task = bpf_get_current_task();
        let parent: u64 = field(task, get(&TASK_REAL_PARENT))?;
        (*ev).ppid = field(parent, get(&TASK_TGID))?;

        let mm: u64 = field(task, get(&TASK_MM))?;
        let start: u64 = field(mm, get(&MM_ARG_START))?;
        let end: u64 = field(mm, get(&MM_ARG_END))?;
        let mut len = end.saturating_sub(start) as usize;
        if len > ARGS_LEN {
            len = ARGS_LEN;
            (*ev).flags |= FLAG_TRUNCATED;
        }
        let n = gen::bpf_probe_read_user((*ev).args.as_mut_ptr() as *mut c_void, len as u32, start as *const c_void);
        if n < 0 {
            return Err(n as i32);
        }
        (*ev).args_len = len as u32;
    }
    Ok(())
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

/// The kernel lets only GPL-compatible programs read user memory.
#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
