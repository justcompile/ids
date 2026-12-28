//! What ids's eBPF programs share. Each program in `src/bin/` is built into
//! its own object, committed in `crates/ids-host/bpf/`.
#![no_std]

use aya_ebpf::helpers::bpf_probe_read_kernel;

/// Reads a value set at load time (a field's offset, found by ids in the
/// kernel's BTF), which the compiler must not assume.
#[inline(always)]
pub fn get(v: &'static u32) -> usize {
    unsafe { core::ptr::read_volatile(v) as usize }
}

/// Reads a kernel value `offset` bytes into the structure at `base`.
///
/// # Safety
/// Only reads, through `bpf_probe_read_kernel`, which fails rather than
/// faults on a bad address.
#[inline(always)]
pub unsafe fn field<T>(base: u64, offset: usize) -> Result<T, i32> {
    unsafe { bpf_probe_read_kernel((base as usize + offset) as *const T).map_err(|e| e as i32) }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
