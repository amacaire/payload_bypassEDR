//! Raw FFI declarations for the baseline loader.
//!
//! Every function declared here will appear verbatim in the Import Address
//! Table of `v0_baseline.exe`. That is precisely the point: CAPA, PE-bear,
//! and any static heuristic will see `VirtualAlloc` + `CreateThread` + a
//! `PAGE_EXECUTE_READWRITE` constant together and flag the binary without
//! ever running it.

use std::ffi::c_void;

pub type Handle = *mut c_void;
pub type Lpvoid = *mut c_void;
pub type LpthreadStartRoutine = Option<unsafe extern "system" fn(Lpvoid) -> u32>;

pub const MEM_COMMIT: u32 = 0x0000_1000;
pub const MEM_RESERVE: u32 = 0x0000_2000;
pub const MEM_RELEASE: u32 = 0x0000_8000;
pub const PAGE_EXECUTE_READWRITE: u32 = 0x40;
pub const INFINITE: u32 = 0xFFFF_FFFF;

#[link(name = "kernel32")]
extern "system" {
    /// Reserve + commit `dw_size` bytes at `lp_address` with the given
    /// protection flags. Returning a non-null pointer means the region is
    /// usable; the region must be released with `VirtualFree`.
    pub fn VirtualAlloc(
        lp_address: Lpvoid,
        dw_size: usize,
        fl_allocation_type: u32,
        fl_protect: u32,
    ) -> Lpvoid;

    /// Release a region previously returned by `VirtualAlloc`.
    /// `dw_free_type = MEM_RELEASE` requires `dw_size = 0`.
    pub fn VirtualFree(lp_address: Lpvoid, dw_size: usize, dw_free_type: u32) -> i32;

    /// Create a new thread that begins executing at `lp_start_address`.
    /// The start routine receives `lp_parameter` and returns a `u32`.
    pub fn CreateThread(
        lp_thread_attributes: *mut c_void,
        dw_stack_size: usize,
        lp_start_address: LpthreadStartRoutine,
        lp_parameter: Lpvoid,
        dw_creation_flags: u32,
        lp_thread_id: *mut u32,
    ) -> Handle;

    /// Block the calling thread until `h_handle` is signaled or timeout.
    /// Returns `WAIT_OBJECT_0` (0) on success, `WAIT_FAILED` (0xFFFFFFFF)
    /// on error.
    pub fn WaitForSingleObject(h_handle: Handle, dw_milliseconds: u32) -> u32;

    /// Decrement the reference count on `h_object`; release the kernel
    /// object when it reaches zero.
    pub fn CloseHandle(h_object: Handle) -> i32;

    /// Return the calling thread's last-error code (per-thread, reset by
    /// any successful API that documents it).
    pub fn GetLastError() -> u32;
}