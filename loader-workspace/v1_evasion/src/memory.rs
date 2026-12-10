//! Thin wrappers over the resolved APIs. Keeping them in one module makes
//! the allocation policy explicit: RW by default, RX only immediately before
//! execution.

use std::ffi::c_void;
use std::ptr;

use crate::resolve::ApiSet;

pub const MEM_COMMIT: u32 = 0x0000_1000;
pub const MEM_RESERVE: u32 = 0x0000_2000;
pub const PAGE_READWRITE: u32 = 0x04;
pub const PAGE_EXECUTE_READ: u32 = 0x20;

pub unsafe fn alloc_rw(api: &ApiSet, size: usize) -> Result<*mut c_void, String> {
    let p = (api.virtual_alloc)(
        ptr::null_mut(),
        size,
        MEM_COMMIT | MEM_RESERVE,
        PAGE_READWRITE,
    );
    if p.is_null() {
        Err("VirtualAlloc(PAGE_READWRITE) returned NULL".into())
    } else {
        Ok(p)
    }
}

/// Flip RW -> RX. Never allocates RWX at any point.
pub unsafe fn make_rx(api: &ApiSet, base: *mut c_void, size: usize) -> Result<(), String> {
    let mut old_protect: u32 = 0;
    let ok = (api.virtual_protect)(base, size, PAGE_EXECUTE_READ, &mut old_protect);
    if ok == 0 {
        Err(format!("VirtualProtect(RX) failed (old = {old_protect:#x})"))
    } else {
        Ok(())
    }
}