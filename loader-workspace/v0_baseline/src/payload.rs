//! Raw msfvenom shellcode, embedded at compile time.
//!
//! Generate it once with:
//!   msfvenom -p windows/x64/exec CMD=calc.exe EXITFUNC=thread -f raw -o payload.bin
//!
//! `EXITFUNC=thread` is mandatory: it lets the thread return cleanly
//! instead of calling `ExitProcess` on the host, so the parent process
//! survives long enough for us to observe it in Procmon.
//!
//! The path is relative to this file: `v0_baseline/src/payload.rs` → `../../payload.bin`.

pub const PAYLOAD: &[u8] = include_bytes!("../../payload.bin");