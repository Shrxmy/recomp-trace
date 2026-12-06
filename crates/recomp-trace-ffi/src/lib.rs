//! Thin C-ABI bridge so C/C++ statically recompiled runtimes (like `ran-j/PS2Recomp`)
//! can invoke RecompTrace's safe Rust MIPS R5900 cold-path fallback interpreter
//! and flush discovered edges straight to an `.rtrc` trace file.
//!
//! All actual CPU stepping and trace aggregation live in 100% safe Rust inside
//! `recomp-trace-ps2` and `recomp-trace-core`; `unsafe` is strictly isolated to
//! pointer validation at the FFI boundary.

use std::ffi::{c_char, c_void, CStr};
use std::fs::File;
use std::io::BufWriter;

use recomp_trace_core::TraceDatabase;
use recomp_trace_format::{write_binary, Architecture};
use recomp_trace_ps2::{GuestMemory, R5900FallbackCpu, StepStop};

/// C-compatible status codes returned by [`rtrc_r5900_run_cold`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtrcStepStatus {
    /// Cold function returned cleanly to `return_sentinel`.
    Returned = 0,
    /// Reached `max_steps` without returning.
    StepLimitReached = 1,
    /// Encountered a MIPS `SYSCALL` (check `out_detail` for the `$v1` syscall ID).
    Syscall = 2,
    /// Encountered an unmapped guest memory access (check `out_detail` for address).
    MemoryFault = 3,
    /// Encountered an unimplemented R5900 opcode (check `out_detail` for PC).
    UnsupportedOpcode = 4,
    /// Caller passed a null pointer or invalid argument.
    InvalidArgument = -1,
}

/// C-ABI mirror of the R5900 integer register state passed in/out of cold paths.
#[repr(C)]
#[derive(Debug, Clone)]
pub struct RtrcR5900Regs {
    /// 32 general-purpose registers (`gpr[0]` is always treated as 0).
    pub gpr: [u64; 32],
    /// Program counter (entry PC on input, stop PC on output).
    pub pc: u32,
    /// Multiply/divide low register.
    pub lo: u64,
    /// Multiply/divide high register.
    pub hi: u64,
}

/// Callback table letting a C++ runtime expose its 32 MiB EE RAM buffer with
/// zero copying.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RtrcGuestMemCallbacks {
    /// Opaque caller context passed back to every callback.
    pub user_data: *mut c_void,
    /// Reads a 32-bit little-endian word into `*out_val`. Returns `true` on success.
    pub read_u32: Option<unsafe extern "C" fn(*mut c_void, u32, *mut u32) -> bool>,
    /// Writes a 32-bit little-endian word. Returns `true` on success.
    pub write_u32: Option<unsafe extern "C" fn(*mut c_void, u32, u32) -> bool>,
    /// Reads a single byte into `*out_val`. Returns `true` on success.
    pub read_u8: Option<unsafe extern "C" fn(*mut c_void, u32, *mut u8) -> bool>,
    /// Writes a single byte. Returns `true` on success.
    pub write_u8: Option<unsafe extern "C" fn(*mut c_void, u32, u8) -> bool>,
}

/// Opaque session handle owned by the C/C++ caller.
pub struct RtrcR5900Session {
    db: TraceDatabase,
}

struct CallbackMemory {
    cb: RtrcGuestMemCallbacks,
}

impl GuestMemory for CallbackMemory {
    fn read_u32(&self, addr: u32) -> Option<u32> {
        let f = self.cb.read_u32?;
        let mut val = 0u32;
        // SAFETY: `val` is a valid aligned stack local; caller guarantees `cb.read_u32` obeys C ABI.
        let ok = unsafe { f(self.cb.user_data, addr, &raw mut val) };
        ok.then_some(val)
    }

    fn write_u32(&mut self, addr: u32, val: u32) -> bool {
        let Some(f) = self.cb.write_u32 else {
            return false;
        };
        // SAFETY: caller guarantees `cb.write_u32` and `user_data` are valid for the call duration.
        unsafe { f(self.cb.user_data, addr, val) }
    }

    fn read_u8(&self, addr: u32) -> Option<u8> {
        let f = self.cb.read_u8?;
        let mut val = 0u8;
        // SAFETY: `val` is a valid stack local; caller guarantees `cb.read_u8` obeys C ABI.
        let ok = unsafe { f(self.cb.user_data, addr, &raw mut val) };
        ok.then_some(val)
    }

    fn write_u8(&mut self, addr: u32, val: u8) -> bool {
        let Some(f) = self.cb.write_u8 else {
            return false;
        };
        // SAFETY: caller guarantees `cb.write_u8` and `user_data` are valid for the call duration.
        unsafe { f(self.cb.user_data, addr, val) }
    }
}

/// Allocates a new MIPS R5900 fallback + trace recording session.
/// Free with [`rtrc_r5900_session_destroy`].
#[no_mangle]
pub extern "C" fn rtrc_r5900_session_create() -> *mut RtrcR5900Session {
    let session = Box::new(RtrcR5900Session {
        db: TraceDatabase::new(Architecture::MipsR5900),
    });
    Box::into_raw(session)
}

/// Destroys a session created by [`rtrc_r5900_session_create`]. Safe to pass NULL.
///
/// # Safety
///
/// `session` must either be null or a valid pointer returned by
/// [`rtrc_r5900_session_create`] that has not already been destroyed.
#[no_mangle]
pub unsafe extern "C" fn rtrc_r5900_session_destroy(session: *mut RtrcR5900Session) {
    if !session.is_null() {
        // SAFETY: caller transfers ownership of the Box pointer back to Rust.
        let _ = unsafe { Box::from_raw(session) };
    }
}

/// Executes a cold-path MIPS R5900 function starting at `regs->pc` until
/// `pc == return_sentinel` or `max_steps` instructions run, recording all
/// dynamic branches, calls, and syscalls into `session`.
///
/// # Safety
///
/// `session`, `regs`, and `mem` must be valid non-null pointers. `out_detail`
/// may be null if the caller does not need extra stop metadata.
#[no_mangle]
pub unsafe extern "C" fn rtrc_r5900_run_cold(
    session: *mut RtrcR5900Session,
    regs: *mut RtrcR5900Regs,
    mem: *const RtrcGuestMemCallbacks,
    return_sentinel: u32,
    max_steps: u32,
    out_detail: *mut u32,
) -> RtrcStepStatus {
    if session.is_null() || regs.is_null() || mem.is_null() {
        return RtrcStepStatus::InvalidArgument;
    }

    // SAFETY: pointers were checked non-null; caller guarantees exclusive access for this call.
    let session_ref = unsafe { &mut *session };
    let regs_ref = unsafe { &mut *regs };
    let mut mem_bridge = CallbackMemory { cb: unsafe { *mem } };

    let mut cpu = R5900FallbackCpu::new(regs_ref.pc);
    cpu.gpr = regs_ref.gpr;
    cpu.gpr[0] = 0;
    cpu.lo = regs_ref.lo;
    cpu.hi = regs_ref.hi;

    let stop = cpu.run_until(
        &mut mem_bridge,
        &mut session_ref.db,
        return_sentinel,
        max_steps as usize,
    );

    regs_ref.gpr = cpu.gpr;
    regs_ref.gpr[0] = 0;
    regs_ref.pc = cpu.pc;
    regs_ref.lo = cpu.lo;
    regs_ref.hi = cpu.hi;

    let (status, detail) = match stop {
        StepStop::Returned => (RtrcStepStatus::Returned, 0),
        StepStop::StepLimitReached => (RtrcStepStatus::StepLimitReached, max_steps),
        StepStop::Syscall(id) => (RtrcStepStatus::Syscall, id),
        StepStop::MemoryFault(addr) => (RtrcStepStatus::MemoryFault, addr),
        StepStop::UnsupportedOpcode { pc, .. } => (RtrcStepStatus::UnsupportedOpcode, pc),
    };

    if !out_detail.is_null() {
        // SAFETY: caller provided a valid writable `u32` pointer.
        unsafe { *out_detail = detail };
    }
    status
}

/// Flushes all deduplicated events captured by `session` into an `RTRC` v1
/// binary file at `utf8_path`. Returns `0` on success, `-1` on failure.
///
/// # Safety
///
/// `session` must be a valid pointer and `utf8_path` must be a valid
/// NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn rtrc_r5900_flush_trace(
    session: *const RtrcR5900Session,
    utf8_path: *const c_char,
) -> i32 {
    if session.is_null() || utf8_path.is_null() {
        return -1;
    }

    // SAFETY: caller guarantees valid pointers and NUL-terminated string.
    let session_ref = unsafe { &*session };
    let Ok(path_str) = unsafe { CStr::from_ptr(utf8_path) }.to_str() else {
        return -1;
    };

    let Ok(file) = File::create(path_str) else {
        return -1;
    };
    let trace = session_ref.db.to_deduplicated_trace();
    if write_binary(&trace, BufWriter::new(file)).is_ok() {
        0
    } else {
        -1
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;
    use std::fs;

    use recomp_trace_format::{read_binary, EventKind};
    use recomp_trace_ps2::FlatMemory;

    use super::*;

    unsafe extern "C" fn cb_read_u32(ctx: *mut c_void, addr: u32, out: *mut u32) -> bool {
        let mem = unsafe { &*ctx.cast::<FlatMemory>() };
        if let Some(v) = mem.read_u32(addr) {
            unsafe { *out = v };
            true
        } else {
            false
        }
    }

    unsafe extern "C" fn cb_write_u32(ctx: *mut c_void, addr: u32, val: u32) -> bool {
        let mem = unsafe { &mut *ctx.cast::<FlatMemory>() };
        mem.write_u32(addr, val)
    }

    unsafe extern "C" fn cb_read_u8(ctx: *mut c_void, addr: u32, out: *mut u8) -> bool {
        let mem = unsafe { &*ctx.cast::<FlatMemory>() };
        if let Some(v) = mem.read_u8(addr) {
            unsafe { *out = v };
            true
        } else {
            false
        }
    }

    unsafe extern "C" fn cb_write_u8(ctx: *mut c_void, addr: u32, val: u8) -> bool {
        let mem = unsafe { &mut *ctx.cast::<FlatMemory>() };
        mem.write_u8(addr, val)
    }

    #[test]
    fn c_abi_runs_cold_r5900_and_flushes_valid_rtrc_file() {
        let mut mem = FlatMemory::new(0x0010_0000, 0x100);
        // 0x00100000: jal 0x00100020; addiu $v0, $zero, 5 (delay slot)
        // 0x00100020: jr $ra; addiu $v0, $v0, 37 (delay slot -> $v0 = 42)
        mem.load_words(0x0010_0000, &[0x0C04_0008, 0x2402_0005]);
        mem.load_words(0x0010_0020, &[0x03E0_0008, 0x2442_0025]);

        let cb = RtrcGuestMemCallbacks {
            user_data: (&raw mut mem).cast::<c_void>(),
            read_u32: Some(cb_read_u32),
            write_u32: Some(cb_write_u32),
            read_u8: Some(cb_read_u8),
            write_u8: Some(cb_write_u8),
        };

        let session = rtrc_r5900_session_create();
        assert!(!session.is_null());

        let mut regs = RtrcR5900Regs {
            gpr: [0; 32],
            pc: 0x0010_0000,
            lo: 0,
            hi: 0,
        };
        let mut detail = 0u32;

        let status = unsafe {
            rtrc_r5900_run_cold(session, &raw mut regs, &raw const cb, 0x0010_0008, 32, &raw mut detail)
        };
        assert_eq!(status, RtrcStepStatus::Returned);
        assert_eq!(regs.gpr[2], 42);

        let tmp = std::env::temp_dir().join("recomp_trace_ffi_test.rtrc");
        let c_path = CString::new(tmp.to_string_lossy().as_bytes());
        assert!(c_path.is_ok());
        if let Ok(c_path) = c_path {
            let rc = unsafe { rtrc_r5900_flush_trace(session, c_path.as_ptr()) };
            assert_eq!(rc, 0);

            let bytes = fs::read(&tmp);
            assert!(bytes.is_ok());
            if let Ok(bytes) = bytes {
                let parsed = read_binary(bytes.as_slice());
                assert!(parsed.is_ok());
                if let Ok(trace) = parsed {
                    assert!(trace.events.iter().any(|e| {
                        e.kind == EventKind::DirectCall && e.dst_pc == 0x0010_0020
                    }));
                }
            }
            let _ = fs::remove_file(&tmp);
        }

        unsafe { rtrc_r5900_session_destroy(session) };
    }
}
