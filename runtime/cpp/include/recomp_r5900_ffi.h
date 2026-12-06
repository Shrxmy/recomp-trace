/*
 * RecompTrace — C ABI Header for the Rust MIPS R5900 Cold-Path Fallback Core
 *
 * Matches `crates/recomp-trace-ffi/src/lib.rs` 1:1. Link against the static
 * library (`recomp_trace_ffi.lib` / `librecomp_trace_ffi.a`) or shared library
 * built by `cargo build --release -p recomp-trace-ffi`.
 *
 * Typical usage inside a `ran-j/PS2Recomp` runtime miss handler:
 *   1. Create one session at boot via `rtrc_r5900_session_create()`.
 *   2. On static dispatch miss, copy the active EE GPR/PC/LO/HI into
 *      `rtrc_r5900_regs_t` and call `rtrc_r5900_run_cold(...)` with callbacks
 *      pointing straight into your 32 MiB EE RAM buffer (zero copy!).
 *   3. On shutdown, call `rtrc_r5900_flush_trace(session, "cold_misses.rtrc")`
 *      so `recomp-trace merge` folds every discovered cold path into the next
 *      native static build.
 *
 * License: MIT
 */

#ifndef RECOMP_R5900_FFI_H
#define RECOMP_R5900_FFI_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct RtrcR5900Session rtrc_r5900_session_t;

typedef enum rtrc_step_status {
    RTRC_STEP_RETURNED           = 0,
    RTRC_STEP_LIMIT_REACHED      = 1,
    RTRC_STEP_SYSCALL            = 2,
    RTRC_STEP_MEMORY_FAULT       = 3,
    RTRC_STEP_UNSUPPORTED_OPCODE = 4,
    RTRC_STEP_INVALID_ARGUMENT   = -1
} rtrc_step_status_t;

typedef struct rtrc_r5900_regs {
    uint64_t gpr[32];
    uint32_t pc;
    uint64_t lo;
    uint64_t hi;
} rtrc_r5900_regs_t;

typedef struct rtrc_guest_mem_callbacks {
    void *user_data;
    bool (*read_u32)(void *user_data, uint32_t addr, uint32_t *out_val);
    bool (*write_u32)(void *user_data, uint32_t addr, uint32_t val);
    bool (*read_u8)(void *user_data, uint32_t addr, uint8_t *out_val);
    bool (*write_u8)(void *user_data, uint32_t addr, uint8_t val);
} rtrc_guest_mem_callbacks_t;

rtrc_r5900_session_t *rtrc_r5900_session_create(void);
void rtrc_r5900_session_destroy(rtrc_r5900_session_t *session);

rtrc_step_status_t rtrc_r5900_run_cold(
    rtrc_r5900_session_t *session,
    rtrc_r5900_regs_t *regs,
    const rtrc_guest_mem_callbacks_t *mem,
    uint32_t return_sentinel,
    uint32_t max_steps,
    uint32_t *out_detail
);

int32_t rtrc_r5900_flush_trace(
    const rtrc_r5900_session_t *session,
    const char *utf8_path
);

#ifdef __cplusplus
}
#endif

#endif /* RECOMP_R5900_FFI_H */
