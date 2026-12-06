/*
 * RecompTrace — Zero-Dependency C11 Binary Trace Writer (RTRC v1)
 *
 * Designed for drop-in integration into emulator hot paths (e.g. PCSX2 EE
 * interpreter/dynarec) and statically recompiled game runtimes.
 *
 * Wire format parity with `crates/recomp-trace-format/src/binary.rs`:
 *   - 16-byte little-endian header: magic "RTRC", version=1, arch, flags, reserved
 *   - 24-byte fixed-size event records: kind(u8), flags(u8), pad(u16), src_pc(u64), dst_pc(u64), aux(u32)
 *
 * License: MIT
 */

#ifndef RECOMP_TRACE_WRITER_H
#define RECOMP_TRACE_WRITER_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RTRC_VERSION      1u
#define RTRC_HEADER_SIZE  16u
#define RTRC_RECORD_SIZE  24u
#define RTRC_BUFFER_BYTES 65536u

typedef enum rtrc_arch {
    RTRC_ARCH_GENERIC        = 0,
    RTRC_ARCH_MIPS_R5900     = 1, /* PlayStation 2 EE */
    RTRC_ARCH_MIPS_R4300I    = 2, /* Nintendo 64 */
    RTRC_ARCH_POWERPC_GEKKO  = 3, /* GameCube / Wii */
    RTRC_ARCH_MIPS_ALLEGREX  = 4, /* PlayStation Portable */
    RTRC_ARCH_CELL_BE        = 5  /* PlayStation 3 */
} rtrc_arch_t;

typedef enum rtrc_event_kind {
    RTRC_EVENT_INDIRECT_BRANCH = 1,
    RTRC_EVENT_DIRECT_CALL     = 2,
    RTRC_EVENT_INDIRECT_CALL   = 3,
    RTRC_EVENT_FUNCTION_RETURN = 4,
    RTRC_EVENT_OVERLAY_LOAD    = 5,
    RTRC_EVENT_SYSCALL         = 6,
    RTRC_EVENT_FALLBACK_MISS   = 7
} rtrc_event_kind_t;

typedef struct rtrc_writer {
    FILE *file;
    size_t buffered;
    uint8_t buffer[RTRC_BUFFER_BYTES];
} rtrc_writer_t;

static inline void rtrc_put_u16_le(uint8_t *dst, uint16_t v) {
    dst[0] = (uint8_t)(v & 0xFFu);
    dst[1] = (uint8_t)((v >> 8u) & 0xFFu);
}

static inline void rtrc_put_u32_le(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFFu);
    dst[1] = (uint8_t)((v >> 8u) & 0xFFu);
    dst[2] = (uint8_t)((v >> 16u) & 0xFFu);
    dst[3] = (uint8_t)((v >> 24u) & 0xFFu);
}

static inline void rtrc_put_u64_le(uint8_t *dst, uint64_t v) {
    rtrc_put_u32_le(dst, (uint32_t)(v & 0xFFFFFFFFu));
    rtrc_put_u32_le(dst + 4, (uint32_t)(v >> 32u));
}

static inline int rtrc_writer_flush(rtrc_writer_t *w) {
    if (!w || !w->file) {
        return -1;
    }
    if (w->buffered > 0) {
        size_t written = fwrite(w->buffer, 1, w->buffered, w->file);
        if (written != w->buffered) {
            return -1;
        }
        w->buffered = 0;
    }
    return 0;
}

static inline int rtrc_writer_open(rtrc_writer_t *w, const char *path, rtrc_arch_t arch) {
    if (!w || !path) {
        return -1;
    }
    memset(w, 0, sizeof(*w));
    w->file = fopen(path, "wb");
    if (!w->file) {
        return -1;
    }

    uint8_t header[RTRC_HEADER_SIZE];
    memset(header, 0, sizeof(header));
    header[0] = 'R';
    header[1] = 'T';
    header[2] = 'R';
    header[3] = 'C';
    rtrc_put_u16_le(&header[4], (uint16_t)RTRC_VERSION);
    rtrc_put_u16_le(&header[6], (uint16_t)arch);
    rtrc_put_u32_le(&header[8], 0u);
    rtrc_put_u32_le(&header[12], 0u);

    if (fwrite(header, 1, sizeof(header), w->file) != sizeof(header)) {
        fclose(w->file);
        w->file = NULL;
        return -1;
    }
    return 0;
}

static inline int rtrc_writer_record(
    rtrc_writer_t *w,
    rtrc_event_kind_t kind,
    uint8_t flags,
    uint64_t src_pc,
    uint64_t dst_pc,
    uint32_t aux
) {
    if (!w || !w->file) {
        return -1;
    }
    if (w->buffered + RTRC_RECORD_SIZE > RTRC_BUFFER_BYTES) {
        if (rtrc_writer_flush(w) != 0) {
            return -1;
        }
    }

    uint8_t *slot = &w->buffer[w->buffered];
    slot[0] = (uint8_t)kind;
    slot[1] = flags;
    slot[2] = 0;
    slot[3] = 0;
    rtrc_put_u64_le(&slot[4], src_pc);
    rtrc_put_u64_le(&slot[12], dst_pc);
    rtrc_put_u32_le(&slot[20], aux);
    w->buffered += RTRC_RECORD_SIZE;
    return 0;
}

static inline int rtrc_writer_close(rtrc_writer_t *w) {
    if (!w || !w->file) {
        return 0;
    }
    int flush_rc = rtrc_writer_flush(w);
    int close_rc = fclose(w->file);
    w->file = NULL;
    return (flush_rc == 0 && close_rc == 0) ? 0 : -1;
}

#ifdef __cplusplus
}
#endif

#endif /* RECOMP_TRACE_WRITER_H */
