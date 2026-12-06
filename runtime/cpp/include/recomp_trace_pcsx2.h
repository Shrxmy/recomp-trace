/*
 * RecompTrace — Drop-In PCSX2 Emotion Engine (R5900) Trace Hook
 *
 * Designed to be included in PCSX2's EE interpreter (`R5900OpcodeImpl.cpp`)
 * and/or dynarec (`iR5900Branch.cpp`) to record unique indirect branches,
 * indirect calls, direct calls, and EE BIOS syscalls into an `.rtrc` trace.
 *
 * Key design property:
 *   An inline open-addressed hash table deduplicates (kind, src_pc, dst_pc)
 *   edges in-process so 60fps gameplay produces megabytes (not gigabytes) of
 *   clean, high-signal trace data with negligible CPU overhead.
 *
 * Credit: Designed for use with PCSX2 (https://github.com/PCSX2/pcsx2).
 * License: MIT
 */

#ifndef RECOMP_TRACE_PCSX2_H
#define RECOMP_TRACE_PCSX2_H

#include <atomic>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>

#include "recomp_trace_writer.h"

namespace recomp_trace {

/// Fast, in-process deduplicating EE R5900 trace recorder for PCSX2.
class Pcsx2Tracer {
public:
    /// Fixed power-of-two deduplication table (262,144 slots = 4 MiB).
    static constexpr size_t kDedupSlots = 1u << 18u;
    static constexpr size_t kDedupMask = kDedupSlots - 1u;

    static Pcsx2Tracer &instance() noexcept {
        static Pcsx2Tracer tracer;
        return tracer;
    }

    /// Starts recording a new PS2 EE trace to `output_path`.
    bool start(const std::string &output_path) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (enabled_.load(std::memory_order_relaxed)) {
            (void)rtrc_writer_close(&writer_);
            enabled_.store(false, std::memory_order_release);
        }
        std::memset(seen_edges_, 0, sizeof(seen_edges_));
        if (rtrc_writer_open(&writer_, output_path.c_str(), RTRC_ARCH_MIPS_R5900) != 0) {
            return false;
        }
        enabled_.store(true, std::memory_order_release);
        return true;
    }

    /// Flushes and closes the active trace file.
    void stop() {
        std::lock_guard<std::mutex> lock(mutex_);
        if (enabled_.exchange(false, std::memory_order_acq_rel)) {
            (void)rtrc_writer_close(&writer_);
        }
    }

    /// Fast-path inline check for PCSX2 hot loops.
    bool is_enabled() const noexcept {
        return enabled_.load(std::memory_order_acquire);
    }

    /// Records a MIPS `JAL` direct call.
    void on_jal(uint32_t pc, uint32_t target) {
        record_unique(RTRC_EVENT_DIRECT_CALL, pc, target, 0u);
    }

    /// Records a MIPS `JALR` indirect call (vtable / function pointer).
    void on_jalr(uint32_t pc, uint32_t target, uint8_t rs_reg) {
        record_unique(RTRC_EVENT_INDIRECT_CALL, pc, target, rs_reg);
    }

    /// Records a MIPS `JR` indirect branch (excludes `jr $ra`, i.e., `rs == 31`).
    void on_jr(uint32_t pc, uint32_t target, uint8_t rs_reg) {
        if (rs_reg == 31u) {
            record_unique(RTRC_EVENT_FUNCTION_RETURN, pc, 0u, 31u);
        } else {
            record_unique(RTRC_EVENT_INDIRECT_BRANCH, pc, target, rs_reg);
        }
    }

    /// Records a MIPS `SYSCALL` instruction with `$v1` syscall ID and `$a0`.
    void on_syscall(uint32_t pc, uint32_t v1_syscall_id, uint32_t a0_arg) {
        record_unique(RTRC_EVENT_SYSCALL, pc, v1_syscall_id & 0xFFu, a0_arg);
    }

    /// Records a dynamic code overlay / IRX / IOP-to-EE code load.
    void on_overlay_load(uint32_t load_addr, uint32_t byte_size, uint32_t fnv1a_hash) {
        if (!is_enabled()) {
            return;
        }
        std::lock_guard<std::mutex> lock(mutex_);
        if (enabled_.load(std::memory_order_relaxed)) {
            (void)rtrc_writer_record(
                &writer_,
                RTRC_EVENT_OVERLAY_LOAD,
                0u,
                load_addr,
                byte_size,
                fnv1a_hash
            );
        }
    }

private:
    Pcsx2Tracer() : enabled_(false) {
        std::memset(seen_edges_, 0, sizeof(seen_edges_));
    }

    ~Pcsx2Tracer() {
        stop();
    }

    void record_unique(rtrc_event_kind_t kind, uint32_t src_pc, uint32_t dst_pc, uint32_t aux) {
        if (!is_enabled()) {
            return;
        }
        const uint64_t key = make_key(static_cast<uint8_t>(kind), src_pc, dst_pc);
        const size_t slot = static_cast<size_t>(mix64(key)) & kDedupMask;

        // Fast lock-free pre-check: if this exact edge is already cached, skip immediately.
        if (seen_edges_[slot] == key) {
            return;
        }

        std::lock_guard<std::mutex> lock(mutex_);
        if (!enabled_.load(std::memory_order_relaxed)) {
            return;
        }
        if (seen_edges_[slot] == key) {
            return;
        }
        seen_edges_[slot] = key;
        (void)rtrc_writer_record(&writer_, kind, 0u, src_pc, dst_pc, aux);
    }

    static uint64_t make_key(uint8_t kind, uint32_t src, uint32_t dst) noexcept {
        // Pack kind + src + dst into a non-zero 64-bit tag.
        const uint64_t packed =
            (static_cast<uint64_t>(kind) << 56u) ^
            (static_cast<uint64_t>(src) << 24u) ^
            static_cast<uint64_t>(dst);
        return packed == 0u ? 1u : packed;
    }

    static uint64_t mix64(uint64_t x) noexcept {
        x = (x ^ (x >> 30u)) * 0xBF58476D1CE4E5B9ULL;
        x = (x ^ (x >> 27u)) * 0x94D049BB133111EBULL;
        return x ^ (x >> 31u);
    }

    std::atomic<bool> enabled_;
    std::mutex mutex_;
    rtrc_writer_t writer_{};
    uint64_t seen_edges_[kDedupSlots];
};

} // namespace recomp_trace

#endif // RECOMP_TRACE_PCSX2_H
