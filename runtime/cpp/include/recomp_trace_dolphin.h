/*
 * RecompTrace — Drop-In Dolphin PowerPC (Gekko / Broadway) Trace Hook
 *
 * Designed to be included in Dolphin's PowerPC interpreter/JIT branch handlers
 * to record unique `bl`, `bctr`, `bctrl`, `blr`, and `sc` edges into an
 * `RTRC` v1 binary trace (RTRC_ARCH_POWERPC_GEKKO = 3).
 *
 * Uses the same 4 MiB direct-mapped deduplication cache as `recomp_trace_pcsx2.h`
 * so 60fps GameCube / Wii gameplay only flushes unique control-flow edges.
 *
 * Credit: Designed for use with Dolphin Emulator (https://dolphin-emu.org/).
 * License: MIT
 */

#ifndef RECOMP_TRACE_DOLPHIN_H
#define RECOMP_TRACE_DOLPHIN_H

#include <atomic>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>

#include "recomp_trace_writer.h"

namespace recomp_trace {

/// Fast, in-process deduplicating PowerPC Gekko/Broadway tracer for Dolphin.
class DolphinTracer {
public:
    static constexpr size_t kDedupSlots = 1u << 18u;
    static constexpr size_t kDedupMask = kDedupSlots - 1u;

    static DolphinTracer &instance() noexcept {
        static DolphinTracer tracer;
        return tracer;
    }

    /// Starts recording a new GameCube / Wii trace to `output_path`.
    bool start(const std::string &output_path) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (enabled_.load(std::memory_order_relaxed)) {
            (void)rtrc_writer_close(&writer_);
            enabled_.store(false, std::memory_order_release);
        }
        std::memset(seen_edges_, 0, sizeof(seen_edges_));
        if (rtrc_writer_open(&writer_, output_path.c_str(), RTRC_ARCH_POWERPC_GEKKO) != 0) {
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

    bool is_enabled() const noexcept {
        return enabled_.load(std::memory_order_acquire);
    }

    /// Records a PowerPC `bl` direct call.
    void on_bl(uint32_t pc, uint32_t target) {
        record_unique(RTRC_EVENT_DIRECT_CALL, pc, target, 0u);
    }

    /// Records a PowerPC `bctrl` indirect call (C++ vtable / function pointer).
    void on_bctrl(uint32_t pc, uint32_t ctr_target) {
        record_unique(RTRC_EVENT_INDIRECT_CALL, pc, ctr_target, 9u);
    }

    /// Records a PowerPC `bctr` indirect branch (switch jump table / tail call).
    void on_bctr(uint32_t pc, uint32_t ctr_target) {
        record_unique(RTRC_EVENT_INDIRECT_BRANCH, pc, ctr_target, 9u);
    }

    /// Records a PowerPC `blr` function return.
    void on_blr(uint32_t pc) {
        record_unique(RTRC_EVENT_FUNCTION_RETURN, pc, 0u, 8u);
    }

    /// Records a PowerPC `sc` syscall.
    void on_sc(uint32_t pc, uint32_t r0_id) {
        record_unique(RTRC_EVENT_SYSCALL, pc, r0_id, 0u);
    }

private:
    DolphinTracer() : enabled_(false) {
        std::memset(seen_edges_, 0, sizeof(seen_edges_));
    }

    ~DolphinTracer() {
        stop();
    }

    void record_unique(rtrc_event_kind_t kind, uint32_t src_pc, uint32_t dst_pc, uint32_t aux) {
        if (!is_enabled()) {
            return;
        }
        const uint64_t key = make_key(static_cast<uint8_t>(kind), src_pc, dst_pc);
        const size_t slot = static_cast<size_t>(mix64(key)) & kDedupMask;
        if (seen_edges_[slot] == key) {
            return;
        }
        std::lock_guard<std::mutex> lock(mutex_);
        if (!enabled_.load(std::memory_order_relaxed) || seen_edges_[slot] == key) {
            return;
        }
        seen_edges_[slot] = key;
        (void)rtrc_writer_record(&writer_, kind, 0u, src_pc, dst_pc, aux);
    }

    static uint64_t make_key(uint8_t kind, uint32_t src, uint32_t dst) noexcept {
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

#endif // RECOMP_TRACE_DOLPHIN_H
