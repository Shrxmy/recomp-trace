# PCSX2 Trace Hook Integration Guide

This guide explains how to wire **`runtime/cpp/include/recomp_trace_pcsx2.h`** into a local build of [PCSX2](https://github.com/PCSX2/pcsx2) to record clean, deduplicated `.rtrc` traces for **`ran-j/PS2Recomp`**.

---

## Why `Pcsx2Tracer` Is Fast Enough for Real Gameplay

A PS2 game executes millions of branches per second. Writing every raw branch to disk would bottleneck emulation and generate multi-gigabyte files in seconds.

`recomp_trace::Pcsx2Tracer` solves this with:
1. A lock-free `std::atomic<bool>` fast check when tracing is disabled.
2. A **4 MiB direct-mapped edge deduplication cache** (`262,144` slots) keyed on `(kind, src_pc, dst_pc)` so repeated calls/branches are skipped in ~3 nanoseconds.
3. A **64 KiB buffered binary writer** (`recomp_trace_writer.h`) that emits 24-byte `RTRC` v1 records only for newly discovered edges.

---

## Hook Points in PCSX2 (`pcsx2/R5900OpcodeImpl.cpp`)

1. Add `runtime/cpp/include` to PCSX2's include paths (or link the `recomp_trace_runtime` CMake INTERFACE target).
2. Include `#include "recomp_trace_pcsx2.h"`.
3. Start tracing when a PS2 ELF boots (e.g., inside `VMManager::Initialize` / `ElfObject::LoadHeaders`):
   ```cpp
   if (const char* trace_path = std::getenv("RECOMP_TRACE_OUT")) {
       recomp_trace::Pcsx2Tracer::instance().start(trace_path);
   }
   ```
4. Stop tracing on VM shutdown (`VMManager::Shutdown`):
   ```cpp
   recomp_trace::Pcsx2Tracer::instance().stop();
   ```
5. Add four 1-line hooks in `pcsx2/R5900OpcodeImpl.cpp` (EE Interpreter):
   ```cpp
   // Inside JAL():
   recomp_trace::Pcsx2Tracer::instance().on_jal(cpuRegs.pc - 4, _JumpTarget_);

   // Inside JALR():
   recomp_trace::Pcsx2Tracer::instance().on_jalr(cpuRegs.pc - 4, cpuRegs.GPR.r[_Rs_].UL[0], _Rs_);

   // Inside JR():
   recomp_trace::Pcsx2Tracer::instance().on_jr(cpuRegs.pc - 4, cpuRegs.GPR.r[_Rs_].UL[0], _Rs_);

   // Inside SYSCALL():
   recomp_trace::Pcsx2Tracer::instance().on_syscall(
       cpuRegs.pc - 4,
       cpuRegs.GPR.n.v1.UL[0],
       cpuRegs.GPR.n.a0.UL[0]
   );
   ```

> **Tip:** Run PCSX2 with the EE Interpreter enabled for initial tracing (`RECOMP_TRACE_OUT=nightshade.rtrc`), play through menus and gameplay for 1–2 minutes, then feed `nightshade.rtrc` directly into `recomp-trace export-ps2`.
