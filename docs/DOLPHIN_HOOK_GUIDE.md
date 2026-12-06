# Dolphin Emulator Trace Hook Integration Guide

This guide explains how to wire **`runtime/cpp/include/recomp_trace_dolphin.h`** into a local build of [Dolphin Emulator](https://dolphin-emu.org/) to record deduplicated PowerPC Gekko / Broadway `.rtrc` traces for GameCube and Wii static recompilation (`gcn-recomp`, `wii-recomp`).

---

## Hook Points in Dolphin (`Source/Core/Core/PowerPC/Interpreter/Interpreter_Branch.cpp`)

1. Add `runtime/cpp/include` to Dolphin's CMake include paths (or link `recomp_trace_runtime`).
2. Include `#include "recomp_trace_dolphin.h"`.
3. Start/stop on boot/shutdown using `RECOMP_TRACE_OUT`:
   ```cpp
   if (const char* path = std::getenv("RECOMP_TRACE_OUT")) {
       recomp_trace::DolphinTracer::instance().start(path);
   }
   // On shutdown:
   recomp_trace::DolphinTracer::instance().stop();
   ```
4. Add 1-line hooks in `Interpreter_Branch.cpp`:
   ```cpp
   // Inside bx() when inst.LK == 1:
   recomp_trace::DolphinTracer::instance().on_bl(PC, NPC);

   // Inside bcctrx():
   if (inst.LK) {
       recomp_trace::DolphinTracer::instance().on_bctrl(PC, CTR & ~3u);
   } else {
       recomp_trace::DolphinTracer::instance().on_bctr(PC, CTR & ~3u);
   }

   // Inside bclrx() when !inst.LK:
   recomp_trace::DolphinTracer::instance().on_blr(PC);
   ```
5. Export your GameCube/Wii config and corroborated big-endian `.rodata` jump tables:
   ```bash
   recomp-trace export-gc --dol "Fire Emblem - Path of Radiance (USA).iso" \
       --trace dolphin_session.rtrc --out-dir out_gc
   ```
