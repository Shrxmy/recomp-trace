# RecompTrace Architecture

## 1. Binary Trace Format (`RTRC` v1)

Designed for zero-allocation, buffered streaming from emulator hot paths (C11) and deterministic analysis in Rust. All multi-byte integers are **little-endian**.

### Header (16 bytes)

| Offset | Size | Type | Description |
| :--- | :--- | :--- | :--- |
| `0x00` | 4 | `[u8; 4]` | Magic bytes: `RTRC` (`0x52 0x54 0x52 0x43`) |
| `0x04` | 2 | `u16` | Format version (`1`) |
| `0x06` | 2 | `u16` | Architecture ID (`0`=Generic, `1`=MIPS R5900/PS2, `2`=MIPS R4300i/N64, `3`=PowerPC Gekko, `4`=MIPS Allegrex/PSP, `5`=Cell BE/PS3) |
| `0x08` | 4 | `u32` | Reserved flags (`0`) |
| `0x0C` | 4 | `u32` | Reserved (`0`) |

### Event Record (24 bytes, fixed)

| Offset | Size | Type | Description |
| :--- | :--- | :--- | :--- |
| `0x00` | 1 | `u8` | Event kind (`1`=IndirectBranch, `2`=DirectCall, `3`=IndirectCall, `4`=FunctionReturn, `5`=OverlayLoad, `6`=Syscall, `7`=FallbackMiss) |
| `0x01` | 1 | `u8` | Flags (bit 0 = delay slot / branch-likely) |
| `0x02` | 2 | `u16` | Padding (`0`) |
| `0x04` | 8 | `u64` | `src_pc` (callsite / branch PC, or overlay load base address) |
| `0x0C` | 8 | `u64` | `dst_pc` (target PC, overlay byte length, or syscall ID) |
| `0x14` | 4 | `u32` | `aux` (register index, overlay FNV-1a hash, syscall arg0, or miss reason) |

## 2. Integrating `recomp_trace_writer.h` into PCSX2

To record a PlayStation 2 playthrough from a local PCSX2 build:

1. Include `runtime/cpp/include/recomp_trace_writer.h`.
2. Open a trace on ELF boot:
   ```c
   rtrc_writer_t g_trace;
   rtrc_writer_open(&g_trace, "pcsx2_session.rtrc", RTRC_ARCH_MIPS_R5900);
   ```
3. Emit events at four EE interpreter/dynarec hook points:
   - `JAL`: `rtrc_writer_record(&g_trace, RTRC_EVENT_DIRECT_CALL, 0, pc, target, 0);`
   - `JALR`: `rtrc_writer_record(&g_trace, RTRC_EVENT_INDIRECT_CALL, 0, pc, target, rs);`
   - `JR` (when `rs != 31`): `rtrc_writer_record(&g_trace, RTRC_EVENT_INDIRECT_BRANCH, 0, pc, target, rs);`
   - `SYSCALL`: `rtrc_writer_record(&g_trace, RTRC_EVENT_SYSCALL, 0, pc, cpuRegs.GPR.n.v1.UL[0], cpuRegs.GPR.n.a0.UL[0]);`
4. Close cleanly on shutdown:
   ```c
   rtrc_writer_close(&g_trace);
   ```

## 3. Closed-Loop Recompilation with `recomp_fallback.hpp`

When a statically recompiled binary encounters an indirect target not yet compiled:

1. The runtime calls `fallback.handle_miss(callsite_pc, target_pc)`.
2. `FallbackRuntime` deduplicates the edge in memory, writes a single `RTRC_EVENT_FALLBACK_MISS` record to `runtime_misses.rtrc`, and dispatches execution to the registered interpreter callback so gameplay continues.
3. Run `recomp-trace merge` and `recomp-trace export-ps2` to fold every newly discovered cold path directly into the next static build.
