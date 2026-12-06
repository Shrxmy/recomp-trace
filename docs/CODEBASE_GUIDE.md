# Codebase & Directory Guide

This guide explains what every folder and file in **RecompTrace** does and how data flows through the project.

---

## Top-Level Directory Map

```text
staticRecompiler/
├── Cargo.toml                 # Rust workspace manifest + strict shared lints
├── rustfmt.toml               # Formatting rules (100-col width, grouped imports)
├── .editorconfig              # Cross-editor indentation & line-ending rules
├── .gitignore                 # Ignores build artifacts, traces, demo_out/, and PROGRESS.md
├── README.md                  # Project overview, architecture diagram, and quickstart
├── ACKNOWLEDGMENTS.md         # Attribution to ran-j/PS2Recomp, PCSX2, N64Recomp, etc.
├── PROGRESS.md                # (Gitignored) Local session-by-session work tracker
├── docs/                      # Technical specifications & developer guides
│   ├── ARCHITECTURE.md        # RTRC v1 binary wire spec & PCSX2/fallback integration guide
│   ├── CODEBASE_GUIDE.md      # This file — map of folders, crates, and responsibilities
│   ├── PCSX2_HOOK_GUIDE.md    # Drop-in PCSX2 EE interpreter hook instructions
│   └── DOLPHIN_HOOK_GUIDE.md  # Drop-in Dolphin PowerPC interpreter hook instructions
├── crates/                    # Rust workspace crates (zero third-party dependencies)
│   ├── recomp-trace-format/   # Binary (RTRC) + JSONL trace codecs
│   ├── recomp-trace-core/     # Console-agnostic trace DB, merging, CFG & overlay analysis
│   ├── recomp-trace-ps2/      # PS2 ELF32, ISO9660, jump-table corroborator, PINE IPC, R5900 fallback, PS2Recomp exporter
│   ├── recomp-trace-gc/       # GameCube/Wii DOL & GCM ISO extractor, PowerPC Gekko scanner, big-endian jump-table corroborator
│   ├── recomp-trace-ffi/      # Thin C-ABI staticlib/cdylib bridge for C++ runtimes
│   └── recomp-trace-cli/      # Command-line binary (`recomp-trace`)
└── runtime/                   # Native C/C++ integration headers for emulators & runtimes
    └── cpp/
        ├── CMakeLists.txt     # Header-only INTERFACE target (`recomp_trace_runtime`)
        └── include/
            ├── recomp_trace_writer.h  # Buffered C11 `.rtrc` writer for emulator hooks
            ├── recomp_trace_pcsx2.h   # Deduplicating PCSX2 EE R5900 trace hook
            ├── recomp_trace_dolphin.h # Deduplicating Dolphin PowerPC Gekko/Broadway trace hook
            ├── recomp_fallback.hpp    # C++17 cold-path fallback & miss recorder
            └── recomp_r5900_ffi.h     # C header matching `recomp-trace-ffi` staticlib/cdylib
```

---

## Crate-by-Crate Breakdown

### 1. `crates/recomp-trace-format` — Wire Format & Codecs
**Role:** Defines the console-agnostic data model shared across all tools and languages.
- `src/lib.rs` — Core enums and structs: `Architecture`, `TraceHeader`, `EventKind`, `TraceEvent`, `TraceFile`.
- `src/binary.rs` — Little-endian `RTRC` v1 binary encoder/decoder (16-byte header + fixed 24-byte event records). Must stay bit-exact with `runtime/cpp/include/recomp_trace_writer.h`.
- `src/jsonl.rs` — Human-readable `.jsonl` encoder/decoder for debugging, diffing, and scripting.
- `src/error.rs` — Typed `FormatError` definitions (`InvalidMagic`, `TruncatedRecord`, `InvalidJsonLine`, etc.).

### 2. `crates/recomp-trace-core` — Trace Database & Control-Flow Analysis
**Role:** Turns raw, multi-gigabyte execution logs into a compact, deterministic control-flow knowledge base.
- `src/lib.rs`:
  - `TraceDatabase` — Ingests one or more `TraceFile`s (from emulator sessions and/or runtime fallback miss logs), enforces architecture compatibility, and deduplicates events into sorted `BTreeMap`/`BTreeSet` tables.
  - `TraceDatabase::analyze()` — Produces an `AnalysisReport` containing discovered function entries, indirect entry points (`JALR` / `FallbackMiss`), jump-table candidates (`JR`), dynamic overlay regions, and syscall sites.
  - `TraceDatabase::to_deduplicated_trace()` — Emits a minimal canonical `.rtrc` trace for `recomp-trace merge`.

### 3. `crates/recomp-trace-ps2` — PlayStation 2 (MIPS R5900) Specialization
**Role:** Fuses dynamic trace facts with static PS2 ELF32 binaries (or ISO9660 disc images) and exports drop-in `ran-j/PS2Recomp` artifacts.
- `src/elf.rs` — Safe (`forbid(unsafe_code)`) ELF32 little-endian MIPS parser (`PT_LOAD` segments, `.symtab`/`.strtab` symbols when unstripped, instruction reader `read_u32(vaddr)`), plus `build_synthetic_ps2_elf()` for tests/demos.
- `src/iso.rs` — Zero-dependency ISO9660 reader that parses `SYSTEM.CNF` (`BOOT2 = cdrom0:\...`) and extracts the main PS2 boot ELF directly from `.iso` disc images.
- `src/static_scan.rs` — Static MIPS R5900 pre-pass scanning executable segments for `JAL` targets, indirect `JR`/`JALR` sites, and canonical EE BIOS syscall wrappers.
- `src/jumptable.rs` — Static `.rodata` jump-table corroborator that expands dynamically observed `JR` targets to recover unvisited switch cases automatically.
- `src/pine.rs` — Zero-dependency PCSX2 PINE IPC TCP client (`127.0.0.1:28011`) with batched `MsgRead64` reads and a live `OverlayMonitor`.
- `src/r5900_fallback.rs` — Lightweight, trace-recording MIPS R5900 cold-path fallback interpreter (handles MIPS branch delay slots, R5900 3-operand `MULT`/`MULTU`, 64-bit integer ops, and logs dynamic edges straight into `TraceDatabase`).
- `src/syscall.rs` — MIPS R5900 instruction matchers (`jr $ra`, `syscall`, `addiu/ori $v1, $zero, imm`) and a lookup table of PlayStation 2 EE BIOS syscall numbers (`SetGsCrt`, `SifSetDma`, `CreateThread`, etc.).
- `src/ps2recomp.rs` — Fuses ELF symbols, static pre-pass, trace-discovered entries, `jr $ra` boundary scans, jump-table corroboration, and syscall patterns to generate `recomp_trace_functions.csv` and `ps2recomp.toml`.

### 4. `crates/recomp-trace-gc` — GameCube / Wii (PowerPC Gekko / Broadway) Specialization
**Role:** Brings RecompTrace's hybrid static+dynamic pipeline to Nintendo's big-endian PowerPC consoles.
- `src/dol.rs` — Zero-dependency `.dol` binary parser and GameCube `.iso`/`.gcm` `main.dol` extractor (reads Game ID, title, `0xC2339F3D` magic, and `0x0420` DOL offset).
- `src/ppc_scan.rs` — Static PowerPC pre-pass (`bl`, `bctr`, `bctrl`, `sc`) + big-endian `.rodata` jump-table corroborator.
- `src/gcn_export.rs` — Exports `gcn_recomp.toml` and `recomp_trace_gc_functions.csv` (`blr`-bounded function splits).

### 5. `crates/recomp-trace-ffi` — Thin C-ABI Bridge (`staticlib` + `cdylib`)
**Role:** Exposes RecompTrace's safe Rust `R5900FallbackCpu` and `TraceDatabase` to C/C++ statically recompiled runtimes (`ran-j/PS2Recomp`) via `runtime/cpp/include/recomp_r5900_ffi.h`. All `unsafe` is strictly isolated to pointer validation at the FFI boundary.

### 6. `crates/recomp-trace-cli` — User-Facing CLI (`recomp-trace`)
**Role:** Ties all crates together into a single ergonomic binary.
- `src/main.rs` — Implements seven subcommands:
  - `inspect` — Prints a summary of any `.rtrc` or `.jsonl` file.
  - `merge` — Deduplicates and combines multiple `.rtrc`/`.jsonl` traces into one file.
  - `scan-ps2` — Runs the static MIPS R5900 pre-pass on a `.elf` or `.iso` and optionally exports starter `PS2Recomp` configs.
  - `scan-gc` — Runs the static PowerPC Gekko pre-pass on a `.dol` or GameCube `.iso`/`.gcm` and optionally exports starter configs.
  - `export-gc` — Fuses a GameCube/Wii `.dol` or `.iso` with Dolphin `.rtrc`/`.jsonl` traces and exports `gcn_recomp.toml` + `recomp_trace_gc_functions.csv`.
  - `coverage` — Compares all static `JR`/`JALR` indirect sites in an ELF/ISO against traced + `.rodata`-corroborated targets and prints coverage stats.
  - `trace-pcsx2` — Connects to a running `pcsx2-qt.exe` via PINE IPC to inspect live game metadata and monitor EE RAM overlay loads.
  - `export-ps2` — Produces `ps2recomp.toml` + `recomp_trace_functions.csv` from an ELF/ISO + trace(s).
  - `demo` — Generates a synthetic PS2 ELF and sample traces and runs the entire pipeline end-to-end.

---

## Native C/C++ Runtime (`runtime/cpp`)

### `runtime/cpp/include/recomp_trace_writer.h`
- **Language:** Pure C11 (compatible with C++17). Zero external dependencies.
- **Role:** Drops into an emulator's CPU execution path (such as PCSX2's EE interpreter/dynarec) to stream `RTRC` v1 records through a 64 KiB buffer with minimal runtime overhead.

### `runtime/cpp/include/recomp_fallback.hpp`
- **Language:** C++17 header-only.
- **Role:** Drops into a statically recompiled game runtime (such as `ps2xRuntime` from `ran-j/PS2Recomp`). When static indirect dispatch misses, `FallbackRuntime::handle_miss(callsite_pc, target_pc)` logs the unique edge once into a `.rtrc` miss log and delegates execution to a pluggable interpreter callback so the game keeps running.

---

## End-to-End Data Flow

1. **Record:** Emulator (PCSX2 + `recomp_trace_writer.h`) writes `session.rtrc`.
2. **Merge:** `recomp-trace merge` deduplicates one or more emulator traces + any `runtime_misses.rtrc` files.
3. **Export:** `recomp-trace export-ps2` combines `game.elf` + merged trace -> `ps2recomp.toml` + `recomp_trace_functions.csv`.
4. **Recompile:** Feed `ps2recomp.toml` into `ran-j/PS2Recomp` to generate native C++.
5. **Close the Loop:** If a cold path is hit while playing the recompiled build, `recomp_fallback.hpp` logs it to `runtime_misses.rtrc` -> repeat from Step 2.
