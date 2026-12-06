# RecompTrace

**Hybrid Trace-Guided Static Recompilation Bridge & Cold-Path Fallback Runtime**

RecompTrace eliminates the #1 bottleneck in retro console static recompilation: weeks of manual reverse-engineering per game to recover indirect jump tables, vtable function pointers, dynamic overlays, and stripped SDK stubs.

Instead of guessing control flow purely statically, RecompTrace captures lightweight runtime execution traces from an emulator (starting with **PCSX2** for PlayStation 2) and cold-path misses from a recompiled binary, fuses them with the guest ELF binary, and exports **drop-in configuration and function maps** for [`ran-j/PS2Recomp`](https://github.com/ran-j/PS2Recomp).

```
┌───────────────────────────┐        ┌────────────────────────────────────┐
│  PCSX2 / Emulator Hook    │        │  Recompiled Runtime Fallback Shim  │
│  (recomp_trace_writer.h)  │        │  (recomp_fallback.hpp)             │
└─────────────┬─────────────┘        └─────────────────┬──────────────────┘
              │ .rtrc (24B/event)                      │ miss log (.rtrc)
              └──────────────────┬─────────────────────┘
                                 ▼
                  ┌─────────────────────────────┐
                  │  recomp-trace (Rust Core)   │
                  │  • Deduplicate & Merge      │
                  │  • Indirect CFG / Jump Tabs │
                  │  • EE Syscall Stub Matcher  │
                  │  • Overlay Lifecycle Map    │
                  └──────────────┬──────────────┘
                                 ▼
              ┌─────────────────────────────────────┐
              │  Drop-in ran-j/PS2Recomp Artifacts  │
              │  • ps2recomp.toml                   │
              │  • recomp_trace_functions.csv       │
              └─────────────────────────────────────┘
```

## Workspace Layout

| Path | Language | Purpose |
| :--- | :--- | :--- |
| `crates/recomp-trace-format` | Rust | Console-agnostic `RTRC` v1 binary + JSONL trace codecs (zero third-party deps) |
| `crates/recomp-trace-core` | Rust | Deterministic trace ingestion, merging, indirect branch/call & overlay recovery |
| `crates/recomp-trace-ps2` | Rust | Safe ELF32 MIPS parser, PS2 EE BIOS syscall recognizer, `PS2Recomp` exporter |
| `crates/recomp-trace-cli` | Rust | `recomp-trace` CLI (`inspect`, `merge`, `export-ps2`, `demo`) |
| `runtime/cpp` | C11 / C++17 | Zero-dependency emulator trace writer (`recomp_trace_writer.h`) & fallback runtime (`recomp_fallback.hpp`) |
| `docs/ARCHITECTURE.md` | Markdown | Wire format specification & PCSX2 integration guide |
| `ACKNOWLEDGMENTS.md` | Markdown | Credits and attribution to upstream emulation & recompilation projects |

## Quickstart

```bash
# Build and run all unit tests
cargo test --workspace

# Run the self-contained end-to-end PlayStation 2 demo
cargo run -p recomp-trace-cli -- demo --out-dir demo_out

# Inspect a recorded binary or JSONL trace
cargo run -p recomp-trace-cli -- inspect demo_out/pcsx2_session.rtrc

# Merge an emulator trace with runtime fallback misses
cargo run -p recomp-trace-cli -- merge -o demo_out/merged.rtrc \
    demo_out/pcsx2_session.rtrc demo_out/runtime_misses.jsonl

# Export drop-in ran-j/PS2Recomp configuration
cargo run -p recomp-trace-cli -- export-ps2 \
    --elf demo_out/synthetic_ps2.elf \
    --trace demo_out/merged.rtrc \
    --out-dir demo_out
```

## Engineering Standards

- `#![forbid(unsafe_code)]` across all Rust crates.
- Zero external crate dependencies in core crates for fast, reproducible builds.
- Strict Clippy pedantic lints (`unwrap_used`, `expect_used`, and `panic` denied).
- Bit-exact wire parity between the C11 header (`recomp_trace_writer.h`) and Rust binary codec (`recomp-trace-format`).

## Credits & Acknowledgments

RecompTrace builds on the trailblazing work of the open-source emulation and static recompilation communities—especially **`ran-j/PS2Recomp`**, the **PCSX2 Team**, and **`Mr-Wiseguy/N64Recomp`**. See [`ACKNOWLEDGMENTS.md`](ACKNOWLEDGMENTS.md) for full attribution.

## License

MIT — see [`Cargo.toml`](Cargo.toml).
