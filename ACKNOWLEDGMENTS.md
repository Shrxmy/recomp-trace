# Acknowledgments & Attribution

RecompTrace exists to complement and empower the open-source retro emulation and static recompilation ecosystem. We explicitly recognize and thank the authors and communities whose pioneering work made this project possible:

- **[`ran-j/PS2Recomp`](https://github.com/ran-j/PS2Recomp)** — Creator of the PlayStation 2 Emotion Engine static recompiler (`ps2xAnalyzer`, `ps2xRecomp`, `ps2xRuntime`), whose TOML configuration format (`[general]`, `stubs`, `entry_points`, `[patches]`) and Ghidra CSV function table workflow RecompTrace targets for drop-in interoperability.
- **[The PCSX2 Team](https://github.com/PCSX2/pcsx2)** — Decades of open-source PlayStation 2 hardware documentation, Emotion Engine / MIPS R5900 research, and the primary emulator target for our C11 trace writer hook (`recomp_trace_writer.h`).
- **[`Mr-Wiseguy/N64Recomp`](https://github.com/N64Recomp/N64Recomp)** — Pioneer of modern console static recompilation whose architectural breakthroughs inspired the entire wave of ahead-of-time console recompilers.
- **The Broader Static Recompilation Community** — Including `hedge-dev/XenonRecomp`, `ethannicholas/gcn-recomp`, `sp00nznet/ps3recomp`, and every reverse engineer contributing to game preservation.

RecompTrace is an independent, clean-room companion toolchain and is not officially affiliated with or endorsed by the above projects.
