---
description: Project rules for RecompTrace (coding voice, research discipline, elegance, and progress tracking)
---

# RecompTrace Project Rules

## 1. Code Like a Real Systems Engineer
- Write clean, idiomatic Rust and C/C++—no robotic filler or bloated abstractions.
- Keep `unsafe_code = "forbid"`, strict `clippy::pedantic`, zero warnings, and zero unnecessary third-party crate bloat in core crates.

## 2. Comment Like a Human Having Fun
- Keep comments natural, relaxed, and conversational—like a dev who actually enjoys tinkering with retro hardware (light humor or the occasional `haha` is welcome when dealing with weird PS2/MIPS quirks!).
- Focus comments on *why* something works that way (hardware quirks, ABI oddities, perf tricks), not obvious syntax.

## 3. Look Up Reputable Docs When Unsure
- Don't guess hardware specs, MIPS R5900 encodings, ELF/ISO structures, PINE opcodes, or upstream `PS2Recomp`/PCSX2 formats—scavenge reputable docs and upstream repos first.
- Always credit upstream authors (`ran-j/PS2Recomp`, PCSX2 Team, `Mr-Wiseguy/N64Recomp`, etc.) in `ACKNOWLEDGMENTS.md` and relevant headers/docs.

## 4. Elegance Above All
- Priority #1: **clean, fast, lightweight, responsive, rock-solid code with as few issues as possible**.
- Every milestone must pass `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace`.

## 5. Keep Progress Tracked
- Update the gitignored `PROGRESS.md` whenever we finish a milestone or change direction so we never lose track.
- Keep `docs/CODEBASE_GUIDE.md` up to date when adding new crates, modules, or runtime headers.
