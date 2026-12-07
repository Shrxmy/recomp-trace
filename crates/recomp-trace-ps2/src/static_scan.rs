//! Static MIPS R5900 pre-pass scanner for PlayStation 2 executables.
//!
//! Scans all executable `PT_LOAD` segments to extract:
//! - Direct `JAL` call targets (baseline static function table)
//! - Indirect branch (`JR $reg`, `$reg != $ra`) and indirect call (`JALR`) sites
//! - Canonical EE BIOS syscall wrapper functions (`addiu/ori $v1, $zero, imm; syscall`)
//!
//! Combining this static baseline with dynamic runtime traces enables exact
//! indirect-site coverage reporting (e.g., how many `JR`/`JALR` sites have been
//! resolved by traces).

use std::collections::{BTreeMap, BTreeSet};

use crate::elf::Ps2Elf;
use crate::syscall::{decode_load_v1_imm, ee_syscall_name, is_mips_jr_ra, is_mips_syscall};

/// Summary of static control-flow features extracted directly from a PS2 ELF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticScanReport {
    /// Total executable code bytes scanned.
    pub code_bytes: u64,
    /// Direct function call targets discovered via `JAL` instructions.
    pub direct_call_targets: BTreeSet<u32>,
    /// Program counters of all `JR $reg` (non-`$ra`) indirect branch instructions.
    pub indirect_branch_sites: BTreeSet<u32>,
    /// Program counters of all `JALR` indirect call instructions.
    pub indirect_call_sites: BTreeSet<u32>,
    /// Stripped EE BIOS syscall wrappers found statically (`wrapper_addr -> handler_name`).
    pub syscall_wrappers: BTreeMap<u32, String>,
}

/// Scans all executable `PT_LOAD` segments of `elf` for MIPS R5900 call targets,
/// indirect branch/call sites, and canonical EE BIOS syscall wrappers.
pub fn scan_ps2_elf(elf: &Ps2Elf) -> StaticScanReport {
    let mut code_bytes = 0u64;
    let mut direct_call_targets = BTreeSet::new();
    let mut indirect_branch_sites = BTreeSet::new();
    let mut indirect_call_sites = BTreeSet::new();
    let mut syscall_wrappers = BTreeMap::new();

    for seg in &elf.segments {
        if !seg.is_executable() {
            continue;
        }
        code_bytes = code_bytes.saturating_add(u64::from(seg.filesz));

        let word_count = seg.data.len() / 4;
        for i in 0..word_count {
            let off = i * 4;
            let pc = seg.vaddr.saturating_add(u32::try_from(off).unwrap_or(0));
            let Some(word) = seg.read_u32(pc) else {
                continue;
            };

            let opcode = (word >> 26) & 0x3F;
            let funct = word & 0x3F;

            // JAL (opcode = 0x03)
            if opcode == 0x03 {
                let target = (pc.saturating_add(4) & 0xF000_0000) | ((word & 0x03FF_FFFF) << 2);
                if elf.is_executable_addr(target) {
                    let _ = direct_call_targets.insert(target);
                }
            } else if opcode == 0x00 && funct == 0x08 {
                // JR rs (opcode = 0, funct = 0x08); exclude return `jr $ra` (rs == 31).
                let rs = (word >> 21) & 0x1F;
                if rs != 31 {
                    let _ = indirect_branch_sites.insert(pc);
                }
            } else if opcode == 0x00 && funct == 0x09 {
                // JALR rd, rs (opcode = 0, funct = 0x09)
                let _ = indirect_call_sites.insert(pc);
            } else if is_mips_syscall(word) && pc >= seg.vaddr.saturating_add(4) {
                // Only treat `addiu/ori $v1, $zero, N; syscall; jr $ra` as a standalone
                // syscall wrapper function; inline syscalls (like PS2SDK crt0's
                // InitMainThread / InitHeap / FlushCache) fall through instead of returning!
                let prev_pc = pc - 4;
                let next_is_jr_ra = seg
                    .read_u32(pc.saturating_add(4))
                    .is_some_and(is_mips_jr_ra);
                if next_is_jr_ra {
                    if let Some(imm) = seg.read_u32(prev_pc).and_then(decode_load_v1_imm) {
                        if let Some(name) = ee_syscall_name(u64::from(imm)) {
                            let _ = syscall_wrappers.insert(prev_pc, name.to_string());
                        }
                    }
                }
            }
        }
    }

    StaticScanReport {
        code_bytes,
        direct_call_targets,
        indirect_branch_sites,
        indirect_call_sites,
        syscall_wrappers,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::build_synthetic_ps2_elf;

    #[test]
    fn scans_jal_jr_jalr_and_syscall_wrappers() {
        // 0x00100000: jal 0x00100020 (0x0C040008)
        // 0x00100004: nop
        // 0x00100008: jalr $ra, $t9 (rs=25, rd=31, funct=9 -> 0x0320F809)
        // 0x0010000C: nop
        // 0x00100010: jr $v0 (rs=2, funct=8 -> 0x00400008)
        // 0x00100014: nop
        // 0x00100018: jr $ra (0x03E00008)
        // 0x0010001C: nop
        // 0x00100020: addiu $v1, $zero, 0x77 (SifSetDma)
        // 0x00100024: syscall
        // 0x00100028: jr $ra
        // 0x0010002C: nop
        let words = [
            0x0C04_0008,
            0x0000_0000,
            0x0320_F809,
            0x0000_0000,
            0x0040_0008,
            0x0000_0000,
            0x03E0_0008,
            0x0000_0000,
            0x2403_0077,
            0x0000_000C,
            0x03E0_0008,
            0x0000_0000,
        ];
        let raw = build_synthetic_ps2_elf(0x0010_0000, 0x0010_0000, &words);
        let elf = Ps2Elf::parse(&raw);
        assert!(elf.is_ok());

        if let Ok(elf) = elf {
            let report = scan_ps2_elf(&elf);
            assert!(report.direct_call_targets.contains(&0x0010_0020));
            assert!(report.indirect_call_sites.contains(&0x0010_0008));
            assert!(report.indirect_branch_sites.contains(&0x0010_0010));
            assert!(!report.indirect_branch_sites.contains(&0x0010_0018));
            assert_eq!(
                report.syscall_wrappers.get(&0x0010_0020).map(String::as_str),
                Some("SifSetDma")
            );
        }
    }
}
