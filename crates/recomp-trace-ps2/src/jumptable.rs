//! Static `.rodata` jump-table discovery & dynamic corroboration for MIPS R5900
//! indirect branches (`JR $reg`, `$reg != $ra`).
//!
//! Two complementary paths:
//! 1. **Static idiom discovery (`discover_static_jump_tables`)**: Walks back a
//!    small instruction window before each `JR $reg` looking for the classic
//!    PS2 GCC/SNC switch-table pattern (`LUI` + `ADDIU`/`ORI`/`LW` forming a
//!    `.rodata` table address, optionally bounded by `SLTIU` case count).
//! 2. **Dynamic trace corroboration (`corroborate_jump_tables`)**: Takes any
//!    dynamically observed `JR` targets from an `.rtrc` trace and expands the
//!    backing contiguous 32-bit code pointer array in `.rodata` to recover
//!    unvisited switch cases automatically.

use std::collections::{BTreeMap, BTreeSet};

use recomp_trace_core::JumpTableCandidate;

use crate::elf::Ps2Elf;

/// Maximum distance (in bytes) between an indirect branch PC and a candidate
/// switch-case target when expanding a jump table statically.
const MAX_CASE_DISTANCE: u32 = 0x0001_0000; // 64 KiB

/// Hard cap on entries expanded from a single jump table to prevent runaway
/// scans across adjacent pointer arrays.
const MAX_TABLE_ENTRIES: usize = 512;

/// How many instructions to inspect before each `JR $reg` when looking for
/// `LUI` + `ADDIU`/`ORI`/`LW` `.rodata` table addresses and `SLTIU` bounds.
const STATIC_LOOKBACK_INSNS: u32 = 24;

/// Result of discovering or corroborating a MIPS `JR` jump table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorroboratedJumpTable {
    /// Program counter of the indirect branch (`JR`) instruction.
    pub branch_pc: u32,
    /// MIPS source register (`rs`) used by `JR $rs` (feeds `base_register` in `PS2Recomp`).
    pub base_register: u8,
    /// Guest virtual address of the jump table in `.rodata` / data, if found.
    pub table_vaddr: Option<u32>,
    /// Ordered target addresses (for static `.rodata` tables, preserves exact case index order!).
    pub targets: Vec<u32>,
    /// Number of additional unvisited targets recovered statically.
    pub statically_recovered: usize,
}

/// Statically discovers MIPS R5900 `switch` jump tables by scanning backward
/// from each `JR $rs` (`rs != $ra`) site in `branch_sites` for `LUI` +
/// `ADDIU`/`ORI`/`LW` `.rodata` pointer-table bases.
pub fn discover_static_jump_tables(
    elf: &Ps2Elf,
    branch_sites: &BTreeSet<u32>,
) -> Vec<CorroboratedJumpTable> {
    let mut results = Vec::new();

    for &branch_pc in branch_sites {
        let Some(jr_word) = elf.read_u32(branch_pc) else {
            continue;
        };
        let rs = ((jr_word >> 21) & 0x1F) as u8;
        if rs == 31 {
            continue;
        }

        if let Some(found) = analyze_jr_window(elf, branch_pc, rs) {
            results.push(found);
        }
    }

    results
}

fn analyze_jr_window(elf: &Ps2Elf, branch_pc: u32, jr_reg: u8) -> Option<CorroboratedJumpTable> {
    let window_start = branch_pc.saturating_sub(STATIC_LOOKBACK_INSNS * 4);
    // Track `LUI $rt, hi` values seen in the lookback window.
    let mut lui_values: BTreeMap<u8, u32> = BTreeMap::new();
    let mut candidate_tables: Vec<u32> = Vec::new();
    let mut sltiu_bound: Option<usize> = None;

    let mut pc = window_start;
    while pc < branch_pc {
        let Some(word) = elf.read_u32(pc) else {
            pc = pc.saturating_add(4);
            continue;
        };
        let opcode = (word >> 26) & 0x3F;
        let rs = ((word >> 21) & 0x1F) as u8;
        let rt = ((word >> 16) & 0x1F) as u8;
        let imm_u16 = (word & 0xFFFF) as u16;

        match opcode {
            // SLTIU $rt, $rs, imm — classic switch bounds check (`idx < N`)!
            0x0B => {
                let bound = usize::from(imm_u16);
                if (2..=MAX_TABLE_ENTRIES).contains(&bound) {
                    sltiu_bound = Some(bound);
                }
            }
            // LUI $rt, imm
            0x0F => {
                let _ = lui_values.insert(rt, u32::from(imm_u16) << 16);
            }
            // ADDIU or LW with signed 16-bit %lo(table_addr) folded into offset
            0x09 | 0x23 => {
                if let Some(&hi) = lui_values.get(&rs) {
                    let lo = i32::from(imm_u16.cast_signed()).cast_unsigned();
                    let addr = hi.wrapping_add(lo);
                    if addr.trailing_zeros() >= 2 && is_readable_data_addr(elf, addr) {
                        candidate_tables.push(addr);
                    }
                }
            }
            // ORI $rt, $rs, imm (unsigned 16-bit low half)
            0x0D => {
                if let Some(&hi) = lui_values.get(&rs) {
                    let addr = hi | u32::from(imm_u16);
                    if addr.trailing_zeros() >= 2 && is_readable_data_addr(elf, addr) {
                        candidate_tables.push(addr);
                    }
                }
            }
            _ => {}
        }

        pc = pc.saturating_add(4);
    }

    // Evaluate candidate table bases in reverse order (closest to the JR first).
    let limit = sltiu_bound.unwrap_or(MAX_TABLE_ENTRIES);
    for table_addr in candidate_tables.into_iter().rev() {
        let targets = read_contiguous_jump_table(elf, branch_pc, table_addr, limit);
        if targets.len() >= 2 {
            let count = targets.len();
            return Some(CorroboratedJumpTable {
                branch_pc,
                base_register: jr_reg,
                table_vaddr: Some(table_addr),
                targets,
                statically_recovered: count,
            });
        }
    }

    None
}

fn read_contiguous_jump_table(
    elf: &Ps2Elf,
    branch_pc: u32,
    table_vaddr: u32,
    max_entries: usize,
) -> Vec<u32> {
    let mut targets = Vec::new();
    for i in 0..max_entries.min(MAX_TABLE_ENTRIES) {
        let off = u32::try_from(i * 4).unwrap_or(0);
        let Some(entry) = elf.read_u32(table_vaddr.saturating_add(off)) else {
            break;
        };
        if is_plausible_case_target(elf, branch_pc, entry) {
            targets.push(entry);
        } else {
            break;
        }
    }
    targets
}

fn is_readable_data_addr(elf: &Ps2Elf, addr: u32) -> bool {
    elf.segments
        .iter()
        .any(|s| addr >= s.vaddr && addr < s.file_end_vaddr())
}

/// Corroborates every dynamically observed [`JumpTableCandidate`] against
/// `elf`'s loadable segments, expanding contiguous 32-bit code pointer tables
/// to recover unvisited switch cases.
pub fn corroborate_jump_tables(
    elf: &Ps2Elf,
    candidates: &[JumpTableCandidate],
) -> Vec<CorroboratedJumpTable> {
    candidates
        .iter()
        .filter_map(|cand| {
            let branch_pc = u32::try_from(cand.branch_pc).ok()?;
            Some(corroborate_single(elf, branch_pc, &cand.targets))
        })
        .collect()
}

/// Merges statically discovered jump tables with dynamically corroborated ones
/// (keyed by `branch_pc`, preferring the richer target list on collisions).
pub fn merge_jump_tables(
    static_tables: Vec<CorroboratedJumpTable>,
    dynamic_tables: Vec<CorroboratedJumpTable>,
) -> Vec<CorroboratedJumpTable> {
    let mut by_branch: BTreeMap<u32, CorroboratedJumpTable> = BTreeMap::new();
    for jt in static_tables {
        let _ = by_branch.insert(jt.branch_pc, jt);
    }
    for jt in dynamic_tables {
        match by_branch.get(&jt.branch_pc) {
            Some(existing) if existing.targets.len() >= jt.targets.len() => {}
            _ => {
                let _ = by_branch.insert(jt.branch_pc, jt);
            }
        }
    }
    by_branch.into_values().collect()
}

fn corroborate_single(
    elf: &Ps2Elf,
    branch_pc: u32,
    observed_u64: &[u64],
) -> CorroboratedJumpTable {
    let jr_reg = elf
        .read_u32(branch_pc)
        .map_or(2, |w| ((w >> 21) & 0x1F) as u8);

    let observed: BTreeSet<u32> = observed_u64
        .iter()
        .filter_map(|&t| u32::try_from(t).ok())
        .filter(|&t| is_valid_code_target(elf, t))
        .collect();

    if observed.is_empty() {
        return CorroboratedJumpTable {
            branch_pc,
            base_register: jr_reg,
            table_vaddr: None,
            targets: Vec::new(),
            statically_recovered: 0,
        };
    }

    let mut best_table_addr: Option<u32> = None;
    let mut best_targets: BTreeSet<u32> = observed.clone();
    let mut best_match_count: usize = 0;

    for seg in &elf.segments {
        if seg.data.len() < 8 {
            continue;
        }
        let word_count = seg.data.len() / 4;
        let mut idx = 0usize;

        while idx < word_count {
            let Some(word) = read_seg_word(&seg.data, idx) else {
                break;
            };
            if !observed.contains(&word) {
                idx += 1;
                continue;
            }

            let mut start = idx;
            while start > 0 && idx - start < MAX_TABLE_ENTRIES {
                let prev = start - 1;
                match read_seg_word(&seg.data, prev) {
                    Some(w) if is_plausible_case_target(elf, branch_pc, w) => start = prev,
                    _ => break,
                }
            }

            let mut end = idx + 1;
            while end < word_count && end - start < MAX_TABLE_ENTRIES {
                match read_seg_word(&seg.data, end) {
                    Some(w) if is_plausible_case_target(elf, branch_pc, w) => end += 1,
                    _ => break,
                }
            }

            let mut candidate_set = BTreeSet::new();
            let mut matched_observed = 0usize;
            for pos in start..end {
                if let Some(w) = read_seg_word(&seg.data, pos) {
                    let _ = candidate_set.insert(w);
                    if observed.contains(&w) {
                        matched_observed += 1;
                    }
                }
            }

            if (end - start) >= 2
                && (matched_observed > best_match_count
                    || (matched_observed == best_match_count
                        && candidate_set.len() > best_targets.len()))
            {
                best_match_count = matched_observed;
                let offset_bytes = u32::try_from(start * 4).unwrap_or(0);
                best_table_addr = Some(seg.vaddr.saturating_add(offset_bytes));
                best_targets = observed.union(&candidate_set).copied().collect();
            }

            idx = end;
        }
    }

    let statically_recovered = best_targets.len().saturating_sub(observed.len());
    CorroboratedJumpTable {
        branch_pc,
        base_register: jr_reg,
        table_vaddr: best_table_addr,
        targets: best_targets.into_iter().collect(),
        statically_recovered,
    }
}

fn read_seg_word(data: &[u8], word_index: usize) -> Option<u32> {
    let off = word_index.checked_mul(4)?;
    let slice = data.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn is_valid_code_target(elf: &Ps2Elf, addr: u32) -> bool {
    addr.trailing_zeros() >= 2 && elf.is_executable_addr(addr)
}

fn is_plausible_case_target(elf: &Ps2Elf, branch_pc: u32, target: u32) -> bool {
    is_valid_code_target(elf, target) && target.abs_diff(branch_pc) <= MAX_CASE_DISTANCE
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::ElfSegment;

    #[test]
    fn recovers_unvisited_switch_cases_from_rodata_table() {
        let code_seg = ElfSegment {
            vaddr: 0x0010_0000,
            offset: 0,
            filesz: 0x100,
            memsz: 0x100,
            flags: 5,
            data: vec![0u8; 0x100],
        };

        let mut rodata = Vec::new();
        rodata.extend_from_slice(&0x0000_0000u32.to_le_bytes());
        for target in [0x0010_0040u32, 0x0010_0050, 0x0010_0060, 0x0010_0070] {
            rodata.extend_from_slice(&target.to_le_bytes());
        }
        rodata.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());

        let rodata_seg = ElfSegment {
            vaddr: 0x0020_0000,
            offset: 0x100,
            filesz: u32::try_from(rodata.len()).unwrap_or(0),
            memsz: u32::try_from(rodata.len()).unwrap_or(0),
            flags: 4,
            data: rodata,
        };

        let elf = Ps2Elf {
            entry_point: 0x0010_0000,
            segments: vec![code_seg, rodata_seg],
            function_symbols: Vec::new(),
            init_fini_targets: Vec::new(),
        };

        let candidates = vec![JumpTableCandidate {
            branch_pc: 0x0010_0020,
            targets: vec![0x0010_0040, 0x0010_0060],
        }];

        let corroborated = corroborate_jump_tables(&elf, &candidates);
        assert_eq!(corroborated.len(), 1);
        assert_eq!(corroborated[0].table_vaddr, Some(0x0020_0004));
        assert_eq!(
            corroborated[0].targets,
            vec![0x0010_0040, 0x0010_0050, 0x0010_0060, 0x0010_0070]
        );
        assert_eq!(corroborated[0].statically_recovered, 2);
    }

    #[test]
    fn discovers_static_mips_switch_table_without_trace() {
        // Code at 0x00100000:
        //   0x00100000: sltiu $at, $a0, 3       (0x2C810003)
        //   0x00100004: lui   $v1, 0x0020       (0x3C030020)
        //   0x00100008: addiu $v1, $v1, 0x0000  (0x24630000 -> 0x00200000)
        //   0x0010000C: jr    $v0               (0x00400008 -> rs = 2)
        let mut code = vec![0u8; 0x100];
        let insns = [0x2C81_0003u32, 0x3C03_0020, 0x2463_0000, 0x0040_0008];
        for (i, w) in insns.iter().enumerate() {
            code[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }

        let code_seg = ElfSegment {
            vaddr: 0x0010_0000,
            offset: 0,
            filesz: 0x100,
            memsz: 0x100,
            flags: 5,
            data: code,
        };

        let mut rodata = Vec::new();
        for target in [0x0010_0020u32, 0x0010_0030, 0x0010_0040, 0x0010_0050] {
            rodata.extend_from_slice(&target.to_le_bytes());
        }
        let rodata_seg = ElfSegment {
            vaddr: 0x0020_0000,
            offset: 0x100,
            filesz: u32::try_from(rodata.len()).unwrap_or(0),
            memsz: u32::try_from(rodata.len()).unwrap_or(0),
            flags: 4,
            data: rodata,
        };

        let elf = Ps2Elf {
            entry_point: 0x0010_0000,
            segments: vec![code_seg, rodata_seg],
            function_symbols: Vec::new(),
            init_fini_targets: Vec::new(),
        };

        let mut sites = BTreeSet::new();
        let _ = sites.insert(0x0010_000C);

        let found = discover_static_jump_tables(&elf, &sites);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].table_vaddr, Some(0x0020_0000));
        assert_eq!(found[0].base_register, 2);
        // Bounded to 3 cases by `sltiu $at, $a0, 3`!
        assert_eq!(found[0].targets, vec![0x0010_0020, 0x0010_0030, 0x0010_0040]);
    }
}
