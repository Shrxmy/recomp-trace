//! Static `.rodata` jump-table corroboration for MIPS R5900 indirect branches.
//!
//! When a runtime trace observes even a subset of switch-case targets for a
//! `JR $reg` instruction, the full compiled jump table typically sits as a
//! contiguous array of 32-bit virtual code pointers in the ELF's data
//! segments. Scanning for those arrays recovers unvisited switch cases
//! automatically without manual Ghidra inspection.

use std::collections::BTreeSet;

use recomp_trace_core::JumpTableCandidate;

use crate::elf::Ps2Elf;

/// Maximum distance (in bytes) between an indirect branch PC and a candidate
/// switch-case target when expanding a jump table statically.
const MAX_CASE_DISTANCE: u32 = 0x0001_0000; // 64 KiB

/// Hard cap on entries expanded from a single jump table to prevent runaway
/// scans across adjacent pointer arrays.
const MAX_TABLE_ENTRIES: usize = 512;

/// Result of corroborating a dynamically observed indirect branch against
/// static ELF data segments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorroboratedJumpTable {
    /// Program counter of the indirect branch (`JR`) instruction.
    pub branch_pc: u32,
    /// Guest virtual address of the jump table in `.rodata` / data, if found.
    pub table_vaddr: Option<u32>,
    /// All target addresses (union of dynamically observed + statically expanded).
    pub targets: Vec<u32>,
    /// Number of additional unvisited targets recovered statically.
    pub statically_recovered: usize,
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

fn corroborate_single(
    elf: &Ps2Elf,
    branch_pc: u32,
    observed_u64: &[u64],
) -> CorroboratedJumpTable {
    let observed: BTreeSet<u32> = observed_u64
        .iter()
        .filter_map(|&t| u32::try_from(t).ok())
        .filter(|&t| is_valid_code_target(elf, t))
        .collect();

    if observed.is_empty() {
        return CorroboratedJumpTable {
            branch_pc,
            table_vaddr: None,
            targets: Vec::new(),
            statically_recovered: 0,
        };
    }

    let mut best_table_addr: Option<u32> = None;
    let mut best_targets: BTreeSet<u32> = observed.clone();
    let mut best_match_count: usize = 0;

    // Prefer non-executable segments (.rodata / .data), then fall back to all segments.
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

            // Expand backward and forward around `idx` while entries look like
            // valid 4-byte-aligned code pointers within MAX_CASE_DISTANCE.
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

            // Require at least 2 entries in the table and prefer tables that cover
            // the most dynamically observed targets.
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
        // Executable segment: 0x00100000..0x00100100
        let code_seg = ElfSegment {
            vaddr: 0x0010_0000,
            offset: 0,
            filesz: 0x100,
            memsz: 0x100,
            flags: 5, // PF_R | PF_X
            data: vec![0u8; 0x100],
        };

        // .rodata segment at 0x00200000 containing a 4-case jump table:
        //   0x00100040, 0x00100050, 0x00100060, 0x00100070
        let mut rodata = Vec::new();
        rodata.extend_from_slice(&0x0000_0000u32.to_le_bytes()); // sentinel before
        for target in [0x0010_0040u32, 0x0010_0050, 0x0010_0060, 0x0010_0070] {
            rodata.extend_from_slice(&target.to_le_bytes());
        }
        rodata.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes()); // sentinel after

        let rodata_seg = ElfSegment {
            vaddr: 0x0020_0000,
            offset: 0x100,
            filesz: u32::try_from(rodata.len()).unwrap_or(0),
            memsz: u32::try_from(rodata.len()).unwrap_or(0),
            flags: 4, // PF_R
            data: rodata,
        };

        let elf = Ps2Elf {
            entry_point: 0x0010_0000,
            segments: vec![code_seg, rodata_seg],
            function_symbols: Vec::new(),
            init_fini_targets: Vec::new(),
        };

        // Dynamic trace only saw 2 of the 4 cases:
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
}
