//! Static PowerPC Gekko / Broadway pre-pass scanner and big-endian `.rodata`
//! jump-table corroborator for GameCube / Wii `.dol` binaries.

use std::collections::BTreeSet;

use recomp_trace_core::JumpTableCandidate;

use crate::dol::GcDol;

/// PowerPC `blr` (return from subroutine) encoding.
pub const PPC_BLR: u32 = 0x4E80_0020;

/// PowerPC `sc` (system call) encoding.
pub const PPC_SC: u32 = 0x4400_0002;

const MAX_CASE_DISTANCE: u32 = 0x0001_0000;
const MAX_TABLE_ENTRIES: usize = 512;

/// Static control-flow baseline extracted from a GameCube/Wii `.dol`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PpcStaticScanReport {
    /// Total executable bytes across all text sections.
    pub code_bytes: u64,
    /// Direct function call targets found via PowerPC `bl` instructions.
    pub direct_call_targets: BTreeSet<u32>,
    /// Indirect branch sites (`bctr` / `bcctr`, typically switch jump tables or tail calls).
    pub indirect_branch_sites: BTreeSet<u32>,
    /// Indirect call sites (`bctrl` / `bcctrl`, typically C++ vtable / function pointer calls).
    pub indirect_call_sites: BTreeSet<u32>,
    /// System call (`sc`) sites.
    pub syscall_sites: BTreeSet<u32>,
}

/// Result of corroborating a dynamically observed `bctr` site against big-endian
/// `.rodata` / data sections in a `.dol` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PpcCorroboratedJumpTable {
    /// Program counter of the indirect `bctr` instruction.
    pub branch_pc: u32,
    /// Virtual address of the big-endian jump table in data memory, if matched.
    pub table_vaddr: Option<u32>,
    /// Union of dynamically observed and statically expanded target addresses.
    pub targets: Vec<u32>,
    /// Count of unvisited switch cases recovered statically.
    pub statically_recovered: usize,
}

/// Scans all executable text sections of `dol` for PowerPC `bl`, `bctr`, `bctrl`,
/// and `sc` instructions.
pub fn scan_gc_dol(dol: &GcDol) -> PpcStaticScanReport {
    let mut code_bytes = 0u64;
    let mut direct_call_targets = BTreeSet::new();
    let mut indirect_branch_sites = BTreeSet::new();
    let mut indirect_call_sites = BTreeSet::new();
    let mut syscall_sites = BTreeSet::new();

    for sec in &dol.sections {
        if !sec.is_text {
            continue;
        }
        code_bytes = code_bytes.saturating_add(u64::from(sec.size));

        let word_count = sec.data.len() / 4;
        for i in 0..word_count {
            let pc = sec.vaddr.saturating_add(u32::try_from(i * 4).unwrap_or(0));
            let Some(word) = sec.read_u32_be(pc) else {
                continue;
            };

            let primary = (word >> 26) & 0x3F;
            if primary == 18 {
                // I-form branch: `bl` when LK (bit 0) == 1.
                if (word & 1) != 0 {
                    let target = decode_ppc_branch_target(pc, word);
                    if dol.is_text_addr(target) {
                        let _ = direct_call_targets.insert(target);
                    }
                }
            } else if primary == 19 {
                // XL-form: `bcctr` / `bcctrl` have extended opcode 528 (bits 10..1).
                let xo = (word >> 1) & 0x3FF;
                if xo == 528 {
                    if (word & 1) != 0 {
                        let _ = indirect_call_sites.insert(pc);
                    } else {
                        let _ = indirect_branch_sites.insert(pc);
                    }
                }
            } else if word == PPC_SC {
                let _ = syscall_sites.insert(pc);
            }
        }
    }

    PpcStaticScanReport {
        code_bytes,
        direct_call_targets,
        indirect_branch_sites,
        indirect_call_sites,
        syscall_sites,
    }
}

/// Corroborates dynamically observed PowerPC `bctr` targets against big-endian
/// pointer tables in `dol` data sections to recover unvisited switch cases.
pub fn corroborate_ppc_jump_tables(
    dol: &GcDol,
    candidates: &[JumpTableCandidate],
) -> Vec<PpcCorroboratedJumpTable> {
    candidates
        .iter()
        .filter_map(|cand| {
            let branch_pc = u32::try_from(cand.branch_pc).ok()?;
            Some(corroborate_one(dol, branch_pc, &cand.targets))
        })
        .collect()
}

fn corroborate_one(
    dol: &GcDol,
    branch_pc: u32,
    observed_u64: &[u64],
) -> PpcCorroboratedJumpTable {
    let observed: BTreeSet<u32> = observed_u64
        .iter()
        .filter_map(|&t| u32::try_from(t).ok())
        .filter(|&t| is_valid_ppc_target(dol, t))
        .collect();

    if observed.is_empty() {
        return PpcCorroboratedJumpTable {
            branch_pc,
            table_vaddr: None,
            targets: Vec::new(),
            statically_recovered: 0,
        };
    }

    let mut best_addr: Option<u32> = None;
    let mut best_targets = observed.clone();
    let mut best_matches = 0usize;

    for sec in &dol.sections {
        if sec.data.len() < 8 {
            continue;
        }
        let words = sec.data.len() / 4;
        let mut idx = 0usize;

        while idx < words {
            let Some(word) = read_be_word(&sec.data, idx) else {
                break;
            };
            if !observed.contains(&word) {
                idx += 1;
                continue;
            }

            let mut start = idx;
            while start > 0 && idx - start < MAX_TABLE_ENTRIES {
                let prev = start - 1;
                match read_be_word(&sec.data, prev) {
                    Some(w) if is_plausible_case(dol, branch_pc, w) => start = prev,
                    _ => break,
                }
            }

            let mut end = idx + 1;
            while end < words && end - start < MAX_TABLE_ENTRIES {
                match read_be_word(&sec.data, end) {
                    Some(w) if is_plausible_case(dol, branch_pc, w) => end += 1,
                    _ => break,
                }
            }

            let mut set = BTreeSet::new();
            let mut matched = 0usize;
            for pos in start..end {
                if let Some(w) = read_be_word(&sec.data, pos) {
                    let _ = set.insert(w);
                    if observed.contains(&w) {
                        matched += 1;
                    }
                }
            }

            if (end - start) >= 2
                && (matched > best_matches
                    || (matched == best_matches && set.len() > best_targets.len()))
            {
                best_matches = matched;
                let off = u32::try_from(start * 4).unwrap_or(0);
                best_addr = Some(sec.vaddr.saturating_add(off));
                best_targets = observed.union(&set).copied().collect();
            }

            idx = end;
        }
    }

    let statically_recovered = best_targets.len().saturating_sub(observed.len());
    PpcCorroboratedJumpTable {
        branch_pc,
        table_vaddr: best_addr,
        targets: best_targets.into_iter().collect(),
        statically_recovered,
    }
}

fn decode_ppc_branch_target(pc: u32, word: u32) -> u32 {
    // Bits 25..2 form a signed 26-bit byte offset (low 2 bits implicitly 0).
    let raw = word & 0x03FF_FFFC;
    let signed_disp = if (raw & 0x0200_0000) != 0 {
        raw | 0xFC00_0000
    } else {
        raw
    };
    let is_absolute = (word & 0x02) != 0;
    if is_absolute {
        signed_disp
    } else {
        pc.wrapping_add(signed_disp)
    }
}

fn read_be_word(data: &[u8], word_idx: usize) -> Option<u32> {
    let off = word_idx.checked_mul(4)?;
    let s = data.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn is_valid_ppc_target(dol: &GcDol, addr: u32) -> bool {
    addr.trailing_zeros() >= 2 && dol.is_text_addr(addr)
}

fn is_plausible_case(dol: &GcDol, branch_pc: u32, target: u32) -> bool {
    is_valid_ppc_target(dol, target) && target.abs_diff(branch_pc) <= MAX_CASE_DISTANCE
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dol::build_synthetic_gc_dol;

    #[test]
    fn scans_ppc_bl_bctr_bctrl_and_sc() {
        // 0x80003100: bl +0x14 (0x48000015 -> 0x80003114)
        // 0x80003104: bctrl    (0x4E800421)
        // 0x80003108: bctr     (0x4E800420)
        // 0x8000310C: sc       (0x44000002)
        // 0x80003110: blr      (0x4E800020)
        // 0x80003114: blr      (0x4E800020)
        let raw = build_synthetic_gc_dol(
            0x8000_3100,
            0x8000_3100,
            &[
                0x4800_0015,
                0x4E80_0421,
                0x4E80_0420,
                0x4400_0002,
                0x4E80_0020,
                0x4E80_0020,
            ],
        );
        let dol = GcDol::parse(&raw);
        assert!(dol.is_ok());
        if let Ok(dol) = dol {
            let report = scan_gc_dol(&dol);
            assert!(report.direct_call_targets.contains(&0x8000_3114));
            assert!(report.indirect_call_sites.contains(&0x8000_3104));
            assert!(report.indirect_branch_sites.contains(&0x8000_3108));
            assert!(report.syscall_sites.contains(&0x8000_310C));
        }
    }
}
