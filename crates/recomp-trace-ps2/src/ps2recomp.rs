//! Drop-in configuration & function-table exporter for `ran-j/PS2Recomp`.
//!
//! Credit: The target TOML schema (`[general]`, `stubs`, `entry_points`,
//! `[patches]`) and Ghidra CSV function table format are designed for
//! interoperability with `ran-j/PS2Recomp` (<https://github.com/ran-j/PS2Recomp>).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use recomp_trace_core::AnalysisReport;

use crate::elf::Ps2Elf;
use crate::jumptable::{
    corroborate_jump_tables, discover_static_jump_tables, merge_jump_tables, CorroboratedJumpTable,
};
use crate::static_scan::scan_ps2_elf;
use crate::syscall::{decode_load_v1_imm, ee_syscall_name, is_mips_jr_ra, is_mips_syscall};

/// Options controlling `PS2Recomp` artifact generation.
#[derive(Debug, Clone)]
pub struct ExportOptions {
    /// Path to the guest ELF binary written into `[general].input`.
    pub elf_input_path: String,
    /// Output C++ directory written into `[general].output`.
    pub cpp_output_dir: String,
    /// Path to the generated function CSV written into `[general].ghidra_output`.
    pub functions_csv_path: String,
}

impl Default for ExportOptions {
    fn default() -> Self {
        Self {
            elf_input_path: "game.elf".to_string(),
            cpp_output_dir: "out_cpp".to_string(),
            functions_csv_path: "recomp_trace_functions.csv".to_string(),
        }
    }
}

/// A resolved function boundary ready for CSV export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionRecord {
    /// Symbol name (or `sub_<HEX>` for stripped binaries).
    pub name: String,
    /// Guest virtual start address.
    pub start: u32,
    /// Guest virtual exclusive end address.
    pub end: u32,
}

impl FunctionRecord {
    /// Returns the size of this function in bytes.
    pub const fn size(&self) -> u32 {
        self.end.saturating_sub(self.start)
    }
}

/// A stripped SDK syscall wrapper resolved to a `PS2Recomp` address-bound stub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedStub {
    /// Canonical EE BIOS / SDK handler name (e.g. `SetGsCrt`).
    pub handler: String,
    /// Guest virtual address of the wrapper function.
    pub address: u32,
}

impl ResolvedStub {
    /// Formats this stub in `PS2Recomp`'s `handler@0xADDRESS` binding syntax.
    pub fn to_binding_string(&self) -> String {
        format!("{}@0x{:08X}", self.handler, self.address)
    }
}

/// Complete bundle of artifacts generated for `ran-j/PS2Recomp`.
#[derive(Debug, Clone)]
pub struct Ps2RecompExport {
    /// Recovered function records sorted by start address.
    pub functions: Vec<FunctionRecord>,
    /// Indirect entry points formatted as `name@0xADDRESS` selectors for `PS2Recomp`.
    pub entry_points: Vec<String>,
    /// Auto-resolved address-bound SDK/BIOS stubs (`handler@0xADDRESS`).
    pub stubs: Vec<ResolvedStub>,
    /// Jump tables corroborated against static ELF `.rodata` segments.
    pub jump_tables: Vec<CorroboratedJumpTable>,
    /// Rendered `ps2recomp.toml` content.
    pub toml: String,
    /// Rendered Ghidra-compatible `functions.csv` content.
    pub functions_csv: String,
}

/// Fuses static ELF inspection with a dynamic [`AnalysisReport`] to produce a
/// drop-in `PS2Recomp` TOML configuration and function boundary CSV.
pub fn export_ps2recomp(
    elf: &Ps2Elf,
    report: &AnalysisReport,
    options: &ExportOptions,
) -> Ps2RecompExport {
    let mut symbol_names: BTreeMap<u32, String> = BTreeMap::new();
    let mut known_sizes: BTreeMap<u32, u32> = BTreeMap::new();
    let mut all_starts: BTreeSet<u32> = BTreeSet::new();

    if elf.is_executable_addr(elf.entry_point) {
        let _ = all_starts.insert(elf.entry_point);
        let _ = symbol_names
            .entry(elf.entry_point)
            .or_insert_with(|| "entry".to_string());
    }

    for sym in &elf.function_symbols {
        if elf.is_executable_addr(sym.address) {
            let _ = all_starts.insert(sym.address);
            let _ = symbol_names.insert(sym.address, sym.name.clone());
            if sym.size > 0 {
                let _ = known_sizes.insert(sym.address, sym.size);
            }
        }
    }

    for &ctor_addr in &elf.init_fini_targets {
        if elf.is_executable_addr(ctor_addr) {
            let _ = all_starts.insert(ctor_addr);
        }
    }

    let static_scan = scan_ps2_elf(elf);
    for &target in &static_scan.direct_call_targets {
        let _ = all_starts.insert(target);
    }
    for (&addr, name) in &static_scan.syscall_wrappers {
        let _ = all_starts.insert(addr);
        let _ = symbol_names.entry(addr).or_insert_with(|| name.clone());
    }

    for &addr64 in &report.discovered_functions {
        if let Ok(addr) = u32::try_from(addr64) {
            if elf.is_executable_addr(addr) {
                let _ = all_starts.insert(addr);
            }
        }
    }

    let stubs_by_addr = resolve_syscall_stubs(elf, report, &mut all_starts, &mut symbol_names);

    let sorted_starts: Vec<u32> = all_starts.iter().copied().collect();
    let mut functions = Vec::with_capacity(sorted_starts.len());

    for (idx, &start) in sorted_starts.iter().enumerate() {
        let seg_end = elf
            .executable_segment_end(start)
            .unwrap_or_else(|| start.saturating_add(4));
        let next_start = sorted_starts
            .get(idx + 1)
            .copied()
            .filter(|&n| n <= seg_end)
            .unwrap_or(seg_end);

        let end = if let Some(&sz) = known_sizes.get(&start) {
            start.saturating_add(sz).min(next_start)
        } else {
            infer_mips_function_end(elf, start, next_start)
        };

        let name = symbol_names
            .get(&start)
            .cloned()
            .unwrap_or_else(|| format!("sub_{start:08X}"));

        functions.push(FunctionRecord { name, start, end });
    }

    let entry_points: Vec<String> = report
        .indirect_entry_points
        .iter()
        .filter_map(|&a| u32::try_from(a).ok())
        .filter(|&a| elf.is_executable_addr(a))
        .map(|addr| {
            let name = symbol_names
                .get(&addr)
                .cloned()
                .unwrap_or_else(|| format!("sub_{addr:08X}"));
            format!("{name}@0x{addr:08X}")
        })
        .collect();

    let stubs: Vec<ResolvedStub> = stubs_by_addr
        .into_iter()
        .map(|(address, handler)| ResolvedStub { handler, address })
        .collect();

    let static_tables = discover_static_jump_tables(elf, &static_scan.indirect_branch_sites);
    let dynamic_tables = corroborate_jump_tables(elf, &report.jump_tables);
    let jump_tables = merge_jump_tables(static_tables, dynamic_tables);
    let functions_csv = render_functions_csv(&functions);
    let toml = render_ps2recomp_toml(options, &entry_points, &stubs, &jump_tables, report);

    Ps2RecompExport {
        functions,
        entry_points,
        stubs,
        jump_tables,
        toml,
        functions_csv,
    }
}

/// Resolves stripped EE BIOS syscall stubs from both runtime traces and
/// canonical MIPS `$v1` + `syscall` instruction sequences in the ELF.
fn resolve_syscall_stubs(
    elf: &Ps2Elf,
    report: &AnalysisReport,
    all_starts: &mut BTreeSet<u32>,
    symbol_names: &mut BTreeMap<u32, String>,
) -> BTreeMap<u32, String> {
    let mut stubs_by_addr: BTreeMap<u32, String> = BTreeMap::new();

    for site in &report.syscall_sites {
        if let Ok(callsite) = u32::try_from(site.callsite_pc) {
            if let Some(&first_id) = site.syscall_ids.first() {
                if let Some(name) = ee_syscall_name(first_id) {
                    let stub_start = callsite.saturating_sub(4);
                    let wrapper_addr = if elf
                        .read_u32(stub_start)
                        .and_then(decode_load_v1_imm)
                        .is_some()
                    {
                        stub_start
                    } else {
                        callsite
                    };
                    let _ = stubs_by_addr.insert(wrapper_addr, name.to_string());
                    let _ = all_starts.insert(wrapper_addr);
                    let _ = symbol_names.insert(wrapper_addr, name.to_string());
                }
            }
        }
    }

    for &start in all_starts.iter() {
        if stubs_by_addr.contains_key(&start) {
            continue;
        }
        if let (Some(w0), Some(w1)) = (elf.read_u32(start), elf.read_u32(start.saturating_add(4))) {
            if let (Some(imm), true) = (decode_load_v1_imm(w0), is_mips_syscall(w1)) {
                if let Some(name) = ee_syscall_name(u64::from(imm)) {
                    let _ = stubs_by_addr.insert(start, name.to_string());
                    let _ = symbol_names.insert(start, name.to_string());
                }
            }
        }
    }

    stubs_by_addr
}

/// Scans forward from `start` up to `limit` for the last `jr $ra` + delay slot
/// before the next known function boundary.
fn infer_mips_function_end(elf: &Ps2Elf, start: u32, limit: u32) -> u32 {
    let mut cursor = start;
    let mut last_ret_end: Option<u32> = None;

    while cursor < limit {
        if let Some(word) = elf.read_u32(cursor) {
            if is_mips_jr_ra(word) {
                // Include the 4-byte MIPS branch delay slot after `jr $ra`.
                let candidate_end = cursor.saturating_add(8).min(limit);
                last_ret_end = Some(candidate_end);
            }
        }
        cursor = cursor.saturating_add(4);
    }

    last_ret_end.unwrap_or(limit)
}

fn render_functions_csv(functions: &[FunctionRecord]) -> String {
    let mut out = String::from("name,start,end,size\n");
    for func in functions {
        let _ = writeln!(
            out,
            "{},0x{:08X},0x{:08X},{}",
            func.name,
            func.start,
            func.end,
            func.size()
        );
    }
    out
}

fn render_ps2recomp_toml(
    options: &ExportOptions,
    entry_points: &[String],
    stubs: &[ResolvedStub],
    jump_tables: &[CorroboratedJumpTable],
    report: &AnalysisReport,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Auto-generated by RecompTrace for ran-j/PS2Recomp"
    );
    let _ = writeln!(
        out,
        "# Schema verified against ran-j/PS2Recomp config_manager.cpp & toml_generator.cpp"
    );
    let _ = writeln!(
        out,
        "# Events ingested: {} | Functions: {} | Indirect entries: {} | Jump tables: {} | Overlays: {}",
        report.total_events_ingested,
        report.discovered_functions.len(),
        entry_points.len(),
        jump_tables.len(),
        report.overlays.len()
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "[general]");
    let _ = writeln!(out, "input = \"{}\"", escape_toml(&options.elf_input_path));
    let _ = writeln!(out, "output = \"{}\"", escape_toml(&options.cpp_output_dir));
    let _ = writeln!(
        out,
        "ghidra_output = \"{}\"",
        escape_toml(&options.functions_csv_path)
    );
    let _ = writeln!(out, "single_file_output = false");
    let _ = writeln!(out, "low_memory_mode = false");
    let _ = writeln!(out, "patch_syscalls = false");
    let _ = writeln!(out, "patch_cop0 = true");
    let _ = writeln!(out, "patch_cache = true");
    let _ = writeln!(out, "skip = []");
    let _ = writeln!(out);

    let _ = writeln!(out, "entry_points = [");
    for selector in entry_points {
        let _ = writeln!(out, "  \"{selector}\",");
    }
    let _ = writeln!(out, "]");
    let _ = writeln!(out);

    let _ = writeln!(out, "stubs = [");
    for stub in stubs {
        let _ = writeln!(out, "  \"{}\",", stub.to_binding_string());
    }
    let _ = writeln!(out, "]");
    let _ = writeln!(out);

    // Emit native ran-j/PS2Recomp [[jump_tables.table]] entries so ps2xRecomp
    // compiles corroborated indirect branches directly into C++ switch statements!
    let valid_tables: Vec<&CorroboratedJumpTable> = jump_tables
        .iter()
        .filter(|jt| !jt.targets.is_empty())
        .collect();
    if !valid_tables.is_empty() {
        let _ = writeln!(out, "[jump_tables]");
        for jt in valid_tables {
            let table_addr = jt.table_vaddr.unwrap_or(jt.branch_pc);
            let _ = writeln!(out, "[[jump_tables.table]]");
            let _ = writeln!(
                out,
                "# branch_pc = 0x{:08X}, statically_recovered = +{}",
                jt.branch_pc, jt.statically_recovered
            );
            let _ = writeln!(out, "address = \"0x{table_addr:08X}\"");
            let _ = writeln!(out, "base_register = {}", jt.base_register);
            let _ = writeln!(out, "entries = [");
            for (idx, &target) in jt.targets.iter().enumerate() {
                let _ = writeln!(out, "  {{ index = {idx}, target = \"0x{target:08X}\" }},");
            }
            let _ = writeln!(out, "]");
            let _ = writeln!(out);
        }
    }

    let _ = writeln!(out, "[patches]");
    let _ = writeln!(out, "instructions = []");

    out
}

fn escape_toml(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(test)]
mod tests {
    use recomp_trace_core::TraceDatabase;
    use recomp_trace_format::{Architecture, EventKind, TraceEvent, TraceFile};

    use super::*;
    use crate::elf::build_synthetic_ps2_elf;

    #[test]
    fn exports_ps2recomp_toml_and_csv_with_resolved_syscall_and_indirect_entry() {
        // 0x00100000: entry (2 instructions: nop, jr $ra, nop, nop)
        // 0x00100010: stripped SetGsCrt wrapper (addiu $v1, $zero, 2; syscall; jr $ra; nop)
        // 0x00100020: indirect target function (nop; jr $ra; nop; nop)
        let words = [
            0x0000_0000,
            0x03E0_0008,
            0x0000_0000,
            0x0000_0000,
            0x2403_0002,
            0x0000_000C,
            0x03E0_0008,
            0x0000_0000,
            0x0000_0000,
            0x03E0_0008,
            0x0000_0000,
            0x0000_0000,
        ];
        let raw_elf = build_synthetic_ps2_elf(0x0010_0000, 0x0010_0000, &words);
        let elf = Ps2Elf::parse(&raw_elf);
        assert!(elf.is_ok());

        let mut trace = TraceFile::new(Architecture::MipsR5900);
        trace.events.push(TraceEvent::new(
            EventKind::Syscall,
            0x0010_0014,
            0x02,
            0,
        ));
        trace.events.push(TraceEvent::new(
            EventKind::IndirectCall,
            0x0010_0000,
            0x0010_0020,
            25,
        ));

        let mut db = TraceDatabase::new(Architecture::MipsR5900);
        assert!(db.ingest(&trace).is_ok());
        let report = db.analyze();

        if let Ok(elf) = elf {
            let exported = export_ps2recomp(&elf, &report, &ExportOptions::default());
            assert!(exported.toml.contains("SetGsCrt@0x00100010"));
            assert!(exported.toml.contains("\"sub_00100020@0x00100020\""));
            assert!(exported.toml.contains("instructions = []"));
            assert!(exported.functions_csv.contains("SetGsCrt,0x00100010"));
            assert!(exported.functions_csv.contains("sub_00100020,0x00100020"));
        }
    }
}
