//! Recompilation config & function boundary CSV exporter for GameCube / Wii
//! static recompilation workflows (such as `gcn-recomp` and `wii-recomp`).

use std::collections::BTreeSet;
use std::fmt::Write as _;

use recomp_trace_core::AnalysisReport;

use crate::dol::GcDol;
use crate::ppc_scan::{corroborate_ppc_jump_tables, scan_gc_dol, PpcCorroboratedJumpTable, PPC_BLR};

/// Options controlling GameCube/Wii recompilation artifact export.
#[derive(Debug, Clone)]
pub struct GcnExportOptions {
    /// Guest `.dol` / disc label written into `[general].input`.
    pub dol_input_label: String,
    /// Output directory for generated C/C++ or Rust files.
    pub output_dir: String,
    /// Path to the generated function CSV.
    pub functions_csv_path: String,
}

impl Default for GcnExportOptions {
    fn default() -> Self {
        Self {
            dol_input_label: "main.dol".to_string(),
            output_dir: "out_ppc".to_string(),
            functions_csv_path: "recomp_trace_gc_functions.csv".to_string(),
        }
    }
}

/// A recovered PowerPC function boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcnFunctionRecord {
    /// Function symbol name (e.g. `entry` or `fn_80003100`).
    pub name: String,
    /// Virtual start address.
    pub start: u32,
    /// Virtual exclusive end address.
    pub end: u32,
}

impl GcnFunctionRecord {
    /// Byte size of this function.
    pub const fn size(&self) -> u32 {
        self.end.saturating_sub(self.start)
    }
}

/// Bundle of exported GameCube/Wii recompilation metadata.
#[derive(Debug, Clone)]
pub struct GcnExport {
    /// Sorted list of recovered functions.
    pub functions: Vec<GcnFunctionRecord>,
    /// Indirect entry points observed via `bctrl` / fallback misses.
    pub entry_points: Vec<u32>,
    /// Corroborated `bctr` jump tables.
    pub jump_tables: Vec<PpcCorroboratedJumpTable>,
    /// Rendered TOML config.
    pub toml: String,
    /// Rendered CSV function map (`name,start,end,size`).
    pub functions_csv: String,
}

/// Fuses a static [`GcDol`] scan with dynamic trace findings to generate
/// starter GameCube/Wii recompilation configs and function boundaries.
pub fn export_gcn_recomp(
    dol: &GcDol,
    report: &AnalysisReport,
    options: &GcnExportOptions,
) -> GcnExport {
    let static_scan = scan_gc_dol(dol);
    let mut starts: BTreeSet<u32> = BTreeSet::new();

    if dol.is_text_addr(dol.entry_point) {
        let _ = starts.insert(dol.entry_point);
    }
    for &t in &static_scan.direct_call_targets {
        let _ = starts.insert(t);
    }
    for &addr64 in &report.discovered_functions {
        if let Ok(addr) = u32::try_from(addr64) {
            if dol.is_text_addr(addr) {
                let _ = starts.insert(addr);
            }
        }
    }

    let sorted: Vec<u32> = starts.into_iter().collect();
    let mut functions = Vec::with_capacity(sorted.len());

    for (idx, &start) in sorted.iter().enumerate() {
        let sec_end = dol
            .text_section_end(start)
            .unwrap_or_else(|| start.saturating_add(4));
        let next_start = sorted
            .get(idx + 1)
            .copied()
            .filter(|&n| n <= sec_end)
            .unwrap_or(sec_end);

        let end = infer_ppc_function_end(dol, start, next_start);
        let name = if start == dol.entry_point {
            "entry".to_string()
        } else {
            format!("fn_{start:08X}")
        };
        functions.push(GcnFunctionRecord { name, start, end });
    }

    let entry_points: Vec<u32> = report
        .indirect_entry_points
        .iter()
        .filter_map(|&a| u32::try_from(a).ok())
        .filter(|&a| dol.is_text_addr(a))
        .collect();

    let jump_tables = corroborate_ppc_jump_tables(dol, &report.jump_tables);
    let functions_csv = render_csv(&functions);
    let toml = render_toml(options, &entry_points, &jump_tables, report);

    GcnExport {
        functions,
        entry_points,
        jump_tables,
        toml,
        functions_csv,
    }
}

fn infer_ppc_function_end(dol: &GcDol, start: u32, limit: u32) -> u32 {
    let mut cursor = start;
    let mut last_blr_end: Option<u32> = None;

    while cursor < limit {
        if dol.read_u32_be(cursor) == Some(PPC_BLR) {
            // PowerPC has no branch delay slot — `blr` itself ends the block!
            last_blr_end = Some(cursor.saturating_add(4).min(limit));
        }
        cursor = cursor.saturating_add(4);
    }

    last_blr_end.unwrap_or(limit)
}

fn render_csv(functions: &[GcnFunctionRecord]) -> String {
    let mut out = String::from("name,start,end,size\n");
    for f in functions {
        let _ = writeln!(out, "{},0x{:08X},0x{:08X},{}", f.name, f.start, f.end, f.size());
    }
    out
}

fn render_toml(
    options: &GcnExportOptions,
    entry_points: &[u32],
    jump_tables: &[PpcCorroboratedJumpTable],
    report: &AnalysisReport,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Auto-generated by RecompTrace for GameCube / Wii PowerPC Recomp");
    let _ = writeln!(
        out,
        "# Events ingested: {} | Indirect entries: {} | Jump tables: {}",
        report.total_events_ingested,
        entry_points.len(),
        jump_tables.len()
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "[general]");
    let _ = writeln!(out, "input = \"{}\"", escape(&options.dol_input_label));
    let _ = writeln!(out, "output = \"{}\"", escape(&options.output_dir));
    let _ = writeln!(
        out,
        "functions_csv = \"{}\"",
        escape(&options.functions_csv_path)
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "entry_points = [");
    for &addr in entry_points {
        let _ = writeln!(out, "  \"0x{addr:08X}\",");
    }
    let _ = writeln!(out, "]");

    if !jump_tables.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "# Corroborated PowerPC bctr jump tables:");
        for jt in jump_tables {
            let targets: Vec<String> = jt.targets.iter().map(|t| format!("0x{t:08X}")).collect();
            let info = jt.table_vaddr.map_or_else(
                || "dynamic-only".to_string(),
                |addr| format!("table@0x{addr:08X}, +{} static", jt.statically_recovered),
            );
            let _ = writeln!(
                out,
                "#   bctr 0x{:08X} ({info}) -> [{}]",
                jt.branch_pc,
                targets.join(", ")
            );
        }
    }

    out
}

fn escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}
