//! Command-line driver for `RecompTrace`.
//!
//! Provides trace inspection, multi-session merging/deduplication,
//! `ran-j/PS2Recomp` artifact export, and a self-contained end-to-end demo.

use std::env;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use recomp_trace_core::TraceDatabase;
use recomp_trace_format::{
    read_binary, read_jsonl, write_binary, write_jsonl, Architecture, EventKind, TraceEvent,
    TraceFile,
};
use recomp_trace_gc::{
    export_gcn_recomp, extract_main_dol_from_iso, scan_gc_dol, GcDol, GcnExportOptions,
};
use recomp_trace_ps2::elf::build_synthetic_ps2_elf;
use recomp_trace_ps2::{
    corroborate_jump_tables, export_ps2recomp, extract_boot_elf_from_iso, scan_ps2_elf,
    ExportOptions, OverlayMonitor, PineClient, Ps2Elf, DEFAULT_PINE_PORT,
};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return Ok(());
    };

    match cmd {
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(())
        }
        "inspect" => cmd_inspect(&args[1..]),
        "merge" => cmd_merge(&args[1..]),
        "scan-ps2" => cmd_scan_ps2(&args[1..]),
        "scan-gc" => cmd_scan_gc(&args[1..]),
        "export-gc" => cmd_export_gc(&args[1..]),
        "coverage" => cmd_coverage(&args[1..]),
        "trace-pcsx2" => cmd_trace_pcsx2(&args[1..]),
        "export-ps2" => cmd_export_ps2(&args[1..]),
        "demo" => cmd_demo(&args[1..]),
        other => Err(format!("unknown subcommand '{other}'. Run `recomp-trace --help`.")),
    }
}

fn print_usage() {
    println!(
        "\
RecompTrace — Hybrid Trace-Guided Static Recompilation Bridge

USAGE:
    recomp-trace <COMMAND> [OPTIONS]

COMMANDS:
    inspect <TRACE>
        Inspect a binary (.rtrc) or JSONL (.jsonl) trace and print a CFG summary.

    merge -o <OUT_FILE> <TRACE_1> [TRACE_2 ...]
        Merge and deduplicate multiple emulator traces and fallback miss logs.

    scan-ps2 --input <GAME.ELF | GAME.ISO> [--out-dir <DIR>]
        Run static MIPS R5900 pre-pass on a PS2 ELF or ISO9660 disc image
        (extracts boot ELF via SYSTEM.CNF automatically) and optionally export starter configs.

    scan-gc --input <MAIN.DOL | GAME.ISO> [--out-dir <DIR>]
        Run static PowerPC Gekko pre-pass on a GameCube/Wii .dol or GameCube .iso/.gcm image
        (extracts main.dol automatically) and optionally export starter configs.

    export-gc --dol <MAIN.DOL | GAME.ISO> --trace <TRACE> [--trace <TRACE2> ...] --out-dir <DIR>
        Fuse a GameCube/Wii .dol or .iso with Dolphin .rtrc/.jsonl traces and export
        gcn_recomp.toml + recomp_trace_gc_functions.csv with corroborated jump tables.

    coverage --elf <GAME.ELF | GAME.ISO> --trace <TRACE> [--trace <TRACE2> ...]
        Compare all static JR/JALR indirect sites in the executable against traced +
        .rodata-corroborated targets and report indirect control-flow coverage.

    trace-pcsx2 [--port <28011>] [--watch <ADDR:SIZE> ...] [--samples <N>] [--interval-ms <MS>] [-o <OUT.rtrc>]
        Connect to a running PCSX2 instance via PINE IPC (Settings -> Advanced -> Enable PINE),
        report live game metadata, and optionally monitor dynamic EE RAM overlays into an .rtrc trace.

    export-ps2 --elf <GAME.ELF | GAME.ISO> --trace <TRACE> [--trace <TRACE2> ...] --out-dir <DIR>
        Generate drop-in ran-j/PS2Recomp configuration (ps2recomp.toml + functions.csv).

    demo [--out-dir <DIR>]
        Generate a synthetic PS2 ELF + traces and run the full pipeline end-to-end.
"
    );
}

fn load_trace(path: &Path) -> Result<TraceFile, String> {
    let file = File::open(path).map_err(|e| format!("failed to open '{}': {e}", path.display()))?;
    let reader = BufReader::new(file);
    let is_jsonl = path
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("jsonl"));

    if is_jsonl {
        read_jsonl(reader).map_err(|e| format!("failed to parse JSONL '{}': {e}", path.display()))
    } else {
        read_binary(reader).map_err(|e| format!("failed to parse RTRC '{}': {e}", path.display()))
    }
}

fn save_trace(trace: &TraceFile, path: &Path) -> Result<(), String> {
    let file =
        File::create(path).map_err(|e| format!("failed to create '{}': {e}", path.display()))?;
    let writer = BufWriter::new(file);
    let is_jsonl = path
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("jsonl"));

    if is_jsonl {
        write_jsonl(trace, writer)
            .map_err(|e| format!("failed to write JSONL '{}': {e}", path.display()))
    } else {
        write_binary(trace, writer)
            .map_err(|e| format!("failed to write RTRC '{}': {e}", path.display()))
    }
}

fn cmd_inspect(args: &[String]) -> Result<(), String> {
    let path = args
        .first()
        .map(PathBuf::from)
        .ok_or_else(|| "usage: recomp-trace inspect <TRACE>".to_string())?;
    let trace = load_trace(&path)?;

    let mut db = TraceDatabase::new(trace.header.architecture);
    db.ingest(&trace).map_err(|e| e.to_string())?;
    let report = db.analyze();

    println!("Trace file         : {}", path.display());
    println!("Architecture       : {}", report.architecture);
    println!("Events ingested    : {}", report.total_events_ingested);
    println!("Functions found    : {}", report.discovered_functions.len());
    println!("Indirect entries   : {}", report.indirect_entry_points.len());
    println!("Jump tables        : {}", report.jump_tables.len());
    println!("Dynamic overlays   : {}", report.overlays.len());
    println!("Syscall sites      : {}", report.syscall_sites.len());
    println!("Fallback misses    : {}", report.fallback_miss_count);

    Ok(())
}

fn cmd_merge(args: &[String]) -> Result<(), String> {
    let mut output: Option<PathBuf> = None;
    let mut inputs: Vec<PathBuf> = Vec::new();
    let mut i = 0;

    while i < args.len() {
        if args[i] == "-o" || args[i] == "--output" {
            let val = args
                .get(i + 1)
                .ok_or_else(|| "missing value after -o/--output".to_string())?;
            output = Some(PathBuf::from(val));
            i += 2;
        } else {
            inputs.push(PathBuf::from(&args[i]));
            i += 1;
        }
    }

    let out_path = output.ok_or_else(|| "missing required -o <OUT_FILE>".to_string())?;
    if inputs.is_empty() {
        return Err("provide at least one input trace file to merge".to_string());
    }

    let mut db = TraceDatabase::new(Architecture::Generic);
    for input in &inputs {
        let trace = load_trace(input)?;
        db.ingest(&trace).map_err(|e| e.to_string())?;
    }

    let merged = db.to_deduplicated_trace();
    save_trace(&merged, &out_path)?;

    println!(
        "Merged {} input file(s) ({} raw events -> {} deduplicated events) into {}",
        inputs.len(),
        db.total_events_ingested(),
        merged.events.len(),
        out_path.display()
    );
    Ok(())
}

struct LoadedPs2Binary {
    label: String,
    elf_bytes: Vec<u8>,
    elf: Ps2Elf,
    from_iso: bool,
}

fn load_ps2_elf_or_iso(path: &Path) -> Result<LoadedPs2Binary, String> {
    let is_iso = path
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("iso"));

    if is_iso {
        let extracted = extract_boot_elf_from_iso(path)
            .map_err(|e| format!("failed to extract boot ELF from ISO '{}': {e}", path.display()))?;
        let elf = Ps2Elf::parse(&extracted.elf_bytes).map_err(|e| e.to_string())?;
        Ok(LoadedPs2Binary {
            label: extracted.boot_name,
            elf_bytes: extracted.elf_bytes,
            elf,
            from_iso: true,
        })
    } else {
        let elf_bytes = fs::read(path)
            .map_err(|e| format!("failed to read ELF '{}': {e}", path.display()))?;
        let elf = Ps2Elf::parse(&elf_bytes).map_err(|e| e.to_string())?;
        Ok(LoadedPs2Binary {
            label: path.to_string_lossy().into_owned(),
            elf_bytes,
            elf,
            from_iso: false,
        })
    }
}

fn materialize_elf_for_export(loaded: &LoadedPs2Binary, out_dir: &Path) -> Result<String, String> {
    if loaded.from_iso {
        let file_name = Path::new(&loaded.label)
            .file_name()
            .map_or_else(|| "boot.elf".to_string(), |n| n.to_string_lossy().into_owned());
        let dest = out_dir.join(file_name);
        fs::write(&dest, &loaded.elf_bytes)
            .map_err(|e| format!("failed to write extracted ELF '{}': {e}", dest.display()))?;
        Ok(dest.to_string_lossy().into_owned())
    } else {
        Ok(loaded.label.clone())
    }
}

fn cmd_scan_ps2(args: &[String]) -> Result<(), String> {
    let mut input_path: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--input" | "--elf" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value after --input".to_string())?;
                input_path = Some(PathBuf::from(val));
                i += 2;
            }
            "--out-dir" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value after --out-dir".to_string())?;
                out_dir = Some(PathBuf::from(val));
                i += 2;
            }
            other => return Err(format!("unexpected argument '{other}'")),
        }
    }

    let input_path = input_path.ok_or_else(|| "missing required --input <GAME.ELF|GAME.ISO>".to_string())?;
    let loaded = load_ps2_elf_or_iso(&input_path)?;
    let scan = scan_ps2_elf(&loaded.elf);

    println!("PS2 Executable     : {}", loaded.label);
    println!("Entry point        : 0x{:08X}", loaded.elf.entry_point);
    println!("PT_LOAD segments   : {}", loaded.elf.segments.len());
    println!(
        "Executable bytes   : {} ({} KiB)",
        scan.code_bytes,
        scan.code_bytes / 1024
    );
    println!("ELF .symtab funcs  : {}", loaded.elf.function_symbols.len());
    println!("Direct JAL targets : {}", scan.direct_call_targets.len());
    println!("Indirect JR sites  : {} (jump tables / tail calls)", scan.indirect_branch_sites.len());
    println!("Indirect JALR sites: {} (vtables / fn pointers)", scan.indirect_call_sites.len());
    println!("EE syscall stubs   : {}", scan.syscall_wrappers.len());

    if let Some(dir) = out_dir {
        fs::create_dir_all(&dir)
            .map_err(|e| format!("failed to create '{}': {e}", dir.display()))?;
        let elf_input_path = materialize_elf_for_export(&loaded, &dir)?;
        let csv_path = dir.join("recomp_trace_functions.csv");
        let toml_path = dir.join("ps2recomp.toml");
        let cpp_out_dir = dir.join("out_cpp");
        let empty_report = TraceDatabase::new(Architecture::MipsR5900).analyze();
        let options = ExportOptions {
            elf_input_path,
            cpp_output_dir: cpp_out_dir.to_string_lossy().into_owned(),
            functions_csv_path: csv_path.to_string_lossy().into_owned(),
        };
        let exported = export_ps2recomp(&loaded.elf, &empty_report, &options);
        fs::write(&csv_path, &exported.functions_csv)
            .map_err(|e| format!("failed to write '{}': {e}", csv_path.display()))?;
        fs::write(&toml_path, &exported.toml)
            .map_err(|e| format!("failed to write '{}': {e}", toml_path.display()))?;
        println!(
            "Wrote starter PS2Recomp artifacts to {} ({} functions, {} stubs)",
            dir.display(),
            exported.functions.len(),
            exported.stubs.len()
        );
    }

    Ok(())
}

fn parse_hex_or_dec_u32(s: &str) -> Result<u32, String> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).map_err(|_| format!("invalid hex u32 '{s}'"))
    } else {
        s.parse::<u32>()
            .map_err(|_| format!("invalid decimal u32 '{s}'"))
    }
}

fn load_gc_dol_or_iso(path: &Path) -> Result<(String, GcDol), String> {
    let is_iso = path
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("iso") || ext.eq_ignore_ascii_case("gcm"));

    if is_iso {
        let extracted = extract_main_dol_from_iso(path)
            .map_err(|e| format!("failed to extract main.dol from '{}': {e}", path.display()))?;
        let dol = GcDol::parse(&extracted.dol_bytes).map_err(|e| e.to_string())?;
        let label = format!("{} ({})", extracted.game_title, extracted.game_id);
        Ok((label, dol))
    } else {
        let bytes = fs::read(path)
            .map_err(|e| format!("failed to read DOL '{}': {e}", path.display()))?;
        let dol = GcDol::parse(&bytes).map_err(|e| e.to_string())?;
        Ok((path.to_string_lossy().into_owned(), dol))
    }
}

fn cmd_scan_gc(args: &[String]) -> Result<(), String> {
    let mut input_path: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--input" | "--dol" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value after --input".to_string())?;
                input_path = Some(PathBuf::from(val));
                i += 2;
            }
            "--out-dir" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value after --out-dir".to_string())?;
                out_dir = Some(PathBuf::from(val));
                i += 2;
            }
            other => return Err(format!("unexpected argument '{other}'")),
        }
    }

    let input_path =
        input_path.ok_or_else(|| "missing required --input <MAIN.DOL|GAME.ISO>".to_string())?;
    let (label, dol) = load_gc_dol_or_iso(&input_path)?;
    let scan = scan_gc_dol(&dol);

    println!("GameCube/Wii Binary: {label}");
    println!("Entry point        : 0x{:08X}", dol.entry_point);
    println!("DOL sections       : {}", dol.sections.len());
    println!(
        "Executable bytes   : {} ({} KiB)",
        scan.code_bytes,
        scan.code_bytes / 1024
    );
    println!("Direct bl targets  : {}", scan.direct_call_targets.len());
    println!(
        "Indirect bctr sites: {} (jump tables / tail calls)",
        scan.indirect_branch_sites.len()
    );
    println!(
        "Indirect bctrl     : {} (vtables / fn pointers)",
        scan.indirect_call_sites.len()
    );
    println!("Syscall (sc) sites : {}", scan.syscall_sites.len());

    if let Some(dir) = out_dir {
        fs::create_dir_all(&dir)
            .map_err(|e| format!("failed to create '{}': {e}", dir.display()))?;
        let csv_path = dir.join("recomp_trace_gc_functions.csv");
        let toml_path = dir.join("gcn_recomp.toml");
        let empty_report = TraceDatabase::new(Architecture::PowerPcGekko).analyze();
        let options = GcnExportOptions {
            dol_input_label: label,
            output_dir: "out_ppc".to_string(),
            functions_csv_path: csv_path.to_string_lossy().into_owned(),
        };
        let exported = export_gcn_recomp(&dol, &empty_report, &options);
        fs::write(&csv_path, &exported.functions_csv)
            .map_err(|e| format!("failed to write '{}': {e}", csv_path.display()))?;
        fs::write(&toml_path, &exported.toml)
            .map_err(|e| format!("failed to write '{}': {e}", toml_path.display()))?;
        println!(
            "Wrote starter GameCube/Wii recomp artifacts to {} ({} functions)",
            dir.display(),
            exported.functions.len()
        );
    }

    Ok(())
}

fn cmd_export_gc(args: &[String]) -> Result<(), String> {
    let mut dol_path: Option<PathBuf> = None;
    let mut trace_paths: Vec<PathBuf> = Vec::new();
    let mut out_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dol" | "--input" => {
                let val = args.get(i + 1).ok_or_else(|| "missing value after --dol".to_string())?;
                dol_path = Some(PathBuf::from(val));
                i += 2;
            }
            "--trace" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value after --trace".to_string())?;
                trace_paths.push(PathBuf::from(val));
                i += 2;
            }
            "--out-dir" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value after --out-dir".to_string())?;
                out_dir = Some(PathBuf::from(val));
                i += 2;
            }
            other => return Err(format!("unexpected argument '{other}'")),
        }
    }

    let dol_path = dol_path.ok_or_else(|| "missing required --dol <MAIN.DOL|GAME.ISO>".to_string())?;
    let out_dir = out_dir.ok_or_else(|| "missing required --out-dir <DIR>".to_string())?;
    if trace_paths.is_empty() {
        return Err("provide at least one --trace <FILE>".to_string());
    }

    let (label, dol) = load_gc_dol_or_iso(&dol_path)?;

    let mut db = TraceDatabase::new(Architecture::PowerPcGekko);
    for tp in &trace_paths {
        let trace = load_trace(tp)?;
        db.ingest(&trace).map_err(|e| e.to_string())?;
    }

    let report = db.analyze();
    fs::create_dir_all(&out_dir)
        .map_err(|e| format!("failed to create '{}': {e}", out_dir.display()))?;

    let csv_path = out_dir.join("recomp_trace_gc_functions.csv");
    let toml_path = out_dir.join("gcn_recomp.toml");
    let options = GcnExportOptions {
        dol_input_label: label,
        output_dir: out_dir.join("out_ppc").to_string_lossy().into_owned(),
        functions_csv_path: csv_path.to_string_lossy().into_owned(),
    };

    let exported = export_gcn_recomp(&dol, &report, &options);
    fs::write(&csv_path, &exported.functions_csv)
        .map_err(|e| format!("failed to write '{}': {e}", csv_path.display()))?;
    fs::write(&toml_path, &exported.toml)
        .map_err(|e| format!("failed to write '{}': {e}", toml_path.display()))?;

    println!("Exported GameCube/Wii recomp artifacts to {}:", out_dir.display());
    println!("  - {} ({} functions)", csv_path.display(), exported.functions.len());
    println!(
        "  - {} ({} indirect entries, {} corroborated jump tables)",
        toml_path.display(),
        exported.entry_points.len(),
        exported.jump_tables.len()
    );
    Ok(())
}

fn cmd_coverage(args: &[String]) -> Result<(), String> {
    let mut elf_path: Option<PathBuf> = None;
    let mut trace_paths: Vec<PathBuf> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--elf" | "--input" => {
                let val = args.get(i + 1).ok_or_else(|| "missing value after --elf".to_string())?;
                elf_path = Some(PathBuf::from(val));
                i += 2;
            }
            "--trace" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value after --trace".to_string())?;
                trace_paths.push(PathBuf::from(val));
                i += 2;
            }
            other => return Err(format!("unexpected argument '{other}'")),
        }
    }

    let elf_path = elf_path.ok_or_else(|| "missing required --elf <GAME.ELF|GAME.ISO>".to_string())?;
    if trace_paths.is_empty() {
        return Err("provide at least one --trace <FILE>".to_string());
    }

    let loaded = load_ps2_elf_or_iso(&elf_path)?;
    let scan = scan_ps2_elf(&loaded.elf);

    let mut db = TraceDatabase::new(Architecture::MipsR5900);
    for tp in &trace_paths {
        let trace = load_trace(tp)?;
        db.ingest(&trace).map_err(|e| e.to_string())?;
    }
    let report = db.analyze();
    let corroborated = corroborate_jump_tables(&loaded.elf, &report.jump_tables);
    let extra_static_cases: usize = corroborated.iter().map(|jt| jt.statically_recovered).sum();

    let jr_total = scan.indirect_branch_sites.len();
    let jr_hit = scan
        .indirect_branch_sites
        .iter()
        .filter(|&&pc| db.indirect_branches().contains_key(&u64::from(pc)))
        .count();

    let jalr_total = scan.indirect_call_sites.len();
    let jalr_hit = scan
        .indirect_call_sites
        .iter()
        .filter(|&&pc| db.indirect_calls().contains_key(&u64::from(pc)))
        .count();

    println!("PS2 Indirect CFG Coverage — {}", loaded.label);
    println!("  Traces ingested    : {} ({} raw events)", trace_paths.len(), report.total_events_ingested);
    println!(
        "  Indirect JR sites  : {jr_hit}/{jr_total} ({}%)",
        percent_whole(jr_hit, jr_total)
    );
    println!(
        "  Indirect JALR sites: {jalr_hit}/{jalr_total} ({}%)",
        percent_whole(jalr_hit, jalr_total)
    );
    println!(
        "  Jump tables matched: {} (+{extra_static_cases} unvisited cases recovered from .rodata)",
        corroborated.iter().filter(|jt| jt.table_vaddr.is_some()).count()
    );
    println!("  Fallback misses    : {}", report.fallback_miss_count);
    Ok(())
}

fn percent_whole(hit: usize, total: usize) -> usize {
    hit.saturating_mul(100).checked_div(total).unwrap_or(100)
}

fn cmd_trace_pcsx2(args: &[String]) -> Result<(), String> {
    let mut port: u16 = DEFAULT_PINE_PORT;
    let mut watches: Vec<(u32, usize)> = Vec::new();
    let mut samples: u32 = 10;
    let mut interval_ms: u64 = 500;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" => {
                let val = args.get(i + 1).ok_or_else(|| "missing value after --port".to_string())?;
                port = val.parse::<u16>().map_err(|_| format!("invalid port '{val}'"))?;
                i += 2;
            }
            "--watch" => {
                let val = args.get(i + 1).ok_or_else(|| "missing value after --watch".to_string())?;
                let (addr_s, size_s) = val
                    .split_once(':')
                    .ok_or_else(|| format!("--watch expects <ADDR:SIZE>, got '{val}'"))?;
                let addr = parse_hex_or_dec_u32(addr_s)?;
                let size = usize::try_from(parse_hex_or_dec_u32(size_s)?)
                    .map_err(|_| "watch size out of range".to_string())?;
                watches.push((addr, size));
                i += 2;
            }
            "--samples" => {
                let val = args.get(i + 1).ok_or_else(|| "missing value after --samples".to_string())?;
                samples = val.parse::<u32>().map_err(|_| format!("invalid --samples '{val}'"))?;
                i += 2;
            }
            "--interval-ms" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value after --interval-ms".to_string())?;
                interval_ms = val
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --interval-ms '{val}'"))?;
                i += 2;
            }
            "-o" | "--output" => {
                let val = args.get(i + 1).ok_or_else(|| "missing value after -o".to_string())?;
                out_path = Some(PathBuf::from(val));
                i += 2;
            }
            other => return Err(format!("unexpected argument '{other}'")),
        }
    }

    let mut client = PineClient::connect("127.0.0.1", port).map_err(|e| {
        format!(
            "could not connect to PCSX2 PINE on 127.0.0.1:{port} ({e}). \
             Ensure PCSX2 is running and PINE is enabled under Settings -> Advanced."
        )
    })?;

    let status = client.status().map_err(|e| e.to_string())?;
    let title = client.game_title().unwrap_or_else(|_| "<none>".to_string());
    let game_id = client.game_id().unwrap_or_else(|_| "<none>".to_string());

    println!("Connected to PCSX2 PINE (127.0.0.1:{port})");
    println!("  VM Status : {status}");
    println!("  Game Title: {title}");
    println!("  Game ID   : {game_id}");

    if watches.is_empty() {
        return Ok(());
    }

    let mut monitor = OverlayMonitor::new();
    for &(addr, size) in &watches {
        monitor.watch(addr, size);
    }

    let mut trace = TraceFile::new(Architecture::MipsR5900);
    println!(
        "Monitoring {} EE RAM region(s) for {} sample(s) every {}ms...",
        watches.len(),
        samples,
        interval_ms
    );

    for step in 0..samples {
        let events = monitor.poll(&mut client).map_err(|e| e.to_string())?;
        for ev in events {
            println!(
                "  [sample {step}] OverlayLoad addr=0x{:08X} size=0x{:X} hash=0x{:08X}",
                ev.src_pc, ev.dst_pc, ev.aux
            );
            trace.events.push(ev);
        }
        if step + 1 < samples {
            thread::sleep(Duration::from_millis(interval_ms));
        }
    }

    if let Some(path) = out_path {
        save_trace(&trace, &path)?;
        println!("Saved {} overlay event(s) to {}", trace.events.len(), path.display());
    }

    Ok(())
}

fn cmd_export_ps2(args: &[String]) -> Result<(), String> {
    let mut elf_path: Option<PathBuf> = None;
    let mut trace_paths: Vec<PathBuf> = Vec::new();
    let mut out_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--elf" => {
                let val = args.get(i + 1).ok_or_else(|| "missing value after --elf".to_string())?;
                elf_path = Some(PathBuf::from(val));
                i += 2;
            }
            "--trace" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value after --trace".to_string())?;
                trace_paths.push(PathBuf::from(val));
                i += 2;
            }
            "--out-dir" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value after --out-dir".to_string())?;
                out_dir = Some(PathBuf::from(val));
                i += 2;
            }
            other => return Err(format!("unexpected argument '{other}'")),
        }
    }

    let elf_path = elf_path.ok_or_else(|| "missing required --elf <GAME.ELF>".to_string())?;
    let out_dir = out_dir.ok_or_else(|| "missing required --out-dir <DIR>".to_string())?;
    if trace_paths.is_empty() {
        return Err("provide at least one --trace <FILE>".to_string());
    }

    let loaded = load_ps2_elf_or_iso(&elf_path)?;

    let mut db = TraceDatabase::new(Architecture::MipsR5900);
    for tp in &trace_paths {
        let trace = load_trace(tp)?;
        db.ingest(&trace).map_err(|e| e.to_string())?;
    }

    let report = db.analyze();
    fs::create_dir_all(&out_dir)
        .map_err(|e| format!("failed to create '{}': {e}", out_dir.display()))?;

    let elf_input_path = materialize_elf_for_export(&loaded, &out_dir)?;
    let csv_path = out_dir.join("recomp_trace_functions.csv");
    let toml_path = out_dir.join("ps2recomp.toml");
    let cpp_out_dir = out_dir.join("out_cpp");

    let options = ExportOptions {
        elf_input_path,
        cpp_output_dir: cpp_out_dir.to_string_lossy().into_owned(),
        functions_csv_path: csv_path.to_string_lossy().into_owned(),
    };

    let exported = export_ps2recomp(&loaded.elf, &report, &options);
    fs::write(&csv_path, &exported.functions_csv)
        .map_err(|e| format!("failed to write '{}': {e}", csv_path.display()))?;
    fs::write(&toml_path, &exported.toml)
        .map_err(|e| format!("failed to write '{}': {e}", toml_path.display()))?;

    println!("Exported PS2Recomp artifacts to {}:", out_dir.display());
    println!("  - {} ({} functions)", csv_path.display(), exported.functions.len());
    println!(
        "  - {} ({} indirect entries, {} auto-resolved stubs)",
        toml_path.display(),
        exported.entry_points.len(),
        exported.stubs.len()
    );
    Ok(())
}

fn cmd_demo(args: &[String]) -> Result<(), String> {
    let mut out_dir = PathBuf::from("demo_out");
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--out-dir" {
            let val = args
                .get(i + 1)
                .ok_or_else(|| "missing value after --out-dir".to_string())?;
            out_dir = PathBuf::from(val);
            i += 2;
        } else {
            return Err(format!("unexpected argument '{}'", args[i]));
        }
    }

    fs::create_dir_all(&out_dir)
        .map_err(|e| format!("failed to create '{}': {e}", out_dir.display()))?;

    // Synthetic stripped PS2 ELF:
    //   0x00100000: entry()
    //   0x00100010: stripped SetGsCrt syscall stub
    //   0x00100020: stripped SifSetDma syscall stub
    //   0x00100030: indirect vtable dispatch target
    //   0x00100040: cold-path function caught by runtime fallback
    let words = [
        0x0000_0000, 0x03E0_0008, 0x0000_0000, 0x0000_0000,
        0x2403_0002, 0x0000_000C, 0x03E0_0008, 0x0000_0000,
        0x2403_0077, 0x0000_000C, 0x03E0_0008, 0x0000_0000,
        0x0000_0000, 0x03E0_0008, 0x0000_0000, 0x0000_0000,
        0x0000_0000, 0x03E0_0008, 0x0000_0000, 0x0000_0000,
    ];
    let elf_bytes = build_synthetic_ps2_elf(0x0010_0000, 0x0010_0000, &words);
    let elf_path = out_dir.join("synthetic_ps2.elf");
    fs::write(&elf_path, &elf_bytes).map_err(|e| e.to_string())?;

    let mut emu_trace = TraceFile::new(Architecture::MipsR5900);
    emu_trace.events.push(TraceEvent::new(EventKind::Syscall, 0x0010_0014, 0x02, 0));
    emu_trace.events.push(TraceEvent::new(EventKind::Syscall, 0x0010_0024, 0x77, 0));
    emu_trace.events.push(TraceEvent::new(EventKind::IndirectCall, 0x0010_0000, 0x0010_0030, 25));
    emu_trace.events.push(TraceEvent::new(EventKind::IndirectBranch, 0x0010_0030, 0x0010_0034, 2));
    emu_trace.events.push(TraceEvent::new(EventKind::IndirectBranch, 0x0010_0030, 0x0010_0038, 2));

    let mut fallback_trace = TraceFile::new(Architecture::MipsR5900);
    fallback_trace
        .events
        .push(TraceEvent::new(EventKind::FallbackMiss, 0x0010_0034, 0x0010_0040, 1));

    let emu_path = out_dir.join("pcsx2_session.rtrc");
    let miss_path = out_dir.join("runtime_misses.jsonl");
    save_trace(&emu_trace, &emu_path)?;
    save_trace(&fallback_trace, &miss_path)?;

    cmd_export_ps2(&[
        "--elf".to_string(),
        elf_path.to_string_lossy().into_owned(),
        "--trace".to_string(),
        emu_path.to_string_lossy().into_owned(),
        "--trace".to_string(),
        miss_path.to_string_lossy().into_owned(),
        "--out-dir".to_string(),
        out_dir.to_string_lossy().into_owned(),
    ])
}
