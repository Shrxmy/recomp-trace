//! Nintendo GameCube / Wii (PowerPC Gekko / Broadway) `.dol` & `.iso` binary
//! parser, static indirect-CFG scanner, big-endian jump-table corroborator,
//! and recompilation config exporter.
//!
//! Credit: GameCube `.dol` and disc header layouts follow the community
//! documentation maintained by [WiiBrew](https://wiibrew.org/wiki/DOL) and the
//! [Dolphin Emulator](https://dolphin-emu.org/) project.

pub mod dol;
pub mod gcn_export;
pub mod ppc_scan;

pub use dol::{extract_main_dol_from_iso, DolError, DolSection, ExtractedGcDol, GcDol};
pub use gcn_export::{export_gcn_recomp, GcnExport, GcnExportOptions, GcnFunctionRecord};
pub use ppc_scan::{
    corroborate_ppc_jump_tables, scan_gc_dol, PpcCorroboratedJumpTable, PpcStaticScanReport,
};
