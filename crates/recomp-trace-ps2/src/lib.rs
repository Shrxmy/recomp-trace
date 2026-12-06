//! PlayStation 2 (MIPS R5900) ELF analysis, ISO9660 boot extraction, static
//! jump-table corroboration, EE syscall stub recognition, and drop-in
//! configuration export for [`ran-j/PS2Recomp`](https://github.com/ran-j/PS2Recomp).

pub mod elf;
pub mod iso;
pub mod jumptable;
pub mod pine;
pub mod ps2recomp;
pub mod r5900_fallback;
pub mod static_scan;
pub mod syscall;

pub use elf::{ElfError, ElfSegment, ElfSymbol, Ps2Elf};
pub use iso::{extract_boot_elf_from_iso, ExtractedPs2BootElf, IsoError};
pub use jumptable::{
    corroborate_jump_tables, discover_static_jump_tables, merge_jump_tables, CorroboratedJumpTable,
};
pub use pine::{EmuStatus, OverlayMonitor, PineClient, PineError, DEFAULT_PINE_PORT};
pub use ps2recomp::{
    export_ps2recomp, ExportOptions, FunctionRecord, Ps2RecompExport, ResolvedStub,
};
pub use r5900_fallback::{FlatMemory, GuestMemory, R5900FallbackCpu, StepStop};
pub use static_scan::{scan_ps2_elf, StaticScanReport};
pub use syscall::{ee_syscall_name, is_mips_jr_ra, is_mips_syscall};
