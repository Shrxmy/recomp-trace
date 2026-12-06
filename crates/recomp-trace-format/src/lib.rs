//! Console-agnostic execution trace format (`RTRC` v1 binary + JSONL) for
//! trace-guided static recompilation.
//!
//! The binary format is designed for ultra-low-overhead streaming from emulator
//! hot paths (such as PCSX2's EE interpreter/dynarec) and recompiled runtime
//! cold-path fallback handlers. Every event record has a fixed 24-byte
//! little-endian layout so C/C++ hooks and Rust analyzers share exact wire parity.

pub mod binary;
pub mod error;
pub mod jsonl;

use std::fmt;

pub use binary::{read_binary, write_binary, HEADER_SIZE, MAGIC, RECORD_SIZE, VERSION};
pub use error::{FormatError, Result};
pub use jsonl::{read_jsonl, write_jsonl};

/// Target guest CPU architecture recorded in a trace header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum Architecture {
    /// Unknown or generic architecture.
    Generic = 0,
    /// PlayStation 2 Emotion Engine (MIPS R5900).
    MipsR5900 = 1,
    /// Nintendo 64 CPU (MIPS R4300i).
    MipsR4300i = 2,
    /// GameCube / Wii CPU (PowerPC Gekko / Broadway).
    PowerPcGekko = 3,
    /// PlayStation Portable CPU (MIPS Allegrex).
    MipsAllegrex = 4,
    /// PlayStation 3 Cell Broadband Engine (PPU / SPU).
    CellBe = 5,
}

impl Architecture {
    /// Converts a raw wire `u16` identifier into an [`Architecture`].
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::UnknownArchitecture`] if `raw` is not recognized.
    pub fn from_u16(raw: u16) -> Result<Self> {
        match raw {
            0 => Ok(Self::Generic),
            1 => Ok(Self::MipsR5900),
            2 => Ok(Self::MipsR4300i),
            3 => Ok(Self::PowerPcGekko),
            4 => Ok(Self::MipsAllegrex),
            5 => Ok(Self::CellBe),
            other => Err(FormatError::UnknownArchitecture(other)),
        }
    }

    /// Parses an architecture name from its canonical string identifier.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidJsonLine`] if `name` is not recognized.
    pub fn from_name(name: &str) -> Result<Self> {
        match name.to_ascii_lowercase().as_str() {
            "generic" => Ok(Self::Generic),
            "mips-r5900" | "ps2" | "r5900" => Ok(Self::MipsR5900),
            "mips-r4300i" | "n64" | "r4300i" => Ok(Self::MipsR4300i),
            "powerpc-gekko" | "gc" | "wii" | "gekko" => Ok(Self::PowerPcGekko),
            "mips-allegrex" | "psp" | "allegrex" => Ok(Self::MipsAllegrex),
            "cell-be" | "ps3" | "cell" => Ok(Self::CellBe),
            _ => Err(FormatError::InvalidJsonLine {
                line: 0,
                detail: format!("unknown architecture '{name}'"),
            }),
        }
    }

    /// Returns the canonical lowercase string name of this architecture.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Generic => "generic",
            Self::MipsR5900 => "mips-r5900",
            Self::MipsR4300i => "mips-r4300i",
            Self::PowerPcGekko => "powerpc-gekko",
            Self::MipsAllegrex => "mips-allegrex",
            Self::CellBe => "cell-be",
        }
    }
}

impl fmt::Display for Architecture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Metadata header of an `RTRC` trace stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceHeader {
    /// Wire format version (currently [`VERSION`]).
    pub version: u16,
    /// Guest CPU architecture.
    pub architecture: Architecture,
    /// Reserved bitfield flags.
    pub flags: u32,
}

impl TraceHeader {
    /// Creates a new v1 trace header for the given [`Architecture`].
    pub const fn new(architecture: Architecture) -> Self {
        Self {
            version: VERSION,
            architecture,
            flags: 0,
        }
    }
}

/// Discriminant for a single trace event record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum EventKind {
    /// Indirect branch (e.g. MIPS `JR` for switch/jump tables or tail calls).
    IndirectBranch = 1,
    /// Direct function call (e.g. MIPS `JAL`).
    DirectCall = 2,
    /// Indirect function call (e.g. MIPS `JALR`, vtable / function pointer).
    IndirectCall = 3,
    /// Function return (e.g. MIPS `JR $ra`).
    FunctionReturn = 4,
    /// Dynamic code overlay loaded into guest memory (`src_pc` = addr, `dst_pc` = size, `aux` = hash).
    OverlayLoad = 5,
    /// Guest OS syscall invocation (`src_pc` = callsite, `dst_pc` = syscall id, `aux` = arg0).
    Syscall = 6,
    /// Cold-path miss recorded by a statically recompiled runtime fallback handler.
    FallbackMiss = 7,
}

impl EventKind {
    /// Converts a raw wire `u8` tag into an [`EventKind`].
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::UnknownEventKind`] if `raw` is not recognized.
    pub fn from_u8(raw: u8) -> Result<Self> {
        match raw {
            1 => Ok(Self::IndirectBranch),
            2 => Ok(Self::DirectCall),
            3 => Ok(Self::IndirectCall),
            4 => Ok(Self::FunctionReturn),
            5 => Ok(Self::OverlayLoad),
            6 => Ok(Self::Syscall),
            7 => Ok(Self::FallbackMiss),
            other => Err(FormatError::UnknownEventKind(other)),
        }
    }

    /// Parses an event kind from its canonical string identifier.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidJsonLine`] if `name` is not recognized.
    pub fn from_name(name: &str) -> Result<Self> {
        match name {
            "indirect_branch" => Ok(Self::IndirectBranch),
            "direct_call" => Ok(Self::DirectCall),
            "indirect_call" => Ok(Self::IndirectCall),
            "function_return" => Ok(Self::FunctionReturn),
            "overlay_load" => Ok(Self::OverlayLoad),
            "syscall" => Ok(Self::Syscall),
            "fallback_miss" => Ok(Self::FallbackMiss),
            _ => Err(FormatError::InvalidJsonLine {
                line: 0,
                detail: format!("unknown event kind '{name}'"),
            }),
        }
    }

    /// Returns the canonical snake_case string name of this event kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IndirectBranch => "indirect_branch",
            Self::DirectCall => "direct_call",
            Self::IndirectCall => "indirect_call",
            Self::FunctionReturn => "function_return",
            Self::OverlayLoad => "overlay_load",
            Self::Syscall => "syscall",
            Self::FallbackMiss => "fallback_miss",
        }
    }
}

impl fmt::Display for EventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single execution trace observation (24 bytes on the binary wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TraceEvent {
    /// Event category.
    pub kind: EventKind,
    /// Optional architecture-specific flags (e.g. delay-slot indicator).
    pub flags: u8,
    /// Source program counter (or load address for [`EventKind::OverlayLoad`]).
    pub src_pc: u64,
    /// Target program counter (or byte length for [`EventKind::OverlayLoad`], or syscall ID).
    pub dst_pc: u64,
    /// Auxiliary metadata (register index, FNV-1a content hash, syscall arg0, or miss reason).
    pub aux: u32,
}

impl TraceEvent {
    /// Constructs a new [`TraceEvent`] with default flags (`0`).
    pub const fn new(kind: EventKind, src_pc: u64, dst_pc: u64, aux: u32) -> Self {
        Self {
            kind,
            flags: 0,
            src_pc,
            dst_pc,
            aux,
        }
    }
}

/// An in-memory representation of a complete trace file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceFile {
    /// Stream metadata header.
    pub header: TraceHeader,
    /// Ordered sequence of recorded events.
    pub events: Vec<TraceEvent>,
}

impl TraceFile {
    /// Creates an empty trace file for the specified architecture.
    pub const fn new(architecture: Architecture) -> Self {
        Self {
            header: TraceHeader::new(architecture),
            events: Vec::new(),
        }
    }
}
