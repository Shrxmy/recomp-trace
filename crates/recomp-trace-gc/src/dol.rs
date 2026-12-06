//! Zero-dependency GameCube/Wii `.dol` executable parser and `.iso`/`.gcm`
//! `main.dol` extractor.
//!
//! Unlike the PlayStation 2's little-endian ELF32, GameCube PowerPC Gekko
//! executables are big-endian `.dol` files with a fixed 256-byte header
//! describing up to 7 text (code) sections and 11 data sections.

use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

const DOL_HEADER_SIZE: usize = 0x100;
const TEXT_SECTION_COUNT: usize = 7;
const TOTAL_SECTION_COUNT: usize = 18;
const GC_DVD_MAGIC: u32 = 0xC233_9F3D;

/// Errors returned while parsing a `.dol` binary or GameCube `.iso`/`.gcm` image.
#[derive(Debug)]
pub enum DolError {
    /// Underlying filesystem I/O error.
    Io(io::Error),
    /// Buffer is too small for the 256-byte DOL header or one of its sections.
    Truncated(&'static str),
    /// File did not contain the GameCube DVD magic word (`0xC2339F3D` at `0x1C`).
    InvalidGcIsoMagic(u32),
    /// Disc header did not point to a valid `main.dol` offset.
    MissingDolOffset,
}

impl fmt::Display for DolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "DOL/ISO I/O error: {err}"),
            Self::Truncated(what) => write!(f, "truncated GameCube binary while reading {what}"),
            Self::InvalidGcIsoMagic(m) => {
                write!(f, "not a standard GameCube ISO/GCM (magic at 0x1C was 0x{m:08X})")
            }
            Self::MissingDolOffset => f.write_str("GameCube disc header has zero main.dol offset"),
        }
    }
}

impl std::error::Error for DolError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for DolError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// A single text (code) or data section inside a GameCube/Wii `.dol` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DolSection {
    /// Section index (`0..7` = text, `7..18` = data).
    pub index: usize,
    /// `true` for executable text sections (`Text0..Text6`).
    pub is_text: bool,
    /// File offset within the `.dol` image.
    pub file_offset: u32,
    /// Guest PowerPC virtual load address (typically `0x8000_xxxx`).
    pub vaddr: u32,
    /// Byte size of the section.
    pub size: u32,
    /// Raw section bytes.
    pub data: Vec<u8>,
}

impl DolSection {
    /// Exclusive upper virtual address of this section.
    pub const fn end_vaddr(&self) -> u32 {
        self.vaddr.saturating_add(self.size)
    }

    /// Reads a 32-bit big-endian PowerPC instruction or word at `vaddr`.
    pub fn read_u32_be(&self, vaddr: u32) -> Option<u32> {
        if vaddr < self.vaddr {
            return None;
        }
        let rel = usize::try_from(vaddr - self.vaddr).ok()?;
        let slice = self.data.get(rel..rel.checked_add(4)?)?;
        Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }
}

/// Parsed GameCube / Wii `.dol` executable.
#[derive(Debug, Clone)]
pub struct GcDol {
    /// Entry point PC (`0xE0` in the DOL header).
    pub entry_point: u32,
    /// Uninitialized `.bss` base virtual address.
    pub bss_addr: u32,
    /// Uninitialized `.bss` byte size.
    pub bss_size: u32,
    /// Non-empty text and data sections.
    pub sections: Vec<DolSection>,
}

impl GcDol {
    /// Parses a standalone `.dol` binary from raw bytes.
    ///
    /// # Errors
    ///
    /// Returns [`DolError::Truncated`] if the header or any referenced section
    /// lies outside `bytes`.
    pub fn parse(bytes: &[u8]) -> Result<Self, DolError> {
        if bytes.len() < DOL_HEADER_SIZE {
            return Err(DolError::Truncated("256-byte DOL header"));
        }

        let mut sections = Vec::new();
        for idx in 0..TOTAL_SECTION_COUNT {
            let file_offset = read_be_u32(bytes, idx * 4)?;
            let vaddr = read_be_u32(bytes, 0x48 + idx * 4)?;
            let size = read_be_u32(bytes, 0x90 + idx * 4)?;
            if size == 0 || file_offset == 0 {
                continue;
            }

            let start = usize::try_from(file_offset).map_err(|_| DolError::Truncated("section"))?;
            let len = usize::try_from(size).map_err(|_| DolError::Truncated("section"))?;
            let end = start
                .checked_add(len)
                .ok_or(DolError::Truncated("section bounds"))?;
            let data = bytes
                .get(start..end)
                .ok_or(DolError::Truncated("section payload"))?
                .to_vec();

            sections.push(DolSection {
                index: idx,
                is_text: idx < TEXT_SECTION_COUNT,
                file_offset,
                vaddr,
                size,
                data,
            });
        }

        let bss_addr = read_be_u32(bytes, 0xD8)?;
        let bss_size = read_be_u32(bytes, 0xDC)?;
        let entry_point = read_be_u32(bytes, 0xE0)?;

        Ok(Self {
            entry_point,
            bss_addr,
            bss_size,
            sections,
        })
    }

    /// Reads a 32-bit big-endian word at `vaddr` from any loaded section.
    pub fn read_u32_be(&self, vaddr: u32) -> Option<u32> {
        self.sections.iter().find_map(|s| s.read_u32_be(vaddr))
    }

    /// Returns `true` if `vaddr` lies inside an executable text section.
    pub fn is_text_addr(&self, vaddr: u32) -> bool {
        self.sections
            .iter()
            .any(|s| s.is_text && vaddr >= s.vaddr && vaddr < s.end_vaddr())
    }

    /// Returns the exclusive upper virtual address of the text section containing `vaddr`.
    pub fn text_section_end(&self, vaddr: u32) -> Option<u32> {
        self.sections
            .iter()
            .find(|s| s.is_text && vaddr >= s.vaddr && vaddr < s.end_vaddr())
            .map(DolSection::end_vaddr)
    }
}

/// Extracted GameCube disc metadata and raw `main.dol` bytes.
#[derive(Debug, Clone)]
pub struct ExtractedGcDol {
    /// 6-character GameCube disc ID (e.g. `GFEE01`).
    pub game_id: String,
    /// Human-readable game title stored in the disc header.
    pub game_title: String,
    /// Raw `main.dol` bytes ready for [`GcDol::parse`].
    pub dol_bytes: Vec<u8>,
}

/// Extracts `main.dol` directly from an uncompressed GameCube `.iso`/`.gcm` image.
///
/// # Errors
///
/// Returns [`DolError`] if the file is not a valid GameCube disc image or the
/// `main.dol` extent cannot be read.
pub fn extract_main_dol_from_iso(iso_path: &Path) -> Result<ExtractedGcDol, DolError> {
    let mut file = File::open(iso_path)?;
    let mut disc_hdr = [0u8; 0x440];
    file.read_exact(&mut disc_hdr)?;

    let magic = read_be_u32(&disc_hdr, 0x1C)?;
    if magic != GC_DVD_MAGIC {
        return Err(DolError::InvalidGcIsoMagic(magic));
    }

    let game_id = String::from_utf8_lossy(&disc_hdr[0..6]).into_owned();
    let title_slice = &disc_hdr[0x20..0x400];
    let title_end = title_slice
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(title_slice.len());
    let game_title = String::from_utf8_lossy(&title_slice[..title_end]).into_owned();

    let dol_offset = read_be_u32(&disc_hdr, 0x420)?;
    if dol_offset == 0 {
        return Err(DolError::MissingDolOffset);
    }

    // Read the 256-byte DOL header first to compute its exact total byte size.
    let _ = file.seek(SeekFrom::Start(u64::from(dol_offset)))?;
    let mut dol_hdr = [0u8; DOL_HEADER_SIZE];
    file.read_exact(&mut dol_hdr)?;

    let mut max_end: usize = DOL_HEADER_SIZE;
    for idx in 0..TOTAL_SECTION_COUNT {
        let off = usize::try_from(read_be_u32(&dol_hdr, idx * 4)?).unwrap_or(0);
        let sz = usize::try_from(read_be_u32(&dol_hdr, 0x90 + idx * 4)?).unwrap_or(0);
        if off > 0 && sz > 0 {
            max_end = max_end.max(off.saturating_add(sz));
        }
    }

    let _ = file.seek(SeekFrom::Start(u64::from(dol_offset)))?;
    let mut dol_bytes = vec![0u8; max_end];
    file.read_exact(&mut dol_bytes)?;

    Ok(ExtractedGcDol {
        game_id,
        game_title,
        dol_bytes,
    })
}

/// Builds a tiny valid `.dol` binary with a single text section (for unit tests).
pub fn build_synthetic_gc_dol(base_vaddr: u32, entry_point: u32, instructions: &[u32]) -> Vec<u8> {
    let code_size = u32::try_from(instructions.len() * 4).unwrap_or(0);
    let mut out = vec![0u8; DOL_HEADER_SIZE + instructions.len() * 4];
    out[0..4].copy_from_slice(&u32::try_from(DOL_HEADER_SIZE).unwrap_or(0x100).to_be_bytes());
    out[0x48..0x4C].copy_from_slice(&base_vaddr.to_be_bytes());
    out[0x90..0x94].copy_from_slice(&code_size.to_be_bytes());
    out[0xE0..0xE4].copy_from_slice(&entry_point.to_be_bytes());

    let mut cursor = DOL_HEADER_SIZE;
    for &insn in instructions {
        out[cursor..cursor + 4].copy_from_slice(&insn.to_be_bytes());
        cursor += 4;
    }
    out
}

fn read_be_u32(bytes: &[u8], offset: usize) -> Result<u32, DolError> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or(DolError::Truncated("be u32"))?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_synthetic_gc_dol() {
        // 0x80003100: bl +0x10 (0x48000011), blr (0x4E800020)
        let raw = build_synthetic_gc_dol(0x8000_3100, 0x8000_3100, &[0x4800_0011, 0x4E80_0020]);
        let parsed = GcDol::parse(&raw);
        assert!(parsed.is_ok());
        if let Ok(dol) = parsed {
            assert_eq!(dol.entry_point, 0x8000_3100);
            assert_eq!(dol.read_u32_be(0x8000_3100), Some(0x4800_0011));
            assert!(dol.is_text_addr(0x8000_3104));
        }
    }
}
