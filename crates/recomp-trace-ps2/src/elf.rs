//! Minimal, safe, zero-dependency ELF32 little-endian MIPS parser for
//! PlayStation 2 Emotion Engine executables.

use std::fmt;

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS32: u8 = 1;
const ELFDATA2LSB: u8 = 1;
const EM_MIPS: u16 = 8;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;
const SHT_SYMTAB: u32 = 2;
const STT_FUNC: u8 = 2;

/// Errors returned while parsing a PS2 ELF32 binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElfError {
    /// Input buffer is too small to contain the requested ELF structure.
    Truncated(&'static str),
    /// Missing `\x7FELF` header magic.
    InvalidMagic,
    /// Not a 32-bit little-endian MIPS ELF binary.
    UnsupportedFormat(&'static str),
}

impl fmt::Display for ElfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated(what) => write!(f, "truncated ELF32 binary while reading {what}"),
            Self::InvalidMagic => f.write_str("file does not start with ELF magic"),
            Self::UnsupportedFormat(detail) => write!(f, "unsupported ELF format: {detail}"),
        }
    }
}

impl std::error::Error for ElfError {}

/// A `PT_LOAD` segment mapped into PS2 Emotion Engine memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfSegment {
    /// Guest virtual base address (`p_vaddr`).
    pub vaddr: u32,
    /// Offset in the ELF file (`p_offset`).
    pub offset: u32,
    /// Initialized bytes in the file (`p_filesz`).
    pub filesz: u32,
    /// Total mapped bytes in memory (`p_memsz`).
    pub memsz: u32,
    /// Segment permission flags (`PF_R`, `PF_W`, `PF_X`).
    pub flags: u32,
    /// Raw initialized bytes copied from the ELF image.
    pub data: Vec<u8>,
}

impl ElfSegment {
    /// Returns `true` if this segment is marked executable (`PF_X`).
    pub const fn is_executable(&self) -> bool {
        (self.flags & PF_X) != 0
    }

    /// Returns the exclusive upper virtual address of the initialized file data.
    pub const fn file_end_vaddr(&self) -> u32 {
        self.vaddr.saturating_add(self.filesz)
    }

    /// Reads a 32-bit little-endian MIPS instruction at `vaddr`, if in range.
    pub fn read_u32(&self, vaddr: u32) -> Option<u32> {
        if vaddr < self.vaddr {
            return None;
        }
        let rel = usize::try_from(vaddr - self.vaddr).ok()?;
        let slice = self.data.get(rel..rel.checked_add(4)?)?;
        Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }
}

/// An optional function symbol parsed from `.symtab` (when the ELF is unstripped).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfSymbol {
    /// Demangled or raw symbol name.
    pub name: String,
    /// Virtual start address.
    pub address: u32,
    /// Symbol byte size (may be `0` if omitted by the toolchain).
    pub size: u32,
}

/// Parsed PlayStation 2 MIPS R5900 ELF32 executable.
#[derive(Debug, Clone)]
pub struct Ps2Elf {
    /// Program entry point (`e_entry`).
    pub entry_point: u32,
    /// Loadable `PT_LOAD` segments.
    pub segments: Vec<ElfSegment>,
    /// Function symbols extracted from `.symtab` (empty for stripped retail games).
    pub function_symbols: Vec<ElfSymbol>,
    /// Function pointers extracted from `.ctors`, `.dtors`, `.init_array`, and `.fini_array`.
    pub init_fini_targets: Vec<u32>,
}

impl Ps2Elf {
    /// Parses a PS2 ELF32 little-endian MIPS binary from raw bytes.
    ///
    /// # Errors
    ///
    /// Returns an [`ElfError`] if the header, program headers, or section table
    /// are malformed or not a 32-bit little-endian MIPS executable.
    pub fn parse(bytes: &[u8]) -> Result<Self, ElfError> {
        if bytes.len() < 52 {
            return Err(ElfError::Truncated("ELF32 header"));
        }
        if bytes[0..4] != ELF_MAGIC {
            return Err(ElfError::InvalidMagic);
        }
        if bytes[4] != ELFCLASS32 {
            return Err(ElfError::UnsupportedFormat("expected 32-bit ELF (ELFCLASS32)"));
        }
        if bytes[5] != ELFDATA2LSB {
            return Err(ElfError::UnsupportedFormat(
                "expected little-endian ELF (ELFDATA2LSB)",
            ));
        }

        let machine = read_u16_le(bytes, 18)?;
        if machine != EM_MIPS {
            return Err(ElfError::UnsupportedFormat("expected EM_MIPS machine type"));
        }

        let entry_point = read_u32_le(bytes, 24)?;
        let phoff = usize::try_from(read_u32_le(bytes, 28)?)
            .map_err(|_| ElfError::Truncated("program header offset"))?;
        let shoff = usize::try_from(read_u32_le(bytes, 32)?)
            .map_err(|_| ElfError::Truncated("section header offset"))?;
        let phentsize = usize::from(read_u16_le(bytes, 42)?);
        let phnum = usize::from(read_u16_le(bytes, 44)?);
        let shentsize = usize::from(read_u16_le(bytes, 46)?);
        let shnum = usize::from(read_u16_le(bytes, 48)?);

        let mut segments = Vec::new();
        for i in 0..phnum {
            let base = phoff
                .checked_add(i.checked_mul(phentsize).ok_or(ElfError::Truncated("phdr"))?)
                .ok_or(ElfError::Truncated("phdr"))?;
            if base.checked_add(32).is_none_or(|end| end > bytes.len()) {
                return Err(ElfError::Truncated("program header entry"));
            }

            let p_type = read_u32_le(bytes, base)?;
            if p_type != PT_LOAD {
                continue;
            }
            let offset = read_u32_le(bytes, base + 4)?;
            let vaddr = read_u32_le(bytes, base + 8)?;
            let filesz = read_u32_le(bytes, base + 16)?;
            let memsz = read_u32_le(bytes, base + 20)?;
            let flags = read_u32_le(bytes, base + 24)?;

            let off_usize = usize::try_from(offset).map_err(|_| ElfError::Truncated("segment"))?;
            let fsz_usize = usize::try_from(filesz).map_err(|_| ElfError::Truncated("segment"))?;
            let end_usize = off_usize
                .checked_add(fsz_usize)
                .ok_or(ElfError::Truncated("segment data"))?;
            let data = bytes
                .get(off_usize..end_usize)
                .ok_or(ElfError::Truncated("segment data"))?
                .to_vec();

            segments.push(ElfSegment {
                vaddr,
                offset,
                filesz,
                memsz,
                flags,
                data,
            });
        }

        let shstrndx = usize::from(read_u16_le(bytes, 50)?);

        let function_symbols = if shoff > 0 && shnum > 0 && shentsize >= 40 {
            parse_symtab(bytes, shoff, shentsize, shnum)?
        } else {
            Vec::new()
        };

        let init_fini_targets = if shoff > 0 && shnum > 0 && shentsize >= 40 {
            parse_init_fini_arrays(bytes, shoff, shentsize, shnum, shstrndx)?
        } else {
            Vec::new()
        };

        Ok(Self {
            entry_point,
            segments,
            function_symbols,
            init_fini_targets,
        })
    }

    /// Reads a 32-bit little-endian MIPS instruction at `vaddr` from any
    /// loadable segment.
    pub fn read_u32(&self, vaddr: u32) -> Option<u32> {
        self.segments.iter().find_map(|seg| seg.read_u32(vaddr))
    }

    /// Returns `true` if `vaddr` falls inside an executable `PT_LOAD` segment.
    pub fn is_executable_addr(&self, vaddr: u32) -> bool {
        self.segments
            .iter()
            .any(|seg| seg.is_executable() && vaddr >= seg.vaddr && vaddr < seg.file_end_vaddr())
    }

    /// Returns the exclusive upper bound of the executable segment containing `vaddr`.
    pub fn executable_segment_end(&self, vaddr: u32) -> Option<u32> {
        self.segments
            .iter()
            .find(|seg| seg.is_executable() && vaddr >= seg.vaddr && vaddr < seg.file_end_vaddr())
            .map(ElfSegment::file_end_vaddr)
    }
}

/// Builds a minimal valid PS2 ELF32 binary containing a single executable
/// `PT_LOAD` segment. Useful for unit tests and CLI demos.
pub fn build_synthetic_ps2_elf(base_vaddr: u32, entry_point: u32, code_words: &[u32]) -> Vec<u8> {
    let header_size: u32 = 52;
    let phdr_size: u32 = 32;
    let code_offset: u32 = header_size + phdr_size;
    let code_len: u32 = u32::try_from(code_words.len() * 4).unwrap_or(0);

    let mut out = vec![0u8; (code_offset + code_len) as usize];
    out[0..4].copy_from_slice(&ELF_MAGIC);
    out[4] = ELFCLASS32;
    out[5] = ELFDATA2LSB;
    out[6] = 1; // EV_CURRENT
    out[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    out[18..20].copy_from_slice(&EM_MIPS.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[24..28].copy_from_slice(&entry_point.to_le_bytes());
    out[28..32].copy_from_slice(&header_size.to_le_bytes()); // e_phoff
    out[40..42].copy_from_slice(&52u16.to_le_bytes()); // e_ehsize
    out[42..44].copy_from_slice(&32u16.to_le_bytes()); // e_phentsize
    out[44..46].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

    // Single PT_LOAD executable segment
    let p = header_size as usize;
    out[p..p + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    out[p + 4..p + 8].copy_from_slice(&code_offset.to_le_bytes());
    out[p + 8..p + 12].copy_from_slice(&base_vaddr.to_le_bytes());
    out[p + 12..p + 16].copy_from_slice(&base_vaddr.to_le_bytes());
    out[p + 16..p + 20].copy_from_slice(&code_len.to_le_bytes());
    out[p + 20..p + 24].copy_from_slice(&code_len.to_le_bytes());
    out[p + 24..p + 28].copy_from_slice(&(PF_X | 4).to_le_bytes()); // PF_R | PF_X
    out[p + 28..p + 32].copy_from_slice(&4u32.to_le_bytes());

    let mut cursor = code_offset as usize;
    for &word in code_words {
        out[cursor..cursor + 4].copy_from_slice(&word.to_le_bytes());
        cursor += 4;
    }

    out
}

fn parse_symtab(
    bytes: &[u8],
    shoff: usize,
    shentsize: usize,
    shnum: usize,
) -> Result<Vec<ElfSymbol>, ElfError> {
    let mut symbols = Vec::new();

    for i in 0..shnum {
        let sh = shoff
            .checked_add(i.checked_mul(shentsize).ok_or(ElfError::Truncated("shdr"))?)
            .ok_or(ElfError::Truncated("shdr"))?;
        if sh.checked_add(40).is_none_or(|end| end > bytes.len()) {
            return Err(ElfError::Truncated("section header"));
        }

        let sh_type = read_u32_le(bytes, sh + 4)?;
        if sh_type != SHT_SYMTAB {
            continue;
        }

        let sym_off = usize::try_from(read_u32_le(bytes, sh + 16)?)
            .map_err(|_| ElfError::Truncated("symtab offset"))?;
        let sym_size = usize::try_from(read_u32_le(bytes, sh + 20)?)
            .map_err(|_| ElfError::Truncated("symtab size"))?;
        let str_idx = usize::try_from(read_u32_le(bytes, sh + 24)?)
            .map_err(|_| ElfError::Truncated("strtab index"))?;
        let entsize = usize::try_from(read_u32_le(bytes, sh + 36)?)
            .map_err(|_| ElfError::Truncated("symtab entsize"))?;

        if entsize < 16 || str_idx >= shnum {
            continue;
        }

        let str_sh = shoff + str_idx * shentsize;
        if str_sh.checked_add(40).is_none_or(|end| end > bytes.len()) {
            continue;
        }
        let str_off = usize::try_from(read_u32_le(bytes, str_sh + 16)?)
            .map_err(|_| ElfError::Truncated("strtab offset"))?;
        let str_size = usize::try_from(read_u32_le(bytes, str_sh + 20)?)
            .map_err(|_| ElfError::Truncated("strtab size"))?;
        let Some(strtab) = bytes.get(str_off..str_off.saturating_add(str_size)) else {
            continue;
        };

        let count = sym_size / entsize;
        for s in 0..count {
            let off = sym_off + s * entsize;
            if off.checked_add(16).is_none_or(|end| end > bytes.len()) {
                break;
            }
            let st_name = usize::try_from(read_u32_le(bytes, off)?).unwrap_or(usize::MAX);
            let st_value = read_u32_le(bytes, off + 4)?;
            let sym_byte_len = read_u32_le(bytes, off + 8)?;
            let st_info = bytes[off + 12];
            if (st_info & 0x0F) != STT_FUNC || st_value == 0 {
                continue;
            }
            if let Some(name) = read_cstr(strtab, st_name) {
                if !name.is_empty() {
                    symbols.push(ElfSymbol {
                        name,
                        address: st_value,
                        size: sym_byte_len,
                    });
                }
            }
        }
    }

    Ok(symbols)
}

/// Extracts 32-bit function pointers from C++ initializer/finalizer sections
/// (`.ctors`, `.dtors`, `.init_array`, `.fini_array`). PS2 GCC/SNC stores global
/// constructors here, and `ran-j/PS2Recomp` treats every one as correctness-critical!
fn parse_init_fini_arrays(
    bytes: &[u8],
    shoff: usize,
    shentsize: usize,
    shnum: usize,
    shstrndx: usize,
) -> Result<Vec<u32>, ElfError> {
    if shstrndx >= shnum {
        return Ok(Vec::new());
    }
    let shstr_hdr = shoff + shstrndx * shentsize;
    if shstr_hdr.checked_add(40).is_none_or(|end| end > bytes.len()) {
        return Ok(Vec::new());
    }
    let shstr_off = usize::try_from(read_u32_le(bytes, shstr_hdr + 16)?)
        .map_err(|_| ElfError::Truncated("shstrtab offset"))?;
    let shstr_size = usize::try_from(read_u32_le(bytes, shstr_hdr + 20)?)
        .map_err(|_| ElfError::Truncated("shstrtab size"))?;
    let Some(shstrtab) = bytes.get(shstr_off..shstr_off.saturating_add(shstr_size)) else {
        return Ok(Vec::new());
    };

    let mut targets = Vec::new();
    for i in 0..shnum {
        let sh = shoff + i * shentsize;
        if sh.checked_add(40).is_none_or(|end| end > bytes.len()) {
            break;
        }
        let name_off = usize::try_from(read_u32_le(bytes, sh)?).unwrap_or(usize::MAX);
        let Some(name) = read_cstr(shstrtab, name_off) else {
            continue;
        };
        let is_init_table = matches!(
            name.as_str(),
            ".ctors" | ".dtors" | ".init_array" | ".fini_array"
        ) || name.starts_with(".ctors.")
            || name.starts_with(".init_array.");
        if !is_init_table {
            continue;
        }

        let sec_off = usize::try_from(read_u32_le(bytes, sh + 16)?)
            .map_err(|_| ElfError::Truncated("init table offset"))?;
        let sec_size = usize::try_from(read_u32_le(bytes, sh + 20)?)
            .map_err(|_| ElfError::Truncated("init table size"))?;
        let Some(data) = bytes.get(sec_off..sec_off.saturating_add(sec_size)) else {
            continue;
        };

        for chunk in data.chunks_exact(4) {
            let ptr = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            // Skip standard `.ctors` sentinels (`0x00000000` and `0xFFFFFFFF`).
            if ptr != 0 && ptr != u32::MAX && ptr.trailing_zeros() >= 2 {
                targets.push(ptr);
            }
        }
    }

    Ok(targets)
}

fn read_cstr(table: &[u8], offset: usize) -> Option<String> {
    let tail = table.get(offset..)?;
    let nul = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    std::str::from_utf8(&tail[..nul]).ok().map(ToString::to_string)
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, ElfError> {
    let slice = bytes
        .get(offset..offset + 2)
        .ok_or(ElfError::Truncated("u16"))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, ElfError> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or(ElfError::Truncated("u32"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_synthetic_ps2_elf() {
        let code = [0x2403_0002, 0x0000_000C, 0x03E0_0008, 0x0000_0000];
        let raw = build_synthetic_ps2_elf(0x0010_0000, 0x0010_0000, &code);
        let parsed = Ps2Elf::parse(&raw);
        assert!(parsed.is_ok());
        if let Ok(elf) = parsed {
            assert_eq!(elf.entry_point, 0x0010_0000);
            assert_eq!(elf.read_u32(0x0010_0000), Some(0x2403_0002));
            assert_eq!(elf.read_u32(0x0010_0008), Some(0x03E0_0008));
            assert!(elf.is_executable_addr(0x0010_0004));
        }
    }
}
