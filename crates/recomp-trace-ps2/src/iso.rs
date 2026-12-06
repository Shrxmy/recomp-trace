//! Zero-dependency ISO9660 reader for extracting the PlayStation 2 boot ELF
//! (specified by `BOOT2 = cdrom0:\...` inside `SYSTEM.CNF`) directly from `.iso`
//! disc images.

use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

const SECTOR_SIZE: u64 = 2048;
const PVD_SECTOR: u64 = 16;

/// Errors returned while reading a PS2 ISO9660 disc image.
#[derive(Debug)]
pub enum IsoError {
    /// Underlying filesystem I/O failure.
    Io(io::Error),
    /// Primary Volume Descriptor did not contain the `CD001` identifier.
    InvalidIso9660,
    /// Required file (`SYSTEM.CNF` or the boot ELF) was not found in the image.
    FileNotFound(String),
    /// `SYSTEM.CNF` did not contain a valid `BOOT2 = cdrom0:\...` line.
    MissingBoot2Entry,
}

impl fmt::Display for IsoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "ISO I/O error: {err}"),
            Self::InvalidIso9660 => f.write_str("file is not a standard 2048-byte/sector ISO9660 image"),
            Self::FileNotFound(name) => write!(f, "file '{name}' not found in ISO9660 image"),
            Self::MissingBoot2Entry => f.write_str("SYSTEM.CNF does not contain a valid BOOT2 entry"),
        }
    }
}

impl std::error::Error for IsoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for IsoError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// Extracted PlayStation 2 boot executable metadata and raw ELF bytes.
#[derive(Debug, Clone)]
pub struct ExtractedPs2BootElf {
    /// Disc-relative path parsed from `SYSTEM.CNF` (e.g. `SLUS_207.86`).
    pub boot_name: String,
    /// Raw ELF32 bytes read from the ISO image.
    pub elf_bytes: Vec<u8>,
}

/// Extracts the main PlayStation 2 boot ELF referenced by `SYSTEM.CNF` from an
/// uncompressed ISO9660 `.iso` image.
///
/// # Errors
///
/// Returns [`IsoError`] if the image is not a valid ISO9660 disc, `SYSTEM.CNF`
/// is missing or malformed, or the referenced boot ELF cannot be read.
pub fn extract_boot_elf_from_iso(iso_path: &Path) -> Result<ExtractedPs2BootElf, IsoError> {
    let mut file = File::open(iso_path)?;
    let (root_lba, root_size) = read_root_directory_extent(&mut file)?;

    let sys_cnf_bytes = read_iso_path(&mut file, root_lba, root_size, &["SYSTEM.CNF"])?;
    let sys_cnf = String::from_utf8_lossy(&sys_cnf_bytes);
    let boot_rel_path = parse_boot2_path(&sys_cnf).ok_or(IsoError::MissingBoot2Entry)?;

    let segments: Vec<&str> = boot_rel_path
        .split(['\\', '/'])
        .filter(|s| !s.is_empty())
        .collect();
    if segments.is_empty() {
        return Err(IsoError::MissingBoot2Entry);
    }

    let elf_bytes = read_iso_path(&mut file, root_lba, root_size, &segments)?;
    Ok(ExtractedPs2BootElf {
        boot_name: boot_rel_path,
        elf_bytes,
    })
}

fn read_root_directory_extent(file: &mut File) -> Result<(u32, u32), IsoError> {
    let _ = file.seek(SeekFrom::Start(PVD_SECTOR * SECTOR_SIZE))?;
    let mut pvd = [0u8; 2048];
    file.read_exact(&mut pvd)?;

    if pvd[0] != 1 || &pvd[1..6] != b"CD001" {
        return Err(IsoError::InvalidIso9660);
    }

    // Root directory record starts at PVD offset 156 (34 bytes).
    let root_lba = u32::from_le_bytes([pvd[158], pvd[159], pvd[160], pvd[161]]);
    let root_size = u32::from_le_bytes([pvd[166], pvd[167], pvd[168], pvd[169]]);
    Ok((root_lba, root_size))
}

fn read_iso_path(
    file: &mut File,
    mut dir_lba: u32,
    mut dir_size: u32,
    components: &[&str],
) -> Result<Vec<u8>, IsoError> {
    for (idx, &comp) in components.iter().enumerate() {
        let is_last = idx + 1 == components.len();
        let target_upper = strip_iso_version(comp).to_ascii_uppercase();

        let dir_bytes = read_extent(file, dir_lba, dir_size)?;
        let Some((entry_lba, entry_size, is_dir)) = find_in_directory(&dir_bytes, &target_upper)
        else {
            return Err(IsoError::FileNotFound(components.join("/")));
        };

        if is_last {
            return read_extent(file, entry_lba, entry_size);
        }
        if !is_dir {
            return Err(IsoError::FileNotFound(components.join("/")));
        }
        dir_lba = entry_lba;
        dir_size = entry_size;
    }

    Err(IsoError::FileNotFound(components.join("/")))
}

fn read_extent(file: &mut File, lba: u32, size: u32) -> Result<Vec<u8>, IsoError> {
    let byte_offset = u64::from(lba) * SECTOR_SIZE;
    let _ = file.seek(SeekFrom::Start(byte_offset))?;
    let len = usize::try_from(size).map_err(|_| IsoError::InvalidIso9660)?;
    let mut buf = vec![0u8; len];
    file.read_exact(&mut buf)?;
    Ok(buf)
}

fn find_in_directory(dir_bytes: &[u8], target_upper: &str) -> Option<(u32, u32, bool)> {
    let mut offset = 0usize;
    while offset < dir_bytes.len() {
        let rec_len = usize::from(dir_bytes[offset]);
        if rec_len == 0 {
            // Advance to next 2048-byte sector boundary.
            let next_sector = ((offset / 2048) + 1) * 2048;
            if next_sector >= dir_bytes.len() {
                break;
            }
            offset = next_sector;
            continue;
        }
        if offset + rec_len > dir_bytes.len() || rec_len < 34 {
            break;
        }

        let rec = &dir_bytes[offset..offset + rec_len];
        let lba = u32::from_le_bytes([rec[2], rec[3], rec[4], rec[5]]);
        let size = u32::from_le_bytes([rec[10], rec[11], rec[12], rec[13]]);
        let flags = rec[25];
        let name_len = usize::from(rec[32]);

        if 33 + name_len <= rec.len() {
            let raw_name = &rec[33..33 + name_len];
            let name = String::from_utf8_lossy(raw_name);
            let normalized = strip_iso_version(&name).to_ascii_uppercase();
            if normalized == target_upper {
                return Some((lba, size, (flags & 0x02) != 0));
            }
        }

        offset += rec_len;
    }
    None
}

fn strip_iso_version(name: &str) -> &str {
    name.split(';').next().unwrap_or(name)
}

fn parse_boot2_path(system_cnf: &str) -> Option<String> {
    for line in system_cnf.lines() {
        let trimmed = line.trim();
        let Some((lhs, rhs)) = trimmed.split_once('=') else {
            continue;
        };
        if !lhs.trim().eq_ignore_ascii_case("BOOT2") {
            continue;
        }
        let val = rhs.trim();
        let without_dev = val
            .strip_prefix("cdrom0:")
            .or_else(|| val.strip_prefix("CDROM0:"))
            .unwrap_or(val);
        let cleaned = strip_iso_version(without_dev.trim_start_matches(['\\', '/']));
        if !cleaned.is_empty() {
            return Some(cleaned.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_ps2_system_cnf_boot2_line() {
        let cnf = "BOOT2 = cdrom0:\\SLUS_207.86;1\r\nVER = 1.00\r\nVMODE = NTSC\r\n";
        assert_eq!(parse_boot2_path(cnf).as_deref(), Some("SLUS_207.86"));
    }
}
