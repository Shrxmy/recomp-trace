//! Compact little-endian binary codec (`RTRC` v1).

use std::io::{Read, Write};

use crate::error::{FormatError, Result};
use crate::{Architecture, EventKind, TraceEvent, TraceFile, TraceHeader};

/// 4-byte file magic (`"RTRC"`).
pub const MAGIC: [u8; 4] = *b"RTRC";

/// Current binary format version.
pub const VERSION: u16 = 1;

/// Fixed byte length of an `RTRC` header.
pub const HEADER_SIZE: usize = 16;

/// Fixed byte length of each `RTRC` event record.
pub const RECORD_SIZE: usize = 24;

/// Encodes a [`TraceFile`] into the `RTRC` v1 binary format.
///
/// # Errors
///
/// Returns [`FormatError::Io`] if writing to `writer` fails.
pub fn write_binary<W: Write>(trace: &TraceFile, mut writer: W) -> Result<()> {
    let mut header = [0u8; HEADER_SIZE];
    header[0..4].copy_from_slice(&MAGIC);
    header[4..6].copy_from_slice(&trace.header.version.to_le_bytes());
    header[6..8].copy_from_slice(&(trace.header.architecture as u16).to_le_bytes());
    header[8..12].copy_from_slice(&trace.header.flags.to_le_bytes());
    writer.write_all(&header)?;

    let mut buf = [0u8; RECORD_SIZE];
    for event in &trace.events {
        buf[0] = event.kind as u8;
        buf[1] = event.flags;
        buf[2..4].copy_from_slice(&0u16.to_le_bytes());
        buf[4..12].copy_from_slice(&event.src_pc.to_le_bytes());
        buf[12..20].copy_from_slice(&event.dst_pc.to_le_bytes());
        buf[20..24].copy_from_slice(&event.aux.to_le_bytes());
        writer.write_all(&buf)?;
    }

    Ok(())
}

/// Decodes a [`TraceFile`] from the `RTRC` v1 binary format.
///
/// # Errors
///
/// Returns a [`FormatError`] if the magic header, version, architecture,
/// event kind, or trailing record framing is invalid, or on I/O failure.
pub fn read_binary<R: Read>(mut reader: R) -> Result<TraceFile> {
    let mut header_buf = [0u8; HEADER_SIZE];
    reader.read_exact(&mut header_buf)?;

    let magic = [header_buf[0], header_buf[1], header_buf[2], header_buf[3]];
    if magic != MAGIC {
        return Err(FormatError::InvalidMagic(magic));
    }

    let version = u16::from_le_bytes([header_buf[4], header_buf[5]]);
    if version != VERSION {
        return Err(FormatError::UnsupportedVersion(version));
    }

    let arch_raw = u16::from_le_bytes([header_buf[6], header_buf[7]]);
    let architecture = Architecture::from_u16(arch_raw)?;
    let flags = u32::from_le_bytes([header_buf[8], header_buf[9], header_buf[10], header_buf[11]]);

    let header = TraceHeader {
        version,
        architecture,
        flags,
    };

    let mut events = Vec::new();
    let mut rec_buf = [0u8; RECORD_SIZE];

    loop {
        let mut filled = 0usize;
        while filled < RECORD_SIZE {
            let n = reader.read(&mut rec_buf[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }

        if filled == 0 {
            break;
        }
        if filled < RECORD_SIZE {
            return Err(FormatError::TruncatedRecord {
                trailing_bytes: filled,
            });
        }

        let kind = EventKind::from_u8(rec_buf[0])?;
        let ev_flags = rec_buf[1];
        let src_pc = u64::from_le_bytes([
            rec_buf[4],
            rec_buf[5],
            rec_buf[6],
            rec_buf[7],
            rec_buf[8],
            rec_buf[9],
            rec_buf[10],
            rec_buf[11],
        ]);
        let dst_pc = u64::from_le_bytes([
            rec_buf[12],
            rec_buf[13],
            rec_buf[14],
            rec_buf[15],
            rec_buf[16],
            rec_buf[17],
            rec_buf[18],
            rec_buf[19],
        ]);
        let aux = u32::from_le_bytes([rec_buf[20], rec_buf[21], rec_buf[22], rec_buf[23]]);

        events.push(TraceEvent {
            kind,
            flags: ev_flags,
            src_pc,
            dst_pc,
            aux,
        });
    }

    Ok(TraceFile { header, events })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_roundtrip_preserves_header_and_events() {
        let mut trace = TraceFile::new(Architecture::MipsR5900);
        trace.events.push(TraceEvent::new(
            EventKind::DirectCall,
            0x0010_0100,
            0x0010_2000,
            0,
        ));
        trace.events.push(TraceEvent {
            kind: EventKind::IndirectBranch,
            flags: 1,
            src_pc: 0x0010_2040,
            dst_pc: 0x0010_2088,
            aux: 2,
        });
        trace.events.push(TraceEvent::new(
            EventKind::OverlayLoad,
            0x0040_0000,
            0x0001_8000,
            0xDEAD_BEEF,
        ));

        let mut bytes = Vec::new();
        assert!(write_binary(&trace, &mut bytes).is_ok());
        assert_eq!(bytes.len(), HEADER_SIZE + 3 * RECORD_SIZE);

        let decoded = read_binary(bytes.as_slice());
        assert!(decoded.is_ok());
        if let Ok(decoded) = decoded {
            assert_eq!(decoded, trace);
        }
    }

    #[test]
    fn binary_rejects_bad_magic() {
        let bad = b"NOPE\x01\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00";
        let res = read_binary(&bad[..]);
        assert!(matches!(res, Err(FormatError::InvalidMagic(_))));
    }

    #[test]
    fn binary_rejects_truncated_record() {
        let mut bytes = Vec::new();
        let trace = TraceFile::new(Architecture::MipsR5900);
        assert!(write_binary(&trace, &mut bytes).is_ok());
        bytes.extend_from_slice(&[1, 0, 0, 0, 0]);
        let res = read_binary(bytes.as_slice());
        assert!(matches!(
            res,
            Err(FormatError::TruncatedRecord { trailing_bytes: 5 })
        ));
    }
}
