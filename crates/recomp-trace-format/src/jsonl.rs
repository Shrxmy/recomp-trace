//! Human-readable JSON Lines (`.jsonl`) codec for debugging and scripting.
//!
//! Line 1 carries the stream header:
//! `{"type":"header","version":1,"arch":"mips-r5900","flags":0}`
//!
//! Subsequent lines carry individual events:
//! `{"type":"event","kind":"indirect_branch","src":"0x00102040","dst":"0x00102088","aux":2,"flags":0}`

use std::io::{BufRead, Write};

use crate::error::{FormatError, Result};
use crate::{Architecture, EventKind, TraceEvent, TraceFile, TraceHeader, VERSION};

/// Encodes a [`TraceFile`] as newline-delimited JSON objects.
///
/// # Errors
///
/// Returns [`FormatError::Io`] if writing fails.
pub fn write_jsonl<W: Write>(trace: &TraceFile, mut writer: W) -> Result<()> {
    writeln!(
        writer,
        "{{\"type\":\"header\",\"version\":{},\"arch\":\"{}\",\"flags\":{}}}",
        trace.header.version,
        trace.header.architecture.as_str(),
        trace.header.flags
    )?;

    for ev in &trace.events {
        writeln!(
            writer,
            "{{\"type\":\"event\",\"kind\":\"{}\",\"src\":\"0x{:08x}\",\"dst\":\"0x{:08x}\",\"aux\":{},\"flags\":{}}}",
            ev.kind.as_str(),
            ev.src_pc,
            ev.dst_pc,
            ev.aux,
            ev.flags
        )?;
    }
    Ok(())
}

/// Decodes a [`TraceFile`] from newline-delimited JSON objects.
///
/// # Errors
///
/// Returns [`FormatError::InvalidJsonLine`] if any line is malformed or missing
/// required fields, or [`FormatError::Io`] on I/O failure.
pub fn read_jsonl<R: BufRead>(reader: R) -> Result<TraceFile> {
    let mut header: Option<TraceHeader> = None;
    let mut events = Vec::new();

    for (idx, line_res) in reader.lines().enumerate() {
        let line_no = idx + 1;
        let raw = line_res?;
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let pairs = parse_flat_json_object(trimmed, line_no)?;
        let record_type = find_field(&pairs, "type", line_no)?;

        match record_type {
            "header" => {
                let version = parse_u16_field(&pairs, "version", line_no)?;
                if version != VERSION {
                    return Err(FormatError::UnsupportedVersion(version));
                }
                let arch_str = find_field(&pairs, "arch", line_no)?;
                let architecture = Architecture::from_name(arch_str).map_err(|_| {
                    FormatError::InvalidJsonLine {
                        line: line_no,
                        detail: format!("unknown arch '{arch_str}'"),
                    }
                })?;
                let flags = optional_u32_field(&pairs, "flags", line_no)?.unwrap_or(0);
                header = Some(TraceHeader {
                    version,
                    architecture,
                    flags,
                });
            }
            "event" => {
                let kind_str = find_field(&pairs, "kind", line_no)?;
                let kind = EventKind::from_name(kind_str).map_err(|_| {
                    FormatError::InvalidJsonLine {
                        line: line_no,
                        detail: format!("unknown event kind '{kind_str}'"),
                    }
                })?;
                let src_pc = parse_u64_field(&pairs, "src", line_no)?;
                let dst_pc = parse_u64_field(&pairs, "dst", line_no)?;
                let aux = optional_u32_field(&pairs, "aux", line_no)?.unwrap_or(0);
                let flags = optional_u8_field(&pairs, "flags", line_no)?.unwrap_or(0);
                events.push(TraceEvent {
                    kind,
                    flags,
                    src_pc,
                    dst_pc,
                    aux,
                });
            }
            other => {
                return Err(FormatError::InvalidJsonLine {
                    line: line_no,
                    detail: format!("unexpected record type '{other}'"),
                });
            }
        }
    }

    let header = header.ok_or_else(|| FormatError::InvalidJsonLine {
        line: 0,
        detail: "missing header record".to_string(),
    })?;

    Ok(TraceFile { header, events })
}

fn parse_flat_json_object(input: &str, line: usize) -> Result<Vec<(String, String)>> {
    let inner = input
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or_else(|| FormatError::InvalidJsonLine {
            line,
            detail: "expected JSON object delimited by '{' and '}'".to_string(),
        })?;

    let mut pairs = Vec::new();
    for segment in inner.split(',') {
        let seg = segment.trim();
        if seg.is_empty() {
            continue;
        }
        let (k, v) = seg.split_once(':').ok_or_else(|| FormatError::InvalidJsonLine {
            line,
            detail: format!("expected key:value pair in '{seg}'"),
        })?;
        let key = unquote(k.trim(), line)?;
        let val = v.trim();
        let unquoted = if val.starts_with('"') {
            unquote(val, line)?
        } else {
            val.to_string()
        };
        pairs.push((key, unquoted));
    }
    Ok(pairs)
}

fn unquote(s: &str, line: usize) -> Result<String> {
    s.strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .map(ToString::to_string)
        .ok_or_else(|| FormatError::InvalidJsonLine {
            line,
            detail: format!("expected quoted string, found '{s}'"),
        })
}

fn find_field<'a>(pairs: &'a [(String, String)], key: &str, line: usize) -> Result<&'a str> {
    pairs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
        .ok_or_else(|| FormatError::InvalidJsonLine {
            line,
            detail: format!("missing required field '{key}'"),
        })
}

fn parse_u64_value(raw: &str, key: &str, line: usize) -> Result<u64> {
    let parsed = if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
    } else {
        raw.parse::<u64>()
    };
    parsed.map_err(|_| FormatError::InvalidJsonLine {
        line,
        detail: format!("invalid integer for '{key}': '{raw}'"),
    })
}

fn parse_u64_field(pairs: &[(String, String)], key: &str, line: usize) -> Result<u64> {
    let raw = find_field(pairs, key, line)?;
    parse_u64_value(raw, key, line)
}

fn parse_u16_field(pairs: &[(String, String)], key: &str, line: usize) -> Result<u16> {
    let val = parse_u64_field(pairs, key, line)?;
    u16::try_from(val).map_err(|_| FormatError::InvalidJsonLine {
        line,
        detail: format!("value out of u16 range for '{key}': {val}"),
    })
}

fn optional_u32_field(pairs: &[(String, String)], key: &str, line: usize) -> Result<Option<u32>> {
    match pairs.iter().find(|(k, _)| k == key) {
        None => Ok(None),
        Some((_, raw)) => {
            let val = parse_u64_value(raw, key, line)?;
            let narrow = u32::try_from(val).map_err(|_| FormatError::InvalidJsonLine {
                line,
                detail: format!("value out of u32 range for '{key}': {val}"),
            })?;
            Ok(Some(narrow))
        }
    }
}

fn optional_u8_field(pairs: &[(String, String)], key: &str, line: usize) -> Result<Option<u8>> {
    match pairs.iter().find(|(k, _)| k == key) {
        None => Ok(None),
        Some((_, raw)) => {
            let val = parse_u64_value(raw, key, line)?;
            let narrow = u8::try_from(val).map_err(|_| FormatError::InvalidJsonLine {
                line,
                detail: format!("value out of u8 range for '{key}': {val}"),
            })?;
            Ok(Some(narrow))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn jsonl_roundtrip_preserves_events() {
        let mut trace = TraceFile::new(Architecture::MipsR5900);
        trace.events.push(TraceEvent::new(
            EventKind::IndirectCall,
            0x0010_0400,
            0x0010_8000,
            16,
        ));
        trace.events.push(TraceEvent::new(
            EventKind::FallbackMiss,
            0x0010_0500,
            0x0010_9200,
            1,
        ));

        let mut buf = Vec::new();
        assert!(write_jsonl(&trace, &mut buf).is_ok());

        let decoded = read_jsonl(Cursor::new(buf));
        assert!(decoded.is_ok());
        if let Ok(decoded) = decoded {
            assert_eq!(decoded, trace);
        }
    }
}
