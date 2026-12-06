//! Error types for reading and writing `RTRC` binary and JSONL traces.

use std::fmt;
use std::io;

/// Convenience result alias for trace format operations.
pub type Result<T> = std::result::Result<T, FormatError>;

/// Errors that can occur while decoding or encoding a trace stream.
#[derive(Debug)]
pub enum FormatError {
    /// Underlying I/O failure.
    Io(io::Error),
    /// Binary stream did not begin with the `RTRC` magic bytes.
    InvalidMagic([u8; 4]),
    /// Binary header reported an unsupported format version.
    UnsupportedVersion(u16),
    /// Unknown architecture discriminant.
    UnknownArchitecture(u16),
    /// Unknown event kind discriminant.
    UnknownEventKind(u8),
    /// Binary stream ended mid-record.
    TruncatedRecord {
        /// Number of trailing bytes that did not form a full 24-byte record.
        trailing_bytes: usize,
    },
    /// Malformed JSONL record.
    InvalidJsonLine {
        /// 1-based line number (or `0` when not line-scoped).
        line: usize,
        /// Human-readable diagnostic message.
        detail: String,
    },
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::InvalidMagic(magic) => write!(f, "invalid RTRC magic header: {magic:02X?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported RTRC version: {v}"),
            Self::UnknownArchitecture(id) => write!(f, "unknown architecture id: {id}"),
            Self::UnknownEventKind(id) => write!(f, "unknown event kind id: {id}"),
            Self::TruncatedRecord { trailing_bytes } => {
                write!(f, "truncated RTRC record ({trailing_bytes} trailing bytes)")
            }
            Self::InvalidJsonLine { line, detail } => {
                if *line == 0 {
                    write!(f, "invalid JSONL trace: {detail}")
                } else {
                    write!(f, "invalid JSONL trace at line {line}: {detail}")
                }
            }
        }
    }
}

impl std::error::Error for FormatError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for FormatError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}
