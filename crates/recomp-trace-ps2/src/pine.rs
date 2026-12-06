//! Zero-dependency PCSX2 PINE (Protocol for Instrumentation of Network
//! Emulators) IPC client and live EE RAM overlay monitor.
//!
//! Connects to a stock `pcsx2-qt.exe` instance over TCP (`127.0.0.1:28011` on
//! Windows, enabled via `Settings -> Advanced -> Enable PINE`) without needing
//! to recompile PCSX2 from source.
//!
//! Credit: Implements the PINE IPC protocol created by the
//! [PCSX2 Team](https://github.com/PCSX2/pcsx2).

use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use recomp_trace_format::{EventKind, TraceEvent};

/// Default PCSX2 PINE TCP port on Windows.
pub const DEFAULT_PINE_PORT: u16 = 28011;

const IPC_OK: u8 = 0x00;
const CMD_READ32: u8 = 0x02;
const CMD_READ64: u8 = 0x03;
const CMD_TITLE: u8 = 0x0B;
const CMD_ID: u8 = 0x0C;
const CMD_STATUS: u8 = 0x0F;

/// Maximum `MsgRead64` commands packed into a single PINE batch packet.
const MAX_BATCH_QWORDS: usize = 512;

/// Emulator execution status reported by PINE `MsgStatus`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmuStatus {
    /// Guest game is actively executing.
    Running,
    /// Emulation is paused.
    Paused,
    /// No VM is currently running.
    Shutdown,
    /// Unrecognized status code.
    Unknown(u32),
}

impl fmt::Display for EmuStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Running => f.write_str("Running"),
            Self::Paused => f.write_str("Paused"),
            Self::Shutdown => f.write_str("Shutdown"),
            Self::Unknown(code) => write!(f, "Unknown({code})"),
        }
    }
}

/// Errors returned by [`PineClient`].
#[derive(Debug)]
pub enum PineError {
    /// Underlying TCP socket I/O error.
    Io(io::Error),
    /// PCSX2 returned `IPC_FAIL` or a non-zero status byte.
    CommandFailed(u8),
    /// Reply frame length or payload did not match the expected structure.
    MalformedReply(&'static str),
}

impl fmt::Display for PineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "PINE socket error: {err}"),
            Self::CommandFailed(code) => write!(f, "PINE command failed (status=0x{code:02X})"),
            Self::MalformedReply(detail) => write!(f, "malformed PINE reply: {detail}"),
        }
    }
}

impl std::error::Error for PineError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for PineError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// Synchronous TCP client for PCSX2's PINE IPC server.
pub struct PineClient {
    stream: TcpStream,
}

impl PineClient {
    /// Connects to a PCSX2 PINE server at `host:port` (typically `127.0.0.1:28011`).
    ///
    /// # Errors
    ///
    /// Returns [`PineError::Io`] if PCSX2 is not running or PINE is disabled.
    pub fn connect(host: &str, port: u16) -> Result<Self, PineError> {
        let stream = TcpStream::connect((host, port))?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        stream.set_nodelay(true)?;
        Ok(Self { stream })
    }

    /// Queries the current PCSX2 VM status (`MsgStatus`).
    ///
    /// # Errors
    ///
    /// Returns [`PineError`] on socket or protocol failure.
    pub fn status(&mut self) -> Result<EmuStatus, PineError> {
        let reply = self.transact(&[CMD_STATUS])?;
        if reply.len() < 4 {
            return Err(PineError::MalformedReply("expected 4-byte EmuStatus"));
        }
        let code = u32::from_le_bytes([reply[0], reply[1], reply[2], reply[3]]);
        Ok(match code {
            0 => EmuStatus::Running,
            1 => EmuStatus::Paused,
            2 => EmuStatus::Shutdown,
            other => EmuStatus::Unknown(other),
        })
    }

    /// Queries the currently loaded game title (`MsgTitle`).
    ///
    /// # Errors
    ///
    /// Returns [`PineError`] on socket or protocol failure.
    pub fn game_title(&mut self) -> Result<String, PineError> {
        self.read_pine_string(CMD_TITLE)
    }

    /// Queries the currently loaded game serial/ID (`MsgID`, e.g. `SLUS-20810`).
    ///
    /// # Errors
    ///
    /// Returns [`PineError`] on socket or protocol failure.
    pub fn game_id(&mut self) -> Result<String, PineError> {
        self.read_pine_string(CMD_ID)
    }

    /// Reads a 32-bit little-endian word from EE guest memory (`MsgRead32`).
    ///
    /// # Errors
    ///
    /// Returns [`PineError`] on socket or protocol failure.
    pub fn read_u32(&mut self, addr: u32) -> Result<u32, PineError> {
        let mut req = [0u8; 5];
        req[0] = CMD_READ32;
        req[1..5].copy_from_slice(&addr.to_le_bytes());
        let reply = self.transact(&req)?;
        if reply.len() < 4 {
            return Err(PineError::MalformedReply("expected 4-byte MsgRead32 reply"));
        }
        Ok(u32::from_le_bytes([reply[0], reply[1], reply[2], reply[3]]))
    }

    /// Reads a contiguous block of EE guest memory using batched `MsgRead64`
    /// commands for high throughput over localhost TCP.
    ///
    /// # Errors
    ///
    /// Returns [`PineError`] on socket or protocol failure.
    pub fn read_block_batched(&mut self, base_addr: u32, byte_len: usize) -> Result<Vec<u8>, PineError> {
        let qword_count = byte_len.div_ceil(8);
        let mut out = Vec::with_capacity(qword_count * 8);
        let mut remaining = qword_count;
        let mut cur_addr = base_addr;

        while remaining > 0 {
            let chunk = remaining.min(MAX_BATCH_QWORDS);
            let mut payload = Vec::with_capacity(chunk * 5);
            for i in 0..chunk {
                let offset = u32::try_from(i * 8).unwrap_or(0);
                payload.push(CMD_READ64);
                payload.extend_from_slice(&cur_addr.saturating_add(offset).to_le_bytes());
            }

            let reply = self.transact(&payload)?;
            let expected = chunk * 8;
            if reply.len() < expected {
                return Err(PineError::MalformedReply(
                    "truncated batched MsgRead64 reply",
                ));
            }
            out.extend_from_slice(&reply[..expected]);

            let advance = u32::try_from(chunk * 8).unwrap_or(0);
            cur_addr = cur_addr.saturating_add(advance);
            remaining -= chunk;
        }

        out.truncate(byte_len);
        Ok(out)
    }

    fn read_pine_string(&mut self, cmd: u8) -> Result<String, PineError> {
        let reply = self.transact(&[cmd])?;
        if reply.len() < 4 {
            return Err(PineError::MalformedReply("missing PINE string length prefix"));
        }
        let len = usize::try_from(u32::from_le_bytes([reply[0], reply[1], reply[2], reply[3]]))
            .map_err(|_| PineError::MalformedReply("invalid string length"))?;
        let raw = reply
            .get(4..4 + len)
            .ok_or(PineError::MalformedReply("truncated PINE string payload"))?;
        let trimmed = raw.strip_suffix(&[0]).unwrap_or(raw);
        Ok(String::from_utf8_lossy(trimmed).into_owned())
    }

    fn transact(&mut self, payload: &[u8]) -> Result<Vec<u8>, PineError> {
        let total_len = u32::try_from(payload.len().saturating_add(4))
            .map_err(|_| PineError::MalformedReply("request exceeds u32 frame size"))?;

        let mut frame = Vec::with_capacity(payload.len() + 4);
        frame.extend_from_slice(&total_len.to_le_bytes());
        frame.extend_from_slice(payload);
        self.stream.write_all(&frame)?;

        let mut len_buf = [0u8; 4];
        self.stream.read_exact(&mut len_buf)?;
        let reply_total = usize::try_from(u32::from_le_bytes(len_buf))
            .map_err(|_| PineError::MalformedReply("invalid reply frame length"))?;
        if reply_total < 5 {
            return Err(PineError::MalformedReply("reply frame shorter than 5 bytes"));
        }

        let mut body = vec![0u8; reply_total - 4];
        self.stream.read_exact(&mut body)?;

        let status = body[0];
        if status != IPC_OK {
            return Err(PineError::CommandFailed(status));
        }

        Ok(body[1..].to_vec())
    }
}

/// Watches one or more EE RAM regions via [`PineClient`] and emits
/// [`EventKind::OverlayLoad`] events whenever a region's code hash changes.
#[derive(Debug, Default)]
pub struct OverlayMonitor {
    regions: BTreeMap<(u32, usize), Option<u32>>,
}

impl OverlayMonitor {
    /// Creates a new empty [`OverlayMonitor`].
    pub const fn new() -> Self {
        Self {
            regions: BTreeMap::new(),
        }
    }

    /// Registers an EE RAM address range `[base_addr, base_addr + byte_len)` to watch.
    pub fn watch(&mut self, base_addr: u32, byte_len: usize) {
        let _ = self.regions.insert((base_addr, byte_len), None);
    }

    /// Polls all watched regions via `client`, returning [`TraceEvent`] records
    /// for any region whose FNV-1a 32-bit hash changed since the previous poll.
    ///
    /// # Errors
    ///
    /// Returns [`PineError`] if reading from PCSX2 fails.
    pub fn poll(&mut self, client: &mut PineClient) -> Result<Vec<TraceEvent>, PineError> {
        let mut events = Vec::new();
        for (&(base_addr, byte_len), last_hash) in &mut self.regions {
            let bytes = client.read_block_batched(base_addr, byte_len)?;
            let hash = fnv1a_32(&bytes);
            if *last_hash != Some(hash) {
                *last_hash = Some(hash);
                events.push(TraceEvent::new(
                    EventKind::OverlayLoad,
                    u64::from(base_addr),
                    u64::try_from(byte_len).unwrap_or(0),
                    hash,
                ));
            }
        }
        Ok(events)
    }
}

/// Computes the 32-bit FNV-1a hash of `bytes` (used for overlay identity).
pub fn fnv1a_32(bytes: &[u8]) -> u32 {
    let mut hash: u32 = 0x811C_9DC5;
    for &b in bytes {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::thread;

    use super::*;

    fn spawn_mock_pine_server() -> Result<(u16, thread::JoinHandle<()>), io::Error> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let port = listener.local_addr()?.port();

        let handle = thread::spawn(move || {
            let Ok((mut sock, _)) = listener.accept() else {
                return;
            };
            let mut poll_counter = 0u32;

            loop {
                let mut len_buf = [0u8; 4];
                if sock.read_exact(&mut len_buf).is_err() {
                    break;
                }
                let total = u32::from_le_bytes(len_buf) as usize;
                if total < 5 {
                    break;
                }
                let mut req = vec![0u8; total - 4];
                if sock.read_exact(&mut req).is_err() {
                    break;
                }

                let mut reply_payload = Vec::new();
                reply_payload.push(IPC_OK);

                let mut idx = 0usize;
                while idx < req.len() {
                    match req[idx] {
                        CMD_STATUS => {
                            reply_payload.extend_from_slice(&0u32.to_le_bytes()); // Running
                            idx += 1;
                        }
                        CMD_TITLE => {
                            let s = b"Nightshade\0";
                            let len = u32::try_from(s.len()).unwrap_or(0);
                            reply_payload.extend_from_slice(&len.to_le_bytes());
                            reply_payload.extend_from_slice(s);
                            idx += 1;
                        }
                        CMD_ID => {
                            let s = b"SLUS-20810\0";
                            let len = u32::try_from(s.len()).unwrap_or(0);
                            reply_payload.extend_from_slice(&len.to_le_bytes());
                            reply_payload.extend_from_slice(s);
                            idx += 1;
                        }
                        CMD_READ64 => {
                            let val = 0x03E0_0008_0000_0000u64 ^ u64::from(poll_counter);
                            reply_payload.extend_from_slice(&val.to_le_bytes());
                            idx += 5;
                        }
                        _ => break,
                    }
                }
                if req.first() == Some(&CMD_READ64) {
                    poll_counter += 1;
                }

                let reply_len = u32::try_from(reply_payload.len() + 4).unwrap_or(0);
                let mut frame = Vec::with_capacity(reply_payload.len() + 4);
                frame.extend_from_slice(&reply_len.to_le_bytes());
                frame.extend_from_slice(&reply_payload);
                if sock.write_all(&frame).is_err() {
                    break;
                }
            }
        });

        Ok((port, handle))
    }

    #[test]
    fn pine_client_queries_metadata_and_detects_overlay_changes() {
        let server = spawn_mock_pine_server();
        assert!(server.is_ok());
        if let Ok((port, handle)) = server {
            let client = PineClient::connect("127.0.0.1", port);
            assert!(client.is_ok());
            if let Ok(mut client) = client {
                assert_eq!(client.status().ok(), Some(EmuStatus::Running));
                assert_eq!(client.game_title().ok().as_deref(), Some("Nightshade"));
                assert_eq!(client.game_id().ok().as_deref(), Some("SLUS-20810"));

                let mut mon = OverlayMonitor::new();
                mon.watch(0x0040_0000, 16);

                let ev1 = mon.poll(&mut client);
                assert!(ev1.is_ok());
                if let Ok(ev1) = ev1 {
                    assert_eq!(ev1.len(), 1);
                    assert_eq!(ev1[0].kind, EventKind::OverlayLoad);
                    assert_eq!(ev1[0].src_pc, 0x0040_0000);
                }

                // Second poll sees mutated memory -> emits a second OverlayLoad event
                let ev2 = mon.poll(&mut client);
                assert!(ev2.is_ok());
                if let Ok(ev2) = ev2 {
                    assert_eq!(ev2.len(), 1);
                }
            }
            let _ = handle.join();
        }
    }
}
