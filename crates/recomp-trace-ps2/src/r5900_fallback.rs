//! Lightweight, trace-recording MIPS R5900 cold-path fallback interpreter.
//!
//! When a statically recompiled PS2 game hits an indirect `JALR`/`JR` target
//! that wasn't compiled ahead of time, this interpreter can step through the
//! cold code path directly from guest memory *and* automatically record every
//! `JAL`, `JALR`, `JR`, and `SYSCALL` edge into a [`TraceDatabase`]. Next time
//! you run `recomp-trace merge` + `export-ps2`, those cold paths become native
//! compiled C++ — closing the loop!
//!
//! Includes real MIPS branch delay-slot execution and Toshiba R5900-specific
//! quirks like 3-operand `MULT`/`MULTU` (writing to both `LO` and `rd`).

use std::fmt;

use recomp_trace_core::TraceDatabase;
use recomp_trace_format::{EventKind, TraceEvent};

/// Trait representing guest memory + syscall handling for the fallback core.
pub trait GuestMemory {
    /// Reads a 32-bit little-endian word from guest virtual address `addr`.
    fn read_u32(&self, addr: u32) -> Option<u32>;
    /// Writes a 32-bit little-endian word to guest virtual address `addr`.
    fn write_u32(&mut self, addr: u32, val: u32) -> bool;
    /// Reads a single byte from guest virtual address `addr`.
    fn read_u8(&self, addr: u32) -> Option<u8>;
    /// Writes a single byte to guest virtual address `addr`.
    fn write_u8(&mut self, addr: u32, val: u8) -> bool;
}

/// Simple flat byte-slice backed guest memory (handy for tests & sandboxes).
#[derive(Debug, Clone)]
pub struct FlatMemory {
    base: u32,
    bytes: Vec<u8>,
}

impl FlatMemory {
    /// Creates a zero-initialized guest memory window at `[base, base + size)`.
    pub fn new(base: u32, size: usize) -> Self {
        Self {
            base,
            bytes: vec![0u8; size],
        }
    }

    /// Loads little-endian 32-bit MIPS instruction words starting at `addr`.
    pub fn load_words(&mut self, addr: u32, words: &[u32]) {
        for (i, &w) in words.iter().enumerate() {
            let off = u32::try_from(i * 4).unwrap_or(0);
            let _ = self.write_u32(addr.saturating_add(off), w);
        }
    }

    fn offset(&self, addr: u32, width: usize) -> Option<usize> {
        let rel = usize::try_from(addr.checked_sub(self.base)?).ok()?;
        if rel.checked_add(width)? <= self.bytes.len() {
            Some(rel)
        } else {
            None
        }
    }
}

impl GuestMemory for FlatMemory {
    fn read_u32(&self, addr: u32) -> Option<u32> {
        let off = self.offset(addr, 4)?;
        let s = &self.bytes[off..off + 4];
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn write_u32(&mut self, addr: u32, val: u32) -> bool {
        let Some(off) = self.offset(addr, 4) else {
            return false;
        };
        self.bytes[off..off + 4].copy_from_slice(&val.to_le_bytes());
        true
    }

    fn read_u8(&self, addr: u32) -> Option<u8> {
        let off = self.offset(addr, 1)?;
        Some(self.bytes[off])
    }

    fn write_u8(&mut self, addr: u32, val: u8) -> bool {
        let Some(off) = self.offset(addr, 1) else {
            return false;
        };
        self.bytes[off] = val;
        true
    }
}

/// Reason the fallback interpreter stopped stepping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepStop {
    /// Hit the caller-supplied return sentinel (e.g. cold function returned via `jr $ra`).
    Returned,
    /// Reached the maximum instruction budget without returning.
    StepLimitReached,
    /// Encountered a `SYSCALL` instruction (with `$v1` syscall ID).
    Syscall(u32),
    /// Encountered an unmapped memory read/write at the given address.
    MemoryFault(u32),
    /// Encountered an instruction not yet handled by the lightweight integer core.
    UnsupportedOpcode {
        /// PC of the unimplemented instruction.
        pc: u32,
        /// Raw 32-bit instruction word.
        word: u32,
    },
}

impl fmt::Display for StepStop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Returned => f.write_str("returned to caller"),
            Self::StepLimitReached => f.write_str("instruction step limit reached"),
            Self::Syscall(id) => write!(f, "EE syscall 0x{id:02X}"),
            Self::MemoryFault(addr) => write!(f, "guest memory fault at 0x{addr:08X}"),
            Self::UnsupportedOpcode { pc, word } => {
                write!(f, "unsupported R5900 opcode 0x{word:08X} at 0x{pc:08X}")
            }
        }
    }
}

/// Minimal MIPS R5900 CPU state for executing cold-path fallback blocks.
///
/// We track the 64-bit lower half of each GPR (enough for all standard C/C++
/// integer, pointer, and 64-bit `DADDIU`/`DADDU` codegen on PS2; 128-bit MMI
/// vector ops can be layered in later without changing the public API).
#[derive(Debug, Clone)]
pub struct R5900FallbackCpu {
    /// 32 general-purpose registers (`gpr[0]` is hardwired to 0).
    pub gpr: [u64; 32],
    /// Program counter.
    pub pc: u32,
    /// Multiply/divide low register.
    pub lo: u64,
    /// Multiply/divide high register.
    pub hi: u64,
    /// Pending branch target that takes effect right after the delay slot runs.
    delay_target: Option<u32>,
}

impl Default for R5900FallbackCpu {
    fn default() -> Self {
        Self::new(0)
    }
}

impl R5900FallbackCpu {
    /// Creates a fresh R5900 CPU state starting at `entry_pc`.
    pub const fn new(entry_pc: u32) -> Self {
        Self {
            gpr: [0; 32],
            pc: entry_pc,
            lo: 0,
            hi: 0,
            delay_target: None,
        }
    }

    /// Reads register `idx` (`$zero` always returns 0).
    pub const fn reg(&self, idx: usize) -> u64 {
        if idx == 0 {
            0
        } else {
            self.gpr[idx]
        }
    }

    /// Writes register `idx` (writes to `$zero` are silently ignored, classic MIPS).
    pub fn set_reg(&mut self, idx: usize, val: u64) {
        if idx != 0 {
            self.gpr[idx] = val;
        }
    }

    /// Runs from `self.pc` until `pc == return_sentinel`, a `SYSCALL` or fault
    /// occurs, or `max_steps` instructions execute. Every dynamic control-flow
    /// transfer is automatically recorded into `db`.
    pub fn run_until<M: GuestMemory>(
        &mut self,
        mem: &mut M,
        db: &mut TraceDatabase,
        return_sentinel: u32,
        max_steps: usize,
    ) -> StepStop {
        for _ in 0..max_steps {
            if self.pc == return_sentinel && self.delay_target.is_none() {
                return StepStop::Returned;
            }
            if let Some(stop) = self.step_one(mem, db) {
                return stop;
            }
        }
        StepStop::StepLimitReached
    }

    #[allow(clippy::too_many_lines)]
    fn step_one<M: GuestMemory>(
        &mut self,
        mem: &mut M,
        db: &mut TraceDatabase,
    ) -> Option<StepStop> {
        let cur_pc = self.pc;
        let Some(word) = mem.read_u32(cur_pc) else {
            return Some(StepStop::MemoryFault(cur_pc));
        };

        // Advance PC first: if the *previous* instruction scheduled a branch,
        // `cur_pc` is its delay slot, so after executing `word` we land at `target`.
        let next_pc = self.delay_target.take().unwrap_or_else(|| cur_pc.wrapping_add(4));
        self.pc = next_pc;

        let opcode = (word >> 26) & 0x3F;
        let rs = ((word >> 21) & 0x1F) as usize;
        let rt = ((word >> 16) & 0x1F) as usize;
        let rd = ((word >> 11) & 0x1F) as usize;
        let sa = (word >> 6) & 0x1F;
        let funct = word & 0x3F;
        let imm_u16 = (word & 0xFFFF) as u16;
        let imm_sext = sign_extend_16(imm_u16);

        match opcode {
            // SPECIAL (R-type)
            0x00 => self.exec_special(cur_pc, word, rs, rt, rd, sa, funct, db),
            // REGIMM (BLTZ, BGEZ)
            0x01 => {
                let s = self.reg(rs).cast_signed();
                let taken = match rt {
                    0x00 => s < 0,  // BLTZ
                    0x01 => s >= 0, // BGEZ
                    _ => return Some(StepStop::UnsupportedOpcode { pc: cur_pc, word }),
                };
                if taken {
                    self.schedule_branch(branch_target(cur_pc, imm_u16));
                }
                None
            }
            // J
            0x02 => {
                self.schedule_branch(jump_target(cur_pc, word));
                None
            }
            // JAL
            0x03 => {
                let target = jump_target(cur_pc, word);
                self.set_reg(31, u64::from(cur_pc.wrapping_add(8)));
                db.ingest_event(TraceEvent::new(
                    EventKind::DirectCall,
                    u64::from(cur_pc),
                    u64::from(target),
                    0,
                ));
                self.schedule_branch(target);
                None
            }
            // BEQ
            0x04 => {
                if self.reg(rs) == self.reg(rt) {
                    self.schedule_branch(branch_target(cur_pc, imm_u16));
                }
                None
            }
            // BNE
            0x05 => {
                if self.reg(rs) != self.reg(rt) {
                    self.schedule_branch(branch_target(cur_pc, imm_u16));
                }
                None
            }
            // BLEZ
            0x06 => {
                if self.reg(rs).cast_signed() <= 0 {
                    self.schedule_branch(branch_target(cur_pc, imm_u16));
                }
                None
            }
            // BGTZ
            0x07 => {
                if self.reg(rs).cast_signed() > 0 {
                    self.schedule_branch(branch_target(cur_pc, imm_u16));
                }
                None
            }
            // ADDI / ADDIU (32-bit sign-extended result on MIPS64/R5900)
            0x08 | 0x09 => {
                let sum = trunc32(self.reg(rs)).wrapping_add(trunc32(imm_sext));
                self.set_reg(rt, sign_extend_32(sum));
                None
            }
            // SLTI
            0x0A => {
                self.set_reg(rt, u64::from(self.reg(rs).cast_signed() < imm_sext.cast_signed()));
                None
            }
            // SLTIU
            0x0B => {
                self.set_reg(rt, u64::from(self.reg(rs) < imm_sext));
                None
            }
            // ANDI / ORI / XORI
            0x0C => {
                self.set_reg(rt, self.reg(rs) & u64::from(imm_u16));
                None
            }
            0x0D => {
                self.set_reg(rt, self.reg(rs) | u64::from(imm_u16));
                None
            }
            0x0E => {
                self.set_reg(rt, self.reg(rs) ^ u64::from(imm_u16));
                None
            }
            // LUI
            0x0F => {
                let shifted = u32::from(imm_u16) << 16;
                self.set_reg(rt, sign_extend_32(shifted));
                None
            }
            // DADDI / DADDIU (64-bit add immediate — heavily used by PS2 GCC for stack frames!)
            0x18 | 0x19 => {
                self.set_reg(rt, self.reg(rs).wrapping_add(imm_sext));
                None
            }
            // LB / LBU
            0x20 | 0x24 => {
                let addr = trunc32(self.reg(rs)).wrapping_add(trunc32(imm_sext));
                let Some(byte) = mem.read_u8(addr) else {
                    return Some(StepStop::MemoryFault(addr));
                };
                let val = if opcode == 0x20 {
                    i64::from(byte.cast_signed()).cast_unsigned()
                } else {
                    u64::from(byte)
                };
                self.set_reg(rt, val);
                None
            }
            // LW / LWU
            0x23 | 0x27 => {
                let addr = trunc32(self.reg(rs)).wrapping_add(trunc32(imm_sext));
                let Some(val) = mem.read_u32(addr) else {
                    return Some(StepStop::MemoryFault(addr));
                };
                let out = if opcode == 0x23 {
                    sign_extend_32(val)
                } else {
                    u64::from(val)
                };
                self.set_reg(rt, out);
                None
            }
            // SB
            0x28 => {
                let addr = trunc32(self.reg(rs)).wrapping_add(trunc32(imm_sext));
                if !mem.write_u8(addr, (self.reg(rt) & 0xFF) as u8) {
                    return Some(StepStop::MemoryFault(addr));
                }
                None
            }
            // SW
            0x2B => {
                let addr = trunc32(self.reg(rs)).wrapping_add(trunc32(imm_sext));
                if !mem.write_u32(addr, trunc32(self.reg(rt))) {
                    return Some(StepStop::MemoryFault(addr));
                }
                None
            }
            _ => Some(StepStop::UnsupportedOpcode { pc: cur_pc, word }),
        }
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    fn exec_special(
        &mut self,
        cur_pc: u32,
        word: u32,
        rs: usize,
        rt: usize,
        rd: usize,
        sa: u32,
        funct: u32,
        db: &mut TraceDatabase,
    ) -> Option<StepStop> {
        match funct {
            // SLL (also NOP when word == 0)
            0x00 => {
                let res = trunc32(self.reg(rt)).wrapping_shl(sa);
                self.set_reg(rd, sign_extend_32(res));
                None
            }
            // SRL / SRA
            0x02 => {
                let res = trunc32(self.reg(rt)).wrapping_shr(sa);
                self.set_reg(rd, sign_extend_32(res));
                None
            }
            0x03 => {
                let res = trunc32(self.reg(rt)).cast_signed().wrapping_shr(sa).cast_unsigned();
                self.set_reg(rd, sign_extend_32(res));
                None
            }
            // JR
            0x08 => {
                let target = trunc32(self.reg(rs));
                if rs == 31 {
                    db.ingest_event(TraceEvent::new(
                        EventKind::FunctionReturn,
                        u64::from(cur_pc),
                        0,
                        31,
                    ));
                } else {
                    db.ingest_event(TraceEvent::new(
                        EventKind::IndirectBranch,
                        u64::from(cur_pc),
                        u64::from(target),
                        u32::try_from(rs).unwrap_or(0),
                    ));
                }
                self.schedule_branch(target);
                None
            }
            // JALR
            0x09 => {
                let target = trunc32(self.reg(rs));
                self.set_reg(rd, u64::from(cur_pc.wrapping_add(8)));
                db.ingest_event(TraceEvent::new(
                    EventKind::IndirectCall,
                    u64::from(cur_pc),
                    u64::from(target),
                    u32::try_from(rs).unwrap_or(0),
                ));
                self.schedule_branch(target);
                None
            }
            // SYSCALL
            0x0C => {
                let syscall_id = trunc32(self.reg(3)) & 0xFF; // $v1
                let a0 = trunc32(self.reg(4));
                db.ingest_event(TraceEvent::new(
                    EventKind::Syscall,
                    u64::from(cur_pc),
                    u64::from(syscall_id),
                    a0,
                ));
                Some(StepStop::Syscall(syscall_id))
            }
            // MFHI / MFLO
            0x10 => {
                self.set_reg(rd, self.hi);
                None
            }
            0x12 => {
                self.set_reg(rd, self.lo);
                None
            }
            // MULT / MULTU — R5900 quirk haha: 3-operand form also writes LO into `rd`!
            0x18 => {
                let a = i64::from(trunc32(self.reg(rs)).cast_signed());
                let b = i64::from(trunc32(self.reg(rt)).cast_signed());
                let prod = a.wrapping_mul(b).cast_unsigned();
                self.lo = sign_extend_32(trunc32(prod));
                self.hi = sign_extend_32(trunc32(prod >> 32));
                if rd != 0 {
                    self.set_reg(rd, self.lo);
                }
                None
            }
            0x19 => {
                let a = u64::from(trunc32(self.reg(rs)));
                let b = u64::from(trunc32(self.reg(rt)));
                let prod = a.wrapping_mul(b);
                self.lo = sign_extend_32(trunc32(prod));
                self.hi = sign_extend_32(trunc32(prod >> 32));
                if rd != 0 {
                    self.set_reg(rd, self.lo);
                }
                None
            }
            // ADD / ADDU
            0x20 | 0x21 => {
                let res = trunc32(self.reg(rs)).wrapping_add(trunc32(self.reg(rt)));
                self.set_reg(rd, sign_extend_32(res));
                None
            }
            // SUB / SUBU
            0x22 | 0x23 => {
                let res = trunc32(self.reg(rs)).wrapping_sub(trunc32(self.reg(rt)));
                self.set_reg(rd, sign_extend_32(res));
                None
            }
            // AND / OR / XOR / NOR
            0x24 => {
                self.set_reg(rd, self.reg(rs) & self.reg(rt));
                None
            }
            0x25 => {
                self.set_reg(rd, self.reg(rs) | self.reg(rt));
                None
            }
            0x26 => {
                self.set_reg(rd, self.reg(rs) ^ self.reg(rt));
                None
            }
            0x27 => {
                self.set_reg(rd, !(self.reg(rs) | self.reg(rt)));
                None
            }
            // SLT / SLTU
            0x2A => {
                self.set_reg(
                    rd,
                    u64::from(self.reg(rs).cast_signed() < self.reg(rt).cast_signed()),
                );
                None
            }
            0x2B => {
                self.set_reg(rd, u64::from(self.reg(rs) < self.reg(rt)));
                None
            }
            // DADD / DADDU / DSUB / DSUBU
            0x2C | 0x2D => {
                self.set_reg(rd, self.reg(rs).wrapping_add(self.reg(rt)));
                None
            }
            0x2E | 0x2F => {
                self.set_reg(rd, self.reg(rs).wrapping_sub(self.reg(rt)));
                None
            }
            _ => Some(StepStop::UnsupportedOpcode { pc: cur_pc, word }),
        }
    }

    fn schedule_branch(&mut self, target: u32) {
        self.delay_target = Some(target);
    }
}

const fn trunc32(v: u64) -> u32 {
    (v & 0xFFFF_FFFF) as u32
}

fn sign_extend_16(imm: u16) -> u64 {
    i64::from(imm.cast_signed()).cast_unsigned()
}

fn sign_extend_32(val: u32) -> u64 {
    i64::from(val.cast_signed()).cast_unsigned()
}

fn branch_target(branch_pc: u32, imm: u16) -> u32 {
    let disp = i32::from(imm.cast_signed()).wrapping_shl(2).cast_unsigned();
    branch_pc.wrapping_add(4).wrapping_add(disp)
}

const fn jump_target(jump_pc: u32, word: u32) -> u32 {
    (jump_pc.wrapping_add(4) & 0xF000_0000) | ((word & 0x03FF_FFFF) << 2)
}

#[cfg(test)]
mod tests {
    use recomp_trace_format::Architecture;

    use super::*;

    #[test]
    fn executes_cold_r5900_function_with_delay_slot_and_records_indirect_call() {
        // Cold function at 0x00100000:
        //   0x00100000: addiu $a0, $zero, 6     (0x24040006)
        //   0x00100004: addiu $a1, $zero, 7     (0x24050007)
        //   0x00100008: mult  $v0, $a0, $a1     (R5900 3-op: rs=4, rt=5, rd=2, funct=0x18 -> 0x00851018)
        //   0x0010000C: lui   $t9, 0x0010       (0x3C190010)
        //   0x00100010: ori   $t9, $t9, 0x0040  (0x37390040)
        //   0x00100014: jalr  $ra, $t9          (0x0320F809) -> indirect call to 0x00100040!
        //   0x00100018: addiu $v0, $v0, 1       (delay slot! $v0 becomes 43 before entering callee)
        //   0x0010001C: jr    $s0               (return to sentinel in $s0 via jr, or let's use $ra!)
        //
        // Helper at 0x00100040:
        //   0x00100040: jr    $ra               (0x03E00008)
        //   0x00100044: addiu $v0, $v0, 10      (delay slot! $v0 becomes 53)
        let mut mem = FlatMemory::new(0x0010_0000, 0x100);
        mem.load_words(
            0x0010_0000,
            &[
                0x2404_0006, // addiu $a0, $zero, 6
                0x2405_0007, // addiu $a1, $zero, 7
                0x0085_1018, // mult  $v0, $a0, $a1 (R5900 3-operand -> $v0 = 42)
                0x3C19_0010, // lui   $t9, 0x0010
                0x3739_0040, // ori   $t9, $t9, 0x0040
                0x0320_F809, // jalr  $ra, $t9
                0x2442_0001, // addiu $v0, $v0, 1 (delay slot -> $v0 = 43)
                0x03E0_0008, // jr    $ra (after callee returns, $ra is 0x0010001C... wait, let's save $ra in $s0!)
                0x0000_0000, // nop
            ],
        );
        // Save caller $ra in $s0 at 0x00100000? Simpler: return sentinel = 0x0010001C!
        mem.load_words(
            0x0010_0040,
            &[
                0x03E0_0008, // jr    $ra
                0x2442_000A, // addiu $v0, $v0, 10 (delay slot -> $v0 = 53)
            ],
        );

        let mut cpu = R5900FallbackCpu::new(0x0010_0000);
        let mut db = TraceDatabase::new(Architecture::MipsR5900);

        let stop = cpu.run_until(&mut mem, &mut db, 0x0010_001C, 64);
        assert_eq!(stop, StepStop::Returned);
        assert_eq!(cpu.reg(2), 53); // 6*7 = 42, +1 in jalr delay slot, +10 in jr $ra delay slot

        let report = db.analyze();
        assert!(report.indirect_entry_points.contains(&0x0010_0040));
    }
}
