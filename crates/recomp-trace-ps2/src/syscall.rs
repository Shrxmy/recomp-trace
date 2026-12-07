//! PlayStation 2 Emotion Engine (EE) BIOS syscall table & MIPS R5900
//! instruction helpers.

/// MIPS `jr $ra` instruction encoding (`0x03E00008`).
pub const MIPS_JR_RA: u32 = 0x03E0_0008;

/// MIPS `syscall` instruction encoding (`0x0000000C`, opcode 0, funct 0x0C).
pub const MIPS_SYSCALL: u32 = 0x0000_000C;

/// Returns `true` if `word` is `jr $ra`.
pub const fn is_mips_jr_ra(word: u32) -> bool {
    word == MIPS_JR_RA
}

/// Returns `true` if `word` is a MIPS `syscall` instruction (ignoring the 20-bit code field).
pub const fn is_mips_syscall(word: u32) -> bool {
    (word & 0xFC00_003F) == MIPS_SYSCALL
}

/// Attempts to decode an immediate load into `$v1` (`addiu $v1, $zero, imm` or
/// `ori $v1, $zero, imm`), which is the standard PS2 SDK syscall wrapper prelude.
pub const fn decode_load_v1_imm(word: u32) -> Option<u16> {
    let opcode = (word >> 26) & 0x3F;
    let rs = (word >> 21) & 0x1F;
    let rt = (word >> 16) & 0x1F;
    // addiu = 0x09, ori = 0x0D; rs = $zero (0), rt = $v1 (3)
    if (opcode == 0x09 || opcode == 0x0D) && rs == 0 && rt == 3 {
        Some((word & 0xFFFF) as u16)
    } else {
        None
    }
}

/// Maps common PlayStation 2 EE BIOS syscall numbers to their canonical SDK
/// handler names compatible with `ran-j/PS2Recomp`.
pub const fn ee_syscall_name(syscall_id: u64) -> Option<&'static str> {
    // PS2SDK interrupt-context wrappers load negative immediates (`addiu $v1, $zero, -0x43`
    // -> 0xFFBD for `iSignalSema`, -0x34 -> 0xFFCC for `iWakeupThread`). Normalize 16-bit
    // two's-complement negatives to their magnitude before matching.
    let low16 = (syscall_id & 0xFFFF) as u16;
    let id = if (low16 & 0x8000) != 0 {
        u16::wrapping_neg(low16) & 0xFF
    } else {
        low16 & 0xFF
    };
    match id {
        0x02 => Some("SetGsCrt"),
        0x04 => Some("Exit"),
        0x06 => Some("LoadExecPS2"),
        0x10 => Some("AddIntcHandler"),
        0x11 => Some("RemoveIntcHandler"),
        0x12 => Some("AddDmacHandler"),
        0x13 => Some("RemoveDmacHandler"),
        0x14 => Some("_EnableIntc"),
        0x15 => Some("_DisableIntc"),
        0x16 => Some("_EnableDmac"),
        0x17 => Some("_DisableDmac"),
        0x20 => Some("CreateThread"),
        0x21 => Some("DeleteThread"),
        0x22 => Some("StartThread"),
        0x23 => Some("ExitThread"),
        0x24 => Some("ExitDeleteThread"),
        0x25 => Some("TerminateThread"),
        0x29 => Some("ChangeThreadPriority"),
        0x2B => Some("RotateThreadReadyQueue"),
        0x2F => Some("GetThreadId"),
        0x32 => Some("SleepThread"),
        0x33 => Some("WakeupThread"),
        0x34 => Some("iWakeupThread"),
        0x3C => Some("InitMainThread"),
        0x3D => Some("InitHeap"),
        0x3E => Some("EndOfHeap"),
        0x40 => Some("CreateSema"),
        0x41 => Some("DeleteSema"),
        0x42 => Some("SignalSema"),
        0x43 => Some("iSignalSema"),
        0x44 => Some("WaitSema"),
        0x45 => Some("PollSema"),
        0x47 => Some("ReferSemaStatus"),
        0x64 => Some("FlushCache"),
        0x70 => Some("GsGetIMR"),
        0x71 => Some("GsPutIMR"),
        0x76 => Some("SifStopDma"),
        0x77 => Some("SifSetDma"),
        0x78 => Some("SifSetDChain"),
        0x79 => Some("SifSetReg"),
        0x7A => Some("SifGetReg"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_standard_ps2_syscall_wrapper() {
        // addiu $v1, $zero, 0x02 (SetGsCrt)
        assert_eq!(decode_load_v1_imm(0x2403_0002), Some(0x02));
        assert_eq!(ee_syscall_name(0x02), Some("SetGsCrt"));
        // addiu $v1, $zero, -0x43 (0xFFBD -> iSignalSema)
        assert_eq!(decode_load_v1_imm(0x2403_FFBD), Some(0xFFBD));
        assert_eq!(ee_syscall_name(0xFFBD), Some("iSignalSema"));
        assert!(is_mips_syscall(0x0000_000C));
        assert!(is_mips_jr_ra(0x03E0_0008));
    }
}
