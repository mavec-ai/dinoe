//! Branches, exception-generating instructions, and the system-register subset.

use dinoe_mem::GuestMemory;

use crate::state::{CpuState, NZCV_MASK, mask, sign_extend};
use crate::{CpuError, Step};

pub(crate) fn try_exec(
    cpu: &mut CpuState,
    _mem: &mut GuestMemory,
    insn: u32,
    pc: u64,
) -> Result<Option<Step>, CpuError> {
    let illegal = || CpuError::IllegalInstruction { pc, insn };

    // Unconditional branch (immediate): B / BL.
    if insn & 0x7c00_0000 == 0x1400_0000 {
        let is_link = (insn >> 31) != 0;
        let imm26 = sign_extend((insn & 0x03ff_ffff) as u64, 26) << 2;
        if is_link {
            cpu.set_gpr(30, pc.wrapping_add(4));
        }
        cpu.pc = pc.wrapping_add(imm26);
        return Ok(Some(Step::Continue));
    }

    // Conditional branch (immediate): B.cond.
    if insn & 0xff00_0010 == 0x5400_0000 {
        let cond = (insn & 0xf) as u8;
        let imm19 = sign_extend(((insn >> 5) & 0x7ffff) as u64, 19) << 2;
        if cpu.condition(cond) {
            cpu.pc = pc.wrapping_add(imm19);
        }
        return Ok(Some(Step::Continue));
    }

    // Compare and branch on (non-)zero: CBZ / CBNZ.
    if insn & 0x7e00_0000 == 0x3400_0000 {
        let is_64 = (insn >> 31) != 0;
        let is_nz = (insn >> 24) & 1 != 0;
        let imm19 = sign_extend(((insn >> 5) & 0x7ffff) as u64, 19) << 2;
        let rt = insn & 0x1f;
        let value = cpu.gpr(rt) & mask(if is_64 { 64 } else { 32 });
        let take = if is_nz { value != 0 } else { value == 0 };
        if take {
            cpu.pc = pc.wrapping_add(imm19);
        }
        return Ok(Some(Step::Continue));
    }

    // Test and branch on bit (not) set: TBZ / TBNZ.
    if insn & 0x7e00_0000 == 0x3600_0000 {
        let bit_pos = (((insn >> 31) & 1) << 5) | ((insn >> 19) & 0x1f);
        let is_nz = (insn >> 24) & 1 != 0;
        let imm14 = sign_extend(((insn >> 5) & 0x3fff) as u64, 14) << 2;
        let rt = insn & 0x1f;
        let bit = (cpu.gpr(rt) >> bit_pos) & 1;
        let take = if is_nz { bit != 0 } else { bit == 0 };
        if take {
            cpu.pc = pc.wrapping_add(imm14);
        }
        return Ok(Some(Step::Continue));
    }

    // Unconditional branch (register): BR, BLR, RET.
    if insn & 0xfe00_0000 == 0xd600_0000
        && (insn >> 16) & 0x1f == 31
        && (insn >> 10) & 0x3f == 0
        && insn & 0x1f == 0
    {
        let opc = (insn >> 21) & 0xf;
        let rn = (insn >> 5) & 0x1f;
        let target = cpu.gpr(rn);
        match opc {
            0 => {
                cpu.pc = target;
            }
            1 => {
                cpu.set_gpr(30, pc.wrapping_add(4));
                cpu.pc = target;
            }
            2 => {
                cpu.pc = target;
            }
            _ => return Err(illegal()),
        }
        return Ok(Some(Step::Continue));
    }

    // SVC: leave PC on the instruction so the kernel advances it only after a
    // successfully serviced syscall. This keeps the trap restartable.
    if insn & 0xffe0_001f == 0xd400_0001 {
        cpu.pc = pc;
        return Ok(Some(Step::Syscall));
    }

    // BRK: report a debug breakpoint; the engine maps it to SIGTRAP.
    if insn & 0xffe0_001f == 0xd420_0000 {
        return Err(CpuError::Breakpoint(pc));
    }

    // Architectural hints (NOP, YIELD, WFE/WFI, SEV, BTI, PAC/AUT hint-space
    // encodings, pointer-auth no-ops): all retire without changing state.
    if insn & 0xffff_f01f == 0xd503_201f {
        return Ok(Some(Step::Continue));
    }

    // MRS / MSR for the system registers modelled in M0.
    const MRS_TPIDR_EL0: u32 = 0xd53b_d040;
    const MSR_TPIDR_EL0: u32 = 0xd51b_d040;
    const MRS_NZCV: u32 = 0xd53b_4200;
    const MSR_NZCV: u32 = 0xd51b_4200;
    let rt = insn & 0x1f;
    match insn & !0x1f {
        MRS_TPIDR_EL0 => {
            let value = cpu.tpidr_el0;
            cpu.set_gpr(rt, value);
            return Ok(Some(Step::Continue));
        }
        MSR_TPIDR_EL0 => {
            cpu.tpidr_el0 = cpu.gpr(rt);
            return Ok(Some(Step::Continue));
        }
        MRS_NZCV => {
            let value = u64::from(cpu.nzcv & NZCV_MASK);
            cpu.set_gpr(rt, value);
            return Ok(Some(Step::Continue));
        }
        MSR_NZCV => {
            cpu.nzcv = (cpu.gpr(rt) as u32) & NZCV_MASK;
            return Ok(Some(Step::Continue));
        }
        _ => {}
    }

    Ok(None)
}
