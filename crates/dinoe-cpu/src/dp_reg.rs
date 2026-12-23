//! Data processing instructions with register operands.

use dinoe_mem::GuestMemory;

use crate::state::{CpuState, add_with_carry, extend_register, mask, shift_value};
use crate::{CpuError, Step};

pub(crate) fn try_exec(
    cpu: &mut CpuState,
    _mem: &mut GuestMemory,
    insn: u32,
    pc: u64,
) -> Result<Option<Step>, CpuError> {
    let illegal = || CpuError::IllegalInstruction { pc, insn };

    // Logical (shifted register): AND, BIC, ORR, ORN, EOR, EON, ANDS, BICS.
    if insn & 0x1f00_0000 == 0x0a00_0000 {
        let is_64 = (insn >> 31) != 0;
        let opc = (insn >> 29) & 0x3;
        let shift_type = (insn >> 22) & 0x3;
        let invert = (insn >> 21) & 1 != 0;
        let rm = (insn >> 16) & 0x1f;
        let imm6 = (insn >> 10) & 0x3f;
        let rn = (insn >> 5) & 0x1f;
        let rd = insn & 0x1f;
        let width = if is_64 { 64 } else { 32 };
        if imm6 >= width {
            return Err(illegal());
        }
        let m = mask(width);
        let mut operand = shift_value(cpu.gpr(rm) & m, shift_type, imm6, is_64);
        if invert {
            operand = !operand & m;
        }
        let a = cpu.gpr(rn) & m;
        let result = match opc {
            0 | 3 => a & operand,
            1 => a | operand,
            2 => a ^ operand,
            _ => return Err(illegal()),
        };
        cpu.set_gpr(rd, result & m);
        if opc == 3 {
            cpu.set_nz(result, is_64);
        }
        return Ok(Some(Step::Continue));
    }

    // Add/subtract (shifted register).
    if insn & 0x1f20_0000 == 0x0b00_0000 {
        let is_64 = (insn >> 31) != 0;
        let is_sub = (insn >> 30) & 1 != 0;
        let set_flags = (insn >> 29) & 1 != 0;
        let shift_type = (insn >> 22) & 0x3;
        let rm = (insn >> 16) & 0x1f;
        let imm6 = (insn >> 10) & 0x3f;
        let rn = (insn >> 5) & 0x1f;
        let rd = insn & 0x1f;
        let width = if is_64 { 64 } else { 32 };
        if shift_type == 3 || imm6 >= width {
            return Err(illegal());
        }
        let m = mask(width);
        // ADD/SUB (shifted register) always treats register 31 as ZR; the SP
        // forms use the extended-register encoding instead.
        let a = cpu.gpr(rn) & m;
        let b = shift_value(cpu.gpr(rm) & m, shift_type, imm6, is_64);
        let (result, carry, overflow) = if is_sub {
            add_with_carry(a, !b & m, true, is_64)
        } else {
            add_with_carry(a, b, false, is_64)
        };
        cpu.set_gpr(rd, result);
        if set_flags {
            let sign = 1u64 << (width - 1);
            cpu.set_flags(result & sign != 0, result == 0, carry, overflow);
        }
        return Ok(Some(Step::Continue));
    }

    // Add/subtract (extended register).
    if insn & 0x1f20_0000 == 0x0b20_0000 {
        let is_64 = (insn >> 31) != 0;
        let is_sub = (insn >> 30) & 1 != 0;
        let set_flags = (insn >> 29) & 1 != 0;
        let rm = (insn >> 16) & 0x1f;
        let option = (insn >> 13) & 0x7;
        let imm3 = (insn >> 10) & 0x7;
        let rn = (insn >> 5) & 0x1f;
        let rd = insn & 0x1f;
        if imm3 > 4 {
            return Err(illegal());
        }
        let width = if is_64 { 64 } else { 32 };
        let m = mask(width);
        let a = cpu.gpr_or_sp(rn, is_64) & m;
        let extended = extend_register(cpu.gpr(rm), option, is_64).ok_or_else(illegal)?;
        let b = (extended << imm3) & m;
        let (result, carry, overflow) = if is_sub {
            add_with_carry(a, !b & m, true, is_64)
        } else {
            add_with_carry(a, b, false, is_64)
        };
        cpu.set_gpr_or_sp(rd, result, is_64 && !set_flags);
        if set_flags {
            let sign = 1u64 << (width - 1);
            cpu.set_flags(result & sign != 0, result == 0, carry, overflow);
        }
        return Ok(Some(Step::Continue));
    }

    // Add/subtract with carry (ADC/ADCS/SBC/SBCS).
    if insn & 0x1fe0_fc00 == 0x1a00_0000 {
        let is_64 = (insn >> 31) != 0;
        let is_sub = (insn >> 30) & 1 != 0;
        let set_flags = (insn >> 29) & 1 != 0;
        let rm = (insn >> 16) & 0x1f;
        let rn = (insn >> 5) & 0x1f;
        let rd = insn & 0x1f;
        let m = mask(if is_64 { 64 } else { 32 });
        let a = cpu.gpr(rn) & m;
        let b = cpu.gpr(rm) & m;
        let carry_in = cpu.flag(crate::state::FLAG_C);
        let (result, carry, overflow) = if is_sub {
            add_with_carry(a, !b & m, carry_in, is_64)
        } else {
            add_with_carry(a, b, carry_in, is_64)
        };
        cpu.set_gpr(rd, result);
        if set_flags {
            let sign = 1u64 << (if is_64 { 63 } else { 31 });
            cpu.set_flags(result & sign != 0, result == 0, carry, overflow);
        }
        return Ok(Some(Step::Continue));
    }

    // Conditional compare (register/immediate) CCMP/CCMN.
    if insn & 0x3fe0_0400 == 0x3a40_0000 && (insn & 0x10) == 0 {
        let is_64 = (insn >> 31) != 0;
        let is_cmp = (insn >> 30) & 1 != 0;
        let is_imm = (insn >> 11) & 1 != 0;
        let rm_or_imm = (insn >> 16) & 0x1f;
        let cond = ((insn >> 12) & 0xf) as u8;
        let rn = (insn >> 5) & 0x1f;
        let nzcv_imm = (insn & 0xf) << 28;
        if cpu.condition(cond) {
            let width = if is_64 { 64 } else { 32 };
            let m = mask(width);
            let a = cpu.gpr(rn) & m;
            let b = if is_imm {
                rm_or_imm as u64
            } else {
                cpu.gpr(rm_or_imm) & m
            };
            let (result, carry, overflow) = if is_cmp {
                add_with_carry(a, !b & m, true, is_64)
            } else {
                add_with_carry(a, b, false, is_64)
            };
            let sign = 1u64 << (width - 1);
            cpu.set_flags(result & sign != 0, result == 0, carry, overflow);
        } else {
            cpu.nzcv = nzcv_imm;
        }
        return Ok(Some(Step::Continue));
    }

    // Conditional select (CSEL/CSINC/CSINV/CSNEG).
    if insn & 0x3fe0_0000 == 0x1a80_0000 {
        let is_64 = (insn >> 31) != 0;
        let op = (insn >> 30) & 1 != 0;
        let rm = (insn >> 16) & 0x1f;
        let cond = ((insn >> 12) & 0xf) as u8;
        let op2 = (insn >> 10) & 0x3;
        let rn = (insn >> 5) & 0x1f;
        let rd = insn & 0x1f;
        let m = mask(if is_64 { 64 } else { 32 });
        let result = if cpu.condition(cond) {
            cpu.gpr(rn)
        } else {
            let rm_val = cpu.gpr(rm) & m;
            match (op, op2) {
                (false, 0) => rm_val,
                (false, 1) => rm_val.wrapping_add(1),
                (true, 0) => !rm_val,
                (true, 1) => (!rm_val).wrapping_add(1),
                _ => return Err(illegal()),
            }
        };
        cpu.set_gpr(rd, result & m);
        return Ok(Some(Step::Continue));
    }

    // Multiply-add group: MADD/MSUB, SMADDL/SMSUBL, UMADDL/UMSUBL, SMULH/UMULH.
    if insn & 0x7f00_0000 == 0x1b00_0000 {
        let is_64 = (insn >> 31) != 0;
        let op31 = (insn >> 21) & 0x7;
        let rm = (insn >> 16) & 0x1f;
        let o0 = (insn >> 15) & 1 != 0;
        let ra = (insn >> 10) & 0x1f;
        let rn = (insn >> 5) & 0x1f;
        let rd = insn & 0x1f;
        let result = match op31 {
            0 => {
                let m = mask(if is_64 { 64 } else { 32 });
                let product = (cpu.gpr(rn) & m).wrapping_mul(cpu.gpr(rm) & m);
                let base = cpu.gpr(ra) & m;
                if o0 {
                    base.wrapping_sub(product) & m
                } else {
                    base.wrapping_add(product) & m
                }
            }
            1 if is_64 => {
                let a = cpu.gpr(rn) as u32 as i32 as i64 as i128;
                let b = cpu.gpr(rm) as u32 as i32 as i64 as i128;
                let product = (a * b) as u64;
                let base = cpu.gpr(ra);
                if o0 {
                    base.wrapping_sub(product)
                } else {
                    base.wrapping_add(product)
                }
            }
            2 if is_64 && !o0 => {
                let a = cpu.gpr(rn) as i64 as i128;
                let b = cpu.gpr(rm) as i64 as i128;
                ((a * b) >> 64) as u64
            }
            5 if is_64 => {
                let a = cpu.gpr(rn) as u32 as u64;
                let b = cpu.gpr(rm) as u32 as u64;
                let product = a.wrapping_mul(b);
                let base = cpu.gpr(ra);
                if o0 {
                    base.wrapping_sub(product)
                } else {
                    base.wrapping_add(product)
                }
            }
            6 if is_64 && !o0 => {
                let a = cpu.gpr(rn) as u128;
                let b = cpu.gpr(rm) as u128;
                ((a * b) >> 64) as u64
            }
            _ => return Err(illegal()),
        };
        cpu.set_gpr(rd, result);
        return Ok(Some(Step::Continue));
    }

    // Data-processing (1 source): RBIT, REV16, REV32, REV, CLZ, CLS.
    // Bits[20:16] are fixed zero for this group.
    if insn & 0x7fff_0000 == 0x5ac0_0000 {
        let is_64 = (insn >> 31) != 0;
        let opcode = (insn >> 10) & 0x3f;
        let rn = (insn >> 5) & 0x1f;
        let rd = insn & 0x1f;
        let width = if is_64 { 64 } else { 32 };
        let value = cpu.gpr(rn) & mask(width);
        let result = match opcode {
            0 => reverse_bits(value, width),
            1 => {
                let mut out = 0u64;
                let mut shift = 0;
                while shift < width {
                    let half = ((value >> shift) & 0xffff) as u16;
                    out |= (half.swap_bytes() as u64) << shift;
                    shift += 16;
                }
                out
            }
            // REV32 (64-bit) or the 32-bit REV alias.
            2 => {
                if is_64 {
                    let low = (value as u32).swap_bytes() as u64;
                    let high = ((value >> 32) as u32).swap_bytes() as u64;
                    (high << 32) | low
                } else {
                    (value as u32).swap_bytes() as u64
                }
            }
            // 64-bit REV (no 32-bit encoding uses opcode 3).
            3 if is_64 => value.swap_bytes(),
            4 => {
                if is_64 {
                    value.leading_zeros() as u64
                } else {
                    (value as u32).leading_zeros() as u64
                }
            }
            5 => {
                // CLS counts the bits after the sign bit that match it.
                if is_64 {
                    let x = value ^ ((value as i64 >> 63) as u64);
                    u64::from(x.leading_zeros() - 1)
                } else {
                    let v = value as u32;
                    let x = v ^ ((v as i32 >> 31) as u32);
                    u64::from(x.leading_zeros() - 1)
                }
            }
            _ => return Err(illegal()),
        };
        cpu.set_gpr(rd, result);
        return Ok(Some(Step::Continue));
    }

    // Data-processing (2 source): UDIV, SDIV, LSLV, LSRV, ASRV, RORV.
    if insn & 0x7fe0_0000 == 0x1ac0_0000 {
        let is_64 = (insn >> 31) != 0;
        let rm = (insn >> 16) & 0x1f;
        let opcode = (insn >> 10) & 0x3f;
        let rn = (insn >> 5) & 0x1f;
        let rd = insn & 0x1f;
        let width = if is_64 { 64 } else { 32 };
        let m = mask(width);
        let a = cpu.gpr(rn) & m;
        let b = cpu.gpr(rm) & m;
        let result = match opcode {
            2 => {
                // UDIV: divide by zero yields zero per the Arm architecture.
                if b == 0 {
                    0
                } else if is_64 {
                    a / b
                } else {
                    ((a as u32) / (b as u32)) as u64
                }
            }
            3 => {
                // SDIV: divide by zero yields zero; INT_MIN / -1 wraps to INT_MIN.
                if b == 0 {
                    0
                } else if is_64 {
                    let sa = a as i64;
                    let sb = b as i64;
                    if sa == i64::MIN && sb == -1 {
                        i64::MIN as u64
                    } else {
                        (sa / sb) as u64
                    }
                } else {
                    let sa = a as u32 as i32;
                    let sb = b as u32 as i32;
                    if sa == i32::MIN && sb == -1 {
                        i32::MIN as u32 as u64
                    } else {
                        (sa / sb) as u32 as u64
                    }
                }
            }
            8..=11 => {
                let amount = (b as u32) & (width - 1);
                shift_value(a, opcode - 8, amount, is_64)
            }
            _ => return Err(illegal()),
        };
        cpu.set_gpr(rd, result & m);
        return Ok(Some(Step::Continue));
    }

    Ok(None)
}

fn reverse_bits(value: u64, width: u32) -> u64 {
    if width == 64 {
        value.reverse_bits()
    } else {
        (value as u32).reverse_bits() as u64
    }
}
