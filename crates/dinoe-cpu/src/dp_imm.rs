//! Data processing instructions with immediate operands:
//! ADR/ADRP, add/sub immediate, logical immediate, move-wide, bitfield, EXTR.

use dinoe_mem::GuestMemory;

use crate::state::{CpuState, add_with_carry, mask, sign_extend};
use crate::{CpuError, Step};

/// Try to execute a data-processing-immediate instruction.
///
/// Returns `Ok(None)` when no encoding in this group matches (the caller turns
/// that into an illegal-instruction trap).
pub(crate) fn try_exec(
    cpu: &mut CpuState,
    _mem: &mut GuestMemory,
    insn: u32,
    pc: u64,
) -> Result<Option<Step>, CpuError> {
    let illegal = || CpuError::IllegalInstruction { pc, insn };

    // PC-relative addressing: ADR / ADRP.
    if insn & 0x1f00_0000 == 0x1000_0000 {
        let is_page = (insn >> 31) != 0;
        let immlo = ((insn >> 29) & 0x3) as u64;
        let immhi = ((insn >> 5) & 0x7ffff) as u64;
        let imm = sign_extend((immhi << 2) | immlo, 21);
        let base = if is_page { pc & !0xfff } else { pc };
        let result = if is_page {
            base.wrapping_add(imm << 12)
        } else {
            base.wrapping_add(imm)
        };
        let rd = insn & 0x1f;
        cpu.set_gpr(rd, result);
        return Ok(Some(Step::Continue));
    }

    // Add/subtract (immediate).
    if insn & 0x1f00_0000 == 0x1100_0000 {
        let is_64 = (insn >> 31) != 0;
        let is_sub = (insn >> 30) & 1 != 0;
        let set_flags = (insn >> 29) & 1 != 0;
        let shift = (insn >> 22) & 1;
        let imm12 = (insn >> 10) & 0xfff;
        let rn = (insn >> 5) & 0x1f;
        let rd = insn & 0x1f;
        let width = if is_64 { 64 } else { 32 };
        let m = mask(width);
        let imm = if shift == 0 {
            imm12 as u64
        } else {
            (imm12 as u64) << 12
        };
        let a = cpu.gpr_or_sp(rn, is_64) & m;
        let b = imm & m;
        let (result, carry, overflow) = if is_sub {
            add_with_carry(a, !b & m, true, is_64)
        } else {
            add_with_carry(a, b, false, is_64)
        };
        let rd_allow_sp = is_64 && !set_flags;
        cpu.set_gpr_or_sp(rd, result, rd_allow_sp);
        if set_flags {
            let sign = 1u64 << (width - 1);
            let n = result & sign != 0;
            let z = result == 0;
            cpu.set_flags(n, z, carry, overflow);
        }
        return Ok(Some(Step::Continue));
    }

    // Logical (immediate).
    if insn & 0x1f80_0000 == 0x1200_0000 {
        let is_64 = (insn >> 31) != 0;
        let opc = (insn >> 29) & 0x3;
        let n = (insn >> 22) & 1 != 0;
        let immr = (insn >> 16) & 0x3f;
        let imms = (insn >> 10) & 0x3f;
        let width = if is_64 { 64 } else { 32 };
        let (wmask, _) = decode_bit_masks(n, imms, immr, true, width).ok_or_else(illegal)?;
        let rn = (insn >> 5) & 0x1f;
        let rd = insn & 0x1f;
        let a = cpu.gpr(rn) & mask(width);
        let result = match opc {
            0 | 3 => a & wmask,
            1 => a | wmask,
            2 => a ^ wmask,
            _ => return Err(illegal()),
        };
        cpu.set_gpr(rd, result);
        if opc == 3 {
            cpu.set_nz(result, is_64);
        }
        return Ok(Some(Step::Continue));
    }

    // Move wide (immediate): MOVN, MOVZ, MOVK.
    if insn & 0x1f80_0000 == 0x1280_0000 {
        let is_64 = (insn >> 31) != 0;
        let opc = (insn >> 29) & 0x3;
        let hw = (insn >> 21) & 0x3;
        let imm16 = ((insn >> 5) & 0xffff) as u64;
        let rd = insn & 0x1f;
        if !is_64 && hw >= 2 {
            return Err(illegal());
        }
        let shift = hw * 16;
        let width = if is_64 { 64 } else { 32 };
        let m = mask(width);
        let result = match opc {
            0 => !(imm16 << shift) & m,
            2 => (imm16 << shift) & m,
            3 => {
                let old = cpu.gpr(rd) & m;
                let field = 0xffffu64 << shift;
                ((old & !field) | (imm16 << shift)) & m
            }
            _ => return Err(illegal()),
        };
        cpu.set_gpr(rd, result);
        return Ok(Some(Step::Continue));
    }

    // Bitfield: SBFM, BFM, UBFM (and aliases).
    if insn & 0x1f80_0000 == 0x1300_0000 {
        let is_64 = (insn >> 31) != 0;
        let opc = (insn >> 29) & 0x3;
        let n = (insn >> 22) & 1 != 0;
        let immr = (insn >> 16) & 0x3f;
        let imms = (insn >> 10) & 0x3f;
        let rn = (insn >> 5) & 0x1f;
        let rd = insn & 0x1f;
        let width = if is_64 { 64 } else { 32 };
        if n != is_64 || immr >= width || imms >= width {
            return Err(illegal());
        }
        let m = mask(width);
        let src = cpu.gpr(rn) & m;
        let dst = cpu.gpr(rd) & m;
        let result = match opc {
            0 => {
                // SBFM
                if imms >= immr {
                    let field_width = imms - immr + 1;
                    let extracted = (src >> immr) & mask(field_width);
                    sign_extend(extracted, field_width) & m
                } else {
                    let shift = width - immr;
                    let low = src & mask(imms + 1);
                    sign_extend(low << shift, imms + 1 + shift) & m
                }
            }
            1 => {
                // BFM
                let (wmask, tmask) =
                    decode_bit_masks(n, imms, immr, false, width).ok_or_else(illegal)?;
                let rotated = ror_width(src, immr, width);
                let bottom = (dst & !wmask) | (rotated & wmask);
                ((dst & !tmask) | (bottom & tmask)) & m
            }
            2 => {
                // UBFM
                if imms >= immr {
                    (src >> immr) & mask(imms - immr + 1)
                } else {
                    let shift = width - immr;
                    (src & mask(imms + 1)) << shift
                }
            }
            _ => return Err(illegal()),
        };
        cpu.set_gpr(rd, result);
        return Ok(Some(Step::Continue));
    }

    // Extract: EXTR (and ROR immediate alias).
    if insn & 0x7f80_0000 == 0x1380_0000 && (insn >> 21) & 1 == 0 {
        let is_64 = (insn >> 31) != 0;
        let n = (insn >> 22) & 1 != 0;
        let rm = (insn >> 16) & 0x1f;
        let lsb = (insn >> 10) & 0x3f;
        let rn = (insn >> 5) & 0x1f;
        let rd = insn & 0x1f;
        let width = if is_64 { 64 } else { 32 };
        if n != is_64 || lsb >= width {
            return Err(illegal());
        }
        let m = mask(width);
        let a = cpu.gpr(rn) & m;
        let b = cpu.gpr(rm) & m;
        // EXTR concatenates Xn (low) with Xm (high)? Architecturally the pair
        // is (Xm in the high part, Xn in the low part) and the first operand
        // supplies the bits shifted in at the top: result = (Xm >> lsb) |
        // (Xn << (width - lsb)).
        let result = if lsb == 0 {
            b
        } else {
            ((b >> lsb) | (a << (width - lsb))) & m
        };
        cpu.set_gpr(rd, result);
        return Ok(Some(Step::Continue));
    }

    Ok(None)
}

/// Logical-immediate / bitfield mask decoder from the Arm ARM
/// (`DecodeBitMasks`). Returns `(wmask, tmask)`.
pub(crate) fn decode_bit_masks(
    n: bool,
    imms: u32,
    immr: u32,
    immediate: bool,
    width: u32,
) -> Option<(u64, u64)> {
    let combined = ((n as u32) << 6) | ((!imms) & 0x3f);
    if combined == 0 {
        return None;
    }
    let len = 31 - combined.leading_zeros(); // highest set bit, 0..=6
    if len < 1 {
        return None;
    }
    let levels = (1u32 << len) - 1;
    if immediate && (imms & levels) == levels {
        return None;
    }
    let s = imms & levels;
    let r = immr & levels;
    let esize = 1u32 << len;
    if esize > width {
        return None;
    }
    let diff = s.wrapping_sub(r) & levels;
    let d = diff & (esize - 1);
    let welem = ones(s + 1);
    let telem = ones(d + 1);
    let wmask = replicate(ror_width(welem, r, esize), esize, width);
    let tmask = replicate(telem, esize, width);
    Some((wmask, tmask))
}

fn ones(count: u32) -> u64 {
    if count >= 64 {
        u64::MAX
    } else {
        (1u64 << count) - 1
    }
}

fn replicate(elem: u64, esize: u32, width: u32) -> u64 {
    let mut result = 0u64;
    let mut shift = 0;
    while shift < width {
        result |= elem << shift;
        shift += esize;
    }
    result & mask(width)
}

fn ror_width(value: u64, amount: u32, width: u32) -> u64 {
    let m = mask(width);
    let v = value & m;
    let amount = amount % width;
    if amount == 0 {
        v
    } else {
        ((v >> amount) | (v << (width - amount))) & m
    }
}
