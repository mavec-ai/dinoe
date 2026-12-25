//! Scalar floating-point subset for AArch64 (M1).
//!
//! Real userlands execute scalar FP for formatting/conversion probes and basic
//! arithmetic even when the application is integer-oriented. M1 implements the
//! common IEEE-754 binary32/binary64 operations: add/sub/mul/div, fused
//! multiply-add family (non-fused rounding), compare, select, negate/abs/sqrt,
//! floor, int<->float conversions with AArch64 saturation rules, and
//! single<->double conversion.
//!
//! Documented M1 caveats: FPCR rounding modes and FPSR exception flags are
//! stored but not modeled (round-to-nearest is used, flags stay clear), NaN
//! payload propagation follows the host's IEEE implementation, and fused
//! multiply-add is evaluated as a multiply followed by an add. Results for
//! ordinary finite values are deterministic across native and WASM.

use crate::state::CpuState;
use crate::{CpuError, Step};

use crate::simd::vbytes;

pub(crate) fn try_exec(cpu: &mut CpuState, insn: u32) -> Result<Option<Step>, CpuError> {
    if let Some(step) = fp_to_fp_or_int(cpu, insn)? {
        return Ok(Some(step));
    }
    // Fused multiply-add family: bits[31:24] == 0x1f.
    if insn >> 24 == 0x1f {
        return fmadd(cpu, insn);
    }
    // Two-source arithmetic: FADD/FSUB/FMUL/FDIV share the prefix and require
    // bits 15:14 == 00 (bits 15:12 otherwise encode FMAX/FMIN/FNMUL/etc.,
    // which are not implemented and must trap as SIGILL rather than execute
    // as a different operation).
    if insn & 0xff20_cc00 == 0x1e20_0800 {
        return arith(cpu, insn);
    }
    if insn & 0xff20_0c00 == 0x1e20_0c00 {
        return fcsel(cpu, insn);
    }
    // FCMP / FCMPE (register or #0.0).
    if insn & 0xff20_fc07 == 0x1e20_2000 {
        return fcmp(cpu, insn);
    }
    // Operation keys ignore sf (31), fp type (23:22), Rn and Rd. The type is
    // decoded separately where it selects single/double precision.
    let op_key = insn & 0x7f3f_fc00;
    let fp_type = (insn >> 22) & 0x3;
    let sf = (insn >> 31) & 1 != 0;
    let rn = ((insn >> 5) & 0x1f) as usize;
    let rd = (insn & 0x1f) as usize;
    match op_key {
        0x1e21_4000 => return unary_bit(cpu, fp_type, rn, rd, UnaryKind::Neg),
        0x1e20_c000 => return unary_bit(cpu, fp_type, rn, rd, UnaryKind::Abs),
        0x1e21_c000 => return unary_bit(cpu, fp_type, rn, rd, UnaryKind::Sqrt),
        0x1e25_4000 => return unary_bit(cpu, fp_type, rn, rd, UnaryKind::Floor),
        _ => {}
    }

    // Single <-> double conversion.
    if op_key == 0x1e22_c000 && fp_type == 0 {
        let src = f32::from_bits(read_s(vbytes(cpu, rn)));
        let dst = f64::from(src);
        write_d(cpu, rd, dst.to_bits());
        return Ok(Some(Step::Continue));
    }
    if op_key == 0x1e22_4000 && fp_type == 1 {
        let src = f64::from_bits(read_d(vbytes(cpu, rn)));
        let dst = src as f32;
        write_s(cpu, rd, dst.to_bits());
        return Ok(Some(Step::Continue));
    }

    // Integer -> floating point (general register source).
    if op_key == 0x1e22_0000 || op_key == 0x1e23_0000 {
        let is_unsigned = op_key == 0x1e23_0000;
        let Some(value) = read_int_for_conv(cpu, rn, sf, is_unsigned) else {
            return Ok(None);
        };
        return write_fp_from_f64(cpu, rd, fp_type, value);
    }

    // Floating point -> integer with truncation toward zero and saturation.
    if op_key == 0x1e38_0000 || op_key == 0x1e39_0000 {
        let is_unsigned = op_key == 0x1e39_0000;
        let src = match fp_type {
            0 => f64::from(f32::from_bits(read_s(vbytes(cpu, rn)))),
            1 => f64::from_bits(read_d(vbytes(cpu, rn))),
            _ => return Ok(None),
        };
        let result = convert_to_int(src, sf, is_unsigned);
        cpu.set_gpr(rd as u32, result);
        return Ok(Some(Step::Continue));
    }

    Ok(None)
}

fn read_s(v: [u8; 16]) -> u32 {
    u32::from_le_bytes([v[0], v[1], v[2], v[3]])
}
fn read_d(v: [u8; 16]) -> u64 {
    u64::from_le_bytes(v[..8].try_into().unwrap_or([0; 8]))
}
fn write_s(cpu: &mut CpuState, rd: usize, bits: u32) {
    let mut out = [0u8; 16];
    out[..4].copy_from_slice(&bits.to_le_bytes());
    cpu.set_vreg(rd, [read_d(out), 0]);
}
fn write_d(cpu: &mut CpuState, rd: usize, bits: u64) {
    cpu.set_vreg(rd, [bits, 0]);
}

fn fp_type_valid(fp_type: u32) -> bool {
    fp_type <= 1
}

fn arith(cpu: &mut CpuState, insn: u32) -> Result<Option<Step>, CpuError> {
    let fp_type = (insn >> 22) & 0x3;
    if !fp_type_valid(fp_type) {
        return Ok(None);
    }
    let op = (insn >> 12) & 0x3;
    let rm = ((insn >> 16) & 0x1f) as usize;
    let rn = ((insn >> 5) & 0x1f) as usize;
    let rd = (insn & 0x1f) as usize;
    let a = vbytes(cpu, rn);
    let b = vbytes(cpu, rm);
    if fp_type == 0 {
        let x = f32::from_bits(read_s(a));
        let y = f32::from_bits(read_s(b));
        let r = match op {
            0 => x * y,
            1 => x / y,
            2 => x + y,
            _ => x - y,
        };
        write_s(cpu, rd, r.to_bits());
    } else {
        let x = f64::from_bits(read_d(a));
        let y = f64::from_bits(read_d(b));
        let r = match op {
            0 => x * y,
            1 => x / y,
            2 => x + y,
            _ => x - y,
        };
        write_d(cpu, rd, r.to_bits());
    }
    Ok(Some(Step::Continue))
}

fn fcsel(cpu: &mut CpuState, insn: u32) -> Result<Option<Step>, CpuError> {
    let fp_type = (insn >> 22) & 0x3;
    if !fp_type_valid(fp_type) {
        return Ok(None);
    }
    let cond = ((insn >> 12) & 0xf) as u8;
    let rm = ((insn >> 16) & 0x1f) as usize;
    let rn = ((insn >> 5) & 0x1f) as usize;
    let rd = (insn & 0x1f) as usize;
    let src = if cpu.condition(cond) { rn } else { rm };
    let v = vbytes(cpu, src);
    if fp_type == 0 {
        write_s(cpu, rd, read_s(v));
    } else {
        write_d(cpu, rd, read_d(v));
    }
    Ok(Some(Step::Continue))
}

fn fmadd(cpu: &mut CpuState, insn: u32) -> Result<Option<Step>, CpuError> {
    let fp_type = (insn >> 22) & 0x3;
    if !fp_type_valid(fp_type) {
        return Ok(None);
    }
    let o1 = (insn >> 21) & 1 != 0;
    let rm = ((insn >> 16) & 0x1f) as usize;
    let o0 = (insn >> 15) & 1 != 0;
    let ra = ((insn >> 10) & 0x1f) as usize;
    let rn = ((insn >> 5) & 0x1f) as usize;
    let rd = (insn & 0x1f) as usize;
    let a = vbytes(cpu, rn);
    let b = vbytes(cpu, rm);
    let c = vbytes(cpu, ra);
    if fp_type == 0 {
        let x = f32::from_bits(read_s(a));
        let y = f32::from_bits(read_s(b));
        let z = f32::from_bits(read_s(c));
        let base = if o0 { z - x * y } else { z + x * y };
        let r = if o1 { -base } else { base };
        write_s(cpu, rd, r.to_bits());
    } else {
        let x = f64::from_bits(read_d(a));
        let y = f64::from_bits(read_d(b));
        let z = f64::from_bits(read_d(c));
        let base = if o0 { z - x * y } else { z + x * y };
        let r = if o1 { -base } else { base };
        write_d(cpu, rd, r.to_bits());
    }
    Ok(Some(Step::Continue))
}

fn fcmp(cpu: &mut CpuState, insn: u32) -> Result<Option<Step>, CpuError> {
    let fp_type = (insn >> 22) & 0x3;
    if !fp_type_valid(fp_type) {
        return Ok(None);
    }
    let rm = ((insn >> 16) & 0x1f) as usize;
    let rn = ((insn >> 5) & 0x1f) as usize;
    let against_zero = (insn >> 3) & 1 != 0;
    let (a, b): (f64, f64) = if fp_type == 0 {
        let a = f32::from_bits(read_s(vbytes(cpu, rn)));
        let b = if against_zero {
            0.0f32
        } else {
            f32::from_bits(read_s(vbytes(cpu, rm)))
        };
        (f64::from(a), f64::from(b))
    } else {
        let a = f64::from_bits(read_d(vbytes(cpu, rn)));
        let b = if against_zero {
            0.0f64
        } else {
            f64::from_bits(read_d(vbytes(cpu, rm)))
        };
        (a, b)
    };
    // AArch64 FP compare flags: N=less, Z=equal, C=greater or unordered, V=unordered.
    let nzcv: u32 = if a.is_nan() || b.is_nan() {
        (1 << 29) | (1 << 28)
    } else if a == b {
        (1 << 30) | (1 << 29)
    } else if a < b {
        1 << 31
    } else {
        1 << 29
    };
    cpu.set_nzcv(nzcv);
    Ok(Some(Step::Continue))
}

enum UnaryKind {
    Neg,
    Abs,
    Sqrt,
    Floor,
}

fn unary_bit(
    cpu: &mut CpuState,
    fp_type: u32,
    rn: usize,
    rd: usize,
    kind: UnaryKind,
) -> Result<Option<Step>, CpuError> {
    match fp_type {
        0 => {
            let raw = read_s(vbytes(cpu, rn));
            let bits = match kind {
                UnaryKind::Neg => raw ^ 0x8000_0000,
                UnaryKind::Abs => raw & 0x7fff_ffff,
                UnaryKind::Sqrt => f32::from_bits(raw).sqrt().to_bits(),
                UnaryKind::Floor => f32::from_bits(raw).floor().to_bits(),
            };
            write_s(cpu, rd, bits);
        }
        1 => {
            let raw = read_d(vbytes(cpu, rn));
            let bits = match kind {
                UnaryKind::Neg => raw ^ 0x8000_0000_0000_0000,
                UnaryKind::Abs => raw & 0x7fff_ffff_ffff_ffff,
                UnaryKind::Sqrt => f64::from_bits(raw).sqrt().to_bits(),
                UnaryKind::Floor => f64::from_bits(raw).floor().to_bits(),
            };
            write_d(cpu, rd, bits);
        }
        _ => return Ok(None),
    }
    Ok(Some(Step::Continue))
}

fn read_int_for_conv(cpu: &CpuState, rn: usize, sf: bool, is_unsigned: bool) -> Option<f64> {
    let raw = cpu.gpr(rn as u32);
    if is_unsigned {
        if sf {
            Some(raw as f64)
        } else {
            Some(u64::from(raw as u32) as f64)
        }
    } else if sf {
        Some(raw as i64 as f64)
    } else {
        Some(i64::from(raw as u32 as i32) as f64)
    }
}

fn write_fp_from_f64(
    cpu: &mut CpuState,
    rd: usize,
    fp_type: u32,
    value: f64,
) -> Result<Option<Step>, CpuError> {
    match fp_type {
        0 => write_s(cpu, rd, (value as f32).to_bits()),
        1 => write_d(cpu, rd, value.to_bits()),
        _ => return Ok(None),
    }
    Ok(Some(Step::Continue))
}

fn convert_to_int(value: f64, sf: bool, is_unsigned: bool) -> u64 {
    if is_unsigned {
        let max = if sf { u64::MAX as f64 } else { u32::MAX as f64 };
        let v = if value.is_nan() || value <= 0.0 {
            0.0
        } else if value >= max {
            max
        } else {
            value.trunc()
        };
        if sf { v as u64 } else { (v as u32) as u64 }
    } else {
        let (min, max) = if sf {
            (i64::MIN as f64, i64::MAX as f64)
        } else {
            (i32::MIN as f64, i32::MAX as f64)
        };
        let v = if value.is_nan() {
            0.0
        } else if value <= min {
            min
        } else if value >= max {
            max
        } else {
            value.trunc()
        };
        if sf {
            v as i64 as u64
        } else {
            (v as i32 as u32) as u64
        }
    }
}

// ---------------------------------------------------------------------------
// Scalar/vector FP <-> integer conversions held in FP/SIMD registers
// (FCVTZS/FCVTZU/SCVTF/UCVTF): family 0x4e/0x5e/0x6e/0x7e with opcode
// bits[15:10] == 0x2e (to integer) or 0x36 (from integer).
// ---------------------------------------------------------------------------

fn fp_to_fp_or_int(cpu: &mut CpuState, insn: u32) -> Result<Option<Step>, CpuError> {
    // Fixed bits: bit31=0, bits27:24=0xe, bits21:16=0x21, bits11:10=0b10.
    // Free: bit30 (Q for vector), bit29 (unsigned), bit28 (scalar), bit23
    // (to-integer direction), bit22 (single/double width), bits15:12 (op), Rn, Rd.
    if insn & 0x8f3f_0c00 != 0x0e21_0800 {
        return Ok(None);
    }
    let op = (insn >> 12) & 0xf;
    let bit23 = (insn >> 23) & 1 != 0;
    let to_int = match (op, bit23) {
        (0xb, true) => true,   // FCVTZS/FCVTZU (bits15:10 == 0x2e)
        (0xd, false) => false, // SCVTF/UCVTF (bits15:10 == 0x36)
        _ => return Ok(None),
    };
    let is_unsigned = (insn >> 29) & 1 != 0;
    let scalar = (insn >> 28) & 1 != 0;
    let is_double = (insn >> 22) & 1 != 0;
    let rn = ((insn >> 5) & 0x1f) as usize;
    let rd = (insn & 0x1f) as usize;
    if scalar {
        let ebytes = if is_double { 8 } else { 4 };
        let src = vbytes(cpu, rn);
        let raw = read_lane(&src, 0, ebytes);
        let result = convert_lane(raw, is_double, is_unsigned, to_int);
        let mut out = [0u8; 16];
        out[..ebytes].copy_from_slice(&result.to_le_bytes()[..ebytes]);
        set_vbytes_reg(cpu, rd, &out);
        return Ok(Some(Step::Continue));
    }
    let q = (insn >> 30) & 1 != 0;
    let ebytes = if is_double { 8 } else { 4 };
    if is_double && !q {
        return Ok(None);
    }
    let width = if q { 16 } else { 8 };
    let elems = width / ebytes;
    let src = vbytes(cpu, rn);
    let mut out = [0u8; 16];
    for lane in 0..elems {
        let raw = read_lane(&src, lane, ebytes);
        let result = convert_lane(raw, is_double, is_unsigned, to_int);
        out[lane * ebytes..lane * ebytes + ebytes].copy_from_slice(&result.to_le_bytes()[..ebytes]);
    }
    if !q {
        out[8..].fill(0);
    }
    set_vbytes_reg(cpu, rd, &out);
    Ok(Some(Step::Continue))
}

fn read_lane(bytes: &[u8; 16], lane: usize, ebytes: usize) -> u64 {
    let start = lane * ebytes;
    let mut buf = [0u8; 8];
    buf[..ebytes].copy_from_slice(&bytes[start..start + ebytes]);
    u64::from_le_bytes(buf)
}

fn convert_lane(raw: u64, is_double: bool, is_unsigned: bool, to_int: bool) -> u64 {
    if to_int {
        let value = if is_double {
            f64::from_bits(raw)
        } else {
            f64::from(f32::from_bits(raw as u32))
        };
        convert_to_int(value, is_double, is_unsigned)
    } else if is_double {
        if is_unsigned {
            (raw as f64).to_bits()
        } else {
            ((raw as i64) as f64).to_bits()
        }
    } else if is_unsigned {
        u64::from((raw as u32 as f32).to_bits())
    } else {
        u64::from(((raw as u32 as i32) as f32).to_bits())
    }
}

fn set_vbytes_reg(cpu: &mut CpuState, rd: usize, bytes: &[u8; 16]) {
    let lo = u64::from_le_bytes(bytes[..8].try_into().unwrap_or([0; 8]));
    let hi = u64::from_le_bytes(bytes[8..].try_into().unwrap_or([0; 8]));
    cpu.set_vreg(rd, [lo, hi]);
}
