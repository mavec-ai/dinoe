//! FP/SIMD support for real AArch64 Linux userlands (M1).
//!
//! AArch64 mandates FP/AdvSIMD, so musl's string/memory routines, compiler
//! runtime helpers and variadic prologues execute vector loads/stores and a
//! practical subset of integer SIMD. M1 implements:
//!
//! * vector register file access (`V0..V31` as two 64-bit halves),
//! * Q/D/S/H/B loads and stores (register, literal and pair forms),
//! * MOVI/MVNI/ORR/BIC vector immediates and FMOV vector/scalar immediates,
//! * DUP (general and element), vector logical ops, EXT, CNT, pairwise/lane
//!   reductions, XTN/UZP/ZIP/TRN, widening shifts/multiplies, vector add/sub,
//!   compare ops, vector shifts,
//! * FMOV between general and FP registers, FMOV scalar moves/immediates.
//!
//! Scalar floating-point arithmetic (FADD/FMUL/FCVT/...) is added separately in
//! [`crate::fp`] so integer-only musl binaries do not depend on host float
//! behavior. Unsupported encodings return `Ok(None)` and trap as illegal
//! instructions rather than being mis-executed.

use dinoe_mem::GuestMemory;

use crate::state::{CpuState, mask, sign_extend};
use crate::{CpuError, Step};

pub(crate) fn elem_size(size_code: u32) -> u32 {
    8u32 << (size_code & 3)
}

fn elem_mask(size_code: u32) -> u64 {
    mask(elem_size(size_code))
}

pub(crate) fn vbytes(cpu: &CpuState, idx: usize) -> [u8; 16] {
    let [lo, hi] = cpu.vreg(idx);
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&lo.to_le_bytes());
    out[8..].copy_from_slice(&hi.to_le_bytes());
    out
}

pub(crate) fn set_vbytes(cpu: &mut CpuState, idx: usize, bytes: &[u8; 16], q: bool) {
    let mut b = *bytes;
    if !q {
        b[8..].fill(0);
    }
    let lo = u64::from_le_bytes(b[..8].try_into().unwrap_or([0; 8]));
    let hi = u64::from_le_bytes(b[8..].try_into().unwrap_or([0; 8]));
    cpu.set_vreg(idx, [lo, hi]);
}

fn read_elem(bytes: &[u8], index: usize, size_bytes: usize) -> u64 {
    let start = index * size_bytes;
    let mut buf = [0u8; 8];
    buf[..size_bytes].copy_from_slice(&bytes[start..start + size_bytes]);
    u64::from_le_bytes(buf)
}

fn write_elem(bytes: &mut [u8], index: usize, size_bytes: usize, value: u64) {
    let start = index * size_bytes;
    bytes[start..start + size_bytes].copy_from_slice(&value.to_le_bytes()[..size_bytes]);
}

fn read_le(bytes: &[u8]) -> u64 {
    let mut buf = [0u8; 8];
    buf[..bytes.len()].copy_from_slice(bytes);
    u64::from_le_bytes(buf)
}

// ---------------------------------------------------------------------------
// FP/SIMD loads and stores (bit 26 / V set)
// ---------------------------------------------------------------------------

pub(crate) fn try_mem(
    cpu: &mut CpuState,
    mem: &mut GuestMemory,
    insn: u32,
    pc: u64,
) -> Result<Option<Step>, CpuError> {
    match (insn >> 27) & 0x7 {
        0b001 => simd_structures(cpu, mem, insn),
        0b011 => simd_literal(cpu, mem, insn, pc),
        0b101 => simd_pair(cpu, mem, insn, pc),
        0b111 => simd_register(cpu, mem, insn),
        _ => Ok(None),
    }
}

/// Advanced SIMD structured loads/stores: LD1/ST1 (multiple structures) and
/// LD1/ST1/LD1R/... (single structure, including single-lane moves).
fn simd_structures(
    cpu: &mut CpuState,
    mem: &mut GuestMemory,
    insn: u32,
) -> Result<Option<Step>, CpuError> {
    match (insn >> 24) & 0x3f {
        0x0c => simd_multiple_structures(cpu, mem, insn),
        0x0d => simd_single_structure(cpu, mem, insn),
        _ => Ok(None),
    }
}

fn simd_multiple_structures(
    cpu: &mut CpuState,
    mem: &mut GuestMemory,
    insn: u32,
) -> Result<Option<Step>, CpuError> {
    let q = (insn >> 30) & 1 != 0;
    let is_load = (insn >> 22) & 1 != 0;
    let post_index = (insn >> 23) & 1 != 0;
    let rm = ((insn >> 16) & 0x1f) as usize;
    if !post_index && rm != 0 {
        return Ok(None);
    }
    let opcode = (insn >> 12) & 0xf;
    let (rpt, selem) = match opcode {
        0b0000 => (1usize, 4usize),
        0b0010 => (4, 1),
        0b0100 => (1, 3),
        0b0110 => (3, 1),
        0b0111 => (1, 1),
        0b1000 => (1, 2),
        0b1010 => (2, 1),
        _ => return Ok(None),
    };
    let size = (insn >> 10) & 0x3;
    let datasize = if q { 16usize } else { 8usize };
    let ebytes = 1usize << size;
    if ebytes > datasize {
        return Ok(None);
    }
    if size == 3 && !q && selem != 1 {
        return Ok(None);
    }
    let elements = datasize / ebytes;
    let rn = ((insn >> 5) & 0x1f) as usize;
    let rt = (insn & 0x1f) as usize;
    let base = cpu.gpr_or_sp(rn as u32, true);
    let total = rpt * selem * datasize;
    let nregs = rpt * selem;
    if is_load {
        let data = mem
            .read(base, total)
            .map_err(|source| CpuError::Memory { addr: base, source })?;
        let mut regs = vec![[0u8; 16]; nregs];
        let mut off = 0usize;
        for r in 0..rpt {
            for e in 0..elements {
                for s in 0..selem {
                    let local = r * selem + s;
                    let dst = e * ebytes;
                    regs[local][dst..dst + ebytes].copy_from_slice(&data[off..off + ebytes]);
                    off += ebytes;
                }
            }
        }
        for (local, out) in regs.iter_mut().enumerate() {
            if !q {
                out[8..].fill(0);
            }
            cpu.set_vreg((rt + local) % 32, half_words(out));
        }
    } else {
        let mut out = Vec::with_capacity(total);
        for r in 0..rpt {
            for e in 0..elements {
                for s in 0..selem {
                    let local = r * selem + s;
                    let tt = (rt + local) % 32;
                    let reg = vbytes(cpu, tt);
                    let src = e * ebytes;
                    out.extend_from_slice(&reg[src..src + ebytes]);
                }
            }
        }
        mem.write(base, &out)
            .map_err(|source| CpuError::Memory { addr: base, source })?;
    }
    if post_index {
        let delta = if rm == 31 {
            total as u64
        } else {
            cpu.gpr(rm as u32)
        };
        cpu.set_gpr_or_sp(rn as u32, base.wrapping_add(delta), true);
    }
    Ok(Some(Step::Continue))
}

fn simd_single_structure(
    cpu: &mut CpuState,
    mem: &mut GuestMemory,
    insn: u32,
) -> Result<Option<Step>, CpuError> {
    let q = (insn >> 30) & 1 != 0;
    let is_load = (insn >> 22) & 1 != 0;
    let rbit = (insn >> 21) & 1 != 0;
    let post_index = (insn >> 23) & 1 != 0;
    let rm = ((insn >> 16) & 0x1f) as usize;
    if !post_index && rm != 0 {
        return Ok(None);
    }
    let opcode = (insn >> 13) & 0x7;
    let s_bit = (insn >> 12) & 1 != 0;
    let size = (insn >> 10) & 0x3;
    let selem = ((((opcode & 1) << 1) | u32::from(rbit)) as usize) + 1;
    let init_scale = (opcode >> 1) & 0x3;
    let replicate = init_scale == 3;
    let scale;
    let index;
    if replicate {
        if !is_load || s_bit {
            return Ok(None);
        }
        scale = size;
        index = 0;
    } else if init_scale == 0 {
        scale = 0;
        index = ((q as u32) << 3) | ((s_bit as u32) << 2) | size;
    } else if init_scale == 1 {
        if size & 1 != 0 {
            return Ok(None);
        }
        scale = 1;
        index = ((q as u32) << 2) | ((s_bit as u32) << 1) | (size >> 1);
    } else {
        if size & 2 != 0 {
            return Ok(None);
        }
        if size & 1 == 0 {
            scale = 2;
            index = ((q as u32) << 1) | u32::from(s_bit);
        } else {
            if s_bit {
                return Ok(None);
            }
            scale = 3;
            index = u32::from(q);
        }
    }
    let ebytes = 1usize << scale;
    let index = index as usize;
    if !replicate && index * ebytes >= 16 {
        return Ok(None);
    }
    let rn = ((insn >> 5) & 0x1f) as usize;
    let rt = (insn & 0x1f) as usize;
    let base = cpu.gpr_or_sp(rn as u32, true);
    let total = selem * ebytes;
    if is_load {
        let data = mem
            .read(base, total)
            .map_err(|source| CpuError::Memory { addr: base, source })?;
        for s in 0..selem {
            let tt = (rt + s) % 32;
            let element = &data[s * ebytes..(s + 1) * ebytes];
            if replicate {
                let mut out = [0u8; 16];
                let fill = if q { 16 } else { 8 };
                let mut off = 0;
                while off < fill {
                    let take = ebytes.min(fill - off);
                    out[off..off + take].copy_from_slice(&element[..take]);
                    off += take;
                }
                cpu.set_vreg(tt, half_words(&out));
            } else {
                let mut out = vbytes(cpu, tt);
                let dst = index * ebytes;
                out[dst..dst + ebytes].copy_from_slice(element);
                cpu.set_vreg(tt, half_words(&out));
            }
        }
    } else {
        let mut out = vec![0u8; total];
        for s in 0..selem {
            let tt = (rt + s) % 32;
            let reg = vbytes(cpu, tt);
            let src = index * ebytes;
            let dst = s * ebytes;
            out[dst..dst + ebytes].copy_from_slice(&reg[src..src + ebytes]);
        }
        mem.write(base, &out)
            .map_err(|source| CpuError::Memory { addr: base, source })?;
    }
    if post_index {
        let delta = if rm == 31 {
            total as u64
        } else {
            cpu.gpr(rm as u32)
        };
        cpu.set_gpr_or_sp(rn as u32, base.wrapping_add(delta), true);
    }
    Ok(Some(Step::Continue))
}

fn simd_literal(
    cpu: &mut CpuState,
    mem: &mut GuestMemory,
    insn: u32,
    pc: u64,
) -> Result<Option<Step>, CpuError> {
    let opc = (insn >> 30) & 0x3;
    let width = match opc {
        0 => 4usize,
        1 => 8usize,
        2 => 16usize,
        _ => return Ok(None),
    };
    let rt = (insn & 0x1f) as usize;
    let offset = sign_extend(((insn >> 5) & 0x7ffff) as u64, 19) << 2;
    let address = pc.wrapping_add(offset);
    let data = mem
        .read(address, width)
        .map_err(|source| CpuError::Memory {
            addr: address,
            source,
        })?;
    let mut out = [0u8; 16];
    out[..width].copy_from_slice(&data);
    cpu.set_vreg(rt, half_words(&out));
    Ok(Some(Step::Continue))
}

fn half_words(bytes: &[u8; 16]) -> [u64; 2] {
    [
        u64::from_le_bytes(bytes[..8].try_into().unwrap_or([0; 8])),
        u64::from_le_bytes(bytes[8..].try_into().unwrap_or([0; 8])),
    ]
}

fn simd_pair(
    cpu: &mut CpuState,
    mem: &mut GuestMemory,
    insn: u32,
    _pc: u64,
) -> Result<Option<Step>, CpuError> {
    let opc = (insn >> 30) & 0x3;
    let elem = match opc {
        0 => 4usize,
        1 => 8usize,
        2 => 16usize,
        _ => return Ok(None),
    };
    let mode = (insn >> 23) & 0x7;
    if mode > 3 {
        return Ok(None);
    }
    let is_load = (insn >> 22) & 1 != 0;
    let imm7 = sign_extend(((insn >> 15) & 0x7f) as u64, 7) as i64;
    let rt2 = ((insn >> 10) & 0x1f) as usize;
    let rn = (insn >> 5) & 0x1f;
    let rt = (insn & 0x1f) as usize;
    let offset = imm7.wrapping_mul(elem as i64) as u64;
    let base = cpu.gpr_or_sp(rn, true);
    let address = if mode == 1 {
        base
    } else {
        base.wrapping_add(offset)
    };
    let total = elem * 2;
    if is_load {
        let data = mem
            .read(address, total)
            .map_err(|source| CpuError::Memory {
                addr: address,
                source,
            })?;
        let mut first = [0u8; 16];
        let mut second = [0u8; 16];
        first[..elem].copy_from_slice(&data[..elem]);
        second[..elem].copy_from_slice(&data[elem..]);
        cpu.set_vreg(rt, half_words(&first));
        cpu.set_vreg(rt2, half_words(&second));
    } else {
        let a = vbytes(cpu, rt);
        let b = vbytes(cpu, rt2);
        let mut write = [0u8; 32];
        write[..elem].copy_from_slice(&a[..elem]);
        write[elem..total].copy_from_slice(&b[..elem]);
        mem.write(address, &write[..total])
            .map_err(|source| CpuError::Memory {
                addr: address,
                source,
            })?;
    }
    match mode {
        1 => cpu.set_gpr_or_sp(rn, base.wrapping_add(offset), true),
        3 => cpu.set_gpr_or_sp(rn, address, true),
        _ => {}
    }
    Ok(Some(Step::Continue))
}

fn simd_register(
    cpu: &mut CpuState,
    mem: &mut GuestMemory,
    insn: u32,
) -> Result<Option<Step>, CpuError> {
    let size_code = (insn >> 30) & 0x3;
    let mode = (insn >> 24) & 0x3;
    let opc = (insn >> 22) & 0x3;
    // Decode access width (in bytes) and direction from (size, opc).
    // Q forms use size == 00 with opc == 10 (store) / 11 (load).
    let (width, is_load, scale_shift) = match (size_code, opc) {
        (0, 0) => (1usize, false, 0u32),
        (0, 1) => (1, true, 0),
        (0, 2) => (16, false, 4),
        (0, 3) => (16, true, 4),
        (1, 0) => (2, false, 1),
        (1, 1) => (2, true, 1),
        (2, 0) => (4, false, 2),
        (2, 1) => (4, true, 2),
        (3, 0) => (8, false, 3),
        (3, 1) => (8, true, 3),
        _ => return Ok(None),
    };
    let rn = (insn >> 5) & 0x1f;
    let rt = (insn & 0x1f) as usize;
    let base = cpu.gpr_or_sp(rn, true);
    let bit21 = (insn >> 21) & 1 != 0;
    let (address, writeback) = match mode {
        0b01 => {
            let imm12 = ((insn >> 10) & 0xfff) as u64;
            (base.wrapping_add(imm12 << scale_shift), None)
        }
        0b00 => match (insn >> 10) & 0x3 {
            0b00 => {
                if bit21 {
                    return Ok(None);
                }
                let imm9 = sign_extend(((insn >> 12) & 0x1ff) as u64, 9);
                (base.wrapping_add(imm9), None)
            }
            0b01 => {
                if bit21 {
                    return Ok(None);
                }
                let imm9 = sign_extend(((insn >> 12) & 0x1ff) as u64, 9);
                (base, Some(base.wrapping_add(imm9)))
            }
            0b10 => {
                if !bit21 {
                    return Ok(None);
                }
                let rm = (insn >> 16) & 0x1f;
                let option = (insn >> 13) & 0x7;
                let shift_enable = (insn >> 12) & 1 != 0;
                let idx = cpu.gpr(rm);
                let extended = match option {
                    0b010 => idx & 0xffff_ffff,
                    0b011 => idx,
                    0b110 => sign_extend(idx, 32),
                    0b111 => idx,
                    _ => return Ok(None),
                };
                let shift = if shift_enable { scale_shift } else { 0 };
                (base.wrapping_add(extended << shift), None)
            }
            0b11 => {
                if bit21 {
                    return Ok(None);
                }
                let imm9 = sign_extend(((insn >> 12) & 0x1ff) as u64, 9);
                let updated = base.wrapping_add(imm9);
                (updated, Some(updated))
            }
            _ => return Ok(None),
        },
        _ => return Ok(None),
    };
    if is_load {
        let data = mem
            .read(address, width)
            .map_err(|source| CpuError::Memory {
                addr: address,
                source,
            })?;
        let mut out = [0u8; 16];
        out[..width].copy_from_slice(&data);
        cpu.set_vreg(rt, half_words(&out));
    } else {
        let v = cpu.vreg(rt);
        let mut src = [0u8; 16];
        src[..8].copy_from_slice(&v[0].to_le_bytes());
        src[8..].copy_from_slice(&v[1].to_le_bytes());
        mem.write(address, &src[..width])
            .map_err(|source| CpuError::Memory {
                addr: address,
                source,
            })?;
    }
    if let Some(new_base) = writeback {
        cpu.set_gpr_or_sp(rn, new_base, true);
    }
    Ok(Some(Step::Continue))
}

// ---------------------------------------------------------------------------
// FP/SIMD data processing
// ---------------------------------------------------------------------------

pub(crate) fn try_dp(cpu: &mut CpuState, insn: u32, _pc: u64) -> Result<Option<Step>, CpuError> {
    // Scalar floating-point instructions share the 0x0e/0x1e/0x5e/0x9e
    // prefixes; delegate to the dedicated FP unit first.
    if let Some(step) = crate::fp::try_exec(cpu, insn)? {
        return Ok(Some(step));
    }
    // Modified SIMD immediates: MOVI / MVNI / ORR / BIC / FMOV vector imm.
    if insn & 0x9ff8_0c00 == 0x0f00_0400 {
        return modified_immediate(cpu, insn);
    }
    // Advanced SIMD copy: DUP (general) and DUP (element).
    if insn & 0xbfe0_fc00 == 0x2e00_0400 {
        return ins_element_to_element(cpu, insn);
    }
    if insn & 0xdfe0_fc00 == 0x5e00_0400 {
        return dup_element_scalar(cpu, insn);
    }
    if insn & 0xbfe0_fc00 == 0x0e00_0c00 {
        return dup_general(cpu, insn);
    }
    if insn & 0xbfe0_fc00 == 0x0e00_0400 {
        return dup_element(cpu, insn);
    }
    // Advanced SIMD copy: INS (general to element) and UMOV/SMOV (element to
    // general). SMOV vs UMOV is selected by bits 15:10 (0x0b vs 0x0f).
    if insn & 0xbfe0_fc00 == 0x0e00_1c00 {
        return ins_general_to_lane(cpu, insn);
    }
    if insn & 0x9fe0_fc00 == 0x0e00_2c00 {
        return mov_lane_to_general(cpu, insn, true);
    }
    if insn & 0x9fe0_fc00 == 0x0e00_3c00 {
        return mov_lane_to_general(cpu, insn, false);
    }
    // Vector logical: AND/BIC/ORR/ORN/EOR/BSL/BIT/BIF.
    if insn & 0x9f20_fc00 == 0x0e20_1c00 {
        return vector_logical(cpu, insn);
    }
    // EXT.
    if insn & 0xbfe0_8400 == 0x2e00_0000 {
        return simd_ext(cpu, insn);
    }
    // FMOV between general and FP registers / FMOV scalar register move /
    // FMOV scalar immediate.
    if insn & 0x7f38_fc00 == 0x1e20_0000 {
        return fmov_general(cpu, insn);
    }
    // FMOV Vd.D[1], Xn  /  FMOV Xd, Vn.D[1]
    if insn & 0xffff_fc00 == 0x9eaf_0000 {
        let rn = (insn >> 5) & 0x1f;
        let rd = (insn & 0x1f) as usize;
        let mut v = cpu.vreg(rd);
        v[1] = cpu.gpr(rn);
        cpu.set_vreg(rd, v);
        return Ok(Some(Step::Continue));
    }
    if insn & 0xffff_fc00 == 0x9eae_0000 {
        let rn = (insn >> 5) & 0x1f;
        let rd = (insn & 0x1f) as usize;
        cpu.set_gpr(rd as u32, cpu.vreg(rn as usize)[1]);
        return Ok(Some(Step::Continue));
    }
    if insn & 0xff3f_fc00 == 0x1e20_4000 {
        return fmov_scalar_reg(cpu, insn);
    }
    if insn & 0xff20_1fe0 == 0x1e20_1000 {
        return fmov_scalar_imm(cpu, insn);
    }
    // Vector permute (UZP/ZIP/TRN): bits 20-16 are Rm, so the key must
    // ignore size, Rm and Q while keeping the fixed bit 21 clear.
    let permute_key = insn & 0xbf20_fc00;
    match permute_key {
        0x0e00_1800 | 0x0e00_5800 | 0x0e00_3800 | 0x0e00_7800 | 0x0e00_2800 | 0x0e00_6800 => {
            return simd_permute(cpu, insn, permute_key);
        }
        _ => {}
    }
    // Two-register miscellaneous (keys ignore Q, size, Rn, Rd).
    let misc_key = insn & 0xbf3f_fc00;
    match misc_key {
        0x0e20_5800 => return simd_cnt(cpu, insn),
        0x2e20_2800 | 0x2e20_6800 | 0x0e20_2800 | 0x0e20_6800 => {
            return simd_addlp(cpu, insn, misc_key);
        }
        0x0e31_b800 => return simd_addv(cpu, insn),
        0x1e31_b800 => return simd_addp_scalar(cpu, insn),
        0x0e22_bc00 => return simd_addp_vector(cpu, insn),
        0x0e21_2800 => return simd_xtn(cpu, insn),
        _ => {}
    }
    // Shift left long (USHLL/SSHLL) has its own fixed bit layout.
    if insn & 0x9f80_0000 == 0x0f00_0000 && (insn >> 10) & 0x3f == 0x29 {
        return simd_shift_long(cpu, insn);
    }
    // Advanced SIMD shift by immediate (SHL/SSHR/USHR/SRSHR/URSHR/SHRN/RSHRN).
    if insn & 0x8f00_0400 == 0x0f00_0400 && ((insn >> 19) & 0xf) != 0 {
        if let Some(step) = simd_shift_imm(cpu, insn)? {
            return Ok(Some(step));
        }
    }
    // Advanced SIMD table lookup: TBL/TBX Vd.16B/8B, {Vn...}, Vm.
    if insn & 0xbfe0_8c00 == 0x0e00_0000 {
        return simd_table_lookup(cpu, insn);
    }
    // Three-same arithmetic/logical-shift group.
    if insn & 0x9f20_0000 == 0x0e20_0000 {
        return three_same(cpu, insn);
    }
    Ok(None)
}

fn simd_table_lookup(cpu: &mut CpuState, insn: u32) -> Result<Option<Step>, CpuError> {
    let q = (insn >> 30) & 1 != 0;
    let rm = ((insn >> 16) & 0x1f) as usize;
    let len = (((insn >> 13) & 0x3) as usize) + 1;
    let is_tbx = (insn >> 12) & 1 != 0;
    let rn = ((insn >> 5) & 0x1f) as usize;
    let rd = (insn & 0x1f) as usize;
    let mut table = [0u8; 64];
    for reg in 0..len {
        let bytes = vbytes(cpu, (rn + reg) % 32);
        table[reg * 16..(reg + 1) * 16].copy_from_slice(&bytes);
    }
    let index = vbytes(cpu, rm);
    let old = vbytes(cpu, rd);
    let mut out = [0u8; 16];
    let lanes = if q { 16 } else { 8 };
    for i in 0..lanes {
        let idx = index[i] as usize;
        out[i] = if idx < len * 16 {
            table[idx]
        } else if is_tbx {
            old[i]
        } else {
            0
        };
    }
    set_vbytes(cpu, rd, &out, q);
    Ok(Some(Step::Continue))
}

fn modified_immediate(cpu: &mut CpuState, insn: u32) -> Result<Option<Step>, CpuError> {
    let q = (insn >> 30) & 1 != 0;
    let op = (insn >> 29) & 1 != 0;
    let abc = (insn >> 16) & 0x7;
    let cmode = (insn >> 12) & 0xf;
    let defgh = (insn >> 5) & 0x1f;
    let rd = (insn & 0x1f) as usize;
    let imm8 = ((abc << 5) | defgh) as u8;

    let mut out = [0u8; 16];
    match cmode {
        // MOVI/MVNI 32-bit and 16-bit, and ORR/BIC vector immediates.
        0..=11 => {
            let (elem_bits, shift, is_or) = if cmode < 8 {
                (32u32, ((cmode >> 1) & 0x3) * 8, cmode & 1 != 0)
            } else {
                (16u32, if cmode & 2 != 0 { 8 } else { 0 }, cmode & 1 != 0)
            };
            let elem_bytes = (elem_bits / 8) as usize;
            let value = ((imm8 as u64) << shift) & mask(elem_bits);
            if is_or {
                // ORR (op=0) / BIC (op=1) combine with the old Vd bits.
                let lanes = 16 / elem_bytes;
                let old = vbytes(cpu, rd);
                let mut base = [0u8; 16];
                for lane in 0..lanes {
                    write_elem(&mut base, lane, elem_bytes, value);
                }
                for i in 0..16 {
                    out[i] = if op {
                        old[i] & !base[i]
                    } else {
                        old[i] | base[i]
                    };
                }
            } else {
                let v = if op { !value & mask(elem_bits) } else { value };
                let lanes = 16 / elem_bytes;
                for lane in 0..lanes {
                    write_elem(&mut out, lane, elem_bytes, v);
                }
            }
        }
        14 => {
            if op {
                // MOVI 2D / D: each bit of imm8 expands to a 0x00/0xff byte.
                let mut word = 0u64;
                for bit in 0..8u32 {
                    if imm8 & (1 << bit) != 0 {
                        word |= 0xffu64 << (bit * 8);
                    }
                }
                let bytes = word.to_le_bytes();
                out[..8].copy_from_slice(&bytes);
                if q {
                    out[8..].copy_from_slice(&bytes);
                }
            } else {
                // MOVI 16B/8B: broadcast imm8 to every byte.
                out.fill(imm8);
            }
        }
        15 if op => {
            // FMOV vector immediate (double precision, 2D).
            if !q {
                return Ok(None);
            }
            let bits = expand_fp_imm(imm8, true);
            out[..8].copy_from_slice(&bits.to_le_bytes());
            out[8..].copy_from_slice(&bits.to_le_bytes());
        }
        15 => {
            // FMOV vector immediate (single precision, 4S/2S).
            let bits = expand_fp_imm(imm8, false) as u32;
            let mut single = [0u8; 16];
            for lane in 0..4 {
                single[lane * 4..lane * 4 + 4].copy_from_slice(&bits.to_le_bytes());
            }
            out = single;
        }
        _ => return Ok(None),
    }
    set_vbytes(cpu, rd, &out, q);
    Ok(Some(Step::Continue))
}

/// VFPExpandImm from the Arm ARM: expand an 8-bit FP immediate to IEEE-754.
pub(crate) fn expand_fp_imm(imm8: u8, is_double: bool) -> u64 {
    let sign = u64::from(imm8 >> 7);
    let b = u64::from((imm8 >> 6) & 1);
    let c = u64::from((imm8 >> 5) & 1);
    let d = u64::from((imm8 >> 4) & 1);
    let frac = u64::from(imm8 & 0xf);
    if is_double {
        // Exponent: NOT(b) : b*8 : c : d  (11 bits); fraction: frac : 48 zeros.
        let exp = ((b ^ 1) << 10) | (b * 0x3fc) | (c << 1) | d;
        (sign << 63) | (exp << 52) | (frac << 48)
    } else {
        // Exponent: NOT(b) : b*5 : c : d  (8 bits); fraction: frac : 19 zeros.
        let exp = ((b ^ 1) << 7) | (b * 0x7c) | (c << 1) | d;
        ((sign << 31) | (exp << 23) | (frac << 19)) as u32 as u64
    }
}

fn dup_general(cpu: &mut CpuState, insn: u32) -> Result<Option<Step>, CpuError> {
    let q = (insn >> 30) & 1 != 0;
    let imm5 = (insn >> 16) & 0x1f;
    let rn = (insn >> 5) & 0x1f;
    let rd = (insn & 0x1f) as usize;
    let elem_bytes = match imm5 {
        1 => 1usize,
        2 => 2,
        4 => 4,
        8 => 8,
        _ => return Ok(None),
    };
    let value = cpu.gpr(rn) & mask((elem_bytes * 8) as u32);
    let mut out = [0u8; 16];
    for lane in 0..(16 / elem_bytes) {
        write_elem(&mut out, lane, elem_bytes, value);
    }
    set_vbytes(cpu, rd, &out, q);
    Ok(Some(Step::Continue))
}

fn dup_element(cpu: &mut CpuState, insn: u32) -> Result<Option<Step>, CpuError> {
    let q = (insn >> 30) & 1 != 0;
    let imm5 = (insn >> 16) & 0x1f;
    let rn = ((insn >> 5) & 0x1f) as usize;
    let rd = (insn & 0x1f) as usize;
    if imm5 == 0 {
        return Ok(None);
    }
    let esize_log2 = imm5.trailing_zeros();
    if esize_log2 > 3 {
        return Ok(None);
    }
    let elem_bytes = 1usize << esize_log2;
    let index = (imm5 >> (esize_log2 + 1)) as usize;
    if index * elem_bytes >= 16 {
        return Ok(None);
    }
    let src = vbytes(cpu, rn);
    let value = read_elem(&src, index, elem_bytes);
    let mut out = [0u8; 16];
    for lane in 0..(16 / elem_bytes) {
        write_elem(&mut out, lane, elem_bytes, value);
    }
    set_vbytes(cpu, rd, &out, q);
    Ok(Some(Step::Continue))
}

/// `MOV Vd.<T>[index1], Vn.<T>[index2]` (INS element to element).
fn ins_element_to_element(cpu: &mut CpuState, insn: u32) -> Result<Option<Step>, CpuError> {
    let q = (insn >> 30) & 1 != 0;
    let Some((elem_bytes, dst_index)) = lane_fields(insn) else {
        return Ok(None);
    };
    // Every allocated INS (element) form is the 128-bit Q=1 encoding;
    // Q=0 B/H/S/D encodings are unallocated and must trap.
    if !q {
        return Ok(None);
    }
    let src_index = ((insn >> 11) & 0xf) as usize;
    if src_index * elem_bytes >= 16 {
        return Ok(None);
    }
    let rn = ((insn >> 5) & 0x1f) as usize;
    let rd = (insn & 0x1f) as usize;
    let src = vbytes(cpu, rn);
    let mut dst = vbytes(cpu, rd);
    let value = read_elem(&src, src_index, elem_bytes);
    write_elem(&mut dst, dst_index, elem_bytes, value);
    set_vbytes(cpu, rd, &dst, q);
    Ok(Some(Step::Continue))
}

/// `DUP Bd/Hd/Sd/Dd, Vn.<T>[index]` (scalar form).
fn dup_element_scalar(cpu: &mut CpuState, insn: u32) -> Result<Option<Step>, CpuError> {
    let Some((elem_bytes, index)) = lane_fields(insn) else {
        return Ok(None);
    };
    if index * elem_bytes >= 16 {
        return Ok(None);
    }
    let rn = ((insn >> 5) & 0x1f) as usize;
    let rd = (insn & 0x1f) as usize;
    let src = vbytes(cpu, rn);
    let value = read_elem(&src, index, elem_bytes);
    let mut out = [0u8; 16];
    write_elem(&mut out, 0, elem_bytes, value);
    cpu.set_vreg(rd, half_words(&out));
    Ok(Some(Step::Continue))
}

fn vector_logical(cpu: &mut CpuState, insn: u32) -> Result<Option<Step>, CpuError> {
    let q = (insn >> 30) & 1 != 0;
    let u = (insn >> 29) & 1 != 0;
    let opcode = (insn >> 22) & 0x3;
    let rm = ((insn >> 16) & 0x1f) as usize;
    let rd = (insn & 0x1f) as usize;
    let rn = ((insn >> 5) & 0x1f) as usize;
    let n = vbytes(cpu, rn);
    let m = vbytes(cpu, rm);
    let d = vbytes(cpu, rd);
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = match (u, opcode) {
            (false, 0) => n[i] & m[i],                   // AND
            (true, 0) => n[i] ^ m[i],                    // EOR
            (false, 1) => n[i] & !m[i],                  // BIC
            (true, 1) => (d[i] & n[i]) | (!d[i] & m[i]), // BSL
            (false, 2) => n[i] | m[i],                   // ORR
            (true, 2) => (n[i] & m[i]) | (d[i] & !m[i]), // BIT
            (false, 3) => n[i] | !m[i],                  // ORN
            (true, 3) => (n[i] & !m[i]) | (d[i] & m[i]), // BIF
            _ => 0,
        };
    }
    set_vbytes(cpu, rd, &out, q);
    Ok(Some(Step::Continue))
}

fn simd_ext(cpu: &mut CpuState, insn: u32) -> Result<Option<Step>, CpuError> {
    let q = (insn >> 30) & 1 != 0;
    let rm = ((insn >> 16) & 0x1f) as usize;
    let imm4 = ((insn >> 11) & 0xf) as usize;
    let rn = ((insn >> 5) & 0x1f) as usize;
    let rd = (insn & 0x1f) as usize;
    let n = vbytes(cpu, rn);
    let m = vbytes(cpu, rm);
    let width = if q { 16 } else { 8 };
    let mut combined = [0u8; 32];
    combined[..width].copy_from_slice(&n[..width]);
    combined[width..2 * width].copy_from_slice(&m[..width]);
    let mut out = [0u8; 16];
    for i in 0..width {
        out[i] = combined[(imm4 + i) % (2 * width)];
    }
    set_vbytes(cpu, rd, &out, q);
    Ok(Some(Step::Continue))
}

fn simd_cnt(cpu: &mut CpuState, insn: u32) -> Result<Option<Step>, CpuError> {
    let q = (insn >> 30) & 1 != 0;
    if (insn >> 22) & 0x3 != 0 {
        return Ok(None);
    }
    let rn = ((insn >> 5) & 0x1f) as usize;
    let rd = (insn & 0x1f) as usize;
    let src = vbytes(cpu, rn);
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = src[i].count_ones() as u8;
    }
    set_vbytes(cpu, rd, &out, q);
    Ok(Some(Step::Continue))
}

fn simd_addlp(cpu: &mut CpuState, insn: u32, key: u32) -> Result<Option<Step>, CpuError> {
    let q = (insn >> 30) & 1 != 0;
    let size_code = (insn >> 22) & 0x3;
    if size_code > 2 {
        return Ok(None);
    }
    let rn = ((insn >> 5) & 0x1f) as usize;
    let rd = (insn & 0x1f) as usize;
    let (is_unsigned, accumulate) = match key {
        0x2e20_2800 => (true, false),
        0x2e20_6800 => (true, true),
        0x0e20_2800 => (false, false),
        _ => (false, true),
    };
    let src_elem = 1usize << size_code;
    let dst_elem = src_elem * 2;
    let src_bits = elem_size(size_code);
    let active_bytes = if q { 16 } else { 8 };
    let src_count = active_bytes / src_elem;
    let dst_count = src_count / 2;
    let src = vbytes(cpu, rn);
    let old = if accumulate {
        vbytes(cpu, rd)
    } else {
        [0u8; 16]
    };
    let mut out = [0u8; 16];
    for j in 0..dst_count {
        let a = read_elem(&src, 2 * j, src_elem);
        let b = read_elem(&src, 2 * j + 1, src_elem);
        let sum = if is_unsigned {
            a + b
        } else {
            let sa = sign_extend(a, src_bits) as i64;
            let sb = sign_extend(b, src_bits) as i64;
            (sa + sb) as u64
        };
        let acc = if accumulate {
            read_elem(&old, j, dst_elem)
        } else {
            0
        };
        write_elem(&mut out, j, dst_elem, sum.wrapping_add(acc));
    }
    set_vbytes(cpu, rd, &out, q);
    Ok(Some(Step::Continue))
}

fn simd_addv(cpu: &mut CpuState, insn: u32) -> Result<Option<Step>, CpuError> {
    let q = (insn >> 30) & 1 != 0;
    let size_code = (insn >> 22) & 0x3;
    if size_code > 2 {
        return Ok(None);
    }
    let rn = ((insn >> 5) & 0x1f) as usize;
    let rd = (insn & 0x1f) as usize;
    let elem = 1usize << size_code;
    let active_bytes = if q { 16 } else { 8 };
    let lanes = active_bytes / elem;
    let src = vbytes(cpu, rn);
    let mut sum = 0u64;
    for i in 0..lanes {
        sum = sum.wrapping_add(read_elem(&src, i, elem));
    }
    let mut out = [0u8; 16];
    write_elem(&mut out, 0, elem, sum & mask(elem_size(size_code)));
    cpu.set_vreg(rd, half_words(&out));
    Ok(Some(Step::Continue))
}

fn simd_addp_scalar(cpu: &mut CpuState, insn: u32) -> Result<Option<Step>, CpuError> {
    // ADDP Dd, Vn.2D
    if (insn >> 30) & 1 == 0 || (insn >> 22) & 0x3 != 3 {
        return Ok(None);
    }
    let rn = ((insn >> 5) & 0x1f) as usize;
    let rd = (insn & 0x1f) as usize;
    let [lo, hi] = cpu.vreg(rn);
    cpu.set_vreg(rd, [lo.wrapping_add(hi), 0]);
    Ok(Some(Step::Continue))
}

fn simd_addp_vector(cpu: &mut CpuState, insn: u32) -> Result<Option<Step>, CpuError> {
    let q = (insn >> 30) & 1 != 0;
    let size_code = (insn >> 22) & 0x3;
    if size_code == 3 && !q {
        return Ok(None);
    }
    let rm = ((insn >> 16) & 0x1f) as usize;
    let rn = ((insn >> 5) & 0x1f) as usize;
    let rd = (insn & 0x1f) as usize;
    let elem = 1usize << size_code;
    let active_bytes = if q { 16 } else { 8 };
    let lanes = active_bytes / elem;
    let half = lanes / 2;
    let n = vbytes(cpu, rn);
    let m = vbytes(cpu, rm);
    let mut out = [0u8; 16];
    for i in 0..half {
        let a = read_elem(&n, 2 * i, elem).wrapping_add(read_elem(&n, 2 * i + 1, elem));
        write_elem(&mut out, i, elem, a);
        let b = read_elem(&m, 2 * i, elem).wrapping_add(read_elem(&m, 2 * i + 1, elem));
        write_elem(&mut out, half + i, elem, b);
    }
    set_vbytes(cpu, rd, &out, q);
    Ok(Some(Step::Continue))
}

fn simd_xtn(cpu: &mut CpuState, insn: u32) -> Result<Option<Step>, CpuError> {
    let q = (insn >> 30) & 1 != 0;
    let size_code = (insn >> 22) & 0x3;
    if size_code > 2 {
        return Ok(None);
    }
    let rn = ((insn >> 5) & 0x1f) as usize;
    let rd = (insn & 0x1f) as usize;
    let dst_elem = 1usize << size_code;
    let src_elem = dst_elem * 2;
    let count = 8 / dst_elem; // 8B, 4H or 2S
    let src = vbytes(cpu, rn);
    let mut narrowed = [0u8; 16];
    for i in 0..count {
        let v = read_elem(&src, i, src_elem) & mask((dst_elem * 8) as u32);
        write_elem(&mut narrowed, i, dst_elem, v);
    }
    let mut out = if q { vbytes(cpu, rd) } else { [0u8; 16] };
    if q {
        out[8..16].copy_from_slice(&narrowed[..8]);
    } else {
        out[..8].copy_from_slice(&narrowed[..8]);
    }
    set_vbytes(cpu, rd, &out, q);
    Ok(Some(Step::Continue))
}

fn simd_permute(cpu: &mut CpuState, insn: u32, key: u32) -> Result<Option<Step>, CpuError> {
    let q = (insn >> 30) & 1 != 0;
    let size_code = (insn >> 22) & 0x3;
    let rm = ((insn >> 16) & 0x1f) as usize;
    let rn = ((insn >> 5) & 0x1f) as usize;
    let rd = (insn & 0x1f) as usize;
    let elem = 1usize << size_code;
    let width = if q { 16 } else { 8 };
    if width % (elem * 2) != 0 {
        return Ok(None);
    }
    let lanes = width / elem;
    let half = lanes / 2;
    let n = vbytes(cpu, rn);
    let m = vbytes(cpu, rm);
    let mut out = [0u8; 16];
    match key {
        0x0e00_1800 => {
            // UZP1: even elements of Vn then even elements of Vm.
            for i in 0..half {
                write_elem(&mut out, i, elem, read_elem(&n, 2 * i, elem));
                write_elem(&mut out, half + i, elem, read_elem(&m, 2 * i, elem));
            }
        }
        0x0e00_5800 => {
            // UZP2: odd elements of Vn then odd elements of Vm.
            for i in 0..half {
                write_elem(&mut out, i, elem, read_elem(&n, 2 * i + 1, elem));
                write_elem(&mut out, half + i, elem, read_elem(&m, 2 * i + 1, elem));
            }
        }
        0x0e00_3800 => {
            // ZIP1: interleave the low halves of Vn and Vm.
            for i in 0..half {
                write_elem(&mut out, 2 * i, elem, read_elem(&n, i, elem));
                write_elem(&mut out, 2 * i + 1, elem, read_elem(&m, i, elem));
            }
        }
        0x0e00_7800 => {
            // ZIP2: interleave the high halves of Vn and Vm.
            for i in 0..half {
                write_elem(&mut out, 2 * i, elem, read_elem(&n, half + i, elem));
                write_elem(&mut out, 2 * i + 1, elem, read_elem(&m, half + i, elem));
            }
        }
        0x0e00_2800 => {
            // TRN1: interleave even-indexed elements: n[0], m[0], n[2], m[2], ...
            for i in 0..half {
                write_elem(&mut out, 2 * i, elem, read_elem(&n, 2 * i, elem));
                write_elem(&mut out, 2 * i + 1, elem, read_elem(&m, 2 * i, elem));
            }
        }
        _ => {
            // TRN2: interleave odd-indexed elements.
            for i in 0..half {
                write_elem(&mut out, 2 * i, elem, read_elem(&n, 2 * i + 1, elem));
                write_elem(&mut out, 2 * i + 1, elem, read_elem(&m, 2 * i + 1, elem));
            }
        }
    }
    set_vbytes(cpu, rd, &out, q);
    Ok(Some(Step::Continue))
}

fn simd_shift_long(cpu: &mut CpuState, insn: u32) -> Result<Option<Step>, CpuError> {
    let q = (insn >> 30) & 1 != 0;
    let is_unsigned = (insn >> 29) & 1 != 0;
    let immh = (insn >> 19) & 0xf;
    let immb = (insn >> 16) & 0x7;
    let rn = ((insn >> 5) & 0x1f) as usize;
    let rd = (insn & 0x1f) as usize;
    if immh == 0 {
        return Ok(None);
    }
    let k = 31 - immh.leading_zeros(); // 0..=3, esize = 8<<k bits
    if k > 2 {
        return Ok(None);
    }
    let src_bits = 8u32 << k;
    let src_bytes = (src_bits / 8) as usize;
    let dst_bytes = src_bytes * 2;
    let imm7 = (immh << 3) | immb;
    if imm7 < src_bits || imm7 >= 2 * src_bits {
        return Ok(None);
    }
    let shift = imm7 - src_bits;
    let src = vbytes(cpu, rn);
    let src_offset = if q { 8 } else { 0 };
    let count = 8 / src_bytes;
    let mut out = [0u8; 16];
    for i in 0..count {
        let src_index = (src_offset + i * src_bytes) / src_bytes;
        let raw = read_elem(&src, src_index, src_bytes);
        let ext = if is_unsigned {
            raw
        } else {
            sign_extend(raw, src_bits)
        };
        write_elem(&mut out, i, dst_bytes, ext.wrapping_shl(shift));
    }
    cpu.set_vreg(rd, half_words(&out));
    Ok(Some(Step::Continue))
}

fn simd_shift_imm(cpu: &mut CpuState, insn: u32) -> Result<Option<Step>, CpuError> {
    let q = (insn >> 30) & 1 != 0;
    let u = (insn >> 29) & 1 != 0;
    let scalar = (insn >> 28) & 1 != 0;
    let immh = (insn >> 19) & 0xf;
    let immb = (insn >> 16) & 0x7;
    if immh == 0 {
        return Ok(None);
    }
    let k = 31 - immh.leading_zeros();
    let esize_bits = 8u32 << k;
    let esize_bytes = (esize_bits / 8) as usize;
    let imm7 = (immh << 3) | immb;
    let opcode = (insn >> 11) & 0x1f;
    let rn = ((insn >> 5) & 0x1f) as usize;
    let rd = (insn & 0x1f) as usize;
    if scalar {
        if esize_bits != 64 || !q {
            return Ok(None);
        }
    } else {
        let datasize = if q { 128u32 } else { 64u32 };
        if esize_bits > datasize {
            return Ok(None);
        }
    }
    let src = vbytes(cpu, rn);
    let elem_mask = mask(esize_bits);

    // Narrowing shifts write 64 bits of the destination (upper or lower half).
    if opcode == 0x10 || opcode == 0x11 {
        // U=1 encodes SQSHRUN/SQRSHRUN (saturating narrow), which are not
        // implemented; trap instead of silently executing SHRN/RSHRN.
        if u || scalar || esize_bits > 32 {
            return Ok(None);
        }
        if imm7 < esize_bits || imm7 >= 2 * esize_bits {
            return Ok(None);
        }
        let shift = 2 * esize_bits - imm7;
        let rounding = opcode == 0x11;
        let count = (64 / esize_bits) as usize;
        let src_elem_bytes = esize_bytes * 2;
        let mut out = if q { vbytes(cpu, rd) } else { [0u8; 16] };
        let dest_base = if q { count } else { 0 };
        for i in 0..count {
            let raw = read_elem(&src, i, src_elem_bytes) as u128;
            let shifted = if rounding {
                (raw + (1u128 << (shift - 1))) >> shift
            } else {
                raw >> shift
            };
            write_elem(
                &mut out,
                dest_base + i,
                esize_bytes,
                (shifted as u64) & elem_mask,
            );
        }
        cpu.set_vreg(rd, half_words(&out));
        return Ok(Some(Step::Continue));
    }

    // Remaining forms are lane-wise shifts (or a single 64-bit scalar).
    if imm7 < esize_bits || imm7 >= 2 * esize_bits {
        return Ok(None);
    }
    // U=1 with opcode 0x0a is SLI (insert into low bits), not SHL.
    if opcode == 0x0a && u {
        return Ok(None);
    }
    let (left_shift, round, shift) = match opcode {
        0x0a => (true, false, imm7 - esize_bits),
        0x00 => (false, false, 2 * esize_bits - imm7),
        0x04 => (false, true, 2 * esize_bits - imm7),
        _ => return Ok(None),
    };
    if left_shift && shift >= esize_bits {
        return Ok(None);
    }
    let lanes = if scalar {
        1
    } else {
        (if q { 128 } else { 64 }) / esize_bits
    } as usize;
    let mut out = [0u8; 16];
    for lane in 0..lanes {
        let value = read_elem(&src, lane, esize_bytes);
        let result = if left_shift {
            value.wrapping_shl(shift) & elem_mask
        } else if round {
            if u {
                let r = (u128::from(value) + (1u128 << (shift - 1))) >> shift;
                (r as u64) & elem_mask
            } else {
                let sv = i128::from(sign_extend(value, esize_bits) as i64) + (1i128 << (shift - 1));
                ((sv >> shift) as u64) & elem_mask
            }
        } else if u {
            if shift >= esize_bits {
                0
            } else {
                value >> shift
            }
        } else if shift >= esize_bits {
            if (sign_extend(value, esize_bits) as i64) < 0 {
                elem_mask
            } else {
                0
            }
        } else {
            ((sign_extend(value, esize_bits) as i64) >> shift) as u64 & elem_mask
        };
        write_elem(&mut out, lane, esize_bytes, result);
    }
    cpu.set_vreg(rd, half_words(&out));
    Ok(Some(Step::Continue))
}

fn three_same(cpu: &mut CpuState, insn: u32) -> Result<Option<Step>, CpuError> {
    let q = (insn >> 30) & 1 != 0;
    let u = (insn >> 29) & 1 != 0;
    let size_code = (insn >> 22) & 0x3;
    let rm = ((insn >> 16) & 0x1f) as usize;
    let opcode = (insn >> 10) & 0x3f;
    let rn = ((insn >> 5) & 0x1f) as usize;
    let rd = (insn & 0x1f) as usize;
    let n = vbytes(cpu, rn);
    let m = vbytes(cpu, rm);
    let width = if q { 16 } else { 8 };
    let mut out = [0u8; 16];

    match (u, opcode) {
        (false, 0x21) | (true, 0x21) => {
            // ADD (U=0) / SUB (U=1)
            let elem = 1usize << size_code;
            let lanes = width / elem;
            let em = elem_mask(size_code);
            for i in 0..lanes {
                let a = read_elem(&n, i, elem);
                let b = read_elem(&m, i, elem);
                let r = if u {
                    a.wrapping_sub(b)
                } else {
                    a.wrapping_add(b)
                } & em;
                write_elem(&mut out, i, elem, r);
            }
            set_vbytes(cpu, rd, &out, q);
            Ok(Some(Step::Continue))
        }
        (_, 0x00) | (_, 0x08) => {
            // SADDL/UADDL (opcode 0x00) and SSUBL/USUBL (opcode 0x08):
            // widening add/sub of the low (Q=0) or high (Q=1) source halves.
            if size_code > 2 {
                return Ok(None);
            }
            let subtract = opcode == 0x08;
            let src_elem = 1usize << size_code;
            let dst_elem = src_elem * 2;
            let count = 8 / src_elem;
            let offset = if q { 8 } else { 0 };
            let src_bits = elem_size(size_code);
            for i in 0..count {
                let a_raw = read_elem(&n, (offset + i * src_elem) / src_elem, src_elem);
                let b_raw = read_elem(&m, (offset + i * src_elem) / src_elem, src_elem);
                let value = if u {
                    if subtract {
                        a_raw.wrapping_sub(b_raw)
                    } else {
                        a_raw.wrapping_add(b_raw)
                    }
                } else {
                    let a = (sign_extend(a_raw, src_bits) as i64) as i128;
                    let b = (sign_extend(b_raw, src_bits) as i64) as i128;
                    let r = if subtract { a - b } else { a + b };
                    r as u64
                };
                write_elem(&mut out, i, dst_elem, value);
            }
            cpu.set_vreg(rd, half_words(&out));
            Ok(Some(Step::Continue))
        }
        (_, 0x04) | (_, 0x0c) => {
            // SADDW/UADDW (opcode 0x04) and SSUBW/USUBW (opcode 0x0c):
            // add/sub the low (Q=0) or high (Q=1) narrow Vm half to the wide Vn.
            if size_code > 2 {
                return Ok(None);
            }
            let subtract = opcode == 0x0c;
            let src_elem = 1usize << size_code;
            let dst_elem = src_elem * 2;
            let count = 8 / src_elem;
            let offset = if q { 8 } else { 0 };
            let src_bits = elem_size(size_code);
            for i in 0..count {
                let a_raw = read_elem(&n, i, dst_elem);
                let b_raw = read_elem(&m, (offset + i * src_elem) / src_elem, src_elem);
                let value = if u {
                    if subtract {
                        a_raw.wrapping_sub(b_raw)
                    } else {
                        a_raw.wrapping_add(b_raw)
                    }
                } else {
                    let a = (sign_extend(a_raw, dst_elem as u32 * 8) as i64) as i128;
                    let b = (sign_extend(b_raw, src_bits) as i64) as i128;
                    let r = if subtract { a - b } else { a + b };
                    r as u64
                };
                write_elem(&mut out, i, dst_elem, value);
            }
            cpu.set_vreg(rd, half_words(&out));
            Ok(Some(Step::Continue))
        }
        (false, 0x30) | (true, 0x30) | (false, 0x20) | (true, 0x20) => {
            // SMULL/UMULL (opcode 0x30) and SMLAL/UMLAL (opcode 0x20),
            // optionally taking the high source half (Q=1). Destination is
            // always the full 128-bit widening result.
            if size_code > 2 {
                return Ok(None);
            }
            let accumulate = opcode == 0x20;
            let src_elem = 1usize << size_code;
            let dst_elem = src_elem * 2;
            let count = 8 / src_elem;
            let offset = if q { 8 } else { 0 };
            let src_bits = elem_size(size_code);
            let old = if accumulate {
                vbytes(cpu, rd)
            } else {
                [0u8; 16]
            };
            for i in 0..count {
                let a = read_elem(&n, (offset + i * src_elem) / src_elem, src_elem);
                let b = read_elem(&m, (offset + i * src_elem) / src_elem, src_elem);
                let prod = if u {
                    a.wrapping_mul(b)
                } else {
                    let sa = sign_extend(a, src_bits) as i64;
                    let sb = sign_extend(b, src_bits) as i64;
                    sa.wrapping_mul(sb) as u64
                };
                let value = if accumulate {
                    read_elem(&old, i, dst_elem).wrapping_add(prod)
                } else {
                    prod
                };
                write_elem(&mut out, i, dst_elem, value);
            }
            cpu.set_vreg(rd, half_words(&out));
            Ok(Some(Step::Continue))
        }
        (_, 0x11) => {
            // SSHL (U=0) / USHL (U=1): shift each lane by the signed low byte
            // of the corresponding element of Vm.
            let elem = 1usize << size_code;
            let bits = elem_size(size_code);
            let lanes = width / elem;
            for i in 0..lanes {
                let value = read_elem(&n, i, elem);
                let shift = (read_elem(&m, i, elem) & 0xff) as u8 as i8 as i32;
                let result = if shift >= 0 {
                    if shift as u32 >= bits {
                        0
                    } else {
                        (value << shift) & mask(bits)
                    }
                } else {
                    let rshift = shift.unsigned_abs();
                    if rshift >= bits {
                        if u {
                            0
                        } else if (value >> (bits - 1)) & 1 != 0 {
                            mask(bits)
                        } else {
                            0
                        }
                    } else if u {
                        value >> rshift
                    } else {
                        ((sign_extend(value, bits) as i64) >> rshift) as u64 & mask(bits)
                    }
                };
                write_elem(&mut out, i, elem, result);
            }
            set_vbytes(cpu, rd, &out, q);
            Ok(Some(Step::Continue))
        }
        (_, 0x0d) | (_, 0x0f) | (_, 0x23) => {
            // Comparisons into all-ones / zero lanes.
            let elem = 1usize << size_code;
            let bits = elem_size(size_code);
            let lanes = width / elem;
            let em = mask(bits);
            for i in 0..lanes {
                let a = read_elem(&n, i, elem);
                let b = read_elem(&m, i, elem);
                let cond = match (opcode, u) {
                    (0x0d, true) => a > b, // CMHI
                    (0x0d, false) => (sign_extend(a, bits) as i64) > (sign_extend(b, bits) as i64), // CMGT
                    (0x0f, true) => a >= b, // CMHS
                    (0x0f, false) => (sign_extend(a, bits) as i64) >= (sign_extend(b, bits) as i64), // CMGE
                    (0x23, true) => a == b,        // CMEQ
                    (0x23, false) => (a & b) != 0, // CMTST
                    _ => false,
                };
                write_elem(&mut out, i, elem, if cond { em } else { 0 });
            }
            set_vbytes(cpu, rd, &out, q);
            Ok(Some(Step::Continue))
        }
        _ => Ok(None),
    }
}

fn fmov_general(cpu: &mut CpuState, insn: u32) -> Result<Option<Step>, CpuError> {
    let sf = (insn >> 31) & 1 != 0;
    let fp_type = (insn >> 22) & 0x3;
    let opcode = (insn >> 16) & 0x7;
    let rn = (insn >> 5) & 0x1f;
    let rd = (insn & 0x1f) as usize;
    let width = match (fp_type, sf) {
        (0, false) => 4usize,
        (1, true) => 8usize,
        _ => return Ok(None),
    };
    match opcode {
        7 => {
            // FMOV Vd, Xn / Vd, Wn
            let value = cpu.gpr(rn);
            let mut out = [0u8; 16];
            out[..width].copy_from_slice(&value.to_le_bytes()[..width]);
            cpu.set_vreg(rd, half_words(&out));
        }
        6 => {
            // FMOV Xd/Wd, Vn: bits[4:0] name the general destination, bits[9:5]
            // name the SIMD source (opposite roles from FMOV Vd, Xn).
            let src = vbytes(cpu, rn as usize);
            cpu.set_gpr(rd as u32, read_le(&src[..width]));
        }
        _ => return Ok(None),
    }
    Ok(Some(Step::Continue))
}

fn fmov_scalar_reg(cpu: &mut CpuState, insn: u32) -> Result<Option<Step>, CpuError> {
    let fp_type = (insn >> 22) & 0x3;
    let width = match fp_type {
        0 => 4usize,
        1 => 8usize,
        _ => return Ok(None),
    };
    let rn = ((insn >> 5) & 0x1f) as usize;
    let rd = (insn & 0x1f) as usize;
    let src = vbytes(cpu, rn);
    let mut out = [0u8; 16];
    out[..width].copy_from_slice(&src[..width]);
    cpu.set_vreg(rd, half_words(&out));
    Ok(Some(Step::Continue))
}

fn fmov_scalar_imm(cpu: &mut CpuState, insn: u32) -> Result<Option<Step>, CpuError> {
    let fp_type = (insn >> 22) & 0x3;
    let imm8 = ((insn >> 13) & 0xff) as u8;
    let rd = (insn & 0x1f) as usize;
    let mut out = [0u8; 16];
    match fp_type {
        0 => {
            let bits = expand_fp_imm(imm8, false) as u32;
            out[..4].copy_from_slice(&bits.to_le_bytes());
        }
        1 => {
            let bits = expand_fp_imm(imm8, true);
            out[..8].copy_from_slice(&bits.to_le_bytes());
        }
        _ => return Ok(None),
    }
    cpu.set_vreg(rd, half_words(&out));
    Ok(Some(Step::Continue))
}

fn lane_fields(insn: u32) -> Option<(usize, usize)> {
    let imm5 = (insn >> 16) & 0x1f;
    if imm5 == 0 {
        return None;
    }
    let esize_log2 = imm5.trailing_zeros();
    if esize_log2 > 3 {
        return None;
    }
    let elem_bytes = 1usize << esize_log2;
    let index = (imm5 >> (esize_log2 + 1)) as usize;
    if index * elem_bytes >= 16 {
        return None;
    }
    Some((elem_bytes, index))
}

/// `MOV Vd.<T>[index], Xn/Wn` — insert a general register into one vector lane.
fn ins_general_to_lane(cpu: &mut CpuState, insn: u32) -> Result<Option<Step>, CpuError> {
    let q = (insn >> 30) & 1 != 0;
    let Some((elem_bytes, index)) = lane_fields(insn) else {
        return Ok(None);
    };
    // INS (general) MOV Vd.<T>[i], Wn/Xn is allocated only with Q=1.
    if !q {
        return Ok(None);
    }
    let rn = (insn >> 5) & 0x1f;
    let rd = (insn & 0x1f) as usize;
    let value = cpu.gpr(rn) & mask((elem_bytes * 8) as u32);
    let mut v = vbytes(cpu, rd);
    write_elem(&mut v, index, elem_bytes, value);
    cpu.set_vreg(rd, half_words(&v));
    Ok(Some(Step::Continue))
}

/// `UMOV Xd/Wd, Vn.<T>[index]` and `SMOV` lane moves.
///
/// The two encodings differ in bits 15:10 (`0x0f` UMOV, `0x0b` SMOV); bit 30
/// selects the 64-bit destination register (X vs W).
fn mov_lane_to_general(
    cpu: &mut CpuState,
    insn: u32,
    is_signed: bool,
) -> Result<Option<Step>, CpuError> {
    let q = (insn >> 30) & 1 != 0;
    let Some((elem_bytes, index)) = lane_fields(insn) else {
        return Ok(None);
    };
    if is_signed {
        // SMOV sources are B/H/S, and the W-destination form excludes S.
        if elem_bytes == 8 || (!q && elem_bytes == 4) {
            return Ok(None);
        }
    } else if (q && elem_bytes != 8) || (!q && elem_bytes == 8) {
        // UMOV Wd supports B/H/S; UMOV Xd supports D only.
        return Ok(None);
    }
    let rn = ((insn >> 5) & 0x1f) as usize;
    let rd = (insn & 0x1f) & 0x1f;
    let bits = (elem_bytes * 8) as u32;
    let raw = read_elem(&vbytes(cpu, rn), index, elem_bytes);
    let value = if is_signed {
        let extended = sign_extend(raw, bits);
        if q { extended } else { extended & 0xffff_ffff }
    } else {
        raw
    };
    cpu.set_gpr(rd, value);
    Ok(Some(Step::Continue))
}
