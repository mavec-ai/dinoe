//! AArch64 atomics for Dinoe's interpreter.
//!
//! Load-acquire/store-release, compare-and-swap, LSE RMW and pair exclusives
//! have sequentially consistent semantics (orderings are no-ops). Load/store
//! exclusive pairs use a per-`CpuState` local monitor backed by `GuestMemory`'s
//! mutation generation: ordinary guest writes, kernel/syscall boundaries, CLREX,
//! scheduler switches and fork/clone clearing invalidate the reservation, and a
//! stale STXR/STLXR/STXP writes status 1 without modifying memory. Unimplemented
//! CASP encodings trap instead of executing as an unconditional store.

use dinoe_mem::GuestMemory;

use crate::state::{CpuState, mask};
use crate::{CpuError, Step};

/// Load/store exclusive group (`bits[29:24] == 001000`, bit 23 == 0).
pub(crate) fn try_exclusive(
    cpu: &mut CpuState,
    mem: &mut GuestMemory,
    insn: u32,
) -> Result<Option<Step>, CpuError> {
    if (insn >> 24) & 0x3f != 0b001000 || (insn >> 23) & 1 != 0 {
        return Ok(None);
    }
    let size_code = (insn >> 30) & 0x3;
    let is_load = (insn >> 22) & 1 != 0;
    let is_pair = (insn >> 21) & 1 != 0;
    let rs = (insn >> 16) & 0x1f;
    let rt2 = (insn >> 10) & 0x1f;
    let rn = (insn >> 5) & 0x1f;
    let rt = insn & 0x1f;
    let base = cpu.gpr(rn);

    if is_pair {
        // Pair-exclusive encodings use size == 0b10 (W registers, 4-byte
        // elements) and 0b11 (X registers, 8-byte elements). Size 0b00/0b01
        // in this shape are CASP encodings, which are not implemented and
        // must trap instead of running as an unconditional store.
        let elem = match size_code {
            0b10 => 4usize,
            0b11 => 8usize,
            _ => return Ok(None),
        };
        let total = elem * 2;
        if is_load {
            let first = read_scalar(mem, base, elem)?;
            // Preserve pair-exclusive fault addressing at the base address
            // even when the second element faults.
            let second =
                read_scalar(mem, base.wrapping_add(elem as u64), elem).map_err(
                    |err| match err {
                        CpuError::Memory { source, .. } => CpuError::Memory { addr: base, source },
                        other => other,
                    },
                )?;
            cpu.set_gpr(rt, first);
            cpu.set_gpr(rt2, second);
            cpu.set_exclusive_reservation(base, total as u64, mem.write_generation());
        } else {
            let expected = cpu.exclusive_reservation().is_some_and(|reservation| {
                reservation.addr == base
                    && reservation.size == total as u64
                    && reservation.generation == mem.write_generation()
            });
            cpu.clear_exclusive();
            if expected {
                let mut bytes = [0u8; 16];
                let first = cpu.gpr(rt).to_le_bytes();
                let second = cpu.gpr(rt2).to_le_bytes();
                bytes[..elem].copy_from_slice(&first[..elem]);
                bytes[elem..total].copy_from_slice(&second[..elem]);
                write_mem(mem, base, &bytes[..total])?;
                cpu.set_gpr(rs, 0);
            } else {
                cpu.set_gpr(rs, 1);
            }
        }
        return Ok(Some(Step::Continue));
    }

    if rt2 != 31 {
        return Ok(None);
    }
    let width = size_bytes(size_code);
    if is_load {
        let value = read_scalar(mem, base, width)?;
        cpu.set_gpr(rt, value);
        cpu.set_exclusive_reservation(base, width as u64, mem.write_generation());
    } else {
        let expected = cpu.exclusive_reservation().is_some_and(|reservation| {
            reservation.addr == base
                && reservation.size == width as u64
                && reservation.generation == mem.write_generation()
        });
        cpu.clear_exclusive();
        if expected {
            write_scalar(mem, base, width, cpu.gpr(rt))?;
            cpu.set_gpr(rs, 0);
        } else {
            cpu.set_gpr(rs, 1);
        }
    }
    Ok(Some(Step::Continue))
}

/// Load-acquire / store-release (LDAR/STLR and byte/halfword forms) and
/// compare-and-swap (CAS/CASA/CASAL/CASL). These share the `001000` group
/// with exclusives but set bit 23.
pub(crate) fn try_acquire_release_or_cas(
    cpu: &mut CpuState,
    mem: &mut GuestMemory,
    insn: u32,
) -> Result<Option<Step>, CpuError> {
    if (insn >> 24) & 0x3f != 0b001000 || (insn >> 23) & 1 == 0 {
        return Ok(None);
    }
    let size_code = (insn >> 30) & 0x3;
    let width = size_bytes(size_code);
    let rn = (insn >> 5) & 0x1f;
    let rt = insn & 0x1f;
    let base = cpu.gpr(rn);

    // CAS family: bit 21 == 1, Rt2 field bits[14:10] == 11111. Bit 15 and bit
    // 22 are acquire/release ordering variants and are no-ops here.
    if (insn >> 21) & 1 == 1 && (insn >> 10) & 0x1f == 0x1f {
        let rs = (insn >> 16) & 0x1f;
        let old = read_scalar(mem, base, width)?;
        let m = mask((width * 8) as u32);
        let expected = cpu.gpr(rs) & m;
        let new_value = cpu.gpr(rt);
        if old == expected {
            write_scalar(mem, base, width, new_value)?;
        }
        cpu.set_gpr(rs, old);
        return Ok(Some(Step::Continue));
    }

    // LDAR / STLR: bit 21 == 0, bits[15:10] == 111111, Rs == 31.
    if (insn >> 21) & 1 == 0 && (insn >> 10) & 0x3f == 0x3f && (insn >> 16) & 0x1f == 0x1f {
        let is_load = (insn >> 22) & 1 != 0;
        if is_load {
            let value = read_scalar(mem, base, width)?;
            cpu.set_gpr(rt, value);
        } else {
            write_scalar(mem, base, width, cpu.gpr(rt))?;
        }
        return Ok(Some(Step::Continue));
    }

    Ok(None)
}

/// LSE atomic memory operations (LDADD/LDCLR/LDEOR/LDSET/LDSMAX/LDSMIN/
/// LDUMAX/LDUMIN/SWP and their A/L/AL/ST aliases). Called from the register
/// load/store decoder for `bits[11:10] == 00` with bit 21 set.
pub(crate) fn try_atomic_rmw(
    cpu: &mut CpuState,
    mem: &mut GuestMemory,
    insn: u32,
    width: usize,
) -> Result<Option<Step>, CpuError> {
    // Only the atomic group (bits[29:24] == 111000) has this encoding shape.
    if (insn >> 24) & 0x3f != 0b111000 || (insn >> 21) & 1 == 0 || (insn >> 10) & 0x3 != 0 {
        return Ok(None);
    }
    let opc = (insn >> 12) & 0xf;
    // Validate the opcode before touching guest memory so unallocated
    // encodings trap without causing memory faults or side effects.
    if opc > 8 {
        return Ok(None);
    }
    let rs = (insn >> 16) & 0x1f;
    let rt = insn & 0x1f;
    let rn = (insn >> 5) & 0x1f;
    let addr = cpu.gpr(rn);
    let bits = (width * 8) as u32;
    let m = mask(bits);
    let old = read_scalar(mem, addr, width)?;
    let operand = cpu.gpr(rs) & m;
    let new_value = match opc {
        0 => old.wrapping_add(operand),      // LDADD
        1 => old & !operand,                 // LDCLR
        2 => old ^ operand,                  // LDEOR
        3 => old | operand,                  // LDSET
        4 => signed_max(old, operand, bits), // LDSMAX
        5 => signed_min(old, operand, bits), // LDSMIN
        6 => old.max(operand),               // LDUMAX
        7 => old.min(operand),               // LDUMIN
        8 => operand,                        // SWP
        _ => return Ok(None),
    } & m;
    write_scalar(mem, addr, width, new_value)?;
    if rt != 31 {
        cpu.set_gpr(rt, old);
    }
    Ok(Some(Step::Continue))
}

fn signed_max(a: u64, b: u64, bits: u32) -> u64 {
    let sa = sign_extend_width(a, bits);
    let sb = sign_extend_width(b, bits);
    if sa >= sb { a } else { b }
}

fn signed_min(a: u64, b: u64, bits: u32) -> u64 {
    let sa = sign_extend_width(a, bits);
    let sb = sign_extend_width(b, bits);
    if sa <= sb { a } else { b }
}

fn sign_extend_width(value: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((value << shift) as i64) >> shift
}

fn size_bytes(size_code: u32) -> usize {
    match size_code {
        0b00 => 1,
        0b01 => 2,
        0b10 => 4,
        _ => 8,
    }
}

fn read_scalar(mem: &GuestMemory, addr: u64, width: usize) -> Result<u64, CpuError> {
    let result = match width {
        1 => mem.read_u8(addr).map(u64::from),
        2 => mem.read_u16(addr).map(u64::from),
        4 => mem.read_u32(addr).map(u64::from),
        8 => mem.read_u64(addr),
        _ => unreachable!("validated atomic width is 1, 2, 4 or 8"),
    };
    result.map_err(|source| CpuError::Memory { addr, source })
}

fn write_scalar(
    mem: &mut GuestMemory,
    addr: u64,
    width: usize,
    value: u64,
) -> Result<(), CpuError> {
    let result = match width {
        1 => mem.write_u8(addr, value as u8),
        2 => mem.write_u16(addr, value as u16),
        4 => mem.write_u32(addr, value as u32),
        8 => mem.write_u64(addr, value),
        _ => unreachable!("validated atomic width is 1, 2, 4 or 8"),
    };
    result.map_err(|source| CpuError::Memory { addr, source })
}

fn write_mem(mem: &mut GuestMemory, addr: u64, data: &[u8]) -> Result<(), CpuError> {
    mem.write(addr, data)
        .map_err(|source| CpuError::Memory { addr, source })
}
