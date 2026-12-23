//! Loads and stores: literal, register, and pair forms.

use dinoe_mem::GuestMemory;

use crate::state::{CpuState, sign_extend};
use crate::{CpuError, Step};

#[derive(Clone, Copy)]
enum Access {
    Store,
    LoadZeroExtend,
    LoadSignExtendTo32,
    LoadSignExtendTo64,
    Prefetch,
}

#[derive(Clone, Copy)]
enum Size {
    Byte,
    Half,
    Word,
    Double,
}

impl Size {
    fn bytes(self) -> usize {
        match self {
            Size::Byte => 1,
            Size::Half => 2,
            Size::Word => 4,
            Size::Double => 8,
        }
    }
    fn shift(self) -> u32 {
        match self {
            Size::Byte => 0,
            Size::Half => 1,
            Size::Word => 2,
            Size::Double => 3,
        }
    }
}

pub(crate) fn try_exec(
    cpu: &mut CpuState,
    mem: &mut GuestMemory,
    insn: u32,
    pc: u64,
) -> Result<Option<Step>, CpuError> {
    match (insn >> 27) & 0x7 {
        0b001 => {
            // Exclusives (bit 23 == 0) and LDAR/STLR/CAS (bit 23 == 1)
            // share the same top-level group.
            let result = crate::atomics::try_exclusive(cpu, mem, insn)?;
            if result.is_some() {
                return Ok(result);
            }
            crate::atomics::try_acquire_release_or_cas(cpu, mem, insn)
        }
        0b011 => exec_literal(cpu, mem, insn, pc),
        0b101 => exec_pair(cpu, mem, insn, pc),
        0b111 => exec_register(cpu, mem, insn, pc),
        _ => Ok(None),
    }
}

fn exec_literal(
    cpu: &mut CpuState,
    mem: &mut GuestMemory,
    insn: u32,
    pc: u64,
) -> Result<Option<Step>, CpuError> {
    if (insn >> 26) & 1 != 0 || (insn >> 24) & 0x3 != 0 {
        return Ok(None);
    }
    let opc = (insn >> 30) & 0x3;
    let rt = insn & 0x1f;
    let offset = sign_extend(((insn >> 5) & 0x7ffff) as u64, 19) << 2;
    let address = pc.wrapping_add(offset);
    match opc {
        0 => {
            let bytes = read_mem(mem, address, 4)?;
            cpu.set_gpr(
                rt,
                u64::from(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])),
            );
        }
        1 => {
            let bytes = read_mem(mem, address, 8)?;
            cpu.set_gpr(rt, read_chunk(&bytes));
        }
        2 => {
            let bytes = read_mem(mem, address, 4)?;
            let v = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            cpu.set_gpr(rt, (v as i32 as i64) as u64);
        }
        _ => {}
    }
    Ok(Some(Step::Continue))
}

fn exec_pair(
    cpu: &mut CpuState,
    mem: &mut GuestMemory,
    insn: u32,
    pc: u64,
) -> Result<Option<Step>, CpuError> {
    let illegal = || CpuError::IllegalInstruction { pc, insn };
    if (insn >> 26) & 1 != 0 {
        return Ok(None);
    }
    let opc = (insn >> 30) & 0x3;
    let mode = (insn >> 23) & 0x7;
    let is_load = (insn >> 22) & 1 != 0;
    let imm7 = sign_extend(((insn >> 15) & 0x7f) as u64, 7) as i64;
    let rt2 = (insn >> 10) & 0x1f;
    let rn = (insn >> 5) & 0x1f;
    let rt = insn & 0x1f;
    if mode > 3 {
        return Err(illegal());
    }
    let (element_size, signed_load) = match opc {
        0 => (4u64, false),
        2 => (8u64, false),
        1 if is_load => (4u64, true), // LDPSW
        _ => return Err(illegal()),
    };
    let offset = imm7.wrapping_mul(element_size as i64) as u64;
    let base = cpu.gpr_or_sp(rn, true);
    // Post-index accesses at the unmodified base, then adds the offset.
    let address = if mode == 1 {
        base
    } else {
        base.wrapping_add(offset)
    };
    let total = (element_size * 2) as usize;
    if is_load {
        let bytes = read_mem(mem, address, total)?;
        let low = read_chunk(&bytes[..element_size as usize]);
        let high = read_chunk(&bytes[element_size as usize..]);
        let (low, high) = match (element_size, signed_load) {
            (4, true) => (
                (low as u32 as i32 as i64) as u64,
                (high as u32 as i32 as i64) as u64,
            ),
            _ => (low, high),
        };
        cpu.set_gpr(rt, low);
        cpu.set_gpr(rt2, high);
    } else {
        let low = cpu.gpr(rt);
        let high = cpu.gpr(rt2);
        let mut bytes = Vec::with_capacity(total);
        bytes.extend_from_slice(&low.to_le_bytes()[..element_size as usize]);
        bytes.extend_from_slice(&high.to_le_bytes()[..element_size as usize]);
        write_mem(mem, address, &bytes)?;
    }
    match mode {
        1 => {
            // post-index
            cpu.set_gpr_or_sp(rn, base.wrapping_add(offset), true);
        }
        3 => {
            // pre-index
            cpu.set_gpr_or_sp(rn, address, true);
        }
        _ => {}
    }
    Ok(Some(Step::Continue))
}

fn exec_register(
    cpu: &mut CpuState,
    mem: &mut GuestMemory,
    insn: u32,
    pc: u64,
) -> Result<Option<Step>, CpuError> {
    let illegal = || CpuError::IllegalInstruction { pc, insn };
    if (insn >> 26) & 1 != 0 {
        return Ok(None);
    }
    let size = match (insn >> 30) & 0x3 {
        0 => Size::Byte,
        1 => Size::Half,
        2 => Size::Word,
        _ => Size::Double,
    };
    let opc = (insn >> 22) & 0x3;
    let mode = (insn >> 24) & 0x3;
    let access = match (size, opc) {
        (_, 0) => Access::Store,
        (_, 1) => Access::LoadZeroExtend,
        (Size::Byte | Size::Half | Size::Word, 2) => Access::LoadSignExtendTo64,
        (Size::Byte | Size::Half, 3) => Access::LoadSignExtendTo32,
        (Size::Double, 2) => Access::Prefetch,
        _ => return Err(illegal()),
    };

    let rn = (insn >> 5) & 0x1f;
    let rt = insn & 0x1f;
    let base = cpu.gpr_or_sp(rn, true);
    // Bit 21 separates the register-offset form (1) from the unscaled /
    // pre-index / post-index forms (0). With bits[11:10] == 00 and bit 21 == 1
    // the encoding is an atomic memory operation (LDADD/SWP/CAS/...), which M0
    // does not implement: it must trap, never fall through as a plain LDUR/STUR.
    let bit21 = (insn >> 21) & 1 != 0;
    let (address, writeback) = match mode {
        0b01 => {
            // Unsigned immediate offset.
            let imm12 = ((insn >> 10) & 0xfff) as u64;
            let offset = imm12 << size.shift();
            (base.wrapping_add(offset), None)
        }
        0b00 => match (insn >> 10) & 0x3 {
            0b00 => {
                // With bit 21 set and bits[11:10] == 00 this is an LSE atomic
                // memory operation (LDADD/SWP/CAS/LDCLR/...), not LDUR/STUR.
                if bit21 {
                    let width = size.bytes();
                    return crate::atomics::try_atomic_rmw(cpu, mem, insn, width);
                }
                // Unscaled immediate (LDUR/STUR).
                let imm9 = sign_extend(((insn >> 12) & 0x1ff) as u64, 9);
                (base.wrapping_add(imm9), None)
            }
            0b01 => {
                // Post-index.
                if bit21 {
                    return Ok(None);
                }
                let imm9 = sign_extend(((insn >> 12) & 0x1ff) as u64, 9);
                (base, Some(base.wrapping_add(imm9)))
            }
            0b10 => {
                // Register offset.
                if !bit21 {
                    return Ok(None);
                }
                let rm = (insn >> 16) & 0x1f;
                let option = (insn >> 13) & 0x7;
                let shift_enable = (insn >> 12) & 1 != 0;
                let index = cpu.gpr(rm);
                let extended = match option {
                    0b010 => index & 0xffff_ffff,
                    0b011 => index,
                    0b110 => sign_extend(index, 32),
                    0b111 => index,
                    _ => return Err(illegal()),
                };
                let shift = if shift_enable { size.shift() } else { 0 };
                (base.wrapping_add(extended << shift), None)
            }
            0b11 => {
                // Pre-index.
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

    if let Access::Prefetch = access {
        return Ok(Some(Step::Continue));
    }

    let width = size.bytes();
    match access {
        Access::Store => {
            let value = cpu.gpr(rt);
            let bytes = value.to_le_bytes();
            write_mem(mem, address, &bytes[..width])?;
        }
        Access::LoadZeroExtend => {
            let bytes = read_mem(mem, address, width)?;
            cpu.set_gpr(rt, read_chunk(&bytes));
        }
        Access::LoadSignExtendTo32 | Access::LoadSignExtendTo64 => {
            let bytes = read_mem(mem, address, width)?;
            let raw = read_chunk(&bytes);
            let extended = if width == 8 {
                raw
            } else {
                sign_extend(raw, (width * 8) as u32)
            };
            let value = if matches!(access, Access::LoadSignExtendTo32) {
                extended & 0xffff_ffff
            } else {
                extended
            };
            cpu.set_gpr(rt, value);
        }
        Access::Prefetch => {}
    }
    if let Some(new_base) = writeback {
        cpu.set_gpr_or_sp(rn, new_base, true);
    }
    Ok(Some(Step::Continue))
}

fn read_chunk(bytes: &[u8]) -> u64 {
    let mut buf = [0u8; 8];
    buf[..bytes.len()].copy_from_slice(bytes);
    u64::from_le_bytes(buf)
}

fn read_mem(mem: &GuestMemory, address: u64, len: usize) -> Result<Vec<u8>, CpuError> {
    mem.read(address, len).map_err(|source| CpuError::Memory {
        addr: address,
        source,
    })
}

fn write_mem(mem: &mut GuestMemory, address: u64, data: &[u8]) -> Result<(), CpuError> {
    mem.write(address, data).map_err(|source| CpuError::Memory {
        addr: address,
        source,
    })
}
