//! Architectural state and arithmetic helpers for the AArch64 interpreter.

use serde::{Deserialize, Serialize};

/// Bits occupied by `N`, `Z`, `C`, and `V` in the architectural `NZCV` register.
pub(crate) const NZCV_MASK: u32 = 0xF000_0000;
pub(crate) const FLAG_N: u32 = 1 << 31;
pub(crate) const FLAG_Z: u32 = 1 << 30;
pub(crate) const FLAG_C: u32 = 1 << 29;
pub(crate) const FLAG_V: u32 = 1 << 28;

/// Pending local-monitor reservation for load/store-exclusive sequences.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExclusiveReservation {
    pub(crate) addr: u64,
    pub(crate) size: u64,
    pub(crate) generation: u64,
}

/// AArch64 architectural state.
///
/// The state is plain data so it can be cloned for `fork()` and serialized in
/// snapshots. `x[31]` is not stored: register 31 is read as zero and writes to
/// it are discarded (SP is a separate register, as on AArch64).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuState {
    pub(crate) x: [u64; 31],
    pub(crate) sp: u64,
    pub(crate) pc: u64,
    pub(crate) nzcv: u32,
    pub(crate) tpidr_el0: u64,
    pub(crate) fpcr: u32,
    pub(crate) fpsr: u32,
    /// 32 128-bit FP/SIMD vector registers, stored as two 64-bit halves
    /// (`v[i][0]` is bits 63:0, `v[i][1]` is bits 127:64).
    pub(crate) v: [[u64; 2]; 32],
    /// Local exclusive monitor; excluded from snapshots (restore clears it).
    #[serde(skip)]
    pub(crate) exclusive: Option<ExclusiveReservation>,
}

impl CpuState {
    /// Create a CPU with all general registers zeroed and `pc`/`sp` set.
    #[must_use]
    pub fn new(pc: u64, sp: u64) -> Self {
        Self {
            x: [0; 31],
            sp,
            pc,
            nzcv: 0,
            tpidr_el0: 0,
            fpcr: 0,
            fpsr: 0,
            v: [[0; 2]; 32],
            exclusive: None,
        }
    }

    /// Clear the architectural local exclusive monitor (`CLREX` semantics).
    pub fn clear_exclusive(&mut self) {
        self.exclusive = None;
    }

    pub(crate) fn exclusive_reservation(&self) -> Option<ExclusiveReservation> {
        self.exclusive
    }

    pub(crate) fn set_exclusive_reservation(&mut self, addr: u64, size: u64, generation: u64) {
        self.exclusive = Some(ExclusiveReservation {
            addr,
            size,
            generation,
        });
    }

    /// Thread-local storage pointer (`TPIDR_EL0`).
    #[must_use]
    pub fn tls(&self) -> u64 {
        self.tpidr_el0
    }

    /// Overwrite the thread-local storage pointer (`TPIDR_EL0`).
    pub fn set_tls(&mut self, value: u64) {
        self.tpidr_el0 = value;
    }

    /// Program counter of the next instruction to execute.
    #[must_use]
    pub fn pc(&self) -> u64 {
        self.pc
    }

    /// Overwrite the program counter.
    pub fn set_pc(&mut self, pc: u64) {
        self.pc = pc;
    }

    /// Stack pointer (`SP`).
    #[must_use]
    pub fn sp(&self) -> u64 {
        self.sp
    }

    /// Overwrite the stack pointer.
    pub fn set_sp(&mut self, sp: u64) {
        self.sp = sp;
    }

    /// Read `X[idx]` (0..=30). Index 31 reads as zero.
    #[must_use]
    pub fn reg(&self, idx: usize) -> u64 {
        self.x.get(idx).copied().unwrap_or(0)
    }

    /// Write `X[idx]` (0..=30). Index 31 is ignored (XZR).
    pub fn set_reg(&mut self, idx: usize, value: u64) {
        if let Some(slot) = self.x.get_mut(idx) {
            *slot = value;
        }
    }

    /// Syscall number register (`X8`).
    #[must_use]
    pub fn syscall_number(&self) -> u64 {
        self.reg(8)
    }

    /// Six syscall argument registers (`X0`..`X5`).
    #[must_use]
    pub fn syscall_args(&self) -> [u64; 6] {
        [
            self.reg(0),
            self.reg(1),
            self.reg(2),
            self.reg(3),
            self.reg(4),
            self.reg(5),
        ]
    }

    /// Write a Linux syscall return value into `X0`.
    pub fn set_syscall_return(&mut self, value: i64) {
        self.set_reg(0, value as u64);
    }

    /// Advance `PC` by four bytes after a serviced `svc`.
    pub fn advance_pc_after_syscall(&mut self) {
        self.pc = self.pc.wrapping_add(4);
    }

    /// Raw `NZCV` flags (only the top four bits are meaningful).
    #[must_use]
    pub fn nzcv(&self) -> u32 {
        self.nzcv & NZCV_MASK
    }

    /// Replace `NZCV` flags; bits outside `N/Z/C/V` are discarded.
    pub fn set_nzcv(&mut self, value: u32) {
        self.nzcv = value & NZCV_MASK;
    }

    /// Floating-point control register (`FPCR`).
    #[must_use]
    pub fn fpcr(&self) -> u32 {
        self.fpcr
    }

    /// Replace `FPCR` (used by `rt_sigreturn` state restoration).
    pub fn set_fpcr(&mut self, value: u32) {
        self.fpcr = value;
    }

    /// Floating-point status register (`FPSR`).
    #[must_use]
    pub fn fpsr(&self) -> u32 {
        self.fpsr
    }

    /// Replace `FPSR` (used by `rt_sigreturn` state restoration).
    pub fn set_fpsr(&mut self, value: u32) {
        self.fpsr = value;
    }

    pub(crate) fn flag(&self, bit: u32) -> bool {
        self.nzcv & bit != 0
    }

    pub(crate) fn set_flag(&mut self, bit: u32, value: bool) {
        if value {
            self.nzcv |= bit;
        } else {
            self.nzcv &= !bit;
        }
        self.nzcv &= NZCV_MASK;
    }

    pub(crate) fn set_nz(&mut self, result: u64, is_64: bool) {
        let sign = if is_64 { 1u64 << 63 } else { 1u64 << 31 };
        let zero_mask = if is_64 { u64::MAX } else { 0xffff_ffff };
        self.set_flag(FLAG_N, result & sign != 0);
        self.set_flag(FLAG_Z, result & zero_mask == 0);
        self.set_flag(FLAG_C, false);
        self.set_flag(FLAG_V, false);
    }

    pub(crate) fn set_flags(&mut self, n: bool, z: bool, c: bool, v: bool) {
        self.nzcv = (if n { FLAG_N } else { 0 })
            | (if z { FLAG_Z } else { 0 })
            | (if c { FLAG_C } else { 0 })
            | (if v { FLAG_V } else { 0 });
    }

    /// Evaluate an AArch64 condition code against the current flags.
    pub(crate) fn condition(&self, cond: u8) -> bool {
        let n = self.flag(FLAG_N);
        let z = self.flag(FLAG_Z);
        let c = self.flag(FLAG_C);
        let v = self.flag(FLAG_V);
        match cond & 0xf {
            0x0 => z,
            0x1 => !z,
            0x2 => c,
            0x3 => !c,
            0x4 => n,
            0x5 => !n,
            0x6 => v,
            0x7 => !v,
            0x8 => c && !z,
            0x9 => !c || z,
            0xa => n == v,
            0xb => n != v,
            0xc => !z && n == v,
            0xd => z || n != v,
            // 0xE (AL) and 0xF (NV in B.cond) both evaluate true for our
            // implemented consumers (B.cond, CSEL, CCMP/CCMN).
            _ => true,
        }
    }

    /// Read a register where index 31 means zero.
    pub(crate) fn gpr(&self, idx: u32) -> u64 {
        if idx == 31 { 0 } else { self.reg(idx as usize) }
    }

    /// Write a register where index 31 is discarded.
    pub(crate) fn set_gpr(&mut self, idx: u32, value: u64) {
        if idx != 31 {
            self.set_reg(idx as usize, value);
        }
    }

    /// Read a register where index 31 means `SP` if `allow_sp` is true, else zero.
    pub(crate) fn gpr_or_sp(&self, idx: u32, allow_sp: bool) -> u64 {
        if idx == 31 {
            if allow_sp { self.sp } else { 0 }
        } else {
            self.reg(idx as usize)
        }
    }

    /// Write a register where index 31 writes `SP` if `allow_sp` is true, else
    /// is discarded.
    pub(crate) fn set_gpr_or_sp(&mut self, idx: u32, value: u64, allow_sp: bool) {
        if idx == 31 {
            if allow_sp {
                self.sp = value;
            }
        } else {
            self.set_reg(idx as usize, value);
        }
    }

    /// Read a 128-bit vector register as two little-endian 64-bit halves.
    #[must_use]
    pub fn vreg(&self, idx: usize) -> [u64; 2] {
        self.v.get(idx).copied().unwrap_or([0, 0])
    }

    /// Write a 128-bit vector register. Index 31 is a real register (V31),
    /// unlike the general-purpose XZR encoding.
    pub fn set_vreg(&mut self, idx: usize, value: [u64; 2]) {
        if let Some(slot) = self.v.get_mut(idx) {
            *slot = value;
        }
    }
}

/// Sign-extend the low `bits` bits of `value`.
pub(crate) fn sign_extend(value: u64, bits: u32) -> u64 {
    if bits == 0 || bits >= 64 {
        return value;
    }
    let shift = 64 - bits;
    ((value << shift) as i64 >> shift) as u64
}

pub(crate) fn mask(width: u32) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

/// Perform `a + b + carry_in` at `width` bits (32 or 64).
/// Returns `(masked result, carry_out, signed overflow)`.
pub(crate) fn add_with_carry(a: u64, b: u64, carry_in: bool, is_64: bool) -> (u64, bool, bool) {
    let (width, m) = if is_64 {
        (64u32, u64::MAX)
    } else {
        (32u32, 0xffff_ffffu64)
    };
    let a = a & m;
    let b = b & m;
    let cin = u64::from(carry_in);
    let sum = (a as u128) + (b as u128) + (cin as u128);
    let result = (sum as u64) & m;
    let carry = sum > m as u128;
    let sign = 1u64 << (width - 1);
    let overflow = ((!(a ^ b) & (a ^ result)) & sign) != 0;
    (result, carry, overflow)
}

/// Shift `value` by `amount` using AArch64 shift type `00`=LSL, `01`=LSR,
/// `10`=ASR, `11`=ROR, masked to 32 or 64 bits.
pub(crate) fn shift_value(value: u64, shift_type: u32, amount: u32, is_64: bool) -> u64 {
    let width = if is_64 { 64 } else { 32 };
    let m = mask(width);
    let v = value & m;
    let amount = amount % width;
    match shift_type & 3 {
        0 => (v << amount) & m,
        1 => v >> amount,
        2 => {
            if is_64 {
                ((v as i64) >> amount) as u64
            } else {
                ((v as u32 as i32) >> amount) as u32 as u64
            }
        }
        _ => {
            if amount == 0 {
                v
            } else if is_64 {
                v.rotate_right(amount)
            } else {
                let v32 = v as u32;
                v32.rotate_right(amount) as u64
            }
        }
    }
}

/// Extend register `value` according to the AArch64 `option` field used by
/// add/sub extended-register and load/store register-offset addressing.
pub(crate) fn extend_register(value: u64, option: u32, is_64: bool) -> Option<u64> {
    let extended = match option & 7 {
        0 => value & 0xff,
        1 => value & 0xffff,
        2 => value & 0xffff_ffff,
        3 => value,
        4 => sign_extend(value, 8),
        5 => sign_extend(value, 16),
        6 => sign_extend(value, 32),
        _ => value,
    };
    if option > 7 {
        return None;
    }
    Some(if is_64 {
        extended
    } else {
        extended & 0xffff_ffff
    })
}
