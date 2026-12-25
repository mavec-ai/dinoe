//! AArch64 CPU state and interpreter for Dinoe.
//!
//! The interpreter is a pure function of architectural state and guest memory:
//! it never touches host I/O, threads, or clocks. That is what makes `fork()`
//! and snapshots exact: cloning or serializing [`CpuState`] captures everything
//! the CPU needs to resume.
//!
//! M1 implements the general-purpose integer subset plus the practical
//! AArch64 userland surface used by static and dynamic musl binaries:
//! LSE/CAS/exclusive atomics and barriers, scalar IEEE-754 floating point and
//! conversions, an Advanced SIMD (NEON) integer subset, TLS (`TPIDR_EL0`),
//! `svc`, and the system registers Linux startup code touches (`NZCV`, `FPCR`,
//! `FPSR`, `DCZID_EL0`, `CTR_EL0`, `CLIDR_EL0`). SVE/SME, pointer
//! authentication semantics, privilege instructions and unallocated encodings
//! still trap as illegal instructions rather than being mis-executed.

#![forbid(unsafe_code)]

mod atomics;
mod branch;
mod dp_imm;
mod dp_reg;
mod fp;
mod load_store;
mod simd;
mod state;

use dinoe_mem::{GuestMemory, MemError};
use thiserror::Error;

pub use state::CpuState;

/// Result of executing one guest instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The instruction retired; continue with the next instruction.
    Continue,
    /// The guest executed `svc`. `PC` still points at the `svc` instruction so
    /// the kernel can advance it only after servicing (or retry it on a
    /// blocking syscall).
    Syscall,
}

/// Errors raised while executing guest code.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CpuError {
    /// Instruction fetch failed (unmapped page, missing execute permission).
    #[error("instruction fetch at 0x{pc:x} failed: {source}")]
    Fetch {
        /// Address of the instruction being fetched.
        pc: u64,
        /// Underlying memory error.
        #[source]
        source: MemError,
    },
    /// `PC` is not four-byte aligned.
    #[error("unaligned program counter 0x{0:x}")]
    UnalignedPc(u64),
    /// The instruction word is not allocated in the implemented subset.
    #[error("illegal instruction 0x{insn:08x} at 0x{pc:x}")]
    IllegalInstruction {
        /// Address of the offending instruction.
        pc: u64,
        /// Raw little-endian instruction word.
        insn: u32,
    },
    /// The guest executed `BRK`.
    #[error("breakpoint at 0x{0:x}")]
    Breakpoint(u64),
    /// A data access from a load or store failed.
    #[error("memory access at 0x{addr:x} failed: {source}")]
    Memory {
        /// Start address of the access.
        addr: u64,
        /// Underlying memory error.
        #[source]
        source: MemError,
    },
}

impl CpuState {
    /// Execute exactly one instruction.
    ///
    /// On `Ok(Step::Continue)` the instruction retired and `PC` points at the
    /// next instruction (or branch target). On `Ok(Step::Syscall)` the `svc`
    /// has not been advanced past.
    pub fn step(&mut self, mem: &mut GuestMemory) -> Result<Step, CpuError> {
        let pc = self.pc;
        if !pc.is_multiple_of(4) {
            return Err(CpuError::UnalignedPc(pc));
        }
        let insn = mem
            .fetch_u32(pc)
            .map_err(|source| CpuError::Fetch { pc, source })?;
        self.pc = pc.wrapping_add(4);

        let outcome = if insn & 0x1c00_0000 == 0x1000_0000 {
            dp_imm::try_exec(self, mem, insn, pc)?
        } else if insn & 0x1c00_0000 == 0x1400_0000 {
            branch::try_exec(self, mem, insn, pc)?
        } else if insn & 0x0e00_0000 == 0x0800_0000 {
            load_store::try_exec(self, mem, insn, pc)?
        } else if insn & 0x0e00_0000 == 0x0c00_0000 {
            simd::try_mem(self, mem, insn, pc)?
        } else if insn & 0x0e00_0000 == 0x0a00_0000 {
            dp_reg::try_exec(self, mem, insn, pc)?
        } else if insn & 0x0e00_0000 == 0x0e00_0000 {
            simd::try_dp(self, insn, pc)?
        } else {
            None
        };
        if matches!(outcome, Some(Step::Syscall)) {
            // A syscall is an exception boundary; clear the local monitor so a
            // kernel write or context switch cannot be bypassed by a stale
            // reservation.
            self.clear_exclusive();
        }
        outcome.ok_or(CpuError::IllegalInstruction { pc, insn })
    }
}
