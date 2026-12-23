use dinoe_abi::PAGE_SIZE;
use dinoe_abi::errno::Errno;
use dinoe_abi::fcntl::{O_CLOEXEC, O_NONBLOCK};
use dinoe_abi::sysno::Sysno;
use dinoe_cpu::CpuState;
use dinoe_kernel::process::{BlockReason, ExitStatus, ProcessStatus, SignalDelivery};
use dinoe_kernel::vfs::{MemFs, NodeMeta};
use dinoe_kernel::{FdEntry, Kernel, Limits, SyscallOutcome};
use dinoe_mem::{GuestMemory, Prot};

const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x2_0000;
const SCRATCH: u64 = DATA + 0x1000;
const HEAP: u64 = 0x4_0000;

struct H {
    k: Kernel,
    cpu: CpuState,
    mem: GuestMemory,
    next: usize,
}

fn setup_limits(limits: Limits) -> H {
    let mut fs = MemFs::new();
    fs.add_file("/etc/motd", b"welcome\n").unwrap();
    let mut exec_meta = NodeMeta::file_default();
    exec_meta.mode = 0o755;
    fs.add_file_with_meta("/bin/x", b"not-an-elf", exec_meta)
        .unwrap();
    let mut mem = GuestMemory::new();
    mem.map(DATA, 4 * PAGE_SIZE, Prot::READ_WRITE).unwrap();
    H {
        k: Kernel::new(fs, b"".to_vec(), HEAP, limits, 7),
        cpu: CpuState::new(CODE, DATA + 0x3000),
        mem,
        next: 0,
    }
}

fn setup() -> H {
    setup_limits(Limits::default())
}

fn neg(e: Errno) -> i64 {
    e.return_value()
}

impl H {
    fn call(&mut self, pid: u64, nr: Sysno, args: [u64; 6]) -> SyscallOutcome {
        self.cpu.set_pc(CODE);
        self.cpu.set_reg(8, nr.as_u64());
        for (i, arg) in args.iter().enumerate() {
            self.cpu.set_reg(i, *arg);
        }
        let pages = self.mem.page_count();
        self.k
            .service_syscall(pid, &mut self.cpu, &mut self.mem, pages)
    }
    fn ret(&self) -> i64 {
        self.cpu.reg(0) as i64
    }
    fn cstr(&mut self, s: &str) -> u64 {
        let addr = SCRATCH + 0x100 + (self.next % 16) as u64 * 0x100;
        self.next += 1;
        self.mem.write(addr, s.as_bytes()).unwrap();
        self.mem.write(addr + s.len() as u64, &[0]).unwrap();
        addr
    }
    fn put_bytes(&mut self, addr: u64, data: &[u8]) {
        self.mem.write(addr, data).unwrap();
    }
}

fn expect_fork(outcome: SyscallOutcome, child_tid: u64) {
    let SyscallOutcome::Clone(clone) = outcome else {
        panic!("expected clone outcome, got {outcome:?}");
    };
    assert_eq!(clone.child_tid, child_tid);
    assert_eq!(clone.tgid, child_tid);
    assert!(!clone.shared_vm);
    assert!(clone.child_stack.is_none());
    assert!(clone.child_tls.is_none());
    assert!(clone.child_set_tid.is_none());
}

#[test]
fn clone_fork_state_limits_and_inheritance() {
    let mut h = setup();
    let child = h.call(1, Sysno::Clone, [17, 0, 0, 0, 0, 0]);
    expect_fork(child, 2);
    assert_eq!(h.ret(), 2);
    assert_eq!(h.cpu.pc(), CODE + 4);
    let child_proc = h.k.process(2).unwrap();
    assert_eq!(child_proc.ppid, 1);
    assert_eq!(child_proc.pgid, 1);
    assert_eq!(child_proc.status, ProcessStatus::Running);
    assert_eq!(child_proc.fds.len(), 3);
    assert_eq!(h.k.process_count(), 2);

    // Exact duplicate second child gets pid 3.
    let outcome = h.call(1, Sysno::Clone, [0, 0, 0, 0, 0, 0]);
    expect_fork(outcome, 3);
    assert_eq!(h.k.process(3).unwrap().exit_signal, 0);

    // Thread/vfork flags are explicitly unsupported.
    let outcome = h.call(1, Sysno::Clone, [0x100 | 17, 0, 0, 0, 0, 0]);
    assert_eq!(outcome, SyscallOutcome::Completed);
    assert_eq!(h.ret(), neg(Errno::NoSys));
    // A 16-byte-aligned custom child stack is accepted for a new process.
    let outcome = h.call(1, Sysno::Clone, [17, DATA + 0x2000, 0, 0, 0, 0]);
    let SyscallOutcome::Clone(clone) = outcome else {
        panic!("expected clone outcome");
    };
    assert_eq!(clone.child_tid, 4);
    assert_eq!(clone.child_stack, Some(DATA + 0x2000));
    assert!(!clone.shared_vm);
    // Misaligned stack is EINVAL on AArch64.
    assert_eq!(
        h.call(1, Sysno::Clone, [17, DATA + 0x2008, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::Inval));
    assert_eq!(h.k.unsupported_syscalls(), vec![220]);

    // Process limit is enforced (zombies still count until reaped).
    let mut tiny = setup_limits(Limits {
        max_processes: 1,
        ..Limits::default()
    });
    let outcome = tiny.call(1, Sysno::Clone, [17, 0, 0, 0, 0, 0]);
    assert_eq!(outcome, SyscallOutcome::Completed);
    assert_eq!(tiny.ret(), neg(Errno::Again));
    assert_eq!(tiny.k.process_count(), 1);

    // Global page budget: total_pages + parent pages must fit.
    let mut lowmem = setup_limits(Limits {
        max_guest_pages: 7,
        ..Limits::default()
    });
    let outcome = lowmem.call(1, Sysno::Clone, [17, 0, 0, 0, 0, 0]);
    assert_eq!(outcome, SyscallOutcome::Completed);
    assert_eq!(lowmem.ret(), neg(Errno::NoMem));
    assert_eq!(lowmem.k.process_count(), 1);
}

#[test]
fn wait4_blocks_wakes_reaps_and_encodes_status() {
    let mut h = setup();
    assert_eq!(
        h.call(1, Sysno::Wait4, [(-1i64) as u64, SCRATCH, 1, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::Child));

    let outcome = h.call(1, Sysno::Clone, [17, 0, 0, 0, 0, 0]);
    expect_fork(outcome, 2);

    // WNOHANG with only a live child returns 0 and does not block.
    assert_eq!(
        h.call(1, Sysno::Wait4, [2, SCRATCH, 1, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 0);

    // Blocking wait sets Blocked, leaves PC at svc and x0 untouched.
    let args = [2, SCRATCH, 0, 0, 0, 0];
    assert_eq!(h.call(1, Sysno::Wait4, args), SyscallOutcome::Blocked);
    assert_eq!(h.cpu.pc(), CODE);
    assert_eq!(h.cpu.reg(0), 2);
    assert_eq!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::Wait4 {
            target: 2,
            options: 0
        })
    );
    // A still-blocked thread is not ready to retry.
    assert!(!h.k.take_syscall_retry(1));
    assert!(h.k.thread(1).unwrap().retry_syscall);

    // Child exits 7. Because the child was active when it exited, it is the
    // kernel's active zombie until the parent switches in for wait4.
    let outcome = h.call(2, Sysno::Exit, [7, 0, 0, 0, 0, 0]);
    assert_eq!(outcome, SyscallOutcome::Exited);
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().blocked.is_none());
    assert!(h.k.take_syscall_retry(1));
    assert_eq!(
        h.k.process(2).unwrap().status,
        ProcessStatus::Zombie {
            status: ExitStatus::Exited(7)
        }
    );

    assert_eq!(
        h.call(1, Sysno::Wait4, [2, SCRATCH, 0, SCRATCH + 0x40, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 2);
    assert_eq!(
        i32::from_le_bytes(h.mem.read(SCRATCH, 4).unwrap().try_into().unwrap()),
        7 << 8
    );
    assert!(
        h.mem
            .read(SCRATCH + 0x40, 144)
            .unwrap()
            .iter()
            .all(|&b| b == 0)
    );
    assert!(h.k.process(2).is_none());
    assert_eq!(
        h.call(1, Sysno::Wait4, [(-1i64) as u64, SCRATCH, 1, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::Child));

    // Signaled child status is its signal number in the low bits.
    let outcome = h.call(1, Sysno::Clone, [17, 0, 0, 0, 0, 0]);
    expect_fork(outcome, 3);
    assert!(h.k.terminate_process(3, 15));
    assert_eq!(
        h.call(1, Sysno::Wait4, [3, SCRATCH, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 3);
    assert_eq!(
        i32::from_le_bytes(h.mem.read(SCRATCH, 4).unwrap().try_into().unwrap()),
        15
    );
}

#[test]
fn pipes_block_eof_epipe_nonblocking_and_refcounts() {
    let mut h = setup();
    assert_eq!(
        h.call(1, Sysno::Pipe2, [SCRATCH, 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 0);
    let fds = h.mem.read(SCRATCH, 8).unwrap();
    let rfd = u32::from_le_bytes(fds[0..4].try_into().unwrap());
    let wfd = u32::from_le_bytes(fds[4..8].try_into().unwrap());
    assert_eq!((rfd, wfd), (3, 4));

    // Empty pipe with an open writer blocks.
    assert_eq!(
        h.call(1, Sysno::Read, [rfd as u64, SCRATCH + 0x200, 16, 0, 0, 0]),
        SyscallOutcome::Blocked
    );
    assert_eq!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::PipeRead { pipe: 1 })
    );
    assert!(!h.k.take_syscall_retry(1));
    assert!(h.k.thread(1).unwrap().retry_syscall);

    // Write wakes the blocked reader after poll_wakeups.
    let msg = h.cstr("abc");
    assert_eq!(
        h.call(1, Sysno::Write, [wfd as u64, msg, 3, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 3);
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().blocked.is_none());
    // Retry read succeeds and returns the buffered bytes.
    assert_eq!(
        h.call(1, Sysno::Read, [rfd as u64, SCRATCH + 0x200, 16, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 3);
    assert_eq!(h.mem.read(SCRATCH + 0x200, 3).unwrap(), b"abc");

    // Close writer: next read returns EOF (0).
    assert_eq!(
        h.call(1, Sysno::Close, [wfd as u64, 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(
        h.call(1, Sysno::Read, [rfd as u64, SCRATCH + 0x200, 16, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 0);

    // New pipe: closing the read end makes write return EPIPE and queue SIGPIPE.
    assert_eq!(
        h.call(1, Sysno::Pipe2, [SCRATCH + 0x20, 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    let fds = h.mem.read(SCRATCH + 0x20, 8).unwrap();
    let rfd = u32::from_le_bytes(fds[0..4].try_into().unwrap());
    let wfd = u32::from_le_bytes(fds[4..8].try_into().unwrap());
    assert_eq!(
        h.call(1, Sysno::Close, [rfd as u64, 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(
        h.call(1, Sysno::Write, [wfd as u64, msg, 3, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::Pipe));
    assert!(h.k.has_deliverable_signal(1));
    assert_ne!(h.k.thread(1).unwrap().signal.pending & (1 << (13 - 1)), 0);

    // Nonblocking reads return EAGAIN rather than blocking.
    assert_eq!(
        h.call(
            1,
            Sysno::Pipe2,
            [SCRATCH + 0x40, u64::from(O_NONBLOCK), 0, 0, 0, 0]
        ),
        SyscallOutcome::Completed
    );
    let fds = h.mem.read(SCRATCH + 0x40, 8).unwrap();
    let rfd = u32::from_le_bytes(fds[0..4].try_into().unwrap());
    let wfd = u32::from_le_bytes(fds[4..8].try_into().unwrap());
    assert_eq!(
        h.call(1, Sysno::Read, [rfd as u64, SCRATCH + 0x300, 4, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::Again));

    // Nonblocking write fills the 64 KiB buffer and then returns EAGAIN.
    h.put_bytes(DATA + 0x400, &[0x5a; 4096]);
    for _ in 0..16 {
        assert_eq!(
            h.call(1, Sysno::Write, [wfd as u64, DATA + 0x400, 4096, 0, 0, 0]),
            SyscallOutcome::Completed
        );
        assert_eq!(h.ret(), 4096);
    }
    assert_eq!(
        h.call(1, Sysno::Write, [wfd as u64, DATA + 0x400, 4096, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::Again));

    // Pipe refcounts across fork + child exit: parent closes write end; the
    // child still holds a writer so read blocks; child exit closes its copy
    // and wakes the reader with EOF.
    let mut h = setup();
    assert_eq!(
        h.call(1, Sysno::Pipe2, [SCRATCH, 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    let fds = h.mem.read(SCRATCH, 8).unwrap();
    let rfd = u32::from_le_bytes(fds[0..4].try_into().unwrap());
    let wfd = u32::from_le_bytes(fds[4..8].try_into().unwrap());
    expect_fork(h.call(1, Sysno::Clone, [17, 0, 0, 0, 0, 0]), 2);
    assert_eq!(
        h.call(1, Sysno::Close, [wfd as u64, 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(
        h.call(1, Sysno::Read, [rfd as u64, SCRATCH + 0x200, 4, 0, 0, 0]),
        SyscallOutcome::Blocked
    );
    assert_eq!(
        h.call(2, Sysno::Exit, [0, 0, 0, 0, 0, 0]),
        SyscallOutcome::Exited
    );
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().blocked.is_none());
    assert_eq!(
        h.call(1, Sysno::Read, [rfd as u64, SCRATCH + 0x200, 4, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 0);
}

#[test]
fn execve_parses_arguments_and_validates_errors() {
    let mut h = setup();
    let path = h.cstr("/bin/x");
    let arg0 = h.cstr("x");
    let arg1 = h.cstr("hello");
    let env = h.cstr("K=V");
    let argv = SCRATCH + 0x800;
    let envp = SCRATCH + 0x820;
    h.mem.write_u64(argv, arg0).unwrap();
    h.mem.write_u64(argv + 8, arg1).unwrap();
    h.mem.write_u64(argv + 16, 0).unwrap();
    h.mem.write_u64(envp, env).unwrap();
    h.mem.write_u64(envp + 8, 0).unwrap();
    let outcome = h.call(1, Sysno::Execve, [path, argv, envp, 0, 0, 0]);
    let SyscallOutcome::Execve(req) = outcome else {
        panic!("expected exec request, got {outcome:?}");
    };
    assert_eq!(req.path, "/bin/x");
    assert_eq!(req.argv, vec![b"x".to_vec(), b"hello".to_vec()]);
    assert_eq!(req.envp, vec![b"K=V".to_vec()]);
    assert_eq!(h.cpu.pc(), CODE, "execve leaves PC at svc until core loads");

    let missing = h.cstr("/missing");
    assert_eq!(
        h.call(1, Sysno::Execve, [missing, argv, envp, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::NoEnt));

    let dir = h.cstr("/etc");
    assert_eq!(
        h.call(1, Sysno::Execve, [dir, argv, envp, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::Acces));

    // FD_CLOEXEC descriptors are closed and pipe refs released on exec success.
    let fds_ptr = SCRATCH + 0x900;
    assert_eq!(
        h.call(1, Sysno::Pipe2, [fds_ptr, u64::from(O_CLOEXEC), 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    let fds = h.mem.read(fds_ptr, 8).unwrap();
    let rfd = u32::from_le_bytes(fds[0..4].try_into().unwrap());
    let wfd = u32::from_le_bytes(fds[4..8].try_into().unwrap());
    assert_eq!(rfd, 3);
    assert!(matches!(
        h.k.process(1).unwrap().fds.get(&rfd),
        Some(FdEntry::PipeRead { .. })
    ));
    h.k.on_exec_success(1, HEAP + 0x2000, &mut h.mem).unwrap();
    assert!(!h.k.process(1).unwrap().fds.contains_key(&rfd));
    assert!(!h.k.process(1).unwrap().fds.contains_key(&wfd));
    assert_eq!(h.k.process(1).unwrap().heap_start, HEAP + 0x2000);
    assert_eq!(h.k.process(1).unwrap().heap_end, HEAP + 0x2000);
    // Exec failure path writes -errno and advances PC.
    h.cpu.set_pc(CODE);
    h.k.execve_failed(1, &mut h.cpu, Errno::NoExec);
    assert_eq!(h.ret(), neg(Errno::NoExec));
    assert_eq!(h.cpu.pc(), CODE + 4);
}

#[test]
fn signal_actions_masks_frames_delivery_and_sigreturn() {
    let mut h = setup();
    let handler = CODE + 0x100;
    let restorer = CODE + 0x200;
    let act = SCRATCH + 0x300;
    let mut act_bytes = [0u8; 32];
    act_bytes[0..8].copy_from_slice(&handler.to_le_bytes());
    act_bytes[8..16].copy_from_slice(&0x0400_0000u64.to_le_bytes()); // SA_RESTORER
    act_bytes[16..24].copy_from_slice(&restorer.to_le_bytes());
    act_bytes[24..32].copy_from_slice(&0u64.to_le_bytes());
    h.put_bytes(act, &act_bytes);
    assert_eq!(
        h.call(1, Sysno::RtSigaction, [10, act, 0, 8, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 0);
    let old_ptr = SCRATCH + 0x340;
    assert_eq!(
        h.call(1, Sysno::RtSigaction, [10, 0, old_ptr, 8, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.mem.read(old_ptr, 32).unwrap(), act_bytes);
    // SIGKILL cannot be handled; invalid sig/arg shapes fail.
    assert_eq!(
        h.call(1, Sysno::RtSigaction, [9, act, 0, 8, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::Inval));
    assert_eq!(
        h.call(1, Sysno::RtSigaction, [0, act, 0, 8, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::Inval));

    // Block SIGUSR1 (bit 9), queue it, verify it stays pending/non-deliverable.
    let blocked = (1u64 << (10 - 1)).to_le_bytes();
    let set_ptr = SCRATCH + 0x380;
    let oldmask_ptr = SCRATCH + 0x388;
    h.put_bytes(set_ptr, &blocked);
    assert_eq!(
        h.call(1, Sysno::RtSigprocmask, [0, set_ptr, oldmask_ptr, 8, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.mem.read_u64(oldmask_ptr).unwrap(), 0);
    assert_eq!(
        h.call(1, Sysno::Kill, [1, 10, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert!(!h.k.has_deliverable_signal(1));
    assert_eq!(
        h.k.deliver_pending_signal(1, &mut h.cpu, &mut h.mem),
        SignalDelivery::None
    );

    // Unblock and observe deliverable signal.
    assert_eq!(
        h.call(1, Sysno::RtSigprocmask, [1, set_ptr, 0, 8, 0, 0]),
        SyscallOutcome::Completed
    );
    assert!(h.k.has_deliverable_signal(1));
    let saved_pc = h.cpu.pc();
    let saved_sp = h.cpu.sp();
    let delivery = h.k.deliver_pending_signal(1, &mut h.cpu, &mut h.mem);
    assert_eq!(delivery, SignalDelivery::Handled);
    let frame = h.cpu.sp();
    assert_eq!(frame % 16, 0);
    assert_eq!(h.cpu.pc(), handler);
    assert_eq!(h.cpu.reg(0), 10);
    assert_eq!(h.cpu.reg(1), frame);
    assert_eq!(h.cpu.reg(2), frame + 128);
    assert_eq!(h.cpu.reg(30), restorer);
    assert!(frame < saved_sp);
    assert!(h.k.thread(1).unwrap().signal.blocked & (1 << 9) != 0);

    // Frame contains saved GPR/SP/PC and a valid fpsimd_context.
    let uc = frame + 128;
    assert_eq!(h.mem.read_u64(uc + 176 + 256).unwrap(), saved_sp);
    assert_eq!(h.mem.read_u64(uc + 176 + 264).unwrap(), saved_pc);
    assert_eq!(h.mem.read_u32(uc + 176 + 288).unwrap(), 0x4650_8001);
    assert_eq!(h.mem.read_u32(uc + 176 + 292).unwrap(), 0x210);
    assert_eq!(h.mem.read_u64(uc + 40).unwrap(), 0);

    // rt_sigreturn restores registers, sp, pc and the old signal mask.
    h.cpu.set_pc(CODE);
    h.cpu.set_reg(8, Sysno::RtSigreturn.as_u64());
    let pages = h.mem.page_count();
    let outcome = h.k.service_syscall(1, &mut h.cpu, &mut h.mem, pages);
    assert_eq!(outcome, SyscallOutcome::Sigreturn);
    assert_eq!(h.cpu.pc(), saved_pc);
    assert_eq!(h.cpu.sp(), saved_sp);
    assert_eq!(h.cpu.reg(0), 0);
    assert_eq!(h.k.thread(1).unwrap().signal.blocked, 0);

    // kill/tgkill errors and child SIGTERM status.
    assert_eq!(
        h.call(1, Sysno::Kill, [999, 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::Srch));
    assert_eq!(
        h.call(1, Sysno::Tgkill, [1, 2, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::Srch));
    assert_eq!(
        h.call(1, Sysno::Kill, [1, 65, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::Inval));

    expect_fork(h.call(1, Sysno::Clone, [17, 0, 0, 0, 0, 0]), 2);
    assert_eq!(
        h.call(1, Sysno::Kill, [2, 15, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    h.k.poll_wakeups();
    let delivery = h.k.deliver_pending_signal(2, &mut h.cpu, &mut h.mem);
    assert_eq!(delivery, SignalDelivery::Terminated);
    assert!(h.k.process(2).unwrap().is_zombie());
    assert_eq!(
        h.call(1, Sysno::Wait4, [2, SCRATCH + 0x500, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 2);
    assert_eq!(h.mem.read_u32(SCRATCH + 0x500).unwrap(), 15);
}

#[test]
fn setpgid_getpgid_setsid_getsid_roundtrip() {
    let mut h = setup();
    assert_eq!(
        h.call(1, Sysno::Getpgid, [0, 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 1);
    assert_eq!(
        h.call(1, Sysno::Getsid, [0, 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 1);
    assert_eq!(
        h.call(1, Sysno::Setpgid, [0, 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 0);
    assert_eq!(
        h.call(1, Sysno::Setsid, [0, 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 1);
    assert_eq!(
        h.call(1, Sysno::Getpgid, [999, 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::Srch));
}

#[test]
fn ppoll_readiness_blocking_timeout_and_errors() {
    let mut h = setup();
    assert_eq!(
        h.call(1, Sysno::Pipe2, [SCRATCH, 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    let fds = h.mem.read(SCRATCH, 8).unwrap();
    let rfd = u32::from_le_bytes(fds[0..4].try_into().unwrap());
    let wfd = u32::from_le_bytes(fds[4..8].try_into().unwrap());
    let pfd = SCRATCH + 0x600;
    let ts = SCRATCH + 0x640;
    let mut entry = [0u8; 8];
    entry[0..4].copy_from_slice(&(rfd as i32).to_le_bytes());
    entry[4..6].copy_from_slice(&1i16.to_le_bytes()); // POLLIN
    h.put_bytes(pfd, &entry);
    h.put_bytes(ts, &[0u8; 16]); // zero timeout

    // No data yet with zero timeout: returns 0 and leaves revents clear.
    assert_eq!(
        h.call(1, Sysno::Ppoll, [pfd, 1, ts, 0, 8, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 0);
    assert_eq!(h.mem.read(pfd + 6, 2).unwrap(), [0, 0]);

    // Write one byte: ready with POLLIN.
    let msg = h.cstr("q");
    assert_eq!(
        h.call(1, Sysno::Write, [wfd as u64, msg, 1, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(
        h.call(1, Sysno::Ppoll, [pfd, 1, ts, 0, 8, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 1);
    assert_eq!(
        u16::from_le_bytes(h.mem.read(pfd + 6, 2).unwrap().try_into().unwrap()),
        0x001
    );

    // Drain; close writer => POLLHUP makes the fd ready.
    assert_eq!(
        h.call(1, Sysno::Read, [rfd as u64, SCRATCH + 0x200, 4, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 1);
    assert_eq!(
        h.call(1, Sysno::Close, [wfd as u64, 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(
        h.call(1, Sysno::Ppoll, [pfd, 1, ts, 0, 8, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 1);
    assert_eq!(h.mem.read(pfd + 6, 2).unwrap(), [0x10, 0]);

    // Blocking ppoll with a positive timeout: sets Poll reason; virtual clock
    // advances to deadline; retry returns 0 (timeout).
    assert_eq!(
        h.call(1, Sysno::Pipe2, [SCRATCH + 0x20, 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    let fds = h.mem.read(SCRATCH + 0x20, 8).unwrap();
    let rfd = u32::from_le_bytes(fds[0..4].try_into().unwrap());
    let _wfd = u32::from_le_bytes(fds[4..8].try_into().unwrap());
    let pfd2 = SCRATCH + 0x680;
    let ts2 = SCRATCH + 0x6c0;
    let mut entry = [0u8; 8];
    entry[0..4].copy_from_slice(&(rfd as i32).to_le_bytes());
    entry[4..6].copy_from_slice(&1i16.to_le_bytes());
    h.put_bytes(pfd2, &entry);
    let mut timeout = [0u8; 16];
    timeout[0..8].copy_from_slice(&1i64.to_le_bytes());
    timeout[8..16].copy_from_slice(&500_000_000i64.to_le_bytes());
    h.put_bytes(ts2, &timeout);
    assert_eq!(
        h.call(1, Sysno::Ppoll, [pfd2, 1, ts2, 0, 8, 0]),
        SyscallOutcome::Blocked
    );
    assert!(matches!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::Poll { .. })
    ));
    assert!(!h.k.take_syscall_retry(1));
    assert!(h.k.advance_next_deadline());
    h.k.poll_wakeups();
    let proc = h.k.thread(1).unwrap();
    assert!(proc.blocked.is_none());
    assert!(proc.retry_timed_out);
    assert!(h.k.take_syscall_retry(1));
    // Retry returns 0 with cleared revents.
    let outcome = h.call(1, Sysno::Ppoll, [pfd2, 1, ts2, 0, 8, 0]);
    assert_eq!(outcome, SyscallOutcome::Completed);
    assert_eq!(h.ret(), 0);
    assert_eq!(h.mem.read(pfd2 + 6, 2).unwrap(), [0, 0]);

    // Invalid arguments and invalid sigsetsize for a non-null sigmask.
    assert_eq!(
        h.call(1, Sysno::Ppoll, [pfd, 1025, 0, 0, 8, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::Inval));
    assert_eq!(
        h.call(1, Sysno::Ppoll, [pfd, 1, 0, SCRATCH, 7, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::Inval));
}

#[test]
fn rt_sigsuspend_blocks_then_interrupts_for_handler_and_restores_state() {
    let mut h = setup();
    let handler = CODE + 0x100;
    let restorer = CODE + 0x200;
    let act = SCRATCH + 0x300;
    let mut act_bytes = [0u8; 32];
    act_bytes[0..8].copy_from_slice(&handler.to_le_bytes());
    act_bytes[8..16].copy_from_slice(&0x0400_0000u64.to_le_bytes());
    act_bytes[16..24].copy_from_slice(&restorer.to_le_bytes());
    h.put_bytes(act, &act_bytes);
    assert_eq!(
        h.call(1, Sysno::RtSigaction, [10, act, 0, 8, 0, 0]),
        SyscallOutcome::Completed
    );
    let mask0 = SCRATCH + 0x340;
    h.put_bytes(mask0, &[0u8; 8]);
    assert_eq!(
        h.call(1, Sysno::RtSigsuspend, [mask0, 8, 0, 0, 0, 0]),
        SyscallOutcome::Blocked
    );
    assert_eq!(h.cpu.pc(), CODE);
    assert_eq!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::SignalSuspend { old_mask: 0 })
    );
    // Still blocked: a pending signal must interrupt rather than retry.
    assert!(!h.k.take_syscall_retry(1));
    assert!(h.k.thread(1).unwrap().retry_syscall);
    h.k.raise_signal(1, 10).unwrap();
    assert!(h.k.has_deliverable_signal(1));
    let delivery = h.k.deliver_pending_signal(1, &mut h.cpu, &mut h.mem);
    assert_eq!(delivery, SignalDelivery::Handled);
    assert_eq!(h.cpu.pc(), handler);
    assert_eq!(h.cpu.reg(0), 10);
    // Interrupted syscall returns -EINTR on return from the handler.
    let frame = h.cpu.sp();
    let saved_pc = h.mem.read_u64(frame + 128 + 176 + 264).unwrap();
    assert_eq!(saved_pc, CODE + 4);
    h.cpu.set_pc(CODE);
    h.cpu.set_reg(8, Sysno::RtSigreturn.as_u64());
    let pages = h.mem.page_count();
    let outcome = h.k.service_syscall(1, &mut h.cpu, &mut h.mem, pages);
    assert_eq!(outcome, SyscallOutcome::Sigreturn);
    assert_eq!(h.cpu.pc(), CODE + 4);
    assert_eq!(h.ret(), neg(Errno::Intr));
    assert_eq!(h.k.thread(1).unwrap().signal.blocked, 0);
    assert!(h.k.thread(1).unwrap().blocked.is_none());
    assert_eq!(
        h.call(1, Sysno::RtSigsuspend, [mask0, 7, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::Inval));
}

const AUX: u64 = DATA + 0x100;

fn install_handler(h: &mut H, sig: u8, handler: u64, flags: u64, restorer: u64, mask: u64) {
    let act = AUX;
    let mut bytes = [0u8; 32];
    bytes[0..8].copy_from_slice(&handler.to_le_bytes());
    bytes[8..16].copy_from_slice(&flags.to_le_bytes());
    bytes[16..24].copy_from_slice(&restorer.to_le_bytes());
    bytes[24..32].copy_from_slice(&mask.to_le_bytes());
    h.put_bytes(act, &bytes);
    assert_eq!(
        h.call(1, Sysno::RtSigaction, [u64::from(sig), act, 0, 8, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 0);
}

#[test]
fn pipe_blocking_writer_wakes_only_when_requested_space_is_available() {
    let mut h = setup();
    let fds_ptr = AUX;
    assert_eq!(
        h.call(1, Sysno::Pipe2, [fds_ptr, 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    let fds = h.mem.read(fds_ptr, 8).unwrap();
    let rfd = u32::from_le_bytes(fds[0..4].try_into().unwrap());
    let wfd = u32::from_le_bytes(fds[4..8].try_into().unwrap());

    // Fill the 64 KiB pipe completely.
    h.put_bytes(DATA + 0x400, &[0x5a; 4096]);
    for _ in 0..16 {
        assert_eq!(
            h.call(
                1,
                Sysno::Write,
                [u64::from(wfd), DATA + 0x400, 4096, 0, 0, 0]
            ),
            SyscallOutcome::Completed
        );
        assert_eq!(h.ret(), 4096);
    }
    // Free exactly one byte: a 4096-byte atomic write must still block and
    // must not be woken until at least 4096 bytes are free.
    assert_eq!(
        h.call(1, Sysno::Read, [u64::from(rfd), AUX + 0x100, 1, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 1);
    assert_eq!(
        h.call(
            1,
            Sysno::Write,
            [u64::from(wfd), DATA + 0x400, 4096, 0, 0, 0]
        ),
        SyscallOutcome::Blocked
    );
    assert_eq!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::PipeWrite {
            pipe: 1,
            needed: 4096
        })
    );
    h.k.poll_wakeups();
    assert_eq!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::PipeWrite {
            pipe: 1,
            needed: 4096
        }),
        "one free byte is not enough to wake an atomic 4096-byte writer"
    );

    // Drain 4095 more bytes so exactly 4096 bytes are free, then wake and retry.
    assert_eq!(
        h.call(1, Sysno::Read, [u64::from(rfd), AUX + 0x100, 4095, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 4095);
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().blocked.is_none());
    assert_eq!(
        h.call(
            1,
            Sysno::Write,
            [u64::from(wfd), DATA + 0x400, 4096, 0, 0, 0]
        ),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 4096);

    // A non-atomic large write blocks only when completely full and wakes on
    // any free byte (needed=1).
    assert_eq!(
        h.call(
            1,
            Sysno::Write,
            [u64::from(wfd), DATA + 0x400, 4096, 0, 0, 0]
        ),
        SyscallOutcome::Blocked
    );
    assert_eq!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::PipeWrite {
            pipe: 1,
            needed: 4096
        })
    );
    assert_eq!(
        h.call(1, Sysno::Read, [u64::from(rfd), AUX + 0x100, 1, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().blocked.is_none());
}

#[test]
fn ppoll_temporary_signal_mask_blocks_restores_and_interrupts() {
    // Immediate readiness restores the original mask.
    let mut h = setup();
    let handler = CODE + 0x100;
    let restorer = CODE + 0x200;
    install_handler(&mut h, 10, handler, 0x0400_0000, restorer, 0);
    let fds_ptr = AUX + 0x100;
    assert_eq!(
        h.call(1, Sysno::Pipe2, [fds_ptr, 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    let fds = h.mem.read(fds_ptr, 8).unwrap();
    let rfd = u32::from_le_bytes(fds[0..4].try_into().unwrap());
    let wfd = u32::from_le_bytes(fds[4..8].try_into().unwrap());
    let msg = AUX + 0x180;
    h.put_bytes(msg, b"x");
    assert_eq!(
        h.call(1, Sysno::Write, [u64::from(wfd), msg, 1, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    let pfd = AUX + 0x200;
    let mut entry = [0u8; 8];
    entry[0..4].copy_from_slice(&(rfd as i32).to_le_bytes());
    entry[4..6].copy_from_slice(&1i16.to_le_bytes());
    h.put_bytes(pfd, &entry);
    let ts = AUX + 0x220;
    h.put_bytes(ts, &[0u8; 16]);
    let mask_val = (u64::from(0u8) | (1u64 << 9)).to_le_bytes();
    let mask_ptr = AUX + 0x240;
    h.put_bytes(mask_ptr, &mask_val);
    assert_eq!(
        h.call(1, Sysno::Ppoll, [pfd, 1, ts, mask_ptr, 8, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 1);
    assert_eq!(h.k.thread(1).unwrap().signal.blocked, 0);

    // A blocking ppoll applies the temporary mask, and timeout restores it.
    let mut h = setup();
    install_handler(&mut h, 10, handler, 0x0400_0000, restorer, 0);
    let fds_ptr = AUX + 0x100;
    assert_eq!(
        h.call(1, Sysno::Pipe2, [fds_ptr, 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    let fds = h.mem.read(fds_ptr, 8).unwrap();
    let rfd = u32::from_le_bytes(fds[0..4].try_into().unwrap());
    // Block SIGUSR1 in the caller's mask.
    let block_mask = (1u64 << 9).to_le_bytes();
    let block_ptr = AUX + 0x240;
    h.put_bytes(block_ptr, &block_mask);
    assert_eq!(
        h.call(1, Sysno::RtSigprocmask, [2, block_ptr, 0, 8, 0, 0]),
        SyscallOutcome::Completed
    );
    // ppoll with an all-zero temporary mask unblocks SIGUSR1 while waiting.
    let zero_mask = AUX + 0x260;
    h.put_bytes(zero_mask, &[0u8; 8]);
    let pfd = AUX + 0x200;
    let mut entry = [0u8; 8];
    entry[0..4].copy_from_slice(&(rfd as i32).to_le_bytes());
    entry[4..6].copy_from_slice(&1i16.to_le_bytes());
    h.put_bytes(pfd, &entry);
    let ts = AUX + 0x220;
    let mut timeout = [0u8; 16];
    timeout[0..8].copy_from_slice(&1i64.to_le_bytes());
    h.put_bytes(ts, &timeout);
    assert_eq!(
        h.call(1, Sysno::Ppoll, [pfd, 1, ts, zero_mask, 8, 0]),
        SyscallOutcome::Blocked
    );
    assert_eq!(h.k.thread(1).unwrap().signal.blocked, 0);
    assert!(matches!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::Poll {
            old_mask: Some(m),
            ..
        }) if m == (1u64 << 9)
    ));
    assert!(!h.k.take_syscall_retry(1));
    assert!(h.k.advance_next_deadline());
    h.k.poll_wakeups();
    let proc = h.k.thread(1).unwrap();
    assert!(proc.blocked.is_none());
    assert!(proc.retry_timed_out);
    assert_eq!(
        proc.signal.blocked,
        1u64 << 9,
        "old mask restored on timeout"
    );
    assert!(h.k.take_syscall_retry(1));

    // A pending signal made deliverable by the temporary mask returns EINTR
    // immediately and does not disturb the caller's mask or pending bit.
    let mut h = setup();
    install_handler(&mut h, 10, handler, 0x0400_0000, restorer, 0);
    let block_mask = (1u64 << 9).to_le_bytes();
    let block_ptr = AUX + 0x240;
    h.put_bytes(block_ptr, &block_mask);
    assert_eq!(
        h.call(1, Sysno::RtSigprocmask, [2, block_ptr, 0, 8, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(
        h.call(1, Sysno::Kill, [1, 10, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    let zero_mask = AUX + 0x260;
    h.put_bytes(zero_mask, &[0u8; 8]);
    let ts = AUX + 0x220;
    h.put_bytes(ts, &[0u8; 16]);
    let pfd = AUX + 0x200;
    h.put_bytes(pfd, &[0u8; 8]);
    assert_eq!(
        h.call(1, Sysno::Ppoll, [pfd, 0, ts, zero_mask, 8, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::Intr));
    let proc = h.k.thread(1).unwrap();
    assert_eq!(proc.signal.blocked, 1u64 << 9);
    assert_ne!(h.k.process(1).unwrap().shared_pending & (1u64 << 9), 0);

    // Deliver that pending signal while a ppoll wait is blocked with a
    // temporary mask: the handler frame records the caller's original mask.
    let mut h = setup();
    install_handler(&mut h, 10, handler, 0x0400_0000, restorer, 0);
    let fds_ptr = AUX + 0x100;
    assert_eq!(
        h.call(1, Sysno::Pipe2, [fds_ptr, 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    let fds = h.mem.read(fds_ptr, 8).unwrap();
    let rfd = u32::from_le_bytes(fds[0..4].try_into().unwrap());
    let block_mask = (1u64 << 9).to_le_bytes();
    let block_ptr = AUX + 0x240;
    h.put_bytes(block_ptr, &block_mask);
    assert_eq!(
        h.call(1, Sysno::RtSigprocmask, [2, block_ptr, 0, 8, 0, 0]),
        SyscallOutcome::Completed
    );
    let zero_mask = AUX + 0x260;
    h.put_bytes(zero_mask, &[0u8; 8]);
    let pfd = AUX + 0x200;
    let mut entry = [0u8; 8];
    entry[0..4].copy_from_slice(&(rfd as i32).to_le_bytes());
    entry[4..6].copy_from_slice(&1i16.to_le_bytes());
    h.put_bytes(pfd, &entry);
    assert_eq!(
        h.call(1, Sysno::Ppoll, [pfd, 1, 0, zero_mask, 8, 0]),
        SyscallOutcome::Blocked
    );
    assert_eq!(h.k.thread(1).unwrap().signal.blocked, 0);
    h.k.raise_signal(1, 10).unwrap();
    let delivery = h.k.deliver_pending_signal(1, &mut h.cpu, &mut h.mem);
    assert_eq!(delivery, SignalDelivery::Handled);
    let frame = h.cpu.sp();
    let uc_mask = h.mem.read_u64(frame + 128 + 40).unwrap();
    assert_eq!(uc_mask, 1u64 << 9);
    // The interrupted syscall returns -EINTR once the handler sigreturns.
    assert_eq!(
        h.mem.read_u64(frame + 128 + 176 + 8).unwrap() as i64,
        neg(Errno::Intr)
    );
    assert_eq!(h.mem.read_u64(frame + 128 + 176 + 264).unwrap(), CODE + 4);
}

#[test]
fn default_ignored_sigchld_does_not_interrupt_blocked_syscalls() {
    let mut h = setup();
    let fds_ptr = AUX;
    assert_eq!(
        h.call(1, Sysno::Pipe2, [fds_ptr, 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    let fds = h.mem.read(fds_ptr, 8).unwrap();
    let rfd = u32::from_le_bytes(fds[0..4].try_into().unwrap());
    let wfd = u32::from_le_bytes(fds[4..8].try_into().unwrap());
    // Parent keeps its write end open so no EOF can wake the read; only the
    // child's SIGCHLD arrives when it exits.
    expect_fork(h.call(1, Sysno::Clone, [17, 0, 0, 0, 0, 0]), 2);
    assert_eq!(
        h.call(1, Sysno::Read, [u64::from(rfd), AUX + 0x100, 4, 0, 0, 0]),
        SyscallOutcome::Blocked
    );
    assert_eq!(
        h.call(2, Sysno::Exit, [0, 0, 0, 0, 0, 0]),
        SyscallOutcome::Exited
    );
    h.k.poll_wakeups();
    let proc = h.k.thread(1).unwrap();
    assert_eq!(h.k.process(1).unwrap().shared_pending & (1u64 << 16), 0);
    assert_eq!(
        proc.blocked,
        Some(BlockReason::PipeRead { pipe: 1 }),
        "default-ignored SIGCHLD must not interrupt the blocked reader"
    );
    assert!(!h.k.has_deliverable_signal(1));
    // Switching to the parent and closing its write end wakes the reader with EOF.
    assert_eq!(
        h.call(1, Sysno::Close, [u64::from(wfd), 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().blocked.is_none());
    assert_eq!(
        h.call(1, Sysno::Read, [u64::from(rfd), AUX + 0x100, 4, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 0);
}

#[test]
fn exit_signals_reparenting_and_wait_selectors() {
    // pid 1 forks child 2; child 2 forks child 3 and exits; child 3 is
    // reparented to pid 1 and reaped by wait4(-1).
    let mut h = setup();
    expect_fork(h.call(1, Sysno::Clone, [17, 0, 0, 0, 0, 0]), 2);
    expect_fork(h.call(2, Sysno::Clone, [17, 0, 0, 0, 0, 0]), 3);
    assert_eq!(
        h.call(2, Sysno::Exit, [0, 0, 0, 0, 0, 0]),
        SyscallOutcome::Exited
    );
    assert_eq!(h.k.process(3).unwrap().ppid, 1);
    assert_eq!(
        h.k.process(1).unwrap().shared_pending & (1u64 << 16),
        0,
        "default-ignored SIGCHLD is discarded"
    );
    // Zombie child 2 is reaped by specific pid.
    assert_eq!(
        h.call(1, Sysno::Wait4, [2, AUX, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 2);
    // Live grandchild 3 blocks wait4(-1); it exits 55 and is reaped.
    assert_eq!(
        h.call(1, Sysno::Wait4, [(-1i64) as u64, AUX + 8, 0, 0, 0, 0]),
        SyscallOutcome::Blocked
    );
    assert_eq!(
        h.call(3, Sysno::Exit, [55, 0, 0, 0, 0, 0]),
        SyscallOutcome::Exited
    );
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().blocked.is_none());
    assert_eq!(
        h.call(1, Sysno::Wait4, [(-1i64) as u64, AUX + 8, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 3);
    assert_eq!(h.mem.read_u32(AUX + 8).unwrap(), 55 << 8);
    // No children remain.
    assert_eq!(
        h.call(1, Sysno::Wait4, [(-1i64) as u64, AUX, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::Child));

    // exit_signal=0 does not queue SIGCHLD on parent exit, but still zombies.
    let mut h = setup();
    expect_fork(h.call(1, Sysno::Clone, [0, 0, 0, 0, 0, 0]), 2);
    assert_eq!(
        h.call(2, Sysno::Exit, [3, 0, 0, 0, 0, 0]),
        SyscallOutcome::Exited
    );
    assert_eq!(h.k.thread(1).unwrap().signal.pending & (1u64 << 16), 0);
    assert_eq!(
        h.call(1, Sysno::Wait4, [2, AUX, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 2);
    assert_eq!(h.mem.read_u32(AUX).unwrap(), 3 << 8);

    // wait4 selectors: 0 matches same process group, negative matches pgid.
    let mut h = setup();
    expect_fork(h.call(1, Sysno::Clone, [17, 0, 0, 0, 0, 0]), 2);
    expect_fork(h.call(1, Sysno::Clone, [17, 0, 0, 0, 0, 0]), 3);
    assert_eq!(
        h.call(1, Sysno::Setpgid, [3, 3, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 0);
    assert_eq!(
        h.call(2, Sysno::Exit, [4, 0, 0, 0, 0, 0]),
        SyscallOutcome::Exited
    );
    assert_eq!(
        h.call(3, Sysno::Exit, [5, 0, 0, 0, 0, 0]),
        SyscallOutcome::Exited
    );
    // target 0 only matches group 1 (child 2), not child 3 in group 3.
    assert_eq!(
        h.call(1, Sysno::Wait4, [0, AUX + 16, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 2);
    assert_eq!(h.mem.read_u32(AUX + 16).unwrap(), 4 << 8);
    // The remaining child is in group 3; target -1 reaps it.
    assert_eq!(
        h.call(1, Sysno::Wait4, [(-1i64) as u64, AUX + 20, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 3);
    assert_eq!(h.mem.read_u32(AUX + 20).unwrap(), 5 << 8);
}

#[test]
fn sigaltstack_onstack_delivery_restores_sp_and_validates_arguments() {
    let mut h = setup();
    let handler = CODE + 0x100;
    let restorer = CODE + 0x200;
    install_handler(
        &mut h,
        10,
        handler,
        0x0400_0000 | 0x0800_0000, // SA_RESTORER | SA_ONSTACK
        restorer,
        0,
    );
    let ss = AUX;
    let old = AUX + 0x20;
    let stack_base = DATA + 0x800;
    let stack_size = 0x2000u64;
    let mut ss_bytes = [0u8; 24];
    ss_bytes[0..8].copy_from_slice(&stack_base.to_le_bytes());
    ss_bytes[8..12].copy_from_slice(&0i32.to_le_bytes());
    ss_bytes[16..24].copy_from_slice(&stack_size.to_le_bytes());
    h.put_bytes(ss, &ss_bytes);
    assert_eq!(
        h.call(1, Sysno::Sigaltstack, [ss, old, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 0);
    let old_bytes = h.mem.read(old, 24).unwrap();
    assert_eq!(i32::from_le_bytes(old_bytes[8..12].try_into().unwrap()), 2);
    assert_eq!(u64::from_le_bytes(old_bytes[16..24].try_into().unwrap()), 0);
    let proc = h.k.thread(1).unwrap();
    assert_eq!(proc.signal.altstack_sp, stack_base);
    assert_eq!(proc.signal.altstack_size, stack_size);

    // Invalid altstack shapes are rejected without changing state.
    let bad = AUX + 0x40;
    let mut bad_bytes = ss_bytes;
    bad_bytes[0..8].copy_from_slice(&(stack_base + 8).to_le_bytes());
    h.put_bytes(bad, &bad_bytes);
    assert_eq!(
        h.call(1, Sysno::Sigaltstack, [bad, 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::Inval));
    bad_bytes = ss_bytes;
    bad_bytes[16..24].copy_from_slice(&100u64.to_le_bytes());
    h.put_bytes(bad, &bad_bytes);
    assert_eq!(
        h.call(1, Sysno::Sigaltstack, [bad, 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::Inval));

    // Deliver on the altstack, then sigreturn restores the original sp/pc/mask.
    let saved_pc = h.cpu.pc();
    let saved_sp = h.cpu.sp();
    h.k.raise_signal(1, 10).unwrap();
    assert_eq!(
        h.k.deliver_pending_signal(1, &mut h.cpu, &mut h.mem),
        SignalDelivery::Handled
    );
    let frame = h.cpu.sp();
    assert_eq!(frame % 16, 0);
    assert!(frame >= stack_base && frame + 4688 <= stack_base + stack_size);
    assert_eq!(h.cpu.pc(), handler);
    // Frame uc_stack records the configured alternate stack.
    assert_eq!(h.mem.read_u64(frame + 128 + 16).unwrap(), stack_base);
    assert_eq!(h.mem.read_u32(frame + 128 + 24).unwrap(), 0);
    assert_eq!(h.mem.read_u64(frame + 128 + 32).unwrap(), stack_size);

    h.cpu.set_pc(CODE);
    h.cpu.set_reg(8, Sysno::RtSigreturn.as_u64());
    let pages = h.mem.page_count();
    assert_eq!(
        h.k.service_syscall(1, &mut h.cpu, &mut h.mem, pages),
        SyscallOutcome::Sigreturn
    );
    assert_eq!(h.cpu.pc(), saved_pc);
    assert_eq!(h.cpu.sp(), saved_sp);
    assert_eq!(h.k.thread(1).unwrap().signal.blocked, 0);
}

#[test]
fn masked_fault_signal_still_terminates_and_never_leaves_a_live_process() {
    let mut h = setup();
    let handler = CODE + 0x100;
    let restorer = CODE + 0x200;
    install_handler(&mut h, 11, handler, 0x0400_0000, restorer, 0);
    let block = (1u64 << (11 - 1)).to_le_bytes();
    let block_ptr = AUX + 0x200;
    h.put_bytes(block_ptr, &block);
    assert_eq!(
        h.call(1, Sysno::RtSigprocmask, [2, block_ptr, 0, 8, 0, 0]),
        SyscallOutcome::Completed
    );
    assert!(h.k.has_signal_handler(1, 11));
    let delivered = h.k.deliver_fault_signal(1, 11, &mut h.cpu, &mut h.mem);
    assert!(!delivered);
    let proc = h.k.process(1).unwrap();
    assert_eq!(
        proc.status,
        ProcessStatus::Zombie {
            status: ExitStatus::Signaled(11)
        }
    );
    assert_eq!(h.k.exit_code(), Some(139));

    // An unmasked handler receives the synchronous fault frame.
    let mut h = setup();
    install_handler(&mut h, 11, handler, 0x0400_0000, restorer, 0);
    assert!(h.k.has_signal_handler(1, 11));
    let saved_pc = h.cpu.pc();
    assert!(h.k.deliver_fault_signal(1, 11, &mut h.cpu, &mut h.mem));
    assert_eq!(h.cpu.pc(), handler);
    assert_eq!(h.cpu.reg(0), 11);
    let frame = h.cpu.sp();
    assert_eq!(h.mem.read_u64(frame + 128 + 176 + 264).unwrap(), saved_pc);
}

#[test]
fn kill_tkill_tgkill_group_and_error_paths() {
    let mut h = setup();
    assert_eq!(
        h.call(1, Sysno::Tkill, [1, 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 0);
    assert_eq!(
        h.call(1, Sysno::Tgkill, [1, 1, 10, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 0);
    assert_ne!(h.k.thread(1).unwrap().signal.pending & (1u64 << 9), 0);
    assert_eq!(
        h.call(1, Sysno::Tgkill, [1, 2, 10, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::Srch));
    assert_eq!(
        h.call(1, Sysno::Tkill, [0, 10, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::Srch));
    assert_eq!(
        h.call(1, Sysno::Tkill, [1, 65, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::Inval));

    // Group signal: child 2 joins its own group 2, kill(-2, SIGUSR1) queues
    // only on child 2; kill(0, SIGUSR2) reaches the caller's group (pid 1).
    expect_fork(h.call(1, Sysno::Clone, [17, 0, 0, 0, 0, 0]), 2);
    assert_eq!(
        h.call(1, Sysno::Setpgid, [2, 2, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 0);
    assert_eq!(
        h.call(1, Sysno::Kill, [(-2i64) as u64, 10, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 0);
    assert_ne!(h.k.process(2).unwrap().shared_pending & (1u64 << 9), 0);
    assert_eq!(
        h.call(1, Sysno::Kill, [0, 12, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 0);
    assert_ne!(h.k.process(1).unwrap().shared_pending & (1u64 << 11), 0);
    assert_eq!(h.k.process(2).unwrap().shared_pending & (1u64 << 11), 0);
    assert_eq!(
        h.call(1, Sysno::Kill, [999, 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::Srch));
}

#[test]
fn pipe_dup_fcntl_cloexec_refcounts_fd_reuse_and_pipe_limit() {
    let mut h = setup();
    let fds_ptr = AUX;
    assert_eq!(
        h.call(1, Sysno::Pipe2, [fds_ptr, 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    let fds = h.mem.read(fds_ptr, 8).unwrap();
    let rfd = u32::from_le_bytes(fds[0..4].try_into().unwrap());
    let wfd = u32::from_le_bytes(fds[4..8].try_into().unwrap());
    assert_eq!((rfd, wfd), (3, 4));
    assert_eq!(h.k.pipes().get(&1).unwrap().readers, 1);
    assert_eq!(h.k.pipes().get(&1).unwrap().writers, 1);

    // dup + F_DUPFD + F_DUPFD_CLOEXEC all share the same pipe reference.
    assert_eq!(
        h.call(1, Sysno::Dup, [u64::from(rfd), 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 5);
    assert_eq!(
        h.call(1, Sysno::Fcntl, [u64::from(rfd), 0, 6, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 6);
    assert_eq!(
        h.call(1, Sysno::Fcntl, [u64::from(rfd), 1030, 7, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 7);
    assert!(h.k.process(1).unwrap().cloexec.contains(&7));
    assert_eq!(h.k.pipes().get(&1).unwrap().readers, 4);

    // dup3 replaces stderr with the pipe write end and applies CLOEXEC.
    assert_eq!(
        h.call(
            1,
            Sysno::Dup3,
            [u64::from(wfd), 2, u64::from(O_CLOEXEC), 0, 0, 0]
        ),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 2);
    assert_eq!(h.k.pipes().get(&1).unwrap().writers, 2);
    assert!(matches!(
        h.k.process(1).unwrap().fds.get(&2),
        Some(FdEntry::PipeWrite { id: 1, .. })
    ));
    assert!(h.k.process(1).unwrap().cloexec.contains(&2));
    // F_GETFL reports the pipe end access mode and nonblocking state.
    assert_eq!(
        h.call(1, Sysno::Fcntl, [u64::from(rfd), 3, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), i64::from(dinoe_abi::fcntl::O_RDONLY));
    assert_eq!(
        h.call(1, Sysno::Fcntl, [u64::from(wfd), 3, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), i64::from(dinoe_abi::fcntl::O_WRONLY));
    // dup3(old, old) is EINVAL.
    assert_eq!(
        h.call(1, Sysno::Dup3, [u64::from(wfd), u64::from(wfd), 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::Inval));

    // Close original read end, then all remaining read refs -> reader count 0.
    for fd in [rfd, 5, 6, 7] {
        assert_eq!(
            h.call(1, Sysno::Close, [u64::from(fd), 0, 0, 0, 0, 0]),
            SyscallOutcome::Completed
        );
    }
    assert_eq!(h.k.pipes().get(&1).unwrap().readers, 0);
    // Closing both write refs (fd 4 and replacement fd 2) removes the pipe.
    assert_eq!(
        h.call(1, Sysno::Close, [u64::from(wfd), 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert!(h.k.pipes().contains_key(&1));
    assert_eq!(
        h.call(1, Sysno::Close, [2, 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert!(!h.k.pipes().contains_key(&1));
    // Double close is EBADF.
    assert_eq!(
        h.call(1, Sysno::Close, [2, 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::BadF));

    // Closing stdin lets pipe2 reuse descriptor 0 (lowest free fd).
    let mut h = setup();
    assert_eq!(
        h.call(1, Sysno::Close, [0, 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(
        h.call(1, Sysno::Pipe2, [AUX, 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    let fds = h.mem.read(AUX, 8).unwrap();
    assert_eq!(u32::from_le_bytes(fds[0..4].try_into().unwrap()), 0);
    assert_eq!(u32::from_le_bytes(fds[4..8].try_into().unwrap()), 3);

    // max_pipes is enforced with ENFILE and rolled back cleanly.
    let mut h = setup_limits(Limits {
        max_pipes: 1,
        ..Limits::default()
    });
    assert_eq!(
        h.call(1, Sysno::Pipe2, [AUX, 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 0);
    assert_eq!(
        h.call(1, Sysno::Pipe2, [AUX + 16, 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::NFile));
    assert_eq!(h.k.pipes().len(), 1);
}

#[test]
fn execve_rejects_bad_paths_and_argument_pointers() {
    let mut h = setup();
    let empty = h.cstr("");
    let argv = AUX;
    h.put_bytes(argv, &[0u8; 16]);
    assert_eq!(
        h.call(1, Sysno::Execve, [empty, argv, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::NoEnt));
    let path = h.cstr("/bin/x");
    assert_eq!(
        h.call(1, Sysno::Execve, [path, 0x10, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::Fault));
    h.mem.write_u64(argv, 0x10).unwrap();
    assert_eq!(
        h.call(1, Sysno::Execve, [path, argv, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::Fault));
    // Null argv/envp are accepted as empty vectors.
    let outcome = h.call(1, Sysno::Execve, [path, 0, 0, 0, 0, 0]);
    let SyscallOutcome::Execve(req) = outcome else {
        panic!("expected exec request");
    };
    assert!(req.argv.is_empty());
    assert!(req.envp.is_empty());
}

#[test]
fn signal_mask_operations_override_flags_and_fpstate_round_trip() {
    // SIG_BLOCK / SIG_UNBLOCK / SIG_SETMASK and unblockable bits.
    let mut h = setup();
    let bits = ((1u64 << 9) | (1u64 << 11) | (1u64 << (9 - 1))).to_le_bytes();
    let bits_ptr = AUX;
    let old_ptr = AUX + 0x20;
    h.put_bytes(bits_ptr, &bits);
    assert_eq!(
        h.call(1, Sysno::RtSigprocmask, [0, bits_ptr, old_ptr, 8, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 0);
    assert_eq!(h.mem.read_u64(old_ptr).unwrap(), 0);
    assert_eq!(
        h.k.thread(1).unwrap().signal.blocked,
        (1u64 << 9) | (1u64 << 11),
        "SIGKILL and SIGSTOP bits are never blockable"
    );
    let unblock = (1u64 << 9).to_le_bytes();
    h.put_bytes(bits_ptr, &unblock);
    assert_eq!(
        h.call(1, Sysno::RtSigprocmask, [1, bits_ptr, old_ptr, 8, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.mem.read_u64(old_ptr).unwrap(), (1u64 << 9) | (1u64 << 11));
    assert_eq!(h.k.thread(1).unwrap().signal.blocked, 1u64 << 11);
    let all = u64::MAX.to_le_bytes();
    h.put_bytes(bits_ptr, &all);
    assert_eq!(
        h.call(1, Sysno::RtSigprocmask, [2, bits_ptr, old_ptr, 8, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(
        h.k.thread(1).unwrap().signal.blocked,
        !((1u64 << 8) | (1u64 << 18))
    );

    // SA_NODEFER + handler mask and full FP/SIMD/NZCV sigreturn round-trip.
    let mut h = setup();
    let handler = CODE + 0x180;
    let restorer = CODE + 0x280;
    install_handler(
        &mut h,
        10,
        handler,
        0x0400_0000 | 0x4000_0000, // SA_RESTORER | SA_NODEFER
        restorer,
        1u64 << 11, // handler blocks SIGUSR2
    );
    h.cpu.set_fpcr(0x00c0_0000);
    h.cpu.set_fpsr(0x0800_0010);
    h.cpu
        .set_vreg(3, [0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210]);
    h.cpu
        .set_vreg(31, [0x1111_2222_3333_4444, 0x5555_6666_7777_8888]);
    h.cpu.set_nzcv(0xa000_0000);
    h.cpu.set_reg(3, 0xdead_beef_cafe_f00d);
    let saved_pc = h.cpu.pc();
    let saved_sp = h.cpu.sp();
    h.k.raise_signal(1, 10).unwrap();
    assert_eq!(
        h.k.deliver_pending_signal(1, &mut h.cpu, &mut h.mem),
        SignalDelivery::Handled
    );
    let frame = h.cpu.sp();
    let proc = h.k.thread(1).unwrap();
    assert_eq!(
        proc.signal.blocked,
        1u64 << 11,
        "SA_NODEFER skips auto-block"
    );
    assert_eq!(h.mem.read_u64(frame + 128 + 40).unwrap(), 0);
    // pstate captured at mc+272 and FPSIMD record at mc+288.
    assert_eq!(
        h.mem.read_u64(frame + 128 + 176 + 272).unwrap(),
        0xa000_0000
    );
    assert_eq!(
        h.mem.read_u32(frame + 128 + 176 + 288).unwrap(),
        0x4650_8001
    );

    // Clobber CPU state, then sigreturn must restore everything from the frame.
    h.cpu.set_fpcr(0);
    h.cpu.set_fpsr(0);
    h.cpu.set_vreg(3, [0, 0]);
    h.cpu.set_vreg(31, [0, 0]);
    h.cpu.set_nzcv(0);
    h.cpu.set_reg(3, 0);
    h.cpu.set_sp(frame);
    h.cpu.set_pc(CODE);
    h.cpu.set_reg(8, Sysno::RtSigreturn.as_u64());
    let pages = h.mem.page_count();
    assert_eq!(
        h.k.service_syscall(1, &mut h.cpu, &mut h.mem, pages),
        SyscallOutcome::Sigreturn
    );
    assert_eq!(h.cpu.pc(), saved_pc);
    assert_eq!(h.cpu.sp(), saved_sp);
    assert_eq!(h.cpu.reg(3), 0xdead_beef_cafe_f00d);
    assert_eq!(h.cpu.fpcr(), 0x00c0_0000);
    assert_eq!(h.cpu.fpsr(), 0x0800_0010);
    assert_eq!(
        h.cpu.vreg(3),
        [0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210]
    );
    assert_eq!(
        h.cpu.vreg(31),
        [0x1111_2222_3333_4444, 0x5555_6666_7777_8888]
    );
    assert_eq!(h.cpu.nzcv(), 0xa000_0000);
    assert_eq!(h.k.thread(1).unwrap().signal.blocked, 0);

    // SA_RESETHAND resets the disposition to default after one delivery.
    let mut h = setup();
    install_handler(
        &mut h,
        10,
        handler,
        0x0400_0000 | 0x8000_0000, // SA_RESTORER | SA_RESETHAND
        restorer,
        0,
    );
    h.k.raise_signal(1, 10).unwrap();
    assert_eq!(
        h.k.deliver_pending_signal(1, &mut h.cpu, &mut h.mem),
        SignalDelivery::Handled
    );
    assert_eq!(
        h.k.process(1).unwrap().action(10),
        dinoe_kernel::SignalAction::default()
    );
    // The first delivery auto-blocked SIGUSR1; unblock it via the syscall.
    let zero = AUX + 0x40;
    h.put_bytes(zero, &[0u8; 8]);
    assert_eq!(
        h.call(1, Sysno::RtSigprocmask, [2, zero, 0, 8, 0, 0]),
        SyscallOutcome::Completed
    );
    h.k.raise_signal(1, 10).unwrap();
    assert_eq!(
        h.k.deliver_pending_signal(1, &mut h.cpu, &mut h.mem),
        SignalDelivery::Terminated
    );
    assert_eq!(
        h.k.process(1).unwrap().status,
        ProcessStatus::Zombie {
            status: ExitStatus::Signaled(10)
        }
    );
}
