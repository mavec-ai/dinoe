use dinoe_abi::PAGE_SIZE;
use dinoe_abi::errno::Errno;
use dinoe_abi::fcntl::{O_CLOEXEC, O_NONBLOCK, O_RDONLY};
use dinoe_abi::sysno::Sysno;
use dinoe_abi::time::REALTIME_EPOCH_NS;
use dinoe_cpu::CpuState;
use dinoe_kernel::epoll::{
    EPOLLERR, EPOLLET, EPOLLEXCLUSIVE, EPOLLHUP, EPOLLIN, EPOLLONESHOT, EPOLLOUT, EPOLLWAKEUP,
};
use dinoe_kernel::process::{BlockReason, ExitStatus, ProcessStatus, SignalDelivery};
use dinoe_kernel::vfs::MemFs;
use dinoe_kernel::{CloneOutcome, FdEntry, Kernel, Limits, SyscallOutcome};
use dinoe_mem::{GuestMemory, Prot};

const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x2_0000;
const AUX: u64 = DATA + 0x100;
const HEAP: u64 = 0x4_0000;

const CLONE_VM: u64 = 0x100;
const CLONE_FS: u64 = 0x200;
const CLONE_FILES: u64 = 0x400;
const CLONE_SIGHAND: u64 = 0x800;
const CLONE_THREAD: u64 = 0x1_0000;
const CLONE_SYSVSEM: u64 = 0x4_0000;
const CLONE_SETTLS: u64 = 0x8_0000;
const CLONE_PARENT_SETTID: u64 = 0x10_0000;
const CLONE_CHILD_CLEARTID: u64 = 0x20_0000;
const CLONE_DETACHED: u64 = 0x40_0000;
const CLONE_CHILD_SETTID: u64 = 0x100_0000;
const THREAD_FLAGS: u64 = CLONE_VM
    | CLONE_FS
    | CLONE_FILES
    | CLONE_SIGHAND
    | CLONE_THREAD
    | CLONE_SYSVSEM
    | CLONE_DETACHED;

const FUTEX_WAIT: u64 = 0;
const FUTEX_WAKE: u64 = 1;
const FUTEX_REQUEUE: u64 = 3;
const FUTEX_CMP_REQUEUE: u64 = 4;
const FUTEX_WAIT_BITSET: u64 = 9;
const FUTEX_WAKE_BITSET: u64 = 10;
const FUTEX_PRIVATE: u64 = 128;
const FUTEX_CLOCK_REALTIME: u64 = 256;

struct H {
    k: Kernel,
    cpu: CpuState,
    mem: GuestMemory,
}

fn setup_limits(limits: Limits) -> H {
    let mut fs = MemFs::new();
    fs.add_file("/etc/motd", b"welcome\n").unwrap();
    let mut mem = GuestMemory::new();
    mem.map(DATA, 4 * PAGE_SIZE, Prot::READ_WRITE).unwrap();
    H {
        k: Kernel::new(fs, b"".to_vec(), HEAP, limits, 7),
        cpu: CpuState::new(CODE, DATA + 0x3000),
        mem,
    }
}

fn setup() -> H {
    setup_limits(Limits::default())
}

fn neg(e: Errno) -> i64 {
    e.return_value()
}

impl H {
    fn call(&mut self, tid: u64, nr: Sysno, args: [u64; 6]) -> SyscallOutcome {
        self.cpu.set_pc(CODE);
        self.cpu.set_reg(8, nr.as_u64());
        for (i, arg) in args.iter().enumerate() {
            self.cpu.set_reg(i, *arg);
        }
        let pages = self.mem.page_count();
        self.k
            .service_syscall(tid, &mut self.cpu, &mut self.mem, pages)
    }
    fn ret(&self) -> i64 {
        self.cpu.reg(0) as i64
    }
    fn cstr(&mut self, addr: u64, text: &str) {
        self.mem.write(addr, text.as_bytes()).unwrap();
        self.mem.write(addr + text.len() as u64, &[0]).unwrap();
    }
    fn clone_thread(&mut self, tid: u64, parent_tid_ptr: u64, child_tid_ptr: u64) -> CloneOutcome {
        let flags = THREAD_FLAGS
            | CLONE_SETTLS
            | CLONE_PARENT_SETTID
            | CLONE_CHILD_CLEARTID
            | CLONE_CHILD_SETTID;
        let outcome = self.call(
            tid,
            Sysno::Clone,
            [
                flags,
                DATA + 0x3000,
                parent_tid_ptr,
                0x1234_5678,
                child_tid_ptr,
                0,
            ],
        );
        let SyscallOutcome::Clone(clone) = outcome else {
            panic!("expected thread clone, got {outcome:?}");
        };
        clone
    }
    fn call_ret(&mut self, tid: u64, nr: Sysno, args: [u64; 6]) -> i64 {
        assert_eq!(self.call(tid, nr, args), SyscallOutcome::Completed);
        self.ret()
    }
    fn call_with_pages(
        &mut self,
        tid: u64,
        nr: Sysno,
        args: [u64; 6],
        total_pages: usize,
    ) -> SyscallOutcome {
        self.cpu.set_pc(CODE);
        self.cpu.set_reg(8, nr.as_u64());
        for (i, arg) in args.iter().enumerate() {
            self.cpu.set_reg(i, *arg);
        }
        self.k
            .service_syscall(tid, &mut self.cpu, &mut self.mem, total_pages)
    }
    fn eventfd(&mut self, tid: u64, initial: u64, flags: u32) -> u32 {
        let r = self.call_ret(
            tid,
            Sysno::Eventfd2,
            [initial, u64::from(flags), 0, 0, 0, 0],
        );
        u32::try_from(r).unwrap_or_else(|_| panic!("eventfd returned {r}"))
    }
    fn epoll(&mut self, tid: u64, flags: u32) -> u32 {
        let r = self.call_ret(tid, Sysno::EpollCreate1, [u64::from(flags), 0, 0, 0, 0, 0]);
        u32::try_from(r).unwrap_or_else(|_| panic!("epoll_create1 returned {r}"))
    }
    fn epoll_ctl(
        &mut self,
        tid: u64,
        epfd: u32,
        op: u32,
        fd: u32,
        event: Option<(u32, u64)>,
    ) -> i64 {
        let ptr = if let Some((events, data)) = event {
            let addr = AUX + 0x200;
            let mut raw = [0u8; 16];
            raw[0..4].copy_from_slice(&events.to_le_bytes());
            raw[8..16].copy_from_slice(&data.to_le_bytes());
            self.mem.write(addr, &raw).unwrap();
            addr
        } else {
            0
        };
        self.call_ret(
            tid,
            Sysno::EpollCtl,
            [u64::from(epfd), u64::from(op), u64::from(fd), ptr, 0, 0],
        )
    }
    fn epoll_event_at(&self, addr: u64) -> (u32, u64) {
        let raw = self.mem.read(addr, 16).unwrap();
        let events = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        let data = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        (events, data)
    }
    fn pipe(&mut self, tid: u64, flags: u32) -> (u32, u32) {
        let addr = AUX + 0x300;
        let r = self.call_ret(tid, Sysno::Pipe2, [addr, u64::from(flags), 0, 0, 0, 0]);
        assert_eq!(r, 0);
        let raw = self.mem.read(addr, 8).unwrap();
        (
            u32::from_le_bytes(raw[0..4].try_into().unwrap()),
            u32::from_le_bytes(raw[4..8].try_into().unwrap()),
        )
    }
}

fn expect_thread_clone(outcome: &SyscallOutcome, tid: u64, tgid: u64) -> &CloneOutcome {
    let SyscallOutcome::Clone(clone) = outcome else {
        panic!("expected clone outcome, got {outcome:?}");
    };
    assert_eq!(clone.child_tid, tid);
    assert_eq!(clone.tgid, tgid);
    assert!(clone.shared_vm);
    clone
}

fn expect_fork(outcome: SyscallOutcome, child_tid: u64) {
    let SyscallOutcome::Clone(clone) = outcome else {
        panic!("expected clone outcome, got {outcome:?}");
    };
    assert_eq!(clone.child_tid, child_tid);
    assert_eq!(clone.tgid, child_tid);
    assert!(!clone.shared_vm);
}

#[test]
fn clone_thread_identity_tls_limits_clear_tid_and_validation() {
    let mut h = setup();
    // Configure an alternate stack on the leader; CLONE_VM clears it in child.
    let ss = AUX + 0x400;
    let mut ss_bytes = [0u8; 24];
    ss_bytes[0..8].copy_from_slice(&(DATA + 0x800).to_le_bytes());
    ss_bytes[16..24].copy_from_slice(&0x2000u64.to_le_bytes());
    h.mem.write(ss, &ss_bytes).unwrap();
    assert_eq!(h.call_ret(1, Sysno::Sigaltstack, [ss, 0, 0, 0, 0, 0]), 0);
    assert_eq!(h.k.thread(1).unwrap().signal.altstack_sp, DATA + 0x800);

    // Inherit a blocked signal mask, but never private pending signals.
    let mask = (1u64 << 9).to_le_bytes();
    let mask_ptr = AUX + 0x430;
    h.mem.write(mask_ptr, &mask).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::RtSigprocmask, [2, mask_ptr, 0, 8, 0, 0]),
        0
    );
    h.k.raise_thread_signal(1, 10).unwrap();

    let parent_ptr = AUX + 0x440;
    let child_ptr = AUX + 0x448;
    let outcome = h.call(
        1,
        Sysno::Clone,
        [
            THREAD_FLAGS
                | CLONE_SETTLS
                | CLONE_PARENT_SETTID
                | CLONE_CHILD_CLEARTID
                | CLONE_CHILD_SETTID,
            DATA + 0x3000,
            parent_ptr,
            0x1234_5678,
            child_ptr,
            0,
        ],
    );
    let clone = expect_thread_clone(&outcome, 2, 1).clone();
    assert_eq!(h.ret(), 2);
    assert_eq!(h.cpu.pc(), CODE + 4);
    assert_eq!(clone.child_stack, Some(DATA + 0x3000));
    assert_eq!(clone.child_tls, Some(0x1234_5678));
    assert_eq!(clone.child_set_tid, Some(child_ptr));
    assert_eq!(h.mem.read_u32(parent_ptr).unwrap(), 2);
    assert_eq!(h.k.process_count(), 1);
    assert_eq!(h.k.thread_count(), 2);
    let child = h.k.thread(2).unwrap();
    assert_eq!(child.tgid, 1);
    assert_eq!(child.signal.blocked, 1u64 << 9);
    assert_eq!(child.signal.pending, 0);
    assert_eq!(child.signal.altstack_sp, 0);
    assert_eq!(child.signal.altstack_flags, 2);
    assert_eq!(child.clear_child_tid, child_ptr);

    // getpid -> TGID, gettid -> TID, set_tid_address changes clear_child_tid.
    assert_eq!(h.call_ret(2, Sysno::Getpid, [0; 6]), 1);
    assert_eq!(h.call_ret(2, Sysno::Gettid, [0; 6]), 2);
    assert_eq!(h.call_ret(2, Sysno::Getppid, [0; 6]), 0);
    let new_clear = AUX + 0x450;
    h.mem.write_u32(new_clear, 77).unwrap();
    assert_eq!(
        h.call_ret(2, Sysno::SetTidAddress, [new_clear, 0, 0, 0, 0, 0]),
        2
    );
    assert_eq!(h.k.thread(2).unwrap().clear_child_tid, new_clear);

    // Thread exit removes only the child and clears its tid futex word.
    assert_eq!(
        h.call(2, Sysno::Exit, [7, 0, 0, 0, 0, 0]),
        SyscallOutcome::Exited
    );
    assert_eq!(h.mem.read_u32(new_clear).unwrap(), 0);
    assert_eq!(h.k.thread_count(), 1);
    assert_eq!(h.k.process_count(), 1);
    assert_eq!(h.k.process(1).unwrap().status, ProcessStatus::Running);
    assert!(h.k.thread(2).is_none());

    // Flag validation and unsupported sharing combinations.
    assert_eq!(
        h.call_ret(1, Sysno::Clone, [CLONE_SIGHAND | 17, 0, 0, 0, 0, 0]),
        neg(Errno::Inval)
    );
    assert_eq!(
        h.call_ret(
            1,
            Sysno::Clone,
            [CLONE_THREAD | CLONE_VM | 17, 0, 0, 0, 0, 0]
        ),
        neg(Errno::Inval)
    );
    let no_files = (THREAD_FLAGS & !CLONE_FILES) | CLONE_PARENT_SETTID | CLONE_CHILD_SETTID;
    assert_eq!(
        h.call(
            1,
            Sysno::Clone,
            [no_files, DATA + 0x3000, parent_ptr, 0, child_ptr, 0]
        ),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::NoSys));
    assert!(h.k.unsupported_syscalls().contains(&220));
    assert_eq!(
        h.call_ret(1, Sysno::Clone, [THREAD_FLAGS, DATA + 0x3008, 0, 0, 0, 0]),
        neg(Errno::Inval)
    );
    assert_eq!(
        h.call_ret(
            1,
            Sysno::Clone,
            [
                THREAD_FLAGS | CLONE_PARENT_SETTID,
                DATA + 0x3000,
                0,
                0,
                0,
                0
            ]
        ),
        neg(Errno::Fault)
    );
    assert_eq!(
        h.call_ret(
            1,
            Sysno::Clone,
            [THREAD_FLAGS | CLONE_CHILD_SETTID, DATA + 0x3000, 0, 0, 0, 0]
        ),
        neg(Errno::Fault)
    );
    assert_eq!(h.k.thread_count(), 1);

    // Thread limit is enforced independently from the process limit.
    let mut tiny = setup_limits(Limits {
        max_threads: 1,
        ..Limits::default()
    });
    assert_eq!(
        tiny.call_ret(1, Sysno::Clone, [THREAD_FLAGS, DATA + 0x3000, 0, 0, 0, 0]),
        neg(Errno::Again)
    );
    assert_eq!(tiny.k.thread_count(), 1);
}

#[test]
fn thread_exit_group_leader_exit_wait_lifecycle_and_exec_rekey() {
    // Leader exits while a sibling lives; group becomes zombie only on last exit.
    let mut h = setup();
    let _ = h.clone_thread(1, AUX, AUX + 8);
    assert_eq!(
        h.call(1, Sysno::Exit, [5, 0, 0, 0, 0, 0]),
        SyscallOutcome::Exited
    );
    assert_eq!(h.k.process(1).unwrap().status, ProcessStatus::Running);
    assert_eq!(
        h.k.process(1).unwrap().leader_exit_status,
        Some(ExitStatus::Exited(5))
    );
    assert_eq!(h.k.thread_count(), 1);
    assert_eq!(
        h.call(2, Sysno::Exit, [3, 0, 0, 0, 0, 0]),
        SyscallOutcome::Exited
    );
    assert_eq!(
        h.k.process(1).unwrap().status,
        ProcessStatus::Zombie {
            status: ExitStatus::Exited(5)
        }
    );
    assert_eq!(h.k.exit_code(), Some(5));
    assert_eq!(h.k.thread_count(), 0);

    // exit_group from a non-leader thread terminates every thread.
    let mut h = setup();
    let _ = h.clone_thread(1, AUX, AUX + 8);
    assert_eq!(
        h.call(2, Sysno::ExitGroup, [9, 0, 0, 0, 0, 0]),
        SyscallOutcome::Exited
    );
    assert_eq!(
        h.k.process(1).unwrap().status,
        ProcessStatus::Zombie {
            status: ExitStatus::Exited(9)
        }
    );
    assert_eq!(h.k.exit_code(), Some(9));
    assert_eq!(h.k.thread_count(), 0);

    // wait4 does not report a process until all of its threads terminate.
    let mut h = setup();
    expect_fork(h.call(1, Sysno::Clone, [17, 0, 0, 0, 0, 0]), 2);
    let outcome = h.call(
        2,
        Sysno::Clone,
        [
            THREAD_FLAGS | CLONE_PARENT_SETTID | CLONE_CHILD_SETTID,
            DATA + 0x3000,
            AUX + 0x20,
            0,
            AUX + 0x28,
            0,
        ],
    );
    expect_thread_clone(&outcome, 3, 2);
    assert_eq!(h.call_ret(1, Sysno::Wait4, [2, AUX + 0x30, 1, 0, 0, 0]), 0);
    assert_eq!(
        h.call(2, Sysno::Exit, [4, 0, 0, 0, 0, 0]),
        SyscallOutcome::Exited
    );
    assert_eq!(h.k.process(2).unwrap().status, ProcessStatus::Running);
    assert_eq!(h.call_ret(1, Sysno::Wait4, [2, AUX + 0x30, 1, 0, 0, 0]), 0);
    assert_eq!(
        h.call(3, Sysno::Exit, [6, 0, 0, 0, 0, 0]),
        SyscallOutcome::Exited
    );
    assert_eq!(
        h.k.process(2).unwrap().status,
        ProcessStatus::Zombie {
            status: ExitStatus::Exited(4)
        }
    );
    assert_eq!(h.call_ret(1, Sysno::Wait4, [2, AUX + 0x30, 1, 0, 0, 0]), 2);
    assert_eq!(h.mem.read_u32(AUX + 0x30).unwrap(), 4 << 8);

    // Successful exec from a non-leader kills siblings, closes CLOEXEC fds,
    // resets caught handlers/altstack and rekeys the caller to TID == TGID.
    let mut h = setup();
    let act = AUX + 0x500;
    let mut caught = [0u8; 32];
    caught[0..8].copy_from_slice(&(CODE + 0x180).to_le_bytes());
    caught[8..16].copy_from_slice(&0x0400_0000u64.to_le_bytes());
    caught[16..24].copy_from_slice(&(CODE + 0x280).to_le_bytes());
    h.mem.write(act, &caught).unwrap();
    assert_eq!(h.call_ret(1, Sysno::RtSigaction, [10, act, 0, 8, 0, 0]), 0);
    let mut ignored = [0u8; 32];
    ignored[0..8].copy_from_slice(&1u64.to_le_bytes());
    h.mem.write(act, &ignored).unwrap();
    assert_eq!(h.call_ret(1, Sysno::RtSigaction, [12, act, 0, 8, 0, 0]), 0);
    let _ = h.clone_thread(1, AUX + 0x10, AUX + 0x18);
    // Install altstack on child thread and create CLOEXEC pipe from child.
    let ss = AUX + 0x400;
    let mut ss_bytes = [0u8; 24];
    ss_bytes[0..8].copy_from_slice(&(DATA + 0x800).to_le_bytes());
    ss_bytes[16..24].copy_from_slice(&0x2000u64.to_le_bytes());
    h.mem.write(ss, &ss_bytes).unwrap();
    assert_eq!(h.call_ret(2, Sysno::Sigaltstack, [ss, 0, 0, 0, 0, 0]), 0);
    let (rfd, wfd) = h.pipe(2, O_CLOEXEC);
    // Non-CLOEXEC file descriptor survives.
    h.cstr(AUX + 0x600, "/etc/motd");
    let keep_fd = h.call_ret(
        2,
        Sysno::Openat,
        [(-100i64) as u64, AUX + 0x600, u64::from(O_RDONLY), 0, 0, 0],
    );
    let new_tid = h.k.on_exec_success(2, HEAP + 0x2000, &mut h.mem).unwrap();
    assert_eq!(new_tid, 1);
    assert_eq!(h.k.active_tid(), 1);
    assert_eq!(h.k.thread_count(), 1);
    assert!(h.k.thread(2).is_none());
    let proc = h.k.process(1).unwrap();
    assert_eq!(proc.heap_start, HEAP + 0x2000);
    assert_eq!(proc.heap_end, HEAP + 0x2000);
    assert!(!proc.actions.contains_key(&10));
    assert_eq!(proc.action(12).handler, 1);
    assert!(!proc.fds.contains_key(&rfd));
    assert!(!proc.fds.contains_key(&wfd));
    assert!(proc.fds.contains_key(&(keep_fd as u32)));
    assert!(proc.cloexec.is_empty());
    assert!(h.k.pipes().is_empty());
    let thread = h.k.thread(1).unwrap();
    assert_eq!(thread.tgid, 1);
    assert_eq!(thread.signal.altstack_flags, 2);
    assert_eq!(thread.clear_child_tid, 0);
}

#[test]
fn thread_signal_selection_private_pending_interrupt_and_group_death() {
    let mut h = setup();
    let _ = h.clone_thread(1, AUX, AUX + 8);
    // Share a caught handler between both threads.
    let act = AUX + 0x500;
    let mut handler = [0u8; 32];
    let handler_addr = CODE + 0x180;
    let restorer = CODE + 0x280;
    handler[0..8].copy_from_slice(&handler_addr.to_le_bytes());
    handler[8..16].copy_from_slice(&0x0400_0000u64.to_le_bytes());
    handler[16..24].copy_from_slice(&restorer.to_le_bytes());
    h.mem.write(act, &handler).unwrap();
    assert_eq!(h.call_ret(1, Sysno::RtSigaction, [12, act, 0, 8, 0, 0]), 0);
    assert_eq!(h.call_ret(1, Sysno::RtSigaction, [10, act, 0, 8, 0, 0]), 0);

    // Process-directed SIGUSR2: blocked in thread 1, deliverable in thread 2.
    let mask = (1u64 << 11).to_le_bytes();
    let mask_ptr = AUX + 0x540;
    h.mem.write(mask_ptr, &mask).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::RtSigprocmask, [2, mask_ptr, 0, 8, 0, 0]),
        0
    );
    h.k.raise_signal(1, 12).unwrap();
    assert_ne!(h.k.process(1).unwrap().shared_pending & (1u64 << 11), 0);
    assert!(!h.k.has_deliverable_signal(1));
    assert!(h.k.has_deliverable_signal(2));
    assert_eq!(
        h.k.deliver_pending_signal(2, &mut h.cpu, &mut h.mem),
        SignalDelivery::Handled
    );
    assert_eq!(h.k.process(1).unwrap().shared_pending & (1u64 << 11), 0);
    assert_eq!(h.cpu.pc(), handler_addr);
    assert_eq!(h.cpu.reg(0), 12);
    assert_eq!(h.k.thread(2).unwrap().signal.blocked, 1u64 << 11);

    // Thread-directed SIGUSR1 via tgkill goes only to thread 2.
    assert_eq!(h.call_ret(1, Sysno::Tgkill, [1, 2, 10, 0, 0, 0]), 0);
    assert_ne!(h.k.thread(2).unwrap().signal.pending & (1u64 << 9), 0);
    assert!(!h.k.has_deliverable_signal(1));
    assert_eq!(
        h.call_ret(1, Sysno::Tgkill, [1, 99, 10, 0, 0, 0]),
        neg(Errno::Srch)
    );

    // A blocked futex waiter with a private pending signal is interrupted
    // with EINTR and gets a frame on the blocked thread; saved PC is advanced
    // past svc and x0 is -EINTR.
    let word = AUX + 0x580;
    h.mem.write_u32(word, 0).unwrap();
    assert_eq!(
        h.call(2, Sysno::Futex, [word, FUTEX_WAIT, 0, 0, 0, 0]),
        SyscallOutcome::Blocked
    );
    assert!(matches!(
        h.k.thread(2).unwrap().blocked,
        Some(BlockReason::FutexWait { .. })
    ));
    assert!(h.k.has_deliverable_signal(2));
    assert_eq!(
        h.k.deliver_pending_signal(2, &mut h.cpu, &mut h.mem),
        SignalDelivery::Handled
    );
    let thread = h.k.thread(2).unwrap();
    assert!(thread.blocked.is_none());
    assert!(!thread.retry_syscall);
    let frame = h.cpu.sp();
    assert_eq!(h.cpu.pc(), handler_addr);
    assert_eq!(h.cpu.reg(0), 10);
    assert_eq!(h.cpu.reg(1), frame);
    assert_eq!(
        h.mem.read_u64(frame + 128 + 176 + 8).unwrap() as i64,
        neg(Errno::Intr)
    );
    assert_eq!(h.mem.read_u64(frame + 128 + 176 + 264).unwrap(), CODE + 4);

    // SIGCHLD queued on the parent only when a forked child group dies, and
    // only when a handler is installed (default-ignore discards it).
    let mut h = setup();
    let mut chld = [0u8; 32];
    chld[0..8].copy_from_slice(&handler_addr.to_le_bytes());
    chld[8..16].copy_from_slice(&0x0400_0000u64.to_le_bytes());
    chld[16..24].copy_from_slice(&restorer.to_le_bytes());
    h.mem.write(act, &chld).unwrap();
    assert_eq!(h.call_ret(1, Sysno::RtSigaction, [17, act, 0, 8, 0, 0]), 0);
    expect_fork(h.call(1, Sysno::Clone, [17, 0, 0, 0, 0, 0]), 2);
    assert_eq!(
        h.call(2, Sysno::Exit, [0, 0, 0, 0, 0, 0]),
        SyscallOutcome::Exited
    );
    assert_ne!(h.k.process(1).unwrap().shared_pending & (1u64 << 16), 0);
    assert!(h.k.has_deliverable_signal(1));
    assert_eq!(
        h.k.deliver_pending_signal(1, &mut h.cpu, &mut h.mem),
        SignalDelivery::Handled
    );
    assert_eq!(h.k.process(1).unwrap().shared_pending & (1u64 << 16), 0);

    // Default-fatal signal kills the entire thread group.
    let mut h = setup();
    let _ = h.clone_thread(1, AUX, AUX + 8);
    h.k.raise_thread_signal(2, 15).unwrap();
    assert_eq!(
        h.k.deliver_pending_signal(2, &mut h.cpu, &mut h.mem),
        SignalDelivery::Terminated
    );
    assert_eq!(
        h.k.process(1).unwrap().status,
        ProcessStatus::Zombie {
            status: ExitStatus::Signaled(15)
        }
    );
    assert_eq!(h.k.exit_code(), Some(143));
    assert_eq!(h.k.thread_count(), 0);
}

#[test]
fn futex_wait_wake_bitset_timeout_requeue_and_errors() {
    let mut h = setup();
    let _ = h.clone_thread(1, AUX + 0x10, AUX + 0x18);
    let word = AUX + 0x600;
    let word2 = AUX + 0x604;
    h.mem.write_u32(word, 0).unwrap();

    // Mismatched expected value fails immediately with EAGAIN.
    assert_eq!(
        h.call_ret(1, Sysno::Futex, [word, FUTEX_WAIT, 1, 0, 0, 0]),
        neg(Errno::Again)
    );

    // Basic wait/wake: wake returns number woken, waiter returns 0 without
    // rechecking the word (futex_woken fast path).
    assert_eq!(
        h.call(1, Sysno::Futex, [word, FUTEX_WAIT, 0, 0, 0, 0]),
        SyscallOutcome::Blocked
    );
    assert!(matches!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::FutexWait { .. })
    ));
    assert_eq!(
        h.call_ret(2, Sysno::Futex, [word, FUTEX_WAKE, 1, 0, 0, 0]),
        1
    );
    assert!(h.k.thread(1).unwrap().blocked.is_none());
    assert!(h.k.thread(1).unwrap().futex_woken);
    assert_eq!(
        h.call_ret(1, Sysno::Futex, [word, FUTEX_WAIT, 0, 0, 0, 0]),
        0
    );
    assert!(!h.k.thread(1).unwrap().futex_woken);
    assert_eq!(
        h.call_ret(1, Sysno::Futex, [word, FUTEX_WAKE, 4, 0, 0, 0]),
        0
    );

    // Bitsets: only waiters matching the wake bitset are woken.
    let _ = h.clone_thread(1, AUX + 0x20, AUX + 0x28);
    assert_eq!(
        h.call(
            2,
            Sysno::Futex,
            [word, FUTEX_WAIT_BITSET | FUTEX_PRIVATE, 0, 0, 0, 0b10]
        ),
        SyscallOutcome::Blocked
    );
    assert_eq!(
        h.call(3, Sysno::Futex, [word, FUTEX_WAIT_BITSET, 0, 0, 0, 0b10]),
        SyscallOutcome::Blocked
    );
    assert_eq!(
        h.call_ret(1, Sysno::Futex, [word, FUTEX_WAKE_BITSET, 8, 0, 0, 0b01]),
        0
    );
    assert_eq!(
        h.call_ret(1, Sysno::Futex, [word, FUTEX_WAKE_BITSET, 1, 0, 0, 0b10]),
        1
    );
    assert!(h.k.thread(2).unwrap().futex_woken);
    assert!(h.k.thread(3).unwrap().blocked.is_some());
    assert_eq!(
        h.call_ret(2, Sysno::Futex, [word, FUTEX_WAIT_BITSET, 0, 0, 0, 0b10]),
        0
    );

    // Requeue moves the remaining waiter to uaddr2 and returns the total
    // number woken/requeued.
    h.mem.write_u32(word2, 0).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::Futex, [word, FUTEX_REQUEUE, 0, 1, word2, 0]),
        1
    );
    assert!(matches!(
        h.k.thread(3).unwrap().blocked,
        Some(BlockReason::FutexWait { key, .. }) if key.addr == word2
    ));
    assert_eq!(
        h.call_ret(1, Sysno::Futex, [word, FUTEX_WAKE, 1, 0, 0, 0]),
        0
    );
    assert_eq!(
        h.call_ret(1, Sysno::Futex, [word2, FUTEX_WAKE, 1, 0, 0, 0]),
        1
    );
    assert_eq!(
        h.call_ret(3, Sysno::Futex, [word2, FUTEX_WAIT_BITSET, 0, 0, 0, 0b10]),
        0
    );

    // CMP_REQUEUE compares val3 before waking/requeueing.
    assert_eq!(
        h.call(2, Sysno::Futex, [word, FUTEX_WAIT, 0, 0, 0, 0]),
        SyscallOutcome::Blocked
    );
    h.mem.write_u32(word, 5).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::Futex, [word, FUTEX_CMP_REQUEUE, 0, 1, word2, 0]),
        neg(Errno::Again)
    );
    assert_eq!(
        h.call_ret(1, Sysno::Futex, [word, FUTEX_CMP_REQUEUE, 0, 1, word2, 5]),
        1
    );
    assert!(matches!(
        h.k.thread(2).unwrap().blocked,
        Some(BlockReason::FutexWait { key, .. }) if key.addr == word2
    ));
    assert_eq!(
        h.call_ret(1, Sysno::Futex, [word2, FUTEX_WAKE, 1, 0, 0, 0]),
        1
    );
    assert_eq!(
        h.call_ret(2, Sysno::Futex, [word2, FUTEX_WAIT, 0, 0, 0, 0]),
        0
    );

    // Relative timeout: immediate zero timeout and virtual-clock timeout.
    let mut h = setup();
    let ts = AUX + 0x620;
    h.mem.write_u32(word, 0).unwrap();
    h.mem.write(ts, &[0u8; 16]).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::Futex, [word, FUTEX_WAIT, 0, ts, 0, 0]),
        neg(Errno::TimedOut)
    );
    assert_eq!(
        h.call_ret(1, Sysno::Futex, [word, FUTEX_WAIT, 1, ts, 0, 0]),
        neg(Errno::Again)
    );
    let mut one_second = [0u8; 16];
    one_second[0..8].copy_from_slice(&1i64.to_le_bytes());
    h.mem.write(ts, &one_second).unwrap();
    assert_eq!(
        h.call(1, Sysno::Futex, [word, FUTEX_WAIT, 0, ts, 0, 0]),
        SyscallOutcome::Blocked
    );
    assert!(matches!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::FutexWait {
            deadline: Some(1_000_000_000),
            ..
        })
    ));
    assert!(h.k.advance_next_deadline());
    h.k.poll_wakeups();
    assert_eq!(h.k.thread(1).unwrap().blocked, None);
    assert!(h.k.thread(1).unwrap().retry_timed_out);
    assert_eq!(
        h.call_ret(1, Sysno::Futex, [word, FUTEX_WAIT, 0, ts, 0, 0]),
        neg(Errno::TimedOut)
    );
    assert!(!h.k.thread(1).unwrap().retry_timed_out);

    // WAIT_BITSET timeout is absolute (monotonic by default).
    // The virtual clock is now 1s after the deadline advance above.
    let mut past = [0u8; 16];
    past[8..16].copy_from_slice(&1i64.to_le_bytes()); // 1ns, before clock=1s
    h.mem.write(ts, &past).unwrap();
    assert_eq!(
        h.call_ret(
            1,
            Sysno::Futex,
            [word, FUTEX_WAIT_BITSET, 0, ts, 0, u64::from(u32::MAX)]
        ),
        neg(Errno::TimedOut)
    );
    // CLOCK_REALTIME is only valid with WAIT_BITSET in M2b1; plain WAIT with
    // it must fail with ENOSYS (and be recorded as unsupported), not silently
    // treat it as a relative wait.
    h.mem.write(ts, &[0u8; 16]).unwrap();
    assert_eq!(
        h.call_ret(
            1,
            Sysno::Futex,
            [word, FUTEX_WAIT | FUTEX_CLOCK_REALTIME, 0, ts, 0, 0]
        ),
        neg(Errno::NoSys)
    );
    assert!(h.k.unsupported_syscalls().contains(&98));

    // WAIT_BITSET + CLOCK_REALTIME takes an absolute realtime deadline; the
    // kernel converts it to a virtual monotonic deadline (clock is 1s here).
    let mut realtime_deadline = [0u8; 16];
    let absolute_ns = REALTIME_EPOCH_NS + 2_000_000_000;
    realtime_deadline[0..8].copy_from_slice(&((absolute_ns / 1_000_000_000) as i64).to_le_bytes());
    realtime_deadline[8..16].copy_from_slice(&((absolute_ns % 1_000_000_000) as i64).to_le_bytes());
    h.mem.write(ts, &realtime_deadline).unwrap();
    assert_eq!(
        h.call(
            1,
            Sysno::Futex,
            [
                word,
                FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME,
                0,
                ts,
                0,
                u64::from(u32::MAX)
            ]
        ),
        SyscallOutcome::Blocked
    );
    assert!(matches!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::FutexWait {
            deadline: Some(2_000_000_000),
            ..
        })
    ));
    assert!(h.k.advance_next_deadline());
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().retry_timed_out);
    assert_eq!(
        h.call_ret(
            1,
            Sysno::Futex,
            [
                word,
                FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME,
                0,
                ts,
                0,
                u64::from(u32::MAX)
            ]
        ),
        neg(Errno::TimedOut)
    );
    assert!(!h.k.thread(1).unwrap().retry_timed_out);
    // An absolute realtime deadline already in the past times out immediately.
    let mut past_realtime = [0u8; 16];
    let past_ns = REALTIME_EPOCH_NS + 500_000_000;
    past_realtime[0..8].copy_from_slice(&((past_ns / 1_000_000_000) as i64).to_le_bytes());
    past_realtime[8..16].copy_from_slice(&((past_ns % 1_000_000_000) as i64).to_le_bytes());
    h.mem.write(ts, &past_realtime).unwrap();
    assert_eq!(
        h.call_ret(
            1,
            Sysno::Futex,
            [word, FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME, 0, ts, 0, 1]
        ),
        neg(Errno::TimedOut)
    );
    assert_eq!(
        h.call(
            1,
            Sysno::Futex,
            [word, FUTEX_WAKE | FUTEX_CLOCK_REALTIME, 1, 0, 0, 0]
        ),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::NoSys));

    // Requeue validates uaddr2 and requires it to be writable.
    let ro_word = DATA + 0x8000;
    h.mem.map(ro_word, PAGE_SIZE, Prot::READ_WRITE).unwrap();
    h.mem.write_u32(ro_word, 0).unwrap();
    h.mem.protect(ro_word, PAGE_SIZE, Prot::READ).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::Futex, [word, FUTEX_REQUEUE, 1, 1, ro_word, 0]),
        neg(Errno::Acces)
    );
    h.mem.protect(ro_word, PAGE_SIZE, Prot::READ_WRITE).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::Futex, [word, FUTEX_REQUEUE, 1, 1, ro_word, 0]),
        0
    );

    // Argument validation errors.
    assert_eq!(
        h.call_ret(1, Sysno::Futex, [word + 1, FUTEX_WAIT, 0, 0, 0, 0]),
        neg(Errno::Inval)
    );
    assert_eq!(
        h.call_ret(1, Sysno::Futex, [0, FUTEX_WAIT, 0, 0, 0, 0]),
        neg(Errno::Fault)
    );
    assert_eq!(
        h.call_ret(1, Sysno::Futex, [word, FUTEX_WAIT_BITSET, 0, 0, 0, 0]),
        neg(Errno::Inval)
    );
    assert_eq!(
        h.call_ret(1, Sysno::Futex, [word, FUTEX_WAKE_BITSET, 1, 0, 0, 0]),
        neg(Errno::Inval)
    );
    let mut negative = [0u8; 16];
    negative[0..8].copy_from_slice(&(-1i64).to_le_bytes());
    h.mem.write(ts, &negative).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::Futex, [word, FUTEX_WAIT, 0, ts, 0, 0]),
        neg(Errno::Inval)
    );
    let mut bad_nsec = [0u8; 16];
    bad_nsec[8..16].copy_from_slice(&1_000_000_000i64.to_le_bytes());
    h.mem.write(ts, &bad_nsec).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::Futex, [word, FUTEX_WAIT, 0, ts, 0, 0]),
        neg(Errno::Inval)
    );
    assert_eq!(
        h.call_ret(1, Sysno::Futex, [word, FUTEX_WAIT, 0, 0x10, 0, 0]),
        neg(Errno::Fault)
    );
    assert_eq!(
        h.call_ret(1, Sysno::Futex, [word, 6, 0, 0, 0, 0]), // FUTEX_LOCK_PI
        neg(Errno::NoSys)
    );
    assert_eq!(
        h.call_ret(1, Sysno::Futex, [word, FUTEX_REQUEUE, 0, 1, word + 2, 0]),
        neg(Errno::Inval)
    );
}

const EFD_SEMAPHORE: u32 = 1;

#[test]
fn eventfd_semantics_blocking_refcounts_poll_and_limits() {
    let mut h = setup();
    let _ = h.clone_thread(1, AUX + 0x10, AUX + 0x18);
    let buf = AUX + 0x600;
    let ts = AUX + 0x720;
    let pfd = AUX + 0x700;

    let efd = h.eventfd(1, 3, 0);
    assert_eq!(efd, 3);
    assert_eq!(
        h.call_ret(1, Sysno::Fcntl, [u64::from(efd), 3, 0, 0, 0, 0]),
        2
    );
    assert_eq!(
        h.call_ret(1, Sysno::Read, [u64::from(efd), buf, 8, 0, 0, 0]),
        8
    );
    assert_eq!(h.mem.read_u64(buf).unwrap(), 3);

    // Empty blocking eventfd read wakes after another thread writes.
    assert_eq!(
        h.call(1, Sysno::Read, [u64::from(efd), buf, 8, 0, 0, 0]),
        SyscallOutcome::Blocked
    );
    assert!(matches!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::EventFdRead { .. })
    ));
    h.mem.write_u64(buf, 5).unwrap();
    assert_eq!(
        h.call_ret(2, Sysno::Write, [u64::from(efd), buf, 8, 0, 0, 0]),
        8
    );
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().blocked.is_none());
    assert_eq!(
        h.call_ret(1, Sysno::Read, [u64::from(efd), buf, 8, 0, 0, 0]),
        8
    );
    assert_eq!(h.mem.read_u64(buf).unwrap(), 5);
    // Count > 8 still transfers exactly 8 bytes.
    h.mem.write_u64(buf, 9).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::Write, [u64::from(efd), buf, 16, 0, 0, 0]),
        8
    );
    assert_eq!(
        h.call_ret(1, Sysno::Read, [u64::from(efd), buf, 16, 0, 0, 0]),
        8
    );
    assert_eq!(h.mem.read_u64(buf).unwrap(), 9);
    // Size and value validation.
    assert_eq!(
        h.call_ret(1, Sysno::Read, [u64::from(efd), buf, 4, 0, 0, 0]),
        neg(Errno::Inval)
    );
    assert_eq!(
        h.call_ret(1, Sysno::Write, [u64::from(efd), buf, 4, 0, 0, 0]),
        neg(Errno::Inval)
    );
    h.mem.write_u64(buf, u64::MAX).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::Write, [u64::from(efd), buf, 8, 0, 0, 0]),
        neg(Errno::Inval)
    );
    assert_eq!(
        h.call_ret(1, Sysno::Lseek, [u64::from(efd), 0, 0, 0, 0, 0]),
        neg(Errno::SPipe)
    );

    // Nonblocking + CLOEXEC flags, shared status across dup, F_SETFL.
    let nfd = h.eventfd(1, 0, O_NONBLOCK | O_CLOEXEC);
    assert_eq!(nfd, 4);
    assert!(h.k.process(1).unwrap().cloexec.contains(&nfd));
    assert_eq!(
        h.call_ret(1, Sysno::Read, [u64::from(nfd), buf, 8, 0, 0, 0]),
        neg(Errno::Again)
    );
    assert_ne!(
        h.call_ret(1, Sysno::Fcntl, [u64::from(nfd), 3, 0, 0, 0, 0]) & i64::from(O_NONBLOCK),
        0
    );
    let dupfd = u32::try_from(h.call_ret(1, Sysno::Dup, [u64::from(nfd), 0, 0, 0, 0, 0])).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::Fcntl, [u64::from(dupfd), 4, 0, 0, 0, 0]),
        0
    );
    assert_eq!(
        h.call_ret(1, Sysno::Fcntl, [u64::from(nfd), 3, 0, 0, 0, 0]) & i64::from(O_NONBLOCK),
        0
    );
    assert_eq!(
        h.call(1, Sysno::Read, [u64::from(nfd), buf, 8, 0, 0, 0]),
        SyscallOutcome::Blocked
    );
    h.mem.write_u64(buf, 7).unwrap();
    assert_eq!(
        h.call_ret(2, Sysno::Write, [u64::from(dupfd), buf, 8, 0, 0, 0]),
        8
    );
    h.k.poll_wakeups();
    assert_eq!(
        h.call_ret(1, Sysno::Read, [u64::from(nfd), buf, 8, 0, 0, 0]),
        8
    );
    assert_eq!(h.mem.read_u64(buf).unwrap(), 7);

    // EFD_SEMAPHORE reads return 1 and decrement.
    let sfd = h.eventfd(1, 1, EFD_SEMAPHORE);
    assert_eq!(
        h.call_ret(1, Sysno::Read, [u64::from(sfd), buf, 8, 0, 0, 0]),
        8
    );
    assert_eq!(h.mem.read_u64(buf).unwrap(), 1);
    h.mem.write_u64(buf, 4).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::Write, [u64::from(sfd), buf, 8, 0, 0, 0]),
        8
    );
    assert_eq!(
        h.call_ret(1, Sysno::Read, [u64::from(sfd), buf, 8, 0, 0, 0]),
        8
    );
    assert_eq!(h.mem.read_u64(buf).unwrap(), 1);

    // Overflow behavior: max counter value, nonblocking EAGAIN, zero write.
    let ofd = h.eventfd(1, 0, O_NONBLOCK);
    h.mem.write_u64(buf, u64::MAX - 1).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::Write, [u64::from(ofd), buf, 8, 0, 0, 0]),
        8
    );
    h.mem.write_u64(buf, 1).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::Write, [u64::from(ofd), buf, 8, 0, 0, 0]),
        neg(Errno::Again)
    );
    h.mem.write_u64(buf, 0).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::Write, [u64::from(ofd), buf, 8, 0, 0, 0]),
        8
    );
    assert_eq!(
        h.call_ret(1, Sysno::Read, [u64::from(ofd), buf, 8, 0, 0, 0]),
        8
    );
    assert_eq!(h.mem.read_u64(buf).unwrap(), u64::MAX - 1);

    // Blocking overflow write wakes after another thread reads.
    let bfd = h.eventfd(1, 0, 0);
    h.mem.write_u64(buf, u64::MAX - 1).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::Write, [u64::from(bfd), buf, 8, 0, 0, 0]),
        8
    );
    h.mem.write_u64(buf, 1).unwrap();
    assert_eq!(
        h.call(1, Sysno::Write, [u64::from(bfd), buf, 8, 0, 0, 0]),
        SyscallOutcome::Blocked
    );
    assert!(matches!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::EventFdWrite { value: 1, .. })
    ));
    let read_buf = AUX + 0x640;
    assert_eq!(
        h.call_ret(2, Sysno::Read, [u64::from(bfd), read_buf, 8, 0, 0, 0]),
        8
    );
    assert_eq!(h.mem.read_u64(read_buf).unwrap(), u64::MAX - 1);
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().blocked.is_none());
    assert_eq!(
        h.call_ret(1, Sysno::Write, [u64::from(bfd), buf, 8, 0, 0, 0]),
        8
    );
    assert_eq!(
        h.call_ret(1, Sysno::Read, [u64::from(bfd), buf, 8, 0, 0, 0]),
        8
    );
    assert_eq!(h.mem.read_u64(buf).unwrap(), 1);

    // ppoll readiness on eventfd.
    let pfd_efd = h.eventfd(1, 0, O_NONBLOCK);
    let mut entry = [0u8; 8];
    entry[0..4].copy_from_slice(&(pfd_efd as i32).to_le_bytes());
    entry[4..6].copy_from_slice(&1i16.to_le_bytes());
    h.mem.write(pfd, &entry).unwrap();
    h.mem.write(ts, &[0u8; 16]).unwrap();
    assert_eq!(h.call_ret(1, Sysno::Ppoll, [pfd, 1, ts, 0, 8, 0]), 0);
    h.mem.write_u64(buf, 2).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::Write, [u64::from(pfd_efd), buf, 8, 0, 0, 0]),
        8
    );
    assert_eq!(h.call_ret(1, Sysno::Ppoll, [pfd, 1, ts, 0, 8, 0]), 1);
    assert_eq!(h.mem.read(pfd + 6, 2).unwrap(), [0x01, 0x00]);

    // Dup and fork refcounts remove the eventfd only at zero references.
    let rfd = h.eventfd(1, 0, 0);
    let rdup = u32::try_from(h.call_ret(1, Sysno::Dup, [u64::from(rfd), 0, 0, 0, 0, 0])).unwrap();
    let id = match h.k.process(1).unwrap().fds.get(&rfd).unwrap() {
        FdEntry::EventFd { id } => *id,
        other => panic!("expected eventfd, got {other:?}"),
    };
    assert_eq!(h.k.eventfds().get(&id).unwrap().refs, 2);
    assert_eq!(
        h.call_ret(1, Sysno::Close, [u64::from(rfd), 0, 0, 0, 0, 0]),
        0
    );
    assert_eq!(h.k.eventfds().get(&id).unwrap().refs, 1);
    assert_eq!(
        h.call_ret(1, Sysno::Close, [u64::from(rdup), 0, 0, 0, 0, 0]),
        0
    );
    assert!(!h.k.eventfds().contains_key(&id));

    let ffd = h.eventfd(1, 0, 0);
    expect_fork(h.call(1, Sysno::Clone, [17, 0, 0, 0, 0, 0]), 3);
    let fid = match h.k.process(1).unwrap().fds.get(&ffd).unwrap() {
        FdEntry::EventFd { id } => *id,
        other => panic!("expected eventfd, got {other:?}"),
    };
    assert_eq!(h.k.eventfds().get(&fid).unwrap().refs, 2);
    assert_eq!(
        h.call(3, Sysno::Exit, [0, 0, 0, 0, 0, 0]),
        SyscallOutcome::Exited
    );
    assert_eq!(h.k.eventfds().get(&fid).unwrap().refs, 1);
    assert_eq!(
        h.call_ret(1, Sysno::Close, [u64::from(ffd), 0, 0, 0, 0, 0]),
        0
    );
    assert!(!h.k.eventfds().contains_key(&fid));

    // Object table limit and rollback.
    let mut h = setup_limits(Limits {
        max_eventfds: 1,
        ..Limits::default()
    });
    assert_eq!(h.call_ret(1, Sysno::Eventfd2, [0, 0, 0, 0, 0, 0]), 3);
    assert_eq!(
        h.call_ret(1, Sysno::Eventfd2, [0, 0, 0, 0, 0, 0]),
        neg(Errno::NFile)
    );
    assert_eq!(h.k.eventfds().len(), 1);
}

const EPOLL_CTL_ADD: u32 = 1;
const EPOLL_CTL_DEL: u32 = 2;
const EPOLL_CTL_MOD: u32 = 3;
const EPOLL_CLOEXEC: u32 = O_CLOEXEC;

#[test]
fn epoll_ctl_errors_layout_level_edge_oneshot_and_limits() {
    let mut h = setup();
    let ep = h.epoll(1, EPOLL_CLOEXEC);
    assert_eq!(ep, 3);
    assert!(h.k.process(1).unwrap().cloexec.contains(&ep));
    assert_eq!(
        h.call_ret(1, Sysno::EpollCreate1, [1, 0, 0, 0, 0, 0]),
        neg(Errno::Inval)
    );
    let efd = h.eventfd(1, 0, 0);
    assert_eq!(efd, 4);
    let buf = AUX + 0x720;
    let ev = |events: u32, data: u64| Some((events, data));

    assert_eq!(
        h.epoll_ctl(1, efd, EPOLL_CTL_ADD, efd, ev(EPOLLIN, 1)),
        neg(Errno::Inval)
    );
    assert_eq!(
        h.epoll_ctl(1, 99, EPOLL_CTL_ADD, efd, ev(EPOLLIN, 1)),
        neg(Errno::BadF)
    );
    assert_eq!(
        h.epoll_ctl(1, ep, EPOLL_CTL_ADD, ep, ev(EPOLLIN, 1)),
        neg(Errno::Inval)
    );
    assert_eq!(
        h.epoll_ctl(1, ep, 9, efd, ev(EPOLLIN, 1)),
        neg(Errno::Inval)
    );

    // Regular files and directories cannot be added (EPERM).
    h.cstr(AUX + 0x600, "/etc/motd");
    let file_fd = h.call_ret(
        1,
        Sysno::Openat,
        [(-100i64) as u64, AUX + 0x600, u64::from(O_RDONLY), 0, 0, 0],
    ) as u32;
    assert_eq!(
        h.epoll_ctl(1, ep, EPOLL_CTL_ADD, file_fd, ev(EPOLLIN, 1)),
        neg(Errno::Perm)
    );
    assert_eq!(
        h.call_ret(1, Sysno::Close, [u64::from(file_fd), 0, 0, 0, 0, 0]),
        0
    );
    h.cstr(AUX + 0x600, "/etc");
    let dir_fd = h.call_ret(
        1,
        Sysno::Openat,
        [
            (-100i64) as u64,
            AUX + 0x600,
            u64::from(O_RDONLY | 0o200000),
            0,
            0,
            0,
        ],
    ) as u32;
    assert_eq!(
        h.epoll_ctl(1, ep, EPOLL_CTL_ADD, dir_fd, ev(EPOLLIN, 1)),
        neg(Errno::Perm)
    );
    assert_eq!(
        h.call_ret(1, Sysno::Close, [u64::from(dir_fd), 0, 0, 0, 0, 0]),
        0
    );

    // Nested epoll is a documented ENOSYS limitation (recorded).
    let ep2 = h.epoll(1, 0);
    assert_eq!(
        h.epoll_ctl(1, ep, EPOLL_CTL_ADD, ep2, ev(EPOLLIN, 1)),
        neg(Errno::NoSys)
    );
    assert!(h.k.unsupported_syscalls().contains(&21));
    assert_eq!(
        h.call_ret(1, Sysno::Close, [u64::from(ep2), 0, 0, 0, 0, 0]),
        0
    );

    // Invalid event bits and EPOLLEXCLUSIVE rules.
    assert_eq!(
        h.epoll_ctl(1, ep, EPOLL_CTL_ADD, efd, ev(0x4000, 1)),
        neg(Errno::Inval)
    );
    let exfd = h.eventfd(1, 0, 0);
    assert_eq!(
        h.epoll_ctl(
            1,
            ep,
            EPOLL_CTL_ADD,
            exfd,
            ev(EPOLLEXCLUSIVE | EPOLLIN | EPOLLONESHOT, 1)
        ),
        neg(Errno::Inval)
    );
    assert_eq!(
        h.epoll_ctl(
            1,
            ep,
            EPOLL_CTL_ADD,
            exfd,
            ev(EPOLLEXCLUSIVE | EPOLLIN, 0xee)
        ),
        0
    );
    assert_eq!(
        h.epoll_ctl(1, ep, EPOLL_CTL_MOD, exfd, ev(EPOLLIN, 0xee)),
        neg(Errno::Inval)
    );
    assert_eq!(h.epoll_ctl(1, ep, EPOLL_CTL_DEL, exfd, None), 0);
    assert_eq!(
        h.call_ret(1, Sysno::Close, [u64::from(exfd), 0, 0, 0, 0, 0]),
        0
    );
    // EPOLLWAKEUP is accepted/ignored for unprivileged callers.
    let wfd = h.eventfd(1, 0, 0);
    assert_eq!(
        h.epoll_ctl(1, ep, EPOLL_CTL_ADD, wfd, ev(EPOLLIN | EPOLLWAKEUP, 0x77)),
        0
    );
    assert_eq!(h.epoll_ctl(1, ep, EPOLL_CTL_DEL, wfd, None), 0);
    assert_eq!(
        h.call_ret(1, Sysno::Close, [u64::from(wfd), 0, 0, 0, 0, 0]),
        0
    );

    // AArch64 epoll_event layout: events u32 at +0, padding at +4, data at +8.
    let data_value = 0x1122_3344_5566_7788u64;
    assert_eq!(
        h.epoll_ctl(1, ep, EPOLL_CTL_ADD, efd, ev(EPOLLIN, data_value)),
        0
    );
    assert_eq!(
        h.epoll_ctl(1, ep, EPOLL_CTL_ADD, efd, ev(EPOLLIN, data_value)),
        neg(Errno::Exists)
    );
    let (rfd, pwrite) = h.pipe(1, 0);
    assert_eq!(
        h.epoll_ctl(1, ep, EPOLL_CTL_MOD, rfd, ev(EPOLLIN, 1)),
        neg(Errno::NoEnt)
    );
    assert_eq!(
        h.epoll_ctl(1, ep, EPOLL_CTL_DEL, rfd, None),
        neg(Errno::NoEnt)
    );
    assert_eq!(
        h.call_ret(1, Sysno::Close, [u64::from(rfd), 0, 0, 0, 0, 0]),
        0
    );
    assert_eq!(
        h.call_ret(1, Sysno::Close, [u64::from(pwrite), 0, 0, 0, 0, 0]),
        0
    );

    // Eventfd write makes the level-triggered interest ready repeatedly.
    h.mem.write_u64(AUX + 0x600, 5).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::Write, [u64::from(efd), AUX + 0x600, 8, 0, 0, 0]),
        8
    );
    assert_eq!(
        h.call_ret(1, Sysno::EpollPwait, [u64::from(ep), buf, 4, 0, 0, 0]),
        1
    );
    let raw = h.mem.read(buf, 16).unwrap();
    assert_eq!(&raw[0..4], &EPOLLIN.to_le_bytes());
    assert_eq!(&raw[4..8], &[0u8; 4], "padding bytes must be zero");
    assert_eq!(&raw[8..16], &data_value.to_le_bytes());
    assert_eq!(h.epoll_event_at(buf), (EPOLLIN, data_value));
    assert_eq!(
        h.call_ret(1, Sysno::EpollPwait, [u64::from(ep), buf, 4, 0, 0, 0]),
        1
    );
    assert_eq!(
        h.call_ret(1, Sysno::Read, [u64::from(efd), AUX + 0x600, 8, 0, 0, 0]),
        8
    );
    assert_eq!(
        h.call_ret(1, Sysno::EpollPwait, [u64::from(ep), buf, 4, 0, 0, 0]),
        0
    );
    assert_eq!(h.epoll_ctl(1, ep, EPOLL_CTL_DEL, efd, None), 0);

    // Edge-triggered interest reports transitions only.
    let etfd = h.eventfd(1, 0, O_NONBLOCK);
    assert_eq!(
        h.epoll_ctl(1, ep, EPOLL_CTL_ADD, etfd, ev(EPOLLIN | EPOLLET, 0x22)),
        0
    );
    h.mem.write_u64(AUX + 0x600, 1).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::Write, [u64::from(etfd), AUX + 0x600, 8, 0, 0, 0]),
        8
    );
    assert_eq!(
        h.call_ret(1, Sysno::EpollPwait, [u64::from(ep), buf, 4, 0, 0, 0]),
        1
    );
    assert_eq!(h.epoll_event_at(buf), (EPOLLIN, 0x22));
    assert_eq!(
        h.call_ret(1, Sysno::EpollPwait, [u64::from(ep), buf, 4, 0, 0, 0]),
        0
    );
    assert_eq!(
        h.call_ret(1, Sysno::Read, [u64::from(etfd), AUX + 0x600, 8, 0, 0, 0]),
        8
    );
    assert_eq!(
        h.call_ret(1, Sysno::EpollPwait, [u64::from(ep), buf, 4, 0, 0, 0]),
        0
    );
    h.mem.write_u64(AUX + 0x600, 2).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::Write, [u64::from(etfd), AUX + 0x600, 8, 0, 0, 0]),
        8
    );
    assert_eq!(
        h.call_ret(1, Sysno::EpollPwait, [u64::from(ep), buf, 4, 0, 0, 0]),
        1
    );
    assert_eq!(h.epoll_ctl(1, ep, EPOLL_CTL_DEL, etfd, None), 0);

    // EPOLLONESHOT disarms after delivery; EFAULT must not consume or disarm.
    let osfd = h.eventfd(1, 0, O_NONBLOCK);
    assert_eq!(
        h.epoll_ctl(1, ep, EPOLL_CTL_ADD, osfd, ev(EPOLLIN | EPOLLONESHOT, 0x33)),
        0
    );
    h.mem.write_u64(AUX + 0x600, 1).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::Write, [u64::from(osfd), AUX + 0x600, 8, 0, 0, 0]),
        8
    );
    assert_eq!(
        h.call_ret(1, Sysno::EpollPwait, [u64::from(ep), 0, 4, 0, 0, 0]),
        neg(Errno::Fault)
    );
    assert_eq!(
        h.call_ret(1, Sysno::EpollPwait, [u64::from(ep), buf, 4, 0, 0, 0]),
        1
    );
    assert_eq!(h.epoll_event_at(buf), (EPOLLIN, 0x33));
    assert_eq!(
        h.call_ret(1, Sysno::Read, [u64::from(osfd), AUX + 0x600, 8, 0, 0, 0]),
        8
    );
    h.mem.write_u64(AUX + 0x600, 1).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::Write, [u64::from(osfd), AUX + 0x600, 8, 0, 0, 0]),
        8
    );
    assert_eq!(
        h.call_ret(1, Sysno::EpollPwait, [u64::from(ep), buf, 4, 0, 0, 0]),
        0
    );
    assert_eq!(
        h.epoll_ctl(1, ep, EPOLL_CTL_MOD, osfd, ev(EPOLLIN | EPOLLONESHOT, 0x44)),
        0
    );
    assert_eq!(
        h.call_ret(1, Sysno::EpollPwait, [u64::from(ep), buf, 4, 0, 0, 0]),
        1
    );
    assert_eq!(h.epoll_event_at(buf), (EPOLLIN, 0x44));
    assert_eq!(h.epoll_ctl(1, ep, EPOLL_CTL_DEL, osfd, None), 0);

    // Write end of a pipe reports EPOLLERR when every reader closes, even if
    // EPOLLERR was not requested; read end reports EPOLLHUP on writer close.
    let (pr, pw) = h.pipe(1, 0);
    assert_eq!(h.epoll_ctl(1, ep, EPOLL_CTL_ADD, pw, ev(EPOLLIN, 0x55)), 0);
    assert_eq!(
        h.call_ret(1, Sysno::Close, [u64::from(pr), 0, 0, 0, 0, 0]),
        0
    );
    assert_eq!(
        h.call_ret(1, Sysno::EpollPwait, [u64::from(ep), buf, 4, 0, 0, 0]),
        1
    );
    assert_eq!(h.epoll_event_at(buf), (EPOLLERR, 0x55));
    // DEL with NULL event pointer removes it.
    assert_eq!(h.epoll_ctl(1, ep, EPOLL_CTL_DEL, pw, None), 0);
    assert_eq!(
        h.call_ret(1, Sysno::Close, [u64::from(pw), 0, 0, 0, 0, 0]),
        0
    );
    let (pr, pw) = h.pipe(1, 0);
    assert_eq!(h.epoll_ctl(1, ep, EPOLL_CTL_ADD, pr, ev(EPOLLIN, 0x66)), 0);
    assert_eq!(
        h.call_ret(1, Sysno::Close, [u64::from(pw), 0, 0, 0, 0, 0]),
        0
    );
    assert_eq!(
        h.call_ret(1, Sysno::EpollPwait, [u64::from(ep), buf, 4, 0, 0, 0]),
        1
    );
    assert_eq!(h.epoll_event_at(buf), (EPOLLHUP, 0x66));
    assert_eq!(
        h.call_ret(1, Sysno::Close, [u64::from(pr), 0, 0, 0, 0, 0]),
        0
    );

    // maxevents validation.
    assert_eq!(
        h.call_ret(1, Sysno::EpollPwait, [u64::from(ep), buf, 0, 0, 0, 0]),
        neg(Errno::Inval)
    );
    assert_eq!(
        h.call_ret(
            1,
            Sysno::EpollPwait,
            [u64::from(ep), buf, (-1i64) as u64, 0, 0, 0]
        ),
        neg(Errno::Inval)
    );

    // Cleanup: closing epoll releases the interests and object table entry.
    assert_eq!(
        h.call_ret(1, Sysno::Close, [u64::from(osfd), 0, 0, 0, 0, 0]),
        0
    );
    assert_eq!(
        h.call_ret(1, Sysno::Close, [u64::from(etfd), 0, 0, 0, 0, 0]),
        0
    );
    assert_eq!(
        h.call_ret(1, Sysno::Close, [u64::from(ep), 0, 0, 0, 0, 0]),
        0
    );
    assert!(h.k.epolls().is_empty());

    // Limit max_epolls.
    let mut h = setup_limits(Limits {
        max_epolls: 1,
        ..Limits::default()
    });
    assert_eq!(h.epoll(1, 0), 3);
    assert_eq!(
        h.call_ret(1, Sysno::EpollCreate1, [0, 0, 0, 0, 0, 0]),
        neg(Errno::NFile)
    );
    assert_eq!(h.k.epolls().len(), 1);
}

#[test]
fn epoll_blocking_timeout_pwait2_sigmask_and_reference_cleanup() {
    let mut h = setup();
    let _ = h.clone_thread(1, AUX + 0x10, AUX + 0x18);
    let ep = h.epoll(1, 0);
    let efd = h.eventfd(1, 0, O_NONBLOCK);
    let buf = AUX + 0x720;
    let data = 0xabcd_ef01_2345_6789u64;
    assert_eq!(
        h.epoll_ctl(1, ep, EPOLL_CTL_ADD, efd, Some((EPOLLIN, data))),
        0
    );

    // Parent blocks in epoll_pwait; thread 2 writes the eventfd and wakes it.
    assert_eq!(
        h.call(1, Sysno::EpollPwait, [u64::from(ep), buf, 4, 1000, 0, 0]),
        SyscallOutcome::Blocked
    );
    assert!(matches!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::EpollWait { .. })
    ));
    h.mem.write_u64(AUX + 0x600, 3).unwrap();
    assert_eq!(
        h.call_ret(2, Sysno::Write, [u64::from(efd), AUX + 0x600, 8, 0, 0, 0]),
        8
    );
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().blocked.is_none());
    assert_eq!(
        h.call_ret(1, Sysno::EpollPwait, [u64::from(ep), buf, 4, 1000, 0, 0]),
        1
    );
    assert_eq!(h.epoll_event_at(buf), (EPOLLIN, data));
    assert_eq!(
        h.call_ret(1, Sysno::Read, [u64::from(efd), AUX + 0x600, 8, 0, 0, 0]),
        8
    );

    // Timeout is driven by the virtual clock and retried to return 0.
    assert_eq!(
        h.call(1, Sysno::EpollPwait, [u64::from(ep), buf, 4, 500, 0, 0]),
        SyscallOutcome::Blocked
    );
    assert!(matches!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::EpollWait {
            deadline: Some(500_000_000),
            ..
        })
    ));
    assert!(h.k.advance_next_deadline());
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().retry_timed_out);
    assert_eq!(
        h.call_ret(1, Sysno::EpollPwait, [u64::from(ep), buf, 4, 500, 0, 0]),
        0
    );
    assert!(!h.k.thread(1).unwrap().retry_timed_out);

    // epoll_pwait2: relative timespec, invalid timespec, and timeout.
    let ts = AUX + 0x740;
    h.mem.write(ts, &[0u8; 16]).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::EpollPwait2, [u64::from(ep), buf, 4, ts, 0, 0]),
        0
    );
    let mut negative = [0u8; 16];
    negative[0..8].copy_from_slice(&(-1i64).to_le_bytes());
    h.mem.write(ts, &negative).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::EpollPwait2, [u64::from(ep), buf, 4, ts, 0, 0]),
        neg(Errno::Inval)
    );
    let mut one_second = [0u8; 16];
    one_second[0..8].copy_from_slice(&1i64.to_le_bytes());
    h.mem.write(ts, &one_second).unwrap();
    assert_eq!(
        h.call(1, Sysno::EpollPwait2, [u64::from(ep), buf, 4, ts, 0, 0]),
        SyscallOutcome::Blocked
    );
    assert!(h.k.advance_next_deadline());
    h.k.poll_wakeups();
    assert_eq!(
        h.call_ret(1, Sysno::EpollPwait2, [u64::from(ep), buf, 4, ts, 0, 0]),
        0
    );

    // Reference cleanup: an epoll interest holds an eventfd reference.
    assert_eq!(h.epoll_ctl(1, ep, EPOLL_CTL_DEL, efd, None), 0);
    let refd = h.eventfd(1, 0, 0);
    assert_eq!(
        h.epoll_ctl(1, ep, EPOLL_CTL_ADD, refd, Some((EPOLLIN, 1))),
        0
    );
    let id = match h.k.process(1).unwrap().fds.get(&refd).unwrap() {
        FdEntry::EventFd { id } => *id,
        other => panic!("expected eventfd, got {other:?}"),
    };
    assert_eq!(h.k.eventfds().get(&id).unwrap().refs, 2);
    assert_eq!(
        h.call_ret(1, Sysno::Close, [u64::from(refd), 0, 0, 0, 0, 0]),
        0
    );
    assert_eq!(h.k.eventfds().get(&id).unwrap().refs, 1);
    assert_eq!(
        h.call_ret(1, Sysno::Close, [u64::from(ep), 0, 0, 0, 0, 0]),
        0
    );
    assert!(!h.k.eventfds().contains_key(&id));
    assert!(h.k.epolls().is_empty());

    // Temporary sigmask: immediate pending signal -> EINTR without changing
    // mask; blocked wait restores old mask and records it in the frame.
    let act = AUX + 0x500;
    let handler_addr = CODE + 0x180;
    let restorer = CODE + 0x280;
    let mut handler = [0u8; 32];
    handler[0..8].copy_from_slice(&handler_addr.to_le_bytes());
    handler[8..16].copy_from_slice(&0x0400_0000u64.to_le_bytes());
    handler[16..24].copy_from_slice(&restorer.to_le_bytes());
    h.mem.write(act, &handler).unwrap();
    let mut h = setup();
    h.mem.write(act, &handler).unwrap();
    assert_eq!(h.call_ret(1, Sysno::RtSigaction, [10, act, 0, 8, 0, 0]), 0);
    let bit9 = (1u64 << 9).to_le_bytes();
    let mask_ptr = AUX + 0x780;
    h.mem.write(mask_ptr, &bit9).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::RtSigprocmask, [2, mask_ptr, 0, 8, 0, 0]),
        0
    );
    h.k.raise_signal(1, 10).unwrap();
    let zero = AUX + 0x788;
    h.mem.write(zero, &[0u8; 8]).unwrap();
    let ep = h.epoll(1, 0);
    assert_eq!(
        h.call_ret(1, Sysno::EpollPwait, [u64::from(ep), buf, 4, 0, zero, 8]),
        neg(Errno::Intr)
    );
    assert_eq!(h.k.thread(1).unwrap().signal.blocked, 1u64 << 9);
    assert_ne!(h.k.process(1).unwrap().shared_pending & (1u64 << 9), 0);

    let mut h = setup();
    h.mem.write(act, &handler).unwrap();
    assert_eq!(h.call_ret(1, Sysno::RtSigaction, [10, act, 0, 8, 0, 0]), 0);
    h.mem.write(mask_ptr, &bit9).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::RtSigprocmask, [2, mask_ptr, 0, 8, 0, 0]),
        0
    );
    h.mem.write(zero, &[0u8; 8]).unwrap();
    let ep = h.epoll(1, 0);
    assert_eq!(
        h.call(1, Sysno::EpollPwait, [u64::from(ep), buf, 4, 1000, zero, 8]),
        SyscallOutcome::Blocked
    );
    assert_eq!(h.k.thread(1).unwrap().signal.blocked, 0);
    assert!(matches!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::EpollWait {
            old_mask: Some(mask),
            ..
        }) if mask == 1u64 << 9
    ));
    h.k.raise_signal(1, 10).unwrap();
    assert_eq!(
        h.k.deliver_pending_signal(1, &mut h.cpu, &mut h.mem),
        SignalDelivery::Handled
    );
    let frame = h.cpu.sp();
    assert_eq!(h.cpu.pc(), handler_addr);
    assert_eq!(h.mem.read_u64(frame + 128 + 40).unwrap(), 1u64 << 9);
    assert_eq!(
        h.mem.read_u64(frame + 128 + 176 + 8).unwrap() as i64,
        neg(Errno::Intr)
    );
    assert_eq!(h.mem.read_u64(frame + 128 + 176 + 264).unwrap(), CODE + 4);

    // Timeout with temporary sigmask restores the original mask.
    let mut h = setup();
    h.mem.write(mask_ptr, &bit9).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::RtSigprocmask, [2, mask_ptr, 0, 8, 0, 0]),
        0
    );
    h.mem.write(zero, &[0u8; 8]).unwrap();
    let ep = h.epoll(1, 0);
    assert_eq!(
        h.call(1, Sysno::EpollPwait, [u64::from(ep), buf, 4, 1000, zero, 8]),
        SyscallOutcome::Blocked
    );
    assert_eq!(h.k.thread(1).unwrap().signal.blocked, 0);
    assert!(h.k.advance_next_deadline());
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().retry_timed_out);
    assert_eq!(h.k.thread(1).unwrap().signal.blocked, 1u64 << 9);
    assert_eq!(
        h.call_ret(1, Sysno::EpollPwait, [u64::from(ep), buf, 4, 1000, zero, 8]),
        0
    );
}

#[test]
fn epoll_round_robin_returns_ready_interests_fairly() {
    let mut h = setup();
    let ep = h.epoll(1, 0);
    let e1 = h.eventfd(1, 0, O_NONBLOCK);
    let e2 = h.eventfd(1, 0, O_NONBLOCK);
    assert_eq!(h.epoll_ctl(1, ep, EPOLL_CTL_ADD, e1, Some((EPOLLIN, 1))), 0);
    assert_eq!(h.epoll_ctl(1, ep, EPOLL_CTL_ADD, e2, Some((EPOLLIN, 2))), 0);
    h.mem.write_u64(AUX + 0x600, 1).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::Write, [u64::from(e1), AUX + 0x600, 8, 0, 0, 0]),
        8
    );
    assert_eq!(
        h.call_ret(1, Sysno::Write, [u64::from(e2), AUX + 0x600, 8, 0, 0, 0]),
        8
    );
    let buf = AUX + 0x720;
    assert_eq!(
        h.call_ret(1, Sysno::EpollPwait, [u64::from(ep), buf, 1, 0, 0, 0]),
        1
    );
    assert_eq!(h.epoll_event_at(buf), (EPOLLIN, 1));
    assert_eq!(
        h.call_ret(1, Sysno::EpollPwait, [u64::from(ep), buf, 1, 0, 0, 0]),
        1
    );
    assert_eq!(h.epoll_event_at(buf), (EPOLLIN, 2));
    assert_eq!(
        h.call_ret(1, Sysno::EpollPwait, [u64::from(ep), buf, 1, 0, 0, 0]),
        1
    );
    assert_eq!(h.epoll_event_at(buf), (EPOLLIN, 1));
    assert_eq!(
        h.call_ret(1, Sysno::EpollPwait, [u64::from(ep), buf, 4, 0, 0, 0]),
        2
    );
}

#[test]
fn blocked_waits_pin_objects_across_close_and_wakeups() {
    // Eventfd: closing the last descriptor while another thread is blocked
    // keeps the object pinned; waking by a duplicate descriptor releases the
    // pin and the retried syscall sees its descriptor is gone (EBADF).
    let mut h = setup();
    let _ = h.clone_thread(1, AUX + 0x10, AUX + 0x18);
    let buf = AUX + 0x600;
    let efd = h.eventfd(1, 0, 0);
    let efd2 = h.call_ret(1, Sysno::Dup, [u64::from(efd), 0, 0, 0, 0, 0]) as u32;
    let efd_id = match h.k.process(1).unwrap().fds.get(&efd).unwrap() {
        FdEntry::EventFd { id } => *id,
        other => panic!("expected eventfd, got {other:?}"),
    };
    assert_eq!(
        h.call(1, Sysno::Read, [u64::from(efd), buf, 8, 0, 0, 0]),
        SyscallOutcome::Blocked
    );
    assert!(matches!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::EventFdRead { eventfd }) if eventfd == efd_id
    ));
    assert_eq!(h.k.eventfds().get(&efd_id).unwrap().refs, 3);
    assert_eq!(
        h.call_ret(2, Sysno::Close, [u64::from(efd), 0, 0, 0, 0, 0]),
        0
    );
    assert_eq!(h.k.eventfds().get(&efd_id).unwrap().refs, 2);
    assert!(h.k.thread(1).unwrap().blocked.is_some());
    h.mem.write_u64(buf, 7).unwrap();
    assert_eq!(
        h.call_ret(2, Sysno::Write, [u64::from(efd2), buf, 8, 0, 0, 0]),
        8
    );
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().blocked.is_none());
    assert_eq!(h.k.eventfds().get(&efd_id).unwrap().refs, 1);
    assert_eq!(
        h.call_ret(1, Sysno::Read, [u64::from(efd), buf, 8, 0, 0, 0]),
        neg(Errno::BadF)
    );
    assert_eq!(
        h.call_ret(1, Sysno::Read, [u64::from(efd2), buf, 8, 0, 0, 0]),
        8
    );
    assert_eq!(h.mem.read_u64(buf).unwrap(), 7);

    // Epoll: the blocked epoll_pwait holds an epoll object reference. Closing
    // the epoll fd keeps the instance alive until wakeup; writing the watched
    // eventfd wakes the waiter and removing the last reference releases both
    // the epoll instance and its interest reference.
    let mut h = setup();
    let _ = h.clone_thread(1, AUX + 0x10, AUX + 0x18);
    let ep = h.epoll(1, 0);
    let efd = h.eventfd(1, 0, 0);
    let ep_id = match h.k.process(1).unwrap().fds.get(&ep).unwrap() {
        FdEntry::Epoll { id } => *id,
        other => panic!("expected epoll, got {other:?}"),
    };
    let efd_id = match h.k.process(1).unwrap().fds.get(&efd).unwrap() {
        FdEntry::EventFd { id } => *id,
        other => panic!("expected eventfd, got {other:?}"),
    };
    assert_eq!(
        h.epoll_ctl(1, ep, EPOLL_CTL_ADD, efd, Some((EPOLLIN, 9))),
        0
    );
    assert_eq!(h.k.epolls().get(&ep_id).unwrap().refs, 1);
    assert_eq!(h.k.eventfds().get(&efd_id).unwrap().refs, 2);
    assert_eq!(
        h.call(
            1,
            Sysno::EpollPwait,
            [u64::from(ep), AUX + 0x720, 4, 1000, 0, 0]
        ),
        SyscallOutcome::Blocked
    );
    assert_eq!(h.k.epolls().get(&ep_id).unwrap().refs, 2);
    assert_eq!(
        h.call_ret(2, Sysno::Close, [u64::from(ep), 0, 0, 0, 0, 0]),
        0
    );
    assert_eq!(h.k.epolls().get(&ep_id).unwrap().refs, 1);
    assert!(h.k.thread(1).unwrap().blocked.is_some());
    h.mem.write_u64(buf, 1).unwrap();
    assert_eq!(
        h.call_ret(2, Sysno::Write, [u64::from(efd), buf, 8, 0, 0, 0]),
        8
    );
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().blocked.is_none());
    assert!(!h.k.epolls().contains_key(&ep_id));
    assert_eq!(h.k.eventfds().get(&efd_id).unwrap().refs, 1);
    assert_eq!(
        h.call_ret(
            1,
            Sysno::EpollPwait,
            [u64::from(ep), AUX + 0x720, 4, 1000, 0, 0]
        ),
        neg(Errno::BadF)
    );

    // Pipe: closing both ends while a reader is blocked leaves the blocked
    // wait's reader pin; the zero-writer condition wakes it and releasing the
    // pin removes the empty pipe.
    let mut h = setup();
    let _ = h.clone_thread(1, AUX + 0x10, AUX + 0x18);
    let (rfd, wfd) = h.pipe(1, 0);
    assert_eq!(
        h.call(1, Sysno::Read, [u64::from(rfd), buf, 16, 0, 0, 0]),
        SyscallOutcome::Blocked
    );
    let pipe_id = match h.k.pipes().keys().next().copied() {
        Some(id) => id,
        None => panic!("pipe must exist while reader is blocked"),
    };
    assert_eq!(h.k.pipes().get(&pipe_id).unwrap().readers, 2);
    assert_eq!(
        h.call_ret(2, Sysno::Close, [u64::from(rfd), 0, 0, 0, 0, 0]),
        0
    );
    assert_eq!(h.k.pipes().get(&pipe_id).unwrap().readers, 1);
    assert_eq!(
        h.call_ret(2, Sysno::Close, [u64::from(wfd), 0, 0, 0, 0, 0]),
        0
    );
    assert!(h.k.pipes().contains_key(&pipe_id));
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().blocked.is_none());
    assert!(!h.k.pipes().contains_key(&pipe_id));
    assert_eq!(
        h.call_ret(1, Sysno::Read, [u64::from(rfd), buf, 16, 0, 0, 0]),
        neg(Errno::BadF)
    );
}

#[test]
fn ppoll_on_epoll_refreshes_edge_triggered_readiness() {
    let mut h = setup();
    let _ = h.clone_thread(1, AUX + 0x10, AUX + 0x18);
    let ep = h.epoll(1, 0);
    let efd = h.eventfd(1, 0, O_NONBLOCK);
    assert_eq!(
        h.epoll_ctl(1, ep, EPOLL_CTL_ADD, efd, Some((EPOLLIN | EPOLLET, 0x91))),
        0
    );
    let pfd = AUX + 0x700;
    let ts = AUX + 0x740;
    let pfd_bytes = |fd: u32| {
        let mut raw = [0u8; 8];
        raw[0..4].copy_from_slice(&(fd as i32).to_le_bytes());
        raw[4..6].copy_from_slice(&0x001i16.to_le_bytes());
        raw
    };
    h.mem.write(pfd, &pfd_bytes(ep)).unwrap();
    h.mem.write(ts, &[0u8; 16]).unwrap();
    let value = AUX + 0x600;
    let buf = AUX + 0x720;
    let revents = |h: &H| i16::from_le_bytes(h.mem.read(pfd + 6, 2).unwrap().try_into().unwrap());

    // Deliver the first edge through epoll_pwait, then drain the eventfd.
    h.mem.write_u64(value, 1).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::Write, [u64::from(efd), value, 8, 0, 0, 0]),
        8
    );
    assert_eq!(
        h.call_ret(1, Sysno::EpollPwait, [u64::from(ep), buf, 4, 0, 0, 0]),
        1
    );
    assert_eq!(
        h.call_ret(1, Sysno::Read, [u64::from(efd), value, 8, 0, 0, 0]),
        8
    );

    // ppoll while drained observes not-ready and clears the stale last_ready
    // bit, so a subsequent write is seen as a fresh edge.
    assert_eq!(h.call_ret(1, Sysno::Ppoll, [pfd, 1, ts, 0, 0, 0]), 0);
    h.mem.write_u64(value, 1).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::Write, [u64::from(efd), value, 8, 0, 0, 0]),
        8
    );
    assert_eq!(h.call_ret(1, Sysno::Ppoll, [pfd, 1, ts, 0, 0, 0]), 1);
    assert_eq!(revents(&h), 0x001);

    // A blocked ppoll on the epoll descriptor wakes on a later edge too.
    assert_eq!(
        h.call_ret(1, Sysno::Read, [u64::from(efd), value, 8, 0, 0, 0]),
        8
    );
    assert_eq!(h.call_ret(1, Sysno::Ppoll, [pfd, 1, ts, 0, 0, 0]), 0);
    assert_eq!(
        h.call(1, Sysno::Ppoll, [pfd, 1, 0, 0, 0, 0]),
        SyscallOutcome::Blocked
    );
    h.mem.write_u64(value, 1).unwrap();
    assert_eq!(
        h.call_ret(2, Sysno::Write, [u64::from(efd), value, 8, 0, 0, 0]),
        8
    );
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().blocked.is_none());
    assert_eq!(h.call_ret(1, Sysno::Ppoll, [pfd, 1, 0, 0, 0, 0]), 1);
    assert_eq!(revents(&h), 0x001);

    // Level-triggered ppoll on an epoll fd reports while ready and stops
    // reporting after the eventfd is drained.
    let ep2 = h.epoll(1, 0);
    let lfd = h.eventfd(1, 0, O_NONBLOCK);
    assert_eq!(
        h.epoll_ctl(1, ep2, EPOLL_CTL_ADD, lfd, Some((EPOLLIN, 0x92))),
        0
    );
    h.mem.write(pfd, &pfd_bytes(ep2)).unwrap();
    h.mem.write_u64(value, 1).unwrap();
    assert_eq!(
        h.call_ret(1, Sysno::Write, [u64::from(lfd), value, 8, 0, 0, 0]),
        8
    );
    assert_eq!(h.call_ret(1, Sysno::Ppoll, [pfd, 1, ts, 0, 0, 0]), 1);
    assert_eq!(revents(&h), 0x001);
    assert_eq!(
        h.call_ret(1, Sysno::Read, [u64::from(lfd), value, 8, 0, 0, 0]),
        8
    );
    assert_eq!(h.call_ret(1, Sysno::Ppoll, [pfd, 1, ts, 0, 0, 0]), 0);
}

#[test]
fn epoll_ctl_target_checks_and_blocked_add_mod_wakeups() {
    let mut h = setup();
    let _ = h.clone_thread(1, AUX + 0x10, AUX + 0x18);
    let ep = h.epoll(1, 0);
    h.cstr(AUX + 0x600, "/etc/motd");
    let file_fd = h.call_ret(
        1,
        Sysno::Openat,
        [(-100i64) as u64, AUX + 0x600, u64::from(O_RDONLY), 0, 0, 0],
    ) as u32;

    // ADD/MOD copy/validate the event first; DEL/MOD on an unregistered file
    // or nested epoll return ENOENT (no EPERM/ENOSYS in those paths).
    assert_eq!(
        h.epoll_ctl(1, ep, EPOLL_CTL_ADD, file_fd, None),
        neg(Errno::Fault)
    );
    assert_eq!(
        h.epoll_ctl(1, ep, EPOLL_CTL_ADD, file_fd, Some((0x4000, 1))),
        neg(Errno::Inval)
    );
    assert_eq!(
        h.epoll_ctl(1, ep, EPOLL_CTL_MOD, file_fd, Some((EPOLLIN, 1))),
        neg(Errno::NoEnt)
    );
    assert_eq!(
        h.epoll_ctl(1, ep, EPOLL_CTL_DEL, file_fd, None),
        neg(Errno::NoEnt)
    );
    assert_eq!(
        h.epoll_ctl(1, ep, EPOLL_CTL_ADD, file_fd, Some((EPOLLIN, 1))),
        neg(Errno::Perm)
    );
    let nested = h.epoll(1, 0);
    assert_eq!(
        h.epoll_ctl(1, ep, EPOLL_CTL_DEL, nested, None),
        neg(Errno::NoEnt)
    );
    assert_eq!(
        h.epoll_ctl(1, ep, EPOLL_CTL_MOD, nested, Some((EPOLLIN, 1))),
        neg(Errno::NoEnt)
    );
    assert_eq!(
        h.epoll_ctl(1, ep, EPOLL_CTL_ADD, nested, Some((EPOLLIN, 1))),
        neg(Errno::NoSys)
    );
    assert!(h.k.unsupported_syscalls().contains(&21));

    // Blocked epoll_pwait wakes when another thread ADDs a ready eventfd.
    let ep2 = h.epoll(1, 0);
    let buf = AUX + 0x720;
    assert_eq!(
        h.call(1, Sysno::EpollPwait, [u64::from(ep2), buf, 4, 1000, 0, 0]),
        SyscallOutcome::Blocked
    );
    let ready_fd = h.eventfd(2, 1, 0);
    assert_eq!(
        h.epoll_ctl(2, ep2, EPOLL_CTL_ADD, ready_fd, Some((EPOLLIN, 0x33))),
        0
    );
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().blocked.is_none());
    assert_eq!(
        h.call_ret(1, Sysno::EpollPwait, [u64::from(ep2), buf, 4, 1000, 0, 0]),
        1
    );
    assert_eq!(h.epoll_event_at(buf), (EPOLLIN, 0x33));
    assert_eq!(
        h.call_ret(
            1,
            Sysno::Read,
            [u64::from(ready_fd), AUX + 0x600, 8, 0, 0, 0]
        ),
        8
    );

    // A MOD that changes the requested events wakes a blocked waiter too:
    // 4 now makes the empty eventfd report EPOLLOUT when polled via epoll.
    assert_eq!(
        h.call(1, Sysno::EpollPwait, [u64::from(ep2), buf, 4, 1000, 0, 0]),
        SyscallOutcome::Blocked
    );
    assert_eq!(
        h.epoll_ctl(2, ep2, EPOLL_CTL_MOD, ready_fd, Some((EPOLLOUT, 0x34))),
        0
    );
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().blocked.is_none());
    assert_eq!(
        h.call_ret(1, Sysno::EpollPwait, [u64::from(ep2), buf, 4, 1000, 0, 0]),
        1
    );
    assert_eq!(h.epoll_event_at(buf), (0x4, 0x34));
}

#[test]
fn eventfd_validation_efault_atomicity_and_fstat() {
    let mut h = setup();
    assert_eq!(
        h.call_ret(1, Sysno::Eventfd2, [0, 8, 0, 0, 0, 0]),
        neg(Errno::Inval)
    );
    assert!(h.k.eventfds().is_empty());
    let efd = h.eventfd(1, 5, 0);
    // Bad read pointer faults without consuming the counter.
    assert_eq!(
        h.call_ret(1, Sysno::Read, [u64::from(efd), 0, 8, 0, 0, 0]),
        neg(Errno::Fault)
    );
    // Bad write pointer faults without changing the counter.
    assert_eq!(
        h.call_ret(1, Sysno::Write, [u64::from(efd), 0, 8, 0, 0, 0]),
        neg(Errno::Fault)
    );
    let value = AUX + 0x600;
    assert_eq!(
        h.call_ret(1, Sysno::Read, [u64::from(efd), value, 8, 0, 0, 0]),
        8
    );
    assert_eq!(h.mem.read_u64(value).unwrap(), 5);
    // fstat succeeds with a synthetic regular-file mode and st_rdev == 0.
    let stat = AUX + 0x700;
    assert_eq!(
        h.call_ret(1, Sysno::Fstat, [u64::from(efd), stat, 0, 0, 0, 0]),
        0
    );
    let mode = u32::from_le_bytes(h.mem.read(stat + 16, 4).unwrap().try_into().unwrap());
    assert_eq!(mode & 0o170000, 0o100000);
    let ep = h.epoll(1, 0);
    assert_eq!(
        h.call_ret(1, Sysno::Fstat, [u64::from(ep), stat, 0, 0, 0, 0]),
        0
    );
    let mode = u32::from_le_bytes(h.mem.read(stat + 16, 4).unwrap().try_into().unwrap());
    assert_eq!(mode & 0o170000, 0o100000);
    // Invalid sigsetsize for epoll_pwait with a non-null sigmask.
    assert_eq!(
        h.call_ret(
            1,
            Sysno::EpollPwait,
            [u64::from(ep), AUX + 0x720, 4, 0, AUX + 0x760, 7]
        ),
        neg(Errno::Inval)
    );
}

#[test]
fn mmap_and_brk_enforce_the_global_page_budget_across_address_spaces() {
    // The active address space has 4 mapped pages; simulate another address
    // space holding 4 pages (total=8) under a 10-page global limit.
    let mut h = setup_limits(Limits {
        max_guest_pages: 10,
        ..Limits::default()
    });
    let page = PAGE_SIZE as u64;
    let mmap_args = [0, 3 * page, 3, 0x22, (-1i64) as u64, 0];
    assert_eq!(
        h.call_with_pages(1, Sysno::Mmap, mmap_args, 8),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), neg(Errno::NoMem));
    assert_eq!(h.mem.page_count(), 4);
    // With total=7 the 3-page mapping fits exactly and grows this address space.
    assert_eq!(
        h.call_with_pages(1, Sysno::Mmap, mmap_args, 7),
        SyscallOutcome::Completed
    );
    assert!(h.ret() > 0);
    assert_eq!(h.mem.page_count(), 7);

    let mut h = setup_limits(Limits {
        max_guest_pages: 10,
        ..Limits::default()
    });
    let request = HEAP + 3 * page;
    assert_eq!(
        h.call_with_pages(1, Sysno::Brk, [request, 0, 0, 0, 0, 0], 8),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret() as u64, HEAP);
    assert_eq!(h.mem.page_count(), 4);
    assert_eq!(
        h.call_with_pages(1, Sysno::Brk, [request, 0, 0, 0, 0, 0], 7),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret() as u64, request);
    assert_eq!(h.mem.page_count(), 7);
}
