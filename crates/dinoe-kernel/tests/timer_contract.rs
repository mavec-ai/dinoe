use dinoe_abi::errno::Errno;
use dinoe_abi::fcntl::{O_CLOEXEC, O_NONBLOCK};
use dinoe_abi::sysno::Sysno;
use dinoe_abi::time::{
    CLOCK_BOOTTIME, CLOCK_MONOTONIC, CLOCK_PROCESS_CPUTIME_ID, CLOCK_REALTIME,
    CLOCK_THREAD_CPUTIME_ID, REALTIME_EPOCH_NS, TIMER_ABSTIME,
};
use dinoe_abi::timerfd::{TFD_CLOEXEC, TFD_NONBLOCK, TFD_TIMER_ABSTIME, TFD_TIMER_CANCEL_ON_SET};
use dinoe_cpu::CpuState;
use dinoe_kernel::process::{BlockReason, SignalDelivery};
use dinoe_kernel::vfs::MemFs;
use dinoe_kernel::{Kernel, Limits, SyscallOutcome};
use dinoe_mem::{GuestMemory, Prot};

const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x2_0000;
const AUX: u64 = DATA + 0x100;
const HEAP: u64 = 0x4_0000;

struct H {
    k: Kernel,
    cpu: CpuState,
    mem: GuestMemory,
}

fn setup_limits(limits: Limits) -> H {
    let fs = MemFs::new();
    let mut mem = GuestMemory::new();
    mem.map(DATA, 4 * 4096, Prot::READ_WRITE).unwrap();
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
    fn call(&mut self, nr: Sysno, args: [u64; 6]) -> SyscallOutcome {
        self.call_as(1, nr, args)
    }
    fn call_as(&mut self, tid: u64, nr: Sysno, args: [u64; 6]) -> SyscallOutcome {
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
    fn call_ret(&mut self, nr: Sysno, args: [u64; 6]) -> i64 {
        let outcome = self.call(nr, args);
        assert_eq!(outcome, SyscallOutcome::Completed, "syscall {nr:?}");
        self.ret()
    }
    fn call_blocked(&mut self, nr: Sysno, args: [u64; 6]) {
        let outcome = self.call(nr, args);
        assert_eq!(outcome, SyscallOutcome::Blocked, "syscall {nr:?}");
    }
    fn write_u64(&mut self, addr: u64, value: u64) {
        self.mem.write_u64(addr, value).unwrap();
    }
    fn write_timespec(&mut self, addr: u64, sec: i64, nsec: i64) {
        self.write_u64(addr, sec as u64);
        self.write_u64(addr + 8, nsec as u64);
    }
    fn read_timespec(&self, addr: u64) -> (i64, i64) {
        let sec = self.mem.read_u64(addr).unwrap() as i64;
        let nsec = self.mem.read_u64(addr + 8).unwrap() as i64;
        (sec, nsec)
    }
    fn write_abs_ns(&mut self, addr: u64, ns: u64) {
        self.write_timespec(
            addr,
            (ns / 1_000_000_000) as i64,
            (ns % 1_000_000_000) as i64,
        );
    }
    fn saved_x0(&self) -> i64 {
        // AArch64 rt_sigframe: x1 = rt_sigframe start, ucontext.mcontext.regs[0]
        // is at offset SIGINFO(128) + UC_CONTEXT(176) + MC_REGS(8).
        let frame = self.cpu.reg(1);
        self.mem.read_u64(frame + 312).unwrap() as i64
    }
    fn write_itimerspec(
        &mut self,
        addr: u64,
        val_sec: i64,
        val_nsec: i64,
        int_sec: i64,
        int_nsec: i64,
    ) {
        self.write_timespec(addr, int_sec, int_nsec);
        self.write_timespec(addr + 16, val_sec, val_nsec);
    }
    fn read_itimerspec(&self, addr: u64) -> ((i64, i64), (i64, i64)) {
        // struct itimerspec { it_interval; it_value; }; return (value, interval).
        (self.read_timespec(addr + 16), self.read_timespec(addr))
    }
    fn timerfd_create(&mut self, clock: i64, flags: u32) -> i64 {
        self.call_ret(
            Sysno::TimerfdCreate,
            [clock as u64, u64::from(flags), 0, 0, 0, 0],
        )
    }
    fn timerfd_fd(&mut self, clock: i64, flags: u32) -> u32 {
        u32::try_from(self.timerfd_create(clock, flags)).unwrap()
    }
    fn timerfd_settime(
        &mut self,
        fd: u32,
        flags: u32,
        value: (i64, i64),
        interval: (i64, i64),
        old_ptr: u64,
    ) -> i64 {
        let new_ptr = AUX + 0x800;
        self.write_itimerspec(new_ptr, value.0, value.1, interval.0, interval.1);
        self.call_ret(
            Sysno::TimerfdSettime,
            [u64::from(fd), u64::from(flags), new_ptr, old_ptr, 0, 0],
        )
    }
    fn timerfd_gettime(&mut self, fd: u32) -> ((i64, i64), (i64, i64)) {
        let out = AUX + 0x900;
        assert_eq!(
            self.call_ret(Sysno::TimerfdGettime, [u64::from(fd), out, 0, 0, 0, 0]),
            0
        );
        self.read_itimerspec(out)
    }
    fn sleep_blocking(&mut self, sec: i64, nsec: i64) {
        let req = AUX + 0xa00;
        self.write_timespec(req, sec, nsec);
        self.call_blocked(Sysno::Nanosleep, [req, 0, 0, 0, 0, 0]);
        while self.k.thread(1).unwrap().blocked.is_some() {
            assert!(self.k.advance_next_deadline());
            self.k.poll_wakeups();
        }
        assert_eq!(self.call_ret(Sysno::Nanosleep, [req, 0, 0, 0, 0, 0]), 0);
    }
    fn set_fd_flag(&mut self, fd: u32, flags: u32) {
        // F_SETFL = 4, F_GETFL = 3
        assert_eq!(
            self.call_ret(Sysno::Fcntl, [u64::from(fd), 4, u64::from(flags), 0, 0, 0]),
            0
        );
    }
    fn read_fd(&mut self, fd: u32, buf: u64, len: u64) -> i64 {
        self.call_ret(Sysno::Read, [u64::from(fd), buf, len, 0, 0, 0])
    }
    fn write_aux_iov(&mut self, addr: u64, base: u64, len: u64) {
        self.write_u64(addr, base);
        self.write_u64(addr + 8, len);
    }
    fn write_sigevent(&mut self, addr: u64, value: u64, signo: i32, notify: i32, tid: Option<i32>) {
        self.mem.write(addr, &[0u8; 64]).unwrap();
        self.mem.write_u64(addr, value).unwrap();
        self.mem.write(addr + 8, &signo.to_le_bytes()).unwrap();
        self.mem.write(addr + 12, &notify.to_le_bytes()).unwrap();
        if let Some(tid) = tid {
            self.mem.write(addr + 16, &tid.to_le_bytes()).unwrap();
        }
    }
    fn timer_create_raw(&mut self, clock: i32, sev_ptr: u64, id_ptr: u64) -> i64 {
        self.call_ret(
            Sysno::TimerCreate,
            [clock as u32 as u64, sev_ptr, id_ptr, 0, 0, 0],
        )
    }
    fn timer_create(&mut self, clock: i32, sev_ptr: u64, id_ptr: u64, expected_id: i32) {
        assert_eq!(self.timer_create_raw(clock, sev_ptr, id_ptr), 0);
        assert_eq!(self.mem.read_u32(id_ptr).unwrap() as i32, expected_id);
    }
    fn timer_settime_raw(
        &mut self,
        id: i32,
        flags: u32,
        value: (i64, i64),
        interval: (i64, i64),
        old_ptr: u64,
    ) -> i64 {
        let new_ptr = AUX + 0x800;
        self.write_itimerspec(new_ptr, value.0, value.1, interval.0, interval.1);
        self.call_ret(
            Sysno::TimerSettime,
            [id as u32 as u64, u64::from(flags), new_ptr, old_ptr, 0, 0],
        )
    }
    fn timer_settime(&mut self, id: i32, flags: u32, value: (i64, i64), interval: (i64, i64)) {
        assert_eq!(self.timer_settime_raw(id, flags, value, interval, 0), 0);
    }
    fn timer_gettime_raw(&mut self, id: i32, out: u64) -> i64 {
        self.call_ret(Sysno::TimerGettime, [id as u32 as u64, out, 0, 0, 0, 0])
    }
    fn timer_gettime(&mut self, id: i32) -> ((i64, i64), (i64, i64)) {
        let out = AUX + 0x900;
        assert_eq!(self.timer_gettime_raw(id, out), 0);
        self.read_itimerspec(out)
    }
    fn timer_getoverrun_raw(&mut self, id: i32) -> i64 {
        self.call_ret(Sysno::TimerGetoverrun, [id as u32 as u64, 0, 0, 0, 0, 0])
    }
    fn timer_delete_raw(&mut self, id: i32) -> i64 {
        self.call_ret(Sysno::TimerDelete, [id as u32 as u64, 0, 0, 0, 0, 0])
    }
    fn write_itimerval(
        &mut self,
        addr: u64,
        val_sec: i64,
        val_usec: i64,
        int_sec: i64,
        int_usec: i64,
    ) {
        self.write_u64(addr, int_sec as u64);
        self.write_u64(addr + 8, int_usec as u64);
        self.write_u64(addr + 16, val_sec as u64);
        self.write_u64(addr + 24, val_usec as u64);
    }
    fn read_itimerval(&self, addr: u64) -> ((i64, i64), (i64, i64)) {
        let isec = self.mem.read_u64(addr).unwrap() as i64;
        let iusec = self.mem.read_u64(addr + 8).unwrap() as i64;
        let vsec = self.mem.read_u64(addr + 16).unwrap() as i64;
        let vusec = self.mem.read_u64(addr + 24).unwrap() as i64;
        ((vsec, vusec), (isec, iusec))
    }
    fn setitimer_raw(
        &mut self,
        which: u64,
        val_sec: i64,
        val_usec: i64,
        int_sec: i64,
        int_usec: i64,
        old_ptr: u64,
    ) -> i64 {
        let new_ptr = AUX + 0x800;
        self.write_itimerval(new_ptr, val_sec, val_usec, int_sec, int_usec);
        self.call_ret(Sysno::Setitimer, [which, new_ptr, old_ptr, 0, 0, 0])
    }
    fn getitimer_raw(&mut self, which: u64, out: u64) -> i64 {
        self.call_ret(Sysno::Getitimer, [which, out, 0, 0, 0, 0])
    }
    fn getitimer(&mut self, which: u64) -> ((i64, i64), (i64, i64)) {
        let out = AUX + 0x900;
        assert_eq!(self.getitimer_raw(which, out), 0);
        self.read_itimerval(out)
    }
    fn install_handler(&mut self, signal: u32) {
        let act = AUX + 0x1000;
        let mut raw = [0u8; 32];
        raw[0..8].copy_from_slice(&(CODE + 0x1000).to_le_bytes());
        // SA_RESTORER | SA_NODEFER
        raw[8..16].copy_from_slice(&(0x0400_0000u64 | 0x4000_0000u64).to_le_bytes());
        raw[16..24].copy_from_slice(&(CODE + 0x2000).to_le_bytes());
        raw[24..32].copy_from_slice(&0u64.to_le_bytes());
        self.mem.write(act, &raw).unwrap();
        assert_eq!(
            self.call_ret(Sysno::RtSigaction, [u64::from(signal), act, 0, 8, 0, 0]),
            0
        );
    }
    fn set_signal_action_value(&mut self, signal: u32, handler: u64) {
        let act = AUX + 0x1000;
        let mut raw = [0u8; 32];
        raw[0..8].copy_from_slice(&handler.to_le_bytes());
        raw[8..16].copy_from_slice(&(0x0400_0000u64 | 0x4000_0000u64).to_le_bytes());
        raw[16..24].copy_from_slice(&(CODE + 0x2000).to_le_bytes());
        self.mem.write(act, &raw).unwrap();
        assert_eq!(
            self.call_ret(Sysno::RtSigaction, [u64::from(signal), act, 0, 8, 0, 0]),
            0
        );
    }
    fn set_sigmask(&mut self, how: u64, signal: u32) {
        let mask_addr = AUX + 0x1100;
        let mask = 1u64 << (signal - 1);
        self.mem.write_u64(mask_addr, mask).unwrap();
        assert_eq!(
            self.call_ret(Sysno::RtSigprocmask, [how, mask_addr, 0, 8, 0, 0]),
            0
        );
    }
    fn block_signal(&mut self, signal: u32) {
        self.set_sigmask(0, signal);
    }
    fn unblock_signal(&mut self, signal: u32) {
        self.set_sigmask(1, signal);
    }
    fn deliver_signal(&mut self, tid: u64) -> SignalDelivery {
        self.cpu.set_sp(DATA + 0x3000);
        self.k
            .deliver_pending_signal(tid, &mut self.cpu, &mut self.mem)
    }
    fn clone_thread(&mut self) -> u64 {
        const THREAD_FLAGS: u64 = 0x100
            | 0x200
            | 0x400
            | 0x800
            | 0x1_0000
            | 0x4_0000
            | 0x40_0000
            | 0x10_0000
            | 0x100_0000;
        let parent_ptr = AUX + 0x1400;
        let child_ptr = AUX + 0x1408;
        let outcome = self.call(
            Sysno::Clone,
            [THREAD_FLAGS, DATA + 0x3000, parent_ptr, 0, child_ptr, 0],
        );
        let SyscallOutcome::Clone(clone) = outcome else {
            panic!("expected clone outcome, got {outcome:?}");
        };
        assert_eq!(clone.child_tid, 2);
        assert_eq!(self.mem.read_u32(parent_ptr).unwrap(), 2);
        2
    }
    fn read_siginfo(&self) -> (i32, i32, i32, i32, i64) {
        // AArch64 rt_sigframe: x1 points at siginfo_t, x2 at ucontext_t.
        let addr = self.cpu.reg(1);
        let raw = self.mem.read(addr, 128).unwrap();
        (
            i32::from_le_bytes(raw[0..4].try_into().unwrap()),
            i32::from_le_bytes(raw[8..12].try_into().unwrap()),
            i32::from_le_bytes(raw[16..20].try_into().unwrap()),
            i32::from_le_bytes(raw[20..24].try_into().unwrap()),
            i64::from_le_bytes(raw[24..32].try_into().unwrap()),
        )
    }
}

#[test]
fn timerfd_create_clocks_flags_and_limits() {
    let mut h = setup();
    for (clock, expected) in [
        (0i64, None),
        (1, None),
        (7, None),
        (8, Some(neg(Errno::Perm))),
        (9, Some(neg(Errno::Perm))),
        (2, Some(neg(Errno::Inval))),
        (3, Some(neg(Errno::Inval))),
        (4, Some(neg(Errno::Inval))),
        (5, Some(neg(Errno::Inval))),
        (6, Some(neg(Errno::Inval))),
        (11, Some(neg(Errno::Inval))),
        (99, Some(neg(Errno::Inval))),
        (-1, Some(neg(Errno::Inval))),
    ] {
        let fd = h.timerfd_create(clock, 0);
        if let Some(expected) = expected {
            assert_eq!(fd, expected, "clock {clock}");
        } else {
            assert!(fd >= 3, "clock {clock} fd {fd}");
            assert_eq!(h.call_ret(Sysno::Close, [fd as u64, 0, 0, 0, 0, 0]), 0);
        }
    }
    // Invalid flags win over alarm-clock EPERM.
    assert_eq!(
        h.timerfd_create(8, 4),
        neg(Errno::Inval),
        "invalid flags before alarm capability check"
    );
    for (flags, expected) in [
        (0u32, None),
        (TFD_CLOEXEC, None),
        (TFD_NONBLOCK, None),
        (TFD_CLOEXEC | TFD_NONBLOCK, None),
        (1, Some(neg(Errno::Inval))),
        (2, Some(neg(Errno::Inval))),
        (0x10000, Some(neg(Errno::Inval))),
    ] {
        let fd = h.timerfd_create(CLOCK_MONOTONIC as i64, flags);
        if let Some(expected) = expected {
            assert_eq!(fd, expected, "flags {flags:#x}");
        } else {
            assert!(fd >= 3, "flags {flags:#x} fd {fd}");
            let fd = fd as u32;
            let getfl = h.call_ret(Sysno::Fcntl, [u64::from(fd), 3, 0, 0, 0, 0]);
            let expected_fl = 2 | if flags & TFD_NONBLOCK != 0 {
                O_NONBLOCK as i64
            } else {
                0
            };
            assert_eq!(getfl, expected_fl);
            let getfd = h.call_ret(Sysno::Fcntl, [u64::from(fd), 1, 0, 0, 0, 0]);
            assert_eq!(getfd, i64::from(flags & TFD_CLOEXEC != 0), "CLOEXEC flag");
            assert_eq!(h.call_ret(Sysno::Close, [u64::from(fd), 0, 0, 0, 0, 0]), 0);
        }
    }
    // System limit counts timerfd objects; closing frees the slot.
    let mut tiny = setup_limits(Limits {
        max_timerfds: 1,
        ..Limits::default()
    });
    let fd = tiny.timerfd_fd(CLOCK_MONOTONIC as i64, 0);
    assert_eq!(
        tiny.timerfd_create(CLOCK_MONOTONIC as i64, 0),
        neg(Errno::NFile)
    );
    assert_eq!(
        tiny.call_ret(Sysno::Close, [u64::from(fd), 0, 0, 0, 0, 0]),
        0
    );
    assert!(tiny.timerfds_is_empty());
    let fd = tiny.timerfd_fd(CLOCK_MONOTONIC as i64, 0);
    assert_eq!(
        tiny.call_ret(Sysno::Close, [u64::from(fd), 0, 0, 0, 0, 0]),
        0
    );
}

trait KernelTestExt {
    fn timerfds_is_empty(&self) -> bool;
}
impl KernelTestExt for H {
    fn timerfds_is_empty(&self) -> bool {
        self.k.timerfds().is_empty()
    }
}

#[test]
fn timerfd_settime_validation_order_disarm_and_old_value() {
    let mut h = setup();
    let fd = h.timerfd_fd(CLOCK_MONOTONIC as i64, 0);
    // Initial gettime zero.
    assert_eq!(h.timerfd_gettime(fd), ((0, 0), (0, 0)));

    let new_ptr = AUX + 0x800;
    h.write_itimerspec(new_ptr, 1, 0, 0, 0);
    // Invalid flags and invalid timespec return EINVAL before fd lookup.
    for flags in [4u32, 0x8000_0000] {
        assert_eq!(
            h.call_ret(
                Sysno::TimerfdSettime,
                [999, u64::from(flags), new_ptr, 0, 0, 0]
            ),
            neg(Errno::Inval)
        );
    }
    h.write_itimerspec(new_ptr, 0, 1_000_000_000, 0, 0);
    assert_eq!(
        h.call_ret(Sysno::TimerfdSettime, [999, 0, new_ptr, 0, 0, 0]),
        neg(Errno::Inval)
    );
    h.write_itimerspec(new_ptr, -1, 0, 0, 0);
    assert_eq!(
        h.call_ret(Sysno::TimerfdSettime, [999, 0, new_ptr, 0, 0, 0]),
        neg(Errno::Inval)
    );
    h.write_itimerspec(new_ptr, 1, 0, 0, 0);
    // new EFAULT precedes flag/spec validation and fd lookup.
    assert_eq!(
        h.call_ret(Sysno::TimerfdSettime, [999, 8, 0, 0, 0, 0]),
        neg(Errno::Fault)
    );
    // Closed fd EBADF; open non-timerfd EINVAL.
    assert_eq!(
        h.call_ret(Sysno::TimerfdSettime, [999, 0, new_ptr, 0, 0, 0]),
        neg(Errno::BadF)
    );
    assert_eq!(
        h.call_ret(Sysno::TimerfdSettime, [0, 0, new_ptr, 0, 0, 0]),
        neg(Errno::Inval)
    );
    assert_eq!(
        h.call_ret(Sysno::TimerfdGettime, [999, AUX, 0, 0, 0, 0]),
        neg(Errno::BadF)
    );
    assert_eq!(
        h.call_ret(Sysno::TimerfdGettime, [0, AUX, 0, 0, 0, 0]),
        neg(Errno::Inval)
    );
    assert_eq!(
        h.call_ret(Sysno::TimerfdGettime, [u64::from(fd), 0, 0, 0, 0, 0]),
        neg(Errno::Fault)
    );

    // Arm 1s relative. gettime reports remaining and interval.
    let old_ptr = AUX + 0x900;
    assert_eq!(
        h.call_ret(
            Sysno::TimerfdSettime,
            [u64::from(fd), 0, new_ptr, old_ptr, 0, 0]
        ),
        0
    );
    assert_eq!(h.read_itimerspec(old_ptr), ((0, 0), (0, 0)));
    assert_eq!(h.timerfd_gettime(fd), ((1, 0), (0, 0)));

    // Advance 400ms with a blocking sleep; timer remains armed at 600ms.
    h.sleep_blocking(0, 400_000_000);
    let ((rem_s, rem_ns), (int_s, int_ns)) = h.timerfd_gettime(fd);
    assert_eq!((rem_s, rem_ns), (0, 600_000_000));
    assert_eq!((int_s, int_ns), (0, 0));

    // Disarm with a nonzero new interval: interval is retained (Linux timerfd).
    h.write_itimerspec(new_ptr, 0, 0, 0, 70_000_000);
    assert_eq!(
        h.call_ret(
            Sysno::TimerfdSettime,
            [u64::from(fd), 0, new_ptr, old_ptr, 0, 0]
        ),
        0
    );
    assert_eq!(h.read_itimerspec(old_ptr), ((0, 600_000_000), (0, 0)));
    assert_eq!(h.timerfd_gettime(fd), ((0, 0), (0, 70_000_000)));
    // (value first, interval second)

    // Absolute timestamp zero disarms and keeps interval.
    h.write_itimerspec(new_ptr, 0, 0, 0, 40_000_000);
    assert_eq!(
        h.call_ret(
            Sysno::TimerfdSettime,
            [u64::from(fd), TFD_TIMER_ABSTIME.into(), new_ptr, 0, 0, 0]
        ),
        0
    );
    assert_eq!(h.timerfd_gettime(fd), ((0, 0), (0, 40_000_000)));

    // Absolute deadline in the past expires immediately (ticks=1).
    h.write_itimerspec(new_ptr, 0, 1, 0, 0);
    assert_eq!(
        h.call_ret(
            Sysno::TimerfdSettime,
            [u64::from(fd), TFD_TIMER_ABSTIME.into(), new_ptr, 0, 0, 0]
        ),
        0
    );
    let buf = AUX + 0xb00;
    assert_eq!(h.read_fd(fd, buf, 8), 8);
    assert_eq!(h.mem.read_u64(buf).unwrap(), 1);

    // Bad old pointer fails after reprogramming (new state applied).
    assert_eq!(
        h.call_ret(Sysno::TimerfdSettime, [u64::from(fd), 0, new_ptr, 1, 0, 0]),
        neg(Errno::Fault)
    );
    // new_ptr currently points at value=1ns relative, so the timer is armed.
    assert!(h.timerfd_gettime(fd).0.0 == 0);

    // CANCEL_ON_SET without ABSTIME is accepted; unknown flag bit is invalid.
    assert_eq!(
        h.call_ret(
            Sysno::TimerfdSettime,
            [
                u64::from(fd),
                u64::from(TFD_TIMER_CANCEL_ON_SET),
                new_ptr,
                0,
                0,
                0
            ]
        ),
        0
    );
    assert_eq!(
        h.call_ret(Sysno::TimerfdSettime, [u64::from(fd), 4, new_ptr, 0, 0, 0]),
        neg(Errno::Inval)
    );
    // Relative duration overflowing u64 ns is EINVAL before fd lookup (the
    // virtual clock is already > 0 here).
    let huge = AUX + 0x840;
    h.write_itimerspec(huge, 18_446_744_073, 709_551_615, 0, 0);
    assert_eq!(
        h.call_ret(Sysno::TimerfdSettime, [999, 0, huge, 0, 0, 0]),
        neg(Errno::Inval),
        "relative overflow validation precedes EBADF"
    );
}

#[test]
fn timerfd_periodic_expiry_counts_ticks_and_blocking_reads() {
    let mut h = setup();
    let fd = h.timerfd_fd(CLOCK_MONOTONIC as i64, 0);
    // Periodic 100ms initial, 50ms interval.
    assert_eq!(
        h.timerfd_settime(fd, 0, (0, 100_000_000), (0, 50_000_000), 0),
        0
    );
    // gettime right after arming reports current remaining.
    let ((vs, vn), (is, in_)) = h.timerfd_gettime(fd);
    assert_eq!((vs, vn), (0, 100_000_000));
    assert_eq!((is, in_), (0, 50_000_000));

    // Sleep 260ms: expirations at 100,150,200,250 => 4 ticks.
    h.sleep_blocking(0, 260_000_000);
    let ((vs, vn), (is, in_)) = h.timerfd_gettime(fd);
    assert_eq!((is, in_), (0, 50_000_000));
    assert!((0..=50_000_000).contains(&vn), "remaining {vs}.{vn}");
    let buf = AUX + 0xb00;
    assert_eq!(h.read_fd(fd, buf, 8), 8);
    assert_eq!(h.mem.read_u64(buf).unwrap(), 4);
    // Reading again in nonblocking mode returns EAGAIN; short buffers EINVAL.
    h.set_fd_flag(fd, O_NONBLOCK);
    assert_eq!(h.read_fd(fd, buf, 8), neg(Errno::Again));
    assert_eq!(h.read_fd(fd, buf, 4), neg(Errno::Inval));
    h.set_fd_flag(fd, 0);
    // read of >8 bytes returns exactly 8.
    h.timerfd_settime(fd, 0, (0, 10_000_000), (0, 0), 0);
    h.sleep_blocking(0, 20_000_000);
    assert_eq!(h.read_fd(fd, buf, 16), 8);
    assert_eq!(h.mem.read_u64(buf).unwrap(), 1);

    // Blocking read on an armed one-shot wakes exactly at expiry.
    let fd2 = h.timerfd_fd(CLOCK_MONOTONIC as i64, 0);
    assert_eq!(h.timerfd_settime(fd2, 0, (0, 50_000_000), (0, 0), 0), 0);
    h.call_blocked(Sysno::Read, [u64::from(fd2), buf, 8, 0, 0, 0]);
    let fd2_id = h.k.thread(1).unwrap().tgid; // keep unused variable out; real check below
    let _ = fd2_id;
    assert!(matches!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::TimerFdRead { timerfd }) if timerfd == 2
    ));
    let before = h.k.thread(1).unwrap().blocked.clone();
    let _ = before;
    while h.k.thread(1).unwrap().blocked.is_some() {
        assert!(h.k.advance_next_deadline());
        h.k.poll_wakeups();
    }
    assert!(!h.k.thread(1).unwrap().retry_timed_out);
    // Retry blocking read completes without re-blocking.
    let outcome = h.call(Sysno::Read, [u64::from(fd2), buf, 8, 0, 0, 0]);
    assert_eq!(outcome, SyscallOutcome::Completed);
    assert_eq!(h.ret(), 8);
    assert_eq!(h.mem.read_u64(buf).unwrap(), 1);

    // Periodic timer continues after read: disarm clears ticks and interval semantics.
    h.timerfd_settime(fd, 0, (0, 30_000_000), (0, 20_000_000), 0);
    h.sleep_blocking(0, 55_000_000); // expiries 30,50 => but gettime/read eager count at 55 = 2? 30,50 ->2
    let buf2 = AUX + 0xb10;
    assert_eq!(h.read_fd(fd, buf2, 8), 8);
    assert_eq!(h.mem.read_u64(buf2).unwrap(), 2);
}

#[test]
fn timerfd_readv_scatter_and_fd_operations() {
    let mut h = setup();
    let fd = h.timerfd_fd(CLOCK_MONOTONIC as i64, 0);
    assert_eq!(h.timerfd_settime(fd, 0, (0, 20_000_000), (0, 0), 0), 0);
    h.sleep_blocking(0, 40_000_000);
    // Scatter 8-byte tick count across two 4-byte iovecs.
    let b1 = AUX + 0xc00;
    let b2 = AUX + 0xc10;
    let iov = AUX + 0xc20;
    h.write_aux_iov(iov, b1, 4);
    h.write_aux_iov(iov + 16, b2, 4);
    assert_eq!(
        h.call_ret(Sysno::Readv, [u64::from(fd), iov, 2, 0, 0, 0]),
        8
    );
    let lo = u32::from_le_bytes(h.mem.read(b1, 4).unwrap().try_into().unwrap());
    let hi = u32::from_le_bytes(h.mem.read(b2, 4).unwrap().try_into().unwrap());
    assert_eq!((u64::from(hi) << 32) | u64::from(lo), 1);
    // Total iovec length < 8 is EINVAL.
    assert_eq!(h.timerfd_settime(fd, 0, (0, 20_000_000), (0, 0), 0), 0);
    h.sleep_blocking(0, 40_000_000);
    h.write_aux_iov(iov, b1, 3);
    h.write_aux_iov(iov + 16, b2, 4);
    assert_eq!(
        h.call_ret(Sysno::Readv, [u64::from(fd), iov, 2, 0, 0, 0]),
        neg(Errno::Inval)
    );
    // write/writev EINVAL, lseek returns 0, fstat synthetic anon inode.
    assert_eq!(
        h.call_ret(Sysno::Write, [u64::from(fd), b1, 1, 0, 0, 0]),
        neg(Errno::Inval)
    );
    let wv = AUX + 0xc40;
    h.write_aux_iov(wv, b1, 8);
    assert_eq!(
        h.call_ret(Sysno::Writev, [u64::from(fd), wv, 1, 0, 0, 0]),
        neg(Errno::Inval)
    );
    assert_eq!(h.call_ret(Sysno::Lseek, [u64::from(fd), 5, 0, 0, 0, 0]), 0);
    assert_eq!(h.call_ret(Sysno::Lseek, [u64::from(fd), 5, 2, 0, 0, 0]), 0);
    assert_eq!(h.call_ret(Sysno::Lseek, [u64::from(fd), 0, 1, 0, 0, 0]), 0);
    let st = AUX + 0xd00;
    assert_eq!(h.call_ret(Sysno::Fstat, [u64::from(fd), st, 0, 0, 0, 0]), 0);
    let raw = h.mem.read(st, 128).unwrap();
    let mode = u32::from_le_bytes(raw[16..20].try_into().unwrap());
    assert_eq!(mode & 0o170777, 0o100600);
    // dup shares nonblock and timer object refcount.
    let dup = h.call_ret(Sysno::Dup, [u64::from(fd), 0, 0, 0, 0, 0]) as u32;
    h.set_fd_flag(fd, O_NONBLOCK);
    assert_eq!(
        h.call_ret(Sysno::Fcntl, [u64::from(dup), 3, 0, 0, 0, 0]),
        2 | O_NONBLOCK as i64
    );
    assert_eq!(h.k.timerfds().len(), 1);
    assert_eq!(h.k.timerfds().values().next().unwrap().refs, 2);
    assert_eq!(h.call_ret(Sysno::Close, [u64::from(fd), 0, 0, 0, 0, 0]), 0);
    assert_eq!(h.k.timerfds().values().next().unwrap().refs, 1);
    assert_eq!(h.call_ret(Sysno::Close, [u64::from(dup), 0, 0, 0, 0, 0]), 0);
    assert!(h.k.timerfds().is_empty());
    // Closed fd read is EBADF.
    assert_eq!(h.read_fd(fd, b1, 8), neg(Errno::BadF));
}

#[test]
fn timerfd_poll_ppoll_and_epoll_readiness() {
    let mut h = setup();
    let fd = h.timerfd_fd(CLOCK_MONOTONIC as i64, 0);
    let pfd = AUX + 0xe00;
    // pollfd { i32 fd, i16 events, i16 revents }
    let mut raw = [0u8; 8];
    raw[0..4].copy_from_slice(&(fd as i32).to_le_bytes());
    raw[4..6].copy_from_slice(&1i16.to_le_bytes()); // POLLIN
    h.mem.write(pfd, &raw).unwrap();
    // Not armed -> ppoll with zero timeout returns 0 and revents 0.
    let zero_ts = AUX + 0xe80;
    h.write_timespec(zero_ts, 0, 0);
    assert_eq!(h.call_ret(Sysno::Ppoll, [pfd, 1, zero_ts, 0, 0, 0]), 0);
    // Arm 30ms; blocking ppoll watches the timerfd (no explicit ppoll deadline).
    assert_eq!(h.timerfd_settime(fd, 0, (0, 30_000_000), (0, 0), 0), 0);
    h.call_blocked(Sysno::Ppoll, [pfd, 1, 0, 0, 0, 0]);
    while h.k.thread(1).unwrap().blocked.is_some() {
        assert!(h.k.advance_next_deadline());
        h.k.poll_wakeups();
    }
    assert_eq!(h.call_ret(Sysno::Ppoll, [pfd, 1, 0, 0, 0, 0]), 1);
    let out = h.mem.read(pfd, 8).unwrap();
    assert_eq!(i16::from_le_bytes(out[6..8].try_into().unwrap()), 1);
    // Expired state remains until read; POLLOUT-only poll returns 0.
    let mut pout = raw;
    pout[4..6].copy_from_slice(&4i16.to_le_bytes());
    let pfd2 = AUX + 0xe10;
    h.mem.write(pfd2, &pout).unwrap();
    assert_eq!(h.call_ret(Sysno::Ppoll, [pfd2, 1, zero_ts, 0, 0, 0]), 0);

    // Epoll readiness appears only after expiry.
    let ep = h.call_ret(Sysno::EpollCreate1, [0, 0, 0, 0, 0, 0]) as u32;
    let ev = AUX + 0xe20;
    let mut eraw = [0u8; 16];
    eraw[0..4].copy_from_slice(&1u32.to_le_bytes()); // EPOLLIN
    eraw[8..16].copy_from_slice(&0x1234u64.to_le_bytes());
    h.mem.write(ev, &eraw).unwrap();
    let fd2 = h.timerfd_fd(CLOCK_MONOTONIC as i64, 0);
    assert_eq!(
        h.call_ret(
            Sysno::EpollCtl,
            [u64::from(ep), 1, u64::from(fd2), ev, 0, 0]
        ),
        0
    );
    let outev = AUX + 0xe40;
    // epoll_pwait timeout 0 while empty.
    assert_eq!(
        h.call_ret(Sysno::EpollPwait, [u64::from(ep), outev, 4, 0, 0, 8]),
        0
    );
    assert_eq!(h.timerfd_settime(fd2, 0, (0, 25_000_000), (0, 0), 0), 0);
    // Blocked epoll_pwait with infinite timeout (-1ms); timerfd expiry wakes it.
    let infinite = (-1i64) as u64;
    h.call_blocked(Sysno::EpollPwait, [u64::from(ep), outev, 4, infinite, 0, 8]);
    while h.k.thread(1).unwrap().blocked.is_some() {
        assert!(h.k.advance_next_deadline());
        h.k.poll_wakeups();
    }
    assert_eq!(
        h.call_ret(Sysno::EpollPwait, [u64::from(ep), outev, 4, infinite, 0, 8]),
        1
    );
    let delivered = h.mem.read(outev, 16).unwrap();
    assert_eq!(u32::from_le_bytes(delivered[0..4].try_into().unwrap()), 1);
    assert_eq!(
        u64::from_le_bytes(delivered[8..16].try_into().unwrap()),
        0x1234
    );
    // Readiness read via poll on epoll descriptor (consume ticks first so the
    // level-triggered timerfd is no longer ready).
    let buf = AUX + 0xe90;
    assert_eq!(h.read_fd(fd2, buf, 8), 8);
    assert_eq!(h.mem.read_u64(buf).unwrap(), 1);
    let poll_ep = AUX + 0xe60;
    let mut peraw = [0u8; 8];
    peraw[0..4].copy_from_slice(&(ep as i32).to_le_bytes());
    peraw[4..6].copy_from_slice(&1i16.to_le_bytes());
    h.mem.write(poll_ep, &peraw).unwrap();
    assert_eq!(h.call_ret(Sysno::Ppoll, [poll_ep, 1, zero_ts, 0, 0, 0]), 0);
    // Re-arm fd2; poll on the epoll descriptor sees readiness after expiry.
    assert_eq!(h.timerfd_settime(fd2, 0, (0, 10_000_000), (0, 0), 0), 0);
    h.sleep_blocking(0, 20_000_000);
    assert_eq!(h.call_ret(Sysno::Ppoll, [poll_ep, 1, zero_ts, 0, 0, 0]), 1);
    assert_eq!(h.read_fd(fd2, buf, 8), 8);
}

#[test]
fn timerfd_boottime_and_realtime_absolute() {
    let mut h = setup();
    // Boottime behaves as monotonic elapsed time.
    let boot = h.timerfd_fd(CLOCK_BOOTTIME as i64, 0);
    assert_eq!(h.timerfd_settime(boot, 0, (1, 0), (0, 0), 0), 0);
    h.sleep_blocking(0, 300_000_000);
    assert_eq!(h.timerfd_gettime(boot).0, (0, 700_000_000));
    // Realtime absolute: fixed epoch + elapsed, converted to a monotonic deadline.
    let real = h.timerfd_fd(CLOCK_REALTIME as i64, 0);
    let abs_sec = (REALTIME_EPOCH_NS / 1_000_000_000 + 2) as i64;
    let new_ptr = AUX + 0x800;
    h.write_itimerspec(new_ptr, abs_sec, 0, 0, 0);
    assert_eq!(
        h.call_ret(
            Sysno::TimerfdSettime,
            [
                u64::from(real),
                u64::from(TFD_TIMER_ABSTIME),
                new_ptr,
                0,
                0,
                0
            ]
        ),
        0
    );
    assert_eq!(h.timerfd_gettime(real).0, (1, 700_000_000));
    // CLOCK_TAI/raw/coarse rejected.
    for clock in [4i64, 5, 6, 11] {
        assert_eq!(h.timerfd_create(clock, 0), neg(Errno::Inval));
    }
    // Unused constants sanity.
    assert_eq!(CLOCK_PROCESS_CPUTIME_ID, 2);
    assert_eq!(CLOCK_THREAD_CPUTIME_ID, 3);
    assert_eq!(O_CLOEXEC, TFD_CLOEXEC);
}

#[test]
fn posix_timer_create_ids_clocks_and_error_order() {
    let mut h = setup();
    let sev = AUX + 0x1300;
    let id_ptr = AUX + 0x1200;
    h.write_u64(id_ptr, 0xdead_beef);
    // Supported clocks and NULL sigevent => IDs 0,1,2,3,4 in this order.
    h.timer_create(CLOCK_MONOTONIC as i32, 0, id_ptr, 0);
    assert_eq!(h.timer_gettime(0), ((0, 0), (0, 0)));
    h.timer_create(CLOCK_REALTIME as i32, 0, id_ptr, 1);
    h.timer_create(CLOCK_BOOTTIME as i32, 0, id_ptr, 2);
    h.timer_create(CLOCK_PROCESS_CPUTIME_ID as i32, 0, id_ptr, 3);
    h.timer_create(CLOCK_THREAD_CPUTIME_ID as i32, 0, id_ptr, 4);
    for id in 0..=4 {
        assert_eq!(h.timer_delete_raw(id), 0);
        assert_eq!(h.timer_delete_raw(id), neg(Errno::Inval));
    }
    // Unsupported clocks reject before consuming an ID.
    for (clock, expected) in [
        (4i32, neg(Errno::NotSup)),
        (5, neg(Errno::NotSup)),
        (6, neg(Errno::NotSup)),
        (10, neg(Errno::Inval)),
        (11, neg(Errno::Inval)),
        (99, neg(Errno::Inval)),
        (-1, neg(Errno::Inval)),
    ] {
        h.write_u64(id_ptr, 0xdead_beef);
        assert_eq!(
            h.timer_create_raw(clock, 0, id_ptr),
            expected,
            "clock {clock}"
        );
        assert_eq!(h.mem.read_u64(id_ptr).unwrap(), 0xdead_beef);
    }
    // Copying sigevent precedes clock validation.
    assert_eq!(
        h.timer_create_raw(99, 1, id_ptr),
        neg(Errno::Fault),
        "bad sev pointer wins over bad clock"
    );
    // Bad sigevent consumes an ID (5) but does not write the output.
    h.write_sigevent(sev, 0, 10, 3, None);
    h.write_u64(id_ptr, 0xdead_beef);
    assert_eq!(h.timer_create_raw(1, sev, id_ptr), neg(Errno::Inval));
    assert_eq!(h.mem.read_u64(id_ptr).unwrap(), 0xdead_beef);
    // Alarm clock consumes ID 6, writes it, then fails EPERM.
    h.write_sigevent(sev, 0x42, 10, 0, None);
    assert_eq!(h.timer_create_raw(8, sev, id_ptr), neg(Errno::Perm));
    assert_eq!(h.mem.read_u32(id_ptr).unwrap(), 6);
    // Next successful create receives ID 7 (failed attempts consumed 5 and 6).
    h.write_sigevent(sev, 0, 10, 0, None);
    h.timer_create(1, sev, id_ptr, 7);
    // Null output pointer fails after ID allocation and consumes ID 8.
    assert_eq!(h.timer_create_raw(1, sev, 0), neg(Errno::Fault));
    h.timer_create(1, 0, id_ptr, 9);
    // Per-process limit returns EAGAIN before consuming another ID.
    let mut tiny = setup_limits(Limits {
        max_posix_timers: 1,
        ..Limits::default()
    });
    tiny.timer_create(1, 0, id_ptr, 0);
    tiny.write_u64(id_ptr, 0xdead_beef);
    assert_eq!(tiny.timer_create_raw(1, 0, id_ptr), neg(Errno::Again));
    assert_eq!(tiny.mem.read_u64(id_ptr).unwrap(), 0xdead_beef);
    assert_eq!(tiny.timer_delete_raw(0), 0);
    tiny.timer_create(1, 0, id_ptr, 1);
}

#[test]
fn posix_timer_sigevent_validation_matrix() {
    let mut h = setup();
    let sev = AUX + 0x1300;
    let id_ptr = AUX + 0x1200;
    let try_create = |h: &mut H, clock: i32, sev: u64, id_ptr: u64| -> (i64, Option<i32>) {
        h.write_u64(id_ptr, 0xdead_beef);
        let ret = h.timer_create_raw(clock, sev, id_ptr);
        let id = if ret == 0 {
            Some(h.mem.read_u32(id_ptr).unwrap() as i32)
        } else {
            assert_eq!(
                h.mem.read_u64(id_ptr).unwrap(),
                0xdead_beef,
                "failed create must not write id except alarm EPERM"
            );
            None
        };
        (ret, id)
    };
    for notify in [3, 5, -1, 100] {
        h.write_sigevent(sev, 0, 10, notify, None);
        let (ret, _) = try_create(&mut h, 1, sev, id_ptr);
        assert_eq!(ret, neg(Errno::Inval), "notify {notify}");
    }
    for signo in [0, -1, 65, 100] {
        h.write_sigevent(sev, 0, signo, 0, None);
        let (ret, _) = try_create(&mut h, 1, sev, id_ptr);
        assert_eq!(ret, neg(Errno::Inval), "signal signo {signo}");
        h.write_sigevent(sev, 0, signo, 2, None);
        let (ret, _) = try_create(&mut h, 1, sev, id_ptr);
        assert_eq!(ret, neg(Errno::Inval), "thread signo {signo}");
        h.write_sigevent(sev, 0, signo, 4, Some(1));
        let (ret, _) = try_create(&mut h, 1, sev, id_ptr);
        assert_eq!(ret, neg(Errno::Inval), "thread_id signo {signo}");
    }
    for (notify, signo) in [(0, 1), (0, 64), (2, 10)] {
        h.write_sigevent(sev, 0x1234, signo, notify, None);
        let (ret, id) = try_create(&mut h, 1, sev, id_ptr);
        assert_eq!(ret, 0, "notify {notify} signo {signo}");
        assert_eq!(h.timer_delete_raw(id.unwrap()), 0);
    }
    // SIGEV_NONE does not validate sigev_signo.
    for signo in [0, -1, 65] {
        h.write_sigevent(sev, 0, signo, 1, None);
        let (ret, id) = try_create(&mut h, 1, sev, id_ptr);
        assert_eq!(ret, 0, "SIGEV_NONE signo {signo}");
        assert_eq!(h.timer_delete_raw(id.unwrap()), 0);
    }
    // SIGEV_THREAD_ID requires a live thread in the caller's group.
    for tid in [0, -1, 2, 1_000_000] {
        h.write_sigevent(sev, 0, 10, 4, Some(tid));
        let (ret, _) = try_create(&mut h, 1, sev, id_ptr);
        assert_eq!(ret, neg(Errno::Inval), "tid {tid}");
    }
    h.write_sigevent(sev, 0x99, 10, 4, Some(1));
    let (ret, id) = try_create(&mut h, 1, sev, id_ptr);
    assert_eq!(ret, 0);
    assert_eq!(h.timer_delete_raw(id.unwrap()), 0);
    // NULL sigevent with clock CPU accepted; null id pointer faults.
    let (ret, id) = try_create(&mut h, 1, 0, id_ptr);
    assert_eq!(ret, 0);
    assert_eq!(h.timer_delete_raw(id.unwrap()), 0);
    assert_eq!(h.timer_create_raw(1, 0, 0), neg(Errno::Fault));
}

#[test]
fn posix_timer_settime_gettime_delete_and_none_state() {
    let mut h = setup();
    let sev = AUX + 0x1300;
    let id_ptr = AUX + 0x1200;
    h.write_sigevent(sev, 0, 0, 1, None); // SIGEV_NONE
    h.timer_create(1, sev, id_ptr, 0);
    assert_eq!(h.timer_gettime(0), ((0, 0), (0, 0)));
    assert_eq!(h.timer_getoverrun_raw(0), 0);

    // Validation order.
    assert_eq!(
        h.call_ret(Sysno::TimerSettime, [0, 0, 0, 0, 0, 0]),
        neg(Errno::Inval),
        "NULL new setting"
    );
    assert_eq!(
        h.call_ret(Sysno::TimerSettime, [0, 0, 1, 0, 0, 0]),
        neg(Errno::Fault)
    );
    let bad_spec = AUX + 0x800;
    h.write_itimerspec(bad_spec, 0, 1_000_000_000, 0, 0);
    assert_eq!(
        h.call_ret(Sysno::TimerSettime, [999, 0, bad_spec, 0, 0, 0]),
        neg(Errno::Inval)
    );
    assert_eq!(
        h.timer_settime_raw(999, 0, (1, 0), (0, 0), 0),
        neg(Errno::Inval)
    );
    assert_eq!(
        h.timer_gettime_raw(999, 0),
        neg(Errno::Inval),
        "invalid timer precedes null output pointer"
    );
    assert_eq!(h.timer_gettime_raw(0, 0), neg(Errno::Fault));
    assert_eq!(h.timer_getoverrun_raw(999), neg(Errno::Inval));
    assert_eq!(h.timer_delete_raw(999), neg(Errno::Inval));

    // Unknown flags bits are ignored except TIMER_ABSTIME.
    h.timer_settime(0, 2, (1, 0), (0, 0));
    assert_eq!(h.timer_gettime(0), ((1, 0), (0, 0)));
    let old = AUX + 0x900;
    let new_ptr = AUX + 0x800;
    h.write_itimerspec(new_ptr, 0, 0, 0, 0);
    assert_eq!(
        h.call_ret(Sysno::TimerSettime, [0, 0, new_ptr, old, 0, 0]),
        0
    );
    assert_eq!(h.read_itimerspec(old), ((1, 0), (0, 0)));
    assert_eq!(h.timer_gettime(0), ((0, 0), (0, 0)));

    // Disarm clears interval even when a new interval was supplied.
    h.timer_settime(0, 0, (0, 100_000_000), (0, 50_000_000));
    assert_eq!(h.timer_gettime(0), ((0, 100_000_000), (0, 50_000_000)));
    h.timer_settime(0, 0, (0, 0), (0, 50_000_000));
    assert_eq!(h.timer_gettime(0), ((0, 0), (0, 0)));

    // Bad old pointer returns EFAULT after applying the new setting.
    h.timer_settime(0, 0, (1, 0), (0, 0));
    assert_eq!(
        h.timer_settime_raw(0, 0, (0, 0), (0, 0), 1),
        neg(Errno::Fault)
    );
    assert_eq!(h.timer_gettime(0), ((0, 0), (0, 0)));

    // SIGEV_NONE periodic lazy gettime after clock advance.
    h.timer_settime(0, 0, (0, 100_000_000), (0, 100_000_000));
    h.sleep_blocking(0, 350_000_000);
    assert_eq!(h.timer_gettime(0), ((0, 50_000_000), (0, 100_000_000)));
    assert_eq!(h.timer_getoverrun_raw(0), 0);
    // SIGEV_NONE one-shot expires to zero.
    h.timer_settime(0, 0, (0, 100_000_000), (0, 0));
    h.sleep_blocking(0, 150_000_000);
    assert_eq!(h.timer_gettime(0), ((0, 0), (0, 0)));

    // Absolute deadline in the past on a periodic NONE timer advances immediately.
    let due_sec = 1;
    h.timer_settime(0, 1, (due_sec, 0), (0, 100_000_000));
    assert_eq!(h.timer_gettime(0).0.0, 0); // still a future relative value
    assert_eq!(h.timer_delete_raw(0), 0);
    assert_eq!(h.timer_gettime_raw(0, AUX + 0x900), neg(Errno::Inval));
    // Deleting frees the id; next id counter continued to 1.
    h.timer_create(1, sev, id_ptr, 1);
    assert_eq!(h.timer_delete_raw(1), 0);
}

#[test]
fn posix_timer_signal_siginfo_overrun_and_periodic_rearm() {
    let mut h = setup();
    let sev = AUX + 0x1300;
    let id_ptr = AUX + 0x1200;
    h.install_handler(10);
    h.block_signal(10);
    h.write_sigevent(sev, 0x1122_3344_5566_7788, 10, 0, None);
    h.timer_create(1, sev, id_ptr, 0);
    h.timer_settime(0, 0, (0, 100_000_000), (0, 100_000_000));
    h.sleep_blocking(0, 350_000_000);
    // Signal is blocked: queued pending, timer inactive, overrun not yet computed.
    assert_ne!(h.k.process(1).unwrap().shared_pending & (1 << 9), 0);
    let pending_timer =
        h.k.process(1)
            .unwrap()
            .posix_timers
            .get(&0)
            .unwrap()
            .clone();
    assert!(pending_timer.pending && !pending_timer.active);
    assert_eq!(h.timer_gettime(0), ((0, 50_000_000), (0, 100_000_000)));
    assert_eq!(h.timer_getoverrun_raw(0), 0);
    // Unblock and deliver: siginfo has timer fields and overrun=2; timer rearmed.
    h.unblock_signal(10);
    assert_eq!(h.deliver_signal(1), SignalDelivery::Handled);
    assert_eq!(h.cpu.pc(), CODE + 0x1000);
    assert_eq!(h.read_siginfo(), (10, -2, 0, 2, 0x1122_3344_5566_7788));
    assert_eq!(h.timer_getoverrun_raw(0), 2);
    let rearmed =
        h.k.process(1)
            .unwrap()
            .posix_timers
            .get(&0)
            .unwrap()
            .clone();
    assert!(rearmed.active && !rearmed.pending);
    assert_eq!(rearmed.next_expiry_ns, 400_000_000);
    assert_eq!(h.timer_gettime(0), ((0, 50_000_000), (0, 100_000_000)));
    // Next cycle with signal blocked: no missed intervals at exact delivery time.
    h.block_signal(10);
    h.sleep_blocking(0, 100_000_000);
    assert_eq!(h.timer_gettime(0), ((0, 50_000_000), (0, 100_000_000)));
    h.unblock_signal(10);
    assert_eq!(h.deliver_signal(1), SignalDelivery::Handled);
    assert_eq!(h.read_siginfo(), (10, -2, 0, 0, 0x1122_3344_5566_7788));
    assert_eq!(h.timer_getoverrun_raw(0), 0);
    let rearmed =
        h.k.process(1)
            .unwrap()
            .posix_timers
            .get(&0)
            .unwrap()
            .clone();
    assert_eq!(rearmed.next_expiry_ns, 500_000_000);
    assert_eq!(h.timer_delete_raw(0), 0);
}

#[test]
fn posix_timer_oneshot_pending_ignored_signal_and_thread_id() {
    let mut h = setup();
    let sev = AUX + 0x1300;
    let id_ptr = AUX + 0x1200;
    h.install_handler(12); // SIGUSR2
    h.block_signal(12);
    h.write_sigevent(sev, 0x55, 12, 0, None);
    h.timer_create(1, sev, id_ptr, 0);
    h.timer_settime(0, 0, (0, 100_000_000), (0, 0));
    h.sleep_blocking(0, 150_000_000);
    assert_eq!(h.timer_gettime(0), ((0, 0), (0, 0)));
    assert_eq!(h.timer_getoverrun_raw(0), 0);
    h.unblock_signal(12);
    assert_eq!(h.deliver_signal(1), SignalDelivery::Handled);
    assert_eq!(h.read_siginfo(), (12, -2, 0, 0, 0x55));
    let one =
        h.k.process(1)
            .unwrap()
            .posix_timers
            .get(&0)
            .unwrap()
            .clone();
    assert!(!one.active && !one.pending);
    assert_eq!(h.timer_delete_raw(0), 0);

    // Ignored signal: periodic timer advances without queueing; overrun remains 0.
    h.set_signal_action_value(10, 1); // SIG_IGN
    h.write_sigevent(sev, 0, 10, 0, None);
    h.timer_create(1, sev, id_ptr, 1);
    h.timer_settime(1, 0, (0, 100_000_000), (0, 100_000_000));
    h.sleep_blocking(0, 350_000_000);
    assert_eq!(h.timer_gettime(1), ((0, 50_000_000), (0, 100_000_000)));
    assert_eq!(h.timer_getoverrun_raw(1), 0);
    assert_eq!(h.k.process(1).unwrap().shared_pending & (1 << 9), 0);
    assert_eq!(h.timer_delete_raw(1), 0);

    // SIGEV_THREAD_ID targets the thread's private pending set and siginfo.
    h.install_handler(10);
    h.block_signal(10);
    h.write_sigevent(sev, 0x77, 10, 4, Some(1));
    h.timer_create(1, sev, id_ptr, 2);
    h.timer_settime(2, 0, (0, 100_000_000), (0, 0));
    h.sleep_blocking(0, 130_000_000);
    assert_eq!(h.k.process(1).unwrap().shared_pending & (1 << 9), 0);
    assert_ne!(h.k.thread(1).unwrap().signal.pending & (1 << 9), 0);
    h.unblock_signal(10);
    assert_eq!(h.deliver_signal(1), SignalDelivery::Handled);
    assert_eq!(h.read_siginfo(), (10, -2, 2, 0, 0x77));
    assert_eq!(h.timer_delete_raw(2), 0);
}

#[test]
fn posix_timer_default_sigalrm_and_fatal_delivery() {
    let mut h = setup();
    h.install_handler(14); // SIGALRM
    h.block_signal(14);
    let id_ptr = AUX + 0x1200;
    h.timer_create(1, 0, id_ptr, 0);
    h.timer_settime(0, 0, (0, 100_000_000), (0, 0));
    h.sleep_blocking(0, 150_000_000);
    h.unblock_signal(14);
    assert_eq!(h.deliver_signal(1), SignalDelivery::Handled);
    assert_eq!(h.read_siginfo(), (14, -2, 0, 0, 0));

    // Fresh process: default SIGALRM is fatal and clears timers/state.
    let mut h = setup();
    let id_ptr = AUX + 0x1200;
    h.timer_create(1, 0, id_ptr, 0);
    h.timer_settime(0, 0, (0, 100_000_000), (0, 0));
    let req = AUX + 0xa00;
    h.write_timespec(req, 0, 150_000_000);
    h.call_blocked(Sysno::Nanosleep, [req, 0, 0, 0, 0, 0]);
    // Clock jumps to the timer expiry first; the fatal signal is deliverable
    // and interrupts the still-blocked sleep.
    assert!(h.k.advance_next_deadline());
    assert_eq!(h.k.clock_ns(), 100_000_000);
    h.k.poll_wakeups();
    assert!(h.k.has_deliverable_signal(1));
    assert_eq!(h.deliver_signal(1), SignalDelivery::Terminated);
    assert_eq!(h.k.exit_code(), Some(128 + 14));
    let zombie = h.k.process(1).unwrap();
    assert!(zombie.is_zombie());
    assert!(zombie.posix_timers.is_empty());
}

#[test]
fn itimer_validation_null_disarm_and_old_pointer() {
    let mut h = setup();
    let (it_real, it_virtual, it_prof) = (0u64, 1u64, 2u64);
    assert_eq!(h.getitimer_raw(99, 0), neg(Errno::Inval));
    let out = AUX + 0x900;
    assert_eq!(h.getitimer_raw(it_real, 0), neg(Errno::Fault));
    assert_eq!(h.getitimer_raw(it_virtual, out), 0);
    assert_eq!(h.read_itimerval(out), ((0, 0), (0, 0)));
    // setitimer copies/validates new before checking `which`.
    assert_eq!(
        h.call_ret(Sysno::Setitimer, [99, 1, 0, 0, 0, 0]),
        neg(Errno::Fault)
    );
    let bad = AUX + 0x800;
    h.write_itimerval(bad, -1, 0, 0, 0);
    assert_eq!(
        h.call_ret(Sysno::Setitimer, [99, bad, 0, 0, 0, 0]),
        neg(Errno::Inval)
    );
    h.write_itimerval(bad, 0, -1, 0, 0);
    assert_eq!(
        h.call_ret(Sysno::Setitimer, [it_real, bad, 0, 0, 0, 0]),
        neg(Errno::Inval)
    );
    h.write_itimerval(bad, 0, 1_000_000, 0, 0);
    assert_eq!(
        h.call_ret(Sysno::Setitimer, [it_real, bad, 0, 0, 0, 0]),
        neg(Errno::Inval)
    );
    h.write_itimerval(bad, 1, 0, 0, 1_000_000);
    assert_eq!(
        h.call_ret(Sysno::Setitimer, [it_real, bad, 0, 0, 0, 0]),
        neg(Errno::Inval)
    );
    h.write_itimerval(bad, 1, 0, 0, 0);
    assert_eq!(
        h.call_ret(Sysno::Setitimer, [99, bad, 0, 0, 0, 0]),
        neg(Errno::Inval)
    );
    assert_eq!(
        h.call_ret(Sysno::Setitimer, [it_real, 1, 0, 0, 0, 0]),
        neg(Errno::Fault)
    );

    // Arm 1s and query; then replace with 2s returning the old setting.
    let old_ptr = AUX + 0x900;
    assert_eq!(h.setitimer_raw(it_real, 1, 0, 0, 0, old_ptr), 0);
    assert_eq!(h.read_itimerval(old_ptr), ((0, 0), (0, 0)));
    assert_eq!(h.getitimer(it_real), ((1, 0), (0, 0)));
    let new_ptr = AUX + 0x800;
    h.write_itimerval(new_ptr, 2, 250_000, 0, 300_000);
    assert_eq!(
        h.call_ret(Sysno::Setitimer, [it_real, new_ptr, old_ptr, 0, 0, 0]),
        0
    );
    assert_eq!(h.read_itimerval(old_ptr), ((1, 0), (0, 0)));
    assert_eq!(h.getitimer(it_real), ((2, 250_000), (0, 300_000)));

    // NULL new_value disarms and returns old value.
    assert_eq!(
        h.call_ret(Sysno::Setitimer, [it_real, 0, old_ptr, 0, 0, 0]),
        0
    );
    assert_eq!(h.read_itimerval(old_ptr), ((2, 250_000), (0, 300_000)));
    assert_eq!(h.getitimer(it_real), ((0, 0), (0, 0)));

    // Bad old pointer updates first then returns EFAULT.
    assert_eq!(h.setitimer_raw(it_real, 5, 0, 0, 0, 0), 0);
    h.write_itimerval(new_ptr, 0, 0, 0, 0);
    assert_eq!(
        h.call_ret(Sysno::Setitimer, [it_real, new_ptr, 1, 0, 0, 0]),
        neg(Errno::Fault)
    );
    assert_eq!(h.getitimer(it_real), ((0, 0), (0, 0)));

    // CPU timer disarm keeps the supplied interval; REAL disarm clears it.
    assert_eq!(h.setitimer_raw(it_virtual, 0, 0, 0, 50_000, 0), 0);
    assert_eq!(h.getitimer(it_virtual), ((0, 0), (0, 50_000)));
    assert_eq!(h.setitimer_raw(it_prof, 0, 0, 0, 25_000, 0), 0);
    assert_eq!(h.getitimer(it_prof), ((0, 0), (0, 25_000)));
    assert_eq!(h.setitimer_raw(it_real, 0, 0, 0, 50_000, 0), 0);
    assert_eq!(h.getitimer(it_real), ((0, 0), (0, 0)));
}

#[test]
fn itimer_real_periodic_pending_rearm_ignored_and_oneshot() {
    let mut h = setup();
    h.install_handler(14);
    h.block_signal(14);
    assert_eq!(h.setitimer_raw(0, 0, 100_000, 0, 100_000, 0), 0);
    h.sleep_blocking(0, 350_000_000);
    assert_ne!(h.k.process(1).unwrap().shared_pending & (1 << 13), 0);
    // While SIGALRM is pending the real timer is inactive (value 0, interval kept).
    assert_eq!(h.getitimer(0), ((0, 0), (0, 100_000)));
    h.unblock_signal(14);
    assert_eq!(h.deliver_signal(1), SignalDelivery::Handled);
    // Interval timer SIGALRM uses SI_KERNEL with zero timer fields.
    assert_eq!(h.read_siginfo(), (14, 128, 0, 0, 0));
    // At t=350ms the next expiry is forwarded to 400ms (50ms remaining).
    assert_eq!(h.getitimer(0), ((0, 50_000), (0, 100_000)));

    // One-shot pending delivery: inactive afterwards, disarmed reporting.
    assert_eq!(h.setitimer_raw(0, 0, 100_000, 0, 0, 0), 0);
    h.block_signal(14);
    h.sleep_blocking(0, 150_000_000);
    assert_eq!(h.getitimer(0), ((0, 0), (0, 0)));
    h.unblock_signal(14);
    assert_eq!(h.deliver_signal(1), SignalDelivery::Handled);
    assert_eq!(h.getitimer(0), ((0, 0), (0, 0)));

    // Ignored SIGALRM stops at first expiry, retaining interval but never queueing.
    let mut h = setup();
    h.set_signal_action_value(14, 1); // SIG_IGN
    assert_eq!(h.setitimer_raw(0, 0, 100_000, 0, 100_000, 0), 0);
    h.sleep_blocking(0, 350_000_000);
    assert_eq!(h.getitimer(0), ((0, 0), (0, 100_000)));
    assert_eq!(h.k.process(1).unwrap().shared_pending & (1 << 13), 0);
}

#[test]
fn itimer_virtual_and_prof_use_deterministic_cpu_time() {
    for (which, signal) in [(1u64, 26u32), (2u64, 27u32)] {
        let mut h = setup();
        h.install_handler(signal);
        // 100us initial, 50us interval => deadlines at 100k and 150k CPU ns.
        assert_eq!(h.setitimer_raw(which, 0, 100, 0, 50, 0), 0);
        let steps = if which == 1 { 150_000 } else { 120_000 };
        for _ in 0..steps {
            h.k.account_guest_instruction(1);
        }
        assert_eq!(h.k.process(1).unwrap().cpu_time_ns, steps);
        assert_eq!(h.k.thread(1).unwrap().cpu_time_ns, steps);
        assert_ne!(
            h.k.process(1).unwrap().shared_pending & (1u64 << (signal - 1)),
            0
        );
        // Pending CPU timer reports value 0 and retains interval.
        assert_eq!(h.getitimer(which), ((0, 0), (0, 50)));
        assert_eq!(h.deliver_signal(1), SignalDelivery::Handled);
        assert_eq!(h.read_siginfo(), (signal as i32, 128, 0, 0, 0));
        let expected_us = if which == 1 { 50 } else { 30 };
        assert_eq!(h.getitimer(which), ((0, expected_us), (0, 50)));
    }
}

#[test]
fn nanosleep_and_clock_nanosleep_blocking_rem_and_validation() {
    let mut h = setup();
    let req = AUX + 0xa00;
    let rem = AUX + 0xa20;
    // nanosleep validation.
    assert_eq!(
        h.call_ret(Sysno::Nanosleep, [0, 0, 0, 0, 0, 0]),
        neg(Errno::Fault)
    );
    h.write_timespec(req, 0, 1_000_000_000);
    assert_eq!(
        h.call_ret(Sysno::Nanosleep, [req, 0, 0, 0, 0, 0]),
        neg(Errno::Inval)
    );
    h.write_timespec(req, -1, 0);
    assert_eq!(
        h.call_ret(Sysno::Nanosleep, [req, 0, 0, 0, 0, 0]),
        neg(Errno::Inval)
    );
    // Zero duration returns success immediately and leaves rem untouched.
    h.write_timespec(req, 0, 0);
    h.write_u64(rem, 777);
    h.write_u64(rem + 8, 888);
    assert_eq!(h.call_ret(Sysno::Nanosleep, [req, rem, 0, 0, 0, 0]), 0);
    assert_eq!(h.mem.read_u64(rem).unwrap(), 777);
    assert_eq!(h.mem.read_u64(rem + 8).unwrap(), 888);

    // Relative sleep blocks via Sleep, advances virtual time, leaves rem untouched.
    h.write_timespec(req, 1, 0);
    h.call_blocked(Sysno::Nanosleep, [req, rem, 0, 0, 0, 0]);
    assert_eq!(h.k.clock_ns(), 0);
    match h.k.thread(1).unwrap().blocked.clone().unwrap() {
        BlockReason::Sleep {
            clock,
            deadline,
            remaining_ptr,
            write_remaining,
        } => {
            assert_eq!(clock, dinoe_kernel::timer::TimerClock::Monotonic);
            assert_eq!(deadline, 1_000_000_000);
            assert_eq!(remaining_ptr, rem);
            assert!(write_remaining);
        }
        other => panic!("unexpected block reason {other:?}"),
    }
    assert!(h.k.advance_next_deadline());
    assert_eq!(h.k.clock_ns(), 1_000_000_000);
    h.k.poll_wakeups();
    let thread = h.k.thread(1).unwrap();
    assert!(thread.blocked.is_none() && thread.retry_timed_out);
    assert_eq!(h.call_ret(Sysno::Nanosleep, [req, rem, 0, 0, 0, 0]), 0);
    assert_eq!(h.mem.read_u64(rem).unwrap(), 777);
    assert_eq!(h.mem.read_u64(rem + 8).unwrap(), 888);

    // Invalid rem pointer is not touched on successful sleep.
    h.write_timespec(req, 0, 100_000_000);
    h.call_blocked(Sysno::Nanosleep, [req, 1, 0, 0, 0, 0]);
    assert!(h.k.advance_next_deadline());
    h.k.poll_wakeups();
    assert_eq!(h.call_ret(Sysno::Nanosleep, [req, 1, 0, 0, 0, 0]), 0);

    // clock_nanosleep validates clock before req pointer.
    assert_eq!(
        h.call_ret(Sysno::ClockNanosleep, [99, 0, 0, 0, 0, 0]),
        neg(Errno::Inval)
    );
    assert_eq!(
        h.call_ret(Sysno::ClockNanosleep, [1, 0, 0, 0, 0, 0]),
        neg(Errno::Fault)
    );
    h.write_timespec(req, 0, 1_000_000_000);
    assert_eq!(
        h.call_ret(Sysno::ClockNanosleep, [1, 0, req, 0, 0, 0]),
        neg(Errno::Inval)
    );
    // Relative zero and absolute-past both return 0 without blocking.
    h.write_timespec(req, 0, 0);
    assert_eq!(h.call_ret(Sysno::ClockNanosleep, [1, 0, req, 0, 0, 0]), 0);
    let now = h.k.clock_ns();
    h.write_timespec(req, 0, 1);
    let past = AUX + 0xa40;
    h.write_timespec(past, 1, 0); // 1s absolute <= current clock 1.1s
    assert_eq!(h.call_ret(Sysno::ClockNanosleep, [1, 1, past, 0, 0, 0]), 0);
    assert!(h.k.thread(1).unwrap().blocked.is_none());

    // Unknown flag bits are ignored except TIMER_ABSTIME.
    h.write_timespec(req, 0, 100_000_000);
    h.call_blocked(Sysno::ClockNanosleep, [1, 2, req, 0, 0, 0]);
    assert!(h.k.advance_next_deadline());
    h.k.poll_wakeups();
    assert_eq!(h.call_ret(Sysno::ClockNanosleep, [1, 2, req, 0, 0, 0]), 0);
    let before = h.k.clock_ns();
    h.write_timespec(past, 0, 1);
    assert_eq!(h.call_ret(Sysno::ClockNanosleep, [1, 3, past, 0, 0, 0]), 0);
    assert_eq!(h.k.clock_ns(), before);

    // Absolute future deadline: rem pointer is ignored (even invalid).
    let abs = AUX + 0xa60;
    h.write_abs_ns(abs, before + 200_000_000);
    h.call_blocked(Sysno::ClockNanosleep, [1, 1, abs, 1, 0, 0]);
    match h.k.thread(1).unwrap().blocked.clone().unwrap() {
        BlockReason::Sleep {
            clock,
            deadline,
            write_remaining,
            ..
        } => {
            assert_eq!(clock, dinoe_kernel::timer::TimerClock::Monotonic);
            assert_eq!(deadline, before + 200_000_000);
            assert!(!write_remaining);
        }
        other => panic!("unexpected block reason {other:?}"),
    }
    assert!(h.k.advance_next_deadline());
    assert_eq!(h.k.clock_ns(), before + 200_000_000);
    h.k.poll_wakeups();
    assert_eq!(h.call_ret(Sysno::ClockNanosleep, [1, 1, abs, 1, 0, 0]), 0);

    // Realtime absolute deadline converts to the monotonic domain.
    let rt_base = h.k.clock_ns();
    let rt_target = REALTIME_EPOCH_NS + rt_base + 300_000_000;
    let rt_req = AUX + 0xa80;
    h.write_timespec(
        rt_req,
        (rt_target / 1_000_000_000) as i64,
        (rt_target % 1_000_000_000) as i64,
    );
    h.call_blocked(Sysno::ClockNanosleep, [0, 1, rt_req, 0, 0, 0]);
    assert!(h.k.advance_next_deadline());
    assert_eq!(h.k.clock_ns(), rt_base + 300_000_000);
    h.k.poll_wakeups();
    assert_eq!(
        h.call_ret(Sysno::ClockNanosleep, [0, 1, rt_req, 0, 0, 0]),
        0
    );
    let _ = now;
}

#[test]
fn sleep_signal_interrupt_writes_rem_or_efault_and_scheduler_ordering() {
    let mut h = setup();
    h.install_handler(14);
    let req = AUX + 0xa00;
    let rem = AUX + 0xa20;
    // Relative nanosleep interrupted: rem=80ms, return -EINTR, siginfo SI_KERNEL.
    assert_eq!(h.setitimer_raw(0, 0, 20_000, 0, 0, 0), 0);
    h.write_timespec(req, 0, 100_000_000);
    h.write_u64(rem, 777);
    h.write_u64(rem + 8, 888);
    h.call_blocked(Sysno::Nanosleep, [req, rem, 0, 0, 0, 0]);
    assert!(h.k.advance_next_deadline());
    assert_eq!(h.k.clock_ns(), 20_000_000);
    h.k.poll_wakeups();
    // Signal is deliverable; blocked sleep waits for signal delivery.
    assert!(h.k.thread(1).unwrap().blocked.is_some());
    assert_eq!(h.mem.read_u64(rem).unwrap(), 777);
    assert_eq!(h.deliver_signal(1), SignalDelivery::Handled);
    assert_eq!(h.cpu.reg(0) as i64, 14);
    assert_eq!(h.saved_x0(), Errno::Intr.return_value());
    assert_eq!(h.cpu.pc(), CODE + 0x1000);
    assert_eq!(h.read_siginfo(), (14, 128, 0, 0, 0));
    assert_eq!(h.read_timespec(rem), (0, 80_000_000));
    assert!(h.k.thread(1).unwrap().blocked.is_none());
    assert!(!h.k.thread(1).unwrap().retry_timed_out);

    // Invalid rem pointer on interrupted relative sleep returns -EFAULT.
    assert_eq!(h.setitimer_raw(0, 0, 20_000, 0, 0, 0), 0);
    let now = h.k.clock_ns();
    h.write_timespec(req, 0, 100_000_000);
    h.call_blocked(Sysno::Nanosleep, [req, 1, 0, 0, 0, 0]);
    assert!(h.k.advance_next_deadline());
    assert_eq!(h.k.clock_ns(), now + 20_000_000);
    h.k.poll_wakeups();
    assert_eq!(h.deliver_signal(1), SignalDelivery::Handled);
    assert_eq!(h.saved_x0(), Errno::Fault.return_value());

    // clock_nanosleep relative with bad rem => -EFAULT; absolute ignores rem => -EINTR.
    let t0 = h.k.clock_ns();
    assert_eq!(h.setitimer_raw(0, 0, 20_000, 0, 0, 0), 0);
    h.write_timespec(req, 0, 100_000_000);
    h.call_blocked(Sysno::ClockNanosleep, [1, 0, req, 1, 0, 0]);
    assert!(h.k.advance_next_deadline());
    h.k.poll_wakeups();
    assert_eq!(h.deliver_signal(1), SignalDelivery::Handled);
    assert_eq!(h.saved_x0(), Errno::Fault.return_value());
    let t1 = h.k.clock_ns();
    assert_eq!(t1, t0 + 20_000_000);
    assert_eq!(h.setitimer_raw(0, 0, 20_000, 0, 0, 0), 0);
    h.write_abs_ns(req, t1 + 100_000_000);
    h.call_blocked(Sysno::ClockNanosleep, [1, 1, req, 1, 0, 0]);
    assert!(h.k.advance_next_deadline());
    assert_eq!(h.k.clock_ns(), t1 + 20_000_000);
    h.k.poll_wakeups();
    assert_eq!(h.deliver_signal(1), SignalDelivery::Handled);
    assert_eq!(h.saved_x0(), Errno::Intr.return_value());
}

#[test]
fn cpu_clocks_sleeps_and_sibling_progress() {
    let mut h = setup();
    let ts = AUX + 0x1500;
    // Initial CPU clocks are zero; unsupported clocks are EINVAL.
    for clock in [2u64, 3] {
        assert_eq!(h.call_ret(Sysno::ClockGettime, [clock, ts, 0, 0, 0, 0]), 0);
        assert_eq!(h.read_timespec(ts), (0, 0));
        assert_eq!(h.call_ret(Sysno::ClockGetres, [clock, ts, 0, 0, 0, 0]), 0);
        assert_eq!(h.read_timespec(ts), (0, 1));
    }
    for clock in [4u64, 5, 6, 8, 9, 11, 99] {
        assert_eq!(
            h.call_ret(Sysno::ClockGettime, [clock, ts, 0, 0, 0, 0]),
            neg(Errno::Inval)
        );
        assert_eq!(
            h.call_ret(Sysno::ClockGetres, [clock, ts, 0, 0, 0, 0]),
            neg(Errno::Inval)
        );
    }
    for _ in 0..7 {
        h.k.account_guest_instruction(1);
    }
    assert_eq!(h.call_ret(Sysno::ClockGettime, [2, ts, 0, 0, 0, 0]), 0);
    assert_eq!(h.read_timespec(ts), (0, 7));
    assert_eq!(h.call_ret(Sysno::ClockGettime, [3, ts, 0, 0, 0, 0]), 0);
    assert_eq!(h.read_timespec(ts), (0, 7));

    // Sibling thread exists; process-CPU sleep wakes when sibling executes.
    let _tid2 = h.clone_thread();
    assert_eq!(h.k.thread(2).unwrap().cpu_time_ns, 0);
    assert_eq!(h.k.process(1).unwrap().cpu_time_ns, 7);
    let req = AUX + 0xa00;
    h.write_timespec(req, 0, 100); // 100ns relative process CPU
    h.call_blocked(Sysno::ClockNanosleep, [2, 0, req, 0, 0, 0]);
    for _ in 0..99 {
        h.k.account_guest_instruction(2);
    }
    assert_eq!(h.k.process(1).unwrap().cpu_time_ns, 106);
    h.k.poll_wakeups();
    assert!(
        h.k.thread(1).unwrap().blocked.is_some(),
        "deadline not reached"
    );
    h.k.account_guest_instruction(2); // process CPU = 107 == deadline
    h.k.poll_wakeups();
    let thread1 = h.k.thread(1).unwrap();
    assert!(thread1.blocked.is_none() && thread1.retry_timed_out);
    assert_eq!(h.call_ret(Sysno::ClockNanosleep, [2, 0, req, 0, 0, 0]), 0);

    // Thread-CPU sleep on thread 1 cannot be advanced by sibling instructions.
    let t1 = h.k.thread(1).unwrap().cpu_time_ns;
    h.write_timespec(req, 0, 50);
    h.call_blocked(Sysno::ClockNanosleep, [3, 0, req, 0, 0, 0]);
    for _ in 0..100 {
        h.k.account_guest_instruction(2);
    }
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().blocked.is_some());
    assert_eq!(h.k.thread(1).unwrap().cpu_time_ns, t1);
    assert!(!h.k.advance_next_deadline());
}

#[test]
fn unobserved_periodic_timer_does_not_prevent_deadlock() {
    let mut h = setup();
    let fd = h.timerfd_fd(CLOCK_MONOTONIC as i64, 0);
    assert_eq!(
        h.timerfd_settime(fd, 0, (0, 10_000_000), (0, 10_000_000), 0),
        0
    );
    // Block forever on a futex word with expected value 0 at AUX.
    h.write_u64(AUX, 0);
    let wait = AUX + 0x700;
    h.call_blocked(Sysno::Futex, [wait, 0, 0, 0, 0, 0]);
    assert!(matches!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::FutexWait { .. })
    ));
    // Unobserved periodic timerfd cannot wake anyone: deterministic deadlock.
    assert!(!h.k.advance_next_deadline());

    // An observed timerfd (blocked poll watch) is a wake-capable deadline.
    let pfd = AUX + 0x710;
    let mut raw = [0u8; 8];
    raw[0..4].copy_from_slice(&(fd as i32).to_le_bytes());
    raw[4..6].copy_from_slice(&1i16.to_le_bytes());
    h.mem.write(pfd, &raw).unwrap();
    h.call_blocked(Sysno::Ppoll, [pfd, 1, 0, 0, 0, 0]);
    assert!(h.k.advance_next_deadline());
    assert_eq!(h.k.clock_ns(), 10_000_000);
}

#[test]
fn timerfd_unwakeable_observers_yield_deadlock_instead_of_spinning() {
    const EPOLLET: u32 = 0x8000_0000;
    const EPOLLONESHOT: u32 = 0x4000_0000;
    const EPOLLOUT: u32 = 0x0000_0004;
    const POLLOUT: i16 = 0x0004;
    const INFINITE: u64 = (-1i64) as u64;
    let make_pfd = |h: &mut H, addr: u64, fd: i32, events: i16| {
        let mut raw = [0u8; 8];
        raw[0..4].copy_from_slice(&fd.to_le_bytes());
        raw[4..6].copy_from_slice(&events.to_le_bytes());
        h.mem.write(addr, &raw).unwrap();
    };
    let add_epoll = |h: &mut H, ep: u32, fd: u32, events: u32| {
        let ev = AUX + 0xe20;
        let mut raw = [0u8; 16];
        raw[0..4].copy_from_slice(&events.to_le_bytes());
        raw[8..16].copy_from_slice(&0x55u64.to_le_bytes());
        h.mem.write(ev, &raw).unwrap();
        assert_eq!(
            h.call_ret(Sysno::EpollCtl, [u64::from(ep), 1, u64::from(fd), ev, 0, 0]),
            0
        );
    };
    let outev = AUX + 0xe40;
    // ppoll on a periodic timerfd that requests only POLLOUT (or no events)
    // cannot be woken by ticks: no wake-capable deadline => deterministic deadlock.
    for events in [POLLOUT, 0] {
        let mut h = setup();
        let fd = h.timerfd_fd(CLOCK_MONOTONIC as i64, 0);
        assert_eq!(
            h.timerfd_settime(fd, 0, (0, 10_000_000), (0, 10_000_000), 0),
            0
        );
        let pfd = AUX + 0xe00;
        make_pfd(&mut h, pfd, fd as i32, events);
        h.call_blocked(Sysno::Ppoll, [pfd, 1, 0, 0, 0, 0]);
        assert!(
            !h.k.advance_next_deadline(),
            "ppoll events {events:#x} must not spin on timerfd ticks"
        );
    }
    // EpollWait with EPOLLOUT-only or zero-event interest also cannot wake.
    for events in [EPOLLOUT, 0] {
        let mut h = setup();
        let fd = h.timerfd_fd(CLOCK_MONOTONIC as i64, 0);
        assert_eq!(
            h.timerfd_settime(fd, 0, (0, 10_000_000), (0, 10_000_000), 0),
            0
        );
        let ep = h.call_ret(Sysno::EpollCreate1, [0, 0, 0, 0, 0, 0]) as u32;
        add_epoll(&mut h, ep, fd, events);
        h.call_blocked(Sysno::EpollPwait, [u64::from(ep), outev, 4, INFINITE, 0, 8]);
        assert!(
            !h.k.advance_next_deadline(),
            "epoll events {events:#x} must not spin on timerfd ticks"
        );
    }
    // Disarmed EPOLLONESHOT interest cannot wake on a rearmed periodic timer.
    {
        let mut h = setup();
        let fd = h.timerfd_fd(CLOCK_MONOTONIC as i64, 0);
        let ep = h.call_ret(Sysno::EpollCreate1, [0, 0, 0, 0, 0, 0]) as u32;
        add_epoll(&mut h, ep, fd, 1 | EPOLLONESHOT);
        assert_eq!(h.timerfd_settime(fd, 0, (0, 10_000_000), (0, 0), 0), 0);
        h.call_blocked(Sysno::EpollPwait, [u64::from(ep), outev, 4, INFINITE, 0, 8]);
        assert!(h.k.advance_next_deadline());
        h.k.poll_wakeups();
        assert_eq!(
            h.call_ret(Sysno::EpollPwait, [u64::from(ep), outev, 4, INFINITE, 0, 8]),
            1
        );
        // The interest is now disarmed; periodic expiry must not spin.
        assert_eq!(
            h.timerfd_settime(fd, 0, (0, 10_000_000), (0, 10_000_000), 0),
            0
        );
        h.call_blocked(Sysno::EpollPwait, [u64::from(ep), outev, 4, INFINITE, 0, 8]);
        assert!(!h.k.advance_next_deadline());
    }
    // EPOLLET with unread ticks: after one edge delivery, further ticks do not
    // re-arm readiness until the ticks are read; an all-blocked epoll wait must
    // deadlock rather than spin.
    {
        let mut h = setup();
        let fd = h.timerfd_fd(CLOCK_MONOTONIC as i64, 0);
        let ep = h.call_ret(Sysno::EpollCreate1, [0, 0, 0, 0, 0, 0]) as u32;
        add_epoll(&mut h, ep, fd, 1 | EPOLLET);
        assert_eq!(
            h.timerfd_settime(fd, 0, (0, 10_000_000), (0, 10_000_000), 0),
            0
        );
        h.call_blocked(Sysno::EpollPwait, [u64::from(ep), outev, 4, INFINITE, 0, 8]);
        assert!(h.k.advance_next_deadline());
        h.k.poll_wakeups();
        assert_eq!(
            h.call_ret(Sysno::EpollPwait, [u64::from(ep), outev, 4, INFINITE, 0, 8]),
            1
        );
        // Ticks still unread; last_ready holds EPOLLIN.
        h.call_blocked(Sysno::EpollPwait, [u64::from(ep), outev, 4, INFINITE, 0, 8]);
        assert!(!h.k.advance_next_deadline());
        // Reading the ticks and re-arming allows the next edge to wake.
        let buf = AUX + 0xe90;
        assert_eq!(h.read_fd(fd, buf, 8), 8);
        assert_eq!(h.mem.read_u64(buf).unwrap(), 1);
        // The blocked epoll retry now sees no readiness yet (still blocked); a
        // fresh wait after clearing blocked is needed to observe the next edge.
    }
    // ppoll on an epoll descriptor: POLLOUT-only poll or EPOLLOUT-only interest
    // cannot be woken by timerfd ticks.
    {
        for (poll_events, interest_events) in [(POLLOUT, 1u32), (1i16, EPOLLOUT)] {
            let mut h = setup();
            let fd = h.timerfd_fd(CLOCK_MONOTONIC as i64, 0);
            assert_eq!(
                h.timerfd_settime(fd, 0, (0, 10_000_000), (0, 10_000_000), 0),
                0
            );
            let ep = h.call_ret(Sysno::EpollCreate1, [0, 0, 0, 0, 0, 0]) as u32;
            add_epoll(&mut h, ep, fd, interest_events);
            let pfd = AUX + 0xe00;
            make_pfd(&mut h, pfd, ep as i32, poll_events);
            h.call_blocked(Sysno::Ppoll, [pfd, 1, 0, 0, 0, 0]);
            assert!(
                !h.k.advance_next_deadline(),
                "ppoll/epoll combination events={poll_events:#x}/{interest_events:#x} must not spin"
            );
        }
    }
}

#[test]
fn fork_shares_timerfd_object_ticks_and_reference_count() {
    let mut h = setup();
    let fd = h.timerfd_fd(CLOCK_MONOTONIC as i64, 0);
    assert_eq!(h.k.timerfds().values().next().unwrap().refs, 1);
    assert_eq!(
        h.timerfd_settime(fd, 0, (0, 10_000_000), (0, 10_000_000), 0),
        0
    );
    // Fork a child process; the timerfd fd continues to share one timer object.
    let outcome = h.call(Sysno::Clone, [17, 0, 0, 0, 0, 0]);
    let SyscallOutcome::Clone(clone) = outcome else {
        panic!("expected fork clone outcome, got {outcome:?}");
    };
    assert_eq!(clone.child_tid, 2);
    assert_eq!(h.k.process_count(), 2);
    assert_eq!(h.k.timerfds().values().next().unwrap().refs, 2);
    assert!(
        h.k.process(2)
            .unwrap()
            .fds
            .get(&fd)
            .is_some_and(|entry| matches!(entry, dinoe_kernel::FdEntry::TimerFd { id: 1 }))
    );
    // Advance to the first expiry; child reads the shared tick count.
    h.sleep_blocking(0, 15_000_000);
    let buf = AUX + 0xb00;
    assert_eq!(
        h.call_as(2, Sysno::Read, [u64::from(fd), buf, 8, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert_eq!(h.ret(), 8);
    assert_eq!(h.mem.read_u64(buf).unwrap(), 1);
    // Parent then observes empty shared ticks (nonblock) because read consumed
    // them through the shared open file description.
    assert_eq!(
        h.call_ret(
            Sysno::Fcntl,
            [u64::from(fd), 4, u64::from(O_NONBLOCK), 0, 0, 0]
        ),
        0
    );
    assert_eq!(
        h.call_ret(Sysno::Read, [u64::from(fd), buf, 8, 0, 0, 0]),
        neg(Errno::Again)
    );
    // Closing the parent descriptor drops only its reference.
    assert_eq!(h.call_ret(Sysno::Close, [u64::from(fd), 0, 0, 0, 0, 0]), 0);
    assert_eq!(h.k.timerfds().values().next().unwrap().refs, 1);
    assert_eq!(
        h.call_as(2, Sysno::Close, [u64::from(fd), 0, 0, 0, 0, 0]),
        SyscallOutcome::Completed
    );
    assert!(h.k.timerfds().is_empty());
}

#[test]
fn ioctl_on_timerfd_is_enotty() {
    let mut h = setup();
    let fd = h.timerfd_fd(CLOCK_MONOTONIC as i64, 0);
    assert_eq!(
        h.call_ret(Sysno::Ioctl, [u64::from(fd), 0x4008_5400, AUX, 0, 0, 0]),
        neg(Errno::NotTy)
    );
}

#[test]
fn posix_cpu_timers_expire_and_thread_target_exit_stops_them() {
    // Process CPU timer.
    let mut h = setup();
    let sev = AUX + 0x1300;
    let id_ptr = AUX + 0x1200;
    h.install_handler(10);
    h.write_sigevent(sev, 0x11, 10, 0, None);
    h.timer_create(2, sev, id_ptr, 0);
    h.timer_settime(0, 0, (0, 100), (0, 0)); // 100 CPU ns
    for _ in 0..99 {
        h.k.account_guest_instruction(1);
    }
    assert!(h.k.process(1).unwrap().shared_pending & (1 << 9) == 0);
    assert_eq!(h.timer_gettime(0), ((0, 1), (0, 0)));
    h.k.account_guest_instruction(1);
    assert_ne!(h.k.process(1).unwrap().shared_pending & (1 << 9), 0);
    assert_eq!(h.timer_gettime(0), ((0, 0), (0, 0)));
    assert_eq!(h.deliver_signal(1), SignalDelivery::Handled);
    assert_eq!(h.read_siginfo(), (10, -2, 0, 0, 0x11));
    assert_eq!(h.timer_delete_raw(0), 0);

    // Thread CPU timer targets the creating thread.
    let mut h = setup();
    h.install_handler(10);
    h.write_sigevent(sev, 0x22, 10, 0, None);
    h.timer_create(3, sev, id_ptr, 0);
    h.timer_settime(0, 0, (0, 50), (0, 0));
    for _ in 0..49 {
        h.k.account_guest_instruction(1);
    }
    assert_eq!(h.timer_gettime(0), ((0, 1), (0, 0)));
    h.k.account_guest_instruction(1);
    assert_ne!(h.k.process(1).unwrap().shared_pending & (1 << 9), 0);
    assert_eq!(h.deliver_signal(1), SignalDelivery::Handled);
    assert_eq!(h.timer_delete_raw(0), 0);

    // SIGEV_THREAD_ID armed timer stops when the target thread exits; its
    // queued private signal disappears with the thread.
    let mut h = setup();
    let _tid2 = h.clone_thread();
    h.install_handler(12);
    h.write_sigevent(sev, 0x33, 12, 4, Some(2));
    h.timer_create(1, sev, id_ptr, 0);
    h.timer_settime(0, 0, (0, 100_000_000), (0, 100_000_000));
    h.sleep_blocking(0, 150_000_000);
    assert_ne!(h.k.thread(2).unwrap().signal.pending & (1 << 11), 0);
    assert!(
        h.k.process(1)
            .unwrap()
            .posix_timers
            .get(&0)
            .unwrap()
            .pending
    );
    assert_eq!(
        h.call_as(2, Sysno::Exit, [0, 0, 0, 0, 0, 0]),
        SyscallOutcome::Exited
    );
    assert!(h.k.thread(2).is_none());
    let timer =
        h.k.process(1)
            .unwrap()
            .posix_timers
            .get(&0)
            .unwrap()
            .clone();
    assert!(!timer.pending && !timer.active);
    assert!(h.k.validate_timer_state().is_ok());
    // Re-arming a wall timer whose SIGEV_THREAD_ID target exited is a reachable
    // state: it stays valid and stops without firing when its deadline passes.
    h.timer_settime(0, 0, (1, 0), (0, 0));
    let rearmed =
        h.k.process(1)
            .unwrap()
            .posix_timers
            .get(&0)
            .unwrap()
            .clone();
    assert!(rearmed.active && !rearmed.pending);
    assert!(h.k.validate_timer_state().is_ok());
    h.sleep_blocking(2, 0);
    let stopped =
        h.k.process(1)
            .unwrap()
            .posix_timers
            .get(&0)
            .unwrap()
            .clone();
    assert!(!stopped.active && !stopped.pending);
    assert_eq!(h.k.process(1).unwrap().shared_pending, 0);
    assert!(h.k.validate_timer_state().is_ok());
    assert_eq!(h.timer_delete_raw(0), 0);
}

#[test]
fn posix_timer_ignore_flush_delete_pending_coalescing_and_abs() {
    // Changing disposition to SIG_IGN clears pending bit/info and rearms timer.
    let mut h = setup();
    let sev = AUX + 0x1300;
    let id_ptr = AUX + 0x1200;
    h.install_handler(10);
    h.block_signal(10);
    h.write_sigevent(sev, 0, 10, 0, None);
    h.timer_create(1, sev, id_ptr, 0);
    h.timer_settime(0, 0, (0, 100_000_000), (0, 100_000_000));
    h.sleep_blocking(0, 350_000_000);
    assert_ne!(h.k.process(1).unwrap().shared_pending & (1 << 9), 0);
    h.set_signal_action_value(10, 1); // SIG_IGN
    assert_eq!(h.k.process(1).unwrap().shared_pending & (1 << 9), 0);
    assert!(h.k.process(1).unwrap().shared_signal_info.is_empty());
    let timer =
        h.k.process(1)
            .unwrap()
            .posix_timers
            .get(&0)
            .unwrap()
            .clone();
    assert!(timer.active && !timer.pending);
    assert_eq!(timer.next_expiry_ns, 400_000_000);
    assert_eq!(h.timer_gettime(0), ((0, 50_000_000), (0, 100_000_000)));
    assert!(h.k.validate_timer_state().is_ok());

    // Deleting a timer with a pending signal: signal still delivers with its
    // old SI_TIMER metadata; timer_getoverrun then returns EINVAL.
    let mut h = setup();
    h.install_handler(12);
    h.block_signal(12);
    h.write_sigevent(sev, 0xabcd, 12, 0, None);
    h.timer_create(1, sev, id_ptr, 0);
    h.timer_settime(0, 0, (0, 100_000_000), (0, 0));
    h.sleep_blocking(0, 150_000_000);
    assert_eq!(h.timer_delete_raw(0), 0);
    assert_eq!(h.timer_getoverrun_raw(0), neg(Errno::Inval));
    h.unblock_signal(12);
    assert_eq!(h.deliver_signal(1), SignalDelivery::Handled);
    assert_eq!(h.read_siginfo(), (12, -2, 0, 0, 0xabcd));

    // Two timers with the same pending signal coalesce into one delivery, but
    // both timers finalize/rearm and record the overrun.
    let mut h = setup();
    h.install_handler(10);
    h.block_signal(10);
    h.write_sigevent(sev, 0x1, 10, 0, None);
    h.timer_create(1, sev, id_ptr, 0);
    h.write_sigevent(sev, 0x2, 10, 0, None);
    h.timer_create(1, sev, id_ptr, 1);
    h.timer_settime(0, 0, (0, 100_000_000), (0, 100_000_000));
    h.timer_settime(1, 0, (0, 100_000_000), (0, 100_000_000));
    h.sleep_blocking(0, 350_000_000);
    h.unblock_signal(10);
    assert_eq!(h.deliver_signal(1), SignalDelivery::Handled);
    assert_eq!(h.read_siginfo(), (10, -2, 0, 2, 0x1));
    assert_eq!(h.timer_getoverrun_raw(0), 2);
    assert_eq!(h.timer_getoverrun_raw(1), 2);
    for id in [0, 1] {
        let timer =
            h.k.process(1)
                .unwrap()
                .posix_timers
                .get(&id)
                .unwrap()
                .clone();
        assert!(timer.active && !timer.pending);
        assert_eq!(timer.next_expiry_ns, 400_000_000);
    }
    assert_eq!(h.deliver_signal(1), SignalDelivery::None);
    assert!(h.k.validate_timer_state().is_ok());

    // Absolute-past nonzero value queues immediately; absolute zero disarms.
    let mut h = setup();
    h.install_handler(10);
    h.block_signal(10);
    h.write_sigevent(sev, 0x77, 10, 0, None);
    h.timer_create(1, sev, id_ptr, 0);
    h.sleep_blocking(0, 100_000_000);
    // Timestamp 1ns (past relative to now=100ms).
    h.write_itimerspec(AUX + 0x800, 0, 1, 0, 0);
    assert_eq!(
        h.call_ret(
            Sysno::TimerSettime,
            [0, TIMER_ABSTIME, AUX + 0x800, 0, 0, 0]
        ),
        0
    );
    assert!(
        h.k.process(1)
            .unwrap()
            .posix_timers
            .get(&0)
            .unwrap()
            .pending
    );
    assert_ne!(h.k.process(1).unwrap().shared_pending & (1 << 9), 0);
    assert_eq!(h.timer_gettime(0), ((0, 0), (0, 0)));
    h.unblock_signal(10);
    assert_eq!(h.deliver_signal(1), SignalDelivery::Handled);
    assert_eq!(h.read_siginfo(), (10, -2, 0, 0, 0x77));
    // Arm relative with interval, then absolute zero clears interval.
    h.timer_settime(0, 0, (0, 50_000_000), (0, 25_000_000));
    h.timer_settime(0, 1, (0, 0), (0, 25_000_000));
    assert_eq!(h.timer_gettime(0), ((0, 0), (0, 0)));
}
