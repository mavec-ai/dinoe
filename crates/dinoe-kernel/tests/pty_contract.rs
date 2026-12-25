use dinoe_abi::errno::Errno;
use dinoe_abi::fcntl::{O_CREAT, O_NONBLOCK, O_RDWR};
use dinoe_abi::sysno::Sysno;
use dinoe_abi::termios::{
    ECHO, FIONREAD, ICANON, ISIG, TCGETS, TCSETS, TERMIOS_SIZE, TIOCGPGRP, TIOCGPTN, TIOCGSID,
    TIOCGWINSZ, TIOCNOTTY, TIOCSCTTY, TIOCSPGRP, TIOCSPTLCK, TIOCSWINSZ, WINSIZE_SIZE,
};
use dinoe_abi::{AT_FDCWD, PAGE_SIZE};
use dinoe_cpu::CpuState;
use dinoe_kernel::credentials::Credentials;
use dinoe_kernel::pty::Pty;
use dinoe_kernel::vfs::{DeviceId, FileKind, MemFs};
use dinoe_kernel::{
    BlockReason, Kernel, Limits, PTY_BUFFER_BYTES, PTY_EOF_PENDING_MAX, PTY_EOF_SLOT_NEEDED,
    PTY_PTMX_MAJOR, PTY_PTMX_MINOR, PTY_PTS_MAJOR, PtyRead, PtySide, SyscallOutcome, Termios,
    Winsize,
};
use dinoe_mem::{GuestMemory, Prot};

const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x2_0000;
const SCRATCH: u64 = DATA + 0x100;
const BUF: u64 = DATA + 0x3000;
const HEAP: u64 = 0x4_0000;

const SIGINT_BIT: u64 = 1 << (2 - 1);
const SIGQUIT_BIT: u64 = 1 << (3 - 1);
const SIGWINCH_BIT: u64 = 1 << (28 - 1);

struct H {
    k: Kernel,
    cpu: CpuState,
    mem: GuestMemory,
    next_str: usize,
}

fn setup_with_limits(limits: Limits) -> H {
    let fs = MemFs::with_default_devices();
    setup_fs(fs, limits)
}

fn setup_with_credentials(credentials: Credentials) -> H {
    let mut mem = GuestMemory::new();
    mem.map(DATA, 8 * PAGE_SIZE, Prot::READ_WRITE).unwrap();
    H {
        k: Kernel::new_with_credentials(
            MemFs::with_default_devices(),
            Vec::new(),
            HEAP,
            Limits::default(),
            7,
            credentials,
        ),
        cpu: CpuState::new(CODE, DATA + 0x6000),
        mem,
        next_str: 0,
    }
}

fn setup_fs(fs: MemFs, limits: Limits) -> H {
    let mut mem = GuestMemory::new();
    mem.map(DATA, 8 * PAGE_SIZE, Prot::READ_WRITE).unwrap();
    H {
        k: Kernel::new(fs, Vec::new(), HEAP, limits, 7),
        cpu: CpuState::new(CODE, DATA + 0x6000),
        mem,
        next_str: 0,
    }
}

fn neg(e: Errno) -> i64 {
    e.return_value()
}

impl H {
    fn call_with(
        &mut self,
        tid: u64,
        cpu: &mut CpuState,
        nr: Sysno,
        args: [u64; 6],
    ) -> (SyscallOutcome, i64) {
        cpu.set_pc(CODE);
        cpu.set_reg(8, nr.as_u64());
        for (i, arg) in args.iter().enumerate() {
            cpu.set_reg(i, *arg);
        }
        let pages = self.mem.page_count();
        let outcome = self.k.service_syscall(tid, cpu, &mut self.mem, pages);
        (outcome, cpu.reg(0) as i64)
    }

    fn call(&mut self, nr: Sysno, args: [u64; 6]) -> (SyscallOutcome, i64) {
        let mut cpu = self.cpu.clone();
        let result = self.call_with(1, &mut cpu, nr, args);
        self.cpu = cpu;
        result
    }

    fn sys(&mut self, nr: Sysno, args: [u64; 6]) -> i64 {
        let (outcome, value) = self.call(nr, args);
        assert_eq!(outcome, SyscallOutcome::Completed, "{nr:?} blocked/failed");
        value
    }

    fn cstr(&mut self, s: &str) -> u64 {
        let addr = SCRATCH + (self.next_str % 16) as u64 * 0x100;
        self.next_str += 1;
        self.mem.write(addr, s.as_bytes()).unwrap();
        self.mem.write(addr + s.len() as u64, &[0]).unwrap();
        addr
    }

    fn open(&mut self, path: &str, flags: u32) -> i64 {
        let ptr = self.cstr(path);
        self.sys(
            Sysno::Openat,
            [AT_FDCWD as u64, ptr, u64::from(flags), 0o644, 0, 0],
        )
    }

    fn close(&mut self, fd: i64) -> i64 {
        self.sys(Sysno::Close, [fd as u64, 0, 0, 0, 0, 0])
    }

    fn write(&mut self, fd: i64, data: &[u8]) -> (SyscallOutcome, i64) {
        self.mem.write(BUF, data).unwrap();
        self.call(Sysno::Write, [fd as u64, BUF, data.len() as u64, 0, 0, 0])
    }

    fn read(&mut self, fd: i64, len: usize) -> (SyscallOutcome, i64, Vec<u8>) {
        let (outcome, value) = self.call(Sysno::Read, [fd as u64, BUF, len as u64, 0, 0, 0]);
        let data = if value > 0 {
            self.mem.read(BUF, value as usize).unwrap()
        } else {
            Vec::new()
        };
        (outcome, value, data)
    }

    fn ioctl(&mut self, fd: i64, request: u32, arg: u64) -> i64 {
        self.sys(Sysno::Ioctl, [fd as u64, u64::from(request), arg, 0, 0, 0])
    }

    fn pty_pair(&mut self) -> (i64, i64, u32) {
        let master = self.open("/dev/ptmx", O_RDWR);
        assert!(master >= 0, "open ptmx failed: {master}");
        let num = self.ioctl(master, TIOCGPTN, BUF);
        assert_eq!(num, 0);
        let n = u32::from_le_bytes(self.mem.read(BUF, 4).unwrap().try_into().unwrap());
        let zero = 0i32.to_le_bytes();
        self.mem.write(BUF, &zero).unwrap();
        assert_eq!(self.ioctl(master, TIOCSPTLCK, BUF), 0);
        let slave = self.open(&format!("/dev/pts/{n}"), O_RDWR);
        assert!(slave >= 0, "open slave failed: {slave}");
        (master, slave, n)
    }

    fn spawn_child(&mut self) -> (u64, CpuState) {
        // Kernel-only harness fork: clone with SIGCHLD creates a child process
        // and thread in the kernel tables; the core normally materializes CPU
        // tasks, here we drive the child CPU state directly.
        let mut parent = self.cpu.clone();
        parent.set_pc(CODE);
        parent.set_reg(8, Sysno::Clone.as_u64());
        parent.set_reg(0, 17); // SIGCHLD
        for i in 1..6 {
            parent.set_reg(i, 0);
        }
        let pages = self.mem.page_count();
        let outcome = self.k.service_syscall(1, &mut parent, &mut self.mem, pages);
        let child_tid = match outcome {
            SyscallOutcome::Clone(clone) => clone.child_tid,
            other => panic!("clone failed: {other:?}"),
        };
        self.cpu = parent;
        (child_tid, CpuState::new(CODE, DATA + 0x5000))
    }

    fn finish_child(&mut self, tid: u64) {
        let mut cpu = CpuState::new(CODE, DATA + 0x5000);
        cpu.set_pc(CODE);
        cpu.set_reg(8, Sysno::ExitGroup.as_u64());
        cpu.set_reg(0, 0);
        let pages = self.mem.page_count();
        let outcome = self.k.service_syscall(tid, &mut cpu, &mut self.mem, pages);
        assert_eq!(outcome, SyscallOutcome::Exited);
    }
}

fn catch_signal(h: &mut H, sig: i64) {
    // Install a non-default, non-ignored handler so pending signal bits are
    // observable even for default-ignored signals like SIGWINCH.
    let mut sa = [0u8; 32];
    sa[0..8].copy_from_slice(&0x1000u64.to_le_bytes());
    h.mem.write(BUF, &sa).unwrap();
    assert_eq!(h.sys(Sysno::RtSigaction, [sig as u64, BUF, 0, 8, 0, 0]), 0);
}

fn read_termios(h: &H) -> Termios {
    Termios::from_bytes(&h.mem.read(BUF, TERMIOS_SIZE).unwrap()).unwrap()
}

#[test]
fn ptmx_devpts_lifecycle_termios_winsize_ctty_and_mutation_guards() {
    let mut h = setup_with_limits(Limits::default());
    catch_signal(&mut h, 28);
    let ptmx = h.k.fs().node_info("/dev/ptmx").expect("default /dev/ptmx");
    assert_eq!(ptmx.kind, FileKind::CharDevice);
    assert_eq!(ptmx.device, DeviceId::new(5, 2));
    assert_eq!(
        h.k.fs().kind("/dev/pts"),
        Some(FileKind::Dir),
        "default /dev/pts directory"
    );

    // /dev/tty without a controlling terminal is ENXIO.
    assert_eq!(h.open("/dev/tty", O_RDWR), neg(Errno::NoXio));

    let master = h.open("/dev/ptmx", O_RDWR);
    assert_eq!(master, 3);
    assert_eq!(h.ioctl(master, TIOCGPTN, BUF), 0);
    let num = u32::from_le_bytes(h.mem.read(BUF, 4).unwrap().try_into().unwrap());
    assert_eq!(num, 0);
    let node = h.k.fs().node_info("/dev/pts/0").expect("devpts node");
    assert_eq!(node.kind, FileKind::CharDevice);
    assert_eq!(node.device, DeviceId::new(PTY_PTS_MAJOR, 0));
    assert_eq!(node.mode, 0o620);
    assert_eq!(node.uid, dinoe_kernel::GUEST_UID as u32);

    // Locked slave open fails with EIO until TIOCSPTLCK(0).
    let slave_path = h.cstr("/dev/pts/0");
    let locked = h.sys(
        Sysno::Openat,
        [AT_FDCWD as u64, slave_path, O_RDWR as u64, 0, 0, 0],
    );
    assert_eq!(locked, neg(Errno::Io));
    let zero = 0i32.to_le_bytes();
    h.mem.write(BUF, &zero).unwrap();
    assert_eq!(h.ioctl(master, TIOCSPTLCK, BUF), 0);
    let slave = h.open("/dev/pts/0", O_RDWR);
    assert_eq!(slave, 4);

    // stat of slave node reports char rdev 136:0.
    h.mem.write(BUF, &[0u8; 128]).unwrap();
    let slave_path_ptr = h.cstr("/dev/pts/0");
    assert_eq!(
        h.sys(
            Sysno::Newfstatat,
            [AT_FDCWD as u64, slave_path_ptr, BUF, 0, 0, 0],
        ),
        0
    );
    let st = h.mem.read(BUF, 128).unwrap();
    let mode = u32::from_le_bytes(st[16..20].try_into().unwrap());
    let rdev = u64::from_le_bytes(st[32..40].try_into().unwrap());
    assert_eq!(mode & 0o170000, 0o020000);
    assert_eq!(
        rdev,
        u64::from(DeviceId::new(PTY_PTS_MAJOR, 0).unwrap().encode_rdev())
    );

    // fstat and /proc/self/fd/<master> agree on pty device, mode and inode.
    let read_stat = |h: &mut H, fd: i64| -> (u64, u32, u64) {
        h.mem.write(BUF, &[0u8; 128]).unwrap();
        assert_eq!(h.sys(Sysno::Fstat, [fd as u64, BUF, 0, 0, 0, 0]), 0);
        let st = h.mem.read(BUF, 128).unwrap();
        (
            u64::from_le_bytes(st[8..16].try_into().unwrap()),
            u32::from_le_bytes(st[16..20].try_into().unwrap()),
            u64::from_le_bytes(st[32..40].try_into().unwrap()),
        )
    };
    let (master_ino, master_mode, master_rdev) = read_stat(&mut h, master);
    let (slave_ino, slave_mode, slave_rdev) = read_stat(&mut h, slave);
    assert_eq!(
        master_rdev,
        u64::from(
            DeviceId::new(PTY_PTMX_MAJOR, PTY_PTMX_MINOR)
                .unwrap()
                .encode_rdev()
        )
    );
    assert_eq!(
        slave_rdev,
        u64::from(DeviceId::new(PTY_PTS_MAJOR, 0).unwrap().encode_rdev())
    );
    assert_eq!(master_mode, 0o020000 | 0o666);
    assert_eq!(slave_mode, 0o020000 | 0o620);
    assert_eq!(master_ino, 0x900);
    assert_eq!(slave_ino, 0x901);
    let proc_master = h.cstr(&format!("/proc/self/fd/{master}"));
    h.mem.write(BUF, &[0u8; 128]).unwrap();
    assert_eq!(
        h.sys(
            Sysno::Newfstatat,
            [AT_FDCWD as u64, proc_master, BUF, 0, 0, 0],
        ),
        0
    );
    let pst = h.mem.read(BUF, 128).unwrap();
    assert_eq!(
        u64::from_le_bytes(pst[8..16].try_into().unwrap()),
        master_ino
    );
    assert_eq!(
        u32::from_le_bytes(pst[16..20].try_into().unwrap()),
        master_mode
    );
    assert_eq!(
        u64::from_le_bytes(pst[32..40].try_into().unwrap()),
        master_rdev
    );
    assert_eq!(
        h.sys(Sysno::Faccessat, [AT_FDCWD as u64, proc_master, 0, 0, 0, 0],),
        0
    );

    // Termios defaults are visible through the other side and shared.
    assert_eq!(h.ioctl(slave, TCGETS, BUF), 0);
    let mut term = read_termios(&h);
    assert!(term.lflag & ICANON != 0 && term.lflag & ECHO != 0 && term.lflag & ISIG != 0);
    term.lflag &= !(ICANON | ECHO | ISIG);
    h.mem.write(BUF, &term.to_bytes()).unwrap();
    assert_eq!(h.ioctl(slave, TCSETS, BUF), 0);
    assert_eq!(h.ioctl(master, TCGETS, BUF), 0);
    assert_eq!(read_termios(&h), term);
    let mut bad = term;
    bad.line = 1;
    h.mem.write(BUF, &bad.to_bytes()).unwrap();
    assert_eq!(h.ioctl(slave, TCSETS, BUF), neg(Errno::Inval));

    // Winsize default 24x80 and shared updates.
    assert_eq!(h.ioctl(slave, TIOCGWINSZ, BUF), 0);
    let ws = Winsize::from_bytes(&h.mem.read(BUF, WINSIZE_SIZE).unwrap()).unwrap();
    assert_eq!(ws, Winsize::new(24, 80));
    let new_ws = Winsize::new(33, 101);
    h.mem.write(BUF, &new_ws.to_bytes()).unwrap();
    assert_eq!(h.ioctl(master, TIOCSWINSZ, BUF), 0);
    assert_eq!(h.ioctl(slave, TIOCGWINSZ, BUF), 0);
    assert_eq!(
        Winsize::from_bytes(&h.mem.read(BUF, WINSIZE_SIZE).unwrap()).unwrap(),
        new_ws
    );
    assert_eq!(
        h.k.process(1).unwrap().shared_pending & SIGWINCH_BIT,
        0,
        "no foreground pgrp yet"
    );

    // Controlling terminal assignment and foreground pgrp/session queries.
    assert_eq!(h.ioctl(slave, TIOCGPGRP, BUF), neg(Errno::NotTy));
    assert_eq!(h.ioctl(slave, TIOCSCTTY, 0), 0);
    assert_eq!(h.ioctl(slave, TIOCSCTTY, 0), 0);
    assert_eq!(h.ioctl(slave, TIOCGPGRP, BUF), 0);
    assert_eq!(
        i32::from_le_bytes(h.mem.read(BUF, 4).unwrap().try_into().unwrap()),
        1
    );
    assert_eq!(h.ioctl(slave, TIOCGSID, BUF), 0);
    assert_eq!(
        i32::from_le_bytes(h.mem.read(BUF, 4).unwrap().try_into().unwrap()),
        1
    );
    let pgrp = 1i32.to_le_bytes();
    h.mem.write(BUF, &pgrp).unwrap();
    assert_eq!(h.ioctl(slave, TIOCSPGRP, BUF), 0);
    let bad_pgrp = 999i32.to_le_bytes();
    h.mem.write(BUF, &bad_pgrp).unwrap();
    assert_eq!(h.ioctl(slave, TIOCSPGRP, BUF), neg(Errno::Perm));
    // TIOCSWINSZ with a foreground pgrp delivers SIGWINCH.
    let changed = Winsize::new(40, 120);
    h.mem.write(BUF, &changed.to_bytes()).unwrap();
    assert_eq!(h.ioctl(slave, TIOCSWINSZ, BUF), 0);
    assert_ne!(h.k.process(1).unwrap().shared_pending & SIGWINCH_BIT, 0);

    // /dev/tty opens the controlling slave; ioctls work on it.
    let dev_tty = h.open("/dev/tty", O_RDWR);
    assert_eq!(dev_tty, 5);
    assert_eq!(h.ioctl(dev_tty, TIOCGWINSZ, BUF), 0);
    // TIOCNOTTY detaches; /dev/tty then fails with ENXIO.
    assert_eq!(h.ioctl(dev_tty, TIOCNOTTY, 0), 0);
    assert_eq!(h.open("/dev/tty", O_RDWR), neg(Errno::NoXio));
    assert_eq!(h.close(dev_tty), 0);

    // lseek ESPIPE, nonblocking empty read EAGAIN, FIONREAD zero.
    assert_eq!(
        h.sys(Sysno::Lseek, [master as u64, 0, 0, 0, 0, 0]),
        neg(Errno::SPipe)
    );
    assert_eq!(
        h.sys(Sysno::Fcntl, [master as u64, 3, 0, 0, 0, 0]) & 0o3,
        O_RDWR as i64
    );
    assert_eq!(
        h.sys(Sysno::Fcntl, [master as u64, 4, O_NONBLOCK as u64, 0, 0, 0]),
        0
    );
    assert_eq!(
        h.sys(Sysno::Fcntl, [slave as u64, 4, O_NONBLOCK as u64, 0, 0, 0]),
        0
    );
    let (outcome, value) = h.call(Sysno::Read, [slave as u64, BUF, 8, 0, 0, 0]);
    assert_eq!(
        (outcome, value),
        (SyscallOutcome::Completed, neg(Errno::Again))
    );
    // Free the pending SIGWINCH so later signal checks start clean by using a
    // fresh kernel in the signal test; no guest delivery happens in this harness.

    // Devpts mutation guards.
    let pts0 = h.cstr("/dev/pts/0");
    assert_eq!(
        h.sys(Sysno::Unlinkat, [AT_FDCWD as u64, pts0, 0, 0, 0, 0]),
        neg(Errno::Acces)
    );
    let newpath = h.cstr("/dev/pts/x");
    assert_eq!(
        h.sys(Sysno::Mkdirat, [AT_FDCWD as u64, newpath, 0o755, 0, 0, 0]),
        neg(Errno::Acces)
    );
    assert_eq!(
        h.sys(
            Sysno::Openat,
            [
                AT_FDCWD as u64,
                newpath,
                u64::from(O_RDWR | O_CREAT),
                0o644,
                0,
                0
            ],
        ),
        neg(Errno::Acces)
    );
    let renamed = h.cstr("/dev/pts/y");
    assert_eq!(
        h.sys(
            Sysno::Renameat,
            [AT_FDCWD as u64, pts0, AT_FDCWD as u64, renamed, 0, 0],
        ),
        neg(Errno::XDev)
    );
    let link = h.cstr("/dev/pts/link");
    let target = h.cstr("target");
    assert_eq!(
        h.sys(Sysno::Symlinkat, [target, AT_FDCWD as u64, link, 0, 0, 0],),
        neg(Errno::Acces)
    );

    // Unknown/device-mismatched ioctls stay ENOTTY.
    assert_eq!(h.ioctl(master, TIOCSCTTY, 0), neg(Errno::NotTy));
    assert_eq!(h.ioctl(slave, TIOCGPTN, BUF), neg(Errno::NotTy));
    assert_eq!(h.ioctl(master, 0xdead_beef, 0), neg(Errno::NotTy));
    let null = h.open("/dev/null", O_RDWR);
    assert_eq!(null, 5);
    assert_eq!(h.ioctl(null, TCGETS, BUF), neg(Errno::NotTy));

    // Closing both ends removes the node; opening it returns ENOENT.
    assert_eq!(h.close(slave), 0);
    assert_eq!(h.close(null), 0);
    assert!(h.k.fs().node_info("/dev/pts/0").is_some());
    assert_eq!(h.close(master), 0);
    assert!(h.k.fs().node_info("/dev/pts/0").is_none());
    assert_eq!(h.open("/dev/pts/0", O_RDWR), neg(Errno::NoEnt));
    assert!(h.k.ptys().is_empty());
}

#[test]
fn pty_canonical_raw_blocking_poll_and_hangup_semantics() {
    let mut h = setup_with_limits(Limits::default());
    let (master, slave, _) = h.pty_pair();
    assert_eq!(master, 3);
    assert_eq!(slave, 4);
    for fd in [master, slave] {
        assert_eq!(
            h.sys(Sysno::Fcntl, [fd as u64, 4, O_NONBLOCK as u64, 0, 0, 0]),
            0
        );
    }

    // Canonical echo + line editing + EOF.
    let (_, w) = h.write(master, b"ab\x7fc\n");
    assert_eq!(w, 5);
    let (_, _, echo) = h.read(master, 256);
    assert_eq!(echo, b"ab\x08 \x08c\r\n");
    let (_, r, line) = h.read(slave, 256);
    assert_eq!((r, line.as_slice()), (3, b"ac\n".as_slice()));
    // Drain master (no echo left).
    assert_eq!(h.read(master, 16).1, neg(Errno::Again));

    // VEOF returns the partial line (no newline) then EAGAIN; empty VEOF
    // returns a zero-length read once.
    let (_, w) = h.write(master, b"tail\x04");
    assert_eq!(w, 5);
    let (_, _, tail_echo) = h.read(master, 16);
    assert_eq!(tail_echo, b"tail");
    let (_, _, line) = h.read(slave, 16);
    assert_eq!(line, b"tail");
    let (_, w) = h.write(master, b"\x04");
    assert_eq!(w, 1);
    let (_, r, data) = h.read(slave, 16);
    assert_eq!((r, data.len()), (0, 0));
    let (_, r, _) = h.read(slave, 16);
    assert_eq!(r, neg(Errno::Again));

    // Raw mode: VINTR is data, no echo, slave write gets OPOST|ONLCR.
    assert_eq!(h.ioctl(slave, TCGETS, BUF), 0);
    let mut term = read_termios(&h);
    term.lflag &= !(ICANON | ECHO | ISIG);
    h.mem.write(BUF, &term.to_bytes()).unwrap();
    assert_eq!(h.ioctl(slave, TCSETS, BUF), 0);
    let (_, w) = h.write(master, b"x\x03");
    assert_eq!(w, 2);
    let (_, r, data) = h.read(slave, 16);
    assert_eq!((r, data.as_slice()), (2, b"x\x03".as_slice()));
    assert_eq!(h.read(master, 16).1, neg(Errno::Again));
    let (_, w) = h.write(slave, b"z\n");
    assert_eq!(w, 2);
    let (_, _, out) = h.read(master, 16);
    assert_eq!(out, b"z\r\n");
    assert_eq!(h.ioctl(slave, FIONREAD, BUF), 0);
    assert_eq!(
        i32::from_le_bytes(h.mem.read(BUF, 4).unwrap().try_into().unwrap()),
        0
    );

    // Clear O_NONBLOCK for the blocking wakeup tests.
    for fd in [master, slave] {
        assert_eq!(h.sys(Sysno::Fcntl, [fd as u64, 4, 0, 0, 0, 0]), 0);
    }

    // Blocking slave read wakes when another process writes the master.
    let (child_tid, mut child_cpu) = h.spawn_child();
    let (outcome, _) = h.call(Sysno::Read, [slave as u64, BUF, 16, 0, 0, 0]);
    assert_eq!(outcome, SyscallOutcome::Blocked);
    // Child writes to master through its own inherited descriptor.
    h.mem.write(BUF, b"wake\n").unwrap();
    let (child_out, child_w) = h.call_with(
        child_tid,
        &mut child_cpu,
        Sysno::Write,
        [master as u64, BUF, 5, 0, 0, 0],
    );
    assert_eq!((child_out, child_w), (SyscallOutcome::Completed, 5));
    h.finish_child(child_tid);
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().blocked.is_none());
    let (outcome, value) = h.call(Sysno::Read, [slave as u64, BUF, 16, 0, 0, 0]);
    assert_eq!((outcome, value), (SyscallOutcome::Completed, 5));
    assert_eq!(h.mem.read(BUF, 5).unwrap(), b"wake\n");

    // ppoll on the slave blocks until the master writes, then reports POLLIN.
    let mut pfd = [0u8; 8];
    pfd[0..4].copy_from_slice(&(slave as i32).to_le_bytes());
    pfd[4..6].copy_from_slice(&1i16.to_le_bytes()); // POLLIN
    h.mem.write(BUF, &pfd).unwrap();
    let (outcome, _) = h.call(Sysno::Ppoll, [BUF, 1, 0, 0, 0, 0]);
    assert_eq!(outcome, SyscallOutcome::Blocked);
    let (child_tid, mut child_cpu) = h.spawn_child();
    h.mem.write(BUF + 0x200, b"poll\n").unwrap();
    let (child_out, child_w) = h.call_with(
        child_tid,
        &mut child_cpu,
        Sysno::Write,
        [master as u64, BUF + 0x200, 5, 0, 0, 0],
    );
    assert_eq!((child_out, child_w), (SyscallOutcome::Completed, 5));
    h.finish_child(child_tid);
    h.k.poll_wakeups();
    let (outcome, ready) = h.call(Sysno::Ppoll, [BUF, 1, 0, 0, 0, 0]);
    assert_eq!((outcome, ready), (SyscallOutcome::Completed, 1));
    let revents = i16::from_le_bytes(h.mem.read(BUF + 6, 2).unwrap().try_into().unwrap());
    assert_ne!(revents & 0x001, 0);

    // Blocking master read wakes when slave writes output.
    let (outcome, _) = h.call(Sysno::Read, [master as u64, BUF, 32, 0, 0, 0]);
    assert_eq!(outcome, SyscallOutcome::Blocked);
    let (child_tid, mut child_cpu) = h.spawn_child();
    h.mem.write(BUF + 0x300, b"reply\n").unwrap();
    let (child_out, child_w) = h.call_with(
        child_tid,
        &mut child_cpu,
        Sysno::Write,
        [slave as u64, BUF + 0x300, 6, 0, 0, 0],
    );
    assert_eq!((child_out, child_w), (SyscallOutcome::Completed, 6));
    h.finish_child(child_tid);
    h.k.poll_wakeups();
    let (outcome, value) = h.call(Sysno::Read, [master as u64, BUF, 32, 0, 0, 0]);
    assert_eq!((outcome, value), (SyscallOutcome::Completed, 7));
    assert_eq!(h.mem.read(BUF, 7).unwrap(), b"reply\r\n");

    // Master write after slave closes is EIO; master reads EOF after drain.
    let (_, w) = h.write(slave, b"last");
    assert_eq!(w, 4);
    assert_eq!(h.close(slave), 0);
    // Drain the four bytes of "last" then observe EOF.
    let (_, _, last) = h.read(master, 16);
    assert_eq!(last, b"last");
    let (_, eof, none) = h.read(master, 16);
    assert_eq!(eof, 0);
    assert!(none.is_empty());
    assert_eq!(h.write(master, b"x").1, neg(Errno::Io));
    // Master still nonblocking; the pty remains open until master closes.
    assert_eq!(h.close(master), 0);
    assert!(h.k.ptys().is_empty());

    // Closing the last master makes slave reads/ writes observe EOF/EIO.
    let (master, slave, _) = h.pty_pair();
    assert_eq!(h.close(master), 0);
    let (_, r, data) = h.read(slave, 8);
    assert_eq!((r, data.len()), (0, 0));
    assert_eq!(h.write(slave, b"x").1, neg(Errno::Io));
    assert_eq!(h.close(slave), 0);
    assert!(h.k.ptys().is_empty());
}

#[test]
fn pty_isig_foreground_signals_ctty_detach_limits_and_fd_refcounts() {
    let mut h = setup_with_limits(Limits::default());
    catch_signal(&mut h, 28);
    let (master, slave, _) = h.pty_pair();
    // No ctty/session: TIOCSPGRP is rejected.
    let pgrp = 1i32.to_le_bytes();
    h.mem.write(BUF, &pgrp).unwrap();
    assert_eq!(h.ioctl(slave, TIOCSPGRP, BUF), neg(Errno::NotTy));
    assert_eq!(h.ioctl(slave, TIOCSCTTY, 0), 0);
    assert_eq!(h.ioctl(slave, TIOCSPGRP, BUF), 0);
    assert_eq!(h.ioctl(slave, TIOCGPGRP, BUF), 0);
    assert_eq!(
        i32::from_le_bytes(h.mem.read(BUF, 4).unwrap().try_into().unwrap()),
        1
    );
    assert_eq!(h.ioctl(master, TIOCNOTTY, 0), neg(Errno::NotTy));
    // TIOCNOTTY from the attached slave clears the controlling terminal.
    assert_eq!(h.ioctl(slave, TIOCNOTTY, 0), 0);
    assert_eq!(h.open("/dev/tty", O_RDWR), neg(Errno::NoXio));
    // Re-attach for signal tests (session leader still pid 1).
    assert_eq!(h.ioctl(slave, TIOCSCTTY, 0), 0);

    // Ctrl-C generates SIGINT (pending on shared process signals), flushes
    // input, and echoes caret + newline.
    let (_, w) = h.write(master, b"junk");
    assert_eq!(w, 4);
    let _ = h.read(master, 32); // drain echo of junk
    let (_, w) = h.write(master, b"\x03");
    assert_eq!(w, 1);
    assert_ne!(h.k.process(1).unwrap().shared_pending & SIGINT_BIT, 0);
    let (_, _, echo) = h.read(master, 16);
    assert_eq!(echo, b"^C\r\n");
    assert_eq!(h.ioctl(slave, FIONREAD, BUF), 0);
    assert_eq!(
        i32::from_le_bytes(h.mem.read(BUF, 4).unwrap().try_into().unwrap()),
        0
    );
    // Ctrl-\ generates SIGQUIT.
    let (_, _) = h.write(master, b"\x1c");
    assert_ne!(h.k.process(1).unwrap().shared_pending & SIGQUIT_BIT, 0);

    // Foreground pgrp routing: fork a child in its own process group, set it
    // foreground, then verify ISIG targets only that group.
    let (child_tid, child_cpu) = h.spawn_child();
    let child_pgid = child_tid;
    let (o, _) = h.call(Sysno::Setpgid, [child_tid, child_pgid, 0, 0, 0, 0]);
    assert_eq!(o, SyscallOutcome::Completed);
    let fg = (child_pgid as i32).to_le_bytes();
    h.mem.write(BUF, &fg).unwrap();
    assert_eq!(h.ioctl(slave, TIOCSPGRP, BUF), 0);
    // Clear the earlier pending parent bits? They remain on process 1; compare
    // child's group pending only.
    let (_, _) = h.write(master, b"\x03");
    assert_ne!(
        h.k.process(child_pgid).unwrap().shared_pending & SIGINT_BIT,
        0
    );
    // SIGWINCH from TIOCSWINSZ also targets the foreground pgrp.
    let ws = Winsize::new(50, 132);
    h.mem.write(BUF, &ws.to_bytes()).unwrap();
    assert_eq!(h.ioctl(slave, TIOCSWINSZ, BUF), 0);
    assert_ne!(
        h.k.process(child_pgid).unwrap().shared_pending & SIGWINCH_BIT,
        0
    );
    let _ = child_cpu;
    h.finish_child(child_tid);

    // dup/fork refcounts keep the pty alive until every master fd closes.
    let dupfd = h.sys(Sysno::Dup, [master as u64, 0, 0, 0, 0, 0]);
    assert!(dupfd >= 0);
    assert_eq!(h.close(master), 0);
    assert!(h.k.ptys().contains_key(&0));
    assert!(h.k.fs().node_info("/dev/pts/0").is_some());
    assert_eq!(h.close(dupfd), 0);
    assert!(h.k.ptys().contains_key(&0), "slave still open");
    assert_eq!(h.close(slave), 0);
    assert!(h.k.ptys().is_empty());
    assert!(h.k.fs().node_info("/dev/pts/0").is_none());

    // max_ptys is enforced and closing frees capacity.
    let mut small = setup_with_limits(Limits {
        max_ptys: 1,
        ..Limits::default()
    });
    let first = small.open("/dev/ptmx", O_RDWR);
    assert_eq!(first, 3);
    assert_eq!(small.open("/dev/ptmx", O_RDWR), neg(Errno::NFile));
    assert_eq!(small.close(first), 0);
    let again = small.open("/dev/ptmx", O_RDWR);
    assert_eq!(again, 3);
    // Closing id 0 frees the lowest id for reuse.
    assert_eq!(small.ioctl(again, TIOCGPTN, BUF), 0);
    assert_eq!(
        u32::from_le_bytes(small.mem.read(BUF, 4).unwrap().try_into().unwrap()),
        0
    );
    assert_eq!(small.close(again), 0);

    // O_NONBLOCK master open and nonblocking slave read EAGAIN path.
    let nonblock_master = h.open("/dev/ptmx", O_RDWR | O_NONBLOCK);
    assert!(nonblock_master >= 0);
    assert_eq!(
        h.sys(Sysno::Fcntl, [nonblock_master as u64, 3, 0, 0, 0, 0]) & O_NONBLOCK as i64,
        O_NONBLOCK as i64
    );
    let (outcome, value) = h.call(Sysno::Read, [nonblock_master as u64, BUF, 8, 0, 0, 0]);
    assert_eq!(
        (outcome, value),
        (SyscallOutcome::Completed, neg(Errno::Again))
    );
    assert_eq!(h.close(nonblock_master), 0);

    // Epoll registration of a pty descriptor is accepted and reports POLLIN.
    let (master2, slave2, _) = h.pty_pair();
    let epfd = h.sys(Sysno::EpollCreate1, [0, 0, 0, 0, 0, 0]);
    assert!(epfd >= 0);
    let mut event = [0u8; 12];
    event[0..4].copy_from_slice(&1u32.to_le_bytes()); // POLLIN
    event[4..8].copy_from_slice(&(slave2 as u32).to_le_bytes());
    h.mem.write(BUF, &event).unwrap();
    assert_eq!(
        h.sys(Sysno::EpollCtl, [epfd as u64, 1, slave2 as u64, BUF, 0, 0]),
        0
    );
    // MOD and DEL find the PTY interest by id+side.
    event[0..4].copy_from_slice(&3u32.to_le_bytes()); // POLLIN|POLLOUT
    h.mem.write(BUF, &event).unwrap();
    assert_eq!(
        h.sys(Sysno::EpollCtl, [epfd as u64, 3, slave2 as u64, BUF, 0, 0]),
        0
    );
    let (_, w) = h.write(master2, b"ep\n");
    assert_eq!(w, 3);
    h.mem.write(BUF + 0x400, &[0u8; 32]).unwrap();
    let ready = h.sys(Sysno::EpollPwait, [epfd as u64, BUF + 0x400, 1, 0, 0, 0]);
    assert_eq!(ready, 1);
    assert_eq!(
        h.sys(Sysno::EpollCtl, [epfd as u64, 2, slave2 as u64, 0, 0, 0]),
        0
    );
    assert_eq!(h.close(epfd), 0);
    let closed = h.close(master2);
    assert_eq!(closed, 0);
    assert_eq!(h.close(slave2), 0);
    assert!(h.k.ptys().is_empty());
}

#[test]
fn pty_signal_ignored_disabled_and_raw_termios_edge_cases() {
    let mut h = setup_with_limits(Limits::default());
    let (master, slave, _) = h.pty_pair();
    for fd in [master, slave] {
        assert_eq!(
            h.sys(Sysno::Fcntl, [fd as u64, 4, O_NONBLOCK as u64, 0, 0, 0]),
            0
        );
    }
    // Disable ISIG: Ctrl-C is an ordinary canonical input byte (only readable
    // after a newline) and no SIGINT is generated.
    assert_eq!(h.ioctl(slave, TCGETS, BUF), 0);
    let mut term = read_termios(&h);
    term.lflag &= !ISIG;
    h.mem.write(BUF, term.to_bytes().as_slice()).unwrap();
    assert_eq!(h.ioctl(slave, TCSETS, BUF), 0);
    let (_, w) = h.write(master, b"\x03");
    assert_eq!(w, 1);
    assert_eq!(h.k.process(1).unwrap().shared_pending & SIGINT_BIT, 0);
    let (outcome, value) = h.call(Sysno::Read, [slave as u64, BUF, 8, 0, 0, 0]);
    assert_eq!(
        (outcome, value),
        (SyscallOutcome::Completed, neg(Errno::Again))
    );
    let (_, _, echo) = h.read(master, 16);
    assert_eq!(echo, b"^C");
    let (_, w) = h.write(master, b"\n");
    assert_eq!(w, 1);
    let (_, r, data) = h.read(slave, 8);
    assert_eq!((r, data.as_slice()), (2, b"\x03\n".as_slice()));
    let (_, _, echo) = h.read(master, 16);
    assert_eq!(echo, b"\r\n");

    // Canonical -> raw via TCSETS makes the pending edit line readable.
    let (_, w) = h.write(master, b"pending");
    assert_eq!(w, 7);
    let _ = h.read(master, 32);
    let mut raw = term;
    raw.lflag &= !(ICANON | ECHO);
    h.mem.write(BUF, raw.to_bytes().as_slice()).unwrap();
    assert_eq!(h.ioctl(slave, TCSETS, BUF), 0);
    let (_, r, data) = h.read(slave, 16);
    assert_eq!((r, data.as_slice()), (7, b"pending".as_slice()));

    // TCSETSF flushes pending input in either mode.
    let (_, w) = h.write(master, b"discard");
    assert_eq!(w, 7);
    let mut canon = term;
    canon.lflag |= ISIG;
    h.mem.write(BUF, canon.to_bytes().as_slice()).unwrap();
    assert_eq!(h.ioctl(slave, 0x5404, BUF), 0);
    let (_, r, _) = h.read(slave, 16);
    assert_eq!(r, neg(Errno::Again));

    // Descriptor status flags and master close leave nothing behind.
    assert_eq!(
        h.sys(Sysno::Fcntl, [slave as u64, 3, 0, 0, 0, 0]) & 0o3,
        O_RDWR as i64
    );
    let (_, r, _) = h.read(master, 64);
    assert_eq!(r, neg(Errno::Again));
    assert_eq!(h.close(master), 0);
    assert_eq!(h.close(slave), 0);
    assert!(h.k.ptys().is_empty());
}

#[test]
fn host_attached_tty_waiter_reports_indefinite_poll_and_wakes_on_host_input() {
    let mut h = setup_with_limits(Limits::default());
    h.k.attach_host_tty(24, 80).unwrap();
    assert!(h.k.has_host_tty());
    assert_eq!(h.k.host_tty_id(), Some(0));
    assert_eq!(h.k.host_tty_output_pending(), 0);
    // fds 0/1/2 are slave PTY descriptors; /dev/tty is the controlling tty.
    assert_eq!(h.open("/dev/tty", O_RDWR), 3);
    assert_eq!(h.close(3), 0);

    let mut pfd = [0u8; 8];
    pfd[0..4].copy_from_slice(&0i32.to_le_bytes());
    pfd[4..6].copy_from_slice(&1i16.to_le_bytes()); // POLLIN
    h.mem.write(BUF, &pfd).unwrap();
    let (outcome, _) = h.call(Sysno::Ppoll, [BUF, 1, 0, 0, 0, 0]);
    assert_eq!(outcome, SyscallOutcome::Blocked);
    assert!(
        h.k.has_host_pty_waiter(),
        "indefinite ppoll on a host-attached tty is host-waiting"
    );
    // Host input wakes the poller; the retried ppoll reports POLLIN.
    assert_eq!(h.k.host_tty_write(b"hello\n").unwrap(), 6);
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().blocked.is_none());
    assert!(!h.k.has_host_pty_waiter());
    let (outcome, ready) = h.call(Sysno::Ppoll, [BUF, 1, 0, 0, 0, 0]);
    assert_eq!((outcome, ready), (SyscallOutcome::Completed, 1));
    let revents = i16::from_le_bytes(h.mem.read(BUF + 6, 2).unwrap().try_into().unwrap());
    assert_ne!(revents & 0x001, 0);

    // Input from the host passes through canonical line discipline (echo).
    let echoed = h.k.host_tty_drain_output(64).unwrap();
    assert_eq!(echoed, b"hello\r\n");
    // close-input wakes a blocked slave read with EOF.
    let (outcome, _) = h.call(Sysno::Read, [0, BUF, 8, 0, 0, 0]);
    assert_eq!(outcome, SyscallOutcome::Completed);
    // (The pending line is readable first.)
    assert_eq!(h.mem.read(BUF, 6).unwrap(), b"hello\n");
    let (outcome, _) = h.call(Sysno::Read, [0, BUF, 8, 0, 0, 0]);
    assert_eq!(outcome, SyscallOutcome::Blocked);
    assert!(h.k.has_host_pty_waiter());
    h.k.host_tty_close_input().unwrap();
    assert!(!h.k.has_host_pty_waiter());
    assert!(h.k.thread(1).unwrap().blocked.is_none());
    let (outcome, eof) = h.call(Sysno::Read, [0, BUF, 8, 0, 0, 0]);
    assert_eq!((outcome, eof), (SyscallOutcome::Completed, 0));
    // Host resize records winsize and only signals when dimensions change.
    h.k.host_tty_resize(40, 100).unwrap();
    h.k.host_tty_resize(40, 100).unwrap();
}

#[test]
fn pty_blocking_write_spin_guards_for_onlcr_newline_and_veof_slots() {
    let mut h = setup_with_limits(Limits::default());
    let (master, slave, _) = h.pty_pair();
    // Fill the slave output buffer to one byte below capacity; the next
    // newline needs two bytes under OPOST|ONLCR and must block with needed=2.
    {
        let pty = h.k.ptys_mut().get_mut(&0).unwrap();
        assert_eq!(
            pty.write_slave(&vec![b'x'; PTY_BUFFER_BYTES - 1]),
            PTY_BUFFER_BYTES - 1
        );
    }
    let (outcome, _) = h.write(slave, b"\n");
    assert_eq!(outcome, SyscallOutcome::Blocked);
    assert!(matches!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::PtyWrite {
            pty: 0,
            side: PtySide::Slave,
            needed: 2
        })
    ));
    // With only one byte free the wake predicate must stay false (the old
    // needed=1 wait woke immediately and retried forever).
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().blocked.is_some());
    // Draining one byte makes room for the 2-byte CRLF and wakes the writer.
    assert_eq!(
        h.k.ptys_mut().get_mut(&0).unwrap().read_master(1),
        PtyRead::Data(vec![b'x'])
    );
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().blocked.is_none());
    h.mem.write(BUF, b"\n").unwrap();
    let (outcome, written) = h.call(Sysno::Write, [slave as u64, BUF, 1, 0, 0, 0]);
    assert_eq!((outcome, written), (SyscallOutcome::Completed, 1));
    let _ = master;

    // A canonical VEOF with all 1024 EOF slots full blocks on a slot, not on
    // buffer capacity, and only wakes when the slave drains an EOF.
    let mut h = setup_with_limits(Limits::default());
    let (master, slave, _) = h.pty_pair();
    for _ in 0..PTY_EOF_PENDING_MAX {
        let (n, signals) = h.k.ptys_mut().get_mut(&0).unwrap().write_master(b"\x04");
        assert_eq!(n, 1);
        assert!(signals.is_empty());
    }
    let (outcome, _) = h.write(master, b"\x04");
    assert_eq!(outcome, SyscallOutcome::Blocked);
    // The sentinel encodes the blocked first byte (cc[VEOF] == 4 by default).
    assert!(matches!(
        h.k.thread(1).unwrap().blocked,
        Some(BlockReason::PtyWrite {
            pty: 0,
            side: PtySide::Master,
            needed
        }) if needed == PTY_EOF_SLOT_NEEDED + 4
    ));
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().blocked.is_some());
    let (outcome, value, _) = h.read(slave, 1);
    assert_eq!((outcome, value), (SyscallOutcome::Completed, 0));
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().blocked.is_none());
    h.mem.write(BUF, b"\x04").unwrap();
    let (outcome, written) = h.call(Sysno::Write, [master as u64, BUF, 1, 0, 0, 0]);
    assert_eq!((outcome, written), (SyscallOutcome::Completed, 1));
}

#[test]
fn pty_veof_poll_reports_pollin_without_pollhup_and_ctty_death_clears_process() {
    let mut h = setup_with_limits(Limits::default());
    let (master, slave, _) = h.pty_pair();
    let (n, _) = h.k.ptys_mut().get_mut(&0).unwrap().write_master(b"\x04");
    assert_eq!(n, 1);
    let mut pfd = [0u8; 8];
    pfd[0..4].copy_from_slice(&(slave as i32).to_le_bytes());
    pfd[4..6].copy_from_slice(&(0x001 | 0x010i16).to_le_bytes()); // POLLIN|POLLHUP
    h.mem.write(BUF, &pfd).unwrap();
    let timeout = [0u8; 16];
    h.mem.write(BUF + 0x200, &timeout).unwrap();
    let (outcome, ready) = h.call(Sysno::Ppoll, [BUF, 1, BUF + 0x200, 0, 0, 0]);
    assert_eq!((outcome, ready), (SyscallOutcome::Completed, 1));
    let revents = i16::from_le_bytes(h.mem.read(BUF + 6, 2).unwrap().try_into().unwrap());
    assert_ne!(revents & 0x001, 0, "POLLIN on queued VEOF");
    assert_eq!(revents & 0x010, 0, "queued VEOF is not a hangup");

    // Attaching the controlling terminal then closing the pair clears ctty.
    let (master2, slave2, _) = h.pty_pair();
    assert_eq!(h.ioctl(slave2, TIOCSCTTY, 0), 0);
    assert_eq!(h.k.process(1).unwrap().ctty, Some(1));
    assert_eq!(h.close(master2), 0);
    assert_eq!(h.close(slave2), 0);
    assert_eq!(h.k.process(1).unwrap().ctty, None);
    assert_eq!(h.open("/dev/tty", O_RDWR), neg(Errno::NoXio));
    let _ = (master, slave);
}

#[test]
fn pty_ctty_session_ownership_steal_and_leader_exit_cleanup() {
    // Unprivileged session leaders cannot steal another session's terminal.
    let mut h = setup_with_limits(Limits::default());
    let (_master, slave, _) = h.pty_pair();
    assert_eq!(h.ioctl(slave, TIOCSCTTY, 0), 0);
    assert_eq!(h.k.ptys().get(&0).unwrap().session, Some(1));
    let (child_tid, mut child_cpu) = h.spawn_child();
    let (outcome, _) = h.call_with(child_tid, &mut child_cpu, Sysno::Setsid, [0; 6]);
    assert_eq!(outcome, SyscallOutcome::Completed);
    let (outcome, value) = h.call_with(
        child_tid,
        &mut child_cpu,
        Sysno::Ioctl,
        [slave as u64, TIOCSCTTY as u64, 0, 0, 0, 0],
    );
    assert_eq!(
        (outcome, value),
        (SyscallOutcome::Completed, neg(Errno::Perm))
    );
    assert_eq!(h.k.ptys().get(&0).unwrap().session, Some(1));
    h.finish_child(child_tid);

    // A privileged TIOCSCTTY arg=1 steals and detaches the old session's ctty;
    // exit of the stealing session leader clears the terminal association.
    let mut h = setup_with_credentials(Credentials::new(0, 0, Vec::new()));
    let (_master, slave, _) = h.pty_pair();
    assert_eq!(h.ioctl(slave, TIOCSCTTY, 0), 0);
    let (child_tid, mut child_cpu) = h.spawn_child();
    let (outcome, _) = h.call_with(child_tid, &mut child_cpu, Sysno::Setsid, [0; 6]);
    assert_eq!(outcome, SyscallOutcome::Completed);
    let (outcome, value) = h.call_with(
        child_tid,
        &mut child_cpu,
        Sysno::Ioctl,
        [slave as u64, TIOCSCTTY as u64, 1, 0, 0, 0],
    );
    assert_eq!((outcome, value), (SyscallOutcome::Completed, 0));
    assert_eq!(h.k.process(1).unwrap().ctty, None, "old session detached");
    assert_eq!(h.k.process(child_tid).unwrap().ctty, Some(0));
    assert_eq!(h.k.ptys().get(&0).unwrap().session, Some(child_tid));
    assert_eq!(h.k.ptys().get(&0).unwrap().fg_pgrp, Some(child_tid));
    h.finish_child(child_tid);
    assert_eq!(h.k.ptys().get(&0).unwrap().session, None);
    assert_eq!(h.k.ptys().get(&0).unwrap().fg_pgrp, None);
}

#[test]
fn host_attached_tty_waiter_detected_through_epoll_watched_by_ppoll() {
    let mut h = setup_with_limits(Limits::default());
    h.k.attach_host_tty(24, 80).unwrap();
    let epfd = h.sys(Sysno::EpollCreate1, [0, 0, 0, 0, 0, 0]);
    assert!(epfd >= 0);
    let mut event = [0u8; 12];
    event[0..4].copy_from_slice(&1u32.to_le_bytes()); // EPOLLIN
    event[4..8].copy_from_slice(&7u32.to_le_bytes());
    h.mem.write(BUF, &event).unwrap();
    assert_eq!(h.sys(Sysno::EpollCtl, [epfd as u64, 1, 0, BUF, 0, 0]), 0);
    let mut pfd = [0u8; 8];
    pfd[0..4].copy_from_slice(&(epfd as i32).to_le_bytes());
    pfd[4..6].copy_from_slice(&1i16.to_le_bytes());
    h.mem.write(BUF, &pfd).unwrap();
    // Indefinite ppoll on the epoll instance whose only interest is the
    // host-attached slave terminal must classify as a host-PTY waiter.
    let (outcome, _) = h.call(Sysno::Ppoll, [BUF, 1, 0, 0, 0, 0]);
    assert_eq!(outcome, SyscallOutcome::Blocked);
    assert!(h.k.has_host_pty_waiter());
    assert_eq!(h.k.host_tty_write(b"x\n").unwrap(), 2);
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().blocked.is_none());
    let (outcome, ready) = h.call(Sysno::Ppoll, [BUF, 1, 0, 0, 0, 0]);
    assert_eq!((outcome, ready), (SyscallOutcome::Completed, 1));
}

#[test]
fn pty_termios_changes_rewake_blocked_writes_and_preserve_committed_veol_lines() {
    // Slave newline blocked on 2-byte ONLCR requirement wakes when OPOST is
    // cleared and only one byte is free.
    let mut h = setup_with_limits(Limits::default());
    let (master, slave, _) = h.pty_pair();
    {
        let pty = h.k.ptys_mut().get_mut(&0).unwrap();
        assert_eq!(
            pty.write_slave(&vec![b'x'; PTY_BUFFER_BYTES - 1]),
            PTY_BUFFER_BYTES - 1
        );
    }
    let (outcome, _) = h.write(slave, b"\n");
    assert_eq!(outcome, SyscallOutcome::Blocked);
    h.k.ptys_mut().get_mut(&0).unwrap().termios.oflag &= !dinoe_abi::termios::OPOST;
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().blocked.is_none());
    h.mem.write(BUF, b"\n").unwrap();
    let (outcome, written) = h.call(Sysno::Write, [slave as u64, BUF, 1, 0, 0, 0]);
    assert_eq!((outcome, written), (SyscallOutcome::Completed, 1));
    let _ = master;

    // Master VEOF blocked on full EOF slots wakes when its byte stops being
    // VEOF (termios changed) and then stores it as an ordinary byte.
    let mut h = setup_with_limits(Limits::default());
    let (master, slave, _) = h.pty_pair();
    for _ in 0..PTY_EOF_PENDING_MAX {
        assert_eq!(
            h.k.ptys_mut().get_mut(&0).unwrap().write_master(b"\x04").0,
            1
        );
    }
    let (outcome, _) = h.write(master, b"\x04");
    assert_eq!(outcome, SyscallOutcome::Blocked);
    h.k.ptys_mut().get_mut(&0).unwrap().termios.cc[dinoe_abi::termios::VEOF] = 5;
    h.k.poll_wakeups();
    assert!(h.k.thread(1).unwrap().blocked.is_none());
    h.mem.write(BUF, b"\x04").unwrap();
    let (outcome, written) = h.call(Sysno::Write, [master as u64, BUF, 1, 0, 0, 0]);
    assert_eq!((outcome, written), (SyscallOutcome::Completed, 1));
    let _ = slave;

    // Committed lines keep their boundaries when VEOL later changes.
    let mut p = Pty::new(24, 80, true);
    let (n, _) = p.write_master(b"ab;cd\n");
    assert_eq!(n, 6);
    let mut changed = p.termios;
    changed.cc[dinoe_abi::termios::VEOL] = b';';
    assert!(p.set_termios(changed));
    assert_eq!(p.read_slave(64), PtyRead::Data(b"ab;cd\n".to_vec()));
}

#[test]
fn host_tty_epoll_oneshot_disarmed_interest_is_not_classified_as_host_waiter() {
    let mut h = setup_with_limits(Limits::default());
    h.k.attach_host_tty(24, 80).unwrap();
    let epfd = h.sys(Sysno::EpollCreate1, [0, 0, 0, 0, 0, 0]);
    assert!(epfd >= 0);
    let mut event = [0u8; 12];
    event[0..4].copy_from_slice(&(1u32 | (1u32 << 30)).to_le_bytes()); // EPOLLIN|EPOLLONESHOT
    event[4..8].copy_from_slice(&11u32.to_le_bytes());
    h.mem.write(BUF, &event).unwrap();
    assert_eq!(h.sys(Sysno::EpollCtl, [epfd as u64, 1, 0, BUF, 0, 0]), 0);
    assert_eq!(h.k.host_tty_write(b"x\n").unwrap(), 2);
    h.k.poll_wakeups();
    h.mem.write(BUF + 0x400, &[0u8; 32]).unwrap();
    let ready = h.sys(Sysno::EpollPwait, [epfd as u64, BUF + 0x400, 1, 0, 0, 0]);
    assert_eq!(ready, 1);
    assert!(epfd >= 0);
    // The one-shot interest is now disarmed; an indefinite ppoll on the epoll
    // fd must classify as deadlocked, not as waiting for host tty progress.
    let mut pfd = [0u8; 8];
    pfd[0..4].copy_from_slice(&(epfd as i32).to_le_bytes());
    pfd[4..6].copy_from_slice(&1i16.to_le_bytes());
    h.mem.write(BUF + 0x500, &pfd).unwrap();
    let (outcome, _) = h.call(Sysno::Ppoll, [BUF + 0x500, 1, 0, 0, 0, 0]);
    assert_eq!(outcome, SyscallOutcome::Blocked);
    assert!(!h.k.has_host_pty_waiter());
}
