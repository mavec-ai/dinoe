use dinoe_abi::errno::Errno;
use dinoe_abi::fcntl;
use dinoe_abi::mman;
use dinoe_abi::sysno::Sysno;
use dinoe_abi::time;

#[test]
fn syscall_numbers_match_linux_asm_generic() {
    // Values from Linux include/uapi/asm-generic/unistd.h (AArch64 uses this table).
    let cases = [
        (Sysno::Openat, 56),
        (Sysno::Flock, 32),
        (Sysno::Statfs, 43),
        (Sysno::Fstatfs, 44),
        (Sysno::Pipe2, 59),
        (Sysno::Eventfd2, 19),
        (Sysno::EpollCreate1, 20),
        (Sysno::EpollCtl, 21),
        (Sysno::EpollPwait, 22),
        (Sysno::EpollPwait2, 441),
        (Sysno::Futex, 98),
        (Sysno::Ppoll, 73),
        (Sysno::Kill, 129),
        (Sysno::Tkill, 130),
        (Sysno::Tgkill, 131),
        (Sysno::RtSigreturn, 139),
        (Sysno::Setpgid, 154),
        (Sysno::Getpgid, 155),
        (Sysno::Getsid, 156),
        (Sysno::Setsid, 157),
        (Sysno::Clone, 220),
        (Sysno::Execve, 221),
        (Sysno::Wait4, 260),
        (Sysno::Close, 57),
        (Sysno::Lseek, 62),
        (Sysno::Read, 63),
        (Sysno::Write, 64),
        (Sysno::Readv, 65),
        (Sysno::Writev, 66),
        (Sysno::Exit, 93),
        (Sysno::ExitGroup, 94),
        (Sysno::SetTidAddress, 96),
        (Sysno::SetRobustList, 99),
        (Sysno::Nanosleep, 101),
        (Sysno::ClockGettime, 113),
        (Sysno::ClockGetres, 114),
        (Sysno::Uname, 160),
        (Sysno::Getpid, 172),
        (Sysno::Getppid, 173),
        (Sysno::Getuid, 174),
        (Sysno::Geteuid, 175),
        (Sysno::Getgid, 176),
        (Sysno::Getegid, 177),
        (Sysno::Gettid, 178),
        (Sysno::Brk, 214),
        (Sysno::Munmap, 215),
        (Sysno::Mmap, 222),
        (Sysno::Mprotect, 226),
        (Sysno::Msync, 227),
        (Sysno::Getrandom, 278),
        (Sysno::Linkat, 37),
        (Sysno::Fchmodat2, 452),
        (Sysno::TimerfdCreate, 85),
        (Sysno::TimerfdSettime, 86),
        (Sysno::TimerfdGettime, 87),
        (Sysno::Getitimer, 102),
        (Sysno::Setitimer, 103),
        (Sysno::TimerCreate, 107),
        (Sysno::TimerGettime, 108),
        (Sysno::TimerGetoverrun, 109),
        (Sysno::TimerSettime, 110),
        (Sysno::TimerDelete, 111),
        (Sysno::Socket, 198),
        (Sysno::Socketpair, 199),
        (Sysno::Bind, 200),
        (Sysno::Listen, 201),
        (Sysno::Accept, 202),
        (Sysno::Connect, 203),
        (Sysno::Getsockname, 204),
        (Sysno::Getpeername, 205),
        (Sysno::Sendto, 206),
        (Sysno::Recvfrom, 207),
        (Sysno::Setsockopt, 208),
        (Sysno::Getsockopt, 209),
        (Sysno::Shutdown, 210),
        (Sysno::Accept4, 242),
    ];
    for (sysno, expected) in cases {
        assert_eq!(sysno.as_u64(), expected, "{sysno:?}");
        assert_eq!(Sysno::from_u64(expected), Some(sysno), "{expected}");
    }
    assert_eq!(Sysno::from_u64(0), None);
    assert_eq!(Sysno::from_u64(435), None, "clone3 remains unimplemented");
    assert_eq!(Sysno::Openat.name(), "openat");
    assert_eq!(Sysno::Clone.name(), "clone");
    assert_eq!(Sysno::Wait4.name(), "wait4");
    assert_eq!(Sysno::Eventfd2.name(), "eventfd2");
    assert_eq!(Sysno::EpollPwait2.name(), "epoll_pwait2");
    assert_eq!(Sysno::Futex.name(), "futex");
    assert_eq!(Sysno::Linkat.name(), "linkat");
    assert_eq!(Sysno::Fchmodat2.name(), "fchmodat2");
    assert_eq!(Sysno::TimerfdCreate.name(), "timerfd_create");
    assert_eq!(Sysno::TimerfdSettime.name(), "timerfd_settime");
    assert_eq!(Sysno::TimerfdGettime.name(), "timerfd_gettime");
    assert_eq!(Sysno::Getitimer.name(), "getitimer");
    assert_eq!(Sysno::Setitimer.name(), "setitimer");
    assert_eq!(Sysno::TimerCreate.name(), "timer_create");
    assert_eq!(Sysno::TimerGettime.name(), "timer_gettime");
    assert_eq!(Sysno::TimerGetoverrun.name(), "timer_getoverrun");
    assert_eq!(Sysno::TimerSettime.name(), "timer_settime");
    assert_eq!(Sysno::TimerDelete.name(), "timer_delete");
    assert_eq!(Sysno::Socket.name(), "socket");
    assert_eq!(Sysno::Socketpair.name(), "socketpair");
    assert_eq!(Sysno::Bind.name(), "bind");
    assert_eq!(Sysno::Listen.name(), "listen");
    assert_eq!(Sysno::Accept.name(), "accept");
    assert_eq!(Sysno::Connect.name(), "connect");
    assert_eq!(Sysno::Getsockname.name(), "getsockname");
    assert_eq!(Sysno::Getpeername.name(), "getpeername");
    assert_eq!(Sysno::Sendto.name(), "sendto");
    assert_eq!(Sysno::Recvfrom.name(), "recvfrom");
    assert_eq!(Sysno::Setsockopt.name(), "setsockopt");
    assert_eq!(Sysno::Getsockopt.name(), "getsockopt");
    assert_eq!(Sysno::Shutdown.name(), "shutdown");
    assert_eq!(Sysno::Accept4.name(), "accept4");
    assert_eq!(dinoe_abi::AT_SYMLINK_FOLLOW, 0x400);
    assert_eq!(dinoe_abi::UTIME_NOW, 0x3fff_ffff);
    assert_eq!(dinoe_abi::UTIME_OMIT, 0x3fff_fffe);
}

#[test]
fn errno_values_and_negative_encoding_match_linux() {
    assert_eq!(Errno::Perm as i32, 1);
    assert_eq!(Errno::NoEnt as i32, 2);
    assert_eq!(Errno::Srch as i32, 3);
    assert_eq!(Errno::Intr as i32, 4);
    assert_eq!(Errno::Big as i32, 7);
    assert_eq!(Errno::NoExec as i32, 8);
    assert_eq!(Errno::BadF as i32, 9);
    assert_eq!(Errno::Child as i32, 10);
    assert_eq!(Errno::NoMem as i32, 12);
    assert_eq!(Errno::Acces as i32, 13);
    assert_eq!(Errno::Fault as i32, 14);
    assert_eq!(Errno::Exists as i32, 17);
    assert_eq!(Errno::NotDir as i32, 20);
    assert_eq!(Errno::IsDir as i32, 21);
    assert_eq!(Errno::Inval as i32, 22);
    assert_eq!(Errno::NoSpc as i32, 28);
    assert_eq!(Errno::Pipe as i32, 32);
    assert_eq!(Errno::Range as i32, 34);
    assert_eq!(Errno::NameTooLong as i32, 36);
    assert_eq!(Errno::NoSys as i32, 38);
    assert_eq!(Errno::NotEmpty as i32, 39);
    assert_eq!(Errno::TimedOut as i32, 110);
    for (errno, code, name) in [
        (Errno::Dom, 33, "EDOM"),
        (Errno::Proto, 71, "EPROTO"),
        (Errno::NotSock, 88, "ENOTSOCK"),
        (Errno::DestAddrReq, 89, "EDESTADDRREQ"),
        (Errno::MsgSize, 90, "EMSGSIZE"),
        (Errno::ProtoType, 91, "EPROTOTYPE"),
        (Errno::NoProtoOpt, 92, "ENOPROTOOPT"),
        (Errno::ProtoNoSupport, 93, "EPROTONOSUPPORT"),
        (Errno::SockTypeNoSupport, 94, "ESOCKTNOSUPPORT"),
        (Errno::NotSup, 95, "EOPNOTSUPP"),
        (Errno::AddrFamilySupport, 97, "EAFNOSUPPORT"),
        (Errno::AddrInUse, 98, "EADDRINUSE"),
        (Errno::AddrNotAvail, 99, "EADDRNOTAVAIL"),
        (Errno::NetUnreach, 101, "ENETUNREACH"),
        (Errno::ConnAborted, 103, "ECONNABORTED"),
        (Errno::ConnReset, 104, "ECONNRESET"),
        (Errno::NoBufs, 105, "ENOBUFS"),
        (Errno::IsConn, 106, "EISCONN"),
        (Errno::NotConn, 107, "ENOTCONN"),
        (Errno::ConnRefused, 111, "ECONNREFUSED"),
        (Errno::HostUnreach, 113, "EHOSTUNREACH"),
        (Errno::Already, 114, "EALREADY"),
        (Errno::InProgress, 115, "EINPROGRESS"),
    ] {
        assert_eq!(errno as i32, code, "{name}");
        assert_eq!(errno.name(), name);
        assert_eq!(Errno::from_return_value(-i64::from(code)), Some(errno));
    }
    assert_eq!(Errno::TimedOut.name(), "ETIMEDOUT");
    assert_eq!(Errno::from_return_value(-110), Some(Errno::TimedOut));
    assert_eq!(Errno::Fault.return_value(), -14);
    assert_eq!(Errno::NoSys.return_value(), -38);
    assert_eq!(Errno::from_return_value(-2), Some(Errno::NoEnt));
    assert_eq!(Errno::from_return_value(2), None);
    assert_eq!(Errno::from_return_value(-4096), None);
}

#[test]
fn fcntl_and_mman_constants_match_linux_aarch64() {
    assert_eq!(fcntl::O_RDONLY, 0);
    assert_eq!(fcntl::O_WRONLY, 1);
    assert_eq!(fcntl::O_RDWR, 2);
    assert_eq!(fcntl::O_CREAT, 0o100);
    assert_eq!(fcntl::O_EXCL, 0o200);
    assert_eq!(fcntl::O_TRUNC, 0o1000);
    assert_eq!(fcntl::O_APPEND, 0o2000);
    assert_eq!(fcntl::O_NONBLOCK, 0o4000);
    assert_eq!(fcntl::O_DIRECTORY, 0o40000);
    assert_eq!(fcntl::O_NOFOLLOW, 0o100000);
    assert_eq!(fcntl::O_DIRECT, 0o200000);
    assert_eq!(fcntl::O_LARGEFILE, 0o400000);
    assert_eq!(fcntl::O_CLOEXEC, 0o2000000);
    assert_eq!(fcntl::AT_FDCWD, -100);

    assert_eq!(mman::PROT_NONE, 0);
    assert_eq!(mman::PROT_READ, 1);
    assert_eq!(mman::PROT_WRITE, 2);
    assert_eq!(mman::PROT_EXEC, 4);
    assert_eq!(mman::MAP_SHARED, 1);
    assert_eq!(mman::MAP_PRIVATE, 2);
    assert_eq!(mman::MAP_SHARED_VALIDATE, 0x03);
    assert_eq!(mman::MAP_FIXED, 0x10);
    assert_eq!(mman::MAP_ANONYMOUS, 0x20);
    assert_eq!(mman::MS_ASYNC, 1);
    assert_eq!(mman::MS_INVALIDATE, 2);
    assert_eq!(mman::MS_SYNC, 4);
    assert_eq!(Sysno::Msync.name(), "msync");
    let syscall_count = (0..=1000u64)
        .filter(|nr| Sysno::from_u64(*nr).is_some())
        .count();
    assert_eq!(syscall_count, 131);
    assert_eq!(Sysno::from_u64(32).map(Sysno::name), Some("flock"));
    assert_eq!(Sysno::from_u64(43).map(Sysno::name), Some("statfs"));
    assert_eq!(Sysno::from_u64(44).map(Sysno::name), Some("fstatfs"));
    assert_eq!(dinoe_abi::sysno::SYSCALL_COUNT, 131);
    assert_eq!(dinoe_abi::flock::LOCK_SH, 1);
    assert_eq!(dinoe_abi::flock::LOCK_EX, 2);
    assert_eq!(dinoe_abi::flock::LOCK_NB, 4);
    assert_eq!(dinoe_abi::flock::LOCK_UN, 8);
    assert_eq!(dinoe_abi::statfs::STATFS_SIZE, 120);
    assert_eq!(dinoe_abi::statfs::TMPFS_MAGIC, 0x0102_1994);
    assert_eq!(dinoe_abi::statfs::STATFS_BSIZE, 4096);
    assert_eq!(dinoe_abi::statfs::STATFS_NAMELEN, 255);
}

#[test]
fn clock_ids_and_page_size_match_linux() {
    assert_eq!(time::CLOCK_REALTIME, 0);
    assert_eq!(time::CLOCK_MONOTONIC, 1);
    assert_eq!(time::CLOCK_BOOTTIME, 7);
    assert_eq!(time::CLOCK_PROCESS_CPUTIME_ID, 2);
    assert_eq!(time::CLOCK_THREAD_CPUTIME_ID, 3);
    assert_eq!(time::TIMER_ABSTIME, 1);
    assert_eq!(dinoe_abi::timerfd::TFD_TIMER_ABSTIME, 1);
    assert_eq!(dinoe_abi::timerfd::TFD_TIMER_CANCEL_ON_SET, 2);
    assert_eq!(dinoe_abi::timerfd::TFD_NONBLOCK, fcntl::O_NONBLOCK);
    assert_eq!(dinoe_abi::timerfd::TFD_CLOEXEC, fcntl::O_CLOEXEC);
    assert_eq!(dinoe_abi::PAGE_SIZE, 4096);
    assert_eq!(dinoe_abi::UTSNAME_LEN, 65);
}

#[test]
fn socket_constants_match_linux_asm_generic_aarch64() {
    use dinoe_abi::socket::*;
    assert_eq!(AF_UNSPEC, 0);
    assert_eq!(AF_UNIX, 1);
    assert_eq!(AF_INET, 2);
    assert_eq!(AF_INET6, 10);
    assert_eq!(IPPROTO_IP, 0);
    assert_eq!(IPPROTO_TCP, 6);
    assert_eq!(IPPROTO_UDP, 17);
    assert_eq!(IPPROTO_IPV6, 41);
    assert_eq!(SOCK_STREAM, 1);
    assert_eq!(SOCK_DGRAM, 2);
    assert_eq!(SOCK_SEQPACKET, 5);
    assert_eq!(SOCK_RAW, 3);
    assert_eq!(SOCK_NONBLOCK, fcntl::O_NONBLOCK);
    assert_eq!(SOCK_CLOEXEC, fcntl::O_CLOEXEC);
    assert_eq!(SOL_SOCKET, 1);
    assert_eq!(SO_REUSEADDR, 2);
    assert_eq!(SO_TYPE, 3);
    assert_eq!(SO_ERROR, 4);
    assert_eq!(SO_SNDBUF, 7);
    assert_eq!(SO_RCVBUF, 8);
    assert_eq!(SO_BROADCAST, 6);
    assert_eq!(SO_KEEPALIVE, 9);
    assert_eq!(SO_REUSEPORT, 15);
    assert_eq!(SO_RCVLOWAT, 18);
    assert_eq!(SO_SNDLOWAT, 19);
    assert_eq!(SO_RCVTIMEO, 20);
    assert_eq!(SO_SNDTIMEO, 21);
    assert_eq!(SO_PASSCRED, 16);
    assert_eq!(SO_PEERCRED, 17);
    assert_eq!(SO_ACCEPTCONN, 30);
    assert_eq!(SO_PROTOCOL, 38);
    assert_eq!(SO_DOMAIN, 39);
    assert_eq!(TCP_NODELAY, 1);
    assert_eq!(TCP_MAXSEG, 2);
    assert_eq!(TCP_KEEPIDLE, 4);
    assert_eq!(TCP_KEEPINTVL, 5);
    assert_eq!(TCP_KEEPCNT, 6);
    assert_eq!(TCP_INFO, 11);
    assert_eq!(IPV6_V6ONLY, 26);
    assert_eq!(SOCKADDR_IN_LEN, 16);
    assert_eq!(SOCKADDR_IN_MIN_LEN, 16);
    assert_eq!(SOCKADDR_IN6_LEN, 28);
    assert_eq!(SOCKADDR_IN6_MIN_LEN, 24);
    assert_eq!(INET_TIMEOUT_TIMEVAL_LEN, 16);
    assert_eq!(SHUT_RD, 0);
    assert_eq!(SHUT_WR, 1);
    assert_eq!(SHUT_RDWR, 2);
    assert_eq!(MSG_OOB, 1);
    assert_eq!(MSG_PEEK, 2);
    assert_eq!(MSG_TRUNC, 0x20);
    assert_eq!(MSG_DONTWAIT, 0x40);
    assert_eq!(MSG_WAITALL, 0x100);
    assert_eq!(MSG_ERRQUEUE, 0x2000);
    assert_eq!(MSG_NOSIGNAL, 0x4000);
    assert_eq!(SUN_PATH_MAX, 108);
    assert_eq!(UNIX_SOCKADDR_MAX, 110);
    assert_eq!(SOCKET_STREAM_BUFFER_BYTES, 64 * 1024);
    assert_eq!(SOCKET_PACKET_MAX_BYTES, 32 * 1024);
    assert_eq!(SOCKET_PACKET_QUEUE_PACKETS, 32);
    assert_eq!(SOCKET_PACKET_QUEUE_BYTES, 64 * 1024);
    assert_eq!(SOCKET_MAX_BACKLOG, 127);
}
