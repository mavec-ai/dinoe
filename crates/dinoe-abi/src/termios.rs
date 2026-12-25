//! Linux AArch64 asm-generic terminal (`termios`/tty ioctl) constants.
//!
//! Only the deterministic subset modelled by Dinoe's bounded PTY is defined
//! here; unknown requests remain `ENOTTY`.

/// `struct termios` size on AArch64 asm-generic (`NCCS = 19`).
pub const TERMIOS_SIZE: usize = 36;
/// Number of control characters in `struct termios`.
pub const NCCS: usize = 19;
/// `struct winsize` size on AArch64 (`u16` × 4).
pub const WINSIZE_SIZE: usize = 8;

// c_cc indices.
pub const VINTR: usize = 0;
pub const VQUIT: usize = 1;
pub const VERASE: usize = 2;
pub const VKILL: usize = 3;
pub const VEOF: usize = 4;
pub const VTIME: usize = 5;
pub const VMIN: usize = 6;
pub const VSWTC: usize = 7;
pub const VSTART: usize = 8;
pub const VSTOP: usize = 9;
pub const VSUSP: usize = 10;
pub const VEOL: usize = 11;
pub const VREPRINT: usize = 12;
pub const VDISCARD: usize = 13;
pub const VWERASE: usize = 14;
pub const VLNEXT: usize = 15;
pub const VEOL2: usize = 16;

// c_iflag.
pub const IGNBRK: u32 = 0x0001;
pub const BRKINT: u32 = 0x0002;
pub const IGNPAR: u32 = 0x0004;
pub const PARMRK: u32 = 0x0008;
pub const INPCK: u32 = 0x0010;
pub const ISTRIP: u32 = 0x0020;
pub const INLCR: u32 = 0x0040;
pub const IGNCR: u32 = 0x0080;
pub const ICRNL: u32 = 0x0100;
pub const IUCLC: u32 = 0x0200;
pub const IXON: u32 = 0x0400;
pub const IXOFF: u32 = 0x1000;
pub const IMAXBEL: u32 = 0x2000;
pub const IUTF8: u32 = 0x4000;

// c_oflag.
pub const OPOST: u32 = 0x0001;
pub const OLCUC: u32 = 0x0002;
pub const ONLCR: u32 = 0x0004;
pub const NLDLY: u32 = 0x0100;
pub const CRDLY: u32 = 0x0600;
pub const TABDLY: u32 = 0x1800;
pub const BSDLY: u32 = 0x2000;
pub const VTDLY: u32 = 0x4000;
pub const FFDLY: u32 = 0x8000;

// c_cflag.
pub const CSIZE: u32 = 0x0030;
pub const CS5: u32 = 0x0000;
pub const CS6: u32 = 0x0010;
pub const CS7: u32 = 0x0020;
pub const CS8: u32 = 0x0030;
pub const CSTOPB: u32 = 0x0040;
pub const CREAD: u32 = 0x0080;
pub const PARENB: u32 = 0x0100;
pub const PARODD: u32 = 0x0200;
pub const HUPCL: u32 = 0x0400;
pub const CLOCAL: u32 = 0x0800;

// c_lflag.
pub const ISIG: u32 = 0x0001;
pub const ICANON: u32 = 0x0002;
pub const XCASE: u32 = 0x0004;
pub const ECHO: u32 = 0x0008;
pub const ECHOE: u32 = 0x0010;
pub const ECHOK: u32 = 0x0020;
pub const ECHONL: u32 = 0x0040;
pub const NOFLSH: u32 = 0x0080;
pub const TOSTOP: u32 = 0x0100;
pub const ECHOCTL: u32 = 0x0200;
pub const ECHOPRT: u32 = 0x0400;
pub const ECHOKE: u32 = 0x0800;
pub const FLUSHO: u32 = 0x1000;
pub const PENDIN: u32 = 0x4000;
pub const IEXTEN: u32 = 0x8000;

// ioctl requests (asm-generic ioctls.h).
pub const TCGETS: u32 = 0x5401;
pub const TCSETS: u32 = 0x5402;
pub const TCSETSW: u32 = 0x5403;
pub const TCSETSF: u32 = 0x5404;
pub const TIOCSCTTY: u32 = 0x540e;
pub const TIOCGPGRP: u32 = 0x540f;
pub const TIOCSPGRP: u32 = 0x5410;
pub const TIOCGWINSZ: u32 = 0x5413;
pub const TIOCSWINSZ: u32 = 0x5414;
pub const FIONREAD: u32 = 0x541b;
pub const TIOCNOTTY: u32 = 0x5422;
pub const TIOCGSID: u32 = 0x5429;
pub const TIOCGPTN: u32 = 0x8004_5430;
pub const TIOCSPTLCK: u32 = 0x4004_5431;
