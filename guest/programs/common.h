// Minimal freestanding guest support for Dinoe ABI tests.
// No libc: every operation below is either a raw Linux AArch64 syscall or a
// tiny local helper compiled into the guest. SPDX-License-Identifier: Apache-2.0
#ifndef DINOE_GUEST_COMMON_H
#define DINOE_GUEST_COMMON_H

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef int i32;
typedef unsigned long long u64;
typedef long long i64;

/* Linux asm-generic / AArch64 syscall numbers (facts from the kernel UAPI). */
#define SYS_openat 56
#define SYS_close 57
#define SYS_lseek 62
#define SYS_read 63
#define SYS_write 64
#define SYS_readv 65
#define SYS_writev 66
#define SYS_exit 93
#define SYS_exit_group 94
#define SYS_set_tid_address 96
#define SYS_set_robust_list 99
#define SYS_nanosleep 101
#define SYS_clock_gettime 113
#define SYS_clock_getres 114
#define SYS_uname 160
#define SYS_getpid 172
#define SYS_getppid 173
#define SYS_getuid 174
#define SYS_geteuid 175
#define SYS_getgid 176
#define SYS_getegid 177
#define SYS_gettid 178
#define SYS_brk 214
#define SYS_munmap 215
#define SYS_mmap 222
#define SYS_mprotect 226
#define SYS_getrandom 278

#define AT_FDCWD (-100)
#define O_RDONLY 0
#define O_WRONLY 1
#define O_RDWR 2
#define O_CREAT 0100
#define O_EXCL 0200
#define O_TRUNC 01000
#define O_APPEND 02000
#define O_CLOEXEC 02000000

#define PROT_NONE 0
#define PROT_READ 1
#define PROT_WRITE 2
#define PROT_EXEC 4
#define MAP_PRIVATE 2
#define MAP_ANONYMOUS 0x20

#define CLOCK_REALTIME 0
#define CLOCK_MONOTONIC 1

struct iovec {
    void *iov_base;
    u64 iov_len;
};

struct timespec {
    i64 tv_sec;
    i64 tv_nsec;
};

static inline i64 sys6(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
    register i64 x8 __asm__("x8") = n;
    register i64 x0 __asm__("x0") = a;
    register i64 x1 __asm__("x1") = b;
    register i64 x2 __asm__("x2") = c;
    register i64 x3 __asm__("x3") = d;
    register i64 x4 __asm__("x4") = e;
    register i64 x5 __asm__("x5") = f;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory");
    return x0;
}

static inline i64 sys1(i64 n, i64 a) { return sys6(n, a, 0, 0, 0, 0, 0); }
static inline i64 sys2(i64 n, i64 a, i64 b) { return sys6(n, a, b, 0, 0, 0, 0); }
static inline i64 sys3(i64 n, i64 a, i64 b, i64 c) { return sys6(n, a, b, c, 0, 0, 0); }
static inline i64 sys4(i64 n, i64 a, i64 b, i64 c, i64 d) { return sys6(n, a, b, c, d, 0, 0); }

static u64 slen(const char *s) {
    u64 n = 0;
    while (s[n] != 0) n++;
    return n;
}

static i64 write_fd(i64 fd, const void *buf, u64 len) {
    return sys3(SYS_write, fd, (i64)buf, (i64)len);
}

static i64 puts_fd(i64 fd, const char *s) {
    return write_fd(fd, s, slen(s));
}

static i64 puts(const char *s) { return puts_fd(1, s); }

static void put_u64_fd(i64 fd, u64 value) {
    char buf[24];
    int i = 0;
    if (value == 0) {
        buf[i++] = '0';
    } else {
        while (value != 0) {
            buf[i++] = (char)('0' + (value % 10));
            value /= 10;
        }
    }
    for (int j = 0; j < i / 2; j++) {
        char t = buf[j];
        buf[j] = buf[i - 1 - j];
        buf[i - 1 - j] = t;
    }
    write_fd(fd, buf, (u64)i);
}

static void put_u64(u64 value) { put_u64_fd(1, value); }

static void put_i64_fd(i64 fd, i64 value) {
    if (value < 0) {
        write_fd(fd, "-", 1);
        put_u64_fd(fd, (u64)(-value));
    } else {
        put_u64_fd(fd, (u64)value);
    }
}

static void put_i64(i64 value) { put_i64_fd(1, value); }

static void put_hex(u64 value) {
    static const char digits[] = "0123456789abcdef";
    char buf[18];
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 0; i < 16; i++) {
        buf[2 + i] = digits[(value >> (60 - 4 * i)) & 0xf];
    }
    write_fd(1, buf, 18);
}

static int streq(const char *a, const char *b) {
    while (*a && *b) {
        if (*a != *b) return 0;
        a++;
        b++;
    }
    return *a == *b;
}

static int starts_with(const char *s, const char *prefix) {
    while (*prefix) {
        if (*s != *prefix) return 0;
        s++;
        prefix++;
    }
    return 1;
}

static void *memset_local(void *dst, int value, u64 len) {
    u8 *p = (u8 *)dst;
    for (u64 i = 0; i < len; i++) p[i] = (u8)value;
    return dst;
}

static void *memcpy_local(void *dst, const void *src, u64 len) {
    u8 *d = (u8 *)dst;
    const u8 *s = (const u8 *)src;
    for (u64 i = 0; i < len; i++) d[i] = s[i];
    return dst;
}

// Compiler-emitted helpers (in case LLVM lowers a loop or copy to a libcall).
void *memcpy(void *dst, const void *src, u64 len) { return memcpy_local(dst, src, len); }
void *memset(void *dst, int value, u64 len) { return memset_local(dst, value, len); }
void *memmove(void *dst, const void *src, u64 len) {
    u8 *d = (u8 *)dst;
    const u8 *s = (const u8 *)src;
    if (d < s) {
        for (u64 i = 0; i < len; i++) d[i] = s[i];
    } else if (d > s) {
        for (u64 i = len; i > 0; i--) d[i - 1] = s[i - 1];
    }
    return dst;
}

int memcmp(const void *a, const void *b, u64 len) {
    const u8 *x = (const u8 *)a;
    const u8 *y = (const u8 *)b;
    for (u64 i = 0; i < len; i++) {
        if (x[i] != y[i]) return (int)x[i] - (int)y[i];
    }
    return 0;
}

// Entry shim: pass the Linux initial stack pointer (argc/argv/envp/auxv) to
// guest_entry() as its first argument.
#define DINOE_ENTRY                                                                        \
    __asm__(".global _start\n"                                                             \
            "_start:\n"                                                                    \
            "mov x0, sp\n"                                                                 \
            "bl guest_entry\n"                                                             \
            "mov x8, #93\n"                                                                \
            "svc #0\n");                                                                   \
    i64 guest_entry(u64 *initial_sp)

#endif
