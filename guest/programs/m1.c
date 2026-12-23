// End-to-end M1 guest fixture: auxv identity, dynamic linker-relevant
// helpers (VFS, stat, symlinks, getdents, file-backed mmap), scalar FP,
// NEON vector operations, and LSE/exclusive atomics emitted by Clang.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_mkdirat 34
#define SYS_unlinkat 35
#define SYS_symlinkat 36
#define SYS_getdents64 61
#define SYS_readlinkat 78
#define SYS_newfstatat 79
#define AT_SYMLINK_NOFOLLOW 0x100
#define AT_REMOVEDIR 0x200
#define O_DIRECTORY 0200000

typedef u32 u32x4 __attribute__((vector_size(16)));
typedef u8 u8x16 __attribute__((vector_size(16)));

extern char _start[];

static u64 auxv_get(const u64 *auxv, u64 key) {
    for (const u64 *p = auxv; p[0] != 0; p += 2) {
        if (p[0] == key) return p[1];
    }
    return 0;
}

static int cstr_eq(const char *a, const char *b) {
    while (*a && *b) {
        if (*a != *b) return 0;
        a++;
        b++;
    }
    return *a == *b;
}

static int all_true(const int *values, int n) {
    for (int i = 0; i < n; i++) {
        if (!values[i]) return 0;
    }
    return 1;
}

DINOE_ENTRY {
    u64 argc = initial_sp[0];
    char **argv = (char **)(initial_sp + 1);
    char **envp = argv + argc + 1;
    while (*envp) envp++;
    const u64 *auxv = (const u64 *)(envp + 1);

    // --- auxv / Linux initial process identity ---
    const u64 at_phdr = auxv_get(auxv, 3);
    const u64 at_phent = auxv_get(auxv, 4);
    const u64 at_phnum = auxv_get(auxv, 5);
    const u64 at_pagesz = auxv_get(auxv, 6);
    const u64 at_base = auxv_get(auxv, 7);
    const u64 at_entry = auxv_get(auxv, 9);
    const u64 at_platform = auxv_get(auxv, 15);
    const u64 at_random = auxv_get(auxv, 25);
    int aux_checks[8];
    aux_checks[0] = at_phdr != 0;
    aux_checks[1] = at_phent == 56;
    aux_checks[2] = at_phnum > 0;
    aux_checks[3] = at_pagesz == 4096;
    aux_checks[4] = at_base == 0;
    aux_checks[5] = at_entry == (u64)&_start;
    aux_checks[6] = at_platform != 0 && cstr_eq((const char *)at_platform, "aarch64");
    aux_checks[7] = at_random != 0;
    puts("aux=");
    put_u64((u64)all_true(aux_checks, 8));
    puts("\n");

    // --- Directory fd + getdents64 ---
    i64 dirfd = sys4(SYS_openat, AT_FDCWD, (i64)"/etc", O_RDONLY | O_DIRECTORY, 0);
    u8 dbuf[512];
    memset_local(dbuf, 0, sizeof(dbuf));
    i64 dn = dirfd >= 0 ? sys3(SYS_getdents64, dirfd, (i64)dbuf, (i64)sizeof(dbuf)) : -1;
    if (dirfd >= 0) sys1(SYS_close, dirfd);
    int saw_motd = 0, saw_link = 0, saw_types = 1;
    i64 off = 0;
    while (dn > 0 && off < dn) {
        u16 reclen;
        memcpy_local(&reclen, dbuf + off + 16, 2);
        if (reclen < 24 || reclen % 8 != 0) {
            saw_types = 0;
            break;
        }
        const char *name = (const char *)(dbuf + off + 19);
        u8 dtype = dbuf[off + 18];
        if (cstr_eq(name, "motd")) {
            saw_motd = 1;
            if (dtype != 8) saw_types = 0;
        }
        if (cstr_eq(name, "link")) {
            saw_link = 1;
            if (dtype != 10) saw_types = 0;
        }
        if (cstr_eq(name, ".") || cstr_eq(name, "..")) {
            if (dtype != 4) saw_types = 0;
        }
        off += reclen;
    }
    puts("dents=");
    put_u64((u64)(dn > 0 && saw_motd && saw_link && saw_types));
    puts("\n");

    // --- readlinkat on a preloaded symlink ---
    char lbuf[64];
    memset_local(lbuf, 0, sizeof(lbuf));
    i64 ln = sys4(SYS_readlinkat, AT_FDCWD, (i64)"/etc/link", (i64)lbuf, 63);
    puts("readlink=");
    put_u64((u64)(ln == 4 && cstr_eq(lbuf, "motd")));
    puts("\n");

    // --- newfstatat (WRITE) and lstat (symlink) ---
    u8 st[128];
    memset_local(st, 0, sizeof(st));
    i64 sr = sys4(SYS_newfstatat, AT_FDCWD, (i64)"/etc/motd", (i64)st, 0);
    u32 st_mode = 0;
    i64 st_size = 0;
    memcpy_local(&st_mode, st + 16, 4);
    memcpy_local(&st_size, st + 48, 8);
    puts("stat=");
    put_u64((u64)(sr == 0 && (st_mode & 0170000) == 0100000 && st_size == 6));
    memset_local(st, 0, sizeof(st));
    sr = sys4(SYS_newfstatat, AT_FDCWD, (i64)"/etc/link", (i64)st, AT_SYMLINK_NOFOLLOW);
    memcpy_local(&st_mode, st + 16, 4);
    puts(" lstat=");
    put_u64((u64)(sr == 0 && (st_mode & 0170000) == 0120000));
    puts("\n");

    // --- symlinkat + mkdirat + renameat2 + unlinkat ---
    i64 sym = sys3(SYS_symlinkat, (i64)"/etc/motd", AT_FDCWD, (i64)"/tmp/m1link");
    memset_local(lbuf, 0, sizeof(lbuf));
    i64 rl = sys4(SYS_readlinkat, AT_FDCWD, (i64)"/tmp/m1link", (i64)lbuf, 63);
    i64 md = sys3(SYS_mkdirat, AT_FDCWD, (i64)"/tmp/m1dir", 0755);
    i64 fd = sys4(SYS_openat, AT_FDCWD, (i64)"/tmp/m1dir/a", O_CREAT | O_WRONLY, 0644);
    if (fd >= 0) sys1(SYS_close, fd);
    i64 rn = sys6(276, AT_FDCWD, (i64)"/tmp/m1dir/a", AT_FDCWD, (i64)"/tmp/m1dir/b", 0, 0);
    i64 ul = sys3(SYS_unlinkat, AT_FDCWD, (i64)"/tmp/m1dir/b", 0);
    i64 rd = sys3(SYS_unlinkat, AT_FDCWD, (i64)"/tmp/m1dir", AT_REMOVEDIR);
    puts("vfs=");
    put_u64((u64)(sym == 0 && rl == 9 && cstr_eq(lbuf, "/etc/motd") && md == 0 &&
                  fd >= 3 && rn == 0 && ul == 0 && rd == 0));
    puts("\n");

    // --- file-backed private mmap ---
    fd = sys4(SYS_openat, AT_FDCWD, (i64)"/etc/motd", O_RDONLY, 0);
    i64 mapped = -1;
    if (fd >= 0) {
        mapped = sys6(SYS_mmap, 0, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
        sys1(SYS_close, fd);
    }
    int mmap_ok = 0;
    if (mapped > 0) {
        char *p = (char *)mapped;
        mmap_ok = p[0] == 'h' && p[1] == 'e' && p[2] == 'l' && p[3] == 'l' &&
                  p[4] == 'o' && p[5] == '\n' && p[6] == 0;
        sys2(SYS_munmap, mapped, 4096);
    }
    puts("mmap=");
    put_u64((u64)mmap_ok);
    puts("\n");

    // --- NEON integer vectors ---
    volatile u32 seed = (u32)slen(argv[0]); // "/bin/m1" -> 7
    u32 in0[4] __attribute__((aligned(16)));
    u32 in1[4] __attribute__((aligned(16)));
    for (int i = 0; i < 4; i++) {
        in0[i] = seed + (u32)i;
        in1[i] = seed * 3 + (u32)i;
    }
    u32 th = seed * 7 + 5;
    u32x4 va = *(const u32x4 *)(const void *)in0;
    u32x4 vb = *(const u32x4 *)(const void *)in1;
    u32x4 vc = (va << 2) + vb;
    u32x4 threshold = {th, th, th, th};
    u32x4 mask = vc > threshold;
    u32x4 vs = (vc & mask) | (va & ~mask);
    u32 out[4] __attribute__((aligned(16)));
    *(u32x4 *)(void *)out = vs;
    int simd_ok = 1;
    for (int i = 0; i < 4; i++) {
        u32 a = seed + (u32)i;
        u32 c = (a << 2) + (seed * 3 + (u32)i);
        u32 expect = c > th ? c : a;
        if (out[i] != expect) simd_ok = 0;
    }

    u8 bytes_in[16] __attribute__((aligned(16)));
    for (int i = 0; i < 16; i++) bytes_in[i] = (u8)i;
    u8x16 vbytes = *(const u8x16 *)(const void *)bytes_in;
    u8x16 vplus = vbytes + (u8x16){1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1};
    u8 bytes_out[16] __attribute__((aligned(16)));
    *(u8x16 *)(void *)bytes_out = vplus;
    u64 bsum = 0;
    for (int i = 0; i < 16; i++) bsum += bytes_out[i];
    if (bsum != 136) simd_ok = 0;
    puts("simd=");
    put_u64((u64)simd_ok);
    puts("\n");

    // --- scalar FP arithmetic and conversions ---
    volatile double dx = 6.0;
    volatile double dy = 7.0;
    double dz = dx * dy + 0.5;
    i64 dq = (i64)dz;
    volatile float fx = 3.5f;
    volatile float fy = 2.0f;
    float fz = fx / fy;
    i32 fi = (i32)(fz * 10.0f);
    i64 neg = (i64)(-dz);
    puts("fp=");
    put_u64((u64)(dq == 42 && fi == 17 && neg == -42));
    puts("\n");

    // --- LSE atomics (compiled for ARMv8.1-A without outline atomics) ---
    static volatile int counter = 0;
    int old1 = __atomic_fetch_add(&counter, 5, __ATOMIC_SEQ_CST);
    int old2 = __atomic_exchange_n(&counter, 9, __ATOMIC_SEQ_CST);
    int expected = 9;
    int cas_ok = __atomic_compare_exchange_n(&counter, &expected, 12, 0,
                                             __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    int after = __atomic_add_fetch(&counter, 3, __ATOMIC_SEQ_CST);
    puts("atom=");
    put_u64((u64)(old1 == 0 && old2 == 5 && cas_ok == 1 && after == 15));
    puts("\n");

    sys1(SYS_exit_group, 0);
    return 0;
}
