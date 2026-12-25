// Phase 0 file-system workload guest. Usage: bench_fs.elf [rounds]
// Creates /tmp/dinoe-bench, then for each round creates a 4 KiB file, writes
// a deterministic pattern, seeks/reads it back, stats the path, closes and
// unlinks it. Models small-file agent edits and prints a checksum.
// SPDX-License-Identifier: Apache-2.0
#include "bench_common.h"

#define SYS_mkdirat_l 34
#define SYS_unlinkat_l 35
#define SYS_newfstatat_l 79
#define SYS_lseek_l 62

#define DEFAULT_ROUNDS 20ULL
#define PAYLOAD_BYTES 4096ULL
#define O_DIRECTORY_l 040000

static u8 write_buf[PAYLOAD_BYTES];
static u8 read_buf[PAYLOAD_BYTES];
static u64 stat_buf[32];

DINOE_ENTRY {
    u64 argc = initial_sp[0];
    u64 rounds = bench_arg_u64(argc, initial_sp, DEFAULT_ROUNDS);
    const char *dir = "/tmp/dinoe-bench";
    const char *path = "/tmp/dinoe-bench/f";

    i64 mk = sys4(SYS_mkdirat_l, AT_FDCWD, (i64)dir, 0755, 0);
    if (mk < 0 && mk != -17) {
        puts("mkdir_failed\n");
        return 1;
    }

    u64 checksum = 0;
    for (u64 round = 0; round < rounds; round++) {
        for (u64 i = 0; i < PAYLOAD_BYTES; i++) {
            write_buf[i] = (u8)(round * 31 + i * 7 + 3);
        }
        i64 fd = sys4(SYS_openat, AT_FDCWD, (i64)path, O_RDWR | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) {
            puts("open_failed\n");
            return 1;
        }
        i64 written = sys3(SYS_write, fd, (i64)write_buf, PAYLOAD_BYTES);
        if (written != (i64)PAYLOAD_BYTES) {
            puts("write_failed\n");
            return 1;
        }
        if (sys3(SYS_lseek_l, fd, 0, 0) != 0) {
            puts("lseek_failed\n");
            return 1;
        }
        i64 read_len = sys3(SYS_read, fd, (i64)read_buf, PAYLOAD_BYTES);
        if (read_len != (i64)PAYLOAD_BYTES) {
            puts("read_failed\n");
            return 1;
        }
        for (u64 i = 0; i < PAYLOAD_BYTES; i++) {
            if (read_buf[i] != write_buf[i]) {
                puts("mismatch\n");
                return 1;
            }
            checksum = (checksum * 1099511628211ULL) ^ (u64)read_buf[i];
        }
        if (sys4(SYS_newfstatat_l, AT_FDCWD, (i64)path, (i64)stat_buf, 0) != 0) {
            puts("stat_failed\n");
            return 1;
        }
        if (sys1(SYS_close, fd) != 0) {
            puts("close_failed\n");
            return 1;
        }
        if (sys3(SYS_unlinkat_l, AT_FDCWD, (i64)path, 0) != 0) {
            puts("unlink_failed\n");
            return 1;
        }
    }
    // Also verify directory listing works on an empty, recreated directory.
    if (sys4(SYS_mkdirat_l, AT_FDCWD, (i64)dir, 0755, 0) < 0 && rounds == 0) {
        return 1;
    }
    i64 dfd = sys4(SYS_openat, AT_FDCWD, (i64)dir, O_RDONLY | O_DIRECTORY_l, 0);
    if (dfd < 0) {
        puts("opendir_failed\n");
        return 1;
    }
    static u8 dents[512];
    i64 dent_len = sys3(61, dfd, (i64)dents, sizeof(dents));
    if (dent_len < 0) {
        puts("getdents_failed\n");
        return 1;
    }
    sys1(SYS_close, dfd);
    bench_print_u64_line("fs=", checksum);
    return 0;
}
