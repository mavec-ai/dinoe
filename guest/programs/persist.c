// Control-plane persistence fixture: increments a binary counter in /tmp/count
// and prints count=N. Optional argument "spin" or "fault" triggers a step-limit
// or memory fault after the filesystem write, to test persistence on abnormal
// guest stops.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

DINOE_ENTRY {
    u64 argc = initial_sp[0];
    char **argv = (char **)(initial_sp + 1);
    i64 fd = sys4(SYS_openat, AT_FDCWD, (i64)"/tmp/count", O_RDWR | O_CREAT, 0644);
    if (fd < 0) {
        sys1(SYS_exit_group, 2);
        return 0;
    }
    u64 count = 0;
    i64 n = sys3(SYS_read, fd, (i64)&count, 8);
    if (n != 8) count = 0;
    puts("count=");
    put_u64(count);
    puts("\n");
    count++;
    sys3(SYS_lseek, fd, 0, 0);
    sys3(SYS_write, fd, (i64)&count, 8);
    sys1(SYS_close, fd);

    if (argc > 1 && streq(argv[1], "spin")) {
        for (;;) {
        }
    }
    if (argc > 1 && streq(argv[1], "fault")) {
        volatile int *bad = (volatile int *)0x40;
        *bad = 1;
    }
    sys1(SYS_exit_group, 0);
    return 0;
}
