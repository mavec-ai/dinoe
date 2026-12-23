#include "common.h"

DINOE_ENTRY {
    (void)initial_sp;
    u8 buf[64];
    i64 n = sys3(SYS_read, 0, (i64)buf, 64);
    if (n < 0) {
        puts("read-error:");
        put_i64(n);
        puts("\n");
        sys1(SYS_exit_group, 1);
    }
    puts("echo:");
    write_fd(1, buf, (u64)n);
    if (n == 0 || buf[n - 1] != '\n') puts("\n");
    sys1(SYS_exit_group, 0);
    return 0;
}
