// Host-PTY setpgid regression fixture: move the session leader into the
// child's process group so the original foreground group empties, then block
// on the host-attached terminal. Snapshot validation/restore must still accept
// and resume the saved session.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_setpgid 154
#define SYS_clone 220
#define SIGCHLD 17

DINOE_ENTRY {
    i64 pid = sys6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (pid < 0) {
        puts("clone=fail\n");
        sys1(SYS_exit_group, 2);
        return 0;
    }
    if (pid == 0) {
        char b[8];
        (void)sys3(SYS_read, 0, (i64)b, 1);
        sys1(SYS_exit_group, 0);
        return 0;
    }
    if (sys2(SYS_setpgid, 0, pid) != 0) {
        puts("setpgid=fail\n");
        sys1(SYS_exit_group, 3);
        return 0;
    }
    puts("ready\n");
    char b[16];
    (void)sys3(SYS_read, 0, (i64)b, sizeof(b));
    sys1(SYS_exit_group, 0);
    return 0;
}
