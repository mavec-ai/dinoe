// PTY output-buffer / MCP output-limit fixture: write >16 MiB to stdout
// (a tty under host-attached sessions) and exit cleanly.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

DINOE_ENTRY {
    static char buf[65536];
    for (u64 i = 0; i < sizeof(buf); i++) buf[i] = 'z';
    u64 remaining = 17000000;
    while (remaining > 0) {
        u64 want = remaining < sizeof(buf) ? remaining : sizeof(buf);
        i64 n = write_fd(1, buf, want);
        if (n > 0) remaining -= (u64)n;
        if (n < 0) {
            if (n == -4) continue; // EINTR
            break;
        }
    }
    sys1(SYS_exit_group, 0);
    return 0;
}
