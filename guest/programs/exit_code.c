#include "common.h"

DINOE_ENTRY {
    u64 argc = initial_sp[0];
    char **argv = (char **)(initial_sp + 1);
    i64 code = 7;
    if (argc >= 2) {
        code = 0;
        const char *s = argv[1];
        if (*s == '-') {
            code = -1;
            s++;
        }
        while (*s >= '0' && *s <= '9') {
            code = code * 10 + (*s - '0');
            s++;
        }
    }
    puts("bye\n");
    puts_fd(2, "err\n");
    sys1(SYS_exit_group, code);
    return 0;
}
