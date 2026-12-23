// Prints argc and argv one per line (used for execve/shebang argv checks).
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

DINOE_ENTRY {
    u64 argc = initial_sp[0];
    char **argv = (char **)(initial_sp + 1);
    puts("argc=");
    put_u64(argc);
    puts("\n");
    for (u64 i = 0; i < argc; i++) {
        puts("argv=");
        puts(argv[i]);
        puts("\n");
    }
    sys1(SYS_exit_group, 0);
    return 0;
}
