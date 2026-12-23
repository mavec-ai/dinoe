// Executes /bin/script and reports the execve errno if it fails.
// SPDX-License-Identifier: Apache-2.0
#include "common.h"

#define SYS_execve 221
#define SYS_exit_group 94

DINOE_ENTRY {
    u64 argc = initial_sp[0];
    char **argv = (char **)(initial_sp + 1);
    char *script_argv[] = {"script", "tail", 0};
    char *script_envp[] = {0};
    i64 r = sys3(SYS_execve, (i64)"/bin/script", (i64)script_argv, (i64)script_envp);
    i64 code = 99;
    if (r == -2) code = 2;       // ENOENT
    else if (r == -8) code = 8;  // ENOEXEC
    else if (r == -40) code = 40; // ELOOP
    (void)argc;
    (void)argv;
    sys1(SYS_exit_group, code);
    return 0;
}
