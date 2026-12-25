// Phase 0 syscall overhead benchmark guest. Usage: bench_sys.elf [iterations]
// Mixes getpid/getppid/getuid raw syscalls; prints a checksum.
// SPDX-License-Identifier: Apache-2.0
#include "bench_common.h"

#define SYS_getpid_l 172
#define SYS_getppid_l 173
#define SYS_getuid_l 174
#define DEFAULT_ITERS 20000ULL

DINOE_ENTRY {
    u64 argc = initial_sp[0];
    u64 iterations = bench_arg_u64(argc, initial_sp, DEFAULT_ITERS);
    u64 errors = 0;
    for (u64 i = 0; i < iterations; i++) {
        if (sys1(SYS_getpid_l, 0) < 0) errors++;
        if (sys1(SYS_getppid_l, 0) < 0) errors++;
        if (sys1(SYS_getuid_l, 0) < 0) errors++;
    }
    bench_print_u64_line("sys=", iterations * 3 - errors);
    return errors == 0 ? 0 : 1;
}
