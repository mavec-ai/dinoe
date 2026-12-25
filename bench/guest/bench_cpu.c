// Phase 0 CPU integer/memoryless benchmark guest. Usage: bench_cpu.elf [iterations]
// Prints a deterministic checksum so engines can be checked for identical behavior.
// SPDX-License-Identifier: Apache-2.0
#include "bench_common.h"

#define DEFAULT_ITERS 1000000ULL

DINOE_ENTRY {
    u64 argc = initial_sp[0];
    u64 iterations = bench_arg_u64(argc, initial_sp, DEFAULT_ITERS);
    u64 x = 0x9e3779b97f4a7c15ULL;
    for (u64 i = 0; i < iterations; i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x += i;
        x *= 0x2545f4914f6cdd1dULL;
    }
    bench_print_u64_line("cpu=", x);
    return 0;
}
