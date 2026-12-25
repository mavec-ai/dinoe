// Phase 0 memory bandwidth/LSU benchmark guest. Usage: bench_mem.elf [passes]
// Touches a 1 MiB buffer with streaming stores/loads and prints a checksum.
// SPDX-License-Identifier: Apache-2.0
#include "bench_common.h"

#define BENCH_MEM_BYTES (1024ULL * 1024ULL)
#define DEFAULT_PASSES 2ULL

static u8 buffer[BENCH_MEM_BYTES];

DINOE_ENTRY {
    u64 argc = initial_sp[0];
    u64 passes = bench_arg_u64(argc, initial_sp, DEFAULT_PASSES);
    // Warm/touch pages once before the measured passes so first-touch page
    // allocation does not dominate the streaming workload.
    for (u64 i = 0; i < BENCH_MEM_BYTES; i += 8) {
        u64 v = i * 17 + 3;
        memcpy_local(&buffer[i], &v, 8);
    }
    u64 sum = 0;
    for (u64 pass = 0; pass < passes; pass++) {
        u64 step = (pass * 2) + 1;
        for (u64 i = 0; i < BENCH_MEM_BYTES; i += 8) {
            u64 v;
            memcpy_local(&v, &buffer[i], 8);
            v ^= (step * 0x9e3779b97f4a7c15ULL);
            memcpy_local(&buffer[i], &v, 8);
            sum += v;
        }
    }
    bench_print_u64_line("mem=", sum ^ buffer[0] ^ buffer[BENCH_MEM_BYTES - 1]);
    return 0;
}
