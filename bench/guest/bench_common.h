// Phase 0 benchmark guest helpers. Freestanding AArch64 Linux ABI, no libc.
// SPDX-License-Identifier: Apache-2.0
#ifndef DINOE_BENCH_COMMON_H
#define DINOE_BENCH_COMMON_H
#include "../../guest/programs/common.h"

static u64 bench_parse_u64(const char *s) {
    u64 v = 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (u64)(*s - '0');
        s++;
    }
    return v;
}

static u64 bench_arg_u64(u64 argc, u64 *sp, u64 default_value) {
    if (argc < 2) return default_value;
    u64 v = bench_parse_u64((const char *)sp[2]);
    return v == 0 ? default_value : v;
}

static void bench_print_u64_line(const char *label, u64 value) {
    puts(label);
    put_u64(value);
    puts("\n");
}

#endif
