// Phase 0 startup/noop benchmark guest: immediate exit, no output.
// SPDX-License-Identifier: Apache-2.0
#include "bench_common.h"

DINOE_ENTRY {
    (void)initial_sp;
    return 0;
}
