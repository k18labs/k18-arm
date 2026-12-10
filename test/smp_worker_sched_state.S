// SPDX-License-Identifier: Apache-2.0
// Minimal isolated fixture for the production manager's quiescence scan.
#include "smp_worker_sched_abi.inc"

.section .bss.smp_worker_sched,"aw",%nobits
.balign K18_SMP_WORKER_SCHED_ALIGN
.global k18_smp_worker_sched_states
k18_smp_worker_sched_states:
    .zero (K18_SMP_WORKER_SCHED_COUNT*K18_SMP_WORKER_SCHED_BYTES)
