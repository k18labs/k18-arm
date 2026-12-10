// SPDX-License-Identifier: Apache-2.0
// Minimal link stubs for isolation builds that include the scheduler source
// without compiling the assignment fixture's worker implementation.
#include "smp_worker_sched_abi.inc"
#include "smp_dispatch_abi.inc"

.section .text.smp_assignment_stubs,"ax"
.global k18_smp_worker_init
k18_smp_worker_init:
    mov     x0, #K18_SMP_WORKER_DONE
    ret

.global k18_smp_worker_step
k18_smp_worker_step:
    mov     x0, #K18_SMP_WORKER_IDLE
    ret

.global k18_smp_dispatch_submit_rx
k18_smp_dispatch_submit_rx:
.global k18_smp_dispatch_release_tx
k18_smp_dispatch_release_tx:
    mov     x0, #K18_DISPATCH_OK
    ret

.section .note.GNU-stack,"",%progbits
