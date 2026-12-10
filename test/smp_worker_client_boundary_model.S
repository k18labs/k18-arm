// SPDX-License-Identifier: Apache-2.0
#include "smp_worker_abi.inc"
#include "net_client_abi.inc"

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    ldr     x9, =test_stack_top
    mov     sp, x9
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0x123
    bl      k18_smp_dispatch_init
    cbnz    x0, fail
    ldr     x0, =worker_runtime
    mov     x1, #1
    mov     x2, #0x123
    ldr     x3, =client_contexts
    bl      k18_smp_worker_init
    cmp     x0, #K18_SMP_WORKER_DONE
    b.ne    fail

    // Cases: stale generation, wrong owner, wrong qgen, wrong context,
    // DRAINING, and invalid manager header. Every rejected descriptor must
    // leave both contexts untouched and return its exact ingress lease.
    mov     x19, #1
.Lcase:
    ldr     x9, =manager_case
    str     w19, [x9]
    bl      submit_rx
    cbnz    x0, fail
    ldr     x0, =worker_runtime
    ldr     x1, =k18_smp_dispatch_state
    mov     x2, #100
    bl      k18_smp_worker_step
    mov     x9, #K18_SMP_WORKER_FATAL
    cmp     x19, #1
    b.eq    1f
    cmp     x19, #5
    b.ne    2f
1:  mov     x9, #K18_SMP_WORKER_DONE
2:  cmp     x0, x9
    b.ne    fail
    ldr     x9, =service_calls
    ldr     w9, [x9]
    cbnz    w9, fail
    ldr     x9, =client_contexts
    mov     x10, #(K18_NET_WORKER_STATE_BYTES*K18_DISPATCH_MAX_CLIENTS/8)
3:  ldr     x11, [x9], #8
    cbnz    x11, fail
    subs    x10, x10, #1
    b.ne    3b
    bl      verify_released
    add     x19, x19, #1
    cmp     x19, #7
    b.lo    .Lcase

    // Positive control: the manager-approved slot 1 pointer must reach the
    // TCP primitive exactly once, while slot 0 remains untouched.
    ldr     x9, =manager_case
    str     wzr, [x9]
    bl      submit_rx
    cbnz    x0, fail
    ldr     x0, =worker_runtime
    ldr     x1, =k18_smp_dispatch_state
    mov     x2, #101
    bl      k18_smp_worker_step
    cmp     x0, #K18_SMP_WORKER_DONE
    b.ne    fail
    ldr     x9, =service_calls
    ldr     w9, [x9]
    cmp     w9, #1
    b.ne    fail
    ldr     x9, =client_contexts
    ldr     x10, [x9]
    cbnz    x10, fail
    add     x9, x9, #K18_NET_WORKER_STATE_BYTES
    ldr     x10, [x9]
    cmp     x10, #1
    b.ne    fail
    ldr     x9, =client_lease_acquires
    ldr     w10, [x9]
    cmp     w10, #4
    b.ne    fail
    ldr     x9, =client_lease_releases
    ldr     w10, [x9]
    cmp     w10, #4
    b.ne    fail
    bl      verify_released
    ldr     x0, =pass_message
    bl      semihost_write0
    ldr     x1, =exit_success
    b       exit

submit_rx:
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #0x123
    mov     x3, #0x456
    ldr     x4, =rx_frame
    mov     x5, #64
    mov     x6, #1
    b       k18_smp_dispatch_submit_rx

verify_released:
    stp     x29, x30, [sp, #-32]!
    stp     x19, x20, [sp, #16]
    // Reacquiring all eight slabs proves the rejected descriptor's exact
    // lease was freed. Drain these probes directly through the lease API.
    mov     x19, #K18_DISPATCH_WORKER_SLOTS
1:  bl      submit_rx
    cbnz    x0, fail
    subs    x19, x19, #1
    b.ne    1b
    bl      submit_rx
    cmp     x0, #K18_DISPATCH_FULL
    b.ne    fail
    mov     x19, #K18_DISPATCH_WORKER_SLOTS
2:  ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #0x123
    bl      k18_smp_dispatch_take_rx
    cbnz    x0, fail
    cmp     x4, #0x456
    b.ne    fail
    cmp     x5, #1
    b.ne    fail
    // Preserve returned slab slot in x3; the remaining completion arguments
    // carry the same client identity as the descriptor just taken.
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #0x123
    mov     x7, #1
    bl      k18_smp_dispatch_complete_rx
    cbnz    x0, fail
    subs    x19, x19, #1
    b.ne    2b
    ldr     x0, =worker_runtime
    ldr     x1, =k18_smp_dispatch_state
    mov     x2, #102
    bl      k18_smp_worker_step
    cmp     x0, #K18_SMP_WORKER_IDLE
    b.ne    fail
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

// Model the context helper's manager-owned snapshot. It reports STALE for
// either a generation mismatch or a row no longer ACTIVE (DRAINING).
.global k18_net_client_context
k18_net_client_context:
    cmp     x0, #1
    b.ne    fail
    cmp     x1, #0x456
    b.ne    fail
    ldr     x9, =manager_case
    ldr     w9, [x9]
    cmp     w9, #1
    b.eq    .Lstale
    cmp     w9, #5
    b.eq    .Lstale
    cmp     w9, #6
    b.eq    .Lstate
    ldr     x1, =client_contexts
    add     x1, x1, #K18_NET_WORKER_STATE_BYTES
    mov     x5, #1
    mov     x6, #0x123
    cmp     w9, #2
    b.ne    1f
    mov     x5, #0
1:  cmp     w9, #3
    b.ne    2f
    mov     x6, #0x124
2:  cmp     w9, #4
    b.ne    3f
    add     x1, x1, #16
3:  mov     x0, #0
    ret
.Lstale:
    mov     x0, #K18_NET_CLIENT_STALE
    ret
.Lstate:
    mov     x0, #K18_NET_CLIENT_STATE
    ret

.global k18_net_client_context_acquire
k18_net_client_context_acquire:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      k18_net_client_context
    cbnz    x0, 1f
    ldr     x9, =client_lease_acquires
    ldr     w10, [x9]
    add     w10, w10, #1
    str     w10, [x9]
1:  ldp     x29, x30, [sp], #16
    ret
.global k18_net_client_context_release
k18_net_client_context_release:
    ldr     x9, =client_lease_releases
    ldr     w10, [x9]
    add     w10, w10, #1
    str     w10, [x9]
    mov     x0, #0
    ret
.global k18_net_client_mark_draining
k18_net_client_mark_draining:
    mov     x0, xzr
    ret
.global k18_net_https_worker_step
k18_net_https_worker_step:
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    mov     x4, x6
    mov     x5, x7
    b       k18_net_service_worker_step

// Any service entry mutates state and increments a separate observer.
// Rejection tests inspect both, so accepting a bad route cannot pass.
.global k18_net_service_worker_step
k18_net_service_worker_step:
    mov     x9, #1
    str     x9, [x0]
    ldr     x10, =service_calls
    ldr     w9, [x10]
    add     w9, w9, #1
    str     w9, [x10]
    mov     x0, #K18_NET_WORKER_OK
    mov     x1, #0
    mov     x2, xzr
    ret
.global k18_net_service_worker_close
k18_net_service_worker_close:
    mov     x0, #K18_NET_WORKER_BUSY
    mov     x1, xzr
    ret

fail:
    ldr     x0, =fail_message
    bl      semihost_write0
    ldr     x1, =exit_failure
exit:
    mov     x0, #0x20
    hlt     #0xf000
1:  wfe
    b       1b
semihost_write0:
    mov     x1, x0
    mov     x0, #4
    hlt     #0xf000
    ret

.section .rodata
pass_message: .asciz "SMP_WORKER_CLIENT_BOUNDARY_MODEL_PASS\n"
fail_message: .asciz "SMP_WORKER_CLIENT_BOUNDARY_MODEL_FAIL\n"
.balign 8
exit_success: .xword 0x20026, 0
exit_failure: .xword 0x20026, 1
.balign 2
rx_frame: .byte 0x5a; .zero 63

.bss
.balign 64
worker_runtime: .zero K18_SMP_WORKER_STATE_BYTES
.balign 16
client_contexts: .zero (K18_NET_WORKER_STATE_BYTES*K18_DISPATCH_MAX_CLIENTS)
manager_case: .zero 4
service_calls: .zero 4
client_lease_acquires: .zero 4
client_lease_releases: .zero 4
.balign 16
test_stack: .zero 4096
test_stack_top:

.section .note.GNU-stack,"",%progbits
