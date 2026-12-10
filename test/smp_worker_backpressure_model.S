// SPDX-License-Identifier: Apache-2.0
#include "smp_worker_abi.inc"
#include "net_https_worker_abi.inc"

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
    mov     x0, xzr
    mov     x1, #1
    mov     x2, #0x123
    ldr     x3, =client_contexts
    bl      k18_smp_worker_init
    cmp     x0, #K18_SMP_WORKER_FATAL
    b.ne    fail
    ldr     x0, =worker_runtime
    mov     x1, #1
    mov     x2, #0x123
    ldr     x3, =client_contexts
    bl      k18_smp_worker_init
    cmp     x0, #K18_SMP_WORKER_DONE
    b.ne    fail

    // Fill all copied egress slots, then queue one ingress frame.
    mov     x19, #0
1:  ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #0x123
    mov     x3, #0x456
    ldr     x4, =source_frame
    mov     x5, #64
    mov     x6, #0
    bl      k18_smp_dispatch_submit_tx
    cbnz    x0, fail
    add     x19, x19, #1
    cmp     x19, #K18_SMPQ_CAPACITY
    b.lo    1b
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #0x123
    mov     x3, #0x456
    ldr     x4, =rx_frame
    mov     x5, #64
    mov     x6, #0
    bl      k18_smp_dispatch_submit_rx
    cbnz    x0, fail

    // One bounded turn processes RX, releases it after copying egress, and
    // retains the copied response when the egress queue reports FULL.
    ldr     x0, =worker_runtime
    ldr     x1, =k18_smp_dispatch_state
    mov     x2, #100
    bl      k18_smp_worker_step
    cmp     x0, #K18_SMP_WORKER_WORK
    b.ne    fail
    cmp     x2, #64
    b.ne    fail
    ldr     x9, =client_lease_count
    ldr     w10, [x9]
    cmp     w10, #1
    b.ne    fail
    cmp     x3, #0x456
    b.ne    fail
    cbnz    x1, fail

    // CPU0 takes/releases one old TX; a later worker turn retries the exact
    // saved response and completes without rereading RX or rerunning TCP.
    bl      take_release_tx
    ldr     x0, =worker_runtime
    ldr     x1, =k18_smp_dispatch_state
    mov     x2, #101
    bl      k18_smp_worker_step
    cmp     x0, #K18_SMP_WORKER_DONE
    b.ne    fail
    ldr     x9, =client_lease_count
    ldr     w10, [x9]
    cmp     w10, #1
    b.ne    fail

    // Seven original copies remain ahead of the response.
    mov     x19, #0
2:  bl      take_release_tx
    add     x19, x19, #1
    cmp     x19, #(K18_SMPQ_CAPACITY-1)
    b.lo    2b
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #0x123
    bl      k18_smp_dispatch_take_tx
    cbnz    x0, fail_take
    cmp     x2, #64
    b.ne    fail
    cmp     x4, #0x456
    b.ne    fail
    cbnz    x5, fail
    ldrb    w9, [x1]
    cmp     w9, #0xa5
    b.ne    fail
    bl      release_current_tx
    ldr     x9, =client_lease_count
    ldr     w10, [x9]
    cbnz    w10, fail

    ldr     x0, =worker_runtime
    ldr     x1, =k18_smp_dispatch_state
    mov     x2, #102
    bl      k18_smp_worker_step
    cmp     x0, #K18_SMP_WORKER_IDLE
    b.ne    fail

    // TLS BUSY without an ACK remains a no-output turn.
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #0x123
    mov     x3, #0x456
    ldr     x4, =busy_no_frame
    mov     x5, #64
    mov     x6, #0
    bl      k18_smp_dispatch_submit_rx
    cbnz    x0, fail
    ldr     x0, =worker_runtime
    ldr     x1, =k18_smp_dispatch_state
    mov     x2, #103
    bl      k18_smp_worker_step
    cmp     x0, #K18_SMP_WORKER_DONE
    b.ne    fail
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #0x123
    bl      k18_smp_dispatch_take_tx
    cmp     x0, #K18_DISPATCH_EMPTY
    b.ne    fail

    // Fill egress, then ensure BUSY-with-ACK is retained and retried unchanged.
    mov     x19, #0
4:  ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #0x123
    mov     x3, #0x456
    ldr     x4, =source_frame
    mov     x5, #64
    mov     x6, #0
    bl      k18_smp_dispatch_submit_tx
    cbnz    x0, fail
    add     x19, x19, #1
    cmp     x19, #K18_SMPQ_CAPACITY
    b.lo    4b
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #0x123
    mov     x3, #0x456
    ldr     x4, =busy_with_ack
    mov     x5, #64
    mov     x6, #0
    bl      k18_smp_dispatch_submit_rx
    cbnz    x0, fail
    ldr     x0, =worker_runtime
    ldr     x1, =k18_smp_dispatch_state
    mov     x2, #104
    bl      k18_smp_worker_step
    cmp     x0, #K18_SMP_WORKER_WORK
    b.ne    fail
    cmp     x2, #64
    b.ne    fail
    ldr     x9, =client_lease_count
    ldr     w10, [x9]
    cmp     w10, #1
    b.ne    fail
    bl      take_release_tx
    ldr     x0, =worker_runtime
    ldr     x1, =k18_smp_dispatch_state
    mov     x2, #105
    bl      k18_smp_worker_step
    cmp     x0, #K18_SMP_WORKER_DONE
    b.ne    fail
    ldr     x9, =client_lease_count
    ldr     w10, [x9]
    cmp     w10, #1
    b.ne    fail
    mov     x19, #0
5:  bl      take_release_tx
    add     x19, x19, #1
    cmp     x19, #(K18_SMPQ_CAPACITY-1)
    b.lo    5b
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #0x123
    bl      k18_smp_dispatch_take_tx
    cbnz    x0, fail_take
    cmp     x2, #64
    b.ne    fail
    ldrb    w9, [x1]
    cmp     w9, #0xbc
    b.ne    fail
    bl      release_current_tx
    cbnz    x0, fail
    ldr     x9, =client_lease_count
    ldr     w10, [x9]
    cbnz    w10, fail

    // Force a terminal worker-service error. The following eight ingress
    // submissions prove the consumed RX slab was released despite FATAL.
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #0x123
    mov     x3, #0x456
    ldr     x4, =fatal_rx_frame
    mov     x5, #64
    mov     x6, #0
    bl      k18_smp_dispatch_submit_rx
    cbnz    x0, fail_release
    ldr     x0, =worker_runtime
    ldr     x1, =k18_smp_dispatch_state
    mov     x2, #103
    bl      k18_smp_worker_step
    cmp     x0, #K18_SMP_WORKER_FATAL
    b.ne    fail_release
    mov     x19, #0
3:  ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #0x123
    mov     x3, #0x456
    ldr     x4, =rx_frame
    mov     x5, #64
    mov     x6, #0
    bl      k18_smp_dispatch_submit_rx
    cbnz    x0, fail_release
    add     x19, x19, #1
    cmp     x19, #K18_DISPATCH_WORKER_SLOTS
    b.lo    3b

    ldr     x9, =k18_smp_dispatch_state
    mov     x10, #0x124
    str     x10, [x9, #K18_DISPATCH_GENERATION_OFF]
    ldr     x0, =worker_runtime
    ldr     x1, =k18_smp_dispatch_state
    mov     x2, #103
    bl      k18_smp_worker_step
    cmp     x0, #K18_SMP_WORKER_FATAL
    b.ne    fail
    ldr     x0, =pass_message
    bl      semihost_write0
    mov     x0, #0x18
    mov     x1, #0
    hlt     #0xf000

// Consume and release one old copied TX frame.
take_release_tx:
    stp     x19, x30, [sp, #-16]!
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #0x123
    bl      k18_smp_dispatch_take_tx
    cbnz    x0, fail_take
    cmp     x2, #64
    b.ne    fail
    ldrb    w9, [x1]
    cmp     w9, #0x33
    b.ne    fail
    mov     x19, x3
    bl      release_current_tx
    cbnz    x0, fail
    ldp     x19, x30, [sp], #16
    ret

// release_tx uses the current descriptor's slot and client identity.
release_current_tx:
    mov     x19, x3
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #0x123
    mov     x3, x19
    mov     x4, #0x456
    mov     x5, #K18_DISPATCH_RELEASE_SENT
    mov     x7, #0
    b       k18_smp_dispatch_release_tx

// Test-only frame primitive checks RX content and writes a distinct TX copy.
.section .text.net_service_worker,"ax"
// Isolated manager snapshot for the fixture's single assigned client.
.global k18_net_client_context
k18_net_client_context:
    cbnz    x0, fail
    cmp     x1, #0x456
    b.ne    fail
    ldr     x1, =client_contexts
    mov     x5, #1
    mov     x6, #0x123
    mov     x0, #0
    ret

.global k18_net_client_context_acquire
k18_net_client_context_acquire:
    stp     x29, x30, [sp, #-16]!
    bl      k18_net_client_context
    cbnz    x0, 1f
    ldr     x9, =client_lease_count
    ldr     w10, [x9]
    add     w10, w10, #1
    str     w10, [x9]
1:  ldp     x29, x30, [sp], #16
    ret
.global k18_net_client_context_release
k18_net_client_context_release:
    ldr     x9, =client_lease_count
    ldr     w10, [x9]
    cbz     w10, 1f
    sub     w10, w10, #1
    str     w10, [x9]
    mov     x0, #0
    ret
1:  mov     x0, #4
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

.global k18_net_service_worker_step
k18_net_service_worker_step:
    cmp     x2, #64
    b.ne    3f
    ldrb    w9, [x1]
    cmp     w9, #0x5a
    b.ne    3f
    mov     w9, #0xa5
    strb    w9, [x4]
    mov     x0, #K18_NET_WORKER_OK
    mov     x1, #64
    mov     x2, xzr
    ret
3:  ldrb    w9, [x1]
    cmp     w9, #0x77
    b.eq    6f
    cmp     w9, #0x78
    b.eq    7f
    cmp     w9, #0x66
    b.ne    5f
    mov     x0, #K18_NET_WORKER_TCP
    mov     x1, #0
    mov     x2, xzr
    ret
6:  mov     x0, #K18_HTTPS_WORKER_BUSY
    mov     x1, xzr
    mov     x2, xzr
    ret
7:  mov     w10, #0xbc
    strb    w10, [x4]
    mov     x0, #K18_HTTPS_WORKER_BUSY
    mov     x1, #64
    mov     x2, xzr
    ret
5:  mov     x0, #K18_NET_WORKER_DROP
    mov     x1, #0
    mov     x2, xzr
    ret
.global k18_net_service_worker_close
k18_net_service_worker_close:
    mov     x0, #K18_NET_WORKER_BUSY
    mov     x1, xzr
    ret

.section .text.boot,"ax"
fail:
    ldr     x0, =fail_message
    bl      semihost_write0
    mov     x0, #0x18
    mov     x1, #1
    hlt     #0xf000
fail_take:
    ldr     x0, =take_fail_message
    bl      semihost_write0
    mov     x0, #0x18
    mov     x1, #1
    hlt     #0xf000
fail_release:
    ldr     x0, =release_fail_message
    bl      semihost_write0
    mov     x0, #0x18
    mov     x1, #1
    hlt     #0xf000
semihost_write0:
    mov     x1, x0
    mov     x0, #4
    hlt     #0xf000
    ret

.section .rodata
pass_message: .asciz "SMP_WORKER_BACKPRESSURE_MODEL_PASS\n"
fail_message: .asciz "SMP_WORKER_BACKPRESSURE_MODEL_FAIL\n"
take_fail_message: .asciz "SMP_WORKER_BACKPRESSURE_TAKE_TX_FAIL\n"
release_fail_message: .asciz "SMP_WORKER_FATAL_RX_RELEASE_FAIL\n"
.balign 2
source_frame: .byte 0x33; .zero 63
rx_frame: .byte 0x5a; .zero 63
fatal_rx_frame: .byte 0x66; .zero 63
busy_no_frame: .byte 0x77; .zero 63
busy_with_ack: .byte 0x78; .zero 63

.section .bss,"aw",%nobits
.balign 64
worker_runtime: .zero K18_SMP_WORKER_STATE_BYTES
.balign 16
client_contexts: .zero (K18_NET_WORKER_STATE_BYTES*K18_DISPATCH_MAX_CLIENTS)
.balign 16
test_stack: .zero 4096
test_stack_top:
client_lease_count: .zero 4
