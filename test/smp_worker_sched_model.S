// SPDX-License-Identifier: Apache-2.0
// Modified to verify direct dispatcher wakes and malformed egress recovery.
#include "smp_worker_sched_abi.inc"

.equ PSCI_CPU_ON64, 0xc4000003
.equ QUEUE_GENERATION, 0x123
.equ CLIENT_GENERATION, 0x456
.equ RACE_TURNS, 128

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    ldr     x9, =cpu0_stack_top
    mov     sp, x9
    mov     w24, #0
    mov     w25, #0
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #QUEUE_GENERATION
    bl      k18_smp_dispatch_init
    cbnz    x0, fail
    mov     x19, #0
    ldr     x20, =cpu0_sched
    ldr     x3, =cpu0_contexts
    bl      init
    mov     x0, x20
    mov     x1, #0
    bl      k18_smp_worker_sched_step
    cmp     x0, #K18_SMP_WORKER_SCHED_DISABLED
    b.ne    fail
    mov     x0, x20
    bl      k18_smp_worker_sched_enable
    cmp     x0, #K18_SMP_WORKER_DONE
    b.ne    fail
    mov     w21, #0x5a
    bl      submit
    mov     x0, x20
    mov     x1, #100
    bl      k18_smp_worker_sched_step
    cmp     x0, #K18_SMP_WORKER_DONE
    b.ne    fail
    bl      expect_tx
    bl      release
    mov     x0, x20
    mov     x1, #101
    bl      k18_smp_worker_sched_step
    cmp     x0, #K18_SMP_WORKER_IDLE
    b.ne    fail

    mov     x19, #1
    ldr     x20, =cpu1_sched
    ldr     x3, =cpu1_contexts
    bl      init
    ldr     x0, =PSCI_CPU_ON64
    mov     x1, #1
    adr     x2, secondary_entry
    mov     x3, x20
    hvc     #0
    cbnz    x0, fail
    ldr     x9, =secondary_started
    mov     w10, #1
    bl      wait_word
#ifdef K18_SMP_SCHED_MODEL_EVENTS
    ldr     x9, =model_wait_state
    mov     w10, #MODEL_WAIT_DISABLED
    bl      wait_word
#endif

    // Worker 1 has entered the gate. Publication alone cannot run a turn.
    mov     w24, #1
    mov     w21, #0x41
    bl      submit
    bl      pause_while_disabled
    mov     x0, x20
    bl      k18_smp_worker_sched_enable
    cmp     x0, #K18_SMP_WORKER_DONE
    b.ne    fail
    bl      expect_tx
    bl      release
    bl      wait_idle

#ifdef K18_SMP_SCHED_MODEL_EVENTS
    // Force RX publication after the secondary's empty probe and before it
    // consumes the event register. Storing model_pause=0 issues no event.
    ldr     x9, =model_pause
    mov     w10, #1
    stlr    w10, [x9]
    mov     w21, #0x42
    bl      submit
    bl      expect_tx
    bl      release
    ldr     x9, =model_pause
    mov     w10, #2
    bl      wait_word
    ldr     x9, =model_event
    stlr    wzr, [x9]               // isolate the single RX notification
    mov     w21, #0x43
    bl      submit
    ldr     x9, =model_pause
    stlr    wzr, [x9]
    bl      expect_tx
    bl      release
    bl      wait_idle
    .equ PRE_FILL_TX, 3
#else
    .equ PRE_FILL_TX, 1
#endif

    // CPU1 is the only producer of its egress pool. Each case leaves eight
    // outputs queued, then enqueues one more input while CPU1 is idle.
    mov     w26, #PRE_FILL_TX
    mov     w27, #0
backpressure_case:
    mov     w24, #2
    mov     w21, #1
fill_tx:
    bl      submit
    add     w21, w21, #1
    cmp     w21, #(K18_SMPQ_CAPACITY + 1)
    b.lo    fill_tx
    ldr     x9, =k18_smp_dispatch_egress_queues
    add     x9, x9, #(K18_SMPQ_BYTES + K18_SMPQ_PRODUCER_OFF)
    add     w10, w26, #K18_SMPQ_CAPACITY
    bl      wait_word
    bl      wait_idle
    bl      submit
    add     x9, x20, #K18_SMP_WORKER_SCHED_LAST
    mov     w10, #K18_SMP_WORKER_WORK
    bl      wait_word
#ifdef K18_SMP_SCHED_MODEL_EVENTS
    ldr     x9, =model_wait_state
    mov     w10, #MODEL_WAIT_WORK
    bl      wait_word
#endif

    // Dequeuing one egress message leaves its slab CPU-owned. It takes
    // release to give the blocked worker room to publish its pending reply.
    mov     w24, #3
    mov     w21, #1
    cbnz    w27, recover_egress
    bl      expect_tx
    bl      pause_while_backpressured
    bl      release
    b       wait_egress_refill
recover_egress:
    // An invalid type still consumes the exact egress head. Recovery must
    // release that slab and wake the pending worker without another RX/TX event.
    mov     w24, #6
    bl      pause_while_backpressured
    ldr     x9, =k18_smp_dispatch_egress_queues
    add     x9, x9, #K18_SMPQ_BYTES
    ldr     w10, [x9, #K18_SMPQ_CONSUMER_OFF]
    and     x10, x10, #K18_SMPQ_MASK
    add     x9, x9, #K18_SMPQ_ENTRIES_OFF
    add     x9, x9, x10, lsl #6
    str     wzr, [x9, #K18_SMPQ_MSG_TYPE]
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, x19
    mov     x2, #QUEUE_GENERATION
    bl      k18_smp_dispatch_take_tx
    cmp     x0, #K18_DISPATCH_INVALID
    b.ne    fail
wait_egress_refill:
    ldr     x9, =k18_smp_dispatch_egress_queues
    add     x9, x9, #(K18_SMPQ_BYTES + K18_SMPQ_PRODUCER_OFF)
    add     w26, w26, #(K18_SMPQ_CAPACITY + 1)
    mov     w10, w26
    bl      wait_word
drain_tx:
    add     w21, w21, #1
    bl      expect_tx
    bl      release
    cmp     w21, #(K18_SMPQ_CAPACITY + 1)
    b.lo    drain_tx
    add     w27, w27, #1
    cmp     w27, #2
    b.lo    backpressure_case

    // Alternate publication immediately after TX and publication after
    // IDLE. Wrap the queue indices through every slot many times.
    mov     w24, #4
    mov     w21, #1
race_turn:
    tbnz    w21, #0, 1f
    bl      wait_idle
1:  bl      submit
    bl      expect_tx
    bl      release
    add     w21, w21, #1
    cmp     w21, #(RACE_TURNS + 1)
    b.lo    race_turn
    bl      wait_idle
    ldr     x9, =secondary_services
    ldar    w10, [x9]
    add     w9, w26, #RACE_TURNS
    cmp     w10, w9
    b.ne    fail
#ifdef K18_SMP_SCHED_MODEL_EVENTS
    ldr     x9, =model_tx_events
    ldar    w10, [x9]
    add     w9, w26, #(RACE_TURNS + 1)
    cmp     w10, w9
    b.ne    fail
    ldr     x9, =model_wait_state
    mov     w10, #MODEL_WAIT_IDLE
    bl      wait_word
#endif
    ldr     x0, =pass_message
    bl      semihost_write0
    ldr     x1, =exit_success
    b       exit

secondary_entry:
    msr     daifset, #15
    ldr     x9, =cpu1_stack_top
    mov     sp, x9
    ldr     x9, =secondary_started
    mov     w10, #1
    stlr    w10, [x9]
    ldr     x1, =read_tick
    bl      k18_smp_worker_sched_secondary
    mov     w24, #5
    b       fail

read_tick:
    mrs     x0, cntvct_el0
    ret

// Independent clock deadlines keep assertion failures finite even if an
// expected event never arrives and the secondary is parked indefinitely.
deadline:
    mrs     x15, cntfrq_el0
    mrs     x16, cntvct_el0
    add     x15, x15, x16
    ret

wait_idle:
    add     x9, x20, #K18_SMP_WORKER_SCHED_LAST
    mov     w10, #K18_SMP_WORKER_IDLE
wait_word:
    mrs     x15, cntfrq_el0
    mrs     x16, cntvct_el0
    add     x15, x15, x16
1:  ldar    w11, [x9]
    cmp     w11, w10
    b.eq    2f
    mrs     x16, cntvct_el0
    cmp     x16, x15
    b.lo    1b
    b       fail
2:  ret

pause_while_disabled:
    ldr     x9, =secondary_services
    mov     w10, #0
    b       hold_word
pause_while_backpressured:
    ldr     x9, =k18_smp_dispatch_egress_queues
    add     x9, x9, #(K18_SMPQ_BYTES + K18_SMPQ_PRODUCER_OFF)
    add     w10, w26, #K18_SMPQ_CAPACITY
hold_word:
    mrs     x15, cntfrq_el0
    lsr     x15, x15, #6
    mrs     x16, cntvct_el0
    add     x15, x15, x16
1:  ldar    w11, [x9]
    cmp     w11, w10
    b.ne    fail
    mrs     x16, cntvct_el0
    cmp     x16, x15
    b.lo    1b
    ret

init:
    stp     x29, x30, [sp, #-16]!
    mov     x0, x20
    mov     x1, x19
    mov     x2, #QUEUE_GENERATION
    ldr     x4, =k18_smp_dispatch_state
    bl      k18_smp_worker_sched_init
    cmp     x0, #K18_SMP_WORKER_DONE
    b.ne    fail
    ldp     x29, x30, [sp], #16
    ret

submit:
    stp     x29, x30, [sp, #-16]!
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, x19
    mov     x2, #QUEUE_GENERATION
    mov     x3, #CLIENT_GENERATION
    ldr     x4, =rx_frame
    strb    w21, [x4]
    mov     x5, #64
    mov     x6, #0
    bl      k18_smp_dispatch_submit_rx
    cbnz    x0, fail
    ldp     x29, x30, [sp], #16
    ret

expect_tx:
    stp     x29, x30, [sp, #-16]!
    bl      deadline
    mov     x23, x15
1:  ldr     x0, =k18_smp_dispatch_state
    mov     x1, x19
    mov     x2, #QUEUE_GENERATION
    bl      k18_smp_dispatch_take_tx
    cbz     x0, 2f
    cmp     x0, #K18_DISPATCH_EMPTY
    b.ne    fail
#ifdef K18_SMP_SCHED_MODEL_EVENTS
    // The CPU0 event model delays another probe until a worker publishes
    // an egress notification. The counter makes coalescing observable.
    ldr     x9, =model_tx_events
3:  mrs     x16, cntvct_el0
    cmp     x16, x23
    b.hs    fail
    ldar    w10, [x9]
    cmp     w10, w25
    b.eq    3b
    mov     w25, w10
    b       1b
#else
    mrs     x16, cntvct_el0
    cmp     x16, x23
    b.lo    1b
    b       fail
#endif
2:  cmp     x2, #64
    b.ne    fail
    mov     x22, x3
    cmp     x4, #CLIENT_GENERATION
    b.ne    fail
    cbnz    x5, fail
    ldrb    w9, [x1]
    cmp     w9, w21
    b.ne    fail
    ldp     x29, x30, [sp], #16
    ret

release:
    stp     x29, x30, [sp, #-16]!
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, x19
    mov     x2, #QUEUE_GENERATION
    mov     x3, x22
    mov     x4, #CLIENT_GENERATION
    mov     x5, #K18_DISPATCH_RELEASE_SENT
    mov     x7, #0
    bl      k18_smp_dispatch_release_tx
    cbnz    x0, fail
    ldp     x29, x30, [sp], #16
    ret

// Deterministic network primitive. Echo one byte from the borrowed copy to
// the independent output frame, and count CPU1 service calls exactly once.
.global k18_net_client_context
k18_net_client_context:
    cbnz    x0, fail
    cmp     x1, #CLIENT_GENERATION
    b.ne    fail
    // The two independent scheduler phases each model their own client row.
    mrs     x5, mpidr_el1
    and     x5, x5, #1
    ldr     x1, =cpu0_contexts
    cbz     x5, 1f
    ldr     x1, =cpu1_contexts
1:  mov     x6, #QUEUE_GENERATION
    mov     x0, #0
    ret

.global k18_net_client_context_acquire
k18_net_client_context_acquire:
    b       k18_net_client_context
.global k18_net_client_context_release
k18_net_client_context_release:
    mov     x0, #0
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
    b.ne    fail
    mrs     x9, mpidr_el1
    tbz     x9, #0, 1f
    ldr     x9, =secondary_services
    ldr     w10, [x9]
    add     w10, w10, #1
    stlr    w10, [x9]
1:  ldrb    w9, [x1]
    strb    w9, [x4]
    mov     x0, #K18_NET_WORKER_OK
    mov     x1, #64
    mov     x2, xzr
    ret
.global k18_net_service_worker_close
k18_net_service_worker_close:
    mov     x0, #K18_NET_WORKER_BUSY
    mov     x1, xzr
    ret

fail:
    ldr     x0, =fail_message
    add     w9, w24, #'0'
    strb    w9, [x0, #(fail_stage - fail_message)]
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
pass_message: .asciz "SMP_WORKER_SCHED_MODEL_PASS\n"
.balign 8
exit_success: .xword 0x20026, 0
exit_failure: .xword 0x20026, 1

.data
fail_message: .ascii "SMP_WORKER_SCHED_FAIL_"
fail_stage: .asciz "0\n"

.bss
.balign 64
cpu0_sched: .zero K18_SMP_WORKER_SCHED_BYTES
cpu1_sched: .zero K18_SMP_WORKER_SCHED_BYTES
.balign 16
cpu0_contexts: .zero (K18_NET_WORKER_STATE_BYTES*K18_DISPATCH_MAX_CLIENTS)
cpu1_contexts: .zero (K18_NET_WORKER_STATE_BYTES*K18_DISPATCH_MAX_CLIENTS)
rx_frame: .zero 64
secondary_started: .zero 4
.global secondary_services
secondary_services: .zero 4
#ifdef K18_SMP_SCHED_MODEL_EVENTS
.global model_event
.global model_pause
.global model_tx_events
.global model_wait_state
model_event: .zero 4
model_pause: .zero 4
model_tx_events: .zero 4
model_wait_state: .zero 4
#endif
.balign 16
cpu0_stack: .zero 4096
cpu0_stack_top:
cpu1_stack: .zero 4096
cpu1_stack_top:
