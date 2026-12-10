// SPDX-License-Identifier: Apache-2.0
// Exact-generation worker pause request/acknowledgement model.
#include "smp_worker_sched_abi.inc"
#include "net_smp_product_abi.inc"
#include "net_smp_egress_abi.inc"

.equ PSCI_CPU_ON64, 0xc4000003
.equ PAUSE_QGEN, 0x123
.equ CLIENT_GEN, 0x456

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    ldr     x9, =cpu0_stack_top
    mov     sp, x9
    bl      init_smp_state
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #PAUSE_QGEN
    bl      k18_smp_dispatch_init
    cbnz    x0, fail_init
    ldr     x9, =k18_net_smp_product_state
    ldr     x10, =K18_NET_SMP_PRODUCT_MAGIC
    str     x10, [x9, #K18_NET_SMP_PRODUCT_MAGIC_OFF]
    mov     w10, #K18_NET_SMP_PRODUCT_VERSION
    str     w10, [x9, #K18_NET_SMP_PRODUCT_VERSION_OFF]
    mov     x10, #PAUSE_QGEN
    str     x10, [x9, #K18_NET_SMP_PRODUCT_QGEN_OFF]

    ldr     x20, =k18_smp_worker_sched_states
    add     x20, x20, #K18_SMP_WORKER_SCHED_BYTES // CPU slot 1
    mov     x0, x20
    mov     x1, #0
    mov     x2, #PAUSE_QGEN
    ldr     x3, =client_contexts
    ldr     x4, =k18_smp_dispatch_state
    bl      k18_smp_worker_sched_init
    cmp     x0, #K18_SMP_WORKER_DONE
    b.ne    fail_init

    ldr     x0, =PSCI_CPU_ON64
    mov     x1, #1
    adr     x2, secondary_entry
    mov     x3, x20
    hvc     #0
    cbnz    x0, fail_cpu_on
    ldr     x9, =secondary_started
    mov     w10, #1
    bl      wait_word
    mov     x0, x20
    bl      k18_smp_worker_sched_enable
    cmp     x0, #K18_SMP_WORKER_DONE
    b.ne    fail_enable
    bl      notify_worker
    bl      wait_idle

    // Wrong generations and either open admission gate cannot create or
    // certify a pause request.
    add     x9, x20, #K18_SMP_WORKER_SCHED_RUNTIME
    mov     x0, #1
    mov     x1, #(PAUSE_QGEN+1)
    bl      k18_smp_worker_sched_pause_request
    cmp     x0, #K18_SMP_WORKER_PAUSE_STALE
    b.ne    fail_token
    // Neither open gate may authorize an ACK request.
    mov     x0, #1
    mov     x1, #PAUSE_QGEN
    bl      k18_smp_worker_sched_pause_request
    cmp     x0, #K18_SMP_WORKER_PAUSE_STATE
    b.ne    fail_gate
    mov     x0, #1
    mov     x1, #PAUSE_QGEN
    bl      k18_smp_worker_sched_pause_poll
    cmp     x0, #K18_SMP_WORKER_PAUSE_STATE
    b.ne    fail_gate
    ldr     x9, =k18_net_smp_product_state
    mov     w10, #1
    add     x9, x9, #K18_NET_SMP_PRODUCT_CLOSED_OFF
    stlr    w10, [x9]
    mov     x0, #1
    mov     x1, #PAUSE_QGEN
    bl      k18_smp_worker_sched_pause_request
    cmp     x0, #K18_SMP_WORKER_PAUSE_STATE
    b.ne    fail_gate
    ldr     x9, =k18_smp_dispatch_state
    mov     w10, #1
    add     x9, x9, #K18_DISPATCH_INGRESS_CLOSED_OFF
    stlr    w10, [x9]
    mov     x0, #1
    mov     x1, #PAUSE_QGEN
    bl      k18_smp_worker_sched_pause_request
    cbnz    x0, fail_request
    // A worker independently refuses ACK if either gate reopens after the
    // request. Notification is test-controlled so this transition is exact.
    ldr     x9, =k18_net_smp_product_state
    mov     x10, #(PAUSE_QGEN+1)
    str     x10, [x9, #K18_NET_SMP_PRODUCT_QGEN_OFF]
    bl      trigger_turn
    bl      wait_no_ack
    mov     x0, #1
    mov     x1, #PAUSE_QGEN
    bl      k18_smp_worker_sched_pause_poll
    cmp     x0, #K18_SMP_WORKER_PAUSE_STALE
    b.ne    fail_token
    ldr     x9, =k18_net_smp_product_state
    mov     x10, #PAUSE_QGEN
    str     x10, [x9, #K18_NET_SMP_PRODUCT_QGEN_OFF]
    ldr     x9, =k18_smp_dispatch_state
    add     x9, x9, #K18_DISPATCH_INGRESS_CLOSED_OFF
    stlr    wzr, [x9]
    bl      trigger_turn
    bl      wait_no_ack
    mov     x0, #1
    mov     x1, #PAUSE_QGEN
    bl      k18_smp_worker_sched_pause_poll
    cmp     x0, #K18_SMP_WORKER_PAUSE_STATE
    b.ne    fail_gate
    ldr     x9, =k18_smp_dispatch_state
    add     x9, x9, #K18_DISPATCH_INGRESS_CLOSED_OFF
    mov     w10, #1
    stlr    w10, [x9]
    ldr     x9, =k18_net_smp_product_state
    add     x9, x9, #K18_NET_SMP_PRODUCT_CLOSED_OFF
    stlr    wzr, [x9]
    bl      trigger_turn
    bl      wait_no_ack
    mov     x0, #1
    mov     x1, #PAUSE_QGEN
    bl      k18_smp_worker_sched_pause_poll
    cmp     x0, #K18_SMP_WORKER_PAUSE_STATE
    b.ne    fail_gate
    ldr     x9, =k18_net_smp_product_state
    add     x9, x9, #K18_NET_SMP_PRODUCT_CLOSED_OFF
    mov     w10, #1
    stlr    w10, [x9]
    add     x9, x20, #K18_SMP_WORKER_SCHED_RUNTIME
    mov     w10, #K18_SMP_WORKER_FLAG_CLIENT_LEASE
    str     w10, [x9, #K18_SMP_WORKER_ST_FLAGS]
    bl      trigger_turn
    bl      wait_no_ack
    mov     x0, #1
    mov     x1, #PAUSE_QGEN
    bl      k18_smp_worker_sched_pause_poll
    cmp     x0, #K18_SMP_WORKER_PAUSE_BUSY
    b.ne    fail_false_ack
    add     x9, x20, #K18_SMP_WORKER_SCHED_RUNTIME
    str     wzr, [x9, #K18_SMP_WORKER_ST_FLAGS]
    mov     w10, #1
    str     w10, [x9, #K18_SMP_WORKER_ST_TERMINAL_MAP]
    bl      trigger_turn
    bl      wait_no_ack
    mov     x0, #1
    mov     x1, #PAUSE_QGEN
    bl      k18_smp_worker_sched_pause_poll
    cmp     x0, #K18_SMP_WORKER_PAUSE_BUSY
    b.ne    fail_false_ack
    add     x9, x20, #K18_SMP_WORKER_SCHED_RUNTIME
    str     wzr, [x9, #K18_SMP_WORKER_ST_TERMINAL_MAP]
    bl      notify_worker
    bl      wait_ack
    mov     x0, #1
    mov     x1, #(PAUSE_QGEN+1)
    bl      k18_smp_worker_sched_pause_poll
    cmp     x0, #K18_SMP_WORKER_PAUSE_STALE
    b.ne    fail_token
    bl      wait_ack
    mov     x0, #1
    mov     x1, #PAUSE_QGEN
    bl      k18_smp_worker_sched_pause_poll
    cbnz    x0, fail_false_ack

    // The poll rechecks runtime ownership; an ACK alone is not authority.
    add     x9, x20, #K18_SMP_WORKER_SCHED_RUNTIME
    mov     w10, #K18_SMP_WORKER_FLAG_TX_LEASE
    str     w10, [x9, #K18_SMP_WORKER_ST_FLAGS]
    mov     x0, #1
    mov     x1, #PAUSE_QGEN
    bl      k18_smp_worker_sched_pause_poll
    cmp     x0, #K18_SMP_WORKER_PAUSE_STATE
    b.ne    fail_false_ack
    add     x9, x20, #K18_SMP_WORKER_SCHED_RUNTIME
    str     wzr, [x9, #K18_SMP_WORKER_ST_FLAGS]

    // An ACKed secondary cannot run another turn until exact-token cancel.
    ldr     x9, =secondary_services
    ldar    w21, [x9]
    bl      short_delay
    ldr     x9, =secondary_services
    ldar    w10, [x9]
    cmp     w21, w10
    b.ne    fail_not_parked
    mov     x0, #1
    mov     x1, #PAUSE_QGEN
    bl      k18_smp_worker_sched_pause_cancel
    cbnz    x0, fail_cancel
    mov     x0, #1
    mov     x1, #PAUSE_QGEN
    bl      k18_smp_worker_sched_pause_poll
    cmp     x0, #K18_SMP_WORKER_PAUSE_STALE
    b.ne    fail_token

    // Cancel wakes the same owner; it can consume an ingress frame again.
    ldr     x9, =k18_net_smp_product_state
    add     x9, x9, #K18_NET_SMP_PRODUCT_CLOSED_OFF
    stlr    wzr, [x9]
    ldr     x9, =k18_smp_dispatch_state
    add     x9, x9, #K18_DISPATCH_INGRESS_CLOSED_OFF
    stlr    wzr, [x9]
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #PAUSE_QGEN
    mov     x3, #CLIENT_GEN
    ldr     x4, =rx_frame
    mov     x5, #64
    mov     x6, #0
    ldr     x9, =secondary_services
    ldar    w21, [x9]
    bl      k18_smp_dispatch_submit_rx
    cbnz    x0, fail_resume
    bl      wait_service_advance
    bl      wait_idle

    // A parked worker can only rebind to the exact successor epoch. This
    // model advances the dispatcher header directly to isolate worker resume.
    ldr     x9, =k18_net_smp_product_state
    mov     w10, #1
    str     w10, [x9, #K18_NET_SMP_PRODUCT_CLOSED_OFF]
    ldr     x9, =k18_smp_dispatch_state
    str     w10, [x9, #K18_DISPATCH_INGRESS_CLOSED_OFF]
    mov     x0, #1
    mov     x1, #PAUSE_QGEN
    bl      k18_smp_worker_sched_pause_request
    cbnz    x0, fail_request
    bl      notify_worker
    bl      wait_ack
    mov     x0, #1
    mov     x1, #PAUSE_QGEN
    mov     x2, #(PAUSE_QGEN+1)
    bl      k18_smp_worker_sched_resume
    cmp     x0, #K18_SMP_WORKER_PAUSE_STALE
    b.ne    fail_resume
    ldr     x9, =k18_smp_dispatch_state
    mov     x10, #(PAUSE_QGEN+1)
    str     x10, [x9, #K18_DISPATCH_GENERATION_OFF]
    ldr     x9, =k18_net_smp_product_state
    str     x10, [x9, #K18_NET_SMP_PRODUCT_QGEN_OFF]
    str     x10, [x20, #K18_SMP_WORKER_SCHED_PAUSE_ACK]
    mov     x0, #1
    mov     x1, #PAUSE_QGEN
    mov     x2, #(PAUSE_QGEN+1)
    bl      k18_smp_worker_sched_resume
    cmp     x0, #K18_SMP_WORKER_PAUSE_STALE
    b.ne    fail_resume
    mov     x10, #PAUSE_QGEN
    str     x10, [x20, #K18_SMP_WORKER_SCHED_PAUSE_ACK]
    mov     x0, #1
    mov     x1, #PAUSE_QGEN
    mov     x2, #(PAUSE_QGEN+1)
    bl      k18_smp_worker_sched_resume
    cbnz    x0, fail_resume
    ldr     x9, [x20, #K18_SMP_WORKER_SCHED_RUNTIME + K18_SMP_WORKER_ST_QUEUE_GEN]
    cmp     x9, #(PAUSE_QGEN+1)
    b.ne    fail_resume
    ldr     x9, [x20, #K18_SMP_WORKER_SCHED_PAUSE_REQUEST]
    cbnz    x9, fail_resume
    ldr     x0, =pass_message
    bl      semihost_write0
    ldr     x1, =exit_success
    b       exit

init_smp_state:
    ldr     x9, =k18_smp_state
    ldr     x10, =K18_SMP_MAGIC
    str     x10, [x9, #K18_SMP_MAGIC_OFFSET]
    mov     w10, #K18_SMP_VERSION
    str     w10, [x9, #K18_SMP_VERSION_OFFSET]
    mov     w10, #2
    str     w10, [x9, #K18_SMP_CPU_COUNT_OFFSET]
    str     wzr, [x9, #K18_SMP_BOOT_SLOT_OFFSET]
    mrs     x10, MPIDR_EL1
    ldr     x11, =K18_MPIDR_AFFINITY_MASK
    and     x10, x10, x11
    str     x10, [x9, #K18_SMP_CPUS_OFFSET + K18_SMP_CPU_MPIDR]
    add     x11, x9, #K18_SMP_CPUS_OFFSET + K18_SMP_CPU_BYTES
    mov     x10, #1
    str     x10, [x11, #K18_SMP_CPU_MPIDR]
    mov     w10, #K18_SMP_CPU_ONLINE
    str     w10, [x11, #K18_SMP_CPU_STATE]
    ldr     w10, =K18_SMP_WORKER_ASSIGN_TAG_VALUE
    orr     w10, w10, #1             // worker 0
    str     w10, [x11, #K18_SMP_CPU_WORKER_ASSIGN]
    ldr     x10, =K18_SMP_BINDING_TAG
    msr     TPIDR_EL1, x10
    ret

secondary_entry:
    msr     daifset, #15
    ldr     x9, =cpu1_stack_top
    mov     sp, x9
    ldr     x9, =secondary_started
    mov     w10, #1
    stlr    w10, [x9]
    ldr     x1, =read_tick
    bl      k18_smp_worker_sched_secondary
    b       fail_secondary_return

notify_worker:
#ifdef K18_SMP_SCHED_MODEL_EVENTS
    ldr     x9, =model_event
    mov     w10, #1
    stlr    w10, [x9]
#else
    sev
#endif
    ret

trigger_turn:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldr     x9, =trigger_count
    ldr     w10, [x9]
    add     w10, w10, #1
    str     w10, [x9]
    ldr     x9, =cpu1_sched
    mov     w10, #0xff
    str     w10, [x9, #K18_SMP_WORKER_SCHED_LAST]
    bl      notify_worker
    ldr     x9, =cpu1_sched
    add     x9, x9, #K18_SMP_WORKER_SCHED_LAST
    bl      deadline
    mov     x22, x15
1:  ldar    w11, [x9]
    cmp     w11, #K18_SMP_WORKER_IDLE
    b.eq    2f
    mrs     x12, cntvct_el0
    cmp     x12, x22
    b.lo    1b
    ldr     x9, =cpu1_sched
    ldr     w10, [x9, #K18_SMP_WORKER_SCHED_LAST]
    cmp     w10, #0xff
    b.eq    fail_trigger_6
    cmp     w10, #K18_SMP_WORKER_IDLE
    b.eq    fail_trigger_6_idle
    cmp     w10, #K18_SMP_WORKER_WORK
    b.eq    fail_trigger_6_work
    cmp     w10, #K18_SMP_WORKER_DONE
    b.eq    fail_trigger_6_done
    cmp     w10, #K18_SMP_WORKER_FATAL
    b.eq    fail_trigger_6_fatal
    cmp     w10, #K18_SMP_WORKER_SCHED_DISABLED
    b.eq    fail_trigger_6_disabled
    ldr     x9, =trigger_count
    ldr     w10, [x9]
    cmp     w10, #1
    b.eq    fail_trigger_1
    cmp     w10, #2
    b.eq    fail_trigger_2
    cmp     w10, #3
    b.eq    fail_trigger_3
    cmp     w10, #4
    b.eq    fail_trigger_4
    cmp     w10, #5
    b.eq    fail_trigger_5
    b       fail_trigger_6
2:
    ldp     x29, x30, [sp], #16
    ret

read_tick:
    mrs     x0, cntvct_el0
    ret

.global k18_net_client_context_acquire
k18_net_client_context_acquire:
    cbnz    x0, fail_service
    cmp     x1, #CLIENT_GEN
    b.ne    fail_service
    ldr     x1, =client_contexts
    mov     x2, #0
    mov     x5, #0
    mov     x6, #PAUSE_QGEN
    mov     x0, #0
    ret

.global k18_net_client_context_release
k18_net_client_context_release:
    mov     x0, #0
    ret

// This model isolates the scheduler and advances the dispatcher manually.
.global k18_net_client_validate_aborted_epoch
k18_net_client_validate_aborted_epoch:
    mov     x0, #K18_DISPATCH_STATE
    ret

.global k18_net_https_worker_step
k18_net_https_worker_step:
    ldr     x9, =secondary_services
    ldar    w10, [x9]
    add     w10, w10, #1
    stlr    w10, [x9]
    mov     x0, #0 // HTTPS_WORKER_OK
    mov     x1, #0 // no response frame
    mov     x2, #0 // no after-wire terminal action
    ret

.global k18_net_service_worker_close
k18_net_service_worker_close:
    mov     x0, #K18_NET_WORKER_BUSY
    mov     x1, #0
    ret

wait_idle:
    add     x9, x20, #K18_SMP_WORKER_SCHED_LAST
    mov     w10, #K18_SMP_WORKER_IDLE
    b       wait_word

wait_ack:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x22, x23, [sp, #16]
    bl      deadline
    mov     x22, x15
    add     x9, x20, #K18_SMP_WORKER_SCHED_PAUSE_ACK
1:  ldar    x11, [x9]
    cmp     x11, #PAUSE_QGEN
    b.eq    2f
    mrs     x12, cntvct_el0
    cmp     x12, x22
    b.lo    1b
    b       fail_ack_timeout
2:  ldp     x22, x23, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

wait_no_ack:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x22, x23, [sp, #16]
    bl      deadline
    mov     x22, x15
    add     x9, x20, #K18_SMP_WORKER_SCHED_PAUSE_ACK
1:  ldar    x11, [x9]
    cbnz    x11, fail_false_ack
    mrs     x12, cntvct_el0
    cmp     x12, x22
    b.lo    1b
    ldp     x22, x23, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

wait_word:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x22, x23, [sp, #16]
    bl      deadline
    mov     x22, x15
1:  ldar    w11, [x9]
    cmp     w11, w10
    b.eq    2f
    mrs     x12, cntvct_el0
    cmp     x12, x22
    b.lo    1b
    b       fail_timeout
2:  ldp     x22, x23, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

wait_service_advance:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x22, x23, [sp, #16]
    bl      deadline
    mov     x22, x15
    ldr     x9, =secondary_services
1:  ldar    w11, [x9]
    cmp     w11, w21
    b.hi    2f
    mrs     x12, cntvct_el0
    cmp     x12, x22
    b.lo    1b
    b       fail_resume
2:  ldp     x22, x23, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

deadline:
    mrs     x15, cntfrq_el0
    mrs     x16, cntvct_el0
    add     x15, x15, x16
    ret

short_delay:
    mrs     x15, cntfrq_el0
    lsr     x15, x15, #8
    mrs     x16, cntvct_el0
    add     x15, x15, x16
1:  mrs     x16, cntvct_el0
    cmp     x16, x15
    b.lo    1b
    ret

.macro FAIL label, message
\label:
    ldr     x0, =\message
    bl      semihost_write0
    ldr     x1, =exit_failure
    b       exit
.endm
FAIL fail_init, msg_init
FAIL fail_cpu_on, msg_cpu_on
FAIL fail_enable, msg_enable
FAIL fail_token, msg_token
FAIL fail_gate, msg_gate
FAIL fail_request, msg_request
FAIL fail_false_ack, msg_false_ack
FAIL fail_not_parked, msg_not_parked
FAIL fail_cancel, msg_cancel
FAIL fail_resume, msg_resume
FAIL fail_service, msg_service
FAIL fail_ack_timeout, msg_ack_timeout
FAIL fail_timeout, msg_timeout
FAIL fail_trigger_1, msg_trigger_1
FAIL fail_trigger_2, msg_trigger_2
FAIL fail_trigger_3, msg_trigger_3
FAIL fail_trigger_4, msg_trigger_4
FAIL fail_trigger_5, msg_trigger_5
FAIL fail_trigger_6, msg_trigger_6
FAIL fail_trigger_6_idle, msg_trigger_6_idle
FAIL fail_trigger_6_work, msg_trigger_6_work
FAIL fail_trigger_6_done, msg_trigger_6_done
FAIL fail_trigger_6_fatal, msg_trigger_6_fatal
FAIL fail_trigger_6_disabled, msg_trigger_6_disabled
FAIL fail_secondary_return, msg_secondary_return

semihost_write0:
    mov     x1, x0
    mov     x0, #4
    hlt     #0xf000
    ret
exit:
    mov     x0, #0x20
    hlt     #0xf000
1:  wfe
    b       1b

.section .rodata,"a"
pass_message: .asciz "SMP_WORKER_PAUSE_MODEL_PASS\n"
msg_init: .asciz "pause model init failed\n"
msg_cpu_on: .asciz "pause model CPU_ON failed\n"
msg_enable: .asciz "pause model enable failed\n"
msg_token: .asciz "stale pause token accepted\n"
msg_gate: .asciz "pause accepted before both ingress gates closed\n"
msg_request: .asciz "pause request failed\n"
msg_false_ack: .asciz "worker falsely acknowledged pause\n"
msg_not_parked: .asciz "worker ran after pause ACK\n"
msg_cancel: .asciz "pause cancel failed\n"
msg_resume: .asciz "worker did not resume\n"
msg_service: .asciz "worker service context mismatch\n"
msg_ack_timeout: .asciz "worker pause ACK timed out\n"
msg_timeout: .asciz "pause model wait timed out\n"
msg_trigger_1: .asciz "worker failed turn 1\n"
msg_trigger_2: .asciz "worker failed turn 2\n"
msg_trigger_3: .asciz "worker failed turn 3\n"
msg_trigger_4: .asciz "worker failed turn 4\n"
msg_trigger_5: .asciz "worker failed turn 5\n"
msg_trigger_6: .asciz "worker failed turn 6\n"
msg_trigger_6_idle: .asciz "worker LAST was IDLE but turn wait timed out\n"
msg_trigger_6_work: .asciz "worker LAST remained WORK\n"
msg_trigger_6_done: .asciz "worker LAST remained DONE\n"
msg_trigger_6_fatal: .asciz "worker LAST was FATAL\n"
msg_trigger_6_disabled: .asciz "worker LAST remained DISABLED\n"
msg_secondary_return: .asciz "secondary unexpectedly returned\n"
.balign 8
exit_success: .xword 0x20026, 0
exit_failure: .xword 0x20026, 1

.bss
.balign 64
.global k18_smp_state
k18_smp_state: .zero K18_SMP_STATE_BYTES
.global client_contexts
client_contexts: .zero (K18_NET_WORKER_STATE_BYTES*K18_DISPATCH_MAX_CLIENTS)
.global secondary_started
secondary_started: .zero 4
.global secondary_services
secondary_services: .zero 4
.global trigger_count
trigger_count: .zero 4
.global cpu1_sched
.set cpu1_sched, k18_smp_worker_sched_states+K18_SMP_WORKER_SCHED_BYTES
.global k18_net_smp_egress_pending
k18_net_smp_egress_pending: .zero (K18_NET_SMP_EGRESS_PENDING_BYTES*K18_DISPATCH_MAX_WORKERS)
.global rx_frame
rx_frame: .zero 64
.balign 64
.global k18_net_smp_product_state
k18_net_smp_product_state: .zero K18_NET_SMP_PRODUCT_STATE_BYTES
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
