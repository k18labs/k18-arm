// SPDX-License-Identifier: Apache-2.0
#include "smp_queue_abi.inc"

.equ MESSAGE_COUNT, 256
.equ PSCI_CPU_ON64, 0xc4000003

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    mrs     x10, daif
    and     x10, x10, #0x3c0
    cmp     x10, #0x3c0
    b.ne    fail_interrupt_mask
    ldr     x9, =boot_stack_top
    mov     sp, x9

    ldr     x0, =queue
    mov     x1, #0x123
    bl      k18_smp_queue_init
    cbnz    x0, fail_init

    // Start logical CPU 1 using QEMU virt's PSCI HVC conduit. It consumes the
    // SPSC queue while this boot CPU produces; all waiting is bounded.
    movz    x0, #(PSCI_CPU_ON64 & 0xffff)
    movk    x0, #((PSCI_CPU_ON64 >> 16) & 0xffff), lsl #16
    mov     x1, #1
    adr     x2, secondary_entry
    mov     x3, #0x5a5a
    hvc     #0
    cbnz    x0, fail_cpu_on
    movz    x19, #0x9680
    movk    x19, #0x98, lsl #16       // 10,000,000 bounded polls.
.Lwait_online:
    adrp    x9, worker_online
    add     x9, x9, :lo12:worker_online
    ldar    w10, [x9]
    cbnz    w10, .Lproduce_begin
    wfe
    subs    x19, x19, #1
    b.ne    .Lwait_online
    b       fail_start_timeout

.Lproduce_begin:
    mov     x19, #1
.Lproduce:
    ldr     x9, =message
    mov     x10, #0x123
    str     x10, [x9, #K18_SMPQ_MSG_QUEUE_GEN]
    str     x19, [x9, #K18_SMPQ_MSG_CLIENT_GEN]
    mov     w10, #1
    str     w10, [x9, #K18_SMPQ_MSG_TYPE]
    mov     w10, #8
    str     w10, [x9, #K18_SMPQ_MSG_LENGTH]
    str     x19, [x9, #K18_SMPQ_MSG_PAYLOAD]
    movz    x20, #0x4240
    movk    x20, #0xf, lsl #16        // 1,000,000 bounded retries.
.Lpush_retry:
    ldr     x0, =queue
    mov     x1, #0x123
    ldr     x2, =message
    bl      k18_smp_queue_push
    cbz     x0, .Lpush_done
    cmp     x0, #K18_SMPQ_FULL
    b.ne    fail_queue
    wfe
    subs    x20, x20, #1
    b.ne    .Lpush_retry
    b       fail_push_timeout
.Lpush_done:
    sev
    add     x19, x19, #1
    cmp     x19, #(MESSAGE_COUNT + 1)
    b.lo    .Lproduce
    ldr     x9, =producer_done
    mov     w10, #1
    stlr    w10, [x9]
    sev

    movz    x19, #0x9680
    movk    x19, #0x98, lsl #16       // 10,000,000 bounded polls.
.Lwait_complete:
    ldr     x9, =worker_result
    ldar    w10, [x9]
    cmp     w10, #1
    b.eq    .Lverify_indices
    cmp     w10, #2
    b.eq    fail_order
    wfe
    subs    x19, x19, #1
    b.ne    .Lwait_complete
    b       fail_complete_timeout
.Lverify_indices:
    ldr     x9, =queue
    add     x10, x9, #K18_SMPQ_PRODUCER_OFF
    ldar    w11, [x10]
    add     x10, x9, #K18_SMPQ_CONSUMER_OFF
    ldar    w12, [x10]
    cmp     w11, #MESSAGE_COUNT
    b.ne    fail_order
    cmp     w12, #MESSAGE_COUNT
    b.ne    fail_order
    ldr     x9, =queue_pre_canary
    ldr     x10, =0x5a17c0de51a7c0de
    ldr     x11, [x9]
    cmp     x10, x11
    b.ne    fail_canary
    ldr     x9, =queue_post_canary
    ldr     x11, [x9]
    cmp     x10, x11
    b.ne    fail_canary
    ldr     x9, =worker_irq_masked
    ldr     w10, [x9]
    cmp     w10, #1
    b.ne    fail_interrupt_mask
    ldr     x0, =pass_message
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_success
    hlt     #0xf000
    wfe
    b       .-4

.balign 16
secondary_entry:
    msr     daifset, #15
    mrs     x10, daif
    and     x10, x10, #0x3c0
    cmp     x10, #0x3c0
    b.ne    fail_interrupt_mask
    movz    x9, #0x5a5a
    cmp     x0, x9
    b.ne    fail_worker_context
    ldr     x9, =worker_stack_top
    mov     sp, x9
    ldr     x9, =worker_irq_masked
    mov     w10, #1
    str     w10, [x9]
    ldr     x9, =worker_online
    stlr    w10, [x9]
    sev
    mov     x19, xzr               // number consumed
.Lworker_pop:
    ldr     x0, =queue
    mov     x1, #0x123
    ldr     x2, =output
    bl      k18_smp_queue_pop
    cbz     x0, .Lworker_got
    cmp     x0, #K18_SMPQ_EMPTY
    b.ne    fail_worker_queue
    ldr     x9, =producer_done
    ldar    w10, [x9]
    cbnz    w10, .Lworker_drain_after_done
    wfe
    b       .Lworker_pop
.Lworker_drain_after_done:
    // The acquire of producer_done observes all earlier producer stores, but
    // the preceding empty probe can still have read the old queue index. Probe
    // again after the acquire before declaring a lost message.
    mov     x21, #1024
.Lworker_recheck:
    ldr     x0, =queue
    mov     x1, #0x123
    ldr     x2, =output
    bl      k18_smp_queue_pop
    cbz     x0, .Lworker_got
    cmp     x0, #K18_SMPQ_EMPTY
    b.ne    fail_worker_queue
    subs    x21, x21, #1
    b.ne    .Lworker_recheck
    b       fail_worker_early_done
.Lworker_got:
    add     x20, x19, #1
    ldr     x9, =output
    ldr     x10, [x9, #K18_SMPQ_MSG_CLIENT_GEN]
    cmp     x10, x20
    b.ne    fail_worker_order
    ldr     x10, [x9, #K18_SMPQ_MSG_PAYLOAD]
    cmp     x10, x20
    b.ne    fail_worker_order
    add     x19, x19, #1
    sev
    cmp     x19, #MESSAGE_COUNT
    b.lo    .Lworker_pop
    ldr     x9, =worker_result
    mov     w10, #1
    stlr    w10, [x9]
    sev
.Lworker_park:
    wfe
    b       .Lworker_park

.macro FAIL label, text
\label:
    ldr     x0, =\text
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_failure
    hlt     #0xf000
    wfe
    b       .-4
.endm
FAIL fail_init, msg_init
FAIL fail_cpu_on, msg_cpu_on
FAIL fail_start_timeout, msg_start_timeout
FAIL fail_push_timeout, msg_push_timeout
FAIL fail_complete_timeout, msg_complete_timeout
FAIL fail_queue, msg_queue
FAIL fail_order, msg_order
FAIL fail_worker_context, msg_worker_context
FAIL fail_worker_queue, msg_worker_queue
FAIL fail_worker_early_done, msg_worker_early_done
FAIL fail_worker_order, msg_worker_order
FAIL fail_interrupt_mask, msg_interrupt_mask
FAIL fail_canary, msg_canary

semihost_write0:
    mov     x1, x0
    mov     x0, #4
    hlt     #0xf000
    ret

.section .rodata
pass_message: .asciz "SMP_QUEUE_SMP_MODEL_PASS\n"
msg_init: .asciz "SMP_QUEUE_SMP_FAIL_INIT\n"
msg_cpu_on: .asciz "SMP_QUEUE_SMP_FAIL_CPU_ON\n"
msg_start_timeout: .asciz "SMP_QUEUE_SMP_FAIL_START_TIMEOUT\n"
msg_push_timeout: .asciz "SMP_QUEUE_SMP_FAIL_PUSH_TIMEOUT\n"
msg_complete_timeout: .asciz "SMP_QUEUE_SMP_FAIL_COMPLETE_TIMEOUT\n"
msg_queue: .asciz "SMP_QUEUE_SMP_FAIL_QUEUE\n"
msg_order: .asciz "SMP_QUEUE_SMP_FAIL_ORDER\n"
msg_worker_context: .asciz "SMP_QUEUE_SMP_FAIL_CONTEXT\n"
msg_worker_queue: .asciz "SMP_QUEUE_SMP_FAIL_WORKER_QUEUE\n"
msg_worker_early_done: .asciz "SMP_QUEUE_SMP_FAIL_EARLY_DONE\n"
msg_worker_order: .asciz "SMP_QUEUE_SMP_FAIL_WORKER_ORDER\n"
msg_interrupt_mask: .asciz "SMP_QUEUE_SMP_FAIL_INTERRUPT_MASK\n"
msg_canary: .asciz "SMP_QUEUE_SMP_FAIL_CANARY\n"
.balign 8
exit_success: .xword 0x20026,0
exit_failure: .xword 0x20026,1

.section .data
.balign 64
.space 56
queue_pre_canary: .xword 0x5a17c0de51a7c0de
queue: .zero K18_SMPQ_BYTES
queue_post_canary: .xword 0x5a17c0de51a7c0de
.balign 8
message: .zero K18_SMPQ_MSG_BYTES
output: .zero K18_SMPQ_MSG_BYTES
worker_online: .word 0
producer_done: .word 0
worker_result: .word 0
worker_irq_masked: .word 0
.bss
.balign 16
boot_stack: .space 16384
boot_stack_top:
worker_stack: .space 16384
worker_stack_top:
