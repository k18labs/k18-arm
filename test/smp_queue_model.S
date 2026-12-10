// SPDX-License-Identifier: Apache-2.0
#include "smp_queue_abi.inc"

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    ldr     x9, =stack_top
    mov     sp, x9

    ldr     x0, =queue
    mov     x1, xzr
    bl      k18_smp_queue_init
    cmp     x0, #K18_SMPQ_INVALID
    b.ne    fail_init_bad_generation
    ldr     x0, =queue_misaligned
    mov     x1, #1
    bl      k18_smp_queue_init
    cmp     x0, #K18_SMPQ_INVALID
    b.ne    fail_init_alignment

    ldr     x0, =queue
    mov     x1, #0x123
    bl      k18_smp_queue_init
    cbnz    x0, fail_init
    ldr     x9, =queue
    ldr     x10, [x9, #K18_SMPQ_MAGIC_OFF]
    ldr     x11, =K18_SMPQ_MAGIC
    cmp     x10, x11
    b.ne    fail_init_header
    ldr     x10, [x9, #K18_SMPQ_GENERATION_OFF]
    cmp     x10, #0x123
    b.ne    fail_init_header

    // Copy a bounded message; mutating the source after publication cannot
    // change the queue-owned record. The unused payload tail is zeroed.
    bl      prepare_message
    ldr     x0, =queue
    mov     x1, #0x123
    ldr     x2, =message
    bl      k18_smp_queue_push
    cbnz    x0, fail_copy_push
    ldr     x9, =message
    mov     w10, #0x7a
    strb    w10, [x9, #K18_SMPQ_MSG_PAYLOAD]
    ldr     x0, =output
    mov     w10, #0xa5
    mov     x11, #K18_SMPQ_MSG_BYTES
.Lfill_output:
    strb    w10, [x0], #1
    subs    x11, x11, #1
    b.ne    .Lfill_output
    ldr     x0, =queue
    mov     x1, #0x123
    ldr     x2, =output
    bl      k18_smp_queue_pop
    cbnz    x0, fail_copy_pop
    ldr     x9, =output
    ldr     x10, [x9, #K18_SMPQ_MSG_CLIENT_GEN]
    cmp     x10, #7
    b.ne    fail_copy_header
    ldr     w10, [x9, #K18_SMPQ_MSG_TYPE]
    cmp     w10, #1
    b.ne    fail_copy_header
    ldr     w10, [x9, #K18_SMPQ_MSG_LENGTH]
    cmp     w10, #5
    b.ne    fail_copy_header
    add     x9, x9, #K18_SMPQ_MSG_PAYLOAD
    ldr     x10, =hello_word
    ldr     w11, [x9]
    ldr     w12, [x10]
    cmp     w11, w12
    b.ne    fail_copy_payload
    ldrb    w11, [x9, #4]
    ldrb    w12, [x10, #4]
    cmp     w11, w12
    b.ne    fail_copy_payload
    ldrb    w11, [x9, #5]
    cbnz    w11, fail_copy_tail
    ldr     x0, =queue
    mov     x1, #0x123
    ldr     x2, =output
    bl      k18_smp_queue_pop
    cmp     x0, #K18_SMPQ_EMPTY
    b.ne    fail_empty

    // Fill all eight slots, reject the ninth without overwriting, then verify
    // FIFO order and every client generation.
    mov     x19, #1
.Lfill_queue:
    ldr     x9, =message
    mov     x10, #0x123
    str     x10, [x9, #K18_SMPQ_MSG_QUEUE_GEN]
    str     x19, [x9, #K18_SMPQ_MSG_CLIENT_GEN]
    mov     w10, #2
    str     w10, [x9, #K18_SMPQ_MSG_TYPE]
    mov     w10, #1
    str     w10, [x9, #K18_SMPQ_MSG_LENGTH]
    add     x10, x19, #0x30
    strb    w10, [x9, #K18_SMPQ_MSG_PAYLOAD]
    ldr     x0, =queue
    mov     x1, #0x123
    mov     x2, x9
    bl      k18_smp_queue_push
    cbnz    x0, fail_fill
    add     x19, x19, #1
    cmp     x19, #(K18_SMPQ_CAPACITY + 1)
    b.lo    .Lfill_queue
    ldr     x0, =queue
    mov     x1, #0x123
    ldr     x2, =message
    bl      k18_smp_queue_push
    cmp     x0, #K18_SMPQ_FULL
    b.ne    fail_full
    mov     x19, #1
.Ldrain_queue:
    ldr     x0, =queue
    mov     x1, #0x123
    ldr     x2, =output
    bl      k18_smp_queue_pop
    cbnz    x0, fail_drain
    ldr     x9, =output
    ldr     x10, [x9, #K18_SMPQ_MSG_CLIENT_GEN]
    cmp     x10, x19
    b.ne    fail_order
    ldrb    w10, [x9, #K18_SMPQ_MSG_PAYLOAD]
    add     x11, x19, #0x30
    cmp     w10, w11
    b.ne    fail_order
    add     x19, x19, #1
    cmp     x19, #(K18_SMPQ_CAPACITY + 1)
    b.lo    .Ldrain_queue
    ldr     x0, =queue
    mov     x1, #0x123
    ldr     x2, =output
    bl      k18_smp_queue_pop
    cmp     x0, #K18_SMPQ_EMPTY
    b.ne    fail_empty

    // Wrap indices through UINT32_MAX without confusing full and empty.
    ldr     x9, =queue
    mov     w10, #0xfffffffc
    str     w10, [x9, #K18_SMPQ_PRODUCER_OFF]
    str     w10, [x9, #K18_SMPQ_CONSUMER_OFF]
    mov     x19, #0
.Lwrap_fill:
    ldr     x9, =message
    mov     x10, #0x123
    str     x10, [x9, #K18_SMPQ_MSG_QUEUE_GEN]
    mov     x10, #1
    str     x10, [x9, #K18_SMPQ_MSG_CLIENT_GEN]
    mov     w10, #3
    str     w10, [x9, #K18_SMPQ_MSG_TYPE]
    mov     w10, wzr
    str     w10, [x9, #K18_SMPQ_MSG_LENGTH]
    ldr     x0, =queue
    mov     x1, #0x123
    mov     x2, x9
    bl      k18_smp_queue_push
    cbnz    x0, fail_wrap
    add     x19, x19, #1
    cmp     x19, #K18_SMPQ_CAPACITY
    b.lo    .Lwrap_fill
    ldr     x0, =queue
    mov     x1, #0x123
    ldr     x2, =message
    bl      k18_smp_queue_push
    cmp     x0, #K18_SMPQ_FULL
    b.ne    fail_wrap
    mov     x19, #0
.Lwrap_drain:
    ldr     x0, =queue
    mov     x1, #0x123
    ldr     x2, =output
    bl      k18_smp_queue_pop
    cbnz    x0, fail_wrap
    add     x19, x19, #1
    cmp     x19, #K18_SMPQ_CAPACITY
    b.lo    .Lwrap_drain
    ldr     x9, =queue
    ldr     w10, [x9, #K18_SMPQ_PRODUCER_OFF]
    ldr     w11, [x9, #K18_SMPQ_CONSUMER_OFF]
    cmp     w10, #4
    b.ne    fail_wrap
    cmp     w11, #4
    b.ne    fail_wrap

    // Caller and record generations are checked before publication.
    ldr     x0, =queue
    mov     x1, #0x999
    ldr     x2, =message
    bl      k18_smp_queue_push
    cmp     x0, #K18_SMPQ_STALE
    b.ne    fail_stale
    ldr     x9, =message
    mov     x10, #0x124
    str     x10, [x9, #K18_SMPQ_MSG_QUEUE_GEN]
    ldr     x0, =queue
    mov     x1, #0x123
    mov     x2, x9
    bl      k18_smp_queue_push
    cmp     x0, #K18_SMPQ_STALE
    b.ne    fail_stale

    // Invalid records are rejected, and a corrupted record is consumed so it
    // cannot permanently block its SPSC consumer.
    ldr     x9, =message
    mov     x10, #0x123
    str     x10, [x9, #K18_SMPQ_MSG_QUEUE_GEN]
    mov     x10, #1
    str     x10, [x9, #K18_SMPQ_MSG_CLIENT_GEN]
    str     wzr, [x9, #K18_SMPQ_MSG_TYPE]
    ldr     x0, =queue
    mov     x1, #0x123
    mov     x2, x9
    bl      k18_smp_queue_push
    cmp     x0, #K18_SMPQ_INVALID
    b.ne    fail_invalid_record
    ldr     x9, =message
    mov     w10, #1
    str     w10, [x9, #K18_SMPQ_MSG_TYPE]
    mov     w10, #(K18_SMPQ_MSG_PAYLOAD_MAX + 1)
    str     w10, [x9, #K18_SMPQ_MSG_LENGTH]
    ldr     x0, =queue
    mov     x1, #0x123
    mov     x2, x9
    bl      k18_smp_queue_push
    cmp     x0, #K18_SMPQ_INVALID
    b.ne    fail_invalid_record
    ldr     x9, =message
    mov     w10, wzr
    str     w10, [x9, #K18_SMPQ_MSG_LENGTH]
    ldr     x0, =queue
    mov     x1, #0x123
    mov     x2, x9
    bl      k18_smp_queue_push
    cbnz    x0, fail_invalid_record
    ldr     x10, =queue
    mov     w11, #0x5555
    str     w11, [x10, #K18_SMPQ_ENTRIES_OFF + 256 + K18_SMPQ_MSG_TYPE]
    ldr     x0, =queue
    mov     x1, #0x123
    ldr     x2, =output
    bl      k18_smp_queue_pop
    cmp     x0, #K18_SMPQ_INVALID
    b.ne    fail_invalid_record
    ldr     x0, =queue
    mov     x1, #0x123
    ldr     x2, =output
    bl      k18_smp_queue_pop
    cmp     x0, #K18_SMPQ_EMPTY
    b.ne    fail_empty

    // Stale records are discarded but do not stop subsequent work.
    ldr     x10, =queue
    str     wzr, [x10, #K18_SMPQ_PRODUCER_OFF]
    str     wzr, [x10, #K18_SMPQ_CONSUMER_OFF]
    ldr     x9, =message
    mov     x10, #0x123
    str     x10, [x9, #K18_SMPQ_MSG_QUEUE_GEN]
    mov     x10, #1
    str     x10, [x9, #K18_SMPQ_MSG_CLIENT_GEN]
    mov     w10, #1
    str     w10, [x9, #K18_SMPQ_MSG_TYPE]
    str     wzr, [x9, #K18_SMPQ_MSG_LENGTH]
    ldr     x0, =queue
    mov     x1, #0x123
    mov     x2, x9
    bl      k18_smp_queue_push
    cbnz    x0, fail_stale
    ldr     x10, =queue
    mov     x11, #0x999
    str     x11, [x10, #K18_SMPQ_ENTRIES_OFF + K18_SMPQ_MSG_QUEUE_GEN]
    ldr     x0, =queue
    mov     x1, #0x123
    ldr     x2, =output
    bl      k18_smp_queue_pop
    cmp     x0, #K18_SMPQ_STALE
    b.ne    fail_stale
    ldr     x0, =queue
    mov     x1, #0x123
    ldr     x2, =output
    bl      k18_smp_queue_pop
    cmp     x0, #K18_SMPQ_EMPTY
    b.ne    fail_empty

    // Reject corrupted queue metadata and overlapping source/destination.
    ldr     x9, =queue
    mov     w10, #9
    str     w10, [x9, #K18_SMPQ_CAPACITY_OFF]
    ldr     x0, =queue
    mov     x1, #0x123
    ldr     x2, =message
    bl      k18_smp_queue_push
    cmp     x0, #K18_SMPQ_INVALID
    b.ne    fail_invalid_queue
    ldr     x9, =queue
    mov     w10, #K18_SMPQ_CAPACITY
    str     w10, [x9, #K18_SMPQ_CAPACITY_OFF]
    ldr     x0, =queue
    mov     x1, #0x123
    add     x2, x9, #K18_SMPQ_ENTRIES_OFF
    bl      k18_smp_queue_push
    cmp     x0, #K18_SMPQ_INVALID
    b.ne    fail_overlap

    ldr     x0, =pass_message
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_success
    hlt     #0xf000
    wfe
    b       .-4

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
FAIL fail_init_bad_generation, msg_init_bad_generation
FAIL fail_init_alignment, msg_init_alignment
FAIL fail_init, msg_init
FAIL fail_init_header, msg_init_header
FAIL fail_copy_push, msg_copy_push
FAIL fail_copy_pop, msg_copy_pop
FAIL fail_copy_header, msg_copy_header
FAIL fail_copy_payload, msg_copy_payload
FAIL fail_copy_tail, msg_copy_tail
FAIL fail_empty, msg_empty
FAIL fail_fill, msg_fill
FAIL fail_full, msg_full
FAIL fail_drain, msg_drain
FAIL fail_order, msg_order
FAIL fail_wrap, msg_wrap
FAIL fail_stale, msg_stale
FAIL fail_invalid_record, msg_invalid_record
FAIL fail_invalid_queue, msg_invalid_queue
FAIL fail_overlap, msg_overlap

semihost_write0:
    mov     x1, x0
    mov     x0, #4
    hlt     #0xf000
    ret

.section .rodata
pass_message: .asciz "SMP_QUEUE_MODEL_PASS\n"
msg_init_bad_generation: .asciz "SMP_QUEUE_FAIL_INIT_BAD_GENERATION\n"
msg_init_alignment: .asciz "SMP_QUEUE_FAIL_INIT_ALIGNMENT\n"
msg_init: .asciz "SMP_QUEUE_FAIL_INIT\n"
msg_init_header: .asciz "SMP_QUEUE_FAIL_INIT_HEADER\n"
msg_copy_push: .asciz "SMP_QUEUE_FAIL_COPY_PUSH\n"
msg_copy_pop: .asciz "SMP_QUEUE_FAIL_COPY_POP\n"
msg_copy_header: .asciz "SMP_QUEUE_FAIL_COPY_HEADER\n"
msg_copy_payload: .asciz "SMP_QUEUE_FAIL_COPY_PAYLOAD\n"
msg_copy_tail: .asciz "SMP_QUEUE_FAIL_COPY_TAIL\n"
msg_empty: .asciz "SMP_QUEUE_FAIL_EMPTY\n"
msg_fill: .asciz "SMP_QUEUE_FAIL_FILL\n"
msg_full: .asciz "SMP_QUEUE_FAIL_FULL\n"
msg_drain: .asciz "SMP_QUEUE_FAIL_DRAIN\n"
msg_order: .asciz "SMP_QUEUE_FAIL_ORDER\n"
msg_wrap: .asciz "SMP_QUEUE_FAIL_WRAP\n"
msg_stale: .asciz "SMP_QUEUE_FAIL_STALE\n"
msg_invalid_record: .asciz "SMP_QUEUE_FAIL_INVALID_RECORD\n"
msg_invalid_queue: .asciz "SMP_QUEUE_FAIL_INVALID_QUEUE\n"
msg_overlap: .asciz "SMP_QUEUE_FAIL_OVERLAP\n"
hello_word: .ascii "hello"
.balign 8
exit_success: .xword 0x20026,0
exit_failure: .xword 0x20026,1

.section .data
.balign 64
queue: .zero K18_SMPQ_BYTES
.byte 0
queue_misaligned: .zero (K18_SMPQ_BYTES + 64)
.balign 8
message: .zero K18_SMPQ_MSG_BYTES
output: .zero K18_SMPQ_MSG_BYTES
.bss
.balign 16
stack: .space 16384
stack_top:

.section .text,"ax"
.balign 4
.type prepare_message, %function
prepare_message:
    ldr     x9, =message
    mov     x10, #0x123
    str     x10, [x9, #K18_SMPQ_MSG_QUEUE_GEN]
    mov     x10, #7
    str     x10, [x9, #K18_SMPQ_MSG_CLIENT_GEN]
    mov     w10, #1
    str     w10, [x9, #K18_SMPQ_MSG_TYPE]
    mov     w10, #5
    str     w10, [x9, #K18_SMPQ_MSG_LENGTH]
    ldr     x10, =hello_word
    add     x11, x9, #K18_SMPQ_MSG_PAYLOAD
    ldr     w12, [x10]
    str     w12, [x11]
    ldrb    w12, [x10, #4]
    strb    w12, [x11, #4]
    ret
