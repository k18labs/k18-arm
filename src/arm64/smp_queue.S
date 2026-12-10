// SPDX-License-Identifier: Apache-2.0
#include "smp_queue_abi.inc"

.section .text,"ax"
.balign 4

.global k18_smp_queue_init
.type k18_smp_queue_init, %function
// Initialize before publishing the queue to either endpoint.
k18_smp_queue_init:
    cbz     x0, .Lq_invalid
    tst     x0, #(K18_SMPQ_CACHELINE - 1)
    b.ne    .Lq_invalid
    cbz     x1, .Lq_invalid
    adds    x9, x0, #K18_SMPQ_BYTES
    b.cs    .Lq_invalid
    mov     x10, xzr
    mov     x11, #(K18_SMPQ_BYTES / 8)
.Lq_init_zero:
    str     xzr, [x0, x10, lsl #3]
    add     x10, x10, #1
    cmp     x10, x11
    b.lo    .Lq_init_zero
    ldr     x9, =K18_SMPQ_MAGIC
    str     x9, [x0, #K18_SMPQ_MAGIC_OFF]
    mov     w9, #K18_SMPQ_VERSION
    str     w9, [x0, #K18_SMPQ_VERSION_OFF]
    mov     w9, #K18_SMPQ_CAPACITY
    str     w9, [x0, #K18_SMPQ_CAPACITY_OFF]
    str     x1, [x0, #K18_SMPQ_GENERATION_OFF]
    dmb     ish
    mov     x0, #K18_SMPQ_OK
    ret
.size k18_smp_queue_init, .-k18_smp_queue_init

.global k18_smp_queue_push
.type k18_smp_queue_push, %function
// Single producer. x2 is an immutable, CPU-owned 64-byte message record.
k18_smp_queue_push:
    cbz     x0, .Lq_invalid
    cbz     x2, .Lq_invalid
    tst     x0, #(K18_SMPQ_CACHELINE - 1)
    b.ne    .Lq_invalid
    tst     x2, #7
    b.ne    .Lq_invalid
    cbz     x1, .Lq_invalid
    adds    x9, x0, #K18_SMPQ_BYTES
    b.cs    .Lq_invalid
    adds    x10, x2, #K18_SMPQ_MSG_BYTES
    b.cs    .Lq_invalid
    cmp     x2, x9
    b.hs    .Lq_push_no_overlap_a
    cmp     x0, x10
    b.lo    .Lq_invalid
.Lq_push_no_overlap_a:
    ldr     x9, [x0, #K18_SMPQ_MAGIC_OFF]
    ldr     x10, =K18_SMPQ_MAGIC
    cmp     x9, x10
    b.ne    .Lq_invalid
    ldr     w9, [x0, #K18_SMPQ_VERSION_OFF]
    cmp     w9, #K18_SMPQ_VERSION
    b.ne    .Lq_invalid
    ldr     w9, [x0, #K18_SMPQ_CAPACITY_OFF]
    cmp     w9, #K18_SMPQ_CAPACITY
    b.ne    .Lq_invalid
    ldr     x9, [x0, #K18_SMPQ_GENERATION_OFF]
    cmp     x9, x1
    b.ne    .Lq_stale
    ldr     x10, [x2, #K18_SMPQ_MSG_QUEUE_GEN]
    cmp     x10, x1
    b.ne    .Lq_stale
    ldr     x10, [x2, #K18_SMPQ_MSG_CLIENT_GEN]
    cbz     x10, .Lq_invalid
    ldr     w10, [x2, #K18_SMPQ_MSG_TYPE]
    cbz     w10, .Lq_invalid
    cmp     w10, #255
    b.hi    .Lq_invalid
    ldr     w11, [x2, #K18_SMPQ_MSG_LENGTH]
    cmp     w11, #K18_SMPQ_MSG_PAYLOAD_MAX
    b.hi    .Lq_invalid
    ldr     w12, [x0, #K18_SMPQ_PRODUCER_OFF]
    add     x17, x0, #K18_SMPQ_CONSUMER_OFF
    ldar    w13, [x17]
    sub     w14, w12, w13
    cmp     w14, #K18_SMPQ_CAPACITY
    b.hi    .Lq_invalid
    b.eq    .Lq_full
    // Slot address is q + entries + ((producer & mask) * 64).
    and     x15, x12, #K18_SMPQ_MASK
    lsl     x15, x15, #6
    add     x14, x0, #K18_SMPQ_ENTRIES_OFF
    add     x14, x14, x15
    ldr     x15, [x2, #K18_SMPQ_MSG_QUEUE_GEN]
    str     x15, [x14, #K18_SMPQ_MSG_QUEUE_GEN]
    ldr     x15, [x2, #K18_SMPQ_MSG_CLIENT_GEN]
    str     x15, [x14, #K18_SMPQ_MSG_CLIENT_GEN]
    ldr     w15, [x2, #K18_SMPQ_MSG_TYPE]
    str     w15, [x14, #K18_SMPQ_MSG_TYPE]
    ldr     w15, [x2, #K18_SMPQ_MSG_LENGTH]
    str     w15, [x14, #K18_SMPQ_MSG_LENGTH]
    add     x15, x14, #K18_SMPQ_MSG_PAYLOAD
    mov     w16, #K18_SMPQ_MSG_PAYLOAD_MAX
.Lq_push_zero:
    strb    wzr, [x15], #1
    subs    w16, w16, #1
    b.ne    .Lq_push_zero
    add     x15, x2, #K18_SMPQ_MSG_PAYLOAD
    add     x16, x14, #K18_SMPQ_MSG_PAYLOAD
    ldr     w17, [x2, #K18_SMPQ_MSG_LENGTH]
    cbz     w17, .Lq_push_publish
.Lq_push_copy:
    ldrb    w9, [x15], #1
    strb    w9, [x16], #1
    subs    w17, w17, #1
    b.ne    .Lq_push_copy
.Lq_push_publish:
    add     w12, w12, #1
    add     x17, x0, #K18_SMPQ_PRODUCER_OFF
    stlr    w12, [x17]
    mov     x0, #K18_SMPQ_OK
    ret
.Lq_full:
    mov     x0, #K18_SMPQ_FULL
    ret
.size k18_smp_queue_push, .-k18_smp_queue_push

.global k18_smp_queue_pop
.type k18_smp_queue_pop, %function
// Single consumer. A stale queue-generation record is consumed and discarded.
k18_smp_queue_pop:
    cbz     x0, .Lq_invalid
    cbz     x2, .Lq_invalid
    tst     x0, #(K18_SMPQ_CACHELINE - 1)
    b.ne    .Lq_invalid
    tst     x2, #7
    b.ne    .Lq_invalid
    cbz     x1, .Lq_invalid
    adds    x9, x0, #K18_SMPQ_BYTES
    b.cs    .Lq_invalid
    adds    x10, x2, #K18_SMPQ_MSG_BYTES
    b.cs    .Lq_invalid
    cmp     x2, x9
    b.hs    .Lq_pop_no_overlap_a
    cmp     x0, x10
    b.lo    .Lq_invalid
.Lq_pop_no_overlap_a:
    ldr     x9, [x0, #K18_SMPQ_MAGIC_OFF]
    ldr     x10, =K18_SMPQ_MAGIC
    cmp     x9, x10
    b.ne    .Lq_invalid
    ldr     w9, [x0, #K18_SMPQ_VERSION_OFF]
    cmp     w9, #K18_SMPQ_VERSION
    b.ne    .Lq_invalid
    ldr     w9, [x0, #K18_SMPQ_CAPACITY_OFF]
    cmp     w9, #K18_SMPQ_CAPACITY
    b.ne    .Lq_invalid
    ldr     x9, [x0, #K18_SMPQ_GENERATION_OFF]
    cmp     x9, x1
    b.ne    .Lq_stale
    add     x17, x0, #K18_SMPQ_PRODUCER_OFF
    ldar    w10, [x17]
    ldr     w11, [x0, #K18_SMPQ_CONSUMER_OFF]
    sub     w12, w10, w11
    cbz     w12, .Lq_empty
    cmp     w12, #K18_SMPQ_CAPACITY
    b.hi    .Lq_invalid
    and     x14, x11, #K18_SMPQ_MASK
    lsl     x14, x14, #6
    add     x13, x0, #K18_SMPQ_ENTRIES_OFF
    add     x13, x13, x14
    ldr     x14, [x13, #K18_SMPQ_MSG_QUEUE_GEN]
    cmp     x14, x1
    b.ne    .Lq_pop_stale_consume
    ldr     x14, [x13, #K18_SMPQ_MSG_CLIENT_GEN]
    cbz     x14, .Lq_pop_invalid_consume
    ldr     w14, [x13, #K18_SMPQ_MSG_TYPE]
    cbz     w14, .Lq_pop_invalid_consume
    cmp     w14, #255
    b.hi    .Lq_pop_invalid_consume
    ldr     w14, [x13, #K18_SMPQ_MSG_LENGTH]
    cmp     w14, #K18_SMPQ_MSG_PAYLOAD_MAX
    b.hi    .Lq_pop_invalid_consume
    mov     x14, xzr
.Lq_pop_copy:
    ldr     x15, [x13, x14]
    str     x15, [x2, x14]
    add     x14, x14, #8
    cmp     x14, #K18_SMPQ_MSG_BYTES
    b.lo    .Lq_pop_copy
    b       .Lq_pop_consume_ok
.Lq_pop_stale_consume:
    mov     w9, #K18_SMPQ_STALE
    b       .Lq_pop_consume_status
.Lq_pop_invalid_consume:
    mov     w9, #K18_SMPQ_INVALID
.Lq_pop_consume_status:
    add     w11, w11, #1
    add     x17, x0, #K18_SMPQ_CONSUMER_OFF
    stlr    w11, [x17]
    mov     x0, x9
    ret
.Lq_pop_consume_ok:
    add     w11, w11, #1
    add     x17, x0, #K18_SMPQ_CONSUMER_OFF
    stlr    w11, [x17]
    mov     x0, #K18_SMPQ_OK
    ret
.Lq_empty:
    mov     x0, #K18_SMPQ_EMPTY
    ret
.size k18_smp_queue_pop, .-k18_smp_queue_pop

.Lq_stale:
    mov     x0, #K18_SMPQ_STALE
    ret
.Lq_invalid:
    mov     x0, #K18_SMPQ_INVALID
    ret
