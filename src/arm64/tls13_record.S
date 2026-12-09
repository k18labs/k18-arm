// SPDX-License-Identifier: Apache-2.0
#include "tls13_record_abi.inc"

.section .text.tls13_record,"ax"
.balign 4
.global k18_tls13_record_view
.type k18_tls13_record_view,%function
k18_tls13_record_view:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    mov     x19, x0                  // Complete TLS record.
    mov     x20, x1                  // Exact record bytes.
    mov     x21, x2                  // Caller-owned result.
    cbz     x19, .Lrecord_argument
    cbz     x21, .Lrecord_argument
    tst     x21, #7
    b.ne    .Lrecord_argument
    cmp     x20, #5
    b.lo    .Lrecord_length
    adds    x22, x19, x20
    b.cs    .Lrecord_argument
    adds    x9, x21, #K18_TLS13_RECORD_VIEW_BYTES
    b.cs    .Lrecord_argument
    cmp     x19, x9
    b.hs    .Lrecord_disjoint
    cmp     x21, x22
    b.lo    .Lrecord_overlap
.Lrecord_disjoint:
    ldrb    w9, [x19]
    cmp     w9, #K18_TLS13_RECORD_APPLICATION_DATA
    b.ne    .Lrecord_format
    ldrb    w9, [x19, #1]
    ldrb    w10, [x19, #2]
    cmp     w9, #3
    b.ne    .Lrecord_format
    cmp     w10, #3
    b.ne    .Lrecord_format
    ldrb    w9, [x19, #3]
    ldrb    w10, [x19, #4]
    lsl     w9, w9, #8
    orr     w9, w9, w10
    cmp     w9, #K18_TLS13_RECORD_MIN_CIPHERTEXT
    b.lo    .Lrecord_length
    mov     w11, #K18_TLS13_RECORD_MAX_CIPHERTEXT
    cmp     w9, w11
    b.hi    .Lrecord_limit
    add     x10, x9, #5
    cmp     x10, x20
    b.ne    .Lrecord_length

    ldr     w10, =K18_TLS13_RECORD_VIEW_MAGIC_VALUE
    str     w10, [x21, #K18_TLS13_RECORD_VIEW_MAGIC]
    mov     w10, #1
    strh    w10, [x21, #K18_TLS13_RECORD_VIEW_VERSION]
    strh    wzr, [x21, #K18_TLS13_RECORD_VIEW_RESERVED]
    add     x10, x19, #5
    str     x10, [x21, #K18_TLS13_RECORD_VIEW_PAYLOAD]
    str     w9, [x21, #K18_TLS13_RECORD_VIEW_LENGTH]
    str     wzr, [x21, #K18_TLS13_RECORD_VIEW_TAIL]
    mov     x0, #K18_TLS13_RECORD_OK
    b       .Lrecord_return
.Lrecord_argument:
    mov     x0, #K18_TLS13_RECORD_ERR_ARGUMENT
    b       .Lrecord_return
.Lrecord_overlap:
    mov     x0, #K18_TLS13_RECORD_ERR_OVERLAP
    b       .Lrecord_return
.Lrecord_length:
    mov     x0, #K18_TLS13_RECORD_ERR_LENGTH
    b       .Lrecord_return
.Lrecord_format:
    mov     x0, #K18_TLS13_RECORD_ERR_FORMAT
    b       .Lrecord_return
.Lrecord_limit:
    mov     x0, #K18_TLS13_RECORD_ERR_LIMIT
.Lrecord_return:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.size k18_tls13_record_view, .-k18_tls13_record_view

// TLS 1.3 nonce = static_write_iv XOR padded sequence number.
.balign 4
.global k18_tls13_record_nonce
.type k18_tls13_record_nonce,%function
k18_tls13_record_nonce:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                  // 12-byte static IV.
    mov     x20, x1                  // 64-bit record sequence.
    mov     x21, x2                  // 12-byte output nonce.
    cbz     x19, .Lnonce_argument
    cbz     x21, .Lnonce_argument
    adds    x9, x19, #12
    b.cs    .Lnonce_argument
    adds    x10, x21, #12
    b.cs    .Lnonce_argument
    cmp     x19, x10
    b.hs    .Lnonce_disjoint
    cmp     x21, x9
    b.lo    .Lnonce_overlap
.Lnonce_disjoint:
    mov     x22, xzr
.Lnonce_loop:
    cmp     x22, #12
    b.hs    .Lnonce_done
    ldrb    w9, [x19, x22]
    cmp     x22, #4
    b.lo    .Lnonce_store
    mov     x10, #11
    sub     x10, x10, x22
    lsl     x10, x10, #3
    lsr     x11, x20, x10
    and     w11, w11, #0xff
    eor     w9, w9, w11
.Lnonce_store:
    strb    w9, [x21, x22]
    add     x22, x22, #1
    b       .Lnonce_loop
.Lnonce_done:
    mov     x0, #K18_TLS13_RECORD_OK
    b       .Lnonce_return
.Lnonce_argument:
    mov     x0, #K18_TLS13_RECORD_ERR_ARGUMENT
    b       .Lnonce_return
.Lnonce_overlap:
    mov     x0, #K18_TLS13_RECORD_ERR_OVERLAP
.Lnonce_return:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.size k18_tls13_record_nonce, .-k18_tls13_record_nonce

.section .note.GNU-stack,"",%progbits
