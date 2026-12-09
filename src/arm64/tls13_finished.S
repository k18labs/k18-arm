// SPDX-License-Identifier: Apache-2.0
#include "tls13_finished_abi.inc"

.equ FINISHED_FRAME,    64
.equ FINISHED_EXPECTED, 32

.section .text.tls13_finished,"ax"
.balign 4
.global k18_tls13_server_finished
.type k18_tls13_server_finished,%function
k18_tls13_server_finished:
    mov     w6, wzr
    b       .Lfinished
.size k18_tls13_server_finished, .-k18_tls13_server_finished

.global k18_tls13_verify_client_finished
.type k18_tls13_verify_client_finished,%function
k18_tls13_verify_client_finished:
    mov     w6, #1
    b       .Lfinished
.size k18_tls13_verify_client_finished, .-k18_tls13_verify_client_finished

.Lfinished:
    cbz     x0, .Largument
    cbz     x2, .Largument
    cbz     x4, .Largument
    cmp     x1, #K18_TLS13_FINISHED_BYTES
    b.ne    .Llength
    cmp     x3, #K18_TLS13_FINISHED_BYTES
    b.ne    .Llength
    cmp     x5, #K18_TLS13_FINISHED_BYTES
    b.ne    .Llength
    adds    x7, x0, x1
    b.cs    .Largument
    adds    x8, x2, x3
    b.cs    .Largument
    adds    x9, x4, x5
    b.cs    .Largument
    mov     x10, sp
    subs    x11, x10, #K18_TLS13_FINISHED_STACK
    b.lo    .Largument

.macro disjoint start1, end1, start2, end2
    cmp     \start1, \end2
    b.hs    1f
    cmp     \start2, \end1
    b.lo    .Loverlap
1:
.endm
    disjoint x0, x7, x2, x8
    disjoint x0, x7, x4, x9
    disjoint x2, x8, x4, x9
    disjoint x0, x7, x11, x10
    disjoint x2, x8, x11, x10
    disjoint x4, x9, x11, x10

    sub     sp, sp, #FINISHED_FRAME
    stp     x29, x30, [sp]
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     w20, w6
    add     x0, sp, #FINISHED_EXPECTED
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    mov     x4, x5
    bl      k18_hmac_sha256
    cbnz    x0, .Lcrypto
    add     x9, sp, #FINISHED_EXPECTED
    mov     x10, #K18_TLS13_FINISHED_BYTES
    cbnz    w20, .Lverify
.Lpublish:
    ldrb    w11, [x9], #1
    strb    w11, [x19], #1
    subs    x10, x10, #1
    b.ne    .Lpublish
    b       .Lwipe
.Lverify:
    mov     w13, wzr
.Lcompare:
    ldrb    w11, [x9], #1
    ldrb    w12, [x19], #1
    eor     w11, w11, w12
    orr     w13, w13, w11
    subs    x10, x10, #1
    b.ne    .Lcompare
    cmp     w13, #0
    mov     w0, #K18_TLS13_FINISHED_AUTH
    csel    w0, wzr, w0, eq
    b       .Lwipe
.Lcrypto:
    mov     w0, #K18_TLS13_FINISHED_CRYPTO
.Lwipe:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    sub     sp, sp, #(K18_TLS13_FINISHED_STACK - FINISHED_FRAME)
    mov     x9, sp
    mov     x10, #(K18_TLS13_FINISHED_STACK / 16)
1:  stp     xzr, xzr, [x9], #16
    subs    x10, x10, #1
    b.ne    1b
    mov     sp, x9
    // HMAC and SHA use caller-saved GPRs for secret data.
    .irp reg,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17
    mov     x\reg, xzr
    .endr
    ret
.Largument:
    mov     w0, #K18_TLS13_FINISHED_ARGUMENT
    ret
.Llength:
    mov     w0, #K18_TLS13_FINISHED_LENGTH
    ret
.Loverlap:
    mov     w0, #K18_TLS13_FINISHED_OVERLAP
    ret

.section .note.GNU-stack,"",%progbits
