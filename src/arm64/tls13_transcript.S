// SPDX-License-Identifier: Apache-2.0
#include "tls13_transcript.inc"

.section .text.tls13_transcript,"ax"
.balign 4
.equ INIT, 0
.equ APPEND, 1
.equ HASH, 2
.equ HRR, 3

.macro entry name, op
.global k18_tls13_transcript_\name
.type k18_tls13_transcript_\name,%function
k18_tls13_transcript_\name:
    mov     w3, #\op
    b       .Lvalidate
.size k18_tls13_transcript_\name, .-k18_tls13_transcript_\name
.endm
entry init, INIT
entry append, APPEND
entry hash, HASH
entry hrr, HRR

.macro disjoint a, a_end, b, b_end
    cmp     \a, \b_end
    b.hs    1f
    cmp     \b, \a_end
    b.lo    .Loverlap
1:
.endm

// Compare the wire uint24 with (total - 4). The caller checked total >= 4.
.macro check_frame base, total, failure
    ldrb    w11, [\base, #1]
    ldrb    w12, [\base, #2]
    ldrb    w13, [\base, #3]
    orr     w12, w13, w12, lsl #8
    orr     w11, w12, w11, lsl #16
    add     x11, x11, #4
    cmp     x11, \total
    b.ne    \failure
.endm

.Lvalidate:
    cbz     x0, .Largument
    tst     x0, #7
    b.ne    .Largument
    adds    x4, x0, #K18_TLS13_TRANSCRIPT_BYTES
    b.cs    .Largument
    ldr     w10, =K18_TLS13_TRANSCRIPT_TAG
    cbnz    w3, .Lload_state
    mov     x5, x1                  // backing
    mov     x6, x2                  // capacity
    b       .Lstorage
.Lload_state:
    ldr     w11, [x0, #K18_TLS13_TRANSCRIPT_MAGIC]
    cmp     w11, w10
    b.ne    .Lstate
    ldr     w11, [x0, #K18_TLS13_TRANSCRIPT_VERSION]
    cmp     w11, #K18_TLS13_TRANSCRIPT_V1
    b.ne    .Lstate
    ldp     x5, x6, [x0, #K18_TLS13_TRANSCRIPT_BUFFER]
    ldr     x7, [x0, #K18_TLS13_TRANSCRIPT_USED]
    cmp     x7, x6
    b.hi    .Lstate
    cbz     x7, .Lstorage
    cmp     x7, #4
    b.lo    .Lstate
.Lstorage:
    cbz     x5, .Largument
    cbz     x6, .Llimit
    cmp     x6, #K18_TLS13_TRANSCRIPT_MAX
    b.hi    .Llimit
    adds    x8, x5, x6
    b.cs    .Largument
    disjoint x0, x4, x5, x8
    cbnz    w3, .Lvalidated_state
    mov     w11, #K18_TLS13_TRANSCRIPT_V1
    stp     w10, w11, [x0]
    stp     x5, x6, [x0, #K18_TLS13_TRANSCRIPT_BUFFER]
    str     xzr, [x0, #K18_TLS13_TRANSCRIPT_USED]
    b       .Lok

.Lvalidated_state:
    cmp     w3, #HRR
    b.eq    .Lsha_stack
    cbz     x1, .Largument
    cmp     w3, #HASH
    b.ne    .Lappend_size
    cmp     x2, #32
    b.ne    .Llength
    b       .Lexternal
.Lappend_size:
    cmp     x2, #4
    b.lo    .Llength
    sub     x9, x6, x7
    cmp     x2, x9
    b.hi    .Llimit
.Lexternal:
    adds    x9, x1, x2
    b.cs    .Largument
    disjoint x0, x4, x1, x9
    disjoint x5, x8, x1, x9
    cmp     w3, #HASH
    b.eq    .Lsha_stack
    check_frame x1, x2, .Llength
    add     x10, x5, x7
    add     x7, x7, x2
.Lappend_copy:
    ldrb    w11, [x1], #1
    strb    w11, [x10], #1
    subs    x2, x2, #1
    b.ne    .Lappend_copy
    str     x7, [x0, #K18_TLS13_TRANSCRIPT_USED]
.Lok:
    mov     w0, #K18_TLS13_TRANSCRIPT_OK
    ret

.Lsha_stack:
    mov     x10, sp
    subs    x11, x10, #K18_TLS13_TRANSCRIPT_STACK
    b.lo    .Largument
    disjoint x0, x4, x11, x10
    disjoint x5, x8, x11, x10
    cmp     w3, #HRR
    b.eq    .Lhrr
    disjoint x1, x9, x11, x10
    mov     x0, xzr                 // no state update when publishing a hash
    b       .Ldigest
.Lhrr:
    cmp     x7, #4
    b.lo    .Lstate
    ldrb    w10, [x5]
    cmp     w10, #1                 // client_hello
    b.ne    .Lstate
    check_frame x5, x7, .Lstate
    cmp     x6, #36
    b.lo    .Llimit
    add     x1, x5, #4              // synthesized message body
.Ldigest:
    sub     sp, sp, #64
    stp     x0, x1, [sp]            // state (HRR only), publish destination
    str     x30, [sp, #16]
    add     x0, sp, #32
    mov     x1, x5
    mov     x2, x7
    bl      arm_sha256_digest
    cbnz    x0, .Lcrypto
    ldp     x4, x5, [sp]
    cbz     x4, .Lpublish
    mov     w6, #254
    sturb   w6, [x5, #-4]
    sturb   wzr, [x5, #-3]
    sturb   wzr, [x5, #-2]
    mov     w6, #32
    sturb   w6, [x5, #-1]
.Lpublish:
    add     x6, sp, #32
    mov     x7, #32
1:  ldrb    w8, [x6], #1
    strb    w8, [x5], #1
    subs    x7, x7, #1
    b.ne    1b
    cbz     x4, .Lwipe
    mov     x6, #36
    str     x6, [x4, #K18_TLS13_TRANSCRIPT_USED]
    b       .Lwipe
.Lcrypto:
    mov     w0, #K18_TLS13_TRANSCRIPT_CRYPTO
.Lwipe:
    ldr     x30, [sp, #16]
    stp     xzr, xzr, [sp]
    stp     xzr, xzr, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    add     sp, sp, #64
    .irp reg,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17
    mov     x\reg, xzr
    .endr
    ret

.Largument:
    mov     w0, #K18_TLS13_TRANSCRIPT_ARGUMENT
    ret
.Lstate:
    mov     w0, #K18_TLS13_TRANSCRIPT_STATE
    ret
.Llength:
    mov     w0, #K18_TLS13_TRANSCRIPT_LENGTH
    ret
.Llimit:
    mov     w0, #K18_TLS13_TRANSCRIPT_LIMIT
    ret
.Loverlap:
    mov     w0, #K18_TLS13_TRANSCRIPT_OVERLAP
    ret
.section .note.GNU-stack,"",%progbits
