// SPDX-License-Identifier: Apache-2.0
#include "tls13_record_aead_abi.inc"
#include "tls13_record_abi.inc"

.equ REQ, 96                   // 96-byte AES-GCM request
.equ NONCE, 192
.equ VIEW, 208
.equ INNER, 256
.equ STAGE, INNER + ((K18_TLS13_AEAD_MAX_INNER+15) & ~15)
.equ FRAME, (STAGE + K18_TLS13_RECORD_MAX_WIRE+15) & ~15
.if FRAME + 1536 > K18_TLS13_AEAD_STACK
.error "TLS record stack must include nested AES-GCM frames"
.endif

.section .text.tls13_record_aead,"ax"
.balign 4
.macro disjoint a, a_end, b, b_end
    cmp     \a, \b_end
    b.hs    .Lapart\@
    cmp     \b, \a_end
    b.lo    .Learly_overlap
.Lapart\@:
.endm

// RFC 9846 §§5.1 and 5.4. Alerts contain exactly one complete Alert.
.macro check_inner type, length, invalid
    cmp     \type, #23
    b.eq    .Lvalid\@
    cmp     \type, #22
    b.ne    .Lalert\@
    cbz     \length, \invalid
    b       .Lvalid\@
.Lalert\@:
    cmp     \type, #21
    b.ne    \invalid
    cmp     \length, #2
    b.ne    \invalid
.Lvalid\@:
.endm

.global k18_tls13_record_seal
.type k18_tls13_record_seal,%function
k18_tls13_record_seal:
    mov     x7, #K18_AES_GCM_SEAL
    check_inner x5, x2, .Learly_format
    // Bound content+padding before adding the type, including unsigned wrap.
    adds    x8, x2, x6
    b.cs    .Learly_length
    cmp     x8, #K18_TLS13_AEAD_MAX_CONTENT
    b.hi    .Learly_length
    add     x8, x8, #1
    add     x9, x8, #21
    cmp     x4, x9
    b.lo    .Learly_capacity
    b       .Lspans
.size k18_tls13_record_seal, .-k18_tls13_record_seal

.global k18_tls13_record_open
.type k18_tls13_record_open,%function
k18_tls13_record_open:
    mov     x7, #K18_AES_GCM_OPEN
    cmp     x2, #22
    b.lo    .Learly_length
    mov     x9, #K18_TLS13_AEAD_MAX_WIRE
    cmp     x2, x9
    b.hi    .Learly_length
    sub     x8, x2, #21
    mov     x5, xzr
.size k18_tls13_record_open, .-k18_tls13_record_open

.Lspans:
    cbz     x0, .Learly_argument
    tst     x0, #7
    b.ne    .Learly_argument
    adds    x9, x0, #K18_TLS13_AEAD_CTX_BYTES
    b.cs    .Learly_argument
    mov     x13, sp
    mov     x12, #K18_TLS13_AEAD_STACK
    subs    x12, x13, x12
    b.lo    .Learly_argument
    disjoint x0, x9, x12, x13
    cbz     x2, .Loutput_range
    cbz     x1, .Learly_argument
    adds    x10, x1, x2
    b.cs    .Learly_argument
    disjoint x1, x10, x0, x9
    disjoint x1, x10, x12, x13
.Loutput_range:
    cbz     x4, .Lsequence
    cbz     x3, .Learly_argument
    adds    x11, x3, x4
    b.cs    .Learly_argument
    disjoint x3, x11, x0, x9
    disjoint x3, x11, x12, x13
    cbz     x2, .Lsequence
    disjoint x1, x10, x3, x11
.Lsequence:
    ldp     x9, x10, [x0, #K18_TLS13_AEAD_SEQ]
    cmp     x9, x10
    b.hs    .Learly_sequence
    cbnz    x7, .Lenter
    mov     x10, #K18_TLS13_AEAD_WRITE_LIMIT
    cmp     x9, x10
    b.hs    .Learly_sequence
.Lenter:
    sub     sp, sp, #32768
    sub     sp, sp, #(FRAME-32768)
    stp     x29, x30, [sp]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                 // context
    mov     x20, x1                 // caller input
    mov     x21, x2                 // input length
    mov     x22, x3                 // caller output
    mov     x23, x4                 // output capacity
    mov     x24, x5                 // inner type
    mov     x25, x8                 // padded inner length
    add     x26, sp, #INNER
    add     x27, sp, #16384
    add     x27, x27, #(STAGE-16384)
    mov     x28, x7                 // seal/open

    add     x0, x19, #K18_TLS13_AEAD_IV
    mov     x1, x9
    add     x2, sp, #NONCE
    bl      k18_tls13_record_nonce
    cbnz    x0, .Lcrypto

    // Key, IV, AAD length, data length and mode are common to both requests.
    add     x9, sp, #REQ
    mov     x10, #16
    stp     x19, x10, [x9, #K18_AES_GCM_REQ_KEY]
    add     x10, sp, #NONCE
    str     x10, [x9, #K18_AES_GCM_NONCE]
    mov     x10, #5
    str     x10, [x9, #K18_AES_GCM_AAD_LEN]
    str     x25, [x9, #K18_AES_GCM_DATA_LEN]
    str     x28, [x9, #K18_AES_GCM_MODE]    // includes reserved zero word
    cbnz    x28, .Lopen

    mov     x10, xzr
.Lseal_content:
    cmp     x10, x21
    b.eq    .Lseal_type
    ldrb    w11, [x20, x10]
    strb    w11, [x26, x10]
    add     x10, x10, #1
    b       .Lseal_content
.Lseal_type:
    strb    w24, [x26, x10]
    add     x10, x10, #1
.Lseal_pad:
    cmp     x10, x25
    b.eq    .Lseal_header
    strb    wzr, [x26, x10]
    add     x10, x10, #1
    b       .Lseal_pad
.Lseal_header:
    mov     w10, #23
    strb    w10, [x27]
    mov     w10, #3
    strb    w10, [x27, #1]
    strb    w10, [x27, #2]
    add     x10, x25, #16
    lsr     w11, w10, #8
    strb    w11, [x27, #3]
    strb    w10, [x27, #4]
    str     x27, [x9, #K18_AES_GCM_AAD]
    add     x10, x27, #5
    stp     x26, x10, [x9, #K18_AES_GCM_INPUT]
    add     x10, x10, x25
    str     x10, [x9, #K18_AES_GCM_TAG]
    stp     xzr, xzr, [x9, #K18_AES_GCM_SCRATCH]
    mov     x0, x9
    bl      arm_aes_gcm
    cbnz    x0, .Lcrypto
    mov     x20, x27
    add     x21, x25, #21
    b       .Lpublish

.Lopen:
    mov     x0, x20
    mov     x1, x21
    add     x2, sp, #VIEW
    bl      k18_tls13_record_view
    cmp     x0, #K18_TLS13_RECORD_ERR_FORMAT
    b.eq    .Lformat
    cbnz    x0, .Llength
    add     x9, sp, #REQ
    str     x20, [x9, #K18_AES_GCM_AAD]
    ldr     x10, [sp, #(VIEW + K18_TLS13_RECORD_VIEW_PAYLOAD)]
    stp     x10, x26, [x9, #K18_AES_GCM_INPUT]
    add     x10, x10, x25
    str     x10, [x9, #K18_AES_GCM_TAG]
    stp     x27, x25, [x9, #K18_AES_GCM_SCRATCH]
    mov     x0, x9
    bl      arm_aes_gcm
    cmp     x0, #K18_AES_GCM_AUTH
    b.eq    .Lauth
    cbnz    x0, .Lcrypto
    mov     x21, x25
.Lunpad:
    cbz     x21, .Lformat
    sub     x21, x21, #1
    ldrb    w24, [x26, x21]
    cbz     w24, .Lunpad
    check_inner x24, x21, .Lformat
    cmp     x21, x23
    b.hi    .Lcapacity
    mov     x20, x26
.Lpublish:
    mov     x9, xzr
.Lcopy:
    cmp     x9, x21
    b.eq    .Lcommit
    ldrb    w10, [x20, x9]
    strb    w10, [x22, x9]
    add     x9, x9, #1
    b       .Lcopy
.Lcommit:
    ldr     x9, [x19, #K18_TLS13_AEAD_SEQ]
    add     x9, x9, #1
    str     x9, [x19, #K18_TLS13_AEAD_SEQ]
    mov     x0, #K18_TLS13_AEAD_OK
    mov     x1, x21
    mov     x2, x24
    b       .Lrestore
.Lauth:
    mov     x0, #K18_TLS13_AEAD_AUTH
    b       .Lfailed
.Lformat:
    mov     x0, #K18_TLS13_AEAD_FORMAT
    b       .Lfailed
.Llength:
    mov     x0, #K18_TLS13_AEAD_LENGTH
    b       .Lfailed
.Lcapacity:
    mov     x0, #K18_TLS13_AEAD_CAPACITY
    b       .Lfailed
.Lcrypto:
    mov     x0, #K18_TLS13_AEAD_CRYPTO
.Lfailed:
    mov     x1, xzr
    mov     x2, xzr
.Lrestore:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    // Wipe the staged wire/inner record, nonce, and nested cryptographic frames.
    add     x10, sp, #32768
    add     x10, x10, #(FRAME-32768)
    mov     x11, #K18_TLS13_AEAD_STACK
    sub     x9, x10, x11
    mov     sp, x9
.Lwipe:
    stp     xzr, xzr, [x9], #16
    cmp     x9, x10
    b.lo    .Lwipe
    mov     sp, x10
    ret

.Learly_argument:
    mov     x0, #K18_TLS13_AEAD_ARGUMENT
    b       .Learly
.Learly_overlap:
    mov     x0, #K18_TLS13_AEAD_OVERLAP
    b       .Learly
.Learly_sequence:
    mov     x0, #K18_TLS13_AEAD_SEQUENCE
    b       .Learly
.Learly_capacity:
    mov     x0, #K18_TLS13_AEAD_CAPACITY
    b       .Learly
.Learly_format:
    mov     x0, #K18_TLS13_AEAD_FORMAT
    b       .Learly
.Learly_length:
    mov     x0, #K18_TLS13_AEAD_LENGTH
.Learly:
    mov     x1, xzr
    mov     x2, xzr
    ret
.section .note.GNU-stack,"",%progbits
