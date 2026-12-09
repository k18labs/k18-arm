// SPDX-License-Identifier: Apache-2.0
#include "tls13_flight.inc"
#include "tls13_abi.inc"
#include "ecdsa_der_abi.inc"
#include "tls13_finished_abi.inc"

.equ F_SIGN_INPUT, 80
.equ F_HASH,      216
.equ F_RAW,       248
.equ F_CV,        312
.equ F_DER_LEN,   392
.equ F_FINISHED,  400
.equ F_FRAME,     448

.macro flight_disjoint a, end_a, b, end_b
    cmp     \a, \end_b
    b.hs    1f
    cmp     \b, \end_a
    b.lo    .Loverlap
1:
.endm

.macro load_u24 dest, base, offset, tmp
    ldrb    \dest, [\base, #\offset]
    ldrb    \tmp, [\base, #(\offset + 1)]
    orr     \dest, \tmp, \dest, lsl #8
    ldrb    \tmp, [\base, #(\offset + 2)]
    orr     \dest, \tmp, \dest, lsl #8
.endm

.section .rodata.tls13_flight,"a"
.Lidentity_header: .byte 8,0,0,2,0,0,11
.Lcv_prefix:
    .fill 64,1,0x20
    .asciz "TLS 1.3, server CertificateVerify"
.equ CV_PREFIX_BYTES, .-.Lcv_prefix

.section .text.tls13_flight,"ax"
.balign 4
.global k18_tls13_server_flight
.type k18_tls13_server_flight,%function
k18_tls13_server_flight:
    cbz     x0, .Largument
    tst     x0, #7
    b.ne    .Largument
    adds    x1, x0, #FLIGHT_REQUEST_BYTES
    b.cs    .Largument
    mov     x2, sp
    subs    x3, x2, #FLIGHT_STACK
    b.lo    .Largument
    flight_disjoint x0, x1, x3, x2

    // Before writing any stack slots or examining a buffer, validate every
    // advertised span against the request, nested call area and earlier spans.
    mov     x4, x0
    add     x12, x0, #FLIGHT_TRANSCRIPT_LEN
.Lspan:
    ldp     x6, x7, [x4]
    cbz     x6, .Largument
    cbz     x7, .Llength
    adds    x7, x6, x7
    b.cs    .Largument
    flight_disjoint x6, x7, x0, x1
    flight_disjoint x6, x7, x3, x2
    mov     x5, x0
.Lprevious:
    cmp     x5, x4
    b.eq    .Lnext
    ldp     x8, x9, [x5], #16
    add     x9, x8, x9
    flight_disjoint x6, x7, x8, x9
    b       .Lprevious
.Lnext:
    add     x4, x4, #16
    cmp     x4, x12
    b.ne    .Lspan

    ldr     x8, [x0, #FLIGHT_SCALAR_LEN]
    cmp     x8, #32
    b.ne    .Llength
    ldr     x8, [x0, #FLIGHT_FINISHED_KEY_LEN]
    cmp     x8, #K18_TLS13_FINISHED_BYTES
    b.ne    .Llength
    ldp     x2, x3, [x0, #FLIGHT_TRANSCRIPT]
    cmp     x3, #FLIGHT_MAX_TRANSCRIPT
    b.hi    .Llength
    ldr     x4, [x0, #FLIGHT_TRANSCRIPT_LEN]
    cbz     x4, .Llength
    subs    x9, x3, x4
    b.lo    .Llength
    ldp     x5, x6, [x0, #FLIGHT_IDENTITY]
    // Fixed headers (14), up to four entry headers (5 each), 48 KiB of DER.
    mov     x7, #(49152 + 14 + 4 * 5)
    cmp     x6, x7
    b.hi    .Llength
    cmp     x6, #20
    b.lo    .Llength
    add     x8, x6, #FLIGHT_MAX_TRAILER
    cmp     x9, x8
    b.lo    .Lcapacity
    ldr     x9, [x0, #FLIGHT_OUTPUT_CAP]
    cmp     x9, x8
    b.lo    .Lcapacity

    // Walk only the handshake framing. The connection owns negotiation,
    // state, and the HRR message_hash transformation of the existing prefix.
.Lprefix:
    subs    x4, x4, #4
    b.lo    .Lformat
    load_u24 w7, x2, 1, w8
    subs    x4, x4, x7
    b.lo    .Lformat
    add     x2, x2, #4
    add     x2, x2, x7
    cbnz    x4, .Lprefix

    // Require exactly the empty EncryptedExtensions and Certificate envelope
    // emitted by embed_tls_identity.py. DER and key matching are build-time.
    adrp    x8, .Lidentity_header
    add     x8, x8, :lo12:.Lidentity_header
    mov     x9, #7
    mov     x10, x5
.Lheader:
    ldrb    w11, [x10], #1
    ldrb    w12, [x8], #1
    cmp     w11, w12
    b.ne    .Lformat
    subs    x9, x9, #1
    b.ne    .Lheader
    load_u24 w7, x5, 7, w8
    sub     x9, x6, #10
    cmp     x7, x9
    b.ne    .Lformat
    ldrb    w7, [x5, #10]
    cbnz    w7, .Lformat
    load_u24 w7, x5, 11, w8
    sub     x9, x6, #14
    cmp     x7, x9
    b.ne    .Lformat
    add     x10, x5, #14
    mov     x11, #0
    mov     x12, #0
.Lcert_entry:
    add     x11, x11, #1
    cmp     x11, #4
    b.hi    .Lformat
    subs    x9, x9, #5
    b.lo    .Lformat
    load_u24 w7, x10, 0, w8
    cbz     x7, .Lformat
    cmp     x7, #32768
    b.hi    .Lformat
    subs    x9, x9, x7
    b.lo    .Lformat
    add     x12, x12, x7
    cmp     x12, #49152
    b.hi    .Lformat
    add     x10, x10, x7
    ldrb    w7, [x10, #3]
    ldrb    w8, [x10, #4]
    orr     w7, w7, w8
    cbnz    w7, .Lformat
    add     x10, x10, #5
    cbnz    x9, .Lcert_entry

    sub     sp, sp, #F_FRAME
    stp     x29, x30, [sp]
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    ldr     x20, [x19, #FLIGHT_TRANSCRIPT]
    ldr     x21, [x19, #FLIGHT_TRANSCRIPT_LEN]
    add     x23, x20, x21        // first new transcript byte
    mov     x22, x6              // count of bytes appended
    mov     x0, x23
    mov     x1, x5
    mov     x2, x22
    bl      .Lcopy

    // RFC 9846 section 4.5.2: sign Hash(prefix || Transcript-Hash).
    add     x0, sp, #F_SIGN_INPUT
    adrp    x1, .Lcv_prefix
    add     x1, x1, :lo12:.Lcv_prefix
    mov     x2, #CV_PREFIX_BYTES
    bl      .Lcopy
    add     x0, sp, #(F_SIGN_INPUT + CV_PREFIX_BYTES)
    mov     x1, x20
    add     x2, x21, x22
    bl      arm_sha256_digest
    cbnz    x0, .Lrollback
    add     x0, sp, #F_HASH
    add     x1, sp, #F_SIGN_INPUT
    mov     x2, #(CV_PREFIX_BYTES + 32)
    bl      arm_sha256_digest
    cbnz    x0, .Lrollback
    add     x0, sp, #F_HASH
    ldr     x1, [x19, #FLIGHT_SCALAR]
    add     x2, sp, #F_RAW
    bl      k18_p256_sign_hash
    cbnz    x0, .Lrollback
    add     x0, sp, #F_RAW
    add     x1, sp, #(F_CV + 8)
    mov     x2, #K18_ECDSA_DER_MAX_BYTES
    add     x3, sp, #F_DER_LEN
    bl      k18_ecdsa_der_encode
    cbnz    x0, .Lrollback
    ldr     x24, [sp, #F_DER_LEN]
    add     x1, sp, #F_CV
    mov     w9, #15
    str     w9, [x1]             // CertificateVerify, length high bytes zero
    add     w9, w24, #4
    strb    w9, [x1, #3]
    mov     w9, #K18_TLS13_SIG_ECDSA_P256_SHA256
    rev16   w9, w9
    strh    w9, [x1, #4]
    strb    wzr, [x1, #6]
    strb    w24, [x1, #7]
    add     x2, x24, #8
    add     x0, x23, x22
    add     x22, x22, x2
    bl      .Lcopy

    add     x0, sp, #F_HASH
    mov     x1, x20
    add     x2, x21, x22
    bl      arm_sha256_digest
    cbnz    x0, .Lrollback
    add     x0, sp, #(F_FINISHED + 4)
    mov     x1, #K18_TLS13_FINISHED_BYTES
    ldp     x2, x3, [x19, #FLIGHT_FINISHED_KEY]
    add     x4, sp, #F_HASH
    mov     x5, #32
    bl      k18_tls13_server_finished
    cbnz    x0, .Lrollback
    add     x1, sp, #F_FINISHED
    mov     w9, #20
    str     w9, [x1]
    mov     w9, #K18_TLS13_FINISHED_BYTES
    strb    w9, [x1, #3]
    add     x0, x23, x22
    mov     x2, #(4 + K18_TLS13_FINISHED_BYTES)
    add     x22, x22, x2
    bl      .Lcopy
    // All fallible operations have completed. Publish exact flight and length.
    ldr     x0, [x19, #FLIGHT_OUTPUT]
    mov     x1, x23
    mov     x2, x22
    bl      .Lcopy
    add     x9, x21, x22
    str     x9, [x19, #FLIGHT_TRANSCRIPT_LEN]
    mov     x1, x22
    mov     x0, #FLIGHT_OK
    b       .Lwipe
.Lrollback:
    strb    wzr, [x23], #1
    subs    x22, x22, #1
    b.ne    .Lrollback
    mov     x1, xzr
    mov     x0, #FLIGHT_CRYPTO
.Lwipe:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     x9, sp, #F_FRAME
    sub     sp, x9, #FLIGHT_STACK
    mov     x9, sp
    mov     x10, #(FLIGHT_STACK / 16)
1:  stp     xzr, xzr, [x9], #16
    subs    x10, x10, #1
    b.ne    1b
    mov     sp, x9
    .irp reg,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17
    mov     x\reg, xzr
    .endr
    ret
.Lcopy:
    ldrb    w9, [x1], #1
    strb    w9, [x0], #1
    subs    x2, x2, #1
    b.ne    .Lcopy
    ret
.Largument:
    mov     x0, #FLIGHT_ARGUMENT
    b       .Lerror
.Llength:
    mov     x0, #FLIGHT_LENGTH
    b       .Lerror
.Loverlap:
    mov     x0, #FLIGHT_OVERLAP
    b       .Lerror
.Lformat:
    mov     x0, #FLIGHT_FORMAT
    b       .Lerror
.Lcapacity:
    mov     x0, #FLIGHT_CAPACITY
.Lerror:
    mov     x1, xzr
    ret
.size k18_tls13_server_flight, .-k18_tls13_server_flight

.section .note.GNU-stack,"",%progbits
