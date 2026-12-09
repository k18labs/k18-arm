// SPDX-License-Identifier: Apache-2.0
#include "tls13_schedule_abi.inc"

.equ SCHED_EARLY,  48
.equ SCHED_DERIVED,SCHED_EARLY + 32
.equ SCHED_RESULT, SCHED_DERIVED + 32
.equ SCHED_FRAME,  (SCHED_RESULT + K18_TLS13_SCHED_BYTES + 15) & ~15

.section .text.tls13_schedule,"ax"
.balign 4
.global k18_tls13_handshake_keys
.type k18_tls13_handshake_keys,%function
k18_tls13_handshake_keys:
    cbz     x0, .Largument
    cbz     x2, .Largument
    cbz     x4, .Largument
    cmp     x3, #32
    b.ne    .Llength
    cmp     x5, #32
    b.ne    .Llength
    cmp     x1, #K18_TLS13_SCHED_BYTES
    b.lo    .Lcapacity
    adds    xzr, x0, x1
    b.cs    .Largument
    add     x6, x0, #K18_TLS13_SCHED_BYTES
    adds    x7, x2, #32
    b.cs    .Largument
    adds    x8, x4, #32
    b.cs    .Largument

    // Half-open spans [base, end). Registers hold checked, exclusive ends.
.macro reject_intersection base1, end1, base2, end2
    cmp     \base1, \end2
    b.hs    1f
    cmp     \base2, \end1
    b.lo    .Loverlap
1:
.endm
    reject_intersection x0, x6, x2, x7
    reject_intersection x0, x6, x4, x8
    mov     x9, sp
    mov     x10, #K18_TLS13_SCHED_STACK
    sub     x10, x9, x10
    reject_intersection x0, x6, x10, x9
    reject_intersection x2, x7, x10, x9
    reject_intersection x4, x8, x10, x9

    // Reject the low-order X25519 result with a fixed trip count.
    mov     x6, #32
    mov     w7, wzr
1:  sub     x6, x6, #1
    ldrb    w8, [x2, x6]
    orr     w7, w7, w8
    cbnz    x6, 1b
    cbz     w7, .Lzero_shared

    sub     sp, sp, #SCHED_FRAME
    stp     x29, x30, [sp]
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x2
    mov     x21, x4
    add     x22, sp, #SCHED_RESULT

    // RFC 8446 represents an absent PSK as Hash.length zero bytes.
    add     x0, sp, #SCHED_EARLY
    adrp    x1, .Lzeros
    add     x1, x1, :lo12:.Lzeros
    mov     x2, #32
    mov     x3, x1
    mov     x4, #32
    bl      k18_hkdf_sha256_extract
    cbnz    x0, .Lcrypto

    // Each expansion has fixed label and output sizes. The context for
    // "derived" is SHA-256(""), distinct from the zero-length key/IV context.
.macro expand_label dest, offset, count, secret, secret_offset, label, context_bytes
    add     x0, \dest, #\offset
    mov     x1, #\count
    add     x2, \secret, #\secret_offset
    adrp    x3, .L\label
    add     x3, x3, :lo12:.L\label
    mov     x4, #(.L\label\()_end - .L\label)
    mov     x6, #\context_bytes
    mov     x7, x1
    bl      k18_tls13_hkdf_expand_label
    cbnz    x0, .Lcrypto
.endm
    adrp    x5, .Lempty_hash
    add     x5, x5, :lo12:.Lempty_hash
    expand_label sp, SCHED_DERIVED, 32, sp, SCHED_EARLY, derived, 32

    add     x0, x22, #K18_TLS13_SCHED_HANDSHAKE
    add     x1, sp, #SCHED_DERIVED
    mov     x2, #32
    mov     x3, x20
    mov     x4, #32
    bl      k18_hkdf_sha256_extract
    cbnz    x0, .Lcrypto

.macro direction traffic, finished_key, aes_key, iv, label
    mov     x5, x21
    expand_label x22, \traffic, 32, x22, K18_TLS13_SCHED_HANDSHAKE, \label, 32
    mov     x5, xzr
    expand_label x22, \finished_key, 32, x22, \traffic, finished, 0
    mov     x5, xzr
    expand_label x22, \aes_key, 16, x22, \traffic, key, 0
    mov     x5, xzr
    expand_label x22, \iv, 12, x22, \traffic, iv, 0
.endm
    direction K18_TLS13_SCHED_CLIENT_TRAFFIC, K18_TLS13_SCHED_CLIENT_FINISHED, K18_TLS13_SCHED_CLIENT_KEY, K18_TLS13_SCHED_CLIENT_IV, client
    direction K18_TLS13_SCHED_SERVER_TRAFFIC, K18_TLS13_SCHED_SERVER_FINISHED, K18_TLS13_SCHED_SERVER_KEY, K18_TLS13_SCHED_SERVER_IV, server

    // Publish only after the final expansion has succeeded.
    mov     x9, #K18_TLS13_SCHED_BYTES
1:  ldrb    w10, [x22], #1
    strb    w10, [x19], #1
    subs    x9, x9, #1
    b.ne    1b
    mov     w0, #K18_TLS13_SCHEDULE_OK
    b       .Lwipe
.Lcrypto:
    mov     w0, #K18_TLS13_SCHEDULE_CRYPTO
.Lwipe:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    // Keep the region owned by this call for the duration of its wipe.
    mov     x9, #(K18_TLS13_SCHED_STACK - SCHED_FRAME)
    sub     sp, sp, x9
    mov     x9, sp
    mov     x10, #(K18_TLS13_SCHED_STACK / 16)
1:  stp     xzr, xzr, [x9], #16
    subs    x10, x10, #1
    b.ne    1b
    mov     sp, x9
    // SHA's working words and the publication loop use caller-saved GPRs.
    .irp reg,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17
    mov     x\reg, xzr
    .endr
    ret
.Largument:
    mov     w0, #K18_TLS13_SCHEDULE_ARGUMENT
    ret
.Llength:
    mov     w0, #K18_TLS13_SCHEDULE_LENGTH
    ret
.Lcapacity:
    mov     w0, #K18_TLS13_SCHEDULE_CAPACITY
    ret
.Loverlap:
    mov     w0, #K18_TLS13_SCHEDULE_OVERLAP
    ret
.Lzero_shared:
    mov     w0, #K18_TLS13_SCHEDULE_ZERO_SHARED
    ret
.size k18_tls13_handshake_keys, .-k18_tls13_handshake_keys

.section .rodata.tls13_schedule,"a"
.Lzeros:      .zero 32
.Lempty_hash: .byte 0xe3,0xb0,0xc4,0x42,0x98,0xfc,0x1c,0x14,0x9a,0xfb,0xf4,0xc8,0x99,0x6f,0xb9,0x24
              .byte 0x27,0xae,0x41,0xe4,0x64,0x9b,0x93,0x4c,0xa4,0x95,0x99,0x1b,0x78,0x52,0xb8,0x55
.Lderived:    .ascii "derived"
.Lderived_end:
.Lclient:     .ascii "c hs traffic"
.Lclient_end:
.Lserver:     .ascii "s hs traffic"
.Lserver_end:
.Lfinished:   .ascii "finished"
.Lfinished_end:
.Lkey:        .ascii "key"
.Lkey_end:
.Liv:         .ascii "iv"
.Liv_end:

.section .note.GNU-stack,"",%progbits
