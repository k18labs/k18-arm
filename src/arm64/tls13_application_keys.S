// SPDX-License-Identifier: Apache-2.0
#include "tls13_application_keys_abi.inc"

.equ APP_DERIVED, 48
.equ APP_MASTER,  APP_DERIVED + 32
.equ APP_RESULT,  APP_MASTER + 32
.equ APP_FRAME,   (APP_RESULT + K18_TLS13_APP_BYTES + 15) & ~15

.section .text.tls13_application_keys,"ax"
.balign 4
.global k18_tls13_application_keys
.type k18_tls13_application_keys,%function
k18_tls13_application_keys:
    cbz     x0, .Largument
    cbz     x2, .Largument
    cbz     x4, .Largument
    cmp     x3, #32
    b.ne    .Llength
    cmp     x5, #32
    b.ne    .Llength
    cmp     x1, #K18_TLS13_APP_BYTES
    b.lo    .Lcapacity
    adds    xzr, x0, x1
    b.cs    .Largument
    add     x6, x0, #K18_TLS13_APP_BYTES
    adds    x7, x2, #32
    b.cs    .Largument
    adds    x8, x4, #32
    b.cs    .Largument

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
    mov     x10, #K18_TLS13_APP_STACK
    subs    x10, x9, x10
    b.lo    .Largument
    reject_intersection x0, x6, x10, x9
    reject_intersection x2, x7, x10, x9
    reject_intersection x4, x8, x10, x9

    sub     sp, sp, #APP_FRAME
    stp     x29, x30, [sp]
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x4
    add     x21, sp, #APP_RESULT

    // x2 is the input secret; x5 is the context pointer.
.macro expand dest, offset, size, label, context_size
    add     x0, \dest, #\offset
    mov     x1, #\size
    adrp    x3, .L\label
    add     x3, x3, :lo12:.L\label
    mov     x4, #(.L\label\()_end - .L\label)
    mov     x6, #\context_size
    mov     x7, x1
    bl      k18_tls13_hkdf_expand_label
    cbnz    x0, .Lcrypto
.endm
    adrp    x5, .Lempty_hash
    add     x5, x5, :lo12:.Lempty_hash
    expand  sp, APP_DERIVED, 32, derived, 32

    add     x0, sp, #APP_MASTER
    add     x1, sp, #APP_DERIVED
    mov     x2, #32
    adrp    x3, .Lzero_ikm
    add     x3, x3, :lo12:.Lzero_ikm
    mov     x4, #32
    bl      k18_hkdf_sha256_extract
    cbnz    x0, .Lcrypto

.macro direction label, traffic, key, iv
    add     x2, sp, #APP_MASTER
    mov     x5, x20
    expand  x21, \traffic, 32, \label, 32
    add     x2, x21, #\traffic
    mov     x5, xzr
    expand  x21, \key, 16, key, 0
    add     x2, x21, #\traffic
    mov     x5, xzr
    expand  x21, \iv, 12, iv, 0
.endm
    direction client, K18_TLS13_APP_CLIENT_TRAFFIC, K18_TLS13_APP_CLIENT_KEY, K18_TLS13_APP_CLIENT_IV
    direction server, K18_TLS13_APP_SERVER_TRAFFIC, K18_TLS13_APP_SERVER_KEY, K18_TLS13_APP_SERVER_IV

    mov     x9, #K18_TLS13_APP_BYTES
1:  ldrb    w10, [x21], #1
    strb    w10, [x19], #1
    subs    x9, x9, #1
    b.ne    1b
    mov     w0, #K18_TLS13_APP_OK
    b       .Lwipe
.Lcrypto:
    mov     w0, #K18_TLS13_APP_CRYPTO
.Lwipe:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    // Reclaim the callees' frames before erasing the entire reservation.
    mov     x9, #(K18_TLS13_APP_STACK - APP_FRAME)
    sub     sp, sp, x9
    mov     x9, sp
    mov     x10, #(K18_TLS13_APP_STACK / 16)
1:  stp     xzr, xzr, [x9], #16
    subs    x10, x10, #1
    b.ne    1b
    mov     sp, x9
    .irp reg,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17
    mov     x\reg, xzr
    .endr
    ret
.Largument:
    mov     w0, #K18_TLS13_APP_ARGUMENT
    ret
.Llength:
    mov     w0, #K18_TLS13_APP_LENGTH
    ret
.Lcapacity:
    mov     w0, #K18_TLS13_APP_CAPACITY
    ret
.Loverlap:
    mov     w0, #K18_TLS13_APP_OVERLAP
    ret
.size k18_tls13_application_keys, .-k18_tls13_application_keys

.section .rodata.tls13_application_keys,"a"
.Lzero_ikm:   .zero 32
.Lempty_hash: .byte 0xe3,0xb0,0xc4,0x42,0x98,0xfc,0x1c,0x14,0x9a,0xfb,0xf4,0xc8,0x99,0x6f,0xb9,0x24
              .byte 0x27,0xae,0x41,0xe4,0x64,0x9b,0x93,0x4c,0xa4,0x95,0x99,0x1b,0x78,0x52,0xb8,0x55
.Lderived:    .ascii "derived"
.Lderived_end:
.Lclient:     .ascii "c ap traffic"
.Lclient_end:
.Lserver:     .ascii "s ap traffic"
.Lserver_end:
.Lkey:        .ascii "key"
.Lkey_end:
.Liv:         .ascii "iv"
.Liv_end:

.section .note.GNU-stack,"",%progbits
