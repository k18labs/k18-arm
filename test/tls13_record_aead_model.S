// SPDX-License-Identifier: Apache-2.0
#include "tls13_record_aead_abi.inc"

.section .text.boot,"ax"
.macro seal_args
    ldr     x0, =ctx
    ldr     x1, =finished
    mov     x2, #36
    ldr     x3, =wire
    mov     x4, #58
    mov     x5, #22
    mov     x6, #0
.endm
.macro open_args source=wire, count=58
    ldr     x0, =ctx
    ldr     x1, =\source
    mov     x2, #\count
    ldr     x3, =output
    mov     x4, #36
.endm
.macro set_seq value
    ldr     x9, =ctx
    mov     x10, #\value
    str     x10, [x9, #K18_TLS13_AEAD_SEQ]
.endm
.macro check_seq value
    ldr     x9, =ctx
    ldr     x10, [x9, #K18_TLS13_AEAD_SEQ]
    mov     x11, #\value
    cmp     x10, x11
    b.ne    fail
.endm
.macro failed status
    cmp     x0, #\status
    b.ne    fail
    cbnz    x1, fail
    cbnz    x2, fail
.endm
.macro success size, type
    cbnz    x0, fail
    mov     x9, #\size
    cmp     x1, x9
    b.ne    fail
    cmp     x2, #\type
    b.ne    fail
.endm
.macro malformed source
    open_args \source, 25
    bl      k18_tls13_record_open
    failed  K18_TLS13_AEAD_FORMAT
    check_seq 0
    bl      check_output_sentinel
.endm
.global _start
_start:
    msr     daifset, #15
    ldr     x9, =stack_top
    mov     sp, x9
    mov     x28, #1                   // failure stage, preserved across calls

    // RFC 8448 §3 client Finished, with the published key and IV.
    seal_args
    bl      k18_tls13_record_seal
    success 58, 22
    check_seq 1
    ldr     x0, =wire
    ldr     x1, =finished_wire
    mov     x2, #58
    bl      check_equal
    bl      check_stack
    mov     x28, #2
    set_seq 0
    open_args
    bl      k18_tls13_record_open
    success 36, 22
    check_seq 1
    ldr     x0, =output
    ldr     x1, =finished
    mov     x2, #36
    bl      check_equal

    // Sequence one changes the nonce. Recover trailing zero content bytes.
    mov     x28, #3
    seal_args
    ldr     x1, =app
    mov     x2, #3
    mov     x4, #29
    mov     x5, #23
    mov     x6, #4
    bl      k18_tls13_record_seal
    success 29, 23
    check_seq 2
    ldr     x0, =wire
    ldr     x1, =padded_wire
    mov     x2, #29
    bl      check_equal
    mov     x28, #4
    set_seq 1
    open_args wire, 29
    mov     x4, #3
    bl      k18_tls13_record_open
    success 3, 23
    check_seq 2
    ldr     x0, =output
    ldr     x1, =app
    mov     x2, #3
    bl      check_equal

    // Wrong sequence, all sixteen tag positions, and modified ciphertext.
    mov     x28, #5
    ldr     x9, =output
    mov     x10, #36
    mov     w11, #0xa5
1:  strb    w11, [x9], #1
    subs    x10, x10, #1
    b.ne    1b
    open_args wire, 29
    bl      k18_tls13_record_open
    failed  K18_TLS13_AEAD_AUTH
    check_seq 2
    bl      check_output_sentinel
    set_seq 1
    mov     x26, #12                  // final ciphertext byte, then 16 tag bytes
.Ltamper:
    mov     x28, #6
    ldr     x25, =wire
    ldrb    w24, [x25, x26]
    eor     w9, w24, #1
    strb    w9, [x25, x26]
    // Dirty the private stack region so a partial cleanup is observable.
    mov     x10, #K18_TLS13_AEAD_STACK
    sub     x9, sp, x10
    mov     w11, #0x7e
2:  strb    w11, [x9], #1
    subs    x10, x10, #1
    b.ne    2b
    open_args wire, 29
    bl      k18_tls13_record_open
    failed  K18_TLS13_AEAD_AUTH
    bl      check_stack
    bl      check_output_sentinel
    check_seq 1
    strb    w24, [x25, x26]
    add     x26, x26, #1
    cmp     x26, #29
    b.lo    .Ltamper

    mov     x28, #7
    set_seq 0
    malformed all_zero
    malformed invalid_type
    malformed empty_handshake
    malformed short_alert

    // Valid authentication, insufficient caller capacity.
    mov     x28, #8
    open_args finished_wire
    mov     x4, #35
    bl      k18_tls13_record_open
    failed  K18_TLS13_AEAD_CAPACITY
    check_seq 0
    bl      check_output_sentinel
    bl      check_stack
    seal_args
    mov     x4, #57
    bl      k18_tls13_record_seal
    failed  K18_TLS13_AEAD_CAPACITY
    check_seq 0
    ldr     x0, =wire
    ldr     x1, =padded_wire
    mov     x2, #29
    bl      check_equal

    // Framing and size bounds, including uint64 padding overflow.
    mov     x28, #9
    open_args finished_wire, 57
    bl      k18_tls13_record_open
    failed  K18_TLS13_AEAD_LENGTH
    open_args wire, 29
    mov     w9, #22
    strb    w9, [x1]
    bl      k18_tls13_record_open
    failed  K18_TLS13_AEAD_FORMAT
    open_args wire, K18_TLS13_AEAD_MAX_WIRE+1
    bl      k18_tls13_record_open
    failed  K18_TLS13_AEAD_LENGTH
    seal_args
    mov     x2, #K18_TLS13_AEAD_MAX_INNER
    bl      k18_tls13_record_seal
    failed  K18_TLS13_AEAD_LENGTH
    seal_args
    mov     x6, #-1
    bl      k18_tls13_record_seal
    failed  K18_TLS13_AEAD_LENGTH
    seal_args
    mov     x2, #0
    bl      k18_tls13_record_seal
    failed  K18_TLS13_AEAD_FORMAT
    check_seq 0

    // Pointer wrap, context/output alias, partial I/O alias, stack overlap.
    mov     x28, #10
    seal_args
    mov     x0, #-8
    bl      k18_tls13_record_seal
    failed  K18_TLS13_AEAD_ARGUMENT
    seal_args
    mov     x1, #-8
    bl      k18_tls13_record_seal
    failed  K18_TLS13_AEAD_ARGUMENT
    seal_args
    mov     x3, #-8
    bl      k18_tls13_record_seal
    failed  K18_TLS13_AEAD_ARGUMENT
    seal_args
    add     x3, x0, #40
    bl      k18_tls13_record_seal
    failed  K18_TLS13_AEAD_OVERLAP
    seal_args
    add     x3, x1, #35
    bl      k18_tls13_record_seal
    failed  K18_TLS13_AEAD_OVERLAP
    open_args finished_wire
    sub     x3, sp, #8192
    bl      k18_tls13_record_open
    failed  K18_TLS13_AEAD_OVERLAP
    check_seq 0

    // Maximum padded record, with empty input and zero-capacity open.
    mov     x28, #11
    seal_args
    mov     x1, xzr
    mov     x2, xzr
    mov     x4, #K18_TLS13_AEAD_MAX_WIRE
    mov     x5, #23
    mov     x6, #K18_TLS13_AEAD_MAX_CONTENT
    bl      k18_tls13_record_seal
    success K18_TLS13_AEAD_MAX_WIRE, 23
    bl      check_stack
    set_seq 0
    open_args wire, K18_TLS13_AEAD_MAX_WIRE
    mov     x3, xzr
    mov     x4, xzr
    bl      k18_tls13_record_open
    success 0, 23
    check_seq 1
    ldr     x9, =wire_guard
    ldrb    w10, [x9]
    cmp     w10, #0x5a
    b.ne    fail

    // Maximum unpadded content, including initialized endpoint bytes.
    mov     x28, #13
    seal_args
    ldr     x1, =long_content
    mov     x2, #K18_TLS13_AEAD_MAX_CONTENT
    mov     x4, #K18_TLS13_AEAD_MAX_WIRE
    mov     x5, #23
    bl      k18_tls13_record_seal
    success K18_TLS13_AEAD_MAX_WIRE, 23
    bl      check_stack
    set_seq 1
    open_args wire, K18_TLS13_AEAD_MAX_WIRE
    ldr     x3, =long_output
    mov     x4, #K18_TLS13_AEAD_MAX_CONTENT
    bl      k18_tls13_record_open
    success K18_TLS13_AEAD_MAX_CONTENT, 23
    bl      check_stack
    ldr     x0, =long_content
    ldr     x1, =long_output
    mov     x2, #K18_TLS13_AEAD_MAX_CONTENT
    bl      check_equal

    // Reach configured limit exactly, then fail both directions.
    mov     x28, #12
    set_seq 1
    seal_args
    mov     x9, #2
    str     x9, [x0, #K18_TLS13_AEAD_LIMIT]
    ldr     x1, =close_notify
    mov     x2, #2
    mov     x5, #21
    mov     x6, #1
    bl      k18_tls13_record_seal
    success 25, 21
    check_seq 2
    set_seq 1
    open_args wire, 25
    bl      k18_tls13_record_open
    success 2, 21
    ldr     x0, =output
    ldr     x1, =close_notify
    mov     x2, #2
    bl      check_equal
    seal_args
    bl      k18_tls13_record_seal
    failed  K18_TLS13_AEAD_SEQUENCE
    open_args wire, 25
    bl      k18_tls13_record_open
    failed  K18_TLS13_AEAD_SEQUENCE
    check_seq 2
    set_seq -1
    open_args wire, 25
    mov     x9, #-1
    str     x9, [x0, #K18_TLS13_AEAD_LIMIT]
    bl      k18_tls13_record_open
    failed  K18_TLS13_AEAD_SEQUENCE
    set_seq K18_TLS13_AEAD_WRITE_LIMIT
    seal_args
    bl      k18_tls13_record_seal
    failed  K18_TLS13_AEAD_SEQUENCE
    check_seq K18_TLS13_AEAD_WRITE_LIMIT

    mov     x0, #4
    ldr     x1, =pass_message
    hlt     #0xf000
    mov     x28, #0
fail:
    mov     x0, #0x20
    ldr     x1, =exit_block
    str     x28, [x1, #8]
    hlt     #0xf000
    b       .

check_output_sentinel:
    ldr     x9, =output
    mov     x10, #36
1:  ldrb    w11, [x9], #1
    cmp     w11, #0xa5
    b.ne    fail
    subs    x10, x10, #1
    b.ne    1b
    ret
check_stack:
    mov     x10, #K18_TLS13_AEAD_STACK
    sub     x9, sp, x10
1:  ldrb    w11, [x9], #1
    cbnz    w11, fail
    subs    x10, x10, #1
    b.ne    1b
    ret
check_equal:
1:  ldrb    w9, [x0], #1
    ldrb    w10, [x1], #1
    cmp     w9, w10
    b.ne    fail
    subs    x2, x2, #1
    b.ne    1b
    ret

.section .rodata
pass_message: .asciz "TLS13_RECORD_AEAD_MODEL_PASS\n"
finished:
    .byte 0x14,0x00,0x00,0x20,0xa8,0xec,0x43,0x6d,0x67,0x76,0x34,0xae
    .byte 0x52,0x5a,0xc1,0xfc,0xeb,0xe1,0x1a,0x03,0x9e,0xc1,0x76,0x94
    .byte 0xfa,0xc6,0xe9,0x85,0x27,0xb6,0x42,0xf2,0xed,0xd5,0xce,0x61
finished_wire:
    .byte 0x17,0x03,0x03,0x00,0x35,0x75,0xec,0x4d,0xc2,0x38,0xcc,0xe6
    .byte 0x0b,0x29,0x80,0x44,0xa7,0x1e,0x21,0x9c,0x56,0xcc,0x77,0xb0
    .byte 0x51,0x7f,0xe9,0xb9,0x3c,0x7a,0x4b,0xfc,0x44,0xd8,0x7f,0x38
    .byte 0xf8,0x03,0x38,0xac,0x98,0xfc,0x46,0xde,0xb3,0x84,0xbd,0x1c
    .byte 0xae,0xac,0xab,0x68,0x67,0xd7,0x26,0xc4,0x05,0x46
app: .byte 1,0,0
close_notify: .byte 1,0
long_content:
    .byte 0x80
    .fill (K18_TLS13_AEAD_MAX_CONTENT-2),1,0xc7
    .byte 0xdd
// Python cryptography AESGCM, RFC 8448 client handshake key and IV.
// Padded application content 01 00 00, seq=1; invalid inner vectors seq=0.
padded_wire:
    .byte 0x17,0x03,0x03,0x00,0x18,0x22,0x4d,0x4a,0x5f,0x00,0x92,0xfa,0x6a
    .byte 0xb8,0xfb,0x12,0xdb,0x59,0xbc,0xb1,0x36,0xa4,0x88,0xda,0x3d,0x5d,0x0c,0xff,0xb1
all_zero:
    .byte 0x17,0x03,0x03,0x00,0x14,0x61,0xec,0x4d,0xe2,0x23,0x3c,0xa1,0x0b
    .byte 0x5a,0xa1,0x2b,0x83,0x87,0x18,0x97,0x6d,0x86,0x9b,0x27,0x9b
invalid_type:
    .byte 0x17,0x03,0x03,0x00,0x14,0x60,0xf8,0x4d,0xe2,0xab,0x17,0x7c,0x31
    .byte 0x63,0xe5,0x1c,0xfe,0x25,0x2d,0xcb,0xfb,0xbf,0x92,0xd7,0x6a
empty_handshake:
    .byte 0x17,0x03,0x03,0x00,0x14,0x77,0xec,0x4d,0xe2,0x51,0x0a,0x0c,0x54
    .byte 0xdf,0x35,0xf1,0x9d,0xf6,0x25,0xb3,0xa5,0x28,0x64,0x04,0x14
short_alert:
    .byte 0x17,0x03,0x03,0x00,0x14,0x63,0xf9,0x4d,0xe2,0x02,0x3f,0x17,0xb4
    .byte 0x55,0xad,0xa8,0xdd,0x00,0x17,0x58,0x6a,0x3c,0x8c,0x5d,0x07
.data
.balign 8
ctx:
    .byte 0xdb,0xfa,0xa6,0x93,0xd1,0x76,0x2c,0x5b,0x66,0x6a,0xf5,0xd9,0x50,0x25,0x8d,0x01
    .byte 0x5b,0xd3,0xc7,0x1b,0x83,0x6e,0x0b,0x76,0xbb,0x73,0x26,0x5f
    .space 4
    .xword 0, 100
exit_block: .xword 0x20026, 0
wire: .space K18_TLS13_AEAD_MAX_WIRE
wire_guard: .byte 0x5a
.bss
output: .space 36
long_output: .space K18_TLS13_AEAD_MAX_CONTENT
.balign 16
stack: .space K18_TLS13_AEAD_STACK
stack_top:
.section .note.GNU-stack,"",%progbits
