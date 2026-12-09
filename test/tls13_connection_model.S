// SPDX-License-Identifier: Apache-2.0
#include "tls13_connection.inc"
#include "tls13_record_aead_abi.inc"
#include "conn_identity.inc"

.section .rodata,"a"
#include "conn_vectors.inc"
.equ empty, 0
.equ empty_len, 0

.section .text.boot,"ax"
.macro stage label
    .pushsection .rodata,"a"
1:  .asciz "\label\n"
    .popsection
    adr     x28, 1b
.endm
.macro check status, event
    cmp     x0, #\status
    b.ne    fail
    cmp     x2, #\event
    b.ne    fail
.endm
.macro initialize
    stage init
    adr     x0, ctx
    adr     x1, k18_tls_ee_cert_flight
    ldr     x2, =K18_TLS_EE_CERT_FLIGHT_BYTES
    adr     x3, k18_tls_p256_private_scalar_be
    mov     x4, #100
    bl      k18_tls13_connection_init
    check   0, CONN_NONE
    cbnz    x1, fail
.endm
.macro io op, input, expected, status, event, cap=CONN_MAX_OUTPUT
    stage \op\()_\input\()_\status
    adr     x0, ctx
    adr     x1, \input
    ldr     x2, =\input\()_len
    adr     x3, output
    mov     w9, #0x5a
    strb    w9, [x3]
    ldr     x4, =\cap
    mov     x5, #50
    bl      k18_tls13_connection_\op
    check   \status, \event
    .if (\event == CONN_FATAL_WIRE)
    cbz     x1, fail
    .else
    ldr     x9, =\expected\()_len
    cmp     x9, x1
    b.ne    fail
    .if \expected\()_len
    adr     x0, \expected
    adr     x1, output
    bl      compare
    .else
    adr     x0, output
    ldrb    w9, [x0]
    cmp     w9, #0x5a
    b.ne    fail
    .endif
    .endif
.endm
.macro snapshot dest, source
    adr     x0, \dest
    adr     x1, \source
    mov     x2, #CONN_BYTES
1:  ldp     x9, x10, [x1], #16
    stp     x9, x10, [x0], #16
    subs    x2, x2, #16
    b.ne    1b
.endm
.macro wiped
    adr     x0, ctx
    mov     x1, #CONN_BYTES
1:  ldp     x9, x10, [x0], #16
    orr     x9, x9, x10
    cbnz    x9, fail
    subs    x1, x1, #16
    b.ne    1b
.endm
.macro invalid state, data, status, event=CONN_NONE
    snapshot ctx, \state
    stage invalid_\data
    adr     x0, ctx
    adr     x1, \data
    ldr     x2, =\data\()_len
    adr     x3, output
    ldr     x4, =CONN_MAX_OUTPUT
    mov     x5, #50
    bl      k18_tls13_connection_input
    .if (\status == CONN_PROTOCOL) || (\status == CONN_LIMIT) || (\event == CONN_FATAL_WIRE)
    check   \status, CONN_FATAL_WIRE
    cbz     x1, fail
    .else
    check   \status, CONN_NONE
    cbnz    x1, fail
    .endif
    wiped
.endm

.macro shutdown expected
    stage shutdown_\expected
    adr     x0, ctx
    adr     x1, output
    mov     x2, #CONN_MAX_OUTPUT
    mov     x3, #99
    bl      k18_tls13_connection_shutdown
    check   0, CONN_WIRE
    cmp     x1, #\expected\()_len
    b.ne    fail
    mov     x9, x1
    adr     x0, output
    adr     x1, \expected
    bl      compare
    wiped
.endm

.macro io_args
    adr     x0, ctx
    adr     x1, direct_app_in
    mov     x2, #direct_app_in_len
    adr     x3, output
    mov     x4, #CONN_MAX_OUTPUT
    mov     x5, #50
.endm
.macro rejected_args
    bl      k18_tls13_connection_input
    check   CONN_ARGUMENT, CONN_NONE
    cbnz    x1, fail
.endm

.global _start
_start:
    msr     daifset, #15
    ldr     x9, =conn_stack_top
    mov     sp, x9
    initialize
    io input, ch_a, empty, 0, CONN_NONE
    io input, ch_b, direct_flight, 0, CONN_WIRE
    snapshot waiting, ctx
    stage direct_finished_hash
    adr     x0, ctx+C_DIGEST
    adr     x1, direct_hash
    mov     x9, #32
    bl      compare
    io input, ccs, empty, 0, CONN_NONE
    io input, direct_fin_a, empty, 0, CONN_NONE
    io input, direct_fin_b, empty, 0, CONN_ESTABLISHED
    snapshot active, ctx
    io input, direct_app_in, request, 0, CONN_DATA
    io output, response, direct_app_out, 0, CONN_WIRE
    // Replay a previously accepted application record.
    io input, direct_app_in, empty, CONN_CRYPTO, CONN_NONE
    wiped
    io input, direct_app_in, empty, CONN_STATE, CONN_NONE
    io output, response, empty, CONN_STATE, CONN_NONE

    invalid waiting, direct_bad_finished, CONN_CRYPTO, CONN_FATAL_WIRE
    invalid waiting, direct_duplicate, CONN_PROTOCOL
    invalid waiting, direct_bad_tag, CONN_CRYPTO
    invalid waiting, direct_early_app, CONN_PROTOCOL
    invalid active, direct_repeated, CONN_PROTOCOL
    snapshot ctx, waiting
    io output, response, empty, CONN_STATE, CONN_NONE
    wiped
    snapshot ctx, active
    io input, direct_app_in, request, 0, CONN_DATA
    io input, direct_close1, empty, CONN_OK, CONN_PEER_CLOSED
    io input, direct_app_in, empty, CONN_OK, CONN_NONE
    io output, response, direct_app_out, 0, CONN_WIRE
    shutdown direct_shutdown1
    snapshot ctx, active
    io input, direct_cancel, empty, CONN_OK, CONN_NONE
    io input, direct_close1, empty, CONN_OK, CONN_PEER_CLOSED
    shutdown direct_shutdown
    snapshot ctx, waiting
    io input, direct_hs_cancel, empty, CONN_OK, CONN_NONE
    io input, direct_hs_close1, empty, CONN_OK, CONN_PEER_CLOSED
    shutdown direct_shutdown
    snapshot ctx, waiting
    io input, direct_hs_cancel, empty, CONN_OK, CONN_NONE
    io input, direct_hs_close1, empty, CONN_OK, CONN_PEER_CLOSED
    io output, response, empty, CONN_STATE, CONN_NONE
    wiped
    invalid active, direct_fatal, CONN_PROTOCOL
    invalid active, direct_unknown, CONN_PROTOCOL
    invalid active, direct_short_alert, CONN_PROTOCOL
    snapshot ctx, active
    io input, direct_full_in, full_record, 0, CONN_DATA
    io output, full_record, direct_full_out, 0, CONN_WIRE
    shutdown direct_shutdown1

    stage argument_bounds
    snapshot ctx, active
    io_args
    mov     x0, #-16
    rejected_args
    io_args
    add     x1, x0, #C_APP_TX
    rejected_args
    io_args
    sub     x3, x0, #1
    rejected_args
    io_args
    mov     x1, #-8
    rejected_args
    io_args
    mov     x3, #-8
    rejected_args
    io_args
    sub     x3, sp, #CONN_STACK
    rejected_args
    adr     x0, ctx
    adr     x1, k18_tls_ee_cert_flight
    ldr     x2, =K18_TLS_EE_CERT_FLIGHT_BYTES
    add     x3, x0, #CONN_BYTES
    sub     x3, x3, #1               // scalar aliases final byte of live context
    mov     x4, #100
    bl      k18_tls13_connection_init
    check   CONN_ARGUMENT, CONN_NONE
    adr     x0, ctx
    adr     x1, active
    mov     x9, #CONN_BYTES
    bl      compare

    stage last_permitted
    adr     x9, ctx+C_APP_RX+K18_TLS13_AEAD_SEQ
    ldr     x10, =(CONN_RECORD_LIMIT-1)
    str     x10, [x9]
    adr     x9, ctx+C_APP_TX+K18_TLS13_AEAD_SEQ
    str     x10, [x9]
    io input, direct_in_last, request, 0, CONN_DATA
    io output, response, direct_out_last, 0, CONN_WIRE
    io output, response, empty, CONN_LIMIT, CONN_NONE
    wiped
    stage budget_rx
    snapshot ctx, active
    adr     x9, ctx+C_APP_RX+K18_TLS13_AEAD_SEQ
    mov     x10, #CONN_RECORD_LIMIT
    str     x10, [x9]
    io input, direct_app_in, empty, CONN_LIMIT, CONN_FATAL_WIRE
    wiped
    snapshot ctx, active
    adr     x9, ctx+C_APP_TX+K18_TLS13_AEAD_SEQ
    mov     x10, #-1
    str     x10, [x9]
    io output, response, empty, CONN_LIMIT, CONN_NONE
    wiped
    snapshot ctx, active
    io input, direct_app_in, empty, CONN_LIMIT, CONN_NONE, 1
    wiped
    snapshot ctx, waiting
    adr     x9, ctx+C_RECORDS
    mov     w10, #CONN_MAX_HANDSHAKE_RECORDS
    str     x10, [x9]
    io input, ccs, empty, CONN_LIMIT, CONN_FATAL_WIRE
    wiped

    initialize
    io input, initial, retry, 0, CONN_WIRE
    snapshot retrying, ctx
    io input, ccs, empty, 0, CONN_NONE
    io input, ch, retried_flight, 0, CONN_WIRE
    stage retry_finished_hash
    adr     x0, ctx+C_DIGEST
    adr     x1, retried_hash
    mov     x9, #32
    bl      compare
    io input, retried_finished, empty, 0, CONN_ESTABLISHED
    io output, response, retried_app_out, 0, CONN_WIRE
    io input, retried_app_in, request, 0, CONN_DATA
    adr     x0, ctx
    bl      k18_tls13_connection_close
    check   0, CONN_CLOSED
    wiped
    initialize
    io input, empty_share, retry, 0, CONN_WIRE
    io input, ch, empty_flight, 0, CONN_WIRE
    io input, empty_finished, empty, 0, CONN_ESTABLISHED
    initialize
    io input, omitted_share, empty, CONN_PROTOCOL, CONN_FATAL_WIRE
    wiped
    invalid retrying, moved_share, CONN_PROTOCOL
    invalid retrying, changed, CONN_PROTOCOL
    invalid retrying, initial, CONN_PROTOCOL
    invalid retrying, extra_shares, CONN_PROTOCOL

    // HRR leaves both directions in the plaintext epoch. Closure preserves
    // the ability to send the server's own plaintext close_notify only.
    snapshot ctx, retrying
    io input, plain_cancel, empty, CONN_OK, CONN_NONE
    io input, plain_close, empty, CONN_OK, CONN_PEER_CLOSED
    io input, ch, empty, CONN_OK, CONN_NONE
    shutdown plain_close
    snapshot ctx, retrying
    io input, plain_close, empty, CONN_OK, CONN_PEER_CLOSED
    io output, response, empty, CONN_STATE, CONN_NONE
    wiped
    snapshot ctx, retrying
    io input, plain_close, empty, CONN_OK, CONN_PEER_CLOSED
    stage short_plaintext_shutdown
    adr     x0, ctx
    adr     x1, output
    mov     x2, #6
    mov     x3, #99
    bl      k18_tls13_connection_shutdown
    check   CONN_LIMIT, CONN_NONE
    cbnz    x1, fail
    adr     x9, output
    ldrb    w9, [x9]
    cmp     w9, #0x5a
    b.ne    fail
    wiped
    snapshot ctx, retrying
    io input, plain_cancel, empty, CONN_OK, CONN_NONE
    io input, ch, empty, CONN_PROTOCOL, CONN_FATAL_WIRE
    wiped
    snapshot ctx, retrying
    io input, ch_a, empty, CONN_OK, CONN_NONE
    io input, plain_close, empty, CONN_PROTOCOL, CONN_FATAL_WIRE
    wiped
    invalid retrying, plain_fatal, CONN_PROTOCOL
    invalid retrying, plain_short, CONN_PROTOCOL
    invalid retrying, plain_bad_len, CONN_PROTOCOL
    invalid waiting, plain_cancel, CONN_PROTOCOL
    invalid active, plain_close, CONN_PROTOCOL

    stage deadline
    snapshot ctx, waiting
    adr     x0, ctx
    mov     x1, #99
    bl      k18_tls13_connection_tick
    check   0, CONN_NONE
    adr     x0, ctx
    mov     x1, #100
    bl      k18_tls13_connection_tick
    check   CONN_TIMEOUT, CONN_NONE
    wiped
    initialize
    stage deadline_refresh
    adr     x0, ctx
    mov     x1, #200
    mov     x2, #50
    bl      k18_tls13_connection_set_deadline
    check   0, CONN_NONE
    adr     x9, ctx
    ldr     x9, [x9, #C_DEADLINE]
    cmp     x9, #200
    b.ne    fail
    stage deadline_reject_past
    adr     x0, ctx
    mov     x1, #50
    mov     x2, #50
    bl      k18_tls13_connection_set_deadline
    check   CONN_ARGUMENT, CONN_NONE
    adr     x9, ctx
    ldr     x9, [x9, #C_DEADLINE]
    cmp     x9, #200
    b.ne    fail
    stage deadline_cannot_revive
    adr     x0, ctx
    mov     x1, #300
    mov     x2, #200
    bl      k18_tls13_connection_set_deadline
    check   CONN_TIMEOUT, CONN_NONE
    wiped
    initialize
    io input, bad_frame, empty, CONN_PROTOCOL, CONN_FATAL_WIRE
    wiped
    initialize
    io input, bad_padding, empty, CONN_PROTOCOL, CONN_FATAL_WIRE
    wiped
    initialize
    io input, bad_modes, empty, CONN_PROTOCOL, CONN_FATAL_WIRE
    wiped
    initialize
    io input, low_order, empty, CONN_CRYPTO, CONN_NONE
    wiped
    initialize
    io input, initial, empty, CONN_LIMIT, CONN_NONE, 1
    wiped
    initialize
    adr     x9, fail_rng
    mov     w10, #1
    strb    w10, [x9]
    io input, ch, empty, CONN_CRYPTO, CONN_NONE
    wiped

    mov     x0, #4
    adr     x1, pass
    hlt     #0xf000
    adr     x1, good
    b       semiexit
fail:
    mov     x20, x0
    mov     x21, x1
    mov     x22, x2
    mov     x23, x9
    mov     x24, x10
    mov     x25, x11
    mov     x0, #4
    mov     x1, x28
    hlt     #0xf000
    mov     x0, x20
    bl      print_hex
    mov     x0, x21
    bl      print_hex
    mov     x0, x22
    bl      print_hex
    mov     x0, x23
    bl      print_hex
    mov     x0, x24
    bl      print_hex
    mov     x0, x25
    bl      print_hex
    adr     x1, bad
    b       semiexit
print_hex:
    adr     x1, hexbuf
    adr     x9, hexdigits
    mov     x10, #16
1:  ror     x0, x0, #60
    and     x11, x0, #15
    ldrb    w11, [x9, x11]
    strb    w11, [x1], #1
    subs    x10, x10, #1
    b.ne    1b
    mov     w11, #10
    strb    w11, [x1]
    adr     x1, hexbuf
    mov     x0, #4
    hlt     #0xf000
    ret
semiexit:
    mov     x0, #0x20
    hlt     #0xf000
compare:
    ldrb    w10, [x0], #1
    ldrb    w11, [x1], #1
    cmp     w10, w11
    b.ne    fail
    subs    x9, x9, #1
    b.ne    compare
    ret

// Deterministic entropy only in this isolated ELF. The P-256 signing code,
// X25519 ladder, transcript, schedules, and record AEAD are the real routines.
.global k18_random_bytes
k18_random_bytes:
    adr     x9, fail_rng
    ldrb    w9, [x9]
    cbnz    w9, 3f
    cmp     x1, #64
    b.ne    fail
    adr     x9, ctx+C_RANDOM
    cmp     x9, x0
    b.ne    2f
    mov     x9, #0
1:  strb    w9, [x0, x9]
    add     x9, x9, #1
    cmp     x9, #64
    b.lo    1b
    mov     x0, #0
    ret
2:  stp     xzr, xzr, [x0]
    stp     xzr, xzr, [x0, #16]
    stp     xzr, xzr, [x0, #32]
    stp     xzr, xzr, [x0, #48]
    mov     w9, #37
    strb    w9, [x0, #31]
    strb    w9, [x0, #63]
    mov     x0, #0
    ret
3:  mov     x0, #1
    ret

.section .rodata,"a"
hexdigits: .ascii "0123456789abcdef"
pass: .asciz "TLS13_CONNECTION_MODEL_PASS\n"
.balign 8
good: .xword 0x20026,0
bad: .xword 0x20026,1
.section .bss,"aw",%nobits
.balign 16
ctx:      .skip CONN_BYTES
waiting:  .skip CONN_BYTES
active:   .skip CONN_BYTES
retrying: .skip CONN_BYTES
output:   .skip CONN_MAX_OUTPUT
fail_rng: .skip 1
hexbuf: .skip 18
.balign 16
conn_stack: .skip CONN_STACK
conn_stack_top:
.section .note.GNU-stack,"",%progbits
