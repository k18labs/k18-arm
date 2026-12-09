// SPDX-License-Identifier: Apache-2.0
#include "tls13_abi.inc"
#include "tls13_server_abi.inc"

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    adrp    x9, test_stack_top
    add     x9, x9, :lo12:test_stack_top
    mov     sp, x9

    // Parse a supported ClientHello with a four-byte legacy session ID.
    ldr     x0, =client_hello
    ldr     x1, =client_hello_length
    ldr     x1, [x1]
    ldr     x2, =view
    bl      k18_tls13_client_hello_parse
    cbnz    x0, .Lfail_parse

    // Build a ServerHello and compare every byte with a fixed wire vector.
    ldr     x0, =view
    ldr     x1, =server_random
    ldr     x2, =server_share
    ldr     x3, =output
    mov     x4, #128
    bl      k18_tls13_server_hello_build
    cbnz    x0, .Lfail_build
    cmp     x1, #94
    b.ne    .Lfail_length
    ldr     x9, =output
    ldr     x10, =expected_server_hello
    mov     x11, #94
.Lcompare_server_hello:
    cbz     x11, .Lserver_hello_equal
    ldrb    w12, [x9], #1
    ldrb    w13, [x10], #1
    cmp     w12, w13
    b.ne    .Lfail_bytes
    sub     x11, x11, #1
    b       .Lcompare_server_hello
.Lserver_hello_equal:

    // Capacity failure must leave the whole output array untouched.
    ldr     x3, =output
    mov     x9, xzr
    mov     x10, #0xa5
.Lfill_sentinel:
    cmp     x9, #128
    b.hs    .Lsentinel_ready
    strb    w10, [x3, x9]
    add     x9, x9, #1
    b       .Lfill_sentinel
.Lsentinel_ready:
    ldr     x0, =view
    ldr     x1, =server_random
    ldr     x2, =server_share
    ldr     x3, =output
    mov     x4, #93
    bl      k18_tls13_server_hello_build
    cmp     x0, #K18_TLS13_SERVER_ERR_CAPACITY
    b.ne    .Lfail_capacity_status
    ldr     x9, =output
    mov     x10, #128
.Lcheck_capacity_sentinel:
    cbz     x10, .Lcapacity_sentinel_ok
    ldrb    w11, [x9], #1
    cmp     w11, #0xa5
    b.ne    .Lfail_capacity_write
    sub     x10, x10, #1
    b       .Lcheck_capacity_sentinel
.Lcapacity_sentinel_ok:

    // Retry views request HRR and leave output untouched.
    ldr     x0, =client_hello_empty_share
    ldr     x1, =client_hello_empty_share_length
    ldr     x1, [x1]
    ldr     x2, =view
    bl      k18_tls13_client_hello_parse
    cmp     x0, #K18_TLS13_RETRY
    b.ne    .Lfail_parse_retry
    ldr     x0, =view
    ldr     x1, =server_random
    ldr     x2, =server_share
    ldr     x3, =output
    mov     x4, #128
    bl      k18_tls13_server_hello_build
    cmp     x0, #K18_TLS13_SERVER_RETRY
    b.ne    .Lfail_retry

    // A descriptor with output overlapping an input is rejected before writes.
    ldr     x0, =client_hello
    ldr     x1, =client_hello_length
    ldr     x1, [x1]
    ldr     x2, =view
    bl      k18_tls13_client_hello_parse
    cbnz    x0, .Lfail_parse
    ldr     x0, =view
    ldr     x1, =server_random
    ldr     x2, =server_share
    ldr     x3, =server_random
    mov     x4, #128
    bl      k18_tls13_server_hello_build
    cmp     x0, #K18_TLS13_SERVER_ERR_ALIAS
    b.ne    .Lfail_alias
    ldr     x9, =server_random
    mov     x10, #32
.Lcheck_random_untouched:
    cbz     x10, .Lrandom_untouched
    ldrb    w11, [x9], #1
    cmp     w11, #0x33
    b.ne    .Lfail_alias_write
    sub     x10, x10, #1
    b       .Lcheck_random_untouched
.Lrandom_untouched:

    // Output may not overwrite any ClientHello bytes needed by the transcript.
    ldr     x0, =view
    ldr     x1, =server_random
    ldr     x2, =server_share
    ldr     x3, =client_hello
    mov     x4, #128
    bl      k18_tls13_server_hello_build
    cmp     x0, #K18_TLS13_SERVER_ERR_ALIAS
    b.ne    .Lfail_body_alias

    // Reject a corrupted/unsupported cipher-suite view before writing output.
    ldr     x0, =client_hello
    ldr     x1, =client_hello_length
    ldr     x1, [x1]
    ldr     x2, =view
    bl      k18_tls13_client_hello_parse
    cbnz    x0, .Lfail_parse
    ldr     x9, =view
    mov     w10, #0x1302
    strh    w10, [x9, #K18_TLS13_VIEW_SUITE]
    ldr     x0, =view
    ldr     x1, =server_random
    ldr     x2, =server_share
    ldr     x3, =output
    mov     x4, #128
    bl      k18_tls13_server_hello_build
    cmp     x0, #K18_TLS13_SERVER_ERR_PROFILE
    b.ne    .Lfail_profile

    ldr     x0, =client_hello
    ldr     x1, =client_hello_length
    ldr     x1, [x1]
    ldr     x2, =view
    bl      k18_tls13_client_hello_parse
    cbnz    x0, .Lfail_parse
    ldr     x0, =view
    ldr     x1, =0xfffffffffffffff0
    ldr     x2, =server_share
    ldr     x3, =output
    mov     x4, #128
    bl      k18_tls13_server_hello_build
    cmp     x0, #K18_TLS13_SERVER_ERR_ARGUMENT
    b.ne    .Lfail_wrap

    ldr     x1, =pass_message
    ldr     x2, =exit_success
    b       .Lwrite_exit
.Lfail_parse:             ldr x1, =fail_parse; b .Lwrite_failure
.Lfail_build:             ldr x1, =fail_build; b .Lwrite_failure
.Lfail_length:            ldr x1, =fail_length; b .Lwrite_failure
.Lfail_bytes:             ldr x1, =fail_bytes; b .Lwrite_failure
.Lfail_capacity_status:   ldr x1, =fail_capacity_status; b .Lwrite_failure
.Lfail_capacity_write:    ldr x1, =fail_capacity_write; b .Lwrite_failure
.Lfail_parse_retry:       ldr x1, =fail_parse_retry; b .Lwrite_failure
.Lfail_retry:             ldr x1, =fail_retry; b .Lwrite_failure
.Lfail_alias:             ldr x1, =fail_alias; b .Lwrite_failure
.Lfail_alias_write:       ldr x1, =fail_alias_write; b .Lwrite_failure
.Lfail_body_alias:        ldr x1, =fail_body_alias; b .Lwrite_failure
.Lfail_profile:           ldr x1, =fail_profile; b .Lwrite_failure
.Lfail_wrap:              ldr x1, =fail_wrap; b .Lwrite_failure
.Lwrite_failure:
    ldr     x2, =exit_failure
.Lwrite_exit:
    stp     x1, x2, [sp, #-16]!
    ldr     x1, [sp]
    mov     x0, #4
    hlt     #0xf000
    ldr     x1, [sp, #8]
    add     sp, sp, #16
    mov     x0, #0x20
    hlt     #0xf000
.Lhalt:
    wfe
    b       .Lhalt

.section .rodata,"a"
.balign 8
client_hello:
    .byte 0x01,0x00,0x00,0x70
    .byte 0x03,0x03
    .rept 32
    .byte 0x42
    .endr
    .byte 0x04,0x11,0x22,0x33,0x44
    .byte 0x00,0x02,0x13,0x01
    .byte 0x01,0x00
    .byte 0x00,0x41
    .byte 0x00,0x2b,0x00,0x03,0x02,0x03,0x04
    .byte 0x00,0x0a,0x00,0x04,0x00,0x02,0x00,0x1d
    .byte 0x00,0x0d,0x00,0x04,0x00,0x02,0x04,0x03
    .byte 0x00,0x33,0x00,0x26,0x00,0x24,0x00,0x1d,0x00,0x20
    .rept 32
    .byte 0x42
    .endr
client_hello_end:
.balign 8
client_hello_length: .quad client_hello_end-client_hello

client_hello_empty_share:
    .byte 0x01,0x00,0x00,0x48
    .byte 0x03,0x03
    .rept 32
    .byte 0x43
    .endr
    .byte 0x00
    .byte 0x00,0x02,0x13,0x01
    .byte 0x01,0x00
    .byte 0x00,0x1d
    .byte 0x00,0x2b,0x00,0x03,0x02,0x03,0x04
    .byte 0x00,0x0a,0x00,0x04,0x00,0x02,0x00,0x1d
    .byte 0x00,0x0d,0x00,0x04,0x00,0x02,0x04,0x03
    .byte 0x00,0x33,0x00,0x02,0x00,0x00
client_hello_empty_share_end:
.balign 8
client_hello_empty_share_length: .quad client_hello_empty_share_end-client_hello_empty_share

.balign 8
server_random:
    .rept 32
    .byte 0x33
    .endr
server_share:
    .rept 32
    .byte 0x55
    .endr
expected_server_hello:
    .byte 0x02,0x00,0x00,0x5a
    .byte 0x03,0x03
    .rept 32
    .byte 0x33
    .endr
    .byte 0x04,0x11,0x22,0x33,0x44
    .byte 0x13,0x01,0x00
    .byte 0x00,0x2e
    .byte 0x00,0x2b,0x00,0x02,0x03,0x04
    .byte 0x00,0x33,0x00,0x24,0x00,0x1d,0x00,0x20
    .rept 32
    .byte 0x55
    .endr

pass_message: .asciz "TLS13_SERVER_MODEL_PASS"
fail_parse: .asciz "TLS13_SERVER_FAIL_PARSE"
fail_build: .asciz "TLS13_SERVER_FAIL_BUILD"
fail_length: .asciz "TLS13_SERVER_FAIL_LENGTH"
fail_bytes: .asciz "TLS13_SERVER_FAIL_BYTES"
fail_capacity_status: .asciz "TLS13_SERVER_FAIL_CAPACITY_STATUS"
fail_capacity_write: .asciz "TLS13_SERVER_FAIL_CAPACITY_WRITE"
fail_parse_retry: .asciz "TLS13_SERVER_FAIL_PARSE_RETRY"
fail_retry: .asciz "TLS13_SERVER_FAIL_RETRY"
fail_alias: .asciz "TLS13_SERVER_FAIL_ALIAS"
fail_alias_write: .asciz "TLS13_SERVER_FAIL_ALIAS_WRITE"
fail_body_alias: .asciz "TLS13_SERVER_FAIL_BODY_ALIAS"
fail_profile: .asciz "TLS13_SERVER_FAIL_PROFILE"
fail_wrap: .asciz "TLS13_SERVER_FAIL_WRAP"
exit_success: .xword 0x20026, 0
exit_failure: .xword 0x20026, 1

.section .bss,"aw",%nobits
.balign 8
view: .zero K18_TLS13_HS_VIEW_BYTES
.balign 8
output: .zero 128
.balign 16
test_stack: .zero 4096
test_stack_top:

