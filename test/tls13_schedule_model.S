// SPDX-License-Identifier: Apache-2.0
#include "tls13_schedule_abi.inc"

.macro valid_args
    adr     x0, output
    mov     x1, #K18_TLS13_SCHED_BYTES
    adr     x2, shared
    mov     x3, #32
    adr     x4, hello_hash
    mov     x5, #32
.endm
.macro expect_error status
    bl      k18_tls13_handshake_keys
    cmp     w0, #\status
    b.ne    fail_status
    bl      check_sentinel
.endm

.section .text.boot,"ax"
.global _start
_start:
    msr     daifset, #15
    ldr     x9, =stack_top
    mov     sp, x9
    mov     w19, #0xa5
    adr     x9, guard_before
    strb    w19, [x9]
    adr     x9, guard_after
    strb    w19, [x9]
    mov     x9, #K18_TLS13_SCHED_STACK
    sub     x9, sp, x9
    sturb   w19, [x9, #-1]

    bl      dirty_stack
    valid_args
    bl      k18_tls13_handshake_keys
    cbnz    w0, fail_vector
    bl      check_stack
    adr     x9, output
    adr     x10, expected
    mov     x11, #K18_TLS13_SCHED_BYTES
1:  ldrb    w12, [x9], #1
    ldrb    w13, [x10], #1
    cmp     w12, w13
    b.ne    fail_vector
    subs    x11, x11, #1
    b.ne    1b

    // Inputs may denote the same or partially overlapping byte spans.
    valid_args
    mov     x4, x2
    bl      k18_tls13_handshake_keys
    cbnz    w0, fail_status
    valid_args
    add     x4, x2, #1
    bl      k18_tls13_handshake_keys
    cbnz    w0, fail_status
    // The first untouched byte after output may be the start of input.
    valid_args
    adr     x4, guard_after
    bl      k18_tls13_handshake_keys
    cbnz    w0, fail_status
    bl      check_guards

    adr     x9, output
    mov     x10, #K18_TLS13_SCHED_BYTES
1:  strb    w19, [x9], #1
    subs    x10, x10, #1
    b.ne    1b

    valid_args
    mov     x0, xzr
    expect_error K18_TLS13_SCHEDULE_ARGUMENT
    valid_args
    mov     x2, xzr
    expect_error K18_TLS13_SCHEDULE_ARGUMENT
    valid_args
    mov     x4, xzr
    expect_error K18_TLS13_SCHEDULE_ARGUMENT
    valid_args
    mov     x3, #31
    expect_error K18_TLS13_SCHEDULE_LENGTH
    valid_args
    mov     x5, #33
    expect_error K18_TLS13_SCHEDULE_LENGTH
    valid_args
    sub     x1, x1, #1
    expect_error K18_TLS13_SCHEDULE_CAPACITY
    valid_args
    mov     x1, #-1
    expect_error K18_TLS13_SCHEDULE_ARGUMENT
    valid_args
    mov     x0, #-32
    expect_error K18_TLS13_SCHEDULE_ARGUMENT
    valid_args
    mov     x2, #-32
    expect_error K18_TLS13_SCHEDULE_ARGUMENT
    valid_args
    mov     x4, #-31
    expect_error K18_TLS13_SCHEDULE_ARGUMENT
    valid_args
    adr     x2, zeros
    expect_error K18_TLS13_SCHEDULE_ZERO_SHARED
    valid_args
    sub     x2, x0, #31
    expect_error K18_TLS13_SCHEDULE_OVERLAP
    valid_args
    mov     x2, x0
    expect_error K18_TLS13_SCHEDULE_OVERLAP
    valid_args
    add     x4, x0, #(K18_TLS13_SCHED_BYTES - 1)
    expect_error K18_TLS13_SCHEDULE_OVERLAP
    valid_args
    sub     x0, sp, #1
    expect_error K18_TLS13_SCHEDULE_OVERLAP
    valid_args
    mov     x9, #(K18_TLS13_SCHED_STACK + 31)
    sub     x2, sp, x9
    expect_error K18_TLS13_SCHEDULE_OVERLAP
    valid_args
    sub     x4, sp, #2400
    expect_error K18_TLS13_SCHEDULE_OVERLAP

    // Fail each of the two Extract and nine Expand-Label calls in turn.
    mov     w20, #1
1:  adr     x9, fail_at
    str     w20, [x9]
    adr     x9, calls
    str     wzr, [x9]
    bl      dirty_stack
    valid_args
    expect_error K18_TLS13_SCHEDULE_CRYPTO
    bl      check_stack
    bl      check_guards
    adr     x9, calls
    ldr     w9, [x9]
    cmp     w9, w20
    b.ne    fail_status
    add     w20, w20, #1
    cmp     w20, #11
    b.ls    1b

    adr     x1, pass_message
    mov     x0, #4
    hlt     #0xf000
    adr     x1, exit_success
    b       exit_model
fail_vector:
    adr     x1, vector_message
    b       fail
fail_status:
    adr     x1, status_message
    b       fail
fail_wipe:
    adr     x1, wipe_message
    b       fail
fail_write:
    adr     x1, write_message
fail:
    mov     x0, #4
    hlt     #0xf000
    adr     x1, exit_failure
exit_model:
    mov     x0, #0x20
    hlt     #0xf000

dirty_stack:
    mov     x10, #K18_TLS13_SCHED_STACK
    sub     x9, sp, x10
1:  strb    w19, [x9], #1
    subs    x10, x10, #1
    b.ne    1b
    ret
check_stack:
    mov     x10, #K18_TLS13_SCHED_STACK
    sub     x9, sp, x10
    ldurb   w11, [x9, #-1]
    cmp     w11, w19
    b.ne    fail_write
1:  ldrb    w11, [x9], #1
    cbnz    w11, fail_wipe
    subs    x10, x10, #1
    b.ne    1b
    ret
check_sentinel:
    adr     x9, output
    mov     x10, #K18_TLS13_SCHED_BYTES
1:  ldrb    w11, [x9], #1
    cmp     w11, w19
    b.ne    fail_write
    subs    x10, x10, #1
    b.ne    1b
check_guards:
    adr     x9, guard_before
    ldrb    w9, [x9]
    adr     x10, guard_after
    ldrb    w10, [x10]
    cmp     w9, w19
    ccmp    w10, w19, #0, eq
    b.ne    fail_write
    ret

// Test-only linker wrappers. Check the private early and derived stages at
// their consumers during the RFC trace. Inject a partial write before failing
// when the host model selects a boundary. Normal calls use the real assembly.
.global __wrap_k18_hkdf_sha256_extract
__wrap_k18_hkdf_sha256_extract:
    adr     x13, __real_k18_hkdf_sha256_extract
    mov     x14, x1
    b       wrap
.global __wrap_k18_tls13_hkdf_expand_label
__wrap_k18_tls13_hkdf_expand_label:
    adr     x13, __real_k18_tls13_hkdf_expand_label
    mov     x14, x2
wrap:
    adr     x9, calls
    ldr     w10, [x9]
    add     w10, w10, #1
    str     w10, [x9]
    adr     x9, fail_at
    ldr     w11, [x9]
    cmp     w10, w11
    b.eq    inject_error
    cmp     w10, #2
    b.eq    check_early
    cmp     w10, #3
    b.ne    forward
    adr     x15, derived
    b       check_intermediate
check_early:
    adr     x15, early
check_intermediate:
    mov     x9, #32
1:  ldrb    w16, [x14], #1
    ldrb    w17, [x15], #1
    cmp     w16, w17
    b.ne    fail_vector
    subs    x9, x9, #1
    b.ne    1b
forward:
    br      x13
inject_error:
    mov     w9, #0x7d
    strb    w9, [x0]
    mov     x0, #1
    ret

.section .rodata,"a"
pass_message:   .asciz "TLS13_SCHEDULE_MODEL_PASS\n"
vector_message: .asciz "TLS13_SCHEDULE_FAIL_RFC8448\n"
status_message: .asciz "TLS13_SCHEDULE_FAIL_STATUS\n"
wipe_message:   .asciz "TLS13_SCHEDULE_FAIL_WIPE\n"
write_message:  .asciz "TLS13_SCHEDULE_FAIL_WRITE\n"
zeros:          .zero 32
// Public known answers from RFC 8448 section 3, Simple 1-RTT Handshake.
// https://www.rfc-editor.org/rfc/rfc8448#section-3
shared:
    .byte 0x8b,0xd4,0x05,0x4f,0xb5,0x5b,0x9d,0x63,0xfd,0xfb,0xac,0xf9,0xf0,0x4b,0x9f,0x0d
    .byte 0x35,0xe6,0xd6,0x3f,0x53,0x75,0x63,0xef,0xd4,0x62,0x72,0x90,0x0f,0x89,0x49,0x2d
hello_hash:
    .byte 0x86,0x0c,0x06,0xed,0xc0,0x78,0x58,0xee,0x8e,0x78,0xf0,0xe7,0x42,0x8c,0x58,0xed
    .byte 0xd6,0xb4,0x3f,0x2c,0xa3,0xe6,0xe9,0x5f,0x02,0xed,0x06,0x3c,0xf0,0xe1,0xca,0xd8
early:
    .byte 0x33,0xad,0x0a,0x1c,0x60,0x7e,0xc0,0x3b,0x09,0xe6,0xcd,0x98,0x93,0x68,0x0c,0xe2
    .byte 0x10,0xad,0xf3,0x00,0xaa,0x1f,0x26,0x60,0xe1,0xb2,0x2e,0x10,0xf1,0x70,0xf9,0x2a
derived:
    .byte 0x6f,0x26,0x15,0xa1,0x08,0xc7,0x02,0xc5,0x67,0x8f,0x54,0xfc,0x9d,0xba,0xb6,0x97
    .byte 0x16,0xc0,0x76,0x18,0x9c,0x48,0x25,0x0c,0xeb,0xea,0xc3,0x57,0x6c,0x36,0x11,0xba
expected:
    .byte 0x1d,0xc8,0x26,0xe9,0x36,0x06,0xaa,0x6f,0xdc,0x0a,0xad,0xc1,0x2f,0x74,0x1b,0x01
    .byte 0x04,0x6a,0xa6,0xb9,0x9f,0x69,0x1e,0xd2,0x21,0xa9,0xf0,0xca,0x04,0x3f,0xbe,0xac
client_traffic:
    .byte 0xb3,0xed,0xdb,0x12,0x6e,0x06,0x7f,0x35,0xa7,0x80,0xb3,0xab,0xf4,0x5e,0x2d,0x8f
    .byte 0x3b,0x1a,0x95,0x07,0x38,0xf5,0x2e,0x96,0x00,0x74,0x6a,0x0e,0x27,0xa5,0x5a,0x21
server_traffic:
    .byte 0xb6,0x7b,0x7d,0x69,0x0c,0xc1,0x6c,0x4e,0x75,0xe5,0x42,0x13,0xcb,0x2d,0x37,0xb4
    .byte 0xe9,0xc9,0x12,0xbc,0xde,0xd9,0x10,0x5d,0x42,0xbe,0xfd,0x59,0xd3,0x91,0xad,0x38
client_finished:
    .byte 0xb8,0x0a,0xd0,0x10,0x15,0xfb,0x2f,0x0b,0xd6,0x5f,0xf7,0xd4,0xda,0x5d,0x6b,0xf8
    .byte 0x3f,0x84,0x82,0x1d,0x1f,0x87,0xfd,0xc7,0xd3,0xc7,0x5b,0x5a,0x7b,0x42,0xd9,0xc4
server_finished:
    .byte 0x00,0x8d,0x3b,0x66,0xf8,0x16,0xea,0x55,0x9f,0x96,0xb5,0x37,0xe8,0x85,0xc3,0x1f
    .byte 0xc0,0x68,0xbf,0x49,0x2c,0x65,0x2f,0x01,0xf2,0x88,0xa1,0xd8,0xcd,0xc1,0x9f,0xc8
client_key:
    .byte 0xdb,0xfa,0xa6,0x93,0xd1,0x76,0x2c,0x5b,0x66,0x6a,0xf5,0xd9,0x50,0x25,0x8d,0x01
server_key:
    .byte 0x3f,0xce,0x51,0x60,0x09,0xc2,0x17,0x27,0xd0,0xf2,0xe4,0xe8,0x6e,0xe4,0x03,0xbc
client_iv:
    .byte 0x5b,0xd3,0xc7,0x1b,0x83,0x6e,0x0b,0x76,0xbb,0x73,0x26,0x5f
server_iv:
    .byte 0x5d,0x31,0x3e,0xb2,0x67,0x12,0x76,0xee,0x13,0x00,0x0b,0x30
.balign 8
exit_success: .xword 0x20026,0
exit_failure: .xword 0x20026,1

.section .bss,"aw",%nobits
.balign 8
calls:        .skip 4
fail_at:      .skip 4
guard_before: .skip 1
output:       .skip K18_TLS13_SCHED_BYTES
guard_after:  .skip 32

.section .note.GNU-stack,"",%progbits
