// SPDX-License-Identifier: Apache-2.0
#include "tls13_finished_abi.inc"

.macro arguments
    adr     x0, body
    mov     x1, #32
    adr     x2, key
    mov     x3, #32
    adr     x4, transcript
    mov     x5, #32
.endm
.macro expect status
    blr     x22
    cmp     x0, #\status
    b.ne    fail_status
.endm
.macro copy dest, src, len
    adr     x9, \dest
    adr     x10, \src
    mov     x11, #\len
1:  ldrb    w12, [x10], #1
    strb    w12, [x9], #1
    subs    x11, x11, #1
    b.ne    1b
.endm
.macro equal a, b, len
    adr     x9, \a
    adr     x10, \b
    mov     x11, #\len
1:  ldrb    w12, [x9], #1
    ldrb    w13, [x10], #1
    cmp     w12, w13
    b.ne    fail_data
    subs    x11, x11, #1
    b.ne    1b
.endm

.section .text.boot,"ax"
.global _start
_start:
    msr     daifset, #15
    ldr     x9, =stack_top
    mov     sp, x9
    mov     w19, #0xa5
    sub     x10, sp, #K18_TLS13_FINISHED_STACK
    sturb   w19, [x10, #-1]

    adr     x22, k18_tls13_server_finished
    copy    key, server_key, 64
    bl      dirty_stack
    arguments
    expect  K18_TLS13_FINISHED_OK
    bl      check_wiped
    equal   body, server_body, 32
    equal   key, server_key, 64

    adr     x22, k18_tls13_verify_client_finished
    copy    body, client_body, 96
    bl      dirty_stack
    arguments
    expect  K18_TLS13_FINISHED_OK
    bl      check_wiped
    equal   body, client_body, 96

    // Keep an independent copy of each malformed input for the immutability check.
    copy    expected_body, client_body, 32
    mov     x20, #0
.Lmutation:
    adr     x9, body
    adr     x10, expected_body
    ldrb    w11, [x9, x20]
    eor     w11, w11, #0x80
    strb    w11, [x9, x20]
    strb    w11, [x10, x20]
    bl      dirty_stack
    arguments
    expect  K18_TLS13_FINISHED_AUTH
    bl      check_wiped
    equal   body, expected_body, 32
    equal   key, client_key, 64
    copy    body, client_body, 32
    copy    expected_body, client_body, 32
    add     x20, x20, #1
    cmp     x20, #32
    b.lo    .Lmutation

    adr     x22, k18_tls13_server_finished
.Lboth_roles:
    bl      dirty_stack
    .irp ptr,x0,x2,x4
    arguments
    mov     \ptr, xzr
    expect  K18_TLS13_FINISHED_ARGUMENT
    arguments
    mov     \ptr, #-32
    expect  K18_TLS13_FINISHED_ARGUMENT
    arguments
    sub     \ptr, sp, #1
    expect  K18_TLS13_FINISHED_OVERLAP
    arguments
    sub     \ptr, sp, #(K18_TLS13_FINISHED_STACK + 31)
    expect  K18_TLS13_FINISHED_OVERLAP
    .endr
    .irp len,x1,x3,x5
    .irp n,0,31,33,-1
    arguments
    mov     \len, #\n
    expect  K18_TLS13_FINISHED_LENGTH
    .endr
    .endr
    .macro crossing a, b
    arguments
    add     \a, \b, #31
    expect  K18_TLS13_FINISHED_OVERLAP
    arguments
    sub     \a, \b, #31
    expect  K18_TLS13_FINISHED_OVERLAP
    .endm
    crossing x0, x2
    crossing x4, x0
    crossing x2, x4
    // Validation happens before writing even one byte to the private stack.
    mov     w14, w19
    bl      check_stack
    equal   body, client_body, 96

    adr     x9, inject_failure
    strb    w19, [x9]
    arguments
    expect  K18_TLS13_FINISHED_CRYPTO
    bl      check_wiped
    equal   body, client_body, 96
    adr     x9, inject_failure
    strb    wzr, [x9]
    adr     x9, k18_tls13_verify_client_finished
    cmp     x22, x9
    mov     x22, x9
    b.ne    .Lboth_roles

    adr     x9, guard_before
    ldrb    w10, [x9]
    cmp     w10, #0x5a
    b.ne    fail_data
    adr     x9, guard_after
    ldrb    w10, [x9]
    cmp     w10, #0x5a
    b.ne    fail_data
    adr     x1, pass_message
    mov     x0, #4
    hlt     #0xf000
    adr     x1, exit_success
    b       exit_model
fail_data:
    adr     x1, data_message
    b       fail
fail_status:
    adr     x1, status_message
    b       fail
fail_stack:
    adr     x1, stack_message
fail:
    mov     x0, #4
    hlt     #0xf000
    adr     x1, exit_failure
exit_model:
    mov     x0, #0x20
    hlt     #0xf000

dirty_stack:
    sub     x9, sp, #K18_TLS13_FINISHED_STACK
    mov     x10, #K18_TLS13_FINISHED_STACK
1:  strb    w19, [x9], #1
    subs    x10, x10, #1
    b.ne    1b
    ret
check_wiped:
    // A caller cannot recover expected bytes from caller-saved GPRs.
    .irp reg,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17
    cbnz    x\reg, fail_data
    .endr
    mov     w14, wzr
check_stack:
    sub     x9, sp, #K18_TLS13_FINISHED_STACK
    ldurb   w11, [x9, #-1]
    cmp     w11, w19
    b.ne    fail_stack
    mov     x10, #K18_TLS13_FINISHED_STACK
1:  ldrb    w11, [x9], #1
    cmp     w11, w14
    b.ne    fail_stack
    subs    x10, x10, #1
    b.ne    1b
    ret

.global __wrap_k18_hmac_sha256
__wrap_k18_hmac_sha256:
    adr     x9, inject_failure
    ldrb    w9, [x9]
    cbz     w9, __real_k18_hmac_sha256
    strb    w9, [x0]
    mov     w0, #1
    ret

.section .rodata,"a"
// RFC 8448 section 3. SHA-256 covers ClientHello through CertificateVerify
// on the server, and ClientHello through server Finished on the client.
server_body:
    .byte 0x9b,0x9b,0x14,0x1d,0x90,0x63,0x37,0xfb,0xd2,0xcb,0xdc,0xe7,0x1d,0xf4,0xde,0xda
    .byte 0x4a,0xb4,0x2c,0x30,0x95,0x72,0xcb,0x7f,0xff,0xee,0x54,0x54,0xb7,0x8f,0x07,0x18
server_key:
    .byte 0x00,0x8d,0x3b,0x66,0xf8,0x16,0xea,0x55,0x9f,0x96,0xb5,0x37,0xe8,0x85,0xc3,0x1f
    .byte 0xc0,0x68,0xbf,0x49,0x2c,0x65,0x2f,0x01,0xf2,0x88,0xa1,0xd8,0xcd,0xc1,0x9f,0xc8
server_hash:
    .byte 0xed,0xb7,0x72,0x5f,0xa7,0xa3,0x47,0x3b,0x03,0x1e,0xc8,0xef,0x65,0xa2,0x48,0x54
    .byte 0x93,0x90,0x01,0x38,0xa2,0xb9,0x12,0x91,0x40,0x7d,0x79,0x51,0xa0,0x61,0x10,0xed
client_body:
    .byte 0xa8,0xec,0x43,0x6d,0x67,0x76,0x34,0xae,0x52,0x5a,0xc1,0xfc,0xeb,0xe1,0x1a,0x03
    .byte 0x9e,0xc1,0x76,0x94,0xfa,0xc6,0xe9,0x85,0x27,0xb6,0x42,0xf2,0xed,0xd5,0xce,0x61
client_key:
    .byte 0xb8,0x0a,0xd0,0x10,0x15,0xfb,0x2f,0x0b,0xd6,0x5f,0xf7,0xd4,0xda,0x5d,0x6b,0xf8
    .byte 0x3f,0x84,0x82,0x1d,0x1f,0x87,0xfd,0xc7,0xd3,0xc7,0x5b,0x5a,0x7b,0x42,0xd9,0xc4
client_hash:
    .byte 0x96,0x08,0x10,0x2a,0x0f,0x1c,0xcc,0x6d,0xb6,0x25,0x0b,0x7b,0x7e,0x41,0x7b,0x1a
    .byte 0x00,0x0e,0xaa,0xda,0x3d,0xaa,0xe4,0x77,0x7a,0x76,0x86,0xc9,0xff,0x83,0xdf,0x13

pass_message:   .asciz "TLS13_FINISHED_MODEL_PASS\n"
status_message: .asciz "TLS13_FINISHED_FAIL_STATUS\n"
data_message:   .asciz "TLS13_FINISHED_FAIL_DATA\n"
stack_message:  .asciz "TLS13_FINISHED_FAIL_STACK\n"
.balign 8
exit_success: .xword 0x20026,0
exit_failure: .xword 0x20026,1

.section .data,"aw"
.balign 16
guard_before: .byte 0x5a
body:         .space 32
key:          .space 32
transcript:   .space 32
guard_after:  .byte 0x5a
expected_body: .space 32
inject_failure: .byte 0

.section .note.GNU-stack,"",%progbits
