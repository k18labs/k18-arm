// SPDX-License-Identifier: Apache-2.0
#include "tls13_flight.inc"
#include "flight_identity.inc"
.section .rodata,"a"
#include "flight_expected.inc"
.equ OUT_CAP, K18_TLS_EE_CERT_FLIGHT_BYTES + FLIGHT_MAX_TRAILER
.equ TRANS_CAP, PREFIX_LEN + OUT_CAP
.balign 8
template:
    .xword transcript, TRANS_CAP, output, OUT_CAP
    .xword identity, K18_TLS_EE_CERT_FLIGHT_BYTES, k18_tls_p256_private_scalar_be, 32
    .xword finished_key, 32, PREFIX_LEN

.macro copy to, from, count
    adr     x9, \to
    adr     x10, \from
    mov     x11, #(\count)
1:  ldrb    w12, [x10], #1
    strb    w12, [x9], #1
    subs    x11, x11, #1
    b.ne    1b
.endm
.macro equal to, from, count
    adr     x9, \to
    adr     x10, \from
    mov     x11, #(\count)
1:  ldrb    w12, [x10], #1
    ldrb    w13, [x9], #1
    cmp     w12, w13
    b.ne    fail_data
    subs    x11, x11, #1
    b.ne    1b
.endm
.macro uniform addr, count, val
    adr     x9, \addr
    mov     x10, #(\count)
    mov     w11, #\val
    bl      check_bytes
.endm
.macro request
    copy    req, template, FLIGHT_REQUEST_BYTES
    adr     x0, req
.endm
.macro error status
    bl      k18_tls13_server_flight
    cmp     x0, #\status
    b.ne    fail_status
    cbnz    x1, fail_status
.endm
.macro bad_value offset, value, status
    request
    mov     x9, #(\value)
    str     x9, [x0, #\offset]
    error   \status
.endm

.section .text.boot,"ax"
.global _start
_start:
    msr     daifset, #15
    ldr     x9, =stack_top
    mov     sp, x9
    copy    identity, k18_tls_ee_cert_flight, K18_TLS_EE_CERT_FLIGHT_BYTES
    copy    transcript, prefix, PREFIX_LEN
    bl      dirty_stack
    mov     x0, #0
    error   FLIGHT_ARGUMENT
    mov     x0, #-8
    error   FLIGHT_ARGUMENT
    sub     x0, sp, #8
    error   FLIGHT_OVERLAP
    adr     x0, req+1
    error   FLIGHT_ARGUMENT
    .irp ptr,FLIGHT_TRANSCRIPT,FLIGHT_OUTPUT,FLIGHT_IDENTITY,FLIGHT_SCALAR,FLIGHT_FINISHED_KEY
    bad_value \ptr, 0, FLIGHT_ARGUMENT
    bad_value \ptr, -1, FLIGHT_ARGUMENT
    request
    sub     x9, sp, #FLIGHT_STACK
    sub     x9, x9, #1
    str     x9, [x0, #\ptr]
    error   FLIGHT_OVERLAP
    request
    sub     x9, x0, #1
    str     x9, [x0, #\ptr]
    error   FLIGHT_OVERLAP
    .endr
    // Single-byte crossings in either direction and read/read aliases.
    request
    adr     x9, transcript+TRANS_CAP-1
    str     x9, [x0, #FLIGHT_OUTPUT]
    error   FLIGHT_OVERLAP
    request
    adr     x9, output+OUT_CAP-1
    str     x9, [x0, #FLIGHT_TRANSCRIPT]
    error   FLIGHT_OVERLAP
    request
    adr     x9, finished_key
    str     x9, [x0, #FLIGHT_SCALAR]
    error   FLIGHT_OVERLAP
    bad_value FLIGHT_FINISHED_KEY_LEN, 31, FLIGHT_LENGTH
    bad_value FLIGHT_SCALAR_LEN, 31, FLIGHT_LENGTH
    bad_value FLIGHT_TRANSCRIPT_LEN, 0, FLIGHT_LENGTH
    bad_value FLIGHT_TRANSCRIPT_LEN, TRANS_CAP+1, FLIGHT_LENGTH
    bad_value FLIGHT_TRANSCRIPT_LEN, PREFIX_LEN-1, FLIGHT_FORMAT
    bad_value FLIGHT_TRANSCRIPT_CAP, TRANS_CAP-1, FLIGHT_CAPACITY
    bad_value FLIGHT_OUTPUT_CAP, OUT_CAP-1, FLIGHT_CAPACITY
    bad_value FLIGHT_IDENTITY_LEN, 19, FLIGHT_LENGTH
    request
    mov     x9, #65536
    add     x9, x9, #1
    str     x9, [x0, #FLIGHT_TRANSCRIPT_CAP]
    error   FLIGHT_LENGTH
    // Corrupt EE, Certificate length, context, chain length, entry length,
    // and extensions, restoring the identity after each attempt.
    .irp byteoffset,0,5,9,10,13,14,16,K18_TLS_EE_CERT_FLIGHT_BYTES-1
    request
    adr     x9, identity+\byteoffset
    ldrb    w10, [x9]
    eor     w10, w10, #0x80
    strb    w10, [x9]
    error   FLIGHT_FORMAT
    copy    identity, k18_tls_ee_cert_flight, K18_TLS_EE_CERT_FLIGHT_BYTES
    .endr
    mov     w11, #0xa5
    bl      check_stack
    uniform transcript+PREFIX_LEN, OUT_CAP+1, 0xa5
    uniform output, OUT_CAP+1, 0xa5
    equal   transcript, prefix, PREFIX_LEN

    // Sign and HMAC wrappers dirty their private result before reporting an
    // error. The prefix and output survive, only appended bytes are erased.
    mov     w19, #1
.Lfailure:
    request
    adr     x9, inject
    strb    w19, [x9]
    error   FLIGHT_CRYPTO
    mov     w11, #0
    bl      check_stack
    equal   req, template, FLIGHT_REQUEST_BYTES
    equal   transcript, prefix, PREFIX_LEN
    uniform output, OUT_CAP+1, 0xa5
    mov     x20, #K18_TLS_EE_CERT_FLIGHT_BYTES
    cmp     w19, #1
    b.eq    .Lcheck_append
    add     x20, x20, #MODEL_CV_LEN
.Lcheck_append:
    adr     x9, transcript+PREFIX_LEN
    mov     x10, x20
    mov     w11, #0
    bl      check_bytes
    mov     x10, #(OUT_CAP+1)
    sub     x10, x10, x20
    mov     w11, #0xa5
    bl      check_bytes
    add     w19, w19, #1
    cmp     w19, #3
    b.lo    .Lfailure

    request
    adr     x9, inject
    strb    wzr, [x9]
    bl      k18_tls13_server_flight
    cbnz    x0, fail_status
    cmp     x1, #EXPECTED_LEN
    b.ne    fail_status
    adr     x9, req
    ldr     x10, [x9, #FLIGHT_TRANSCRIPT_LEN]
    cmp     x10, #(EXPECTED_LEN+PREFIX_LEN)
    b.ne    fail_status
    equal   output, expected, EXPECTED_LEN
    equal   transcript, prefix, PREFIX_LEN
    equal   transcript+PREFIX_LEN, expected, EXPECTED_LEN
    uniform transcript+PREFIX_LEN+EXPECTED_LEN, OUT_CAP+1-EXPECTED_LEN, 0xa5
    uniform output+EXPECTED_LEN, OUT_CAP+1-EXPECTED_LEN, 0xa5
    equal   identity, k18_tls_ee_cert_flight, K18_TLS_EE_CERT_FLIGHT_BYTES
    mov     w11, #0
    bl      check_stack
    adr     x1, pass_message
    mov     x0, #4
    hlt     #0xf000
    adr     x1, exit_success
    b       exit_model
fail_status:
    adr     x1, status_message
    b       fail
fail_data:
    adr     x1, data_message
fail:
    mov     x0, #4
    hlt     #0xf000
    adr     x1, exit_failure
exit_model:
    mov     x0, #0x20
    hlt     #0xf000

dirty_stack:
    sub     x9, sp, #FLIGHT_STACK
    mov     x10, #FLIGHT_STACK
    mov     w11, #0xa5
    sturb   w11, [x9, #-1]
1:  strb    w11, [x9], #1
    subs    x10, x10, #1
    b.ne    1b
    ret
check_stack:
    sub     x9, sp, #FLIGHT_STACK
    mov     x10, #FLIGHT_STACK
    ldurb   w12, [x9, #-1]
    cmp     w12, #0xa5
    b.ne    fail_data
check_bytes:
    ldrb    w12, [x9], #1
    cmp     w12, w11
    b.ne    fail_data
    subs    x10, x10, #1
    b.ne    check_bytes
    ret

.global __wrap_k18_p256_sign_hash
__wrap_k18_p256_sign_hash:
    adr     x9, inject
    ldrb    w9, [x9]
    cmp     w9, #1
    b.ne    __real_k18_p256_sign_hash
    strb    w9, [x2]
    mov     x0, #1
    ret
.global __wrap_k18_hmac_sha256
__wrap_k18_hmac_sha256:
    adr     x9, inject
    ldrb    w9, [x9]
    cmp     w9, #2
    b.ne    __real_k18_hmac_sha256
    strb    w9, [x0]
    mov     x0, #1
    ret
.global k18_random_bytes
k18_random_bytes:
    // Each test-only 64-byte RNG block contains two identical nonce candidates.
    cmp     x1, #64
    b.ne    fail_status
    stp     xzr, xzr, [x0]
    stp     xzr, xzr, [x0, #16]
    stp     xzr, xzr, [x0, #32]
    stp     xzr, xzr, [x0, #48]
    mov     w9, #MODEL_NONCE
    strb    w9, [x0, #31]
    strb    w9, [x0, #63]
    mov     x0, xzr
    ret

.section .rodata,"a"
pass_message:   .asciz "TLS13_FLIGHT_MODEL_PASS\n"
status_message: .asciz "TLS13_FLIGHT_FAIL_STATUS\n"
data_message:   .asciz "TLS13_FLIGHT_FAIL_DATA\n"
.balign 8
exit_success: .xword 0x20026,0
exit_failure: .xword 0x20026,1
.section .data,"aw"
.balign 8
req:        .space FLIGHT_REQUEST_BYTES
inject:     .byte 0
transcript: .fill 65537,1,0xa5
output:     .fill OUT_CAP+1,1,0xa5
identity:   .space K18_TLS_EE_CERT_FLIGHT_BYTES
.section .note.GNU-stack,"",%progbits
