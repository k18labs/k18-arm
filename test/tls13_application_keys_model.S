// SPDX-License-Identifier: Apache-2.0
#include "tls13_application_keys_abi.inc"
#include "tls13_record_aead_abi.inc"

.if K18_TLS13_APP_CLIENT_IV - K18_TLS13_APP_CLIENT_KEY != K18_TLS13_AEAD_IV - K18_TLS13_AEAD_KEY
.error "client key/IV layout is incompatible with record AEAD"
.endif
.if K18_TLS13_APP_SERVER_IV - K18_TLS13_APP_SERVER_KEY != K18_TLS13_AEAD_IV - K18_TLS13_AEAD_KEY
.error "server key/IV layout is incompatible with record AEAD"
.endif

.macro valid_args
    adr     x0, output
    mov     x1, #K18_TLS13_APP_BYTES
    adr     x2, vectors
    mov     x3, #32
    add     x4, x2, #32
    mov     x5, #32
.endm
.macro expect_error code
    bl      k18_tls13_application_keys
    cmp     w0, #\code
    b.ne    fail_status
    bl      check_output_sentinel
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
    mov     x9, #K18_TLS13_APP_STACK
    sub     x9, sp, x9
    sturb   w19, [x9, #-1]

    adr     x21, vectors
    adr     x22, vectors_end
next_vector:
    bl      dirty_stack
    adr     x9, expected_master
    add     x10, x21, #64
    str     x10, [x9]
    adr     x9, calls
    str     wzr, [x9]
    valid_args
    mov     x2, x21
    add     x4, x2, #32
    add     x1, x1, #1     // One guard byte sits inside the supplied capacity.
    bl      k18_tls13_application_keys
    cbnz    x0, fail_status
    bl      check_stack
    bl      check_guards
    adr     x9, output
    add     x21, x21, #96
    mov     x11, #K18_TLS13_APP_BYTES
1:  ldrb    w12, [x9], #1
    ldrb    w13, [x21], #1
    cmp     w12, w13
    b.ne    fail_vector
    subs    x11, x11, #1
    b.ne    1b
    cmp     x21, x22
    b.lo    next_vector
    adr     x9, expected_master
    str     xzr, [x9]

    // Read-only aliases and half-open input/output boundaries.
    valid_args
    mov     x4, x2
    bl      k18_tls13_application_keys
    cbnz    x0, fail_status
    valid_args
    add     x4, x2, #1
    bl      k18_tls13_application_keys
    cbnz    x0, fail_status
    valid_args
    adr     x4, guard_after
    bl      k18_tls13_application_keys
    cbnz    x0, fail_status
    bl      check_guards

    adr     x9, output
    mov     x10, #K18_TLS13_APP_BYTES
1:  strb    w19, [x9], #1
    subs    x10, x10, #1
    b.ne    1b

    valid_args
    mov     x0, xzr
    expect_error K18_TLS13_APP_ARGUMENT
    valid_args
    mov     x2, xzr
    expect_error K18_TLS13_APP_ARGUMENT
    valid_args
    mov     x4, xzr
    expect_error K18_TLS13_APP_ARGUMENT
    valid_args
    mov     x3, #31
    expect_error K18_TLS13_APP_LENGTH
    valid_args
    mov     x5, #33
    expect_error K18_TLS13_APP_LENGTH
    valid_args
    sub     x1, x1, #1
    expect_error K18_TLS13_APP_CAPACITY
    valid_args
    mov     x1, #-1
    expect_error K18_TLS13_APP_ARGUMENT
    valid_args
    mov     x0, #-1
    expect_error K18_TLS13_APP_ARGUMENT
    valid_args
    mov     x2, #-32
    expect_error K18_TLS13_APP_ARGUMENT
    valid_args
    mov     x4, #-31
    expect_error K18_TLS13_APP_ARGUMENT
    valid_args
    sub     x2, x0, #31
    expect_error K18_TLS13_APP_OVERLAP
    valid_args
    add     x4, x0, #(K18_TLS13_APP_BYTES - 1)
    expect_error K18_TLS13_APP_OVERLAP
    valid_args
    sub     x0, sp, #1
    expect_error K18_TLS13_APP_OVERLAP
    valid_args
    mov     x9, #(K18_TLS13_APP_STACK + 31)
    sub     x2, sp, x9
    expect_error K18_TLS13_APP_OVERLAP
    valid_args
    sub     x4, sp, #2400
    expect_error K18_TLS13_APP_OVERLAP

    // Inject a partial write and failure at each of eight derivation calls.
    mov     w20, #1
next_failure:
    adr     x9, fail_at
    str     w20, [x9]
    adr     x9, calls
    str     wzr, [x9]
    bl      dirty_stack
    valid_args
    expect_error K18_TLS13_APP_CRYPTO
    bl      check_stack
    adr     x9, calls
    ldr     w9, [x9]
    cmp     w9, w20
    b.ne    fail_status
    add     w20, w20, #1
    cmp     w20, #8
    b.ls    next_failure

    // On success the implementation performs exactly eight derivations.
    adr     x9, fail_at
    str     wzr, [x9]
    adr     x9, calls
    str     wzr, [x9]
    valid_args
    bl      k18_tls13_application_keys
    cbnz    x0, fail_status
    adr     x9, calls
    ldr     w9, [x9]
    cmp     w9, #8
    b.ne    fail_status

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
    mov     x10, #K18_TLS13_APP_STACK
    sub     x9, sp, x10
1:  strb    w19, [x9], #1
    subs    x10, x10, #1
    b.ne    1b
    ret
check_stack:
    mov     x10, #K18_TLS13_APP_STACK
    sub     x9, sp, x10
    ldurb   w11, [x9, #-1]
    cmp     w11, w19
    b.ne    fail_write
1:  ldrb    w11, [x9], #1
    cbnz    w11, fail_wipe
    subs    x10, x10, #1
    b.ne    1b
    ret
check_output_sentinel:
    adr     x9, output
    mov     x10, #K18_TLS13_APP_BYTES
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

.global __wrap_k18_hkdf_sha256_extract
__wrap_k18_hkdf_sha256_extract:
    adr     x13, __real_k18_hkdf_sha256_extract
    b       wrap
.global __wrap_k18_tls13_hkdf_expand_label
__wrap_k18_tls13_hkdf_expand_label:
    adr     x13, __real_k18_tls13_hkdf_expand_label
wrap:
    adr     x9, calls
    ldr     w10, [x9]
    add     w10, w10, #1
    str     w10, [x9]
    adr     x9, fail_at
    ldr     w11, [x9]
    cmp     w10, w11
    b.eq    inject_error
    // The third call derives client application traffic from the private
    // master secret. Inspect it in place without changing the routine's ABI.
    cmp     w10, #3
    b.ne    forward
    adr     x9, expected_master
    ldr     x11, [x9]
    cbz     x11, forward
    mov     x12, #32
1:  sub     x12, x12, #1
    ldrb    w9, [x2, x12]
    ldrb    w10, [x11, x12]
    cmp     w9, w10
    b.ne    fail_vector
    cbnz    x12, 1b
forward:
    br      x13
inject_error:
    mov     w9, #0x7d
    strb    w9, [x0]
    mov     x0, #1
    ret

.section .rodata,"a"
pass_message:   .asciz "TLS13_APPLICATION_KEYS_PASS\n"
vector_message: .asciz "TLS13_APPLICATION_KEYS_FAIL_VECTOR\n"
status_message: .asciz "TLS13_APPLICATION_KEYS_FAIL_STATUS\n"
wipe_message:   .asciz "TLS13_APPLICATION_KEYS_FAIL_WIPE\n"
write_message:  .asciz "TLS13_APPLICATION_KEYS_FAIL_WRITE\n"
vectors:        .incbin "app_vectors.bin"
vectors_end:
.balign 8
exit_success:   .xword 0x20026,0
exit_failure:   .xword 0x20026,1

.section .bss,"aw",%nobits
.balign 8
expected_master:.skip 8
calls:          .skip 4
fail_at:        .skip 4
guard_before:   .skip 1
output:         .skip K18_TLS13_APP_BYTES
guard_after:    .skip 32

.section .note.GNU-stack,"",%progbits
