// SPDX-License-Identifier: Apache-2.0
#include "tls13_record_abi.inc"

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    ldr     x9, =stack_top
    mov     sp, x9

    // Valid record points exactly at the ciphertext and leaves length intact.
    ldr     x0, =record_valid
    mov     x1, #22
    ldr     x2, =view
    bl      k18_tls13_record_view
    cbnz    x0, .Lfail_valid
    ldr     x9, =view
    ldr     w10, [x9, #K18_TLS13_RECORD_VIEW_MAGIC]
    ldr     w11, =K18_TLS13_RECORD_VIEW_MAGIC_VALUE
    cmp     w10, w11
    b.ne    .Lfail_valid
    ldr     x10, [x9, #K18_TLS13_RECORD_VIEW_PAYLOAD]
    ldr     x11, =record_valid + 5
    cmp     x10, x11
    b.ne    .Lfail_valid
    ldr     w10, [x9, #K18_TLS13_RECORD_VIEW_LENGTH]
    cmp     w10, #17
    b.ne    .Lfail_valid

    ldr     x0, =record_max
    mov     x1, #K18_TLS13_RECORD_MAX_WIRE
    ldr     x2, =view
    bl      k18_tls13_record_view
    cbnz    x0, .Lfail_valid
    ldr     x9, =view
    ldr     w10, [x9, #K18_TLS13_RECORD_VIEW_LENGTH]
    mov     w11, #16640
    cmp     w10, w11
    b.ne    .Lfail_valid

    // A short tag / missing inner content type is rejected.
    ldr     x0, =record_valid
    mov     x1, #20
    ldr     x2, =view
    bl      k18_tls13_record_view
    cmp     x0, #K18_TLS13_RECORD_ERR_LENGTH
    b.ne    .Lfail_short

    // Declared record length must be exact (no trailing record bytes).
    ldr     x0, =record_valid
    mov     x1, #23
    ldr     x2, =view
    bl      k18_tls13_record_view
    cmp     x0, #K18_TLS13_RECORD_ERR_LENGTH
    b.ne    .Lfail_trailing

    // A truncated header/payload and an over-cap length fail before output.
    ldr     x0, =record_valid
    mov     x1, #4
    ldr     x2, =view
    bl      k18_tls13_record_view
    cmp     x0, #K18_TLS13_RECORD_ERR_LENGTH
    b.ne    .Lfail_truncated
    ldr     x0, =record_large
    mov     x1, #5
    ldr     x2, =view
    bl      k18_tls13_record_view
    cmp     x0, #K18_TLS13_RECORD_ERR_LIMIT
    b.ne    .Lfail_limit

    // Reject outer content types and legacy versions outside the TLS 1.3 profile.
    ldr     x0, =record_wrong_type
    mov     x1, #22
    ldr     x2, =view
    bl      k18_tls13_record_view
    cmp     x0, #K18_TLS13_RECORD_ERR_FORMAT
    b.ne    .Lfail_type
    ldr     x0, =record_wrong_version
    mov     x1, #22
    ldr     x2, =view
    bl      k18_tls13_record_view
    cmp     x0, #K18_TLS13_RECORD_ERR_FORMAT
    b.ne    .Lfail_version

    // Invalid input cannot partially update the caller result.
    ldr     x9, =view
    mov     x10, #0x5a5a
    movk    x10, #0x5a5a, lsl #16
    movk    x10, #0x5a5a, lsl #32
    movk    x10, #0x5a5a, lsl #48
    mov     x11, #3
.Lfill:
    str     x10, [x9], #8
    subs    x11, x11, #1
    b.ne    .Lfill
    ldr     x0, =record_wrong_type
    mov     x1, #22
    ldr     x2, =view
    bl      k18_tls13_record_view
    cmp     x0, #K18_TLS13_RECORD_ERR_FORMAT
    b.ne    .Lfail_unchanged
    ldr     x9, =view
    mov     x10, #0x5a5a
    movk    x10, #0x5a5a, lsl #16
    movk    x10, #0x5a5a, lsl #32
    movk    x10, #0x5a5a, lsl #48
    mov     x11, #3
.Lcheck:
    ldr     x12, [x9], #8
    cmp     x12, x10
    b.ne    .Lfail_unchanged
    subs    x11, x11, #1
    b.ne    .Lcheck

    // Input/output overlap is rejected.
    ldr     x0, =record_valid
    mov     x1, #22
    ldr     x2, =record_valid
    bl      k18_tls13_record_view
    cmp     x0, #K18_TLS13_RECORD_ERR_OVERLAP
    b.ne    .Lfail_overlap

    // RFC 8446 nonce construction: XOR the sequence into the low eight IV bytes.
    ldr     x0, =static_iv
    ldr     x1, =sequence_value
    ldr     x1, [x1]
    ldr     x2, =nonce_output
    bl      k18_tls13_record_nonce
    cbnz    x0, .Lfail_nonce_status
    ldr     x9, =nonce_output
    ldr     x10, =nonce_expected
    mov     x11, #12
.Lnonce_compare:
    ldrb    w12, [x9], #1
    ldrb    w13, [x10], #1
    cmp     w12, w13
    b.ne    .Lfail_nonce_value
    subs    x11, x11, #1
    b.ne    .Lnonce_compare
    // Exact input/output alias is rejected before modifying the static IV.
    ldr     x0, =static_iv
    mov     x1, #0
    mov     x2, x0
    bl      k18_tls13_record_nonce
    cmp     x0, #K18_TLS13_RECORD_ERR_OVERLAP
    b.ne    .Lfail_nonce_overlap
    ldr     x9, =static_iv
    ldr     x10, =iv_original
    mov     x11, #12
.Liv_compare:
    ldrb    w12, [x9], #1
    ldrb    w13, [x10], #1
    cmp     w12, w13
    b.ne    .Lfail_nonce_mutation
    subs    x11, x11, #1
    b.ne    .Liv_compare

    // Partial IV/output overlap is rejected without changing the IV.
    ldr     x0, =static_iv
    mov     x1, #0
    add     x2, x0, #4
    bl      k18_tls13_record_nonce
    cmp     x0, #K18_TLS13_RECORD_ERR_OVERLAP
    b.ne    .Lfail_nonce_partial
    ldr     x9, =static_iv
    ldr     x10, =iv_original
    mov     x11, #12
.Liv_partial_compare:
    ldrb    w12, [x9], #1
    ldrb    w13, [x10], #1
    cmp     w12, w13
    b.ne    .Lfail_nonce_mutation
    subs    x11, x11, #1
    b.ne    .Liv_partial_compare

    // IV pointer + 12 and output pointer + 12 must not wrap.
    mov     x0, #0xfff8
    movk    x0, #0xffff, lsl #16
    movk    x0, #0xffff, lsl #32
    movk    x0, #0xffff, lsl #48
    mov     x1, #0
    ldr     x2, =nonce_output
    bl      k18_tls13_record_nonce
    cmp     x0, #K18_TLS13_RECORD_ERR_ARGUMENT
    b.ne    .Lfail_nonce_iv_wrap
    ldr     x9, =nonce_output
    ldr     x10, =nonce_expected
    mov     x11, #12
.Lnonce_iv_wrap_check:
    ldrb    w12, [x9], #1
    ldrb    w13, [x10], #1
    cmp     w12, w13
    b.ne    .Lfail_nonce_mutation
    subs    x11, x11, #1
    b.ne    .Lnonce_iv_wrap_check
    mov     x0, #0xffff
    movk    x0, #0xffff, lsl #16
    movk    x0, #0xffff, lsl #32
    movk    x0, #0xffff, lsl #48
    sub     x0, x0, #7               // 0xfffffffffffffff8
    mov     x1, #0
    ldr     x2, =nonce_output
    bl      k18_tls13_record_nonce
    cmp     x0, #K18_TLS13_RECORD_ERR_ARGUMENT
    b.ne    .Lfail_nonce_iv_wrap
    ldr     x0, =static_iv
    mov     x1, #0
    mov     x2, #0xfff8
    movk    x2, #0xffff, lsl #16
    movk    x2, #0xffff, lsl #32
    movk    x2, #0xffff, lsl #48
    bl      k18_tls13_record_nonce
    cmp     x0, #K18_TLS13_RECORD_ERR_ARGUMENT
    b.ne    .Lfail_nonce_out_wrap

    // Record-view input and result ranges are checked for unsigned wrap before
    // reading the forged input pointer or writing the forged result pointer.
    mov     x0, #0xfff0
    movk    x0, #0xffff, lsl #16
    movk    x0, #0xffff, lsl #32
    movk    x0, #0xffff, lsl #48
    mov     x1, #32
    ldr     x2, =view
    bl      k18_tls13_record_view
    cmp     x0, #K18_TLS13_RECORD_ERR_ARGUMENT
    b.ne    .Lfail_record_in_wrap
    ldr     x9, =view
    mov     x10, #0x5a5a
    movk    x10, #0x5a5a, lsl #16
    movk    x10, #0x5a5a, lsl #32
    movk    x10, #0x5a5a, lsl #48
    mov     x11, #3
.Lrecord_wrap_view_check:
    ldr     x12, [x9], #8
    cmp     x12, x10
    b.ne    .Lfail_record_in_wrap
    subs    x11, x11, #1
    b.ne    .Lrecord_wrap_view_check
    ldr     x0, =record_valid
    mov     x1, #22
    mov     x2, #0xfff0
    movk    x2, #0xffff, lsl #16
    movk    x2, #0xffff, lsl #32
    movk    x2, #0xffff, lsl #48
    bl      k18_tls13_record_view
    cmp     x0, #K18_TLS13_RECORD_ERR_ARGUMENT
    b.ne    .Lfail_record_out_wrap

    ldr     x1, =pass_msg
    ldr     x2, =exit_ok
    b       .Lexit
.Lfail_valid:   ldr x1, =fail_valid_msg; b .Lfail
.Lfail_short:   ldr x1, =fail_short_msg; b .Lfail
.Lfail_trailing: ldr x1, =fail_trailing_msg; b .Lfail
.Lfail_truncated: ldr x1, =fail_truncated_msg; b .Lfail
.Lfail_limit:   ldr x1, =fail_limit_msg; b .Lfail
.Lfail_type:    ldr x1, =fail_type_msg; b .Lfail
.Lfail_version: ldr x1, =fail_version_msg; b .Lfail
.Lfail_unchanged: ldr x1, =fail_unchanged_msg; b .Lfail
.Lfail_overlap: ldr x1, =fail_overlap_msg; b .Lfail
.Lfail_nonce_status: ldr x1, =fail_nonce_status_msg; b .Lfail
.Lfail_nonce_value: ldr x1, =fail_nonce_value_msg; b .Lfail
.Lfail_nonce_overlap: ldr x1, =fail_nonce_overlap_msg; b .Lfail
.Lfail_nonce_partial: ldr x1, =fail_nonce_partial_msg; b .Lfail
.Lfail_nonce_iv_wrap: ldr x1, =fail_nonce_iv_wrap_msg; b .Lfail
.Lfail_nonce_out_wrap: ldr x1, =fail_nonce_out_wrap_msg; b .Lfail
.Lfail_record_in_wrap: ldr x1, =fail_record_in_wrap_msg; b .Lfail
.Lfail_record_out_wrap: ldr x1, =fail_record_out_wrap_msg; b .Lfail
.Lfail_nonce_mutation: ldr x1, =fail_nonce_mutation_msg
.Lfail:
    ldr     x2, =exit_err
.Lexit:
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
pass_msg: .asciz "TLS13_RECORD_MODEL_PASS"
fail_valid_msg: .asciz "TLS13_RECORD_FAIL_VALID"
fail_short_msg: .asciz "TLS13_RECORD_FAIL_SHORT"
fail_trailing_msg: .asciz "TLS13_RECORD_FAIL_TRAILING"
fail_truncated_msg: .asciz "TLS13_RECORD_FAIL_TRUNCATED"
fail_limit_msg: .asciz "TLS13_RECORD_FAIL_LIMIT"
fail_type_msg: .asciz "TLS13_RECORD_FAIL_TYPE"
fail_version_msg: .asciz "TLS13_RECORD_FAIL_VERSION"
fail_unchanged_msg: .asciz "TLS13_RECORD_FAIL_UNCHANGED"
fail_overlap_msg: .asciz "TLS13_RECORD_FAIL_OVERLAP"
fail_nonce_status_msg: .asciz "TLS13_RECORD_FAIL_NONCE_STATUS"
fail_nonce_value_msg: .asciz "TLS13_RECORD_FAIL_NONCE_VALUE"
fail_nonce_overlap_msg: .asciz "TLS13_RECORD_FAIL_NONCE_OVERLAP"
fail_nonce_partial_msg: .asciz "TLS13_RECORD_FAIL_NONCE_PARTIAL_OVERLAP"
fail_nonce_iv_wrap_msg: .asciz "TLS13_RECORD_FAIL_NONCE_IV_WRAP"
fail_nonce_out_wrap_msg: .asciz "TLS13_RECORD_FAIL_NONCE_OUT_WRAP"
fail_record_in_wrap_msg: .asciz "TLS13_RECORD_FAIL_RECORD_IN_WRAP"
fail_record_out_wrap_msg: .asciz "TLS13_RECORD_FAIL_RECORD_OUT_WRAP"
fail_nonce_mutation_msg: .asciz "TLS13_RECORD_FAIL_NONCE_MUTATION"
exit_ok: .xword 0x20026, 0
exit_err: .xword 0x20026, 1

// 17-byte ciphertext: encrypted inner content type plus 16-byte tag.
.balign 8
record_valid: .byte 23,3,3,0,17,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17
record_wrong_type: .byte 21,3,3,0,17,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17
record_wrong_version: .byte 23,3,1,0,17,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17
record_large: .byte 23,3,3,0x41,0x01 // 16641 bytes > RFC ciphertext maximum
record_max: .byte 23,3,3,0x41,0x00
    .space 16640
iv_original: .byte 0,1,2,3,4,5,6,7,8,9,10,11
.balign 8
static_iv: .byte 0,1,2,3,4,5,6,7,8,9,10,11
nonce_expected: .byte 0,1,2,3,5,7,5,3,13,15,13,3
sequence_value: .xword 0x0102030405060708

.section .bss,"aw",%nobits
.balign 8
view: .zero K18_TLS13_RECORD_VIEW_BYTES
nonce_output: .zero 12
.balign 16
stack: .zero 2048
stack_top:
