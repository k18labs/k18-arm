// SPDX-License-Identifier: Apache-2.0
#include "hmac_hkdf_abi.inc"

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    ldr     x9, =stack_top
    mov     sp, x9

    // RFC 4231 case 1: key=0b*20, data="Hi There".
    ldr     x0, =digest_out
    ldr     x1, =key_0b_20_unaligned
    mov     x2, #20
    ldr     x3, =hi_there
    mov     x4, #8
    bl      k18_hmac_sha256
    cbnz    x0, fail_hmac1
    ldr     x0, =digest_out
    ldr     x1, =hmac_rfc4231_case1
    mov     x2, #32
    bl      compare_bytes
    cbnz    x0, fail_hmac1

    // Empty key and empty data.
    ldr     x0, =digest_out
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    mov     x4, xzr
    bl      k18_hmac_sha256
    cbnz    x0, fail_hmac_empty
    ldr     x0, =digest_out
    ldr     x1, =hmac_empty_empty
    mov     x2, #32
    bl      compare_bytes
    cbnz    x0, fail_hmac_empty

    // RFC 4231 case 6: key is longer than a SHA-256 block.
    ldr     x0, =digest_out
    ldr     x1, =key_aa_131
    mov     x2, #131
    ldr     x3, =long_message
    ldr     x4, =long_message_end
    sub     x4, x4, x3
    bl      k18_hmac_sha256
    cbnz    x0, fail_hmac_long
    ldr     x0, =digest_out
    ldr     x1, =hmac_rfc4231_case6
    mov     x2, #32
    bl      compare_bytes
    cbnz    x0, fail_hmac_long

    // RFC 5869 case 1 extract then expand to 42 bytes.
    ldr     x0, =prk_out
    ldr     x1, =salt_case1
    mov     x2, #13
    ldr     x3, =ikm_case1
    mov     x4, #22
    bl      k18_hkdf_sha256_extract
    cbnz    x0, fail_extract
    ldr     x0, =prk_out
    ldr     x1, =prk_rfc5869_case1
    mov     x2, #32
    bl      compare_bytes
    cbnz    x0, fail_extract
    ldr     x9, =expand_out
    mov     x10, #0xa5
    mov     x11, #48
.Lfill_expand:
    strb    w10, [x9], #1
    subs    x11, x11, #1
    b.ne    .Lfill_expand
    ldr     x0, =expand_out
    mov     x1, #42
    ldr     x2, =prk_out
    ldr     x3, =info_case1
    mov     x4, #10
    bl      k18_hkdf_sha256_expand
    cbnz    x0, fail_expand
    ldr     x0, =expand_out
    ldr     x1, =okm_rfc5869_case1
    mov     x2, #42
    bl      compare_bytes
    cbnz    x0, fail_expand
    ldr     x9, =expand_out
    ldrb    w10, [x9, #42]
    cmp     w10, #0xa5
    b.ne    fail_expand
    ldrb    w10, [x9, #47]
    cmp     w10, #0xa5
    b.ne    fail_expand

    // Empty salt is accepted and equivalent to HashLen zero bytes.
    ldr     x0, =prk_out
    mov     x1, xzr
    mov     x2, xzr
    ldr     x3, =ikm_case1
    mov     x4, #22
    bl      k18_hkdf_sha256_extract
    cbnz    x0, fail_empty_salt

    // Empty expansion is a no-op even with unused null inputs.
    mov     x0, xzr
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    mov     x4, xzr
    bl      k18_hkdf_sha256_expand
    cbnz    x0, fail_zero_expand

    // Reject oversized inputs before dereferencing their pointers.
    ldr     x0, =digest_out
    ldr     x1, =key_0b_20_unaligned
    mov     x2, #(K18_HMAC_MAX_KEY + 1)
    mov     x3, xzr
    mov     x4, xzr
    bl      k18_hmac_sha256
    cmp     x0, #K18_CRYPTO_LENGTH
    b.ne    fail_length
    mov     x0, xzr
    mov     x1, #(K18_HKDF_MAX_OUTPUT + 1)
    mov     x2, xzr
    mov     x3, xzr
    mov     x4, xzr
    bl      k18_hkdf_sha256_expand
    cmp     x0, #K18_CRYPTO_LENGTH
    b.ne    fail_length

    // Reject wrapped spans before reading input.
    ldr     x0, =digest_out
    mov     x1, #-4
    mov     x2, #8
    mov     x3, xzr
    mov     x4, xzr
    bl      k18_hmac_sha256
    cmp     x0, #K18_CRYPTO_ARGUMENT
    b.ne    fail_wrap

    // Output cannot alias key or data; failed calls leave input unchanged.
    ldr     x9, =alias_bytes
    ldr     x0, =alias_bytes
    ldr     x1, =alias_bytes
    mov     x2, #8
    mov     x3, xzr
    mov     x4, xzr
    bl      k18_hmac_sha256
    cmp     x0, #K18_CRYPTO_OVERLAP
    b.ne    fail_overlap
    ldr     x0, =alias_bytes
    ldr     x1, =alias_expected
    mov     x2, #32
    bl      compare_bytes
    cbnz    x0, fail_overlap

    // Output cannot alias data either.
    ldr     x0, =alias_bytes
    ldr     x1, =key_0b_20_unaligned
    mov     x2, #20
    ldr     x3, =alias_bytes
    mov     x4, #8
    bl      k18_hmac_sha256
    cmp     x0, #K18_CRYPTO_OVERLAP
    b.ne    fail_overlap
    ldr     x0, =alias_bytes
    ldr     x1, =alias_expected
    mov     x2, #32
    bl      compare_bytes
    cbnz    x0, fail_overlap

    // HKDF output cannot overwrite its PRK or info input.
    ldr     x0, =prk_out
    mov     x1, #32
    ldr     x2, =prk_out
    mov     x3, xzr
    mov     x4, xzr
    bl      k18_hkdf_sha256_expand
    cmp     x0, #K18_CRYPTO_OVERLAP
    b.ne    fail_overlap

    // Nonempty data below the output must not bypass HMAC's private-frame
    // overlap check when the key itself is in the upcoming frame.
    mov     x9, sp
    sub     x9, x9, #1024
    mov     w10, #0x5c
    mov     x11, #20
21: strb    w10, [x9], #1
    subs    x11, x11, #1
    b.ne    21b
    ldr     x0, =digest_out
    mov     w10, #0xa5
    mov     x11, #32
    ldr     x12, =digest_out
22: strb    w10, [x12], #1
    subs    x11, x11, #1
    b.ne    22b
    ldr     x0, =digest_out
    mov     x1, sp
    sub     x1, x1, #1024
    mov     x2, #20
    ldr     x3, =hi_there
    mov     x4, #8
    bl      k18_hmac_sha256
    cmp     x0, #K18_CRYPTO_OVERLAP
    b.ne    fail_hmac_stack_overlap
    ldr     x0, =digest_out
    ldr     x1, =sentinel_a5_32
    mov     x2, #32
    bl      compare_bytes
    cbnz    x0, fail_hmac_stack_overlap
    mov     x0, sp
    sub     x0, x0, #1024
    ldr     x1, =sentinel_5c_20
    mov     x2, #20
    bl      compare_bytes
    cbnz    x0, fail_hmac_stack_overlap

    // Nonempty info below the output must not bypass HKDF's private-frame
    // overlap check when the PRK lies in the upcoming frame.
    mov     x9, sp
    sub     x9, x9, #512
    mov     w10, #0x6d
    mov     x11, #32
23: strb    w10, [x9], #1
    subs    x11, x11, #1
    b.ne    23b
    mov     w10, #0xa5
    mov     x11, #32
    ldr     x12, =expand_out
24: strb    w10, [x12], #1
    subs    x11, x11, #1
    b.ne    24b
    ldr     x0, =expand_out
    mov     x1, #32
    mov     x2, sp
    sub     x2, x2, #512
    ldr     x3, =info_case1
    mov     x4, #10
    bl      k18_hkdf_sha256_expand
    cmp     x0, #K18_CRYPTO_OVERLAP
    b.ne    fail_hkdf_stack_overlap
    ldr     x0, =expand_out
    ldr     x1, =sentinel_a5_32
    mov     x2, #32
    bl      compare_bytes
    cbnz    x0, fail_hkdf_stack_overlap
    mov     x0, sp
    sub     x0, x0, #512
    ldr     x1, =sentinel_6d_32
    mov     x2, #32
    bl      compare_bytes
    cbnz    x0, fail_hkdf_stack_overlap

    ldr     x0, =pass_message
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_success
    hlt     #0xf000
1:  wfe
    b       1b

compare_bytes:
    mov     x3, #0
.Lcompare_loop:
    cmp     x3, x2
    b.hs    .Lcompare_equal
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    .Lcompare_different
    add     x3, x3, #1
    b       .Lcompare_loop
.Lcompare_equal:
    mov     x0, #0
    ret
.Lcompare_different:
    mov     x0, #1
    ret

fail_hmac1:      ldr x0, =msg_hmac1; b fail
fail_hmac_empty: ldr x0, =msg_hmac_empty; b fail
fail_hmac_long:  ldr x0, =msg_hmac_long; b fail
fail_extract:    ldr x0, =msg_extract; b fail
fail_expand:     ldr x0, =msg_expand; b fail
fail_empty_salt: ldr x0, =msg_empty_salt; b fail
fail_zero_expand: ldr x0, =msg_zero_expand; b fail
fail_length:     ldr x0, =msg_length; b fail
fail_wrap:       ldr x0, =msg_wrap; b fail
fail_overlap:    ldr x0, =msg_overlap; b fail
fail_hmac_stack_overlap: ldr x0, =msg_hmac_stack_overlap; b fail
fail_hkdf_stack_overlap: ldr x0, =msg_hkdf_stack_overlap; b fail
fail:
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_failure
    hlt     #0xf000
2:  wfe
    b       2b
semihost_write0:
    mov     x1, x0
    mov     x0, #4
    hlt     #0xf000
    ret

.section .rodata
.balign 8
pass_message: .asciz "HMAC_HKDF_MODEL_PASS\n"
msg_hmac1: .asciz "HMAC_HKDF_FAIL_HMAC_RFC4231_1\n"
msg_hmac_empty: .asciz "HMAC_HKDF_FAIL_HMAC_EMPTY\n"
msg_hmac_long: .asciz "HMAC_HKDF_FAIL_HMAC_LONG_KEY\n"
msg_extract: .asciz "HMAC_HKDF_FAIL_EXTRACT\n"
msg_expand: .asciz "HMAC_HKDF_FAIL_EXPAND\n"
msg_empty_salt: .asciz "HMAC_HKDF_FAIL_EMPTY_SALT\n"
msg_zero_expand: .asciz "HMAC_HKDF_FAIL_ZERO_EXPAND\n"
msg_length: .asciz "HMAC_HKDF_FAIL_LENGTH\n"
msg_wrap: .asciz "HMAC_HKDF_FAIL_WRAPPED_SPAN\n"
msg_overlap: .asciz "HMAC_HKDF_FAIL_OVERLAP\n"
msg_hmac_stack_overlap: .asciz "HMAC_HKDF_FAIL_HMAC_STACK_OVERLAP\n"
msg_hkdf_stack_overlap: .asciz "HMAC_HKDF_FAIL_HKDF_STACK_OVERLAP\n"
sentinel_a5_32: .rept 32; .byte 0xa5; .endr
sentinel_5c_20: .rept 20; .byte 0x5c; .endr
sentinel_6d_32: .rept 32; .byte 0x6d; .endr

hmac_rfc4231_case1:
    .byte 0xb0,0x34,0x4c,0x61,0xd8,0xdb,0x38,0x53
    .byte 0x5c,0xa8,0xaf,0xce,0xaf,0x0b,0xf1,0x2b
    .byte 0x88,0x1d,0xc2,0x00,0xc9,0x83,0x3d,0xa7
    .byte 0x26,0xe9,0x37,0x6c,0x2e,0x32,0xcf,0xf7
hmac_empty_empty:
    .byte 0xb6,0x13,0x67,0x9a,0x08,0x14,0xd9,0xec
    .byte 0x77,0x2f,0x95,0xd7,0x78,0xc3,0x5f,0xc5
    .byte 0xff,0x16,0x97,0xc4,0x93,0x71,0x56,0x53
    .byte 0xc6,0xc7,0x12,0x14,0x42,0x92,0xc5,0xad
hmac_rfc4231_case6:
    .byte 0x60,0xe4,0x31,0x59,0x1e,0xe0,0xb6,0x7f
    .byte 0x0d,0x8a,0x26,0xaa,0xcb,0xf5,0xb7,0x7f
    .byte 0x8e,0x0b,0xc6,0x21,0x37,0x28,0xc5,0x14
    .byte 0x05,0x46,0x04,0x0f,0x0e,0xe3,0x7f,0x54
prk_rfc5869_case1:
    .byte 0x07,0x77,0x09,0x36,0x2c,0x2e,0x32,0xdf
    .byte 0x0d,0xdc,0x3f,0x0d,0xc4,0x7b,0xba,0x63
    .byte 0x90,0xb6,0xc7,0x3b,0xb5,0x0f,0x9c,0x31
    .byte 0x22,0xec,0x84,0x4a,0xd7,0xc2,0xb3,0xe5
okm_rfc5869_case1:
    .byte 0x3c,0xb2,0x5f,0x25,0xfa,0xac,0xd5,0x7a
    .byte 0x90,0x43,0x4f,0x64,0xd0,0x36,0x2f,0x2a
    .byte 0x2d,0x2d,0x0a,0x90,0xcf,0x1a,0x5a,0x4c
    .byte 0x5d,0xb0,0x2d,0x56,0xec,0xc4,0xc5,0xbf
    .byte 0x34,0x00,0x72,0x08,0xd5,0xb8,0x87,0x18
    .byte 0x58,0x65

.section .data
.balign 8
.byte 0xff
key_0b_20_unaligned: .rept 20; .byte 0x0b; .endr
hi_there: .ascii "Hi There"
key_aa_131: .rept 131; .byte 0xaa; .endr
long_message: .ascii "Test Using Larger Than Block-Size Key - Hash Key First"
long_message_end:
salt_case1: .byte 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c
ikm_case1: .rept 22; .byte 0x0b; .endr
info_case1: .byte 0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9
alias_bytes: .rept 32; .byte 0x5a; .endr
alias_expected: .rept 32; .byte 0x5a; .endr
.balign 8
digest_out: .space 32
prk_out: .space 32
expand_out: .space 48
.balign 8
exit_success: .xword 0x20026,0
exit_failure: .xword 0x20026,1

.bss
.balign 16
stack: .space 32768
stack_top:
