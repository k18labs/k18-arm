// SPDX-License-Identifier: Apache-2.0
#include "aes_gcm_abi.inc"

.equ BOUNDARY_DATA_BYTES, K18_AES_GCM_MAX_BYTES
.equ X28_SENTINEL, 0x0123456789abcdef

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    ldr     x9, =stack_top
    mov     sp, x9

    // NIST SP 800-38D, AES-128, empty AAD and plaintext.
    ldr     x0, =request
    bl      fill_request_128
    bl      arm_aes_gcm
    cbnz    x0, fail_empty
    ldr     x0, =tag
    ldr     x1, =tag_empty_128
    mov     x2, #16
    bl      compare
    cbnz    x0, fail_empty

    // NIST SP 800-38D, AES-128, one zero block and no AAD.
    ldr     x0, =request
    bl      fill_request_128
    ldr     x9, =request
    ldr     x10, =plain_zero
    str     x10, [x9, #K18_AES_GCM_INPUT]
    ldr     x10, =cipher
    str     x10, [x9, #K18_AES_GCM_OUTPUT]
    mov     x10, #16
    str     x10, [x9, #K18_AES_GCM_DATA_LEN]
    ldr     x28, =X28_SENTINEL
    bl      arm_aes_gcm
    ldr     x9, =X28_SENTINEL
    cmp     x28, x9
    b.ne    fail_seal_x28
    cbnz    x0, fail_aes128_status
    ldr     x0, =cipher
    ldr     x1, =cipher_128
    mov     x2, #16
    bl      compare
    cbnz    x0, fail_aes128_cipher
    ldr     x0, =tag
    ldr     x1, =tag_128
    mov     x2, #16
    bl      compare
    cbnz    x0, fail_aes128_tag

    // NIST SP 800-38D, AES-128, 20-byte AAD and 60-byte plaintext.
    ldr     x0, =request
    bl      fill_request_128
    ldr     x9, =request
    ldr     x10, =key_nist128
    str     x10, [x9, #K18_AES_GCM_REQ_KEY]
    ldr     x10, =nonce_nist
    str     x10, [x9, #K18_AES_GCM_NONCE]
    ldr     x10, =aad_nist
    str     x10, [x9, #K18_AES_GCM_AAD]
    mov     x10, #20
    str     x10, [x9, #K18_AES_GCM_AAD_LEN]
    ldr     x10, =plain_nist_unaligned+1
    str     x10, [x9, #K18_AES_GCM_INPUT]
    ldr     x10, =cipher_nist_unaligned+1
    str     x10, [x9, #K18_AES_GCM_OUTPUT]
    mov     x10, #60
    str     x10, [x9, #K18_AES_GCM_DATA_LEN]
    ldr     x10, =tag_nist
    str     x10, [x9, #K18_AES_GCM_TAG]
    mov     x0, x9
    bl      arm_aes_gcm
    cbnz    x0, fail_nist128_status
    ldr     x0, =cipher_nist_unaligned+1
    ldr     x1, =cipher_nist_expected
    mov     x2, #60
    bl      compare
    cbnz    x0, fail_nist128_cipher
    ldr     x0, =tag_nist
    ldr     x1, =tag_nist_expected
    mov     x2, #16
    bl      compare
    cbnz    x0, fail_nist128_tag

    // NIST SP 800-38D, AES-256, one zero block.
    ldr     x0, =request
    bl      fill_request_128
    ldr     x9, =request
    ldr     x10, =key_zero
    str     x10, [x9, #K18_AES_GCM_REQ_KEY]
    mov     x10, #32
    str     x10, [x9, #K18_AES_GCM_KEY_LEN]
    ldr     x10, =plain_zero
    str     x10, [x9, #K18_AES_GCM_INPUT]
    ldr     x10, =cipher256
    str     x10, [x9, #K18_AES_GCM_OUTPUT]
    mov     x10, #16
    str     x10, [x9, #K18_AES_GCM_DATA_LEN]
    ldr     x10, =tag256
    str     x10, [x9, #K18_AES_GCM_TAG]
    mov     x0, x9
    bl      arm_aes_gcm
    cbnz    x0, fail_aes256_status
    ldr     x0, =cipher256
    ldr     x1, =cipher_256
    mov     x2, #16
    bl      compare
    cbnz    x0, fail_aes256_cipher
    ldr     x0, =tag256
    ldr     x1, =tag_256
    mov     x2, #16
    bl      compare
    cbnz    x0, fail_aes256_tag

    // Authentication failure must preserve final output and wipe scratch.
    ldr     x0, =request
    bl      fill_request_128
    ldr     x9, =request
    mov     w10, #K18_AES_GCM_OPEN
    str     w10, [x9, #K18_AES_GCM_MODE]
    ldr     x10, =cipher
    str     x10, [x9, #K18_AES_GCM_INPUT]
    ldr     x10, =plaintext_out
    str     x10, [x9, #K18_AES_GCM_OUTPUT]
    ldr     x11, =plaintext_out
    mov     w12, #0xa5
    mov     x13, #16
11: strb    w12, [x11], #1
    subs    x13, x13, #1
    b.ne    11b
    mov     x10, #16
    str     x10, [x9, #K18_AES_GCM_DATA_LEN]
    ldr     x10, =scratch
    str     x10, [x9, #K18_AES_GCM_SCRATCH]
    mov     x10, #32
    str     x10, [x9, #K18_AES_GCM_SCRATCH_LEN]
    ldr     x10, =tag_bad
    str     x10, [x9, #K18_AES_GCM_TAG]
    mov     x0, x9
    ldr     x28, =X28_SENTINEL
    bl      arm_aes_gcm
    ldr     x9, =X28_SENTINEL
    cmp     x28, x9
    b.ne    fail_open_x28
    cmp     x0, #K18_AES_GCM_AUTH
    b.eq    10f
    cmp     x0, #K18_AES_GCM_OVERLAP
    b.eq    fail_auth_overlap
    cmp     x0, #K18_AES_GCM_ARGUMENT
    b.eq    fail_auth_argument
    cmp     x0, #K18_AES_GCM_LENGTH
    b.eq    fail_auth_length
    cmp     x0, #K18_AES_GCM_MODE
    b.eq    fail_auth_mode
    cmp     x0, #K18_AES_GCM_KEY_SIZE
    b.eq    fail_auth_key
    cbz     x0, fail_auth_accepted
    b       fail_auth_status
10:
    ldr     x0, =plaintext_out
    ldr     x1, =sentinel_out
    mov     x2, #16
    bl      compare
    cbnz    x0, fail_auth_output
    ldr     x0, =scratch
    ldr     x1, =zero32
    mov     x2, #32
    bl      compare
    cbnz    x0, fail_auth_scratch

    // Tampering with ciphertext also fails closed and clears the full scratch.
    ldr     x9, =request
    ldr     x10, =tag
    str     x10, [x9, #K18_AES_GCM_TAG]
    ldr     x10, =cipher
    ldrb    w11, [x10]
    eor     w12, w11, #1
    strb    w12, [x10]
    mov     x0, x9
    bl      arm_aes_gcm
    cmp     x0, #K18_AES_GCM_AUTH
    b.ne    fail_cipher_auth
    ldr     x0, =plaintext_out
    ldr     x1, =sentinel_out
    mov     x2, #16
    bl      compare
    cbnz    x0, fail_cipher_auth
    ldr     x0, =scratch
    ldr     x1, =zero32
    mov     x2, #32
    bl      compare
    cbnz    x0, fail_cipher_auth
    ldr     x9, =cipher
    ldr     x10, =cipher_128
    ldrb    w11, [x10]
    strb    w11, [x9]

    // Successful open publishes only after verification, then wipes scratch.
    ldr     x9, =request
    ldr     x10, =tag
    str     x10, [x9, #K18_AES_GCM_TAG]
    mov     x0, x9
    bl      arm_aes_gcm
    cbnz    x0, fail_open
    ldr     x0, =plaintext_out
    ldr     x1, =plain_zero
    mov     x2, #16
    bl      compare
    cbnz    x0, fail_open
    ldr     x0, =scratch
    ldr     x1, =zero32
    mov     x2, #32
    bl      compare
    cbnz    x0, fail_open

    // Oversized requests fail before changing caller output.
    ldr     x0, =request
    bl      fill_request_128
    ldr     x9, =request
    ldr     x10, =plain_zero
    str     x10, [x9, #K18_AES_GCM_INPUT]
    ldr     x10, =plaintext_out
    str     x10, [x9, #K18_AES_GCM_OUTPUT]
    ldr     x11, =plaintext_out
    mov     w12, #0xa5
    mov     x13, #16
12: strb    w12, [x11], #1
    subs    x13, x13, #1
    b.ne    12b
    mov     x10, #(K18_AES_GCM_MAX_BYTES+1)
    str     x10, [x9, #K18_AES_GCM_DATA_LEN]
    mov     x0, x9
    bl      arm_aes_gcm
    cmp     x0, #K18_AES_GCM_LENGTH
    b.ne    fail_invalid_length_status
    ldr     x0, =plaintext_out
    ldr     x1, =sentinel_out
    mov     x2, #16
    bl      compare
    cbnz    x0, fail_invalid_length_output

    // In-place encryption is rejected before touching the shared span.
    ldr     x0, =request
    bl      fill_request_128
    ldr     x9, =request
    ldr     x10, =plain_zero
    str     x10, [x9, #K18_AES_GCM_INPUT]
    str     x10, [x9, #K18_AES_GCM_OUTPUT]
    mov     x10, #16
    str     x10, [x9, #K18_AES_GCM_DATA_LEN]
    mov     x0, x9
    bl      arm_aes_gcm
    cmp     x0, #K18_AES_GCM_OVERLAP
    b.ne    fail_overlap
    ldr     x0, =plain_zero
    ldr     x1, =zero16
    mov     x2, #16
    bl      compare
    cbnz    x0, fail_overlap

    // Empty OPEN still requires a pointer when scratch_len advertises storage.
    ldr     x0, =request
    bl      fill_request_128
    ldr     x9, =request
    mov     w10, #K18_AES_GCM_OPEN
    str     w10, [x9, #K18_AES_GCM_MODE]
    str     xzr, [x9, #K18_AES_GCM_SCRATCH]
    mov     x10, #16
    str     x10, [x9, #K18_AES_GCM_SCRATCH_LEN]
    mov     x0, x9
    bl      arm_aes_gcm
    cmp     x0, #K18_AES_GCM_ARGUMENT
    b.ne    fail_null_scratch

    // AES-128-GCM with a zero key, nonce, and 16385-byte plaintext, and no AAD.
    ldr     x0, =request
    bl      fill_request_128
    ldr     x9, =request
    ldr     x10, =plain_boundary
    str     x10, [x9, #K18_AES_GCM_INPUT]
    ldr     x10, =cipher_boundary
    str     x10, [x9, #K18_AES_GCM_OUTPUT]
    mov     x10, #BOUNDARY_DATA_BYTES
    str     x10, [x9, #K18_AES_GCM_DATA_LEN]
    mov     x0, x9
    bl      arm_aes_gcm
    cbnz    x0, fail_boundary_status
    ldr     x0, =cipher_boundary + BOUNDARY_DATA_BYTES - 32
    ldr     x1, =cipher_boundary_tail
    mov     x2, #32
    bl      compare
    cbnz    x0, fail_boundary_cipher
    ldr     x0, =tag
    ldr     x1, =tag_boundary
    mov     x2, #16
    bl      compare
    cbnz    x0, fail_boundary_tag

    ldr     x0, =pass_message
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_success
    hlt     #0xf000
1:  wfe
    b       1b

fill_request_128:
    stp     x29, x30, [sp, #-16]!
    mov     x29, x0
    ldr     x9, =key_zero
    str     x9, [x29, #K18_AES_GCM_REQ_KEY]
    mov     x9, #16
    str     x9, [x29, #K18_AES_GCM_KEY_LEN]
    ldr     x9, =nonce_zero
    str     x9, [x29, #K18_AES_GCM_NONCE]
    str     xzr, [x29, #K18_AES_GCM_AAD]
    str     xzr, [x29, #K18_AES_GCM_AAD_LEN]
    str     xzr, [x29, #K18_AES_GCM_INPUT]
    str     xzr, [x29, #K18_AES_GCM_OUTPUT]
    str     xzr, [x29, #K18_AES_GCM_DATA_LEN]
    ldr     x9, =tag
    str     x9, [x29, #K18_AES_GCM_TAG]
    str     xzr, [x29, #K18_AES_GCM_SCRATCH]
    str     xzr, [x29, #K18_AES_GCM_SCRATCH_LEN]
    str     wzr, [x29, #K18_AES_GCM_MODE]
    str     wzr, [x29, #K18_AES_GCM_RESERVED]
    ldp     x29, x30, [sp], #16
    ret

compare:
    mov     x3, #0
2:  cmp     x3, x2
    b.hs    4f
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    3f
    add     x3, x3, #1
    b       2b
3:  mov     x0, #1
    ret
4:  mov     x0, #0
    ret

fail_empty: ldr x0, =msg_empty; b fail
fail_aes128: ldr x0, =msg_aes128; b fail
fail_aes128_status: ldr x0, =msg_aes128_status; b fail
fail_aes128_cipher: ldr x0, =msg_aes128_cipher; b fail
fail_aes128_tag: ldr x0, =msg_aes128_tag; b fail
fail_nist128_status: ldr x0, =msg_nist128_status; b fail
fail_nist128_cipher: ldr x0, =msg_nist128_cipher; b fail
fail_nist128_tag: ldr x0, =msg_nist128_tag; b fail
fail_aes256_status: ldr x0, =msg_aes256_status; b fail
fail_aes256_cipher: ldr x0, =msg_aes256_cipher; b fail
fail_aes256_tag: ldr x0, =msg_aes256_tag; b fail
fail_auth: ldr x0, =msg_auth; b fail
fail_auth_status: ldr x0, =msg_auth_status; b fail
fail_auth_overlap: ldr x0, =msg_auth_overlap; b fail
fail_auth_argument: ldr x0, =msg_auth_argument; b fail
fail_auth_length: ldr x0, =msg_auth_length; b fail
fail_auth_accepted: ldr x0, =msg_auth_accepted; b fail
fail_auth_mode: ldr x0, =msg_auth_mode; b fail
fail_auth_key: ldr x0, =msg_auth_key; b fail
fail_auth_output: ldr x0, =msg_auth_output; b fail
fail_auth_scratch: ldr x0, =msg_auth_scratch; b fail
fail_cipher_auth: ldr x0, =msg_cipher_auth; b fail
fail_invalid_length_status: ldr x0, =msg_invalid_length_status; b fail
fail_invalid_length_output: ldr x0, =msg_invalid_length_output; b fail
fail_overlap: ldr x0, =msg_overlap; b fail
fail_null_scratch: ldr x0, =msg_null_scratch; b fail
fail_open: ldr x0, =msg_open; b fail
fail_seal_x28: ldr x0, =msg_seal_x28; b fail
fail_open_x28: ldr x0, =msg_open_x28; b fail
fail_boundary_status: ldr x0, =msg_boundary_status; b fail
fail_boundary_cipher: ldr x0, =msg_boundary_cipher; b fail
fail_boundary_tag: ldr x0, =msg_boundary_tag; b fail
fail:
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_failure
    hlt     #0xf000
5:  wfe
    b       5b
semihost_write0:
    mov     x1, x0
    mov     x0, #4
    hlt     #0xf000
    ret

.section .rodata
.balign 8
pass_message: .asciz "AES_GCM_MODEL_PASS\n"
msg_empty: .asciz "AES_GCM_FAIL_EMPTY\n"
msg_aes128: .asciz "AES_GCM_FAIL_AES128\n"
msg_aes128_status: .asciz "AES_GCM_FAIL_AES128_STATUS\n"
msg_aes128_cipher: .asciz "AES_GCM_FAIL_AES128_CIPHER\n"
msg_aes128_tag: .asciz "AES_GCM_FAIL_AES128_TAG\n"
msg_nist128_status: .asciz "AES_GCM_FAIL_NONEMPTY_AAD_STATUS\n"
msg_nist128_cipher: .asciz "AES_GCM_FAIL_NONEMPTY_AAD_CIPHER\n"
msg_nist128_tag: .asciz "AES_GCM_FAIL_NONEMPTY_AAD_TAG\n"
msg_aes256: .asciz "AES_GCM_FAIL_AES256\n"
msg_aes256_status: .asciz "AES_GCM_FAIL_AES256_STATUS\n"
msg_aes256_cipher: .asciz "AES_GCM_FAIL_AES256_CIPHER\n"
msg_aes256_tag: .asciz "AES_GCM_FAIL_AES256_TAG\n"
msg_auth: .asciz "AES_GCM_FAIL_AUTH_WIPE\n"
msg_auth_status: .asciz "AES_GCM_FAIL_AUTH_STATUS\n"
msg_auth_overlap: .asciz "AES_GCM_FAIL_AUTH_OVERLAP\n"
msg_auth_argument: .asciz "AES_GCM_FAIL_AUTH_ARGUMENT\n"
msg_auth_length: .asciz "AES_GCM_FAIL_AUTH_LENGTH\n"
msg_auth_accepted: .asciz "AES_GCM_FAIL_AUTH_ACCEPTED\n"
msg_auth_mode: .asciz "AES_GCM_FAIL_AUTH_MODE\n"
msg_auth_key: .asciz "AES_GCM_FAIL_AUTH_KEY\n"
msg_auth_output: .asciz "AES_GCM_FAIL_AUTH_OUTPUT\n"
msg_auth_scratch: .asciz "AES_GCM_FAIL_AUTH_SCRATCH\n"
msg_cipher_auth: .asciz "AES_GCM_FAIL_CIPHER_AUTH\n"
msg_invalid_length_status: .asciz "AES_GCM_FAIL_INVALID_LENGTH_STATUS\n"
msg_invalid_length_output: .asciz "AES_GCM_FAIL_INVALID_LENGTH_OUTPUT\n"
msg_overlap: .asciz "AES_GCM_FAIL_OVERLAP\n"
msg_null_scratch: .asciz "AES_GCM_FAIL_NULL_SCRATCH\n"
msg_open: .asciz "AES_GCM_FAIL_OPEN\n"
msg_seal_x28: .asciz "AES_GCM_FAIL_SEAL_X28\n"
msg_open_x28: .asciz "AES_GCM_FAIL_OPEN_X28\n"
msg_boundary_status: .asciz "AES_GCM_FAIL_COUNTER_BOUNDARY_STATUS\n"
msg_boundary_cipher: .asciz "AES_GCM_FAIL_COUNTER_BOUNDARY_CIPHER\n"
msg_boundary_tag: .asciz "AES_GCM_FAIL_COUNTER_BOUNDARY_TAG\n"
tag_empty_128: .byte 0x58,0xe2,0xfc,0xce,0xfa,0x7e,0x30,0x61,0x36,0x7f,0x1d,0x57,0xa4,0xe7,0x45,0x5a
cipher_128: .byte 0x03,0x88,0xda,0xce,0x60,0xb6,0xa3,0x92,0xf3,0x28,0xc2,0xb9,0x71,0xb2,0xfe,0x78
tag_128: .byte 0xab,0x6e,0x47,0xd4,0x2c,0xec,0x13,0xbd,0xf5,0x3a,0x67,0xb2,0x12,0x57,0xbd,0xdf
cipher_256: .byte 0xce,0xa7,0x40,0x3d,0x4d,0x60,0x6b,0x6e,0x07,0x4e,0xc5,0xd3,0xba,0xf3,0x9d,0x18
tag_256: .byte 0xd0,0xd1,0xc8,0xa7,0x99,0x99,0x6b,0xf0,0x26,0x5b,0x98,0xb5,0xd4,0x8a,0xb9,0x19
cipher_nist_expected: .byte 0x42,0x83,0x1e,0xc2,0x21,0x77,0x74,0x24,0x4b,0x72,0x21,0xb7,0x84,0xd0,0xd4,0x9c
    .byte 0xe3,0xaa,0x21,0x2f,0x2c,0x02,0xa4,0xe0,0x35,0xc1,0x7e,0x23,0x29,0xac,0xa1,0x2e
    .byte 0x21,0xd5,0x14,0xb2,0x54,0x66,0x93,0x1c,0x7d,0x8f,0x6a,0x5a,0xac,0x84,0xaa,0x05
    .byte 0x1b,0xa3,0x0b,0x39,0x6a,0x0a,0xac,0x97,0x3d,0x58,0xe0,0x91
tag_nist_expected: .byte 0x5b,0xc9,0x4f,0xbc,0x32,0x21,0xa5,0xdb,0x94,0xfa,0xe9,0x5a,0xe7,0x12,0x1a,0x47
// Last 32 ciphertext bytes and the full tag from Python cryptography 46.0.5 AESGCM.
cipher_boundary_tail:
    .byte 0xff,0x4e,0x7a,0xcd,0x1c,0x79,0x96,0x7f,0xeb,0xab,0x0f,0x74,0x65,0xd4,0x50,0x52
    .byte 0x49,0xb5,0xa5,0x91,0xc2,0x60,0x08,0xd5,0xf9,0x17,0x61,0x1b,0x40,0xcd,0x69,0x23
tag_boundary: .byte 0x60,0x75,0x9f,0x1a,0xf1,0x14,0x59,0x31,0x14,0x09,0x10,0x51,0x65,0x54,0x8e,0x70
.section .data
.balign 8
key_zero: .space 32
key_nist128: .byte 0xfe,0xff,0xe9,0x92,0x86,0x65,0x73,0x1c,0x6d,0x6a,0x8f,0x94,0x67,0x30,0x83,0x08
nonce_nist: .byte 0xca,0xfe,0xba,0xbe,0xfa,0xce,0xdb,0xad,0xde,0xca,0xf8,0x88
aad_nist: .byte 0xfe,0xed,0xfa,0xce,0xde,0xad,0xbe,0xef,0xfe,0xed,0xfa,0xce,0xde,0xad,0xbe,0xef,0xab,0xad,0xda,0xd2
plain_nist_unaligned: .byte 0x00,0xd9,0x31,0x32,0x25,0xf8,0x84,0x06,0xe5,0xa5,0x59,0x09,0xc5,0xaf,0xf5,0x26,0x9a
    .byte 0x86,0xa7,0xa9,0x53,0x15,0x34,0xf7,0xda,0x2e,0x4c,0x30,0x3d,0x8a,0x31,0x8a,0x72
    .byte 0x1c,0x3c,0x0c,0x95,0x95,0x68,0x09,0x53,0x2f,0xcf,0x0e,0x24,0x49,0xa6,0xb5,0x25
    .byte 0xb1,0x6a,0xed,0xf5,0xaa,0x0d,0xe6,0x57,0xba,0x63,0x7b,0x39
cipher_nist_unaligned: .space 61
cipher256: .space 16
tag_nist: .space 16
tag256: .space 16
nonce_zero: .space 12
plain_zero: .space 16
tag_bad: .byte 0xab,0x6e,0x47,0xd4,0x2c,0xec,0x13,0xbd,0xf5,0x3a,0x67,0xb2,0x12,0x57,0xbd,0xde
sentinel_out: .rept 16; .byte 0xa5; .endr
zero16: .space 16
zero32: .space 32
.balign 8
request: .space K18_AES_GCM_REQ_BYTES
tag: .space 16
cipher: .space 16
plaintext_out: .rept 16; .byte 0xa5; .endr
scratch: .rept 32; .byte 0x5a; .endr
.balign 8
exit_success: .xword 0x20026,0
exit_failure: .xword 0x20026,1
.bss
.balign 16
plain_boundary: .space BOUNDARY_DATA_BYTES
cipher_boundary: .space BOUNDARY_DATA_BYTES
.balign 16
stack: .space 32768
stack_top:
