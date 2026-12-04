#include "aes_gcm_abi.inc"

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    ldr     x9, =stack_top
    mov     sp, x9

    ldr     x0, =key
    ldr     x1, =plain
    ldr     x2, =output
    bl      arm_aes128_encrypt_block
    cbnz    x0, fail_vector_status
    ldr     x0, =output
    ldr     x1, =expected
    mov     x2, #16
    bl      compare
    cbnz    x0, fail_vector

    // Null arguments are rejected before any read or write.
    bl      fill_sentinel
    ldr     x1, =plain
    ldr     x2, =output
    mov     x0, xzr
    bl      arm_aes128_encrypt_block
    cmp     x0, #K18_AES_GCM_ARGUMENT
    b.ne    fail_null
    bl      check_sentinel
    cbnz    x0, fail_null_output
    bl      fill_sentinel
    ldr     x0, =key
    mov     x1, xzr
    ldr     x2, =output
    bl      arm_aes128_encrypt_block
    cmp     x0, #K18_AES_GCM_ARGUMENT
    b.ne    fail_null
    bl      check_sentinel
    cbnz    x0, fail_null_output
    bl      fill_sentinel
    ldr     x0, =key
    ldr     x1, =plain
    mov     x2, xzr
    bl      arm_aes128_encrypt_block
    cmp     x0, #K18_AES_GCM_ARGUMENT
    b.ne    fail_null
    bl      check_sentinel
    cbnz    x0, fail_null_output

    // Reject wrapping spans before dereferencing them.
    bl      fill_sentinel
    mov     x0, #-8
    ldr     x1, =plain
    ldr     x2, =output
    bl      arm_aes128_encrypt_block
    cmp     x0, #K18_AES_GCM_ARGUMENT
    b.ne    fail_wrap
    bl      check_sentinel
    cbnz    x0, fail_wrap_output
    bl      fill_sentinel
    ldr     x0, =key
    mov     x1, #-8
    ldr     x2, =output
    bl      arm_aes128_encrypt_block
    cmp     x0, #K18_AES_GCM_ARGUMENT
    b.ne    fail_wrap
    bl      check_sentinel
    cbnz    x0, fail_wrap_output
    bl      fill_sentinel
    ldr     x0, =key
    ldr     x1, =plain
    mov     x2, #-8
    bl      arm_aes128_encrypt_block
    cmp     x0, #K18_AES_GCM_ARGUMENT
    b.ne    fail_wrap
    bl      check_sentinel
    cbnz    x0, fail_wrap_output
    bl      fill_sentinel
    ldr     x0, =key
    ldr     x1, =plain
    mov     x2, #-8
    bl      arm_aes128_encrypt_block
    cmp     x0, #K18_AES_GCM_ARGUMENT
    b.ne    fail_wrap
    bl      check_sentinel
    cbnz    x0, fail_wrap_output

    // Output may not overlap either input span.
    ldr     x0, =key
    ldr     x1, =plain
    mov     x2, x0
    bl      arm_aes128_encrypt_block
    cmp     x0, #K18_AES_GCM_OVERLAP
    b.ne    fail_overlap
    ldr     x0, =key
    ldr     x1, =key_expected
    mov     x2, #16
    bl      compare
    cbnz    x0, fail_overlap_output
    ldr     x0, =key
    ldr     x1, =plain
    add     x2, x1, #8
    bl      arm_aes128_encrypt_block
    cmp     x0, #K18_AES_GCM_OVERLAP
    b.ne    fail_overlap
    ldr     x0, =plain
    ldr     x1, =plain_expected
    mov     x2, #16
    bl      compare
    cbnz    x0, fail_overlap_output

    ldr     x0, =pass_message
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_success
    hlt     #0xf000
1:  wfe
    b       1b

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

fill_sentinel:
    ldr     x9, =output
    ldr     x10, =sentinel
    mov     x11, #16
6:  ldrb    w12, [x10], #1
    strb    w12, [x9], #1
    subs    x11, x11, #1
    b.ne    6b
    ret
check_sentinel:
    ldr     x0, =output
    ldr     x1, =sentinel
    mov     x2, #16
    b       compare

fail_vector_status: ldr x0, =msg_vector_status; b fail
fail_vector: ldr x0, =msg_vector; b fail
fail_null: ldr x0, =msg_null; b fail
fail_null_output: ldr x0, =msg_null_output; b fail
fail_wrap: ldr x0, =msg_wrap; b fail
fail_wrap_output: ldr x0, =msg_wrap_output; b fail
fail_overlap: ldr x0, =msg_overlap; b fail
fail_overlap_output: ldr x0, =msg_overlap_output; b fail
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
pass_message: .asciz "AES_BLOCK_MODEL_PASS\n"
msg_vector_status: .asciz "AES_BLOCK_FAIL_VECTOR_STATUS\n"
msg_vector: .asciz "AES_BLOCK_FAIL_VECTOR\n"
msg_null: .asciz "AES_BLOCK_FAIL_NULL\n"
msg_null_output: .asciz "AES_BLOCK_FAIL_NULL_OUTPUT_CHANGED\n"
msg_wrap: .asciz "AES_BLOCK_FAIL_WRAP\n"
msg_wrap_output: .asciz "AES_BLOCK_FAIL_WRAP_OUTPUT_CHANGED\n"
msg_overlap: .asciz "AES_BLOCK_FAIL_OVERLAP\n"
msg_overlap_output: .asciz "AES_BLOCK_FAIL_OVERLAP_INPUT_CHANGED\n"
key_expected: .byte 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
plain_expected: .byte 0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
expected: .byte 0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a
.section .data
.balign 16
key: .byte 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
plain: .byte 0,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
output: .space 16
sentinel: .rept 16; .byte 0xa5; .endr
.balign 8
exit_success: .xword 0x20026,0
exit_failure: .xword 0x20026,1
.bss
.balign 16
stack: .space 32768
stack_top:
