// SPDX-License-Identifier: Apache-2.0
#include "tls13_hkdf_abi.inc"

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    ldr     x9, =stack_top
    mov     sp, x9

    // Host-reference HKDF-Expand-Label vector: PRK=00..1f, label="key",
    // empty context, L=16. Expected bytes are independently generated using
    // Python's stdlib HMAC/SHA-256 and the RFC 8446 HkdfLabel encoding.
    ldr     x0, =output
    mov     x1, #16
    ldr     x2, =secret
    ldr     x3, =label_key
    mov     x4, #3
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, #32
    bl      k18_tls13_hkdf_expand_label
    cbnz    x0, fail_vector_key
    ldr     x0, =output
    ldr     x1, =expected_key
    mov     x2, #16
    bl      compare_bytes
    cbnz    x0, fail_vector_key
    bl      assert_scratch_wiped
    cbnz    x0, fail_wipe

    // Nonempty transcript context and a longer TLS label.
    ldr     x0, =output
    mov     x1, #32
    ldr     x2, =secret
    ldr     x3, =label_derived
    mov     x4, #7
    ldr     x5, =context
    mov     x6, #32
    mov     x7, #32
    bl      k18_tls13_hkdf_expand_label
    cbnz    x0, fail_vector_derived
    ldr     x0, =output
    ldr     x1, =expected_derived
    mov     x2, #32
    bl      compare_bytes
    cbnz    x0, fail_vector_derived
    bl      assert_scratch_wiped
    cbnz    x0, fail_wipe

    // Invalid zero length, oversized label/context, and wrapped spans do not
    // modify output or read the alleged invalid input.
    bl      fill_output_sentinel
    ldr     x0, =output
    mov     x1, #0
    ldr     x2, =secret
    ldr     x3, =label_key
    mov     x4, #3
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, #32
    bl      k18_tls13_hkdf_expand_label
    cmp     x0, #K18_TLS13_HKDF_LENGTH
    b.ne    fail_invalid
    bl      assert_output_sentinel
    cbnz    x0, fail_invalid

    ldr     x0, =output
    mov     x1, #16
    ldr     x2, =secret
    ldr     x3, =label_key
    mov     x4, #3
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, #8
    bl      k18_tls13_hkdf_expand_label
    cmp     x0, #K18_TLS13_HKDF_CAPACITY
    b.ne    fail_capacity
    bl      assert_output_sentinel
    cbnz    x0, fail_capacity

    ldr     x0, =output
    mov     x1, #16
    ldr     x2, =secret
    ldr     x3, =label_key
    mov     x4, #(K18_TLS13_HKDF_MAX_LABEL + 1)
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, #32
    bl      k18_tls13_hkdf_expand_label
    cmp     x0, #K18_TLS13_HKDF_LENGTH
    b.ne    fail_invalid
    bl      assert_output_sentinel
    cbnz    x0, fail_invalid

    ldr     x0, =output
    mov     x1, #16
    ldr     x2, =secret
    ldr     x3, =label_key
    mov     x4, #3
    ldr     x5, =context
    mov     x6, #(K18_TLS13_HKDF_MAX_CONTEXT + 1)
    mov     x7, #32
    bl      k18_tls13_hkdf_expand_label
    cmp     x0, #K18_TLS13_HKDF_LENGTH
    b.ne    fail_invalid
    bl      assert_output_sentinel
    cbnz    x0, fail_invalid

    mov     x0, #-8
    mov     x1, #16
    ldr     x2, =secret
    ldr     x3, =label_key
    mov     x4, #3
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, #32
    bl      k18_tls13_hkdf_expand_label
    cmp     x0, #K18_TLS13_HKDF_ARGUMENT
    b.ne    fail_invalid

    mov     x0, #-8
    mov     x1, #16
    mov     x2, #-16
    ldr     x3, =label_key
    mov     x4, #3
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, #32
    bl      k18_tls13_hkdf_expand_label
    cmp     x0, #K18_TLS13_HKDF_ARGUMENT
    b.ne    fail_invalid

    ldr     x0, =output
    mov     x1, #16
    ldr     x2, =secret
    mov     x3, #-2
    mov     x4, #3
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, #32
    bl      k18_tls13_hkdf_expand_label
    cmp     x0, #K18_TLS13_HKDF_ARGUMENT
    b.ne    fail_invalid

    ldr     x0, =output
    mov     x1, #16
    ldr     x2, =secret
    ldr     x3, =label_key
    mov     x4, #3
    mov     x5, #-2
    mov     x6, #8
    mov     x7, #32
    bl      k18_tls13_hkdf_expand_label
    cmp     x0, #K18_TLS13_HKDF_ARGUMENT
    b.ne    fail_invalid

    // Output/input overlap is rejected before any write.
    ldr     x0, =secret
    mov     x1, #16
    ldr     x2, =secret
    ldr     x3, =label_key
    mov     x4, #3
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, #32
    bl      k18_tls13_hkdf_expand_label
    cmp     x0, #K18_TLS13_HKDF_OVERLAP
    b.ne    fail_overlap

    ldr     x0, =context
    mov     x1, #16
    ldr     x2, =secret
    ldr     x3, =label_key
    mov     x4, #3
    ldr     x5, =context
    mov     x6, #32
    mov     x7, #32
    bl      k18_tls13_hkdf_expand_label
    cmp     x0, #K18_TLS13_HKDF_OVERLAP
    b.ne    fail_overlap

    // Label input overlapping the frame is rejected before it is read.
    ldr     x0, =output
    mov     x1, #16
    ldr     x2, =secret
    mov     x3, sp
    sub     x3, x3, #32
    mov     x4, #3
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, #32
    bl      k18_tls13_hkdf_expand_label
    cmp     x0, #K18_TLS13_HKDF_OVERLAP
    b.ne    fail_stack_overlap
    ldr     x0, =secret
    ldr     x1, =secret_original
    mov     x2, #32
    bl      compare_bytes
    cbnz    x0, fail_overlap

    ldr     x0, =label_key
    mov     x1, #3
    ldr     x2, =secret
    ldr     x3, =label_key
    mov     x4, #3
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, #32
    bl      k18_tls13_hkdf_expand_label
    cmp     x0, #K18_TLS13_HKDF_OVERLAP
    b.ne    fail_overlap

    // Caller output cannot overlap the private stack frame used for info.
    mov     x0, sp
    sub     x0, x0, #32
    mov     x1, #16
    ldr     x2, =secret
    ldr     x3, =label_key
    mov     x4, #3
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, #32
    bl      k18_tls13_hkdf_expand_label
    cmp     x0, #K18_TLS13_HKDF_OVERLAP
    b.ne    fail_stack_overlap

    ldr     x0, =pass_message
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_success
    hlt     #0xf000
fail_vector_key:
    ldr     x0, =msg_vector_key
    bl      semihost_write0
    b       fail_exit
fail_vector_derived:
    ldr     x0, =msg_vector_derived
    bl      semihost_write0
    b       fail_exit
fail_invalid:
    ldr     x0, =msg_invalid
    bl      semihost_write0
    b       fail_exit
fail_overlap:
    ldr     x0, =msg_overlap
    bl      semihost_write0
    b       fail_exit
fail_capacity:
    ldr     x0, =msg_capacity
    bl      semihost_write0
    b       fail_exit
fail_stack_overlap:
    ldr     x0, =msg_stack_overlap
    bl      semihost_write0
    b       fail_exit
fail_wipe:
    ldr     x0, =msg_wipe
    bl      semihost_write0
    b       fail_exit
fail_exit:
    mov     x0, #0x20
    ldr     x1, =exit_failure
    hlt     #0xf000

semihost_write0:
    mov     x1, x0
    mov     x0, #4
    hlt     #0xf000
    ret

compare_bytes:
    cbz     x2, .Lcompare_ok
.Lcompare_loop:
    ldrb    w3, [x0], #1
    ldrb    w4, [x1], #1
    cmp     w3, w4
    b.ne    .Lcompare_bad
    subs    x2, x2, #1
    b.ne    .Lcompare_loop
.Lcompare_ok:
    mov     x0, xzr
    ret
.Lcompare_bad:
    mov     x0, #1
    ret

fill_output_sentinel:
    ldr     x9, =output
    mov     w10, #0xa5
    mov     x11, #32
.Lfill_sentinel_loop:
    strb    w10, [x9], #1
    subs    x11, x11, #1
    b.ne    .Lfill_sentinel_loop
    ret
assert_output_sentinel:
    ldr     x0, =output
    ldr     x1, =sentinel32
    mov     x2, #32
    b       compare_bytes
assert_scratch_wiped:
    mov     x9, sp
    sub     x9, x9, #K18_TLS13_HKDF_FRAME_BYTES
    add     x9, x9, #K18_TLS13_HKDF_INFO_OFFSET
    mov     x10, #K18_TLS13_HKDF_MAX_INFO
.Lassert_scratch_loop:
    cbz     x10, .Lscratch_wiped
    ldrb    w11, [x9], #1
    cbnz    w11, .Lscratch_bad
    sub     x10, x10, #1
    b       .Lassert_scratch_loop
.Lscratch_wiped:
    mov     x0, xzr
    ret
.Lscratch_bad:
    mov     x0, #1
    ret

.section .rodata,"a"
.balign 16
pass_message: .asciz "TLS13_HKDF_LABEL_MODEL_PASS\n"
msg_vector_key: .asciz "TLS13_HKDF_FAIL_KEY_VECTOR\n"
msg_vector_derived: .asciz "TLS13_HKDF_FAIL_DERIVED_VECTOR\n"
msg_invalid: .asciz "TLS13_HKDF_FAIL_INVALID\n"
msg_overlap: .asciz "TLS13_HKDF_FAIL_OVERLAP\n"
msg_capacity: .asciz "TLS13_HKDF_FAIL_CAPACITY\n"
msg_stack_overlap: .asciz "TLS13_HKDF_FAIL_STACK_OVERLAP\n"
msg_wipe: .asciz "TLS13_HKDF_FAIL_SCRATCH_WIPE\n"
secret:
    .byte 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    .byte 16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
secret_original:
    .byte 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    .byte 16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
label_key: .ascii "key"
label_derived: .ascii "derived"
context:
    .byte 0xa0,0xa1,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7
    .byte 0xa8,0xa9,0xaa,0xab,0xac,0xad,0xae,0xaf
    .byte 0xb0,0xb1,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7
    .byte 0xb8,0xb9,0xba,0xbb,0xbc,0xbd,0xbe,0xbf
expected_key:
    .byte 0x9c,0x97,0x83,0xcf,0x77,0xea,0x32,0xd4
    .byte 0x4f,0x36,0x9d,0xa4,0x1f,0x19,0xf3,0xcc
expected_derived:
    .byte 0xe1,0xa0,0xcf,0xac,0x74,0x36,0xd8,0xfc
    .byte 0x38,0x41,0xf4,0x8f,0x94,0x2f,0xf3,0x18
    .byte 0xf1,0xc9,0xca,0x65,0x40,0x05,0x03,0xb3
    .byte 0x2f,0x5b,0x72,0x39,0x78,0x90,0x69,0xbb
sentinel32: .rept 32; .byte 0xa5; .endr
.balign 8
.data
exit_success: .xword 0x20026,0
exit_failure: .xword 0x20026,1
.section .bss,"aw",%nobits
output: .zero 32

.section .note.GNU-stack,"",%progbits
