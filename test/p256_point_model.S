#include "p256_abi.inc"

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr daifset, #15
    ldr x9, =stack_top
    mov sp, x9
    // Base multiplication records are scalar32 || expected_status64 || result64.
    ldr x20, =p256_base_vectors
    ldr x21, [x20], #8
.Lbase_test_loop:
    cbz x21, .Lmixed_test_begin
    ldr x9, =base_output
    mov w10, #0x5a
    mov x11, #0
.Lbase_fill:
    strb w10, [x9, x11]
    add x11, x11, #1
    cmp x11, #64
    b.lo .Lbase_fill
    mov x0, x20
    ldr x1, =base_output
    bl k18_p256_base_mul
    ldr x9, [x20, #32]
    cmp x0, x9
    b.ne .Lfail_base_status
    ldr x0, =base_output
    add x1, x20, #40
    mov x2, #64
    bl .Lcompare
    cbnz x0, .Lfail_base_output
    add x20, x20, #104
    subs x21, x21, #1
    b.ne .Lbase_test_loop

.Lmixed_test_begin:
    // Scalar is deliberately at an odd address; byte-string inputs have no
    // alignment requirement. It must produce the generator point.
    ldr x9, =base_output
    mov w10, #0x5a
    mov x11, #0
.Lunaligned_output_fill:
    strb w10, [x9, x11]
    add x11, x11, #1
    cmp x11, #64
    b.lo .Lunaligned_output_fill
    ldr x0, =p256_unaligned_scalar
    ldr x1, =base_output
    bl k18_p256_base_mul
    cbnz x0, .Lfail_unaligned_scalar
    ldr x0, =base_output
    ldr x1, =p256_direct_export_vector
    add x1, x1, #97
    mov x2, #64
    bl .Lcompare
    cbnz x0, .Lfail_unaligned_scalar
    ldr x0, =field_out
    ldr x1, =p256_direct_export_vector
    add x1, x1, #32
    mov x2, x1
    bl k18_p256_fp_add
    cbnz x0, .Lfail_mixed_status
    ldr x0, =field_out
    ldr x1, =p256_direct_double_y_mont
    mov x2, #32
    bl .Lcompare
    cbnz x0, .Lfail_direct_add
    ldr x0, =p256_direct_export_vector
    ldr x1, =mixed_export
    bl k18_p256_test_point_export
    cbnz x0, .Lfail_mixed_export
    ldr x0, =mixed_export
    ldr x1, =p256_direct_export_vector
    add x1, x1, #96
    mov x2, #65
    bl .Lcompare
    cbnz x0, .Lfail_direct_export
    ldr x0, =mixed_point_out
    ldr x1, =p256_direct_export_vector
    bl k18_p256_point_double
    cbnz x0, .Lfail_mixed_status
    ldr x0, =mixed_point_out
    ldr x1, =mixed_export
    bl k18_p256_test_point_export
    cbnz x0, .Lfail_mixed_export
    ldr x0, =mixed_export
    ldr x1, =p256_direct_double_expected
    mov x2, #65
    bl .Lcompare
    cbnz x0, .Lfail_direct_double
    ldr x20, =p256_mixed_vectors
    ldr x21, [x20], #8
.Lmixed_test_loop:
    cbz x21, .Lpass
    ldr x0, =mixed_point_out
    mov x1, x20
    add x2, x20, #96
    bl k18_p256_test_mixed_add
    cbnz x0, .Lfail_mixed_status
    ldr x0, =mixed_point_out
    ldr x1, =mixed_export
    bl k18_p256_test_point_export
    cbnz x0, .Lfail_mixed_export
    ldr x0, =mixed_export
    add x1, x20, #168
    mov x2, #65
    bl .Lcompare
    cbnz x0, .Lfail_mixed_output
    add x20, x20, #240
    subs x21, x21, #1
    b.ne .Lmixed_test_loop

.Lpass:
    ldr x0, =pass_message
    bl .Lwrite0
    mov x0, #0x20
    ldr x1, =exit_success
    hlt #0xf000
1:  wfe
    b 1b

.Lcompare:
    mov x3, #0
2:  cmp x3, x2
    b.hs 4f
    ldrb w4, [x0, x3]
    ldrb w5, [x1, x3]
    cmp w4, w5
    b.ne 3f
    add x3, x3, #1
    b 2b
3:  mov x0, #1
    ret
4:  mov x0, #0
    ret

.Lfail_base_status: ldr x0, =msg_base_status; b .Lfail
.Lfail_base_output:
    ldr x0, =msg_actual
    bl .Lwrite0
    ldr x0, =base_output
    mov x1, #64
    bl .Lprint_hex
    ldr x0, =msg_expected
    bl .Lwrite0
    add x0, x20, #40
    mov x1, #64
    bl .Lprint_hex
    ldr x0, =msg_base_output
    b .Lfail
.Lfail_mixed_status: ldr x0, =msg_mixed_status; b .Lfail
.Lfail_unaligned_scalar: ldr x0, =msg_unaligned_scalar; b .Lfail
.Lfail_mixed_export: ldr x0, =msg_mixed_export; b .Lfail
.Lfail_mixed_output:
    ldr x0, =mixed_point_out
    mov x1, #96
    bl .Lprint_hex
    ldr x0, =msg_actual
    bl .Lwrite0
    ldr x0, =mixed_export
    mov x1, #65
    bl .Lprint_hex
    ldr x0, =msg_expected
    bl .Lwrite0
    add x0, x20, #168
    mov x1, #65
    bl .Lprint_hex
    ldr x0, =msg_mixed_output
    b .Lfail
.Lfail_direct_export:
    ldr x0, =msg_actual
    bl .Lwrite0
    ldr x0, =mixed_export
    mov x1, #65
    bl .Lprint_hex
    ldr x0, =msg_direct_export
    b .Lfail
.Lfail_direct_double:
    ldr x0, =mixed_point_out
    mov x1, #96
    bl .Lprint_hex
    ldr x0, =msg_actual
    bl .Lwrite0
    ldr x0, =mixed_export
    mov x1, #65
    bl .Lprint_hex
    ldr x0, =msg_direct_double
    b .Lfail
.Lfail_direct_add: ldr x0, =msg_direct_add; b .Lfail
.Lfail:
    bl .Lwrite0
    mov x0, #0x20
    ldr x1, =exit_failure
    hlt #0xf000
5:  wfe
    b 5b
.Lwrite0:
    mov x1, x0
    mov x0, #4
    hlt #0xf000
    ret

.Lprint_hex:
    ldr x16, =hex_digits
    ldr x17, =hex_output
    mov x12, #0
.Lprint_hex_loop:
    cmp x12, x1
    b.hs .Lprint_hex_done
    ldrb w13, [x0, x12]
    lsr w14, w13, #4
    and w15, w13, #15
    ldrb w14, [x16, w14, uxtw]
    ldrb w15, [x16, w15, uxtw]
    lsl x18, x12, #1
    strb w14, [x17, x18]
    add x18, x18, #1
    strb w15, [x17, x18]
    add x12, x12, #1
    b .Lprint_hex_loop
.Lprint_hex_done:
    lsl x18, x12, #1
    strb wzr, [x17, x18]
    mov x0, x17
    b .Lwrite0


// Point-only model links p256.S but never invokes the RNG-backed signer.
.global k18_random_bytes
.type k18_random_bytes, %function
k18_random_bytes:
    mov x0, #1
    ret
.size k18_random_bytes, .-k18_random_bytes

.section .rodata.p256_test_msg,"a"
pass_message: .asciz "P256_POINT_MODEL_PASS\n"
msg_base_status: .asciz "P256_POINT_FAIL_BASE_STATUS\n"
msg_base_output: .asciz "P256_POINT_FAIL_BASE_OUTPUT\n"
msg_mixed_status: .asciz "P256_POINT_FAIL_MIXED_STATUS\n"
msg_mixed_export: .asciz "P256_POINT_FAIL_MIXED_EXPORT\n"
msg_direct_export: .asciz "P256_POINT_FAIL_DIRECT_EXPORT\n"
msg_direct_double: .asciz "P256_POINT_FAIL_DIRECT_DOUBLE\n"
msg_direct_add: .asciz "P256_POINT_FAIL_DIRECT_ADD\n"
msg_mixed_output: .asciz "P256_POINT_FAIL_MIXED_OUTPUT\n"
msg_unaligned_scalar: .asciz "P256_POINT_FAIL_UNALIGNED_SCALAR\n"
msg_actual: .asciz "ACTUAL="
msg_expected: .asciz "EXPECTED="
hex_digits: .ascii "0123456789abcdef"
exit_success: .xword 0x20026, 0
exit_failure: .xword 0x20026, 1
#include "p256_point_vectors.inc"

.section .bss
.balign 16
base_output: .space 64
mixed_point_out: .space 96
mixed_export: .space 65
.balign 8
field_out: .space 32
hex_output: .space 1200
.balign 16
stack: .space 65536
stack_top:
