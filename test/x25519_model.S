// SPDX-License-Identifier: Apache-2.0
#include "x25519_abi.inc"

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr daifset, #15
    ldr x9, =stack_top
    mov sp, x9

    // First RFC ladder iteration for u=9, t=254 (clamped bit is one).
    ldr x0, =step_x2
    ldr x1, =step_x3
    mov x2, #1
    bl k18_x25519_cswap
    ldr x0, =step_z2
    ldr x1, =step_z3
    mov x2, #1
    bl k18_x25519_cswap
    ldr x0, =step_a
    ldr x1, =step_x2
    ldr x2, =step_z2
    bl k18_x25519_fe_add
    ldr x0, =step_aa
    ldr x1, =step_a
    bl k18_x25519_fe_sqr
    ldr x0, =step_b
    ldr x1, =step_x2
    ldr x2, =step_z2
    bl k18_x25519_fe_sub
    ldr x0, =step_bb
    ldr x1, =step_b
    bl k18_x25519_fe_sqr
    ldr x0, =step_e
    ldr x1, =step_aa
    ldr x2, =step_bb
    bl k18_x25519_fe_sub
    ldr x0, =step_c
    ldr x1, =step_x3
    ldr x2, =step_z3
    bl k18_x25519_fe_add
    ldr x0, =step_d
    ldr x1, =step_x3
    ldr x2, =step_z3
    bl k18_x25519_fe_sub
    ldr x0, =step_da
    ldr x1, =step_d
    ldr x2, =step_a
    bl k18_x25519_fe_mul
    ldr x0, =step_cb
    ldr x1, =step_c
    ldr x2, =step_b
    bl k18_x25519_fe_mul
    ldr x0, =step_t0
    ldr x1, =step_da
    ldr x2, =step_cb
    bl k18_x25519_fe_add
    ldr x0, =step_x3
    ldr x1, =step_t0
    bl k18_x25519_fe_sqr
    ldr x0, =step_t0
    ldr x1, =step_da
    ldr x2, =step_cb
    bl k18_x25519_fe_sub
    ldr x0, =step_t1
    ldr x1, =step_t0
    bl k18_x25519_fe_sqr
    ldr x0, =step_z3
    ldr x1, =step_u
    ldr x2, =step_t1
    bl k18_x25519_fe_mul
    ldr x0, =step_x2
    ldr x1, =step_aa
    ldr x2, =step_bb
    bl k18_x25519_fe_mul
    ldr x0, =step_t0
    mov x9, #56129
    str x9, [x0]
    mov x9, #1
    str x9, [x0, #8]
    ldr x9, =step_t0
    add x10, x9, #16
    mov x11, #14
.Lstep_const_zero:
    str xzr, [x10], #8
    subs x11, x11, #1
    b.ne .Lstep_const_zero
    ldr x0, =step_t1
    ldr x1, =step_e
    ldr x2, =step_t0
    bl k18_x25519_fe_mul
    ldr x0, =step_t0
    ldr x1, =step_aa
    ldr x2, =step_t1
    bl k18_x25519_fe_add
    ldr x0, =step_z2
    ldr x1, =step_e
    ldr x2, =step_t0
    bl k18_x25519_fe_mul
    ldr x0, =step_x2
    ldr x1, =step_expect_x2
    mov x2, #128
    bl compare_bytes
    cbnz x0, fail_step_x2
    ldr x0, =step_z2
    ldr x1, =step_expect_z2
    mov x2, #128
    bl compare_bytes
    cbnz x0, fail_step_z2
    ldr x0, =step_x3
    ldr x1, =step_expect_x3
    mov x2, #128
    bl compare_bytes
    cbnz x0, fail_step_x3
    ldr x0, =step_z3
    ldr x1, =step_expect_z3
    mov x2, #128
    bl compare_bytes
    cbnz x0, fail_step_z3

    // Intermediate field multiplication: (p-1)*(p-2) == 2 (mod p).
    ldr x0, =field_actual
    ldr x1, =field_p_minus_1
    ldr x2, =field_p_minus_2
    bl k18_x25519_fe_mul
    ldr x0, =field_actual
    ldr x1, =field_expected
    mov x2, #(K18_X25519_FE_LIMBS * 8)
    bl compare_bytes
    cbnz x0, fail_field

    // RFC 7748 single-iteration scalar/u vector.
    mov x18, #0x1818
    mov x19, #0x1919
    mov x20, #0x2020
    mov x21, #0x2121
    mov x22, #0x2222
    mov x23, #0x2323
    mov x24, #0x2424
    mov x25, #0x2525
    mov x26, #0x2626
    mov x27, #0x2727
    mov x28, #0x2828
    mov x29, #0x2929
    ldr x0, =out
    ldr x1, =one_step_scalar + 1
    ldr x2, =one_step_u + 1
    bl k18_x25519
    cbnz x0, fail_one_step
    mov x14, #0x1818
    cmp x18, x14
    b.ne fail_abi
    mov x14, #0x1919
    cmp x19, x14
    b.ne fail_abi
    mov x14, #0x2020
    cmp x20, x14
    b.ne fail_abi
    mov x14, #0x2121
    cmp x21, x14
    b.ne fail_abi
    mov x14, #0x2222
    cmp x22, x14
    b.ne fail_abi
    mov x14, #0x2323
    cmp x23, x14
    b.ne fail_abi
    mov x14, #0x2424
    cmp x24, x14
    b.ne fail_abi
    mov x14, #0x2525
    cmp x25, x14
    b.ne fail_abi
    mov x14, #0x2626
    cmp x26, x14
    b.ne fail_abi
    mov x14, #0x2727
    cmp x27, x14
    b.ne fail_abi
    mov x14, #0x2828
    cmp x28, x14
    b.ne fail_abi
    mov x14, #0x2929
    cmp x29, x14
    b.ne fail_abi
    ldr x0, =out
    ldr x1, =one_step_result
    mov x2, #32
    bl compare_bytes
    cbnz x0, fail_one_step
    // High-bit u-coordinate times four, checked against the host big-int model.
    ldr x0, =field_actual
    ldr x1, =field_u
    ldr x2, =field_four
    bl k18_x25519_fe_mul
    ldr x0, =field_actual
    ldr x1, =field_u_times_four
    mov x2, #(K18_X25519_FE_LIMBS * 8)
    bl compare_bytes
    cbnz x0, fail_field
    // First-step AA=A^2 and BB=B^2 for the same high-bit u-coordinate.
    ldr x0, =field_actual
    ldr x1, =field_a
    bl k18_x25519_fe_sqr
    ldr x0, =field_actual
    ldr x1, =field_aa
    mov x2, #128
    bl compare_bytes
    cbnz x0, fail_field_aa
    ldr x0, =field_actual
    ldr x1, =field_b
    bl k18_x25519_fe_sqr
    ldr x0, =field_actual
    ldr x1, =field_bb
    mov x2, #128
    bl compare_bytes
    cbnz x0, fail_field_bb
    // First-step x2=AA*BB and x3=(A+B)^2.
    ldr x0, =field_actual
    ldr x1, =field_aa
    ldr x2, =field_bb
    bl k18_x25519_fe_mul
    ldr x0, =field_actual
    ldr x1, =field_step_x2
    mov x2, #128
    bl compare_bytes
    cbnz x0, fail_field_step_x2
    ldr x0, =field_actual
    ldr x1, =field_a
    ldr x2, =field_b
    bl k18_x25519_fe_add
    ldr x0, =field_twou
    ldr x1, =field_a
    ldr x2, =field_b
    bl k18_x25519_fe_add
    ldr x0, =field_actual
    ldr x1, =field_twou
    bl k18_x25519_fe_sqr
    ldr x0, =field_actual
    ldr x1, =field_step_x3
    mov x2, #128
    bl compare_bytes
    cbnz x0, fail_field_step_x3
    // First-step E and z2=E*(AA+a24*E).
    ldr x0, =field_e
    ldr x1, =field_aa
    ldr x2, =field_bb
    bl k18_x25519_fe_sub
    ldr x0, =field_actual
    ldr x1, =field_e
    ldr x2, =field_a24
    bl k18_x25519_fe_mul
    ldr x0, =field_twou
    ldr x1, =field_aa
    ldr x2, =field_actual
    bl k18_x25519_fe_add
    ldr x0, =field_actual
    ldr x1, =field_e
    ldr x2, =field_twou
    bl k18_x25519_fe_mul
    ldr x0, =field_actual
    ldr x1, =field_step_z2
    mov x2, #128
    bl compare_bytes
    cbnz x0, fail_field_step_z2

    // Deterministic random canonical-limb products/squares checked against
    // independent Python big-integer results.
    ldr x0, =field_actual
    ldr x1, =field_random0_a
    ldr x2, =field_random0_b
    bl k18_x25519_fe_mul
    ldr x0, =field_actual
    ldr x1, =field_random0_mul
    mov x2, #128
    bl compare_bytes
    cbnz x0, fail_field_random
    ldr x0, =field_actual
    ldr x1, =field_random0_a
    bl k18_x25519_fe_sqr
    ldr x0, =field_actual
    ldr x1, =field_random0_sqr
    mov x2, #128
    bl compare_bytes
    cbnz x0, fail_field_random
    ldr x0, =field_actual
    ldr x1, =field_random1_a
    ldr x2, =field_random1_b
    bl k18_x25519_fe_mul
    ldr x0, =field_actual
    ldr x1, =field_random1_mul
    mov x2, #128
    bl compare_bytes
    cbnz x0, fail_field_random
    ldr x0, =field_actual
    ldr x1, =field_random1_a
    bl k18_x25519_fe_sqr
    ldr x0, =field_actual
    ldr x1, =field_random1_sqr
    mov x2, #128
    bl compare_bytes
    cbnz x0, fail_field_random
    ldr x0, =field_actual
    ldr x1, =field_random2_a
    ldr x2, =field_random2_b
    bl k18_x25519_fe_mul
    ldr x0, =field_actual
    ldr x1, =field_random2_mul
    mov x2, #128
    bl compare_bytes
    cbnz x0, fail_field_random
    ldr x0, =field_actual
    ldr x1, =field_random2_a
    bl k18_x25519_fe_sqr
    ldr x0, =field_actual
    ldr x1, =field_random2_sqr
    mov x2, #128
    bl compare_bytes
    cbnz x0, fail_field_random

    // RFC 7748 Alice public key.
    ldr x0, =out
    ldr x1, =alice_scalar
    ldr x2, =base_u
    bl k18_x25519
    cbnz x0, fail_alice_status
    ldr x0, =out
    ldr x1, =alice_public
    mov x2, #32
    bl compare_bytes
    cbnz x0, fail_alice_value

    // RFC 7748 Bob public key.
    ldr x0, =out
    ldr x1, =bob_scalar
    ldr x2, =base_u
    bl k18_x25519
    cbnz x0, fail_bob
    ldr x0, =out
    ldr x1, =bob_public
    mov x2, #32
    bl compare_bytes
    cbnz x0, fail_bob

    // Alice/Bob shared secret, both directions.
    ldr x0, =out
    ldr x1, =alice_scalar
    ldr x2, =bob_public
    bl k18_x25519
    cbnz x0, fail_shared
    ldr x0, =out
    ldr x1, =shared
    mov x2, #32
    bl compare_bytes
    cbnz x0, fail_shared
    ldr x0, =out
    ldr x1, =bob_scalar
    ldr x2, =alice_public
    bl k18_x25519
    cbnz x0, fail_shared
    ldr x0, =out
    ldr x1, =shared
    mov x2, #32
    bl compare_bytes
    cbnz x0, fail_shared

    // RFC 7748 single-iteration vector, deliberately unaligned operands.
    ldr x0, =out
    ldr x1, =one_step_scalar + 1
    ldr x2, =one_step_u + 1
    bl k18_x25519
    cbnz x0, fail_one_step
    ldr x0, =out
    ldr x1, =one_step_result
    mov x2, #32
    bl compare_bytes
    cbnz x0, fail_one_step

    // Setting the ignored top input bit must give the same output.
    ldr x9, =one_step_u + 32
    ldrb w10, [x9]
    orr w10, w10, #0x80
    strb w10, [x9]
    ldr x0, =out
    ldr x1, =one_step_scalar + 1
    ldr x2, =one_step_u + 1
    bl k18_x25519
    cbnz x0, fail_highbit
    ldr x0, =out
    ldr x1, =one_step_result
    mov x2, #32
    bl compare_bytes
    cbnz x0, fail_highbit

    // Low-order u=0 and u=1 return LOW_ORDER and preserve sentinel output.
    ldr x9, =sentinel
    mov x10, #32
    mov w11, #0xa5
.Lsentinel_fill:
    strb w11, [x9], #1
    subs x10, x10, #1
    b.ne .Lsentinel_fill
    ldr x0, =sentinel
    ldr x1, =alice_scalar
    ldr x2, =low_zero
    bl k18_x25519
    cmp x0, #K18_X25519_LOW_ORDER
    b.ne fail_low_order
    bl check_sentinel
    cbnz x0, fail_low_order
    ldr x0, =sentinel
    ldr x1, =alice_scalar
    ldr x2, =low_one
    bl k18_x25519
    cmp x0, #K18_X25519_LOW_ORDER
    b.ne fail_low_order
    bl check_sentinel
    cbnz x0, fail_low_order

    // Output/input overlap, null pointers, and wrapped ranges are rejected.
    ldr x0, =alias_buf
    ldr x1, =alias_buf
    ldr x2, =base_u
    bl k18_x25519
    cmp x0, #K18_X25519_ARGUMENT
    b.ne fail_arguments
    mov x0, xzr
    ldr x1, =alice_scalar
    ldr x2, =base_u
    bl k18_x25519
    cmp x0, #K18_X25519_ARGUMENT
    b.ne fail_arguments
    ldr x0, =out
    mov x1, #-16
    ldr x2, =base_u
    bl k18_x25519
    cmp x0, #K18_X25519_ARGUMENT
    b.ne fail_arguments
    // Any caller buffer that intersects the complete prospective frame is
    // rejected before the routine writes its saved-register frame.
    ldr x0, =out
    sub x1, sp, #32
    ldr x2, =base_u
    bl k18_x25519
    cmp x0, #K18_X25519_ARGUMENT
    b.ne fail_arguments
    ldr x0, =out
    ldr x1, =alice_scalar
    sub x2, sp, #32
    bl k18_x25519
    cmp x0, #K18_X25519_ARGUMENT
    b.ne fail_arguments
    sub x0, sp, #32
    ldr x1, =alice_scalar
    ldr x2, =base_u
    bl k18_x25519
    cmp x0, #K18_X25519_ARGUMENT
    b.ne fail_arguments
    // The nested fe_inv -> fe_mul -> fe_reduce path reaches 3440 bytes
    // below entry SP; the band below the main 2656-byte frame is protected.
    ldr x0, =out
    sub x1, sp, #3000
    ldr x2, =base_u
    bl k18_x25519
    cmp x0, #K18_X25519_ARGUMENT
    b.ne fail_arguments

    ldr x0, =pass_message
    bl semihost_write0
    mov x0, #0x20
    ldr x1, =exit_success
    hlt #0xf000
1:  wfe
    b 1b

check_sentinel:
    ldr x0, =sentinel
    ldr x1, =sentinel_expected
    mov x2, #32
    b compare_bytes
compare_bytes:
    mov x3, xzr
.Lcompare:
    cmp x3, x2
    b.hs .Lequal
    ldrb w4, [x0, x3]
    ldrb w5, [x1, x3]
    cmp w4, w5
    b.ne .Ldifferent
    add x3, x3, #1
    b .Lcompare
.Lequal:
    mov x0, xzr
    ret
.Ldifferent:
    mov x0, #1
    ret

fail_alice_status: ldr x0, =msg_alice_status; b fail
fail_step_x2: ldr x0, =msg_step_x2; b fail
fail_step_z2:
    ldr x9, =step_z2
    ldr x14, =debug_hex
    mov x10, #64
.Lstep_z2_hex:
    ldrb w11, [x9], #1
    lsr w12, w11, #4
    bl debug_nibble
    strb w1, [x14], #1
    and w12, w11, #15
    bl debug_nibble
    strb w1, [x14], #1
    subs x10, x10, #1
    b.ne .Lstep_z2_hex
    strb wzr, [x14]
    ldr x0, =debug_hex
    bl semihost_write0
    ldr x0, =msg_step_z2
    b fail
fail_step_x3: ldr x0, =msg_step_x3; b fail
fail_step_z3: ldr x0, =msg_step_z3; b fail
fail_alice_value:
    ldr x9, =out
    ldr x14, =debug_hex
    mov x10, #32
.Ldebug_hex_loop:
    ldrb w11, [x9], #1
    lsr w12, w11, #4
    bl debug_nibble
    strb w1, [x14], #1
    and w12, w11, #15
    bl debug_nibble
    strb w1, [x14], #1
    subs x10, x10, #1
    b.ne .Ldebug_hex_loop
    strb wzr, [x14]
    ldr x0, =debug_hex
    bl semihost_write0
    ldr x0, =msg_alice
    b fail
fail_field:     ldr x0, =msg_field; b fail
fail_field_aa: ldr x0, =msg_field_aa; b fail
fail_field_bb: ldr x0, =msg_field_bb; b fail
fail_field_step_x2: ldr x0, =msg_field_step_x2; b fail
fail_field_step_x3: ldr x0, =msg_field_step_x3; b fail
fail_field_step_z2: ldr x0, =msg_field_step_z2; b fail
fail_field_random: ldr x0, =msg_field_random; b fail
fail_bob:       ldr x0, =msg_bob; b fail
fail_shared:    ldr x0, =msg_shared; b fail
fail_one_step:
    ldr x9, =out
    ldr x14, =debug_hex
    mov x10, #32
.Lone_step_hex:
    ldrb w11, [x9], #1
    lsr w12, w11, #4
    bl debug_nibble
    strb w1, [x14], #1
    and w12, w11, #15
    bl debug_nibble
    strb w1, [x14], #1
    subs x10, x10, #1
    b.ne .Lone_step_hex
    strb wzr, [x14]
    ldr x0, =debug_hex
    bl semihost_write0
    ldr x0, =msg_one_step
    b fail
fail_highbit:   ldr x0, =msg_highbit; b fail
fail_low_order: ldr x0, =msg_low_order; b fail
fail_arguments: ldr x0, =msg_arguments; b fail
fail_abi: ldr x0, =msg_abi; b fail
fail:
    bl semihost_write0
    mov x0, #0x20
    ldr x1, =exit_failure
    hlt #0xf000
2:  wfe
    b 2b
debug_nibble:
    ldr x13, =hex_digits
    ldrb w1, [x13, x12]
    ret
semihost_write0:
    mov x1, x0
    mov x0, #4
    hlt #0xf000
    ret

.section .rodata
.balign 8
pass_message: .asciz "X25519_MODEL_PASS\n"
msg_alice: .asciz "X25519_FAIL_ALICE_PUBLIC\n"
msg_alice_status: .asciz "X25519_FAIL_ALICE_STATUS\n"
msg_step_x2: .asciz "X25519_FAIL_STEP_X2\n"
msg_step_z2: .asciz "X25519_FAIL_STEP_Z2\n"
msg_step_x3: .asciz "X25519_FAIL_STEP_X3\n"
msg_step_z3: .asciz "X25519_FAIL_STEP_Z3\n"
hex_digits: .ascii "0123456789abcdef"
msg_field: .asciz "X25519_FAIL_FIELD_PRODUCT\n"
msg_field_aa: .asciz "X25519_FAIL_FIELD_AA\n"
msg_field_bb: .asciz "X25519_FAIL_FIELD_BB\n"
msg_field_step_x2: .asciz "X25519_FAIL_FIELD_STEP_X2\n"
msg_field_step_x3: .asciz "X25519_FAIL_FIELD_STEP_X3\n"
msg_field_step_z2: .asciz "X25519_FAIL_FIELD_STEP_Z2\n"
msg_field_random: .asciz "X25519_FAIL_FIELD_RANDOM\n"
msg_bob: .asciz "X25519_FAIL_BOB_PUBLIC\n"
msg_shared: .asciz "X25519_FAIL_SHARED_SECRET\n"
msg_one_step: .asciz "X25519_FAIL_RFC7748_ONE_STEP\n"
msg_highbit: .asciz "X25519_FAIL_IGNORED_HIGH_BIT\n"
msg_low_order: .asciz "X25519_FAIL_LOW_ORDER\n"
msg_arguments: .asciz "X25519_FAIL_ARGUMENTS\n"
msg_abi: .asciz "X25519_FAIL_ABI\n"
alice_public: .byte 0x85,0x20,0xf0,0x09,0x89,0x30,0xa7,0x54,0x74,0x8b,0x7d,0xdc,0xb4,0x3e,0xf7,0x5a,0x0d,0xbf,0x3a,0x0d,0x26,0x38,0x1a,0xf4,0xeb,0xa4,0xa9,0x8e,0xaa,0x9b,0x4e,0x6a
bob_public:   .byte 0xde,0x9e,0xdb,0x7d,0x7b,0x7d,0xc1,0xb4,0xd3,0x5b,0x61,0xc2,0xec,0xe4,0x35,0x37,0x3f,0x83,0x43,0xc8,0x5b,0x78,0x67,0x4d,0xad,0xfc,0x7e,0x14,0x6f,0x88,0x2b,0x4f
shared:       .byte 0x4a,0x5d,0x9d,0x5b,0xa4,0xce,0x2d,0xe1,0x72,0x8e,0x3b,0xf4,0x80,0x35,0x0f,0x25,0xe0,0x7e,0x21,0xc9,0x47,0xd1,0x9e,0x33,0x76,0xf0,0x9b,0x3c,0x1e,0x16,0x17,0x42
one_step_result: .byte 0xc3,0xda,0x55,0x37,0x9d,0xe9,0xc6,0x90,0x8e,0x94,0xea,0x4d,0xf2,0x8d,0x08,0x4f,0x32,0xec,0xcf,0x03,0x49,0x1c,0x71,0xf7,0x54,0xb4,0x07,0x55,0x77,0xa2,0x85,0x52
.balign 8
exit_success: .xword 0x20026,0
exit_failure: .xword 0x20026,1

.section .data
.balign 8
debug_hex: .space 129
alice_scalar: .byte 0x77,0x07,0x6d,0x0a,0x73,0x18,0xa5,0x7d,0x3c,0x16,0xc1,0x72,0x51,0xb2,0x66,0x45,0xdf,0x4c,0x2f,0x87,0xeb,0xc0,0x99,0x2a,0xb1,0x77,0xfb,0xa5,0x1d,0xb9,0x2c,0x2a
 bob_scalar:   .byte 0x5d,0xab,0x08,0x7e,0x62,0x4a,0x8a,0x4b,0x79,0xe1,0x7f,0x8b,0x83,0x80,0x0e,0xe6,0x6f,0x3b,0xb1,0x29,0x26,0x18,0xb6,0xfd,0x1c,0x2f,0x8b,0x27,0xff,0x88,0xe0,0xeb
base_u: .byte 9,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
one_step_scalar: .byte 0x5a,0xa5,0x46,0xe3,0x6b,0xf0,0x52,0x7c,0x9d,0x3b,0x16,0x15,0x4b,0x82,0x46,0x5e,0xdd,0x62,0x14,0x4c,0x0a,0xc1,0xfc,0x5a,0x18,0x50,0x6a,0x22,0x44,0xba,0x44,0x9a,0xc4
one_step_u: .byte 0x5a,0xe6,0xdb,0x68,0x67,0x58,0x30,0x30,0xdb,0x35,0x94,0xc1,0xa4,0x24,0xb1,0x5f,0x7c,0x72,0x66,0x24,0xec,0x26,0xb3,0x35,0x3b,0x10,0xa9,0x03,0xa6,0xd0,0xab,0x1c,0x4c
low_zero: .space 32
low_one: .byte 1; .space 31
.balign 8
field_p_minus_1: .quad 65516,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,32767
field_p_minus_2: .quad 65515,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,32767
field_expected: .quad 2,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
field_actual: .space 128
.balign 8
field_u: .quad 0xdbe6,0x6768,0x3058,0xdb30,0x9435,0xa4c1,0xb124,0x7c5f,0x6672,0xec24,0xb326,0x3b35,0xa910,0xa603,0xabd0,0x4c1c
field_four: .quad 4,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
field_u_times_four: .quad 0x6fbe,0x9da3,0xc161,0x6cc0,0x50d7,0x9306,0xc492,0xf17e,0x99c9,0xb091,0xcc9b,0xecd6,0xa440,0x980e,0xaf42,0x3072
field_a: .quad 0xdbe7,0x6768,0x3058,0xdb30,0x9435,0xa4c1,0xb124,0x7c5f,0x6672,0xec24,0xb326,0x3b35,0xa910,0xa603,0xabd0,0x4c1c
field_b: .quad 0xdbe5,0x6768,0x3058,0xdb30,0x9435,0xa4c1,0xb124,0x7c5f,0x6672,0xec24,0xb326,0x3b35,0xa910,0xa603,0xabd0,0x4c1c
field_aa: .quad 0x7f19,0x58b4,0xcb29,0x8da8,0x220b,0xa1c3,0x7028,0xfc98,0x0fa8,0xc4f5,0x3203,0x6d88,0x8500,0xb83c,0xd4f4,0x0197
field_bb: .quad 0x0f48,0xbb11,0x09c7,0x20e8,0xd134,0x0ebc,0xab96,0x0b19,0x75df,0x1463,0x6568,0x80b1,0xe0bf,0x202d,0x25b2,0x5125
field_twou: .space 128
field_e: .space 128
field_a24: .quad 56129,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0
field_step_x2: .quad 0xd828,0xa130,0xd2f4,0x6b21,0x416e,0x7f78,0x3393,0x47c8,0xe76d,0x88fa,0x70d4,0x9daa,0xaffa,0x963f,0xf088,0x17e7
field_step_x3: .quad 0x1cd1,0x278b,0xa9e2,0x5d21,0xe67f,0x60ff,0x377d,0x0f64,0x0b10,0xb2b1,0x2ed7,0xdc73,0xcb7f,0xb0d4,0xf54d,0x2579
field_step_z2: .quad 0x5f40,0xf6f5,0xbabd,0xfc9a,0x7d9e,0xd3c4,0x7135,0xebb6,0x940d,0x08a0,0x8522,0x6a20,0xffc2,0x8077,0x5c84,0x25b6
field_random0_a: .quad 0x184e,0x727b,0xab17,0xff3c,0x6fa0,0xa552,0xd152,0x5aac,0xdcd5,0xb070,0x5d20,0xb459,0xf182,0xb97b,0xa5ee,0x465d
field_random0_b: .quad 0x0265,0x62d0,0xb5c1,0xde46,0x4023,0xa144,0xb8ce,0xa912,0x4fa0,0xdcfe,0x7c2f,0xab6e,0x1017,0x7c27,0xf02e,0x561e
field_random0_mul: .quad 0xda6f,0x12b3,0xb122,0xbbb5,0x7613,0x7f84,0xdab5,0xed49,0xa880,0x6973,0xe120,0x6faf,0x3d00,0xe780,0xf158,0x0163
field_random0_sqr: .quad 0x5a75,0x3e1b,0x6dee,0xc2f1,0x699c,0xd615,0xa2f4,0x2f70,0xa93d,0xcada,0xcf08,0xbc53,0x0eec,0x1877,0xcb80,0x0f46
field_random1_a: .quad 0x5bc1,0x0754,0xa7da,0xfae1,0xf525,0x0237,0xd137,0xba49,0x18e3,0x2f05,0x51b0,0xd61b,0x7579,0xb5f3,0xc596,0x6556
field_random1_b: .quad 0xa84d,0x0489,0x27a7,0xbbb1,0xa6f3,0x58a6,0xe06e,0x4148,0x6ab1,0x2a9a,0x7d2f,0x63e8,0xa148,0xab39,0x56a8,0x5743
field_random1_mul: .quad 0x55ee,0x89f6,0x2a47,0x8ce1,0x17db,0x3356,0x93d7,0xa17c,0x8395,0xde7d,0x1fc7,0x7a26,0x2d75,0xe4ac,0xd06d,0x3098
field_random1_sqr: .quad 0x1c99,0xc269,0xe963,0x85f8,0xf1da,0x569a,0xcdec,0x10ce,0x1b66,0x0c3a,0x4806,0x64ec,0x459c,0xfbd9,0x85c3,0x7b58
field_random2_a: .quad 0xc968,0x571f,0xe41c,0x17a4,0x649f,0xc039,0x21f5,0xbd14,0x569f,0x7dd9,0x59ce,0x72ff,0x7af3,0x2bf0,0xda10,0x1017
field_random2_b: .quad 0x2544,0xd972,0xef0e,0x7d1d,0xca97,0x6ddd,0xaae4,0xc0a4,0x0c49,0xca05,0x6220,0x4848,0x6703,0x19e8,0x8874,0x59b1
field_random2_mul: .quad 0x42e7,0xea55,0x0cf7,0xadf2,0xd77f,0x2d4a,0x47a3,0xbdb9,0x3b21,0x57b2,0xe2a8,0xaac2,0x33f0,0x0b3d,0x87b9,0x6de4
field_random2_sqr: .quad 0x199b,0x1c7c,0x35d3,0xf912,0x3d22,0x9ecb,0x2c12,0x06da,0x470e,0x84fc,0xcd81,0xfa23,0x4bb8,0x7b58,0x8131,0x1122
.balign 8
step_x2: .quad 1; .space 120
step_z2: .space 128
step_x3: .quad 9; .space 120
step_z3: .quad 1; .space 120
step_u: .quad 9; .space 120
step_a: .space 128
step_aa: .space 128
step_b: .space 128
step_bb: .space 128
step_e: .space 128
step_c: .space 128
step_d: .space 128
step_da: .space 128
step_cb: .space 128
step_t0: .space 128
step_t1: .space 128
step_expect_x2: .quad 6400; .space 120
step_expect_z2: .quad 1824,2406; .space 112
step_expect_x3: .quad 324; .space 120
step_expect_z3: .quad 36; .space 120
alias_buf: .space 32
sentinel: .space 32
sentinel_expected: .rept 32; .byte 0xa5; .endr
out: .space 32
.section .bss
.balign 16
stack: .space 32768
stack_top:
