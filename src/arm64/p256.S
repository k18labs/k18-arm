// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
#include "p256_abi.inc"

.section .text.p256,"ax"
.balign 4

// Public wrappers validate spans and select the fixed modulus. Arithmetic
// loops and memory addresses depend only on public pointers and fixed bounds.
.macro P256_BIN name, modulus, nprime, core
.global \name
.type \name, %function
\name:
    mov x15, x0
    mov x16, x1
    mov x17, x2
    str x30, [sp, #-16]!
    bl .Lp256_validate3
    ldr x30, [sp], #16
    cbnz x0, .Lp256_return
    mov x0, x15
    mov x1, x16
    mov x2, x17
    adrp x3, \modulus
    add x3, x3, :lo12:\modulus
    movz x4, #(\nprime & 0xffff)
    movk x4, #((\nprime >> 16) & 0xffff), lsl #16
    movk x4, #((\nprime >> 32) & 0xffff), lsl #32
    movk x4, #((\nprime >> 48) & 0xffff), lsl #48
    b \core
.size \name, .-\name
.endm

.macro P256_INV name, modulus, nprime, exponent, core
.global \name
.type \name, %function
\name:
    mov x15, x0
    mov x16, x1
    str x30, [sp, #-16]!
    bl .Lp256_validate2
    ldr x30, [sp], #16
    cbnz x0, .Lp256_return
    mov x0, x15
    mov x1, x16
    adrp x2, \modulus
    add x2, x2, :lo12:\modulus
    movz x3, #(\nprime & 0xffff)
    movk x3, #((\nprime >> 16) & 0xffff), lsl #16
    movk x3, #((\nprime >> 32) & 0xffff), lsl #32
    movk x3, #((\nprime >> 48) & 0xffff), lsl #48
    adrp x4, \exponent
    add x4, x4, :lo12:\exponent
    adrp x5, .Lp256_one_\modulus
    add x5, x5, :lo12:.Lp256_one_\modulus
    b \core
.size \name, .-\name
.endm

P256_BIN k18_p256_fp_add, .Lp256_p, 1, .Lp256_add
P256_BIN k18_p256_fp_sub, .Lp256_p, 1, .Lp256_sub
P256_BIN k18_p256_fp_mul, .Lp256_p, 1, .Lp256_mul
P256_INV k18_p256_fp_inv, .Lp256_p, 1, .Lp256_exp_p, .Lp256_inv
P256_BIN k18_p256_fn_add, .Lp256_n, 0xccd1c8aaee00bc4f, .Lp256_add
P256_BIN k18_p256_fn_sub, .Lp256_n, 0xccd1c8aaee00bc4f, .Lp256_sub
P256_BIN k18_p256_fn_mul, .Lp256_n, 0xccd1c8aaee00bc4f, .Lp256_mul
P256_INV k18_p256_fn_inv, .Lp256_n, 0xccd1c8aaee00bc4f, .Lp256_exp_n, .Lp256_inv

.Lp256_return:
    ret

// x0=out, x1=a, x2=b. Reject null, unaligned, wrapping or output-overlap spans.
.Lp256_validate3:
    cbz x0, .Lp256_bad_span
    cbz x1, .Lp256_bad_span
    cbz x2, .Lp256_bad_span
    orr x9, x0, x1
    orr x9, x9, x2
    tst x9, #7
    b.ne .Lp256_bad_span
    adds x9, x0, #32
    b.cs .Lp256_bad_span
    adds x10, x1, #32
    b.cs .Lp256_bad_span
    adds x11, x2, #32
    b.cs .Lp256_bad_span
    cmp x0, x10
    b.hs 1f
    cmp x1, x9
    b.lo .Lp256_bad_span
1:  cmp x0, x11
    b.hs 2f
    cmp x2, x9
    b.lo .Lp256_bad_span
2:  mov x0, xzr
    ret
.Lp256_bad_span:
    mov x0, #K18_P256_ARGUMENT
    ret

// x0=out, x1=input. Same output disjointness rule as binary helpers.
.Lp256_validate2:
    cbz x0, .Lp256_bad_span
    cbz x1, .Lp256_bad_span
    orr x9, x0, x1
    tst x9, #7
    b.ne .Lp256_bad_span
    adds x9, x0, #32
    b.cs .Lp256_bad_span
    adds x10, x1, #32
    b.cs .Lp256_bad_span
    cmp x0, x10
    b.hs 1f
    cmp x1, x9
    b.lo .Lp256_bad_span
1:  mov x0, xzr
    ret

// x0=out, x1=a, x2=b, x3=modulus. Match K18's two fixed weak-reduction
// corrections: subtract M from a five-limb carry twice, selecting by carry.
.Lp256_add:
    stp x9, x10, [sp, #-16]!
    stp x11, x12, [sp, #-16]!
    stp x13, x14, [sp, #-16]!
    ldr x9, [x1]
    ldr x10, [x2]
    adds x9, x9, x10
    ldr x10, [x1, #8]
    ldr x11, [x2, #8]
    adcs x10, x10, x11
    ldr x11, [x1, #16]
    ldr x12, [x2, #16]
    adcs x11, x11, x12
    ldr x12, [x1, #24]
    ldr x13, [x2, #24]
    adcs x12, x12, x13
    cset x13, cs
    mov x5, #2
.Lp256_add_fix:
    ldr x15, [x3]
    ldr x16, [x3, #8]
    ldr x17, [x3, #16]
    ldr x18, [x3, #24]
    subs x15, x9, x15
    sbcs x16, x10, x16
    sbcs x17, x11, x17
    sbcs x18, x12, x18
    sbcs x14, x13, xzr
    cmp x13, #0
    csel x9, x15, x9, ne
    csel x10, x16, x10, ne
    csel x11, x17, x11, ne
    csel x12, x18, x12, ne
    csel x13, x14, x13, ne
    subs x5, x5, #1
    b.ne .Lp256_add_fix
    stp x9, x10, [x0]
    stp x11, x12, [x0, #16]
    mov x0, xzr
    ldp x13, x14, [sp], #16
    ldp x11, x12, [sp], #16
    ldp x9, x10, [sp], #16
    ret

// x0=out, x1=a, x2=b, x3=modulus. Add M twice after underflow, matching K18.
.Lp256_sub:
    stp x9, x10, [sp, #-16]!
    stp x11, x12, [sp, #-16]!
    stp x13, x14, [sp, #-16]!
    ldr x9, [x1]
    ldr x10, [x2]
    subs x9, x9, x10
    ldr x10, [x1, #8]
    ldr x11, [x2, #8]
    sbcs x10, x10, x11
    ldr x11, [x1, #16]
    ldr x12, [x2, #16]
    sbcs x11, x11, x12
    ldr x12, [x1, #24]
    ldr x13, [x2, #24]
    sbcs x12, x12, x13
    cset x13, lo
    mov x14, #2
.Lp256_sub_fix:
    ldr x15, [x3]
    ldr x16, [x3, #8]
    ldr x17, [x3, #16]
    ldr x18, [x3, #24]
    adds x15, x9, x15
    adcs x16, x10, x16
    adcs x17, x11, x17
    adcs x18, x12, x18
    cset x8, cs
    eor x8, x8, #1
    and x8, x8, x13
    cmp x13, #0
    csel x9, x15, x9, ne
    csel x10, x16, x10, ne
    csel x11, x17, x11, ne
    csel x12, x18, x12, ne
    mov x13, x8
    subs x14, x14, #1
    b.ne .Lp256_sub_fix
    stp x9, x10, [x0]
    stp x11, x12, [x0, #16]
    mov x0, xzr
    ldp x13, x14, [sp], #16
    ldp x11, x12, [sp], #16
    ldp x9, x10, [sp], #16
    ret

// Four-by-four schoolbook product followed by four Montgomery REDC steps.
// Inputs may be weak values below R. x0=out, x1=a, x2=b, x3=modulus,
// x4=-M^-1 mod 2^64. All loop bounds are fixed/public.
.Lp256_mul:
    stp x19, x20, [sp, #-16]!
    stp x21, x22, [sp, #-16]!
    stp x23, x24, [sp, #-16]!
    stp x25, x26, [sp, #-16]!
    stp x27, x28, [sp, #-16]!
    sub sp, sp, #80
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov x22, x3
    mov x28, x4
    mov x27, sp
    stp xzr, xzr, [x27]
    stp xzr, xzr, [x27, #16]
    stp xzr, xzr, [x27, #32]
    stp xzr, xzr, [x27, #48]
    str xzr, [x27, #64]
    mov x24, xzr
.Lp256_mul_row:
    mov x25, xzr
    mov x26, xzr
.Lp256_mul_column:
    ldr x6, [x20, x24, lsl #3]
    ldr x7, [x21, x26, lsl #3]
    mul x10, x6, x7
    umulh x11, x6, x7
    add x8, x24, x26
    ldr x12, [x27, x8, lsl #3]
    adds x10, x10, x12
    adc x11, x11, xzr
    adds x10, x10, x25
    adc x11, x11, xzr
    str x10, [x27, x8, lsl #3]
    mov x25, x11
    add x26, x26, #1
    cmp x26, #4
    b.lo .Lp256_mul_column
    add x8, x24, #4
    ldr x10, [x27, x8, lsl #3]
    adds x10, x10, x25
    str x10, [x27, x8, lsl #3]
    cset x25, cs
    add x8, x8, #1
.Lp256_mul_propagate:
    cmp x8, #9
    b.hs .Lp256_mul_next_row
    ldr x10, [x27, x8, lsl #3]
    adds x10, x10, x25
    str x10, [x27, x8, lsl #3]
    cset x25, cs
    add x8, x8, #1
    b .Lp256_mul_propagate
.Lp256_mul_next_row:
    add x24, x24, #1
    cmp x24, #4
    b.lo .Lp256_mul_row
    // Montgomery reduction: q = t[i]*n' mod 2^64, then t += q*M and shift.
    mov x24, xzr
.Lp256_red_row:
    ldr x6, [x27, x24, lsl #3]
    mul x23, x6, x28
    mov x25, xzr
    mov x26, xzr
.Lp256_red_column:
    // Load the matching modulus limb and form the full product.
    ldr x7, [x22, x26, lsl #3]
    mul x10, x23, x7
    umulh x11, x23, x7
    add x8, x24, x26
    ldr x12, [x27, x8, lsl #3]
    adds x10, x10, x12
    adc x11, x11, xzr
    adds x10, x10, x25
    adc x11, x11, xzr
    str x10, [x27, x8, lsl #3]
    mov x25, x11
    add x26, x26, #1
    cmp x26, #4
    b.lo .Lp256_red_column
    add x8, x24, #4
    ldr x10, [x27, x8, lsl #3]
    adds x10, x10, x25
    str x10, [x27, x8, lsl #3]
    cset x25, cs
    add x8, x8, #1
.Lp256_red_propagate:
    cmp x8, #9
    b.hs .Lp256_red_next_row
    ldr x10, [x27, x8, lsl #3]
    adds x10, x10, x25
    str x10, [x27, x8, lsl #3]
    cset x25, cs
    add x8, x8, #1
    b .Lp256_red_propagate
.Lp256_red_next_row:
    add x24, x24, #1
    cmp x24, #4
    b.lo .Lp256_red_row
    // If REDC crossed R, subtract M modulo R. The top limb is always 0 or 1.
    ldr x13, [x27, #64]
    ldp x9, x10, [x27, #32]
    ldp x11, x12, [x27, #48]
    ldp x14, x15, [x22]
    ldp x16, x17, [x22, #16]
    subs x14, x9, x14
    sbcs x15, x10, x15
    sbcs x16, x11, x16
    sbcs x17, x12, x17
    cmp x13, #0
    csel x9, x14, x9, ne
    csel x10, x15, x10, ne
    csel x11, x16, x11, ne
    csel x12, x17, x12, ne
    stp x9, x10, [x19]
    stp x11, x12, [x19, #16]
    // Clear product and reduction carry scratch before returning.
    stp xzr, xzr, [sp]
    stp xzr, xzr, [sp, #16]
    stp xzr, xzr, [sp, #32]
    stp xzr, xzr, [sp, #48]
    str xzr, [sp, #64]
    mov x0, xzr
    add sp, sp, #80
    ldp x27, x28, [sp], #16
    ldp x25, x26, [sp], #16
    ldp x23, x24, [sp], #16
    ldp x21, x22, [sp], #16
    ldp x19, x20, [sp], #16
    ret

// x0=out, x1=nonzero encoded input, x2=modulus, x3=nprime, x4=exponent,
// x5=Montgomery one. The 255-iteration square/multiply schedule branches only
// on public exponent bits; zero input maps to zero without a data-dependent path.
.Lp256_inv:
    stp x19, x20, [sp, #-16]!
    stp x21, x22, [sp, #-16]!
    stp x23, x24, [sp, #-16]!
    stp x25, x26, [sp, #-16]!
    str x30, [sp, #-16]!
    sub sp, sp, #80
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov x22, x3
    mov x23, x4
    mov x24, sp
    add x25, sp, #32
    ldp x9, x10, [x20]
    stp x9, x10, [x24]
    ldp x9, x10, [x20, #16]
    stp x9, x10, [x24, #16]
    stp x9, x10, [x25, #16]
    ldp x9, x10, [x20]
    stp x9, x10, [x25]
    mov x26, #1
.Lp256_inv_loop:
    mov x0, x25
    mov x1, x25
    mov x2, x25
    mov x3, x21
    mov x4, x22
    bl .Lp256_mul
    // power lives in x25. Multiply the accumulator when this public exponent bit is set.
    lsr x9, x26, #3
    and x10, x26, #7
    ldrb w11, [x23, x9]
    lsr w11, w11, w10
    tbz w11, #0, .Lp256_inv_skip_mul
    mov x0, x24
    mov x1, x24
    mov x2, x25
    mov x3, x21
    mov x4, x22
    bl .Lp256_mul
.Lp256_inv_skip_mul:
    add x26, x26, #1
    cmp x26, #256
    b.lo .Lp256_inv_loop
    ldp x9, x10, [x24]
    stp x9, x10, [x19]
    ldp x9, x10, [x24, #16]
    stp x9, x10, [x19, #16]
    stp xzr, xzr, [sp]
    stp xzr, xzr, [sp, #16]
    stp xzr, xzr, [sp, #32]
    stp xzr, xzr, [sp, #48]
    str xzr, [sp, #64]
    mov x0, xzr
    add sp, sp, #80
    ldr x30, [sp], #16
    ldp x25, x26, [sp], #16
    ldp x23, x24, [sp], #16
    ldp x21, x22, [sp], #16
    ldp x19, x20, [sp], #16
    ret

// Point scratch helpers. Montgomery field values are weakly reduced below 2^256.
.macro P256_FADD out, a, b
    add x0, x21, #\out
    add x1, x21, #\a
    add x2, x21, #\b
    adrp x3, .Lp256_p
    add x3, x3, :lo12:.Lp256_p
    bl .Lp256_add
.endm

.macro P256_FSUB out, a, b
    add x0, x21, #\out
    add x1, x21, #\a
    add x2, x21, #\b
    adrp x3, .Lp256_p
    add x3, x3, :lo12:.Lp256_p
    bl .Lp256_sub
.endm

.macro P256_FMUL out, a, b
    add x0, x21, #\out
    add x1, x21, #\a
    add x2, x21, #\b
    adrp x3, .Lp256_p
    add x3, x3, :lo12:.Lp256_p
    mov x4, #1
    bl .Lp256_mul
.endm

.macro P256_LOAD_NPRIME reg
    movz \reg, #0xbc4f
    movk \reg, #0xee00, lsl #16
    movk \reg, #0xc8aa, lsl #32
    movk \reg, #0xccd1, lsl #48
.endm

.macro P256_COPY32 from, to
    ldp x14, x15, [\from]
    stp x14, x15, [\to]
    ldp x14, x15, [\from, #16]
    stp x14, x15, [\to, #16]
.endm


.macro P256_LOAD_MONT_ONE to
    adrp x12, .Lp256_one_.Lp256_p
    add x12, x12, :lo12:.Lp256_one_.Lp256_p
    ldp x10, x11, [x12]
    add x9, x21, #\to
    stp x10, x11, [x9]
    ldp x10, x11, [x12, #16]
    stp x10, x11, [x9, #16]
.endm

.macro P256_WIPE frame_bytes
    mov x9, #0
.Lp256_wipe_loop\@:
    str xzr, [sp, x9]
    add x9, x9, #8
    cmp x9, #\frame_bytes
    b.lo .Lp256_wipe_loop\@
.endm

// Return x0=1 when the represented field element is zero, accepting either
// weak representation 0 or p. It uses no data-dependent branch.
.Lp256_fp_iszero:
    ldp x9, x10, [x0]
    ldp x11, x12, [x0, #16]
    orr x9, x9, x10
    orr x9, x9, x11
    orr x9, x9, x12
    cmp x9, #0
    cset x13, eq
    adrp x14, .Lp256_p
    add x14, x14, :lo12:.Lp256_p
    ldp x9, x10, [x0]
    ldp x11, x12, [x0, #16]
    ldp x15, x16, [x14]
    ldp x17, x18, [x14, #16]
    eor x9, x9, x15
    eor x10, x10, x16
    eor x11, x11, x17
    eor x12, x12, x18
    orr x9, x9, x10
    orr x9, x9, x11
    orr x9, x9, x12
    cmp x9, #0
    cset x14, eq
    orr x0, x13, x14
    ret

// x0=out Jacobian point (X,Y,Z), x1=input point. All coordinates are
// Montgomery-form limbs. Doubling is fixed-work; infinity and Y=0 map to (0,1,0).
.global k18_p256_point_double
.type k18_p256_point_double, %function
k18_p256_point_double:
    stp x19, x20, [sp, #-16]!
    stp x21, x22, [sp, #-16]!
    stp x23, x24, [sp, #-16]!
    stp x25, x26, [sp, #-16]!
    stp x27, x28, [sp, #-16]!
    stp x29, x30, [sp, #-16]!
    sub sp, sp, #640
    mov x19, x0
    mov x20, x1
    mov x21, sp
    P256_COPY32 x20, x21
    add x9, x20, #32
    add x10, x21, #32
    P256_COPY32 x9, x10
    add x9, x20, #64
    add x10, x21, #64
    P256_COPY32 x9, x10

    // delta=Z^2, gamma=Y^2, beta=X*gamma.
    P256_FMUL 96, 64, 64
    P256_FMUL 128, 32, 32
    P256_FMUL 160, 0, 128
    // alpha=3*(X-delta)*(X+delta).
    P256_FSUB 192, 0, 96
    P256_FADD 224, 0, 96
    P256_FMUL 256, 192, 224
    P256_FADD 288, 256, 256
    P256_FADD 320, 288, 256
    // X3=alpha^2-8*beta.
    P256_FMUL 352, 320, 320
    P256_FADD 384, 160, 160
    P256_FADD 416, 384, 384
    // Z3=2*Y*Z directly. This is equivalent to (Y+Z)^2-gamma-delta
    // and avoids extra weak-reduction corrections in the cancellation path.
    P256_FMUL 576, 32, 64
    P256_FADD 544, 576, 576
    add x9, x21, #544
    add x10, x21, #576
    P256_COPY32 x9, x10
    // Delta is dead; reuse it for 8*beta, then compute X3.
    P256_FADD 96, 416, 416
    P256_FSUB 448, 352, 96
    // Y3=alpha*(4*beta-X3)-8*gamma^2.
    P256_FADD 384, 160, 160
    P256_FADD 416, 384, 384
    P256_FSUB 384, 416, 448
    P256_FMUL 416, 320, 384
    P256_FMUL 480, 128, 128
    P256_FADD 512, 480, 480
    P256_FADD 544, 512, 512
    P256_FADD 96, 544, 544
    P256_FSUB 608, 416, 96

    add x0, x21, #64
    bl .Lp256_fp_iszero
    mov x22, x0
    add x0, x21, #32
    bl .Lp256_fp_iszero
    orr x22, x22, x0
    cmp x22, #0
    csetm x22, ne
    mvn x23, x22
    // X is zero for infinity, Y is Montgomery one, and Z is zero.
    ldp x9, x10, [x21, #448]
    and x9, x9, x23
    and x10, x10, x23
    stp x9, x10, [x19]
    ldp x9, x10, [x21, #464]
    and x9, x9, x23
    and x10, x10, x23
    stp x9, x10, [x19, #16]
    add x11, x21, #608
    ldp x9, x10, [x11]
    and x9, x9, x23
    and x10, x10, x23
    adrp x11, .Lp256_one_.Lp256_p
    add x11, x11, :lo12:.Lp256_one_.Lp256_p
    ldp x12, x13, [x11]
    and x12, x12, x22
    and x13, x13, x22
    orr x9, x9, x12
    orr x10, x10, x13
    stp x9, x10, [x19, #32]
    add x14, x21, #624
    ldp x9, x10, [x14]
    and x9, x9, x23
    and x10, x10, x23
    ldp x12, x13, [x11, #16]
    and x12, x12, x22
    and x13, x13, x22
    orr x9, x9, x12
    orr x10, x10, x13
    stp x9, x10, [x19, #48]
    add x11, x21, #576
    ldp x9, x10, [x11]
    and x9, x9, x23
    and x10, x10, x23
    stp x9, x10, [x19, #64]
    add x11, x21, #592
    ldp x9, x10, [x11]
    and x9, x9, x23
    and x10, x10, x23
    stp x9, x10, [x19, #80]
    mov x0, #K18_P256_OK
    P256_WIPE 640
    add sp, sp, #640
    ldp x29, x30, [sp], #16
    ldp x27, x28, [sp], #16
    ldp x25, x26, [sp], #16
    ldp x23, x24, [sp], #16
    ldp x21, x22, [sp], #16
    ldp x19, x20, [sp], #16
    ret
.size k18_p256_point_double, .-k18_p256_point_double

// x0=out Jacobian, x1=P Jacobian, x2=Q affine (x,y,infinity word).
// Computes generic-add, double, and infinity candidates, then selects by masks.
.global k18_p256_point_add_mixed
.type k18_p256_point_add_mixed, %function
k18_p256_point_add_mixed:
    stp x19, x20, [sp, #-16]!
    stp x21, x22, [sp, #-16]!
    stp x23, x24, [sp, #-16]!
    stp x25, x26, [sp, #-16]!
    stp x27, x28, [sp, #-16]!
    stp x29, x30, [sp, #-16]!
    sub sp, sp, #1024
    mov x19, x0
    mov x20, x1
    mov x22, x2
    mov x21, sp
    P256_COPY32 x20, x21
    add x9, x20, #32
    add x10, x21, #32
    P256_COPY32 x9, x10
    add x9, x20, #64
    add x10, x21, #64
    P256_COPY32 x9, x10
    add x9, x22, #0
    add x10, x21, #96
    P256_COPY32 x9, x10
    add x9, x22, #32
    add x10, x21, #128
    P256_COPY32 x9, x10
    ldr x9, [x22, #64]
    str x9, [x21, #160]
    P256_LOAD_MONT_ONE 168

    // Generic mixed Jacobian addition.
    P256_FMUL 208, 64, 64       // z1^2
    P256_FMUL 240, 96, 208      // u2
    P256_FMUL 272, 128, 64      // y2*z1
    P256_FMUL 272, 272, 208     // s2
    P256_FSUB 304, 240, 0       // h
    P256_FSUB 336, 272, 32      // r
    P256_FMUL 368, 304, 304     // h2
    P256_FMUL 400, 368, 304     // h3
    P256_FMUL 432, 0, 368       // x1*h2
    P256_FMUL 464, 336, 336     // r2
    P256_FSUB 496, 464, 400
    // Keep 2*V outside Xg's 496..527-byte span. Offset 512 would
    // overwrite its upper half before the final subtraction.
    P256_FADD 592, 432, 432
    P256_FSUB 496, 496, 592     // xg
    // Keep temporaries out of Xg (496..527): writing at 512 would corrupt
    // its upper two limbs before selection.
    P256_FSUB 592, 432, 496
    P256_FMUL 624, 336, 592
    P256_FMUL 544, 32, 400
    P256_FSUB 528, 624, 544     // yg
    P256_FMUL 560, 64, 304      // zg

    // Doubling candidate, including its own fixed-work infinity handling.
    add x0, x21, #592
    mov x1, x21
    bl k18_p256_point_double

    // Construct Q as a Jacobian candidate and the canonical infinity candidate.
    add x9, x21, #96
    add x10, x21, #688
    P256_COPY32 x9, x10
    add x9, x21, #128
    add x10, x21, #720
    P256_COPY32 x9, x10
    P256_LOAD_MONT_ONE 752
    add x9, x21, #784
    stp xzr, xzr, [x9]
    stp xzr, xzr, [x9, #16]
    P256_LOAD_MONT_ONE 816
    add x9, x21, #848
    stp xzr, xzr, [x9]
    stp xzr, xzr, [x9, #16]

    // Publicly fixed arithmetic, secret-derived conditions reduced to masks.
    add x0, x21, #64
    bl .Lp256_fp_iszero
    str x0, [x21, #880]         // P infinity
    ldr x0, [x21, #160]
    and x0, x0, #1
    str x0, [x21, #888]         // Q infinity
    add x0, x21, #304
    bl .Lp256_fp_iszero
    str x0, [x21, #896]         // h zero
    add x0, x21, #336
    bl .Lp256_fp_iszero
    str x0, [x21, #904]         // r zero
    add x0, x21, #656
    bl .Lp256_fp_iszero
    str x0, [x21, #960]         // doubled result infinity
    ldr x9, [x21, #880]
    eor x9, x9, #1
    ldr x10, [x21, #888]
    eor x10, x10, #1
    ldr x11, [x21, #896]
    ldr x12, [x21, #904]
    and x13, x9, x10
    and x14, x11, x12
    and x14, x14, x13
    str x14, [x21, #912]        // select double
    eor x12, x12, #1
    and x15, x11, x12
    and x15, x15, x13
    str x15, [x21, #920]        // select infinity for inverse points
    eor x11, x11, #1
    and x16, x11, x13
    str x16, [x21, #928]        // select generic add
    ldr x17, [x21, #888]
    and x18, x9, x17
    str x18, [x21, #936]        // select P when Q is infinity
    ldr x17, [x21, #880]
    and x18, x17, x10
    str x18, [x21, #944]        // select Q when P is infinity
    ldr x18, [x21, #888]
    and x18, x17, x18
    str x18, [x21, #952]        // both infinity
    ldr x17, [x21, #960]
    and x17, x17, x14
    orr x15, x15, x17
    ldr x17, [x21, #952]
    orr x15, x15, x17
    str x15, [x21, #968]        // select infinity candidate
    ldr x9, [x21, #928]
    cmp x9, #0
    csetm x9, ne                // generic mask
    ldr x10, [x21, #912]
    cmp x10, #0
    csetm x10, ne               // double mask
    ldr x11, [x21, #936]
    cmp x11, #0
    csetm x11, ne               // P mask
    ldr x12, [x21, #944]
    cmp x12, #0
    csetm x12, ne               // Q mask
    ldr x13, [x21, #968]
    cmp x13, #0
    csetm x13, ne               // infinity mask
    mov x14, #0
.Lp256_point_select_loop:
    ldr x15, [x21, x14, lsl #3] // P coordinate
    and x15, x15, x11
    add x17, x21, #496
    ldr x16, [x17, x14, lsl #3]
    and x16, x16, x9
    orr x15, x15, x16
    add x17, x21, #592
    ldr x16, [x17, x14, lsl #3]
    and x16, x16, x10
    orr x15, x15, x16
    add x17, x21, #688
    ldr x16, [x17, x14, lsl #3]
    and x16, x16, x12
    orr x15, x15, x16
    add x17, x21, #784
    ldr x16, [x17, x14, lsl #3]
    and x16, x16, x13
    orr x15, x15, x16
    str x15, [x19, x14, lsl #3]
    add x14, x14, #1
    cmp x14, #12
    b.lo .Lp256_point_select_loop
.Lp256_point_add_return:
    mov x0, #K18_P256_OK
    P256_WIPE 1024
    add sp, sp, #1024
    ldp x29, x30, [sp], #16
    ldp x27, x28, [sp], #16
    ldp x25, x26, [sp], #16
    ldp x23, x24, [sp], #16
    ldp x21, x22, [sp], #16
    ldp x19, x20, [sp], #16
    ret
.size k18_p256_point_add_mixed, .-k18_p256_point_add_mixed

// x0=input Jacobian point, x1=65-byte output (flag || x || y). The work is
// fixed even for infinity: inversion of zero returns zero, and the flag is
// derived with a conditional-set instruction rather than a branch.
.Lp256_export_point:
    stp x19, x20, [sp, #-16]!
    stp x21, x22, [sp, #-16]!
    stp x23, x24, [sp, #-16]!
    stp x25, x26, [sp, #-16]!
    stp x27, x28, [sp, #-16]!
    stp x29, x30, [sp, #-16]!
    sub sp, sp, #384
    mov x19, x0
    mov x20, x1
    mov x21, sp
    add x9, x19, #0
    add x10, x21, #288
    P256_COPY32 x9, x10
    add x9, x19, #32
    add x10, x21, #320
    P256_COPY32 x9, x10
    add x9, x19, #64
    add x10, x21, #352
    P256_COPY32 x9, x10
    // z^-1 in Montgomery form.
    add x0, x21, #0
    add x1, x21, #352
    adrp x2, .Lp256_p
    add x2, x2, :lo12:.Lp256_p
    mov x3, #1
    adrp x4, .Lp256_exp_p
    add x4, x4, :lo12:.Lp256_exp_p
    adrp x5, .Lp256_one_.Lp256_p
    add x5, x5, :lo12:.Lp256_one_.Lp256_p
    bl .Lp256_inv
    // x/z^2 and y/z^3, still Montgomery encoded.
    P256_FMUL 32, 0, 0
    P256_FMUL 64, 0, 32
    P256_FMUL 96, 288, 32
    P256_FMUL 128, 320, 64
    // Decode from Montgomery form by multiplying by raw one.
    add x0, x21, #160
    add x1, x21, #96
    adrp x2, .Lp256_raw_one
    add x2, x2, :lo12:.Lp256_raw_one
    adrp x3, .Lp256_p
    add x3, x3, :lo12:.Lp256_p
    mov x4, #1
    bl .Lp256_mul
    add x0, x21, #192
    add x1, x21, #128
    adrp x2, .Lp256_raw_one
    add x2, x2, :lo12:.Lp256_raw_one
    adrp x3, .Lp256_p
    add x3, x3, :lo12:.Lp256_p
    mov x4, #1
    bl .Lp256_mul
    // Freeze each decoded weak value by one conditional subtraction of p.
    ldp x9, x10, [x21, #160]
    ldp x11, x12, [x21, #176]
    adrp x13, .Lp256_p
    add x13, x13, :lo12:.Lp256_p
    ldp x14, x15, [x13]
    ldp x16, x17, [x13, #16]
    subs x14, x9, x14
    sbcs x15, x10, x15
    sbcs x16, x11, x16
    sbcs x17, x12, x17
    csel x9, x14, x9, cs
    csel x10, x15, x10, cs
    csel x11, x16, x11, cs
    csel x12, x17, x12, cs
    stp x9, x10, [x21, #224]
    stp x11, x12, [x21, #240]
    ldp x9, x10, [x21, #192]
    ldp x11, x12, [x21, #208]
    adrp x13, .Lp256_p
    add x13, x13, :lo12:.Lp256_p
    ldp x14, x15, [x13]
    ldp x16, x17, [x13, #16]
    subs x14, x9, x14
    sbcs x15, x10, x15
    sbcs x16, x11, x16
    sbcs x17, x12, x17
    csel x9, x14, x9, cs
    csel x10, x15, x10, cs
    csel x11, x16, x11, cs
    csel x12, x17, x12, cs
    stp x9, x10, [x21, #256]
    stp x11, x12, [x21, #272]
    // Infinity flag is byte zero; encoded coordinates are zero for infinity.
    add x0, x21, #352
    bl .Lp256_fp_iszero
    strb w0, [x20]
    // Byte stores keep the flag-prefixed format safe for unaligned output buffers.
    add x22, x21, #224
    add x23, x21, #256
    add x24, x20, #1
    add x25, x20, #33
    mov x26, #0
.Lp256_export_bytes:
    lsr x10, x26, #3
    mov x11, #3
    sub x10, x11, x10
    ldr x12, [x22, x10, lsl #3]
    and x10, x26, #7
    mov x11, #7
    sub x10, x11, x10
    lsl x10, x10, #3
    lsr x12, x12, x10
    strb w12, [x24, x26]
    lsr x10, x26, #3
    mov x11, #3
    sub x10, x11, x10
    ldr x12, [x23, x10, lsl #3]
    and x10, x26, #7
    mov x11, #7
    sub x10, x11, x10
    lsl x10, x10, #3
    lsr x12, x12, x10
    strb w12, [x25, x26]
    add x26, x26, #1
    cmp x26, #32
    b.lo .Lp256_export_bytes
    mov x0, #K18_P256_OK
    P256_WIPE 384
    add sp, sp, #384
    ldp x29, x30, [sp], #16
    ldp x27, x28, [sp], #16
    ldp x25, x26, [sp], #16
    ldp x23, x24, [sp], #16
    ldp x21, x22, [sp], #16
    ldp x19, x20, [sp], #16
    ret

// Load one big-endian 64-bit scalar limb using byte accesses so the public
// byte-string API accepts any scalar address alignment.
.macro P256_LOAD_BE64 reg, tmp, offset
    ldrb w\reg, [x0, #\offset]
    lsl x\reg, x\reg, #8
    ldrb w\tmp, [x0, #(\offset + 1)]
    orr x\reg, x\reg, x\tmp
    lsl x\reg, x\reg, #8
    ldrb w\tmp, [x0, #(\offset + 2)]
    orr x\reg, x\reg, x\tmp
    lsl x\reg, x\reg, #8
    ldrb w\tmp, [x0, #(\offset + 3)]
    orr x\reg, x\reg, x\tmp
    lsl x\reg, x\reg, #8
    ldrb w\tmp, [x0, #(\offset + 4)]
    orr x\reg, x\reg, x\tmp
    lsl x\reg, x\reg, #8
    ldrb w\tmp, [x0, #(\offset + 5)]
    orr x\reg, x\reg, x\tmp
    lsl x\reg, x\reg, #8
    ldrb w\tmp, [x0, #(\offset + 6)]
    orr x\reg, x\reg, x\tmp
    lsl x\reg, x\reg, #8
    ldrb w\tmp, [x0, #(\offset + 7)]
    orr x\reg, x\reg, x\tmp
.endm

// k18_p256_base_mul(x0=scalar32 big-endian, x1=point64 big-endian) -> status.
// Scalar validation is before output writes. The 64 scalar nibbles are consumed
// at a fixed cadence; every table row reads all 16 entries with masks.
.global k18_p256_base_mul
.type k18_p256_base_mul, %function
k18_p256_base_mul:
    cbz x0, .Lp256_base_argument
    cbz x1, .Lp256_base_argument
    adds x9, x0, #32
    b.cs .Lp256_base_argument
    adds x10, x1, #64
    b.cs .Lp256_base_argument
    cmp x0, x10
    b.hs .Lp256_base_disjoint
    cmp x1, x9
    b.lo .Lp256_base_argument
.Lp256_base_disjoint:
    // Decode to four little-endian limbs and reject zero or >= n before writes.
    P256_LOAD_BE64 9, 14, 24
    P256_LOAD_BE64 10, 14, 16
    P256_LOAD_BE64 11, 14, 8
    P256_LOAD_BE64 12, 14, 0
    orr x13, x9, x10
    orr x13, x13, x11
    orr x13, x13, x12
    cmp x13, #0
    cset x13, ne
    adrp x14, .Lp256_n
    add x14, x14, :lo12:.Lp256_n
    ldr x15, [x14]
    ldr x16, [x14, #8]
    ldr x17, [x14, #16]
    ldr x18, [x14, #24]
    subs xzr, x9, x15
    sbcs xzr, x10, x16
    sbcs xzr, x11, x17
    sbcs xzr, x12, x18
    cset x14, cc
    and x13, x13, x14
    stp x19, x20, [sp, #-16]!
    stp x21, x22, [sp, #-16]!
    stp x23, x24, [sp, #-16]!
    stp x25, x26, [sp, #-16]!
    stp x27, x28, [sp, #-16]!
    stp x29, x30, [sp, #-16]!
    sub sp, sp, #512
    mov x19, x0
    mov x20, x1
    mov x21, sp
    str x13, [x21, #440]       // retain scalar validity without secret branches
    mov x24, x21
    add x25, x21, #96
    add x27, x21, #192
    // Accumulator starts at canonical Jacobian infinity (0,1,0).
    stp xzr, xzr, [x24]
    stp xzr, xzr, [x24, #16]
    adrp x9, .Lp256_one_.Lp256_p
    add x9, x9, :lo12:.Lp256_one_.Lp256_p
    ldp x10, x11, [x9]
    stp x10, x11, [x24, #32]
    ldp x10, x11, [x9, #16]
    stp x10, x11, [x24, #48]
    stp xzr, xzr, [x24, #64]
    stp xzr, xzr, [x24, #80]
    adrp x22, k18_p256_table
    add x22, x22, :lo12:k18_p256_table
    mov x23, #0
    mov x26, x22
.Lp256_base_window:
    // Initialize selected Q as infinity; selection ORs in exactly one entry.
    stp xzr, xzr, [x27]
    stp xzr, xzr, [x27, #16]
    stp xzr, xzr, [x27, #32]
    stp xzr, xzr, [x27, #48]
    mov x9, #0
    str x9, [x27, #64]
    lsr x9, x23, #1
    mov x10, #31
    sub x9, x10, x9
    ldrb w28, [x19, x9]
    and x10, x23, #1
    lsl x10, x10, #2
    lsr x28, x28, x10
    and x28, x28, #15
    mov x29, x26
    mov x11, #0
.Lp256_base_table_scan:
    cmp x28, x11
    csetm x12, eq
    mov x13, #0
.Lp256_base_copy_entry:
    ldr x14, [x29, x13, lsl #3]
    and x14, x14, x12
    ldr x15, [x27, x13, lsl #3]
    orr x14, x14, x15
    str x14, [x27, x13, lsl #3]
    add x13, x13, #1
    cmp x13, #9
    b.lo .Lp256_base_copy_entry
    add x29, x29, #72
    add x11, x11, #1
    cmp x11, #16
    b.lo .Lp256_base_table_scan
    mov x0, x25
    mov x1, x24
    mov x2, x27
    bl k18_p256_point_add_mixed
    mov x9, x24
    mov x24, x25
    mov x25, x9
    add x26, x26, #1152
    add x23, x23, #1
    cmp x23, #64
    b.lo .Lp256_base_window
    // Keep a safe zeroed export staging area even if export reports an error.
    stp xzr, xzr, [x21, #288]
    stp xzr, xzr, [x21, #304]
    stp xzr, xzr, [x21, #320]
    stp xzr, xzr, [x21, #336]
    strb wzr, [x21, #352]
    mov x0, x24
    add x1, x21, #288
    bl .Lp256_export_point
    cmp x0, #K18_P256_OK
    cset x9, eq                 // export status depends on the computed point
    ldrb w10, [x21, #288]
    eor x10, x10, #1            // finite point flag
    and x9, x9, x10
    ldr x10, [x21, #440]
    and x9, x9, x10
    str x9, [x21, #448]         // base_ok = scalar valid, finite point, export OK
    cmp x9, #0
    csetm x12, ne
    mvn x14, x12
    // Preserve the caller's bytes on an invalid scalar using a data mask.
    add x11, x21, #289
    mov x9, #0
.Lp256_base_publish:
    ldrb w10, [x11, x9]
    ldrb w13, [x20, x9]
    and w10, w10, w12
    and w13, w13, w14
    orr w10, w10, w13
    strb w10, [x20, x9]
    add x9, x9, #1
    cmp x9, #64
    b.lo .Lp256_base_publish
    mov x0, #K18_P256_ARITHMETIC
    ldr x13, [x21, #440]
    cmp x13, #0
    mov x14, #K18_P256_RANGE
    csel x0, x14, x0, eq
    ldr x13, [x21, #448]
    cmp x13, #0
    mov x14, #K18_P256_OK
    csel x0, x14, x0, ne
    b .Lp256_base_done
.Lp256_base_done:
    P256_WIPE 512
    add sp, sp, #512
    ldp x29, x30, [sp], #16
    ldp x27, x28, [sp], #16
    ldp x25, x26, [sp], #16
    ldp x23, x24, [sp], #16
    ldp x21, x22, [sp], #16
    ldp x19, x20, [sp], #16
    ret
.Lp256_base_argument:
    mov x0, #K18_P256_ARGUMENT
    ret
.size k18_p256_base_mul, .-k18_p256_base_mul

// Parse a public 32-byte big-endian string into four little-endian limbs.
// x0=input bytes (any alignment), x1=aligned 32-byte output.
.Lp256_load_be32:
    stp x19, x20, [sp, #-16]!
    stp x21, x22, [sp, #-16]!
    mov x19, x0
    mov x20, x1
    stp xzr, xzr, [x20]
    stp xzr, xzr, [x20, #16]
    mov x21, #0
.Lp256_load_be_loop:
    ldrb w9, [x19, x21]
    mov x10, #31
    sub x10, x10, x21
    lsr x11, x10, #3
    and x10, x10, #7
    lsl x10, x10, #3
    lsl x9, x9, x10
    ldr x12, [x20, x11, lsl #3]
    orr x12, x12, x9
    str x12, [x20, x11, lsl #3]
    add x21, x21, #1
    cmp x21, #32
    b.lo .Lp256_load_be_loop
    ldp x21, x22, [sp], #16
    ldp x19, x20, [sp], #16
    ret

// x0=aligned canonical little-endian limbs -> x0=1 iff 1 <= value < n.
.Lp256_scalar_valid_limbs:
    ldp x9, x10, [x0]
    ldp x11, x12, [x0, #16]
    orr x13, x9, x10
    orr x13, x13, x11
    orr x13, x13, x12
    cmp x13, #0
    cset x14, ne
    adrp x15, .Lp256_n
    add x15, x15, :lo12:.Lp256_n
    ldp x16, x17, [x15]
    ldp x18, x13, [x15, #16]
    subs xzr, x9, x16
    sbcs xzr, x10, x17
    sbcs xzr, x11, x18
    sbcs xzr, x12, x13
    cset x15, lo
    and x0, x14, x15
    ret

// x0=unaligned big-endian 32-byte scalar -> x0=1 iff 1 <= value < n.
.Lp256_scalar_valid_be:
    stp x19, x20, [sp, #-16]!
    stp x21, x22, [sp, #-16]!
    str x30, [sp, #-16]!
    sub sp, sp, #32
    mov x19, x0
    mov x20, sp
    mov x0, x19
    mov x1, x20
    bl .Lp256_load_be32
    mov x0, x20
    bl .Lp256_scalar_valid_limbs
    P256_WIPE 32
    add sp, sp, #32
    ldr x30, [sp], #16
    ldp x21, x22, [sp], #16
    ldp x19, x20, [sp], #16
    ret

// x0=out, x1=in canonical < 2^256; subtract n once if needed (R < 2n).
.Lp256_reduce_n:
    ldp x9, x10, [x1]
    ldp x11, x12, [x1, #16]
    adrp x13, .Lp256_n
    add x13, x13, :lo12:.Lp256_n
    ldp x14, x15, [x13]
    ldp x16, x17, [x13, #16]
    subs x14, x9, x14
    sbcs x15, x10, x15
    sbcs x16, x11, x16
    sbcs x17, x12, x17
    cset x18, cs
    cmp x18, #0
    csel x9, x14, x9, ne
    csel x10, x15, x10, ne
    csel x11, x16, x11, ne
    csel x12, x17, x12, ne
    stp x9, x10, [x0]
    stp x11, x12, [x0, #16]
    ret

// x0=canonical limbs, x1=unaligned 32-byte output.
.Lp256_store_be32:
    stp x19, x20, [sp, #-16]!
    stp x21, x22, [sp, #-16]!
    mov x19, x0
    mov x20, x1
    mov x21, #0
.Lp256_store_be_loop:
    mov x9, #31
    sub x9, x9, x21
    lsr x10, x9, #3
    and x9, x9, #7
    lsl x9, x9, #3
    ldr x11, [x19, x10, lsl #3]
    lsr x11, x11, x9
    strb w11, [x20, x21]
    add x21, x21, #1
    cmp x21, #32
    b.lo .Lp256_store_be_loop
    ldp x21, x22, [sp], #16
    ldp x19, x20, [sp], #16
    ret

// x0=limbs -> x0=1 iff any limb is nonzero.
.Lp256_limbs_nonzero:
    ldp x9, x10, [x0]
    ldp x11, x12, [x0, #16]
    orr x9, x9, x10
    orr x9, x9, x11
    orr x9, x9, x12
    cmp x9, #0
    cset x0, ne
    ret

// Shared fixed-work signer core.
// x0=hash32, x1=d32, x2=nonce32, x3=signature64,
// x4=nonce-source-found bit, x5=clear-output-if-no-nonce mode.
.Lp256_sign_core:
    stp x19, x20, [sp, #-16]!
    stp x21, x22, [sp, #-16]!
    stp x23, x24, [sp, #-16]!
    stp x25, x26, [sp, #-16]!
    stp x27, x28, [sp, #-16]!
    stp x29, x30, [sp, #-16]!
    sub sp, sp, #832
    mov x19, x0
    mov x20, x1
    mov x21, sp
    mov x22, x3
    mov x23, x4
    mov x24, x5
    mov x25, x2               // original nonce byte pointer

    // Parse the original private scalar, nonce, and hash without aligned loads.
    mov x0, x20
    add x1, x21, #0
    bl .Lp256_load_be32
    mov x0, x20
    bl .Lp256_scalar_valid_be
    str x0, [x21, #672]          // private scalar valid
    mov x0, x25
    bl .Lp256_scalar_valid_be
    and x27, x0, x23
    str x27, [x21, #680]         // nonce valid and source found
    mov x0, x19
    add x1, x21, #96
    bl .Lp256_load_be32

    // Use k if valid; otherwise use dummy 1 so the point walk is always finite.
    mov x9, #0
    ldr x10, [x21, #680]
    neg x10, x10
    mvn x11, x10
.Lp256_sign_nonce_copy:
    ldrb w12, [x25, x9]
    and w12, w12, w10
    mov x13, #31
    sub x13, x13, x9
    cmp x13, #0
    cset w14, eq
    and w14, w14, w11
    orr w12, w12, w14
    add x15, x21, #64
    strb w12, [x15, x9]
    add x9, x9, #1
    cmp x9, #32
    b.lo .Lp256_sign_nonce_copy

    // Decode the dummy-or-valid nonce bytes into little-endian limbs at +32.
    add x0, x21, #64
    add x1, x21, #32
    bl .Lp256_load_be32

    // Encode scalar operands using R^2 mod n. Hash and point x are reduced once.
    add x0, x21, #128
    add x1, x21, #96
    bl .Lp256_reduce_n
    // Base multiplication always sees a valid nonce (the dummy is 1).
    add x0, x21, #64
    add x1, x21, #160
    stp xzr, xzr, [x21, #160]   // zero fallback if base multiplication fails
    stp xzr, xzr, [x21, #176]
    stp xzr, xzr, [x21, #192]
    stp xzr, xzr, [x21, #208]
    bl k18_p256_base_mul
    cmp x0, #K18_P256_OK
    cset x9, eq
    str x9, [x21, #728]         // base_ok; do not branch on point status

    add x0, x21, #160
    add x1, x21, #224
    bl .Lp256_load_be32
    add x0, x21, #256
    add x1, x21, #224
    bl .Lp256_reduce_n
    add x0, x21, #256
    bl .Lp256_limbs_nonzero
    str x0, [x21, #688]

    // rM = r*R, dM = d*R, zM = z*R, kM = k*R.
    add x0, x21, #288
    add x1, x21, #256
    bl .Lp256_sign_to_mont_n
    add x0, x21, #320
    add x1, x21, #0
    bl .Lp256_sign_to_mont_n
    add x0, x21, #352
    add x1, x21, #128
    bl .Lp256_sign_to_mont_n
    // k limbs were parsed from the selected nonce work bytes at +32.
    add x0, x21, #384
    add x1, x21, #32
    bl .Lp256_sign_to_mont_n

    // rd = r*d; t = z+rd; kinv = k^-1; s = kinv*t.
    add x0, x21, #416
    add x1, x21, #288
    add x2, x21, #320
    bl .Lp256_sign_mul_n
    add x0, x21, #448
    add x1, x21, #352
    add x2, x21, #416
    bl .Lp256_sign_add_n
    add x0, x21, #480
    add x1, x21, #384
    bl .Lp256_sign_inv_n
    add x0, x21, #512
    add x1, x21, #480
    add x2, x21, #448
    bl .Lp256_sign_mul_n
    add x0, x21, #544
    add x1, x21, #512
    bl .Lp256_sign_decode_n
    add x0, x21, #576
    add x1, x21, #544
    bl .Lp256_reduce_n
    add x0, x21, #576
    bl .Lp256_limbs_nonzero
    str x0, [x21, #712]

    // Stage big-endian r||s before applying the validity masks.
    add x0, x21, #256
    add x1, x21, #608
    bl .Lp256_store_be32
    add x0, x21, #576
    add x1, x21, #640
    bl .Lp256_store_be32

    // valid = dValid & nonceValid & base_ok & rNonzero & sNonzero.
    ldr x9, [x21, #672]
    ldr x10, [x21, #680]
    ldr x11, [x21, #688]
    ldr x12, [x21, #712]
    ldr x13, [x21, #728]
    and x9, x9, x10
    and x9, x9, x11
    and x9, x9, x12
    and x9, x9, x13
    str x9, [x21, #720]
    neg x10, x9                 // signature mask
    eor x11, x9, #1             // invalid signature
    eor x12, x23, #1            // no candidate found
    and x12, x12, x24           // clear output if no candidate
    eor x12, x12, #1
    and x11, x11, x12           // preserve old output mask
    neg x11, x11
    mov x13, #0
.Lp256_sign_publish:
    add x16, x21, #608
    ldrb w14, [x16, x13]
    ldrb w15, [x22, x13]
    and w14, w14, w10
    and w15, w15, w11
    orr w14, w14, w15
    strb w14, [x22, x13]
    add x13, x13, #1
    cmp x13, #64
    b.lo .Lp256_sign_publish

    // Status selection is mask-based; private scalar/nonce validity never branches.
    mov x0, #K18_P256_ARITHMETIC
    ldr x9, [x21, #672]
    ldr x10, [x21, #680]
    and x9, x9, x10
    cmp x9, #0
    mov x11, #K18_P256_RANGE
    csel x0, x11, x0, eq
    ldr x9, [x21, #720]
    cmp x9, #0
    mov x11, #K18_P256_OK
    csel x0, x11, x0, ne
    P256_WIPE 832
    add sp, sp, #832
    ldp x29, x30, [sp], #16
    ldp x27, x28, [sp], #16
    ldp x25, x26, [sp], #16
    ldp x23, x24, [sp], #16
    ldp x21, x22, [sp], #16
    ldp x19, x20, [sp], #16
    ret

.Lp256_sign_to_mont_n:
    adrp x2, .Lp256_r2_n
    add x2, x2, :lo12:.Lp256_r2_n
    adrp x3, .Lp256_n
    add x3, x3, :lo12:.Lp256_n
    P256_LOAD_NPRIME x4
    b .Lp256_mul

.Lp256_sign_mul_n:
    adrp x3, .Lp256_n
    add x3, x3, :lo12:.Lp256_n
    P256_LOAD_NPRIME x4
    b .Lp256_mul

.Lp256_sign_add_n:
    adrp x3, .Lp256_n
    add x3, x3, :lo12:.Lp256_n
    b .Lp256_add

.Lp256_sign_inv_n:
    adrp x2, .Lp256_n
    add x2, x2, :lo12:.Lp256_n
    P256_LOAD_NPRIME x3
    adrp x4, .Lp256_exp_n
    add x4, x4, :lo12:.Lp256_exp_n
    adrp x5, .Lp256_one_.Lp256_n
    add x5, x5, :lo12:.Lp256_one_.Lp256_n
    b .Lp256_inv

.Lp256_sign_decode_n:
    adrp x2, .Lp256_raw_one
    add x2, x2, :lo12:.Lp256_raw_one
    adrp x3, .Lp256_n
    add x3, x3, :lo12:.Lp256_n
    P256_LOAD_NPRIME x4
    b .Lp256_mul

.global k18_p256_sign_hash
.type k18_p256_sign_hash, %function
k18_p256_sign_hash:
    cbz x0, .Lp256_sign_arg
    cbz x1, .Lp256_sign_arg
    cbz x2, .Lp256_sign_arg
    adds x9, x0, #32
    b.cs .Lp256_sign_arg
    adds x10, x1, #32
    b.cs .Lp256_sign_arg
    adds x11, x2, #64
    b.cs .Lp256_sign_arg
    cmp x2, x9
    b.hs 1f
    cmp x0, x11
    b.lo .Lp256_sign_arg
1:  cmp x2, x10
    b.hs 2f
    cmp x1, x11
    b.lo .Lp256_sign_arg
2:  stp x19, x20, [sp, #-16]!
    stp x21, x22, [sp, #-16]!
    stp x23, x24, [sp, #-16]!
    stp x25, x26, [sp, #-16]!
    stp x27, x30, [sp, #-16]!
    sub sp, sp, #320
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov x22, sp
    mov x23, #0
.Lp256_sign_rng_fill:
    mov x0, x22
    add x0, x0, x23
    mov x1, #64
    bl k18_random_bytes
    cbnz x0, .Lp256_sign_rng_fail
    add x23, x23, #64
    cmp x23, #256
    b.lo .Lp256_sign_rng_fill
    add x25, x22, #256           // selected nonce bytes
    mov x26, #0                  // found a valid candidate
    mov x23, #0                  // candidate index
.Lp256_sign_candidate_loop:
    add x27, x22, x23, lsl #5
    mov x0, x27
    bl .Lp256_scalar_valid_be
    eor x9, x26, #1
    and x9, x9, x0               // choose first valid candidate only
    neg x10, x9
    mvn x11, x10
    mov x12, #0
.Lp256_sign_candidate_select:
    ldrb w13, [x27, x12]
    ldrb w14, [x25, x12]
    and w13, w13, w10
    and w14, w14, w11
    orr w13, w13, w14
    strb w13, [x25, x12]
    add x12, x12, #1
    cmp x12, #32
    b.lo .Lp256_sign_candidate_select
    orr x26, x26, x0
    add x23, x23, #1
    cmp x23, #8
    b.lo .Lp256_sign_candidate_loop
    mov x0, x19
    mov x1, x20
    mov x2, x25
    mov x3, x21
    mov x4, x26
    mov x5, #1                  // zero output if all 8 candidates invalid
    bl .Lp256_sign_core
    b .Lp256_sign_rng_done
.Lp256_sign_rng_fail:
    mov x9, #0
.Lp256_sign_rng_wipe_output:
    strb wzr, [x21, x9]
    add x9, x9, #1
    cmp x9, #64
    b.lo .Lp256_sign_rng_wipe_output
    mov x0, #K18_P256_RNG
.Lp256_sign_rng_done:
    P256_WIPE 320
    add sp, sp, #320
    ldp x27, x30, [sp], #16
    ldp x25, x26, [sp], #16
    ldp x23, x24, [sp], #16
    ldp x21, x22, [sp], #16
    ldp x19, x20, [sp], #16
    ret
.Lp256_sign_arg:
    mov x0, #K18_P256_ARGUMENT
    ret
.size k18_p256_sign_hash, .-k18_p256_sign_hash

#ifdef K18_P256_TEST
.global k18_p256_sign_with_nonce
.type k18_p256_sign_with_nonce, %function
k18_p256_sign_with_nonce:
    cbz x0, .Lp256_sign_test_arg
    cbz x1, .Lp256_sign_test_arg
    cbz x2, .Lp256_sign_test_arg
    cbz x3, .Lp256_sign_test_arg
    adds x9, x0, #32
    b.cs .Lp256_sign_test_arg
    adds x10, x1, #32
    b.cs .Lp256_sign_test_arg
    adds x11, x2, #32
    b.cs .Lp256_sign_test_arg
    adds x12, x3, #64
    b.cs .Lp256_sign_test_arg
    cmp x3, x9
    b.hs 1f
    cmp x0, x12
    b.lo .Lp256_sign_test_arg
1:  cmp x3, x10
    b.hs 2f
    cmp x1, x12
    b.lo .Lp256_sign_test_arg
2:  cmp x3, x11
    b.hs 3f
    cmp x2, x12
    b.lo .Lp256_sign_test_arg
3:  mov x4, #1
    mov x5, #0
    b .Lp256_sign_core
.Lp256_sign_test_arg:
    mov x0, #K18_P256_ARGUMENT
    ret
.size k18_p256_sign_with_nonce, .-k18_p256_sign_with_nonce
#endif

#ifdef K18_P256_TEST
.section .text.p256,"ax"
.global k18_p256_test_mixed_add
.type k18_p256_test_mixed_add, %function
k18_p256_test_mixed_add:
    b k18_p256_point_add_mixed
.size k18_p256_test_mixed_add, .-k18_p256_test_mixed_add

.global k18_p256_test_point_export
.type k18_p256_test_point_export, %function
k18_p256_test_point_export:
    b .Lp256_export_point
.size k18_p256_test_point_export, .-k18_p256_test_point_export
#endif

.section .rodata.p256,"a"
.balign 8
.Lp256_p:
    .xword 0xffffffffffffffff, 0x00000000ffffffff
    .xword 0x0000000000000000, 0xffffffff00000001
.Lp256_n:
    .xword 0xf3b9cac2fc632551, 0xbce6faada7179e84
    .xword 0xffffffffffffffff, 0xffffffff00000000
.Lp256_exp_p:
    .xword 0xfffffffffffffffd, 0x00000000ffffffff
    .xword 0x0000000000000000, 0xffffffff00000001
.Lp256_exp_n:
    .xword 0xf3b9cac2fc63254f, 0xbce6faada7179e84
    .xword 0xffffffffffffffff, 0xffffffff00000000
.Lp256_one_.Lp256_p:
    .xword 0x0000000000000001, 0xffffffff00000000
    .xword 0xffffffffffffffff, 0x00000000fffffffe
.Lp256_one_.Lp256_n:
    .xword 0x0c46353d039cdaaf, 0x4319055258e8617b
    .xword 0x0000000000000000, 0x00000000ffffffff
.Lp256_raw_one:
    .xword 1, 0, 0, 0
.Lp256_r2_n:
    .xword 0x83244c95be79eea2, 0x4699799c49bd6fa6
    .xword 0x2845b2392b6bec59, 0x66e12d94f3d95620

#include "p256_table.inc"
