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
