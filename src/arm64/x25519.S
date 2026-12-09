// SPDX-License-Identifier: Apache-2.0
#include "x25519_abi.inc"

.equ X25519_FE_BYTES, 128
.equ X25519_FE_SCRATCH, 80

.section .text.x25519,"ax"
.balign 4

// x0=out, x1=a, x2=b. Inputs and output may alias.
.type k18_x25519_fe_add,%function
.global k18_x25519_fe_add
k18_x25519_fe_add:
    mov x9, xzr
    mov x15, xzr
.Lfe_add_loop:
    ldr x13, [x1, x9, lsl #3]
    ldr x14, [x2, x9, lsl #3]
    add x16, x13, x14
    add x16, x16, x15
    and x17, x16, #0xffff
    lsr x15, x16, #16
    str x17, [x0, x9, lsl #3]
    add x9, x9, #1
    cmp x9, #16
    b.lo .Lfe_add_loop
    b k18_x25519_fe_reduce
.size k18_x25519_fe_add, .-k18_x25519_fe_add

// x0=out, x1=a, x2=b. Conditional addition of p repairs underflow.
.type k18_x25519_fe_sub,%function
.global k18_x25519_fe_sub
k18_x25519_fe_sub:
    adr x11, .Lx25519_p_limbs
    mov x9, xzr
    mov x15, xzr
.Lfe_sub_loop:
    ldr x13, [x1, x9, lsl #3]
    ldr x14, [x2, x9, lsl #3]
    subs x16, x13, x14
    cset x17, lo
    subs x16, x16, x15
    cset x15, lo
    orr x15, x15, x17
    and x16, x16, #0xffff
    str x16, [x0, x9, lsl #3]
    add x9, x9, #1
    cmp x9, #16
    b.lo .Lfe_sub_loop
    cmp x15, #0
    csetm x14, ne
    mov x9, xzr
    mov x15, xzr
.Lfe_sub_repair:
    ldrh w16, [x11, x9, lsl #1]
    and x16, x16, x14
    ldr x17, [x0, x9, lsl #3]
    add x17, x17, x16
    add x17, x17, x15
    and x16, x17, #0xffff
    lsr x15, x17, #16
    str x16, [x0, x9, lsl #3]
    add x9, x9, #1
    cmp x9, #16
    b.lo .Lfe_sub_repair
    mov x0, xzr
    ret
.size k18_x25519_fe_sub, .-k18_x25519_fe_sub

// Canonicalize one 16-limb value in place by subtracting p when possible.
// The temporary difference is wiped before return.
.type k18_x25519_fe_reduce,%function
k18_x25519_fe_reduce:
    stp x29, x30, [sp, #-224]!
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
    stp x23, x24, [sp, #48]
    mov x19, x0
    adr x23, .Lx25519_p_limbs
    add x20, sp, #80
    mov x24, #2
.Lfe_reduce_round:
    mov x21, xzr
    mov x22, xzr
.Lfe_reduce_sub:
    ldr x13, [x19, x21, lsl #3]
    ldrh w14, [x23, x21, lsl #1]
    subs x15, x13, x14
    cset x16, lo
    subs x15, x15, x22
    cset x22, lo
    orr x22, x22, x16
    and x15, x15, #0xffff
    str x15, [x20, x21, lsl #3]
    add x21, x21, #1
    cmp x21, #16
    b.lo .Lfe_reduce_sub
    mov x21, xzr
.Lfe_reduce_select:
    ldr x13, [x20, x21, lsl #3]
    ldr x14, [x19, x21, lsl #3]
    cmp x22, #0
    csel x15, x14, x13, ne
    str x15, [x19, x21, lsl #3]
    add x21, x21, #1
    cmp x21, #16
    b.lo .Lfe_reduce_select
    subs x24, x24, #1
    b.ne .Lfe_reduce_round

    // Restore callee-saved registers, then erase the scratch difference.
    ldp x29, x30, [sp]
    ldp x19, x20, [sp, #16]
    ldp x21, x22, [sp, #32]
    ldp x23, x24, [sp, #48]
    mov x9, sp
    add x10, sp, #224
.Lfe_reduce_wipe:
    stp xzr, xzr, [x9], #16
    cmp x9, x10
    b.lo .Lfe_reduce_wipe
    add sp, sp, #224
    mov x0, xzr
    ret
.size k18_x25519_fe_reduce, .-k18_x25519_fe_reduce

// x0=out, x1=a, x2=b. Radix-2^16 convolution; 64-bit coefficients stay <2^43.
.type k18_x25519_fe_mul,%function
.global k18_x25519_fe_mul
k18_x25519_fe_mul:
    stp x29, x30, [sp, #-352]!
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
    stp x23, x24, [sp, #48]
    stp x25, x26, [sp, #64]
    stp x27, x28, [sp, #80]
    mov x19, x0
    mov x20, x1
    mov x21, x2
    add x9, sp, #96
    mov x22, xzr
.Lfe_mul_zero:
    str xzr, [x9, x22, lsl #3]
    add x22, x22, #1
    cmp x22, #31
    b.lo .Lfe_mul_zero
    mov x22, xzr
.Lfe_mul_outer:
    ldr x23, [x20, x22, lsl #3]
    mov x24, xzr
.Lfe_mul_inner:
    ldr x25, [x21, x24, lsl #3]
    mul x26, x23, x25
    add x27, x22, x24
    ldr x28, [x9, x27, lsl #3]
    add x28, x28, x26
    str x28, [x9, x27, lsl #3]
    add x24, x24, #1
    cmp x24, #16
    b.lo .Lfe_mul_inner
    add x22, x22, #1
    cmp x22, #16
    b.lo .Lfe_mul_outer

    // Fold every high coefficient with B^16 == 38 (mod 2^255-19).
    mov x22, #31
.Lfe_mul_fold:
    subs x22, x22, #1
    cmp x22, #16
    b.lo .Lfe_mul_fold_done
    ldr x10, [x9, x22, lsl #3]
    mov x11, #38
    mul x12, x10, x11
    sub x13, x22, #16
    ldr x14, [x9, x13, lsl #3]
    add x14, x14, x12
    str x14, [x9, x13, lsl #3]
    b .Lfe_mul_fold
.Lfe_mul_fold_done:
    mov x22, xzr
    mov x23, xzr
.Lfe_mul_normalize_coeff:
    ldr x10, [x9, x22, lsl #3]
    add x10, x10, x23
    and x11, x10, #0xffff
    lsr x23, x10, #16
    str x11, [x19, x22, lsl #3]
    add x22, x22, #1
    cmp x22, #16
    b.lo .Lfe_mul_normalize_coeff

    // Three fixed carry folds are sufficient for the bounded convolution.
    .rept 3
        mov x22, #38
        madd x10, x23, x22, xzr
        ldr x11, [x19]
        add x10, x10, x11
        and x11, x10, #0xffff
        lsr x23, x10, #16
        str x11, [x19]
        mov x22, #1
    1:
        ldr x10, [x19, x22, lsl #3]
        add x10, x10, x23
        and x11, x10, #0xffff
        lsr x23, x10, #16
        str x11, [x19, x22, lsl #3]
        add x22, x22, #1
        cmp x22, #16
        b.lo 1b
    .endr
    mov x0, x19
    bl k18_x25519_fe_reduce

    // Wipe convolution scratch while preserving the restored registers.
    ldp x29, x30, [sp]
    ldp x19, x20, [sp, #16]
    ldp x21, x22, [sp, #32]
    ldp x23, x24, [sp, #48]
    ldp x25, x26, [sp, #64]
    ldp x27, x28, [sp, #80]
    mov x9, sp
    add x10, sp, #352
.Lfe_mul_wipe:
    stp xzr, xzr, [x9], #16
    cmp x9, x10
    b.lo .Lfe_mul_wipe
    add sp, sp, #352
    mov x0, xzr
    ret
.size k18_x25519_fe_mul, .-k18_x25519_fe_mul

.type k18_x25519_fe_sqr,%function
.global k18_x25519_fe_sqr
k18_x25519_fe_sqr:
    mov x2, x1
    b k18_x25519_fe_mul
.size k18_x25519_fe_sqr, .-k18_x25519_fe_sqr

// x0=out, x1=input. Fixed public exponent p-2 = 2^255-21.
.type k18_x25519_fe_inv,%function
.global k18_x25519_fe_inv
k18_x25519_fe_inv:
    stp x29, x30, [sp, #-208]!
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
    stp x23, x24, [sp, #48]
    mov x19, x0
    mov x20, x1
    add x22, sp, #64
    mov x9, #1
    str x9, [x22]
    str xzr, [x22, #8]
    str xzr, [x22, #16]
    str xzr, [x22, #24]
    str xzr, [x22, #32]
    str xzr, [x22, #40]
    str xzr, [x22, #48]
    str xzr, [x22, #56]
    str xzr, [x22, #64]
    str xzr, [x22, #72]
    str xzr, [x22, #80]
    str xzr, [x22, #88]
    str xzr, [x22, #96]
    str xzr, [x22, #104]
    str xzr, [x22, #112]
    str xzr, [x22, #120]

    // Bits 254..8 of p-2 are all one.
    mov x21, #247
.Lfe_inv_high:
    mov x0, x22
    mov x1, x22
    bl k18_x25519_fe_sqr
    mov x0, x22
    mov x1, x22
    mov x2, x20
    bl k18_x25519_fe_mul
    subs x21, x21, #1
    b.ne .Lfe_inv_high

    // Low byte of p-2 is 0xeb (bits 7,6,5,3,1,0 set).
    .macro INV_SQUARE
        mov x0, x22
        mov x1, x22
        bl k18_x25519_fe_sqr
    .endm
    .macro INV_MULTIPLY
        mov x0, x22
        mov x1, x22
        mov x2, x20
        bl k18_x25519_fe_mul
    .endm
    mov x24, #7
.Lfe_inv_low:
    INV_SQUARE
    mov x9, #0xeb
    lsr x10, x9, x24
    tbz x10, #0, .Lfe_inv_skip_mul
    INV_MULTIPLY
.Lfe_inv_skip_mul:
    subs x24, x24, #1
    b.pl .Lfe_inv_low

    mov x9, xzr
.Lfe_inv_copy:
    ldr x10, [x22, x9, lsl #3]
    str x10, [x19, x9, lsl #3]
    add x9, x9, #1
    cmp x9, #16
    b.lo .Lfe_inv_copy
    ldp x29, x30, [sp]
    ldp x19, x20, [sp, #16]
    ldp x21, x22, [sp, #32]
    ldp x23, x24, [sp, #48]
    mov x9, sp
    add x10, sp, #208
.Lfe_inv_wipe:
    stp xzr, xzr, [x9], #16
    cmp x9, x10
    b.lo .Lfe_inv_wipe
    add sp, sp, #208
    mov x0, xzr
    ret
.size k18_x25519_fe_inv, .-k18_x25519_fe_inv

// x0=a, x1=b, x2=swap bit. All loop counts are public and fixed.
.type k18_x25519_cswap,%function
.global k18_x25519_cswap
k18_x25519_cswap:
    and x2, x2, #1
    neg x2, x2
    mov x9, xzr
.Lcswap_loop:
    ldr x10, [x0, x9, lsl #3]
    ldr x11, [x1, x9, lsl #3]
    eor x12, x10, x11
    and x12, x12, x2
    eor x10, x10, x12
    eor x11, x11, x12
    str x10, [x0, x9, lsl #3]
    str x11, [x1, x9, lsl #3]
    add x9, x9, #1
    cmp x9, #16
    b.lo .Lcswap_loop
    ret
.size k18_x25519_cswap, .-k18_x25519_cswap

.section .rodata.x25519,"a"
.balign 8
.Lx25519_p_limbs:
    .hword 65517
    .rept 14
    .hword 65535
    .endr
    .hword 32767

.section .text.x25519,"ax"
.balign 4

.macro XADR reg, off
    add \reg, sp, #\off
.endm
.macro XADD dst, a, b
    XADR x0, \dst
    XADR x1, \a
    XADR x2, \b
    bl k18_x25519_fe_add
.endm
.macro XSUB dst, a, b
    XADR x0, \dst
    XADR x1, \a
    XADR x2, \b
    bl k18_x25519_fe_sub
.endm
.macro XMUL dst, a, b
    XADR x0, \dst
    XADR x1, \a
    XADR x2, \b
    bl k18_x25519_fe_mul
.endm
.macro XSQR dst, a
    XADR x0, \dst
    XADR x1, \a
    bl k18_x25519_fe_sqr
.endm

// x0=out32, x1=scalar32, x2=u32. Stack-only RFC 7748 ladder.
.global k18_x25519
.type k18_x25519,%function
k18_x25519:
    cbz x0, .Lxarg
    cbz x1, .Lxarg
    cbz x2, .Lxarg
    // Check 32-byte address arithmetic for wraparound.
    adds x3, x0, #32
    b.cs .Lxarg
    adds x4, x1, #32
    b.cs .Lxarg
    adds x5, x2, #32
    b.cs .Lxarg
    // Output must not overlap either input.
    cmp x0, x4
    cset x6, lo
    cmp x1, x3
    cset x7, lo
    and x6, x6, x7
    cbnz x6, .Lxarg
    cmp x0, x5
    cset x6, lo
    cmp x2, x3
    cset x7, lo
    and x6, x6, x7
    cbnz x6, .Lxarg

    // Reject buffers overlapping the deepest nested helper stack before the
    // prologue writes saved registers. Worst case is 3440 bytes, including
    // X25519, inversion, multiplication, and reduction frames. Reject if the
    // downward reservation itself would wrap.
    subs x6, sp, #3440
    b.cc .Lxarg
    mov x7, sp
    cmp x0, x7
    cset x8, lo
    cmp x6, x3
    cset x9, lo
    and x8, x8, x9
    cbnz x8, .Lxarg
    cmp x1, x7
    cset x8, lo
    cmp x6, x4
    cset x9, lo
    and x8, x8, x9
    cbnz x8, .Lxarg
    cmp x2, x7
    cset x8, lo
    cmp x6, x5
    cset x9, lo
    and x8, x8, x9
    cbnz x8, .Lxarg

    stp x29, x30, [sp, #-96]!
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
    stp x23, x24, [sp, #48]
    stp x25, x26, [sp, #64]
    stp x27, x28, [sp, #80]
    sub sp, sp, #2560
    mov x19, x0
    mov x20, x1
    mov x21, x2

    // Scalar copy and RFC 7748 clamp; input is read bytewise, alignment-free.
    mov x9, xzr
.Lxcopy_scalar:
    ldrb w10, [x20, x9]
    strb w10, [sp, x9]
    add x9, x9, #1
    cmp x9, #32
    b.lo .Lxcopy_scalar
    ldrb w10, [sp]
    and w10, w10, #248
    strb w10, [sp]
    ldrb w10, [sp, #31]
    and w10, w10, #127
    orr w10, w10, #64
    strb w10, [sp, #31]

    // Decode masked little-endian u-coordinate into 16 radix-2^16 limbs.
    add x9, sp, #32
    mov x10, xzr
.Lxdecode:
    lsl x13, x10, #1
    ldrb w11, [x21, x13]
    add x14, x13, #1
    ldrb w12, [x21, x14]
    lsl w12, w12, #8
    orr w11, w11, w12
    str x11, [x9, x10, lsl #3]
    add x10, x10, #1
    cmp x10, #16
    b.lo .Lxdecode
    // Mask the high bit by clearing bit 15 of limb 15.
    ldr x11, [x9, #120]
    and x11, x11, #0x7fff
    str x11, [x9, #120]

    // x2=1, z2=0, x3=u, z3=1.
    add x9, sp, #160
    mov x10, #1
    str x10, [x9]
    add x9, sp, #288
    str xzr, [x9]
    add x9, sp, #416
    add x10, sp, #32
    mov x11, xzr
.Lxinit_x3:
    ldr x12, [x10, x11, lsl #3]
    str x12, [x9, x11, lsl #3]
    add x11, x11, #1
    cmp x11, #16
    b.lo .Lxinit_x3
    add x9, sp, #544
    mov x10, #1
    str x10, [x9]
    // All other field limbs start at zero; explicitly clear them.
    mov x11, #1
.Lxzero_init:
    add x12, sp, #160
    str xzr, [x12, x11, lsl #3]
    add x12, sp, #288
    str xzr, [x12, x11, lsl #3]
    add x12, sp, #544
    str xzr, [x12, x11, lsl #3]
    add x11, x11, #1
    cmp x11, #16
    b.lo .Lxzero_init

    mov x22, #254
    mov x23, xzr
.Lxladder:
    // bit = (scalar[t>>3] >> (t&7)) & 1; swap ^= bit
    lsr x9, x22, #3
    ldrb w10, [sp, x9]
    and x11, x22, #7
    lsr w10, w10, w11
    and x24, x10, #1
    eor x23, x23, x24
    add x0, sp, #160
    add x1, sp, #416
    mov x2, x23
    bl k18_x25519_cswap
    add x0, sp, #288
    add x1, sp, #544
    mov x2, x23
    bl k18_x25519_cswap
    mov x23, x24

    // RFC 7748 Montgomery ladder step.
    XADD 672,160,288
    XSQR 800,672
    XSUB 928,160,288
    XSQR 1056,928
    XSUB 1184,800,1056
    XADD 1312,416,544
    XSUB 1440,416,544
    XMUL 1568,1440,672
    XMUL 1696,1312,928
    XADD 1824,1568,1696
    XSQR 416,1824
    XSUB 1824,1568,1696
    XSQR 1952,1824
    XMUL 544,32,1952
    XMUL 160,800,1056
    // z2 = E * (AA + 121665*E)
    add x9, sp, #1952
    mov x10, #56129
    str x10, [x9]
    mov x10, #1
    str x10, [x9, #8]
    mov x11, #2
.Lxa24_zero:
    str xzr, [x9, x11, lsl #3]
    add x11, x11, #1
    cmp x11, #16
    b.lo .Lxa24_zero
    XMUL 1824,1184,1952
    XADD 1952,800,1824
    XMUL 288,1184,1952

    subs x22, x22, #1
    b.pl .Lxladder

    // Final conditional swap and affine conversion.
    add x0, sp, #160
    add x1, sp, #416
    mov x2, x23
    bl k18_x25519_cswap
    add x0, sp, #288
    add x1, sp, #544
    mov x2, x23
    bl k18_x25519_cswap
    XADR x0, 2080
    XADR x1, 288
    bl k18_x25519_fe_inv
    XMUL 2208,160,2080
    // Encode canonical limbs into 32 staging bytes.
    add x9, sp, #2208
    add x10, sp, #2368
    mov x11, xzr
.Lxencode:
    // byte index i selects limb i>>1 and its low/high byte.
    lsr x13, x11, #1
    ldr x12, [x9, x13, lsl #3]
    and x13, x11, #1
    lsl x13, x13, #3
    lsr x12, x12, x13
    strb w12, [x10, x11]
    add x11, x11, #1
    cmp x11, #32
    b.lo .Lxencode
    // Reject all-zero output without exposing partial output.
    mov x11, xzr
    mov x12, xzr
.Lxzero_check:
    ldrb w13, [x10, x11]
    orr w12, w12, w13
    add x11, x11, #1
    cmp x11, #32
    b.lo .Lxzero_check
    cmp x12, #0
    mov x11, xzr
.Lxcommit:
    ldrb w13, [x10, x11]
    ldrb w15, [x19, x11]
    cmp x12, #0
    csel w13, w13, w15, ne
    strb w13, [x19, x11]
    add x11, x11, #1
    cmp x11, #32
    b.lo .Lxcommit
    cmp x12, #0
    mov x0, #K18_X25519_OK
    mov x1, #K18_X25519_LOW_ORDER
    csel x0, x0, x1, ne
    b .Lxwipe_return

.Lxwipe_return:
    mov x9, sp
    add x10, sp, #2560
.Lxwipe:
    stp xzr, xzr, [x9], #16
    cmp x9, x10
    b.lo .Lxwipe
    add sp, sp, #2560
    ldp x19, x20, [sp, #16]
    ldp x21, x22, [sp, #32]
    ldp x23, x24, [sp, #48]
    ldp x25, x26, [sp, #64]
    ldp x27, x28, [sp, #80]
    ldp x29, x30, [sp]
    mov x9, sp
    add x10, sp, #96
.Lxwipe_saved:
    stp xzr, xzr, [x9], #16
    cmp x9, x10
    b.lo .Lxwipe_saved
    add sp, sp, #96
    ret
.Lxarg:
    mov x0, #K18_X25519_ARGUMENT
    ret
.size k18_x25519, .-k18_x25519

