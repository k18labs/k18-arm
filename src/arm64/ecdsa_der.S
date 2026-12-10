// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
#include "ecdsa_der_abi.inc"

.section .text.ecdsa_der,"ax"
.balign 4
.global k18_ecdsa_der_encode
.type k18_ecdsa_der_encode, %function
k18_ecdsa_der_encode:
    // Preserve callee-saved registers and the caller's arguments.
    stp x29, x30, [sp, #-64]!
    mov x29, sp
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
    stp x23, x24, [sp, #48]
    mov x19, x0                  // raw
    mov x20, x1                  // output
    mov x21, x2                  // capacity
    mov x22, x3                  // length pointer

    cbz x19, .Lder_argument
    cbz x20, .Lder_argument
    cbz x22, .Lder_argument
    tst x22, #7
    b.ne .Lder_argument
    cmp x21, #K18_ECDSA_DER_MAX_BYTES
    b.hi .Lder_argument

    // Validate [raw,raw+64), [out,out+capacity), and [len,len+8) wrap.
    adds x23, x19, #K18_ECDSA_DER_RAW_BYTES
    b.cs .Lder_argument
    adds x24, x20, x21
    b.cs .Lder_argument
    // len is aligned, so the 8-byte addition cannot wrap if address is valid;
    // still check it explicitly for the API contract.
    adds x9, x22, #K18_ECDSA_DER_LENGTH_BYTES
    b.cs .Lder_argument

    // Reject any pairwise overlap using half-open intervals.
    cbz x21, .Lder_check_len_raw
    cmp x19, x24
    b.hs .Lder_check_len_raw
    cmp x20, x23
    b.lo .Lder_argument
.Lder_check_len_raw:
    cmp x19, x9
    b.hs .Lder_check_len_out
    cmp x22, x23
    b.lo .Lder_argument
.Lder_check_len_out:
    cbz x21, .Lder_capacity
    cmp x20, x9
    b.hs .Lder_scan
    cmp x22, x24
    b.lo .Lder_argument

.Lder_scan:
    // Find first nonzero byte in each fixed-width integer. An all-zero
    // integer is encoded as one zero octet.
    mov x10, x19
    mov x11, #32
.Lder_scan_r:
    ldrb w12, [x10]
    cbnz w12, .Lder_r_found
    add x10, x10, #1
    subs x11, x11, #1
    b.ne .Lder_scan_r
    sub x10, x10, #1
    mov x11, #1
.Lder_r_found:
    mov x13, x19
    add x13, x13, #32
    mov x14, x13
    mov x15, #32
.Lder_scan_s:
    ldrb w12, [x14]
    cbnz w12, .Lder_s_found
    add x14, x14, #1
    subs x15, x15, #1
    b.ne .Lder_scan_s
    sub x14, x14, #1
    mov x15, #1
.Lder_s_found:
    // lengths include an optional sign-protection zero
    ldrb w12, [x10]
    lsl x16, x11, #0
    cmp w12, #0x80
    cset x17, hs
    add x16, x16, x17         // r encoded length
    ldrb w12, [x14]
    cmp w12, #0x80
    cset x17, hs
    add x17, x15, x17         // s encoded length
    add x8, x16, x17
    add x8, x8, #6            // sequence and integer tags/lengths
    cmp x21, x8
    b.lo .Lder_capacity

    // Write the complete canonical DER value only after all validation.
    mov w9, #0x30
    strb w9, [x20]
    sub x9, x8, #2
    strb w9, [x20, #1]
    mov w9, #0x02
    strb w9, [x20, #2]
    // Recompute encoded component lengths from normalized inputs and top bits.
    ldrb w9, [x10]
    cmp w9, #0x80
    cset x23, hs
    add x23, x11, x23
    ldrb w9, [x14]
    cmp w9, #0x80
    cset x24, hs
    add x24, x15, x24
    strb w23, [x20, #3]
    mov x9, #4
    cmp x23, x11
    b.eq .Lder_no_r_sign
    mov w12, #0
    strb w12, [x20, x9]
    add x9, x9, #1
.Lder_no_r_sign:
    mov x12, #0
.Lder_copy_r:
    cmp x12, x11
    b.hs .Lder_r_done
    ldrb w13, [x10, x12]
    strb w13, [x20, x9]
    add x12, x12, #1
    add x9, x9, #1
    b .Lder_copy_r
.Lder_r_done:
    mov w12, #0x02
    strb w12, [x20, x9]
    add x9, x9, #1
    strb w24, [x20, x9]
    add x9, x9, #1
    cmp x24, x15
    b.eq .Lder_no_s_sign
    mov w12, #0
    strb w12, [x20, x9]
    add x9, x9, #1
.Lder_no_s_sign:
    mov x12, #0
.Lder_copy_s:
    cmp x12, x15
    b.hs .Lder_s_done
    ldrb w13, [x14, x12]
    strb w13, [x20, x9]
    add x12, x12, #1
    add x9, x9, #1
    b .Lder_copy_s
.Lder_s_done:
    str x8, [x22]
    mov x0, #K18_ECDSA_DER_OK
    b .Lder_return

.Lder_capacity:
    mov x0, #K18_ECDSA_DER_CAPACITY
    b .Lder_return
.Lder_argument:
    mov x0, #K18_ECDSA_DER_ARGUMENT
.Lder_return:
    ldp x23, x24, [sp, #48]
    ldp x21, x22, [sp, #32]
    ldp x19, x20, [sp, #16]
    ldp x29, x30, [sp], #64
    ret
.size k18_ecdsa_der_encode, .-k18_ecdsa_der_encode
