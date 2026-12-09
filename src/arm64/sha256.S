// SPDX-License-Identifier: Apache-2.0
    .equ SHA_STATE, 64
    .equ SHA_PAD_BLOCK, 96
    .equ SHA_SCHEDULE, 160
    .equ SHA_FRAME, 416

    .text
    .p2align 2
    .globl arm_sha256_digest
// x0 = 32-byte output, x1 = input, x2 = byte count. Buffers may be unaligned.
// The caller owns the buffers. Null input is allowed for an empty message.
arm_sha256_digest:
    cbz     x0, .Linvalid
    adds    xzr, x0, #31
    b.cs    .Linvalid
    lsr     x9, x2, #61
    cbnz    x9, .Linvalid
    cbz     x2, .Lstart
    cbz     x1, .Linvalid
    adds    xzr, x1, x2
    b.cs    .Linvalid

.Lstart:
    stp     x29, x30, [sp, #-SHA_FRAME]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    lsl     x22, x2, #3
    add     x23, sp, #SHA_PAD_BLOCK
    add     x24, sp, #SHA_STATE

    adrp    x9, .Linitial_state
    add     x9, x9, :lo12:.Linitial_state
    ldp     x10, x11, [x9]
    ldp     x12, x13, [x9, #16]
    stp     x10, x11, [x24]
    stp     x12, x13, [x24, #16]

.Lfull_blocks:
    cmp     x21, #64
    b.lo    .Ltail
    mov     x0, x20
    bl      .Lcompress
    add     x20, x20, #64
    sub     x21, x21, #64
    b       .Lfull_blocks

.Ltail:
    stp     xzr, xzr, [x23]
    stp     xzr, xzr, [x23, #16]
    stp     xzr, xzr, [x23, #32]
    stp     xzr, xzr, [x23, #48]
    mov     x9, #0
.Lcopy_tail:
    cmp     x9, x21
    b.eq    .Ladd_pad_bit
    ldrb    w10, [x20, x9]
    strb    w10, [x23, x9]
    add     x9, x9, #1
    b       .Lcopy_tail
.Ladd_pad_bit:
    mov     w10, #0x80
    strb    w10, [x23, x21]
    cmp     x21, #56
    b.lo    .Ladd_bit_length

    // The tail and pad bit left fewer than eight bytes for the length.
    mov     x0, x23
    bl      .Lcompress
    stp     xzr, xzr, [x23]
    stp     xzr, xzr, [x23, #16]
    stp     xzr, xzr, [x23, #32]
    stp     xzr, xzr, [x23, #48]
.Ladd_bit_length:
    rev     x9, x22
    str     x9, [x23, #56]
    mov     x0, x23
    bl      .Lcompress

    // Serialize the eight state words as a big-endian digest.
    mov     x9, x24
    mov     w10, #8
.Lwrite_word:
    ldr     w11, [x9], #4
    lsr     w12, w11, #24
    strb    w12, [x19]
    lsr     w12, w11, #16
    strb    w12, [x19, #1]
    lsr     w12, w11, #8
    strb    w12, [x19, #2]
    strb    w11, [x19, #3]
    add     x19, x19, #4
    subs    w10, w10, #1
    b.ne    .Lwrite_word

    mov     x0, xzr
    // Restore caller state before wiping the complete frame. Besides the
    // compressor schedule and padded blocks, the saved spill slots may hold
    // caller values derived from secret inputs.
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    mov     x9, sp
    mov     x10, #(SHA_FRAME / 8)
.Lwipe_frame:
    str     xzr, [x9], #8
    subs    x10, x10, #1
    b.ne    .Lwipe_frame
    add     sp, sp, #SHA_FRAME
    ret

.Linvalid:
    mov     x0, #1
    ret

// Compress the 64-byte block at x0 into the state at x24.
// This local leaf uses the parent frame and clobbers only caller-saved registers.
.Lcompress:
    add     x9, sp, #SHA_SCHEDULE
    mov     w10, #16
.Lread_word:
    ldrb    w11, [x0]
    ldrb    w12, [x0, #1]
    ldrb    w13, [x0, #2]
    ldrb    w14, [x0, #3]
    lsl     w11, w11, #24
    orr     w11, w11, w12, lsl #16
    orr     w11, w11, w13, lsl #8
    orr     w11, w11, w14
    str     w11, [x9], #4
    add     x0, x0, #4
    subs    w10, w10, #1
    b.ne    .Lread_word

    mov     w16, #48
.Lexpand_schedule:
    // W[t] = sigma1(W[t-2]) + W[t-7] + sigma0(W[t-15]) + W[t-16].
    ldur    w10, [x9, #-60]
    ror     w11, w10, #7
    eor     w11, w11, w10, ror #18
    eor     w11, w11, w10, lsr #3
    ldur    w12, [x9, #-8]
    ror     w13, w12, #17
    eor     w13, w13, w12, ror #19
    eor     w13, w13, w12, lsr #10
    ldur    w14, [x9, #-64]
    ldur    w15, [x9, #-28]
    add     w11, w11, w13
    add     w14, w14, w15
    add     w11, w11, w14
    str     w11, [x9], #4
    subs    w16, w16, #1
    b.ne    .Lexpand_schedule

    ldp     w0, w1, [x24]
    ldp     w2, w3, [x24, #8]
    ldp     w4, w5, [x24, #16]
    ldp     w6, w7, [x24, #24]
    adrp    x8, .Lround_constants
    add     x8, x8, :lo12:.Lround_constants
    add     x9, sp, #SHA_SCHEDULE
    mov     w16, #64
.Lround:
    // Working state a..h occupies w0..w7. Compute T1 in w10.
    ror     w10, w4, #6
    eor     w10, w10, w4, ror #11
    eor     w10, w10, w4, ror #25
    and     w11, w4, w5
    bic     w12, w6, w4
    eor     w11, w11, w12              // Ch(e, f, g)
    add     w10, w10, w11
    add     w10, w10, w7
    ldr     w11, [x8], #4
    ldr     w12, [x9], #4
    add     w10, w10, w11
    add     w10, w10, w12

    // T2 in w13.
    ror     w13, w0, #2
    eor     w13, w13, w0, ror #13
    eor     w13, w13, w0, ror #22
    and     w14, w0, w1
    eor     w15, w0, w1
    and     w15, w15, w2
    orr     w14, w14, w15              // Maj(a, b, c)
    add     w13, w13, w14

    mov     w7, w6
    mov     w6, w5
    mov     w5, w4
    add     w4, w3, w10
    mov     w3, w2
    mov     w2, w1
    mov     w1, w0
    add     w0, w10, w13
    subs    w16, w16, #1
    b.ne    .Lround

    ldp     w8, w9, [x24]
    ldp     w10, w11, [x24, #8]
    ldp     w12, w13, [x24, #16]
    ldp     w14, w15, [x24, #24]
    add     w0, w0, w8
    add     w1, w1, w9
    add     w2, w2, w10
    add     w3, w3, w11
    add     w4, w4, w12
    add     w5, w5, w13
    add     w6, w6, w14
    add     w7, w7, w15
    stp     w0, w1, [x24]
    stp     w2, w3, [x24, #8]
    stp     w4, w5, [x24, #16]
    stp     w6, w7, [x24, #24]
    ret

#ifdef _WIN32
    .section .rdata,"dr"
#else
    .section .rodata,"a"
#endif
    .p2align 3
    // Initial state and round constants from FIPS 180-4, sections 5.3.3 and 4.2.2.
.Linitial_state:
    .word 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a
    .word 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
.Lround_constants:
    .word 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5
    .word 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5
    .word 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3
    .word 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174
    .word 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc
    .word 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da
    .word 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7
    .word 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967
    .word 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13
    .word 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85
    .word 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3
    .word 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070
    .word 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5
    .word 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3
    .word 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208
    .word 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
