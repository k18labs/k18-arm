// SPDX-License-Identifier: Apache-2.0
#include "aes_gcm_abi.inc"

.equ AESGCM_FRAME,    512
.equ AESGCM_RK,       112
.equ AESGCM_H,        352
.equ AESGCM_J0,       368
.equ AESGCM_Y,        384
.equ AESGCM_BLOCK,    400
.equ AESGCM_MASK,     416
.equ AESGCM_WORK,     432
.equ AESGCM_CTR_LEN,  448

.section .text.aes_gcm,"ax"
.balign 4

// Constant-time GF(2^8) multiply. The loop count and memory accesses do not
// depend on either operand.
.type .Laes_gf_mul,%function
.Laes_gf_mul:
    and     w9, w0, #0xff
    and     w10, w1, #0xff
    mov     w11, wzr
    mov     w14, #8
.Laes_gfm_loop:
    and     w12, w10, #1
    neg     w12, w12
    and     w12, w12, w9
    eor     w11, w11, w12
    lsr     w10, w10, #1
    lsr     w12, w9, #7
    neg     w12, w12
    mov     w13, #0x1b
    and     w12, w12, w13
    lsl     w9, w9, #1
    and     w9, w9, #0xff
    eor     w9, w9, w12
    subs    w14, w14, #1
    b.ne    .Laes_gfm_loop
    and     w0, w11, #0xff
    ret

// AES S-box by fixed-chain exponentiation a^254 in GF(2^8), followed by the
// affine transform. No secret-indexed table or data-dependent branch.
.type .Laes_sbox,%function
.Laes_sbox:
    stp     x19, x20, [sp, #-80]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x30, [sp, #48]
    and     w19, w0, #0xff
    mov     w0, w19
    mov     w1, w19
    bl      .Laes_gf_mul
    strb    w0, [sp, #64]             // a^2
    mov     w20, w0
    mov     w0, w20
    mov     w1, w19
    bl      .Laes_gf_mul
    strb    w0, [sp, #65]             // a^3
    mov     w20, w0
    mov     w0, w20
    mov     w1, w20
    bl      .Laes_gf_mul
    mov     w20, w0                   // a^6
    mov     w0, w20
    mov     w1, w20
    bl      .Laes_gf_mul
    strb    w0, [sp, #66]             // a^12
    mov     w21, w0
    ldrb    w0, [sp, #65]
    mov     w1, w21
    bl      .Laes_gf_mul
    strb    w0, [sp, #67]             // a^15
    mov     w20, w0
    mov     w0, w20
    mov     w1, w20
    bl      .Laes_gf_mul
    mov     w20, w0                   // a^30
    mov     w0, w20
    mov     w1, w20
    bl      .Laes_gf_mul
    mov     w20, w0                   // a^60
    mov     w0, w20
    mov     w1, w20
    bl      .Laes_gf_mul
    mov     w20, w0                   // a^120
    mov     w0, w20
    mov     w1, w20
    bl      .Laes_gf_mul
    mov     w20, w0                   // a^240
    ldrb    w1, [sp, #66]
    mov     w0, w20
    bl      .Laes_gf_mul
    mov     w20, w0                   // a^252
    ldrb    w1, [sp, #64]
    mov     w0, w20
    bl      .Laes_gf_mul              // a^254

    and     w9, w0, #0xff
    // Byte rotations are explicit; 32-bit ROR would rotate across the word.
    lsl     w10, w0, #1
    lsr     w11, w0, #7
    orr     w10, w10, w11
    and     w10, w10, #0xff
    eor     w9, w9, w10
    lsl     w10, w0, #2
    lsr     w11, w0, #6
    orr     w10, w10, w11
    and     w10, w10, #0xff
    eor     w9, w9, w10
    lsl     w10, w0, #3
    lsr     w11, w0, #5
    orr     w10, w10, w11
    and     w10, w10, #0xff
    eor     w9, w9, w10
    lsl     w10, w0, #4
    lsr     w11, w0, #4
    orr     w10, w10, w11
    and     w10, w10, #0xff
    eor     w9, w9, w10
    mov     w10, #0x63
    eor     w0, w9, w10
    and     w0, w0, #0xff
    ldp     x25, x30, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp]
    mov     x9, #0
.Laes_sbox_frame_wipe:
    strb    wzr, [sp, x9]
    add     x9, x9, #1
    cmp     x9, #80
    b.lo    .Laes_sbox_frame_wipe
    add     sp, sp, #80
    ret

// Expand a 16- or 32-byte key into 176 or 240 round-key bytes.
// x0=key, x1=key length, x2=round-key destination -> x0=round count.
.type .Laes_expand_key,%function
.Laes_expand_key:
    stp     x29, x30, [sp, #-96]!
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    cmp     x20, #16
    b.eq     .Laes_expand_128
    mov     w22, #8                    // Nk
    mov     w23, #60                   // total words
    mov     w26, #14                   // Nr
    b       .Laes_expand_copy
.Laes_expand_128:
    mov     w22, #4
    mov     w23, #44
    mov     w26, #10
.Laes_expand_copy:
    mov     x24, #0
.Laes_expand_copy_loop:
    cmp     x24, x20
    b.hs    .Laes_expand_copy_done
    ldrb    w9, [x19, x24]
    strb    w9, [x21, x24]
    add     x24, x24, #1
    b       .Laes_expand_copy_loop
.Laes_expand_copy_done:
    add     x15, sp, #80
    mov     w24, w22                  // i = Nk
    mov     w25, #1                   // Rcon
.Laes_expand_word:
    cmp     w24, w23
    b.hs    .Laes_expand_done
    // Temp starts as previous word. Schedule indices are public.
    sub     w9, w24, #1
    lsl     w9, w9, #2
    add     x10, x21, x9
    mov     x11, #0
.Laes_expand_temp_copy:
    ldrb    w12, [x10, x11]
    strb    w12, [x15, x11]
    add     x11, x11, #1
    cmp     x11, #4
    b.lo    .Laes_expand_temp_copy
    udiv    w9, w24, w22
    msub    w10, w9, w22, w24         // i % Nk
    cbnz    w10, .Laes_expand_maybe_subword
    // RotWord and SubWord.
    ldrb    w9, [sp, #80]             // preserve old first byte
    ldrb    w10, [sp, #81]
    strb    w10, [sp, #80]
    ldrb    w10, [sp, #82]
    strb    w10, [sp, #81]
    ldrb    w10, [sp, #83]
    strb    w10, [sp, #82]
    strb    w9, [sp, #83]
    mov     x11, #0
.Laes_expand_sbox_rot:
    add     x15, sp, #80
    ldrb    w0, [x15, x11]
    str     x11, [sp, #88]
    bl      .Laes_sbox
    ldr     x11, [sp, #88]
    add     x15, sp, #80
    strb    w0, [x15, x11]
    add     x11, x11, #1
    cmp     x11, #4
    b.lo    .Laes_expand_sbox_rot
    ldrb    w9, [sp, #80]
    eor     w9, w9, w25
    strb    w9, [sp, #80]
    // Rcon = xtime(Rcon).
    lsr     w9, w25, #7
    neg     w9, w9
    mov     w10, #0x1b
    and     w9, w9, w10
    lsl     w25, w25, #1
    and     w25, w25, #0xff
    eor     w25, w25, w9
    b       .Laes_expand_xor_word
.Laes_expand_maybe_subword:
    cmp     w22, #8
    b.ne    .Laes_expand_xor_word
    cmp     w10, #4
    b.ne    .Laes_expand_xor_word
    mov     x11, #0
.Laes_expand_sbox_word:
    add     x15, sp, #80
    ldrb    w0, [x15, x11]
    str     x11, [sp, #88]
    bl      .Laes_sbox
    ldr     x11, [sp, #88]
    add     x15, sp, #80
    strb    w0, [x15, x11]
    add     x11, x11, #1
    cmp     x11, #4
    b.lo    .Laes_expand_sbox_word
.Laes_expand_xor_word:
    sub     w9, w24, w22
    lsl     w9, w9, #2
    add     x10, x21, x9
    lsl     w9, w24, #2
    add     x12, x21, x9
    mov     x11, #0
.Laes_expand_xor_loop:
    ldrb    w13, [x10, x11]
    add     x15, sp, #80
    ldrb    w14, [x15, x11]
    eor     w13, w13, w14
    strb    w13, [x12, x11]
    add     x11, x11, #1
    cmp     x11, #4
    b.lo    .Laes_expand_xor_loop
    add     w24, w24, #1
    b       .Laes_expand_word
.Laes_expand_done:
    mov     x9, #80
.Laes_expand_wipe:
    strb    wzr, [sp, x9]
    add     x9, x9, #1
    cmp     x9, #96
    b.lo    .Laes_expand_wipe
    mov     w0, w26
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    mov     x9, #0
.Laes_expand_frame_wipe:
    strb    wzr, [sp, x9]
    add     x9, x9, #1
    cmp     x9, #96
    b.lo    .Laes_expand_frame_wipe
    add     sp, sp, #96
    ret

// AES block encryption. x0=round keys, x1=round count, x2=input, x3=output.
.type .Laes_encrypt_block,%function
.Laes_encrypt_block:
    stp     x29, x30, [sp, #-112]!
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    add     x23, sp, #80               // 16-byte state
    mov     x24, #0
.Laes_block_init:
    ldrb    w9, [x21, x24]
    ldrb    w10, [x19, x24]
    eor     w9, w9, w10
    strb    w9, [x23, x24]
    add     x24, x24, #1
    cmp     x24, #16
    b.lo    .Laes_block_init
    mov     w25, #1
.Laes_round:
    // SubBytes.
    mov     x24, #0
.Laes_sub_loop:
    ldrb    w0, [x23, x24]
    bl      .Laes_sbox
    strb    w0, [x23, x24]
    add     x24, x24, #1
    cmp     x24, #16
    b.lo    .Laes_sub_loop
    // ShiftRows into the temporary area at sp+96.
    add     x26, sp, #96
    mov     x24, #0                   // column
.Laes_shift_col:
    mov     x9, #0                    // row
.Laes_shift_row:
    add     x10, x9, x24
    and     x10, x10, #3
    lsl     x10, x10, #2
    add     x10, x10, x9
    lsl     x11, x24, #2
    add     x11, x11, x9
    ldrb    w12, [x23, x10]
    strb    w12, [x26, x11]
    add     x9, x9, #1
    cmp     x9, #4
    b.lo    .Laes_shift_row
    add     x24, x24, #1
    cmp     x24, #4
    b.lo    .Laes_shift_col
    mov     x24, #0
.Laes_shift_copy:
    ldrb    w9, [x26, x24]
    strb    w9, [x23, x24]
    add     x24, x24, #1
    cmp     x24, #16
    b.lo    .Laes_shift_copy
    // MixColumns except in the last round.
    cmp     w25, w20
    b.eq    .Laes_add_key
    mov     x24, #0
.Laes_mix_col:
    ldrb    w9, [x23, x24]
    add     x10, x24, #1
    ldrb    w10, [x23, x10]
    add     x11, x24, #2
    ldrb    w11, [x23, x11]
    add     x12, x24, #3
    ldrb    w12, [x23, x12]
    // t=a^b^c^d, then standard xtime pair formulas.
    eor     w13, w9, w10
    eor     w13, w13, w11
    eor     w13, w13, w12
    eor     w14, w9, w10
    lsl     w15, w14, #1
    and     w15, w15, #0xff
    lsr     w16, w14, #7
    neg     w16, w16
    mov     w18, #0x1b
    and     w16, w16, w18
    eor     w15, w15, w16
    eor     w15, w15, w13
    eor     w15, w15, w9
    strb    w15, [x23, x24]
    add     x17, x24, #1
    eor     w14, w10, w11
    lsl     w15, w14, #1
    and     w15, w15, #0xff
    lsr     w16, w14, #7
    neg     w16, w16
    mov     w18, #0x1b
    and     w16, w16, w18
    eor     w15, w15, w16
    eor     w15, w15, w13
    eor     w15, w15, w10
    strb    w15, [x23, x17]
    add     x17, x24, #2
    eor     w14, w11, w12
    lsl     w15, w14, #1
    and     w15, w15, #0xff
    lsr     w16, w14, #7
    neg     w16, w16
    mov     w18, #0x1b
    and     w16, w16, w18
    eor     w15, w15, w16
    eor     w15, w15, w13
    eor     w15, w15, w11
    strb    w15, [x23, x17]
    add     x17, x24, #3
    eor     w14, w12, w9
    lsl     w15, w14, #1
    and     w15, w15, #0xff
    lsr     w16, w14, #7
    neg     w16, w16
    mov     w18, #0x1b
    and     w16, w16, w18
    eor     w15, w15, w16
    eor     w15, w15, w13
    eor     w15, w15, w12
    strb    w15, [x23, x17]
    add     x24, x24, #4
    cmp     x24, #16
    b.lo    .Laes_mix_col
.Laes_add_key:
    // AddRoundKey.
    mov     w9, #16
    madd    x10, x25, x9, x19
    mov     x24, #0
.Laes_add_key_loop:
    ldrb    w11, [x23, x24]
    ldrb    w12, [x10, x24]
    eor     w11, w11, w12
    strb    w11, [x23, x24]
    add     x24, x24, #1
    cmp     x24, #16
    b.lo    .Laes_add_key_loop
    cmp     w25, w20
    b.eq    .Laes_block_done
    add     w25, w25, #1
    b       .Laes_round
.Laes_block_done:
    mov     x24, #0
.Laes_block_out:
    ldrb    w9, [x23, x24]
    strb    w9, [x22, x24]
    add     x24, x24, #1
    cmp     x24, #16
    b.lo    .Laes_block_out
    mov     x24, #80
.Laes_block_wipe:
    strb    wzr, [sp, x24]
    add     x24, x24, #1
    cmp     x24, #112
    b.lo    .Laes_block_wipe
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret

// Public AES-128 block API. Inputs are validated before being dereferenced;
// output is staged locally and copied only after successful encryption.
.global arm_aes128_encrypt_block
.type arm_aes128_encrypt_block,%function
arm_aes128_encrypt_block:
    cbz     x0, .Laes_block_api_arg
    cbz     x1, .Laes_block_api_arg
    cbz     x2, .Laes_block_api_arg
    adds    x9, x0, #16
    b.cs    .Laes_block_api_arg
    adds    x9, x1, #16
    b.cs    .Laes_block_api_arg
    adds    x9, x2, #16
    b.cs    .Laes_block_api_arg

    stp     x29, x30, [sp, #-AESGCM_FRAME]!
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    // Reject output overlap with either read-only input before writing.
    mov     x0, x19
    mov     x1, #16
    mov     x2, x21
    mov     x3, #16
    bl      .Laes_ranges_overlap
    cbnz    x0, .Laes_block_api_overlap
    mov     x0, x20
    mov     x1, #16
    mov     x2, x21
    mov     x3, #16
    bl      .Laes_ranges_overlap
    cbnz    x0, .Laes_block_api_overlap

    // Keep all block material inside the wiped local frame.
    add     x9, sp, #AESGCM_BLOCK
    mov     x10, #0
.Laes_block_api_copy_in:
    ldrb    w11, [x20, x10]
    strb    w11, [x9, x10]
    add     x10, x10, #1
    cmp     x10, #16
    b.lo    .Laes_block_api_copy_in
    mov     x0, x19
    mov     x1, #16
    add     x2, sp, #AESGCM_RK
    bl      .Laes_expand_key
    mov     x22, x0
    add     x0, sp, #AESGCM_RK
    mov     x1, x22
    add     x2, sp, #AESGCM_BLOCK
    add     x3, sp, #AESGCM_MASK
    bl      .Laes_encrypt_block
    add     x9, sp, #AESGCM_MASK
    mov     x10, #0
.Laes_block_api_copy_out:
    ldrb    w11, [x9, x10]
    strb    w11, [x21, x10]
    add     x10, x10, #1
    cmp     x10, #16
    b.lo    .Laes_block_api_copy_out
    mov     x22, #K18_AES_GCM_OK
    b       .Laes_block_api_return

.Laes_block_api_arg:
    mov     x0, #K18_AES_GCM_ARGUMENT
    ret
.Laes_block_api_overlap:
    mov     x22, #K18_AES_GCM_OVERLAP
.Laes_block_api_return:
    // Round keys and staged input/output blocks occupy [112, 512).
    mov     x9, #AESGCM_RK
.Laes_block_api_wipe:
    strb    wzr, [sp, x9]
    add     x9, x9, #1
    cmp     x9, #AESGCM_FRAME
    b.lo    .Laes_block_api_wipe
    mov     x0, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #16
    add     sp, sp, #(AESGCM_FRAME - 16)
    ret

// GHASH one complete block: x0=Y (updated), x1=H, x2=block.
.type .Laes_ghash_block,%function
.Laes_ghash_block:
    stp     x29, x30, [sp, #-96]!
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    add     x22, sp, #64               // V
    mov     x23, #0
.Lgh_copy_h:
    ldrb    w9, [x20, x23]
    strb    w9, [x22, x23]
    ldrb    w10, [x19, x23]
    ldrb    w11, [x21, x23]
    eor     w10, w10, w11
    strb    w10, [x19, x23]
    add     x23, x23, #1
    cmp     x23, #16
    b.lo    .Lgh_copy_h
    // Keep the multiplication input immutable while Z accumulates in Y.
    add     x21, sp, #80               // X = old Y xor block
    mov     x23, #0
.Lgh_copy_x:
    ldrb    w9, [x19, x23]
    strb    w9, [x21, x23]
    strb    wzr, [x19, x23]
    add     x23, x23, #1
    cmp     x23, #16
    b.lo    .Lgh_copy_x
    mov     x23, #0                    // bit index 0..127
.Lgh_bit_loop:
    lsr     x10, x23, #3
    ldrb    w9, [x21, x10]
    and     x11, x23, #7
    mov     x12, #7
    sub     x12, x12, x11
    lsr     w9, w9, w12
    and     w9, w9, #1
    neg     w9, w9                    // mask from input bit
    mov     x24, #0
.Lgh_xor_loop:
    ldrb    w10, [x22, x24]
    and     w10, w10, w9
    ldrb    w11, [x19, x24]
    eor     w11, w11, w10
    strb    w11, [x19, x24]
    add     x24, x24, #1
    cmp     x24, #16
    b.lo    .Lgh_xor_loop
    // V = V >> 1; if the old low bit was one, xor 0xe1 into byte zero.
    mov     x24, #0
    mov     w12, wzr
.Lgh_shift_loop:
    ldrb    w10, [x22, x24]
    and     w11, w10, #1
    lsr     w10, w10, #1
    orr     w10, w10, w12, lsl #7
    strb    w10, [x22, x24]
    mov     w12, w11
    add     x24, x24, #1
    cmp     x24, #16
    b.lo    .Lgh_shift_loop
    neg     w12, w12
    mov     w13, #0xe1
    and     w12, w12, w13
    ldrb    w10, [x22]
    eor     w10, w10, w12
    strb    w10, [x22]
    add     x23, x23, #1
    cmp     x23, #128
    b.lo    .Lgh_bit_loop
    // Clear the local multiplier vector.
    mov     x23, #0
.Lgh_wipe:
    strb    wzr, [x22, x23]
    add     x10, sp, #80
    strb    wzr, [x10, x23]
    add     x23, x23, #1
    cmp     x23, #16
    b.lo    .Lgh_wipe
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret

// GHASH a bounded byte span, zero-padding its final partial block.
// x0=Y, x1=H, x2=input, x3=byte count. Empty spans are a no-op.
.type .Laes_ghash_span,%function
.Laes_ghash_span:
    cbz     x3, .Lghspan_empty
    stp     x29, x30, [sp, #-80]!
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    add     x23, sp, #64
.Lghspan_loop:
    cmp     x22, #16
    b.lo    .Lghspan_partial
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      .Laes_ghash_block
    add     x21, x21, #16
    sub     x22, x22, #16
    cbnz    x22, .Lghspan_loop
    b       .Lghspan_done
.Lghspan_partial:
    mov     x24, #0
.Lghspan_zero:
    strb    wzr, [x23, x24]
    add     x24, x24, #1
    cmp     x24, #16
    b.lo    .Lghspan_zero
    mov     x24, #0
.Lghspan_copy:
    cmp     x24, x22
    b.hs    .Lghspan_partial_ready
    ldrb    w9, [x21, x24]
    strb    w9, [x23, x24]
    add     x24, x24, #1
    b       .Lghspan_copy
.Lghspan_partial_ready:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    bl      .Laes_ghash_block
.Lghspan_done:
    mov     x24, #0
.Lghspan_wipe:
    strb    wzr, [x23, x24]
    add     x24, x24, #1
    cmp     x24, #16
    b.lo    .Lghspan_wipe
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
.Lghspan_empty:
    ret

// inc32 over the low network-order word of a 16-byte counter block.
.type .Laes_inc32,%function
.Laes_inc32:
    mov     x9, #15
.Linc32_loop:
    ldrb    w10, [x0, x9]
    add     w10, w10, #1
    and     w10, w10, #0xff
    strb    w10, [x0, x9]
    cbnz    w10, .Linc32_done
    subs    x9, x9, #1
    cmp     x9, #12
    b.hs    .Linc32_loop
.Linc32_done:
    ret

// Bounded overlap predicate. x0=a, x1=alen, x2=b, x3=blen; spans prechecked.
.type .Laes_ranges_overlap,%function
.Laes_ranges_overlap:
    cbz     x1, .Lrange_no
    cbz     x3, .Lrange_no
    add     x9, x0, x1
    add     x10, x2, x3
    cmp     x0, x10
    b.hs    .Lrange_no
    cmp     x2, x9
    cset    x0, lo
    ret
.Lrange_no:
    mov     x0, xzr
    ret

// x0=request pointer -> status. Seal/open are authenticated AES-GCM with a
// 96-bit nonce and full 128-bit tag. All byte spans are checked before writes.
.global arm_aes_gcm
.type arm_aes_gcm,%function
arm_aes_gcm:
    cbz     x0, .Laes_gcm_early_arg
    tst     x0, #7
    b.ne    .Laes_gcm_early_arg
    adds    x9, x0, #K18_AES_GCM_REQ_BYTES
    b.cs    .Laes_gcm_early_arg
    stp     x29, x30, [sp, #-AESGCM_FRAME]!
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0
    // Request fields held in callee-saved registers through helper calls.
    ldr     x20, [x19, #K18_AES_GCM_REQ_KEY]
    ldr     x21, [x19, #K18_AES_GCM_KEY_LEN]
    ldr     x22, [x19, #K18_AES_GCM_NONCE]
    ldr     x23, [x19, #K18_AES_GCM_AAD]
    ldr     x24, [x19, #K18_AES_GCM_AAD_LEN]
    ldr     x25, [x19, #K18_AES_GCM_INPUT]
    ldr     x26, [x19, #K18_AES_GCM_OUTPUT]
    ldr     x27, [x19, #K18_AES_GCM_DATA_LEN]
    ldr     x28, [x19, #K18_AES_GCM_TAG]
    ldr     x29, [x19, #K18_AES_GCM_SCRATCH]
    ldr     x9, [x19, #K18_AES_GCM_SCRATCH_LEN]
    str     x9, [sp, #104]
    ldr     w10, [x19, #K18_AES_GCM_MODE]
    str     w10, [sp, #100]
    ldr     w10, [x19, #K18_AES_GCM_RESERVED]
    cbnz    w10, .Laes_gcm_arg
    ldr     w10, [sp, #100]
    cmp     w10, #K18_AES_GCM_SEAL
    b.eq    .Laes_gcm_mode_ok
    cmp     w10, #K18_AES_GCM_OPEN
    b.ne    .Laes_gcm_mode_error
.Laes_gcm_mode_ok:
    cmp     x21, #16
    b.eq    .Laes_gcm_key_ok
    cmp     x21, #32
    b.ne    .Laes_gcm_key_error
.Laes_gcm_key_ok:
    cbz     x20, .Laes_gcm_arg
    cbz     x22, .Laes_gcm_arg
    cbz     x28, .Laes_gcm_arg
    ldr     x9, [x19, #K18_AES_GCM_AAD_LEN]
    cmp     x9, #K18_AES_GCM_MAX_AAD
    b.hi    .Laes_gcm_length
    mov     x11, #K18_AES_GCM_MAX_BYTES
    cmp     x27, x11
    b.hi    .Laes_gcm_length
    cbz     x24, .Laes_gcm_aad_ptr_ok
    cbz     x23, .Laes_gcm_arg
.Laes_gcm_aad_ptr_ok:
    cbz     x27, .Laes_gcm_data_ptr_ok
    cbz     x25, .Laes_gcm_arg
    cbz     x26, .Laes_gcm_arg
.Laes_gcm_data_ptr_ok:
    // Validate all pointer-end additions before overlap checks or writes.
    adds    x9, x20, x21
    b.cs    .Laes_gcm_arg
    adds    x9, x22, #K18_AES_GCM_NONCE_BYTES
    b.cs    .Laes_gcm_arg
    adds    x9, x23, x24
    b.cs    .Laes_gcm_arg
    adds    x9, x25, x27
    b.cs    .Laes_gcm_arg
    adds    x9, x26, x27
    b.cs    .Laes_gcm_arg
    adds    x9, x28, #K18_AES_GCM_TAG_BYTES
    b.cs    .Laes_gcm_arg
    ldr     w10, [sp, #100]
    cbz     w10, .Laes_gcm_seal_fields
    ldr     x10, [sp, #104]
    cmp     x10, x27
    b.lo    .Laes_gcm_length
    cmp     x10, x11
    b.hi    .Laes_gcm_length
    cbz     x10, .Laes_gcm_open_empty_scratch
    cbz     x29, .Laes_gcm_arg
.Laes_gcm_open_empty_scratch:
    adds    x9, x29, x10
    b.cs    .Laes_gcm_arg
    b       .Laes_gcm_alias_checks
.Laes_gcm_seal_fields:
    cbnz    x29, .Laes_gcm_arg
    ldr     x10, [sp, #104]
    cbnz    x10, .Laes_gcm_arg
.Laes_gcm_alias_checks:
    // Every writable range is disjoint from all request/input spans.
    mov     x0, x19
    mov     x1, #K18_AES_GCM_REQ_BYTES
    mov     x2, x26
    mov     x3, x27
    bl      .Laes_ranges_overlap
    cbnz    x0, .Laes_gcm_overlap
    mov     x0, x20
    mov     x1, x21
    mov     x2, x26
    mov     x3, x27
    bl      .Laes_ranges_overlap
    cbnz    x0, .Laes_gcm_overlap
    mov     x0, x22
    mov     x1, #K18_AES_GCM_NONCE_BYTES
    mov     x2, x26
    mov     x3, x27
    bl      .Laes_ranges_overlap
    cbnz    x0, .Laes_gcm_overlap
    mov     x0, x23
    ldr     x1, [x19, #K18_AES_GCM_AAD_LEN]
    mov     x2, x26
    mov     x3, x27
    bl      .Laes_ranges_overlap
    cbnz    x0, .Laes_gcm_overlap
    mov     x0, x25
    mov     x1, x27
    mov     x2, x26
    mov     x3, x27
    bl      .Laes_ranges_overlap
    cbnz    x0, .Laes_gcm_overlap
    mov     x0, x28
    mov     x1, #K18_AES_GCM_TAG_BYTES
    mov     x2, x26
    mov     x3, x27
    bl      .Laes_ranges_overlap
    cbnz    x0, .Laes_gcm_overlap
    // Tag output (seal) is checked against all sources and request storage.
    ldr     w10, [sp, #100]
    cbnz    w10, .Laes_gcm_open_aliases
    mov     x0, x19
    mov     x1, #K18_AES_GCM_REQ_BYTES
    mov     x2, x28
    mov     x3, #K18_AES_GCM_TAG_BYTES
    bl      .Laes_ranges_overlap
    cbnz    x0, .Laes_gcm_overlap
    mov     x0, x20
    mov     x1, x21
    mov     x2, x28
    mov     x3, #K18_AES_GCM_TAG_BYTES
    bl      .Laes_ranges_overlap
    cbnz    x0, .Laes_gcm_overlap
    mov     x0, x22
    mov     x1, #K18_AES_GCM_NONCE_BYTES
    mov     x2, x28
    mov     x3, #K18_AES_GCM_TAG_BYTES
    bl      .Laes_ranges_overlap
    cbnz    x0, .Laes_gcm_overlap
    mov     x0, x23
    ldr     x1, [x19, #K18_AES_GCM_AAD_LEN]
    mov     x2, x28
    mov     x3, #K18_AES_GCM_TAG_BYTES
    bl      .Laes_ranges_overlap
    cbnz    x0, .Laes_gcm_overlap
    mov     x0, x25
    mov     x1, x27
    mov     x2, x28
    mov     x3, #K18_AES_GCM_TAG_BYTES
    bl      .Laes_ranges_overlap
    cbnz    x0, .Laes_gcm_overlap
    mov     x0, x26
    mov     x1, x27
    mov     x2, x28
    mov     x3, #K18_AES_GCM_TAG_BYTES
    bl      .Laes_ranges_overlap
    cbnz    x0, .Laes_gcm_overlap
    b       .Laes_gcm_alias_ready
.Laes_gcm_open_aliases:
    // OPEN scratch is a writable tentative plaintext area.
    mov     x0, x19
    mov     x1, #K18_AES_GCM_REQ_BYTES
    mov     x2, x29
    ldr     x3, [sp, #104]
    bl      .Laes_ranges_overlap
    cbnz    x0, .Laes_gcm_overlap
    mov     x0, x20
    mov     x1, x21
    mov     x2, x29
    ldr     x3, [sp, #104]
    bl      .Laes_ranges_overlap
    cbnz    x0, .Laes_gcm_overlap
    mov     x0, x22
    mov     x1, #K18_AES_GCM_NONCE_BYTES
    mov     x2, x29
    ldr     x3, [sp, #104]
    bl      .Laes_ranges_overlap
    cbnz    x0, .Laes_gcm_overlap
    mov     x0, x23
    mov     x1, x24
    mov     x2, x29
    ldr     x3, [sp, #104]
    bl      .Laes_ranges_overlap
    cbnz    x0, .Laes_gcm_overlap
    mov     x0, x25
    mov     x1, x27
    mov     x2, x29
    ldr     x3, [sp, #104]
    bl      .Laes_ranges_overlap
    cbnz    x0, .Laes_gcm_overlap
    mov     x0, x28
    mov     x1, #K18_AES_GCM_TAG_BYTES
    mov     x2, x29
    ldr     x3, [sp, #104]
    bl      .Laes_ranges_overlap
    cbnz    x0, .Laes_gcm_overlap
    mov     x0, x26
    mov     x1, x27
    mov     x2, x29
    ldr     x3, [sp, #104]
    bl      .Laes_ranges_overlap
    cbnz    x0, .Laes_gcm_overlap
.Laes_gcm_alias_ready:
    // Key schedule, H=E_K(0), original J0=nonce||1.
    mov     x0, x20
    mov     x1, x21
    add     x2, sp, #AESGCM_RK
    bl      .Laes_expand_key
    str     w0, [sp, #96]
    add     x9, sp, #AESGCM_BLOCK
    mov     x10, #0
.Laes_zero_block:
    strb    wzr, [x9, x10]
    add     x10, x10, #1
    cmp     x10, #16
    b.lo    .Laes_zero_block
    add     x0, sp, #AESGCM_RK
    ldr     w1, [sp, #96]
    add     x2, sp, #AESGCM_BLOCK
    add     x3, sp, #AESGCM_H
    bl      .Laes_encrypt_block
    add     x9, sp, #AESGCM_J0
    mov     x10, #0
.Laes_copy_nonce:
    ldrb    w11, [x22, x10]
    strb    w11, [x9, x10]
    add     x10, x10, #1
    cmp     x10, #12
    b.lo    .Laes_copy_nonce
    strb    wzr, [x9, #12]
    strb    wzr, [x9, #13]
    strb    wzr, [x9, #14]
    mov     w11, #1
    strb    w11, [x9, #15]
    add     x9, sp, #AESGCM_Y
    mov     x10, #0
.Laes_clear_y:
    strb    wzr, [x9, x10]
    add     x10, x10, #1
    cmp     x10, #16
    b.lo    .Laes_clear_y
    // GHASH AAD; its final partial block is internally zero-padded.
    mov     x0, x9
    add     x1, sp, #AESGCM_H
    mov     x2, x23
    mov     x3, x24
    bl      .Laes_ghash_span
    // CTR encrypt/decrypt. OPEN writes only to scratch until authentication.
    add     x9, sp, #AESGCM_J0
    add     x10, sp, #AESGCM_WORK
    mov     x11, #0
.Laes_copy_j0_counter:
    ldrb    w12, [x9, x11]
    strb    w12, [x10, x11]
    add     x11, x11, #1
    cmp     x11, #16
    b.lo    .Laes_copy_j0_counter
    mov     x23, #0                    // data offset
    mov     x24, x27                   // remaining bytes
    cbz     x24, .Laes_ctr_done
.Laes_ctr_block:
    add     x0, sp, #AESGCM_WORK
    bl      .Laes_inc32
    add     x0, sp, #AESGCM_RK
    ldr     w1, [sp, #96]
    add     x2, sp, #AESGCM_WORK
    add     x3, sp, #AESGCM_MASK
    bl      .Laes_encrypt_block
    cmp     x24, #16
    mov     x9, #16
    csel    x9, x9, x24, hs
    str     x9, [sp, #AESGCM_CTR_LEN]
    add     x9, sp, #AESGCM_MASK
    mov     x10, #0
.Laes_ctr_byte:
    ldr     x11, [sp, #AESGCM_CTR_LEN]
    cmp     x10, x11
    b.hs    .Laes_ctr_next
    ldr     w13, [sp, #100]
    cbnz    w13, .Laes_ctr_open_input
    add     x14, x25, x23
    ldrb    w15, [x14, x10]
    b       .Laes_ctr_xor
.Laes_ctr_open_input:
    add     x14, x25, x23
    ldrb    w15, [x14, x10]
.Laes_ctr_xor:
    ldrb    w16, [x9, x10]
    eor     w15, w15, w16
    ldr     w13, [sp, #100]
    cbnz    w13, .Laes_ctr_store_scratch
    add     x14, x26, x23
    strb    w15, [x14, x10]
    b       .Laes_ctr_byte_next
.Laes_ctr_store_scratch:
    add     x14, x29, x23
    strb    w15, [x14, x10]
.Laes_ctr_byte_next:
    add     x10, x10, #1
    b       .Laes_ctr_byte
.Laes_ctr_next:
    ldr     x9, [sp, #AESGCM_CTR_LEN]
    add     x23, x23, x9
    sub     x24, x24, x9
    cbnz    x24, .Laes_ctr_block
.Laes_ctr_done:
    // GHASH ciphertext, regardless of direction.
    add     x0, sp, #AESGCM_Y
    add     x1, sp, #AESGCM_H
    ldr     w9, [sp, #100]
    cbnz    w9, .Laes_ghash_input
    mov     x2, x26
    b       .Laes_ghash_cipher
.Laes_ghash_input:
    mov     x2, x25
.Laes_ghash_cipher:
    mov     x3, x27
    bl      .Laes_ghash_span
    // Append [len(A)]_64 || [len(C)]_64, both in bits and big-endian.
    add     x9, sp, #AESGCM_BLOCK
    mov     x10, #0
.Laes_clear_length:
    strb    wzr, [x9, x10]
    add     x10, x10, #1
    cmp     x10, #16
    b.lo    .Laes_clear_length
    ldr     x10, [x19, #K18_AES_GCM_AAD_LEN]
    lsl     x10, x10, #3
    mov     x11, #8
.Laes_store_aad_bits:
    subs    x11, x11, #1
    ldrb    w12, [x9, x11]
    // Length area was zeroed; replace the selected low-order bytes.
    and     w12, w10, #0xff
    strb    w12, [x9, x11]
    lsr     x10, x10, #8
    cbnz    x11, .Laes_store_aad_bits
    ldr     x10, [x19, #K18_AES_GCM_DATA_LEN]
    lsl     x10, x10, #3
    mov     x11, #8
.Laes_store_data_bits:
    subs    x11, x11, #1
    add     x12, x9, #8
    add     x12, x12, x11
    and     w13, w10, #0xff
    strb    w13, [x12]
    lsr     x10, x10, #8
    cbnz    x11, .Laes_store_data_bits
    mov     x0, sp
    add     x0, x0, #AESGCM_Y
    add     x1, sp, #AESGCM_H
    mov     x2, x9
    bl      .Laes_ghash_block
    // Expected tag = GHASH xor E_K(J0).
    add     x0, sp, #AESGCM_RK
    ldr     w1, [sp, #96]
    add     x2, sp, #AESGCM_J0
    add     x3, sp, #AESGCM_MASK
    bl      .Laes_encrypt_block
    ldr     w9, [sp, #100]
    cbnz    w9, .Laes_check_tag
    mov     x10, #0
    add     x11, sp, #AESGCM_MASK
    add     x12, sp, #AESGCM_Y
.Laes_seal_tag:
    ldrb    w13, [x11, x10]
    ldrb    w14, [x12, x10]
    eor     w13, w13, w14
    strb    w13, [x28, x10]
    add     x10, x10, #1
    cmp     x10, #16
    b.lo    .Laes_seal_tag
    mov     x0, #K18_AES_GCM_OK
    b       .Laes_gcm_return
.Laes_check_tag:
    mov     w15, wzr
    mov     x10, #0
    add     x11, sp, #AESGCM_MASK
    add     x12, sp, #AESGCM_Y
.Laes_tag_compare:
    ldrb    w13, [x11, x10]
    ldrb    w14, [x12, x10]
    eor     w13, w13, w14
    ldrb    w14, [x28, x10]
    eor     w13, w13, w14
    orr     w15, w15, w13
    add     x10, x10, #1
    cmp     x10, #16
    b.lo    .Laes_tag_compare
    cbnz    w15, .Laes_auth_failure
    // Publish plaintext only after all 16 tag bytes matched.
    mov     x10, #0
.Laes_publish_plaintext:
    cmp     x10, x27
    b.hs    .Laes_open_success
    ldrb    w11, [x29, x10]
    strb    w11, [x26, x10]
    add     x10, x10, #1
    b       .Laes_publish_plaintext
.Laes_open_success:
    mov     x0, #K18_AES_GCM_OK
    b       .Laes_open_wipe
.Laes_auth_failure:
    mov     x0, #K18_AES_GCM_AUTH
.Laes_open_wipe:
    // Wipe the entire caller-advertised scratch span after a valid OPEN.
    mov     x10, #0
.Laes_open_wipe_loop:
    ldr     x11, [sp, #104]
    cmp     x10, x11
    b.hs    .Laes_gcm_return
    strb    wzr, [x29, x10]
    add     x10, x10, #1
    b       .Laes_open_wipe_loop

.Laes_gcm_arg:       mov x0, #K18_AES_GCM_ARGUMENT; b .Laes_gcm_return
.Laes_gcm_length:    mov x0, #K18_AES_GCM_LENGTH; b .Laes_gcm_return
.Laes_gcm_overlap:   mov x0, #K18_AES_GCM_OVERLAP; b .Laes_gcm_return
.Laes_gcm_mode_error:mov x0, #K18_AES_GCM_MODE; b .Laes_gcm_return
.Laes_gcm_key_error: mov x0, #K18_AES_GCM_KEY_SIZE; b .Laes_gcm_return
.Laes_gcm_return:
    // Clear the expanded round keys and all local cryptographic state.
    mov     x9, #112
.Laes_gcm_local_wipe:
    strb    wzr, [sp, x9]
    add     x9, x9, #1
    cmp     x9, #AESGCM_FRAME
    b.lo    .Laes_gcm_local_wipe
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #16
    add     sp, sp, #(AESGCM_FRAME - 16)
    ret
.Laes_gcm_early_arg:
    mov     x0, #K18_AES_GCM_ARGUMENT
    ret




