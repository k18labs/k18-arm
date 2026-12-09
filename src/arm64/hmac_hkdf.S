// SPDX-License-Identifier: Apache-2.0
#include "hmac_hkdf_abi.inc"

.equ HMAC_FRAME,       2368
.equ HMAC_PAD,         80
.equ HMAC_KEY_HASH,    144
.equ HMAC_INNER_HASH,  176
.equ HMAC_INNER_BUF,   208
.equ HMAC_INNER_CAP,   2112

.equ HKDF_FRAME,       1280
.equ HKDF_PREV,        96
.equ HKDF_MESSAGE,     128
.equ HKDF_MESSAGE_CAP, 1057

.text
.p2align 2

// x0=out32, x1=key, x2=key bytes, x3=data, x4=data bytes -> x0=status.
.globl k18_hmac_sha256
.type k18_hmac_sha256,%function
k18_hmac_sha256:
    cbz     x0, .Lhmac_argument
    cmp     x2, #K18_HMAC_MAX_KEY
    b.hi    .Lhmac_length
    cmp     x4, #K18_HMAC_MAX_DATA
    b.hi    .Lhmac_length
    cbnz    x2, .Lhmac_key_nonempty
    b       .Lhmac_data_check
.Lhmac_key_nonempty:
    cbz     x1, .Lhmac_argument
    adds    x9, x1, x2
    b.cs    .Lhmac_argument
.Lhmac_data_check:
    cbnz    x4, .Lhmac_data_nonempty
    b       .Lhmac_ranges
.Lhmac_data_nonempty:
    cbz     x3, .Lhmac_argument
    adds    x10, x3, x4
    b.cs    .Lhmac_argument
.Lhmac_ranges:
    adds    x11, x0, #K18_HMAC_SHA256_BYTES
    b.cs    .Lhmac_argument
    // Output must not alias either input; key and data may alias each other.
    cbz     x2, .Lhmac_check_data_range
    cmp     x0, x9
    b.hs    .Lhmac_check_data_range
    cmp     x1, x11
    b.lo    .Lhmac_overlap
.Lhmac_check_data_range:
    cbz     x4, .Lhmac_stack_ranges
    cmp     x0, x10
    b.hs    .Lhmac_stack_ranges
    cmp     x3, x11
    b.lo    .Lhmac_overlap
.Lhmac_stack_ranges:
    // No caller span may overlap the private frame this call is about to use.
    mov     x12, sp
    sub     x13, sp, #HMAC_FRAME
    cmp     x0, x12
    b.hs    .Lhmac_stack_key
    cmp     x13, x11
    b.lo    .Lhmac_overlap
.Lhmac_stack_key:
    cbz     x2, .Lhmac_stack_data
    cmp     x1, x12
    b.hs    .Lhmac_stack_data
    cmp     x13, x9
    b.lo    .Lhmac_overlap
.Lhmac_stack_data:
    cbz     x4, .Lhmac_enter
    cmp     x3, x12
    b.hs    .Lhmac_enter
    cmp     x13, x10
    b.lo    .Lhmac_overlap

.Lhmac_enter:
    sub     sp, sp, #HMAC_FRAME
    stp     x29, x30, [sp]
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, #0
    cmp     x21, #64
    b.ls    .Lhmac_key_ready
    add     x0, sp, #HMAC_KEY_HASH
    mov     x1, x20
    mov     x2, x21
    bl      arm_sha256_digest
    cbnz    x0, .Lhmac_internal_error
    add     x24, sp, #HMAC_KEY_HASH
    mov     x21, #32
.Lhmac_key_ready:
    add     x25, sp, #HMAC_PAD
    mov     x9, #0
.Lhmac_pad_zero:
    mov     w10, #0x36
    strb    w10, [x25, x9]
    add     x9, x9, #1
    cmp     x9, #64
    b.lo    .Lhmac_pad_zero
    mov     x9, #0
.Lhmac_pad_key:
    cmp     x9, x21
    b.hs    .Lhmac_pad_ready
    cbz     x24, .Lhmac_direct_key_byte
    ldrb    w10, [x24, x9]
    b       .Lhmac_xor_pad
.Lhmac_direct_key_byte:
    ldrb    w10, [x20, x9]
.Lhmac_xor_pad:
    mov     w11, #0x36
    eor     w10, w10, w11
    strb    w10, [x25, x9]
    add     x9, x9, #1
    b       .Lhmac_pad_key
.Lhmac_pad_ready:
    add     x26, sp, #HMAC_INNER_BUF
    mov     x9, #0
.Lhmac_copy_ipad:
    ldrb    w10, [x25, x9]
    strb    w10, [x26, x9]
    add     x9, x9, #1
    cmp     x9, #64
    b.lo    .Lhmac_copy_ipad
    mov     x9, #0
.Lhmac_copy_data:
    cmp     x9, x23
    b.hs    .Lhmac_inner_ready
    ldrb    w10, [x22, x9]
    add     x11, x26, #64
    strb    w10, [x11, x9]
    add     x9, x9, #1
    b       .Lhmac_copy_data
.Lhmac_inner_ready:
    add     x0, sp, #HMAC_INNER_HASH
    mov     x1, x26
    add     x2, x23, #64
    bl      arm_sha256_digest
    cbnz    x0, .Lhmac_internal_error
    // Convert ipad to opad in place: 0x36 xor 0x5c == 0x6a.
    mov     x9, #0
.Lhmac_make_opad:
    ldrb    w10, [x25, x9]
    mov     w11, #0x6a
    eor     w10, w10, w11
    strb    w10, [x25, x9]
    add     x9, x9, #1
    cmp     x9, #64
    b.lo    .Lhmac_make_opad
    mov     x9, #0
.Lhmac_copy_opad:
    ldrb    w10, [x25, x9]
    strb    w10, [x26, x9]
    add     x9, x9, #1
    cmp     x9, #64
    b.lo    .Lhmac_copy_opad
    mov     x9, #0
    add     x11, sp, #HMAC_INNER_HASH
.Lhmac_copy_inner_digest:
    ldrb    w10, [x11, x9]
    add     x12, x26, #64
    strb    w10, [x12, x9]
    add     x9, x9, #1
    cmp     x9, #32
    b.lo    .Lhmac_copy_inner_digest
    mov     x0, x19
    mov     x1, x26
    mov     x2, #96
    bl      arm_sha256_digest
    cbnz    x0, .Lhmac_internal_error
    mov     x0, #K18_CRYPTO_OK
    b       .Lhmac_wipe_return
.Lhmac_internal_error:
    mov     x0, #K18_CRYPTO_ARGUMENT
.Lhmac_wipe_return:
    // Wipe pad, hashed key, inner digest, and the complete message workspace.
    add     x9, sp, #HMAC_PAD
    mov     x10, #(HMAC_FRAME - HMAC_PAD)
.Lhmac_wipe:
    strb    wzr, [x9], #1
    subs    x10, x10, #1
    b.ne    .Lhmac_wipe
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #HMAC_FRAME
    ret
.Lhmac_overlap:
    mov     x0, #K18_CRYPTO_OVERLAP
    ret
.Lhmac_length:
    mov     x0, #K18_CRYPTO_LENGTH
    ret
.Lhmac_argument:
    mov     x0, #K18_CRYPTO_ARGUMENT
    ret
.size k18_hmac_sha256, .-k18_hmac_sha256

// x0=prk32, x1=salt, x2=salt bytes, x3=IKM, x4=IKM bytes -> status.
.globl k18_hkdf_sha256_extract
.type k18_hkdf_sha256_extract,%function
k18_hkdf_sha256_extract:
    cmp     x2, #K18_HMAC_MAX_KEY
    b.hi    .Lhkdf_extract_length
    cmp     x4, #K18_HMAC_MAX_DATA
    b.hi    .Lhkdf_extract_length
    // An empty salt is equivalent to RFC 5869's HashLen zero-byte salt.
    b       k18_hmac_sha256
.Lhkdf_extract_length:
    mov     x0, #K18_CRYPTO_LENGTH
    ret
.size k18_hkdf_sha256_extract, .-k18_hkdf_sha256_extract

// x0=output, x1=output bytes, x2=PRK32, x3=info, x4=info bytes -> status.
.globl k18_hkdf_sha256_expand
.type k18_hkdf_sha256_expand,%function
k18_hkdf_sha256_expand:
    mov     x9, #K18_HKDF_MAX_OUTPUT
    cmp     x1, x9
    b.hi    .Lhkdf_length
    cmp     x4, #K18_HKDF_MAX_INFO
    b.hi    .Lhkdf_length
    cbz     x1, .Lhkdf_ok // explicitly a no-op; other pointers are unused
    cbz     x0, .Lhkdf_argument
    cbz     x2, .Lhkdf_argument
    cbnz    x4, .Lhkdf_info_nonempty
    b       .Lhkdf_check_ranges
.Lhkdf_info_nonempty:
    cbz     x3, .Lhkdf_argument
    adds    x9, x3, x4
    b.cs    .Lhkdf_argument
.Lhkdf_check_ranges:
    adds    x10, x0, x1
    b.cs    .Lhkdf_argument
    adds    x11, x2, #32
    b.cs    .Lhkdf_argument
    cmp     x0, x11
    b.hs    .Lhkdf_info_overlap
    cmp     x2, x10
    b.lo    .Lhkdf_overlap
.Lhkdf_info_overlap:
    cbz     x4, .Lhkdf_stack_ranges
    cmp     x0, x9
    b.hs    .Lhkdf_stack_ranges
    cmp     x3, x10
    b.lo    .Lhkdf_overlap
.Lhkdf_stack_ranges:
    // Reject caller spans intersecting the private expansion frame.
    mov     x12, sp
    sub     x13, sp, #HKDF_FRAME
    cmp     x0, x12
    b.hs    .Lhkdf_stack_prk
    cmp     x13, x10
    b.lo    .Lhkdf_overlap
.Lhkdf_stack_prk:
    cmp     x2, x12
    b.hs    .Lhkdf_stack_info
    cmp     x13, x11
    b.lo    .Lhkdf_overlap
.Lhkdf_stack_info:
    cbz     x4, .Lhkdf_enter
    cmp     x3, x12
    b.hs    .Lhkdf_enter
    cmp     x13, x9
    b.lo    .Lhkdf_overlap
.Lhkdf_enter:
    sub     sp, sp, #HKDF_FRAME
    stp     x29, x30, [sp]
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, #0 // prior T length; zero for the first block
    mov     x25, #1 // block counter
    mov     x26, x1 // remaining output bytes
    add     x27, sp, #HKDF_PREV
    add     x28, sp, #HKDF_MESSAGE
.Lhkdf_block:
    // message = T(previous) || info || counter. All copies are bytewise.
    mov     x9, #0
.Lhkdf_copy_prev:
    cmp     x9, x24
    b.hs    .Lhkdf_copy_info_start
    ldrb    w10, [x27, x9]
    strb    w10, [x28, x9]
    add     x9, x9, #1
    b       .Lhkdf_copy_prev
.Lhkdf_copy_info_start:
    mov     x10, x9
    mov     x9, #0
.Lhkdf_copy_info:
    cmp     x9, x23
    b.hs    .Lhkdf_set_counter
    ldrb    w11, [x22, x9]
    strb    w11, [x28, x10]
    add     x9, x9, #1
    add     x10, x10, #1
    b       .Lhkdf_copy_info
.Lhkdf_set_counter:
    strb    w25, [x28, x10]
    add     x10, x10, #1
    mov     x0, x27
    mov     x1, x21
    mov     x2, #32
    mov     x3, x28
    mov     x4, x10
    bl      k18_hmac_sha256
    cbnz    x0, .Lhkdf_internal_error
    mov     x24, #32
    cmp     x26, #32
    mov     x9, #32
    csel    x9, x26, x9, lo
    mov     x10, #0
.Lhkdf_copy_output:
    cmp     x10, x9
    b.hs    .Lhkdf_next_block
    ldrb    w11, [x27, x10]
    strb    w11, [x19, x10]
    add     x10, x10, #1
    b       .Lhkdf_copy_output
.Lhkdf_next_block:
    add     x19, x19, x9
    sub     x26, x26, x9
    cbz     x26, .Lhkdf_wipe_return
    add     x25, x25, #1
    b       .Lhkdf_block
.Lhkdf_internal_error:
    mov     x0, #K18_CRYPTO_ARGUMENT
    b       .Lhkdf_wipe_return
.Lhkdf_wipe_return:
    add     x9, sp, #HKDF_PREV
    mov     x10, #(HKDF_FRAME - HKDF_PREV)
.Lhkdf_wipe:
    strb    wzr, [x9], #1
    subs    x10, x10, #1
    b.ne    .Lhkdf_wipe
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #HKDF_FRAME
    ret
.Lhkdf_overlap:
    mov     x0, #K18_CRYPTO_OVERLAP
    ret
.Lhkdf_length:
    mov     x0, #K18_CRYPTO_LENGTH
    ret
.Lhkdf_argument:
    mov     x0, #K18_CRYPTO_ARGUMENT
    ret
.Lhkdf_ok:
    mov     x0, #K18_CRYPTO_OK
    ret
.size k18_hkdf_sha256_expand, .-k18_hkdf_sha256_expand
