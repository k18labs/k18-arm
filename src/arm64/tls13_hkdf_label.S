// SPDX-License-Identifier: Apache-2.0
#include "tls13_hkdf_abi.inc"

.equ TLS13_HKDF_INFO_BYTES, 514

.section .text.tls13_hkdf,"ax"
.balign 4
.global k18_tls13_hkdf_expand_label
.type k18_tls13_hkdf_expand_label,%function
k18_tls13_hkdf_expand_label:
    // Keep all checks before touching the stack or output. This lets callers
    // safely pass hostile lengths and ensures every validation error is a no-op.
    mov     x9, x0                  // output
    mov     x10, x1                 // output length
    mov     x11, x2                 // PRK/secret
    mov     x12, x3                 // label
    mov     x13, x4                 // label length
    mov     x14, x5                 // context
    mov     x15, x6                 // context length
    mov     x16, x7                 // output capacity
    cbz     x9, .Llabel_argument
    cbz     x11, .Llabel_argument
    cbz     x12, .Llabel_argument
    cmp     x10, #1
    b.lo    .Llabel_length
    cmp     x10, #K18_TLS13_HKDF_MAX_OUTPUT
    b.hi    .Llabel_length
    cmp     x10, x16
    b.hi    .Llabel_capacity
    cmp     x13, #1
    b.lo    .Llabel_length
    cmp     x13, #K18_TLS13_HKDF_MAX_LABEL
    b.hi    .Llabel_length
    cmp     x15, #K18_TLS13_HKDF_MAX_CONTEXT
    b.hi    .Llabel_length
    cbnz    x15, .Llabel_context_nonempty
    b       .Llabel_spans
.Llabel_context_nonempty:
    cbz     x14, .Llabel_argument
.Llabel_spans:
    adds    x16, x9, x10
    b.cs    .Llabel_argument
    adds    x17, x11, #K18_TLS13_HKDF_SECRET_BYTES
    b.cs    .Llabel_argument
    adds    x8, x12, x13
    b.cs    .Llabel_argument
    mov     x7, xzr
    cbz     x15, .Llabel_context_end
    adds    x7, x14, x15
    b.cs    .Llabel_argument
.Llabel_context_end:
    // The output must be disjoint from every input span. Inputs may overlap.
    cmp     x9, x17
    b.hs    .Llabel_output_secret_ok
    cmp     x11, x16
    b.lo    .Llabel_overlap
.Llabel_output_secret_ok:
    cmp     x9, x8
    b.hs    .Llabel_output_label_ok
    cmp     x12, x16
    b.lo    .Llabel_overlap
.Llabel_output_label_ok:
    cbz     x15, .Llabel_stack_check
    cmp     x9, x7
    b.hs    .Llabel_stack_check
    cmp     x14, x16
    b.lo    .Llabel_overlap

.Llabel_stack_check:
    // Private frame includes all saved registers and the 514-byte HKDF info.
    mov     x17, sp
    sub     x16, sp, #K18_TLS13_HKDF_FRAME_BYTES
    // Recompute each checked range end while preserving x16=frame low, x17=high.
    adds    x8, x9, x10
    b.cs    .Llabel_argument
    cmp     x9, x17
    b.hs    .Llabel_stack_secret_done
    cmp     x16, x8
    b.lo    .Llabel_overlap
.Llabel_stack_secret_done:
    adds    x8, x11, #K18_TLS13_HKDF_SECRET_BYTES
    b.cs    .Llabel_argument
    cmp     x11, x17
    b.hs    .Llabel_stack_label
    cmp     x16, x8
    b.lo    .Llabel_overlap
.Llabel_stack_label:
    adds    x8, x12, x13
    b.cs    .Llabel_argument
    cmp     x12, x17
    b.hs    .Llabel_stack_context
    cmp     x16, x8
    b.lo    .Llabel_overlap
.Llabel_stack_context:
    cbz     x15, .Llabel_enter
    adds    x8, x14, x15
    b.cs    .Llabel_argument
    cmp     x14, x17
    b.hs    .Llabel_enter
    cmp     x16, x8
    b.lo    .Llabel_overlap

.Llabel_enter:
    sub     sp, sp, #K18_TLS13_HKDF_FRAME_BYTES
    stp     x29, x30, [sp]
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x9
    mov     x20, x10
    mov     x21, x11
    mov     x22, x12
    mov     x23, x13
    mov     x24, x14
    mov     x25, x15
    add     x26, sp, #K18_TLS13_HKDF_INFO_OFFSET

    // HkdfLabel = uint16(length) || uint8(label length) || "tls13 " || label
    //             || uint8(context length) || context.
    lsr     w9, w20, #8
    strb    w9, [x26]
    strb    w20, [x26, #1]
    add     w9, w23, #6
    strb    w9, [x26, #2]
    mov     w10, #'t'
    strb    w10, [x26, #3]
    mov     w10, #'l'
    strb    w10, [x26, #4]
    mov     w10, #'s'
    strb    w10, [x26, #5]
    mov     w10, #'1'
    strb    w10, [x26, #6]
    mov     w10, #'3'
    strb    w10, [x26, #7]
    mov     w10, #' '
    strb    w10, [x26, #8]
    mov     x9, xzr
.Llabel_copy_label:
    cmp     x9, x23
    b.hs    .Llabel_copy_label_done
    ldrb    w10, [x22, x9]
    add     x11, x26, #9
    strb    w10, [x11, x9]
    add     x9, x9, #1
    b       .Llabel_copy_label
.Llabel_copy_label_done:
    add     x11, x23, #9
    strb    w25, [x26, x11]
    add     x11, x11, #1
    mov     x9, xzr
.Llabel_copy_context:
    cmp     x9, x25
    b.hs    .Llabel_expand
    ldrb    w10, [x24, x9]
    add     x12, x26, x11
    strb    w10, [x12, x9]
    add     x9, x9, #1
    b       .Llabel_copy_context

.Llabel_expand:
    // Info bytes = 2+1+6+label_len+1+context_len = 10+label+context.
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x26
    mov     x9, #10
    add     x9, x9, x23
    add     x9, x9, x25
    mov     x4, x9
    bl      k18_hkdf_sha256_expand
    str     x0, [sp, #88]
    cbz     x0, .Llabel_wipe
    // Underlying HKDF can fail after writing an earlier block. Discard any
    // partial output before exposing the error to a caller.
    mov     x9, xzr
.Llabel_wipe_output:
    cmp     x9, x20
    b.hs    .Llabel_wipe
    strb    wzr, [x19, x9]
    add     x9, x9, #1
    b       .Llabel_wipe_output
.Llabel_wipe:
    ldr     x9, [sp, #88]
    cbz     x9, .Llabel_wipe_info_start
    mov     x9, #K18_TLS13_HKDF_CRYPTO
    str     x9, [sp, #88]
.Llabel_wipe_info_start:
    mov     x9, xzr
.Llabel_wipe_info:
    cmp     x9, #TLS13_HKDF_INFO_BYTES
    b.hs    .Llabel_return
    strb    wzr, [x26, x9]
    add     x9, x9, #1
    b       .Llabel_wipe_info
.Llabel_return:
    ldr     x0, [sp, #88]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #K18_TLS13_HKDF_FRAME_BYTES
    ret

.Llabel_argument:
    mov     x0, #K18_TLS13_HKDF_ARGUMENT
    ret
.Llabel_length:
    mov     x0, #K18_TLS13_HKDF_LENGTH
    ret
.Llabel_capacity:
    mov     x0, #K18_TLS13_HKDF_CAPACITY
    ret
.Llabel_overlap:
    mov     x0, #K18_TLS13_HKDF_OVERLAP
    ret
.size k18_tls13_hkdf_expand_label, .-k18_tls13_hkdf_expand_label

.section .note.GNU-stack,"",%progbits
