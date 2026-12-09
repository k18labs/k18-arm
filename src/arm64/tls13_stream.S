// SPDX-License-Identifier: Apache-2.0
#include "tls13_stream_abi.inc"

.section .text.tls13_stream,"ax"
.balign 4
.global k18_tls13_stream_init
.type k18_tls13_stream_init,%function
k18_tls13_stream_init:
    cbz     x0, .Lstream_arg_init
    tst     x0, #7
    b.ne    .Lstream_arg_init
    mov     x9, #K18_TLS13_STREAM_STATE_BYTES
    adds    x10, x0, x9
    b.cs    .Lstream_arg_init
    mov     x11, xzr
.Lstream_init_zero:
    cmp     x11, x9
    b.hs    .Lstream_init_done
    strb    wzr, [x0, x11]
    add     x11, x11, #1
    b       .Lstream_init_zero
.Lstream_init_done:
    ldr     x9, =K18_TLS13_STREAM_MAGIC_VALUE
    str     x9, [x0, #K18_TLS13_STREAM_MAGIC]
    mov     x0, #K18_TLS13_STREAM_INCOMPLETE
    ret
.Lstream_arg_init:
    mov     x0, #K18_TLS13_STREAM_ERR_ARGUMENT
    ret
.size k18_tls13_stream_init, .-k18_tls13_stream_init

.balign 4
.global k18_tls13_stream_feed
.type k18_tls13_stream_feed,%function
k18_tls13_stream_feed:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                  // Caller state.
    mov     x20, x1                  // Arbitrary TCP byte chunk.
    mov     x21, x2                  // Chunk length.
    mov     x22, x3                  // Result descriptor.
    cbz     x19, .Lstream_arg
    cbz     x22, .Lstream_arg
    tst     x19, #7
    b.ne    .Lstream_arg
    tst     x22, #7
    b.ne    .Lstream_arg
    mov     x9, #K18_TLS13_STREAM_STATE_BYTES
    adds    x10, x19, x9
    b.cs    .Lstream_arg
    adds    x11, x22, #K18_TLS13_STREAM_RESULT_BYTES
    b.cs    .Lstream_arg
    cmp     x19, x11
    b.hs    .Lstream_state_result_disjoint
    cmp     x22, x10
    b.lo    .Lstream_overlap
.Lstream_state_result_disjoint:
    cbz     x21, .Lstream_input_state_disjoint
    cbz     x20, .Lstream_arg
    adds    x24, x20, x21
    b.cs    .Lstream_arg
    cmp     x19, x24
    b.hs    .Lstream_input_state_disjoint
    cmp     x20, x10
    b.lo    .Lstream_overlap
.Lstream_input_state_disjoint:
    cbz     x21, .Lstream_input_result_disjoint
    cmp     x22, x24
    b.hs    .Lstream_input_result_disjoint
    cmp     x20, x11
    b.lo    .Lstream_overlap
.Lstream_input_result_disjoint:
    ldr     x9, [x19, #K18_TLS13_STREAM_MAGIC]
    ldr     x10, =K18_TLS13_STREAM_MAGIC_VALUE
    cmp     x9, x10
    b.ne    .Lstream_state_error
    ldr     x23, [x19, #K18_TLS13_STREAM_USED]
    ldr     x24, [x19, #K18_TLS13_STREAM_NEED]
    mov     x9, #K18_TLS13_STREAM_MAX_WIRE
    cmp     x23, x9
    b.hi    .Lstream_state_error
    cbz     x24, .Lstream_need_unknown
    cmp     x24, #K18_TLS13_STREAM_HEADER_BYTES
    b.lo    .Lstream_state_error
    mov     x9, #K18_TLS13_STREAM_MAX_WIRE
    cmp     x24, x9
    b.hi    .Lstream_state_error
    cmp     x23, x24
    b.eq    .Lstream_busy
    b.hi    .Lstream_state_error
    b       .Lstream_state_valid
.Lstream_need_unknown:
    cmp     x23, #K18_TLS13_STREAM_HEADER_BYTES
    b.hs    .Lstream_state_error
.Lstream_state_valid:
    mov     x25, xzr                // Consumed input bytes.
    add     x26, x19, #K18_TLS13_STREAM_BUFFER
    cbz     x24, .Lstream_state_ready
    cmp     x23, #K18_TLS13_STREAM_HEADER_BYTES
    b.lo    .Lstream_state_error
    // The fixed buffer is caller-owned, so recheck its stored framing metadata
    // on every call before using the persisted expected length.
    ldrb    w9, [x26]
    cmp     w9, #20
    b.lo    .Lstream_state_error
    cmp     w9, #23
    b.hi    .Lstream_state_error
    // TLS 1.3 requires receivers to ignore legacy_record_version.
    ldrb    w9, [x26, #3]
    ldrb    w10, [x26, #4]
    lsl     w9, w9, #8
    orr     w9, w9, w10
    sub     x10, x24, #K18_TLS13_STREAM_HEADER_BYTES
    cmp     x9, x10
    b.ne    .Lstream_state_error
.Lstream_state_ready:
    cbz     x21, .Lstream_incomplete
.Lstream_copy_loop:
    cmp     x25, x21
    b.hs    .Lstream_incomplete
    ldrb    w9, [x20, x25]
    strb    w9, [x26, x23]
    add     x23, x23, #1
    add     x25, x25, #1
    str     x23, [x19, #K18_TLS13_STREAM_USED]
    cmp     x23, #K18_TLS13_STREAM_HEADER_BYTES
    b.ne    .Lstream_after_header
    cbnz    x24, .Lstream_after_header
    // Validate the complete five-byte TLS header before trusting its length.
    ldrb    w9, [x26]
    cmp     w9, #20
    b.lo    .Lstream_bad_header
    cmp     w9, #23
    b.hi    .Lstream_bad_header
    // Do not interpret legacy_record_version; the TLS connection validates
    // record semantics after framing and RFC 9846 requires ignoring this field.
    ldrb    w9, [x26, #3]
    ldrb    w10, [x26, #4]
    lsl     w9, w9, #8
    orr     w9, w9, w10
    mov     w10, #K18_TLS13_STREAM_MAX_CIPHERTEXT
    cmp     w9, w10
    b.hi    .Lstream_bad_limit
    add     x24, x9, #K18_TLS13_STREAM_HEADER_BYTES
    str     x24, [x19, #K18_TLS13_STREAM_NEED]
.Lstream_after_header:
    cbz     x24, .Lstream_copy_loop
    cmp     x23, x24
    b.lo    .Lstream_copy_loop
    // Exactly one complete record is returned; any input suffix is unconsumed.
    str     w25, [x22, #K18_TLS13_STREAM_RESULT_CONSUMED]
    str     w24, [x22, #K18_TLS13_STREAM_RESULT_LENGTH]
    str     x26, [x22, #K18_TLS13_STREAM_RESULT_RECORD]
    str     xzr, [x22, #K18_TLS13_STREAM_RESULT_RESERVED]
    mov     x0, #K18_TLS13_STREAM_READY
    b       .Lstream_return
.Lstream_incomplete:
    str     w25, [x22, #K18_TLS13_STREAM_RESULT_CONSUMED]
    str     wzr, [x22, #K18_TLS13_STREAM_RESULT_LENGTH]
    str     xzr, [x22, #K18_TLS13_STREAM_RESULT_RECORD]
    str     xzr, [x22, #K18_TLS13_STREAM_RESULT_RESERVED]
    mov     x0, #K18_TLS13_STREAM_INCOMPLETE
    b       .Lstream_return
.Lstream_bad_header:
    mov     x0, #K18_TLS13_STREAM_ERR_FORMAT
    b       .Lstream_reset_error
.Lstream_bad_limit:
    mov     x0, #K18_TLS13_STREAM_ERR_LIMIT
.Lstream_reset_error:
    mov     x9, x23
    add     x10, x19, #K18_TLS13_STREAM_BUFFER
.Lstream_wipe_error:
    cbz     x9, .Lstream_reset_done
    strb    wzr, [x10], #1
    sub     x9, x9, #1
    b       .Lstream_wipe_error
.Lstream_reset_done:
    stp     xzr, xzr, [x19, #K18_TLS13_STREAM_USED]
    b       .Lstream_return
.Lstream_arg:
    mov     x0, #K18_TLS13_STREAM_ERR_ARGUMENT
    b       .Lstream_return
.Lstream_overlap:
    mov     x0, #K18_TLS13_STREAM_ERR_OVERLAP
    b       .Lstream_return
.Lstream_busy:
    mov     x0, #K18_TLS13_STREAM_ERR_BUSY
    b       .Lstream_return
.Lstream_state_error:
    mov     x0, #K18_TLS13_STREAM_ERR_STATE
.Lstream_return:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.size k18_tls13_stream_feed, .-k18_tls13_stream_feed

.balign 4
.global k18_tls13_stream_release
.type k18_tls13_stream_release,%function
k18_tls13_stream_release:
    cbz     x0, .Lstream_release_arg
    tst     x0, #7
    b.ne    .Lstream_release_arg
    mov     x11, #K18_TLS13_STREAM_STATE_BYTES
    adds    x12, x0, x11
    b.cs    .Lstream_release_arg
    ldr     x9, [x0, #K18_TLS13_STREAM_MAGIC]
    ldr     x10, =K18_TLS13_STREAM_MAGIC_VALUE
    cmp     x9, x10
    b.ne    .Lstream_release_state
    ldr     x9, [x0, #K18_TLS13_STREAM_USED]
    ldr     x10, [x0, #K18_TLS13_STREAM_NEED]
    cbz     x10, .Lstream_release_state
    mov     x11, #K18_TLS13_STREAM_MAX_WIRE
    cmp     x9, x11
    b.hi    .Lstream_release_state
    cmp     x10, #K18_TLS13_STREAM_HEADER_BYTES
    b.lo    .Lstream_release_state
    cmp     x10, x11
    b.hi    .Lstream_release_state
    cmp     x9, x10
    b.ne    .Lstream_release_state
    add     x11, x0, #K18_TLS13_STREAM_BUFFER
.Lstream_release_wipe:
    cbz     x9, .Lstream_release_done
    strb    wzr, [x11], #1
    sub     x9, x9, #1
    b       .Lstream_release_wipe
.Lstream_release_done:
    stp     xzr, xzr, [x0, #K18_TLS13_STREAM_USED]
    mov     x0, #K18_TLS13_STREAM_INCOMPLETE
    ret
.Lstream_release_arg:
    mov     x0, #K18_TLS13_STREAM_ERR_ARGUMENT
    ret
.Lstream_release_state:
    mov     x0, #K18_TLS13_STREAM_ERR_STATE
    ret
.size k18_tls13_stream_release, .-k18_tls13_stream_release

.section .note.GNU-stack,"",%progbits
