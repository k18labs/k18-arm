// SPDX-License-Identifier: Apache-2.0
#include "net_tcp_abi.inc"
#include "net_udp_abi.inc"

.section .text.net_tcp,"ax"
.balign 4

// x0=validated IP view, x1=TCP segment, x2=aligned 40-byte output.
.global k18_net_tcp_parse
.type k18_net_tcp_parse,%function
k18_net_tcp_parse:
    stp     x29, x30, [sp, #-160]!
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    add     x28, sp, #96
    cbz     x19, .Ltcp_parse_argument
    cbz     x20, .Ltcp_parse_argument
    cbz     x21, .Ltcp_parse_argument
    tst     x19, #7
    b.ne    .Ltcp_parse_argument
    tst     x21, #7
    b.ne    .Ltcp_parse_argument
    adds    x9, x19, #K18_NET_IP_OUT_BYTES
    b.cs    .Ltcp_parse_argument
    mov     x26, x9                         // end of IP view
    adds    x10, x21, #K18_TCP_OUT_BYTES
    b.cs    .Ltcp_parse_argument
    mov     x25, x10                         // end of output record
    cmp     x21, x9
    b.hs    .Ltcp_parse_view_disjoint
    cmp     x19, x10
    b.lo    .Ltcp_parse_argument
.Ltcp_parse_view_disjoint:
    ldrb    w9, [x19, #K18_NET_IP_OUT_FAMILY]
    cmp     w9, #4
    b.eq    .Ltcp_parse_family4
    cmp     w9, #6
    b.ne    .Ltcp_parse_unsupported
    mov     x23, #6
    mov     x24, #40
    b       .Ltcp_parse_family_ok
.Ltcp_parse_family4:
    mov     x23, #4
    mov     x24, #20
.Ltcp_parse_family_ok:
    ldrb    w9, [x19, #K18_NET_IP_OUT_PROTOCOL]
    cmp     w9, #6
    b.ne    .Ltcp_parse_unsupported
    ldrh    w9, [x19, #K18_NET_IP_OUT_HEADER]
    cmp     w9, w24
    b.ne    .Ltcp_parse_argument
    ldr     x22, [x19, #K18_NET_IP_OUT_LENGTH]
    cmp     x22, #K18_TCP_MIN_HEADER
    b.lo    .Ltcp_parse_length
    mov     x9, #K18_TCP_MAX_BYTES
    cmp     x22, x9
    b.hi    .Ltcp_parse_length
    ldr     w9, [x19, #K18_NET_IP_OUT_TOTAL]
    uxtw    x9, w9
    add     x10, x22, x24
    cmp     x9, x10
    b.ne    .Ltcp_parse_argument
    ldr     x11, [x19, #K18_NET_IP_OUT_PAYLOAD]
    cmp     x11, x20
    b.ne    .Ltcp_parse_argument
    adds    x12, x20, x22
    b.cs    .Ltcp_parse_argument
    // Segment must be disjoint from the view and output records.
    cmp     x20, x26
    b.hs    .Ltcp_parse_segment_view_disjoint
    cmp     x19, x12
    b.lo    .Ltcp_parse_argument
.Ltcp_parse_segment_view_disjoint:
    cmp     x20, x25
    b.hs    .Ltcp_parse_segment_output_disjoint
    cmp     x21, x12
    b.lo    .Ltcp_parse_argument
.Ltcp_parse_segment_output_disjoint:
    // Data offset and reserved bits are checked before reading any options.
    ldrb    w9, [x20, #12]
    tst     w9, #0x0e
    b.ne    .Ltcp_parse_format
    lsr     w10, w9, #4
    lsl     x24, x10, #2
    cmp     x24, #K18_TCP_MIN_HEADER
    b.lo    .Ltcp_parse_format
    cmp     x24, #K18_TCP_MAX_HEADER
    b.hi    .Ltcp_parse_format
    cmp     x24, x22
    b.hi    .Ltcp_parse_length
    // Stage the fixed header fields privately until options and checksum pass.
    stp     xzr, xzr, [x28]
    stp     xzr, xzr, [x28, #16]
    stp     xzr, xzr, [x28, #32]
    mov     w25, wzr                        // decoded flags
    and     w10, w9, #1                    // NS flag
    lsl     w10, w10, #8
    ldrb    w11, [x20, #13]
    orr     w25, w10, w11
    ldrb    w9, [x20, #0]
    ldrb    w10, [x20, #1]
    orr     w9, w10, w9, lsl #8
    strh    w9, [x28, #K18_TCP_OUT_SOURCE_PORT]
    ldrb    w9, [x20, #2]
    ldrb    w10, [x20, #3]
    orr     w9, w10, w9, lsl #8
    strh    w9, [x28, #K18_TCP_OUT_DEST_PORT]
    ldrb    w9, [x20, #4]
    ldrb    w10, [x20, #5]
    ldrb    w11, [x20, #6]
    ldrb    w12, [x20, #7]
    orr     w9, w10, w9, lsl #8
    orr     w9, w11, w9, lsl #8
    orr     w9, w12, w9, lsl #8
    str     w9, [x28, #K18_TCP_OUT_SEQUENCE]
    ldrb    w9, [x20, #8]
    ldrb    w10, [x20, #9]
    ldrb    w11, [x20, #10]
    ldrb    w12, [x20, #11]
    orr     w9, w10, w9, lsl #8
    orr     w9, w11, w9, lsl #8
    orr     w9, w12, w9, lsl #8
    str     w9, [x28, #K18_TCP_OUT_ACK_NUMBER]
    strh    w24, [x28, #K18_TCP_OUT_HEADER_BYTES]
    strh    w25, [x28, #K18_TCP_OUT_FLAGS]
    ldrb    w9, [x20, #14]
    ldrb    w10, [x20, #15]
    orr     w9, w10, w9, lsl #8
    strh    w9, [x28, #K18_TCP_OUT_WINDOW]
    ldrb    w9, [x20, #18]
    ldrb    w10, [x20, #19]
    orr     w9, w10, w9, lsl #8
    strh    w9, [x28, #K18_TCP_OUT_URGENT]
    add     x9, x20, x24
    str     x9, [x28, #K18_TCP_OUT_PAYLOAD]
    sub     x9, x22, x24
    str     x9, [x28, #K18_TCP_OUT_PAYLOAD_LENGTH]

    // Validate the bounded option sequence, retaining only one MSS value.
    add     x26, x20, #K18_TCP_MIN_HEADER
    add     x27, x20, x24
.Ltcp_parse_option_loop:
    cmp     x26, x27
    b.hs    .Ltcp_parse_options_done
    ldrb    w9, [x26]
    cbz     w9, .Ltcp_parse_options_done     // EOL; remaining pad is ignored
    cmp     w9, #1
    b.eq    .Ltcp_parse_option_nop
    sub     x10, x27, x26
    cmp     x10, #2
    b.lo    .Ltcp_parse_format
    ldrb    w11, [x26, #1]
    cmp     w11, #2
    b.lo    .Ltcp_parse_format
    add     x12, x26, x11
    cmp     x12, x27
    b.hi    .Ltcp_parse_format
    cmp     w9, #2
    b.eq    .Ltcp_parse_mss
    mov     x26, x12
    b       .Ltcp_parse_option_loop
.Ltcp_parse_option_nop:
    add     x26, x26, #1
    b       .Ltcp_parse_option_loop
.Ltcp_parse_mss:
    cmp     w11, #4
    b.ne    .Ltcp_parse_format
    tbz     w25, #1, .Ltcp_parse_format       // MSS is valid only in SYN
    ldrb    w9, [x28, #K18_TCP_OUT_MSS_PRESENT]
    cbnz    w9, .Ltcp_parse_format
    ldrb    w9, [x26, #2]
    ldrb    w10, [x26, #3]
    orr     w9, w10, w9, lsl #8
    cbz     w9, .Ltcp_parse_format
    strh    w9, [x28, #K18_TCP_OUT_MSS]
    mov     w9, #1
    strb    w9, [x28, #K18_TCP_OUT_MSS_PRESENT]
    mov     x26, x12
    b       .Ltcp_parse_option_loop
.Ltcp_parse_options_done:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    mov     x3, #6
    bl      k18_net_transport_checksum
    cbnz    x1, .Ltcp_parse_argument
    cbnz    x0, .Ltcp_parse_checksum
    // Copy from the private staging record only after complete validation.
    mov     x9, #0
.Ltcp_parse_publish:
    ldrb    w10, [x28, x9]
    strb    w10, [x21, x9]
    add     x9, x9, #1
    cmp     x9, #K18_TCP_OUT_BYTES
    b.lo    .Ltcp_parse_publish
    mov     x0, #K18_TCP_ERR_OK
    b       .Ltcp_parse_return
.Ltcp_parse_argument:
    mov     x0, #K18_TCP_ERR_ARGUMENT
    b       .Ltcp_parse_return
.Ltcp_parse_length:
    mov     x0, #K18_TCP_ERR_LENGTH
    b       .Ltcp_parse_return
.Ltcp_parse_format:
    mov     x0, #K18_TCP_ERR_FORMAT
    b       .Ltcp_parse_return
.Ltcp_parse_checksum:
    mov     x0, #K18_TCP_ERR_CHECKSUM
    b       .Ltcp_parse_return
.Ltcp_parse_unsupported:
    mov     x0, #K18_TCP_ERR_UNSUPPORTED
.Ltcp_parse_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret

// x0=address tuple, x1=build arguments, x2=payload, x3=payload bytes,
// x4=destination buffer, x5=capacity. Input and output spans must be disjoint.
.global k18_net_tcp_build
.type k18_net_tcp_build,%function
k18_net_tcp_build:
    stp     x29, x30, [sp, #-160]!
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
    mov     x24, x5
    cbz     x19, .Ltcp_build_argument
    cbz     x20, .Ltcp_build_argument
    cbz     x23, .Ltcp_build_argument
    tst     x19, #7
    b.ne    .Ltcp_build_argument
    tst     x20, #7
    b.ne    .Ltcp_build_argument
    adds    x9, x19, #K18_NET_IP_OUT_BYTES
    b.cs    .Ltcp_build_argument
    mov     x25, x9                         // tuple end
    adds    x9, x20, #K18_TCP_BUILD_ARGS_BYTES
    b.cs    .Ltcp_build_argument
    mov     x26, x9                         // args end
    ldrb    w9, [x19, #K18_NET_IP_OUT_FAMILY]
    cmp     w9, #4
    b.eq    .Ltcp_build_v4
    cmp     w9, #6
    b.ne    .Ltcp_build_unsupported
    mov     x27, #6
    mov     x28, #40
    b       .Ltcp_build_family_ok
.Ltcp_build_v4:
    mov     x27, #4
    mov     x28, #20
.Ltcp_build_family_ok:
    ldrb    w9, [x19, #K18_NET_IP_OUT_PROTOCOL]
    cmp     w9, #6
    b.ne    .Ltcp_build_unsupported
    ldrh    w9, [x19, #K18_NET_IP_OUT_HEADER]
    cmp     w9, w28
    b.ne    .Ltcp_build_format
    ldrh    w9, [x20, #K18_TCP_BUILD_FLAGS]
    mov     w10, #K18_TCP_FLAG_MASK
    bic     w10, w9, w10
    cbnz    w10, .Ltcp_build_format
    mov     w27, w9                         // flags
    ldrh    w9, [x20, #K18_TCP_BUILD_URGENT]
    tbz     w27, #5, .Ltcp_build_no_urgent
    cbz     w9, .Ltcp_build_format
    b       .Ltcp_build_urgent_ok
.Ltcp_build_no_urgent:
    cbnz    w9, .Ltcp_build_format
.Ltcp_build_urgent_ok:
    // Reserved bytes in the caller's fixed ABI must remain zero.
    ldrh    w9, [x20, #18]
    cbnz    w9, .Ltcp_build_format
    ldr     w9, [x20, #20]
    cbnz    w9, .Ltcp_build_format
    adds    x28, x22, #K18_TCP_MIN_HEADER
    b.cs    .Ltcp_build_length
    mov     x9, #K18_TCP_MAX_BYTES
    cmp     x28, x9
    b.hi    .Ltcp_build_length
    cmp     x24, x28
    b.lo    .Ltcp_build_capacity
    cbz     x22, .Ltcp_build_payload_empty
    cbz     x21, .Ltcp_build_argument
    adds    x10, x21, x22
    b.cs    .Ltcp_build_argument
    b       .Ltcp_build_payload_checked
.Ltcp_build_payload_empty:
    mov     x10, x21
.Ltcp_build_payload_checked:
    adds    x11, x23, x28
    b.cs    .Ltcp_build_argument
    // Output cannot overwrite the address tuple, build args, or payload.
    cmp     x23, x25
    b.hs    .Ltcp_build_tuple_disjoint
    cmp     x19, x11
    b.lo    .Ltcp_build_argument
.Ltcp_build_tuple_disjoint:
    cmp     x23, x26
    b.hs    .Ltcp_build_args_disjoint
    cmp     x20, x11
    b.lo    .Ltcp_build_argument
.Ltcp_build_args_disjoint:
    cbz     x22, .Ltcp_build_output_checked
    cmp     x23, x10
    b.hs    .Ltcp_build_output_checked
    cmp     x21, x11
    b.lo    .Ltcp_build_argument
.Ltcp_build_output_checked:
    // Header fields are emitted bytewise, supporting unaligned output buffers.
    ldrh    w9, [x20, #K18_TCP_BUILD_SOURCE_PORT]
    lsr     w10, w9, #8
    strb    w10, [x23, #0]
    strb    w9, [x23, #1]
    ldrh    w9, [x20, #K18_TCP_BUILD_DEST_PORT]
    lsr     w10, w9, #8
    strb    w10, [x23, #2]
    strb    w9, [x23, #3]
    ldr     w9, [x20, #K18_TCP_BUILD_SEQUENCE]
    lsr     w10, w9, #24
    strb    w10, [x23, #4]
    lsr     w10, w9, #16
    strb    w10, [x23, #5]
    lsr     w10, w9, #8
    strb    w10, [x23, #6]
    strb    w9, [x23, #7]
    ldr     w9, [x20, #K18_TCP_BUILD_ACK_NUMBER]
    lsr     w10, w9, #24
    strb    w10, [x23, #8]
    lsr     w10, w9, #16
    strb    w10, [x23, #9]
    lsr     w10, w9, #8
    strb    w10, [x23, #10]
    strb    w9, [x23, #11]
    mov     w10, #0x50
    ubfx    w11, w27, #8, #1
    orr     w10, w10, w11
    strb    w10, [x23, #12]
    strb    w27, [x23, #13]
    ldrh    w9, [x20, #K18_TCP_BUILD_WINDOW]
    lsr     w10, w9, #8
    strb    w10, [x23, #14]
    strb    w9, [x23, #15]
    strb    wzr, [x23, #16]
    strb    wzr, [x23, #17]
    ldrh    w9, [x20, #K18_TCP_BUILD_URGENT]
    lsr     w10, w9, #8
    strb    w10, [x23, #18]
    strb    w9, [x23, #19]
    mov     x9, #0
.Ltcp_build_copy_payload:
    cmp     x9, x22
    b.hs    .Ltcp_build_checksum
    ldrb    w10, [x21, x9]
    add     x11, x23, #K18_TCP_MIN_HEADER
    strb    w10, [x11, x9]
    add     x9, x9, #1
    b       .Ltcp_build_copy_payload
.Ltcp_build_checksum:
    mov     x0, x19
    mov     x1, x23
    mov     x2, x28
    mov     x3, #6
    bl      k18_net_transport_checksum
    cbnz    x1, .Ltcp_build_checksum_error
    lsr     w9, w0, #8
    strb    w9, [x23, #16]
    strb    w0, [x23, #17]
    mov     x0, #K18_TCP_ERR_OK
    mov     x1, x28
    b       .Ltcp_build_return
.Ltcp_build_argument:
    mov     x0, #K18_TCP_ERR_ARGUMENT
    mov     x1, xzr
    b       .Ltcp_build_return
.Ltcp_build_length:
    mov     x0, #K18_TCP_ERR_LENGTH
    mov     x1, xzr
    b       .Ltcp_build_return
.Ltcp_build_capacity:
    mov     x0, #K18_TCP_ERR_CAPACITY
    mov     x1, xzr
    b       .Ltcp_build_return
.Ltcp_build_format:
    mov     x0, #K18_TCP_ERR_FORMAT
    mov     x1, xzr
    b       .Ltcp_build_return
.Ltcp_build_unsupported:
    mov     x0, #K18_TCP_ERR_UNSUPPORTED
    mov     x1, xzr
    b       .Ltcp_build_return
.Ltcp_build_checksum_error:
    mov     x0, #K18_TCP_ERR_CHECKSUM
    mov     x1, xzr
.Ltcp_build_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
