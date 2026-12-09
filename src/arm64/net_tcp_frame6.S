// SPDX-License-Identifier: Apache-2.0
#include "net_tcp_frame_abi.inc"

.section .text.net_tcp_frame6,"ax"
.balign 4

// Build an IPv6 TCP segment into caller scratch and publish only after every
// validation and checksum operation succeeds. See net_tcp_frame_abi.inc.
.global k18_net_tcp_frame6_build
.type k18_net_tcp_frame6_build,%function
k18_net_tcp_frame6_build:
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                  // address tuple
    mov     x20, x1                  // TCP arguments
    mov     x21, x2                  // payload
    mov     x22, x3                  // payload bytes
    mov     x23, x4                  // output frame
    mov     x24, x5                  // output capacity
    mov     x25, x6                  // temporary TCP segment
    mov     x26, x7                  // temporary capacity

    cbz     x19, .Lframe6_argument
    cbz     x20, .Lframe6_argument
    cbz     x23, .Lframe6_argument
    cbz     x25, .Lframe6_argument
    tst     x19, #7
    b.ne    .Lframe6_argument
    tst     x20, #7
    b.ne    .Lframe6_argument
    adds    x9, x19, #K18_TCP_FRAME6_ADDR_BYTES
    b.cs    .Lframe6_argument
    mov     x27, x9
    adds    x9, x20, #K18_TCP_BUILD_ARGS_BYTES
    b.cs    .Lframe6_argument
    mov     x28, x9

    mov     x9, #K18_TCP_FRAME6_MAX_PAYLOAD
    cmp     x22, x9
    b.hi    .Lframe6_length
    ldrh    w9, [x19, #K18_TCP_FRAME6_ADDR_MTU]
    cmp     w9, #1280
    b.lo    .Lframe6_format
    add     w10, w22, #60           // IPv6 header plus fixed TCP header
    cmp     w10, w9
    b.hi    .Lframe6_length
    cbz     x22, .Lframe6_payload_empty
    cbz     x21, .Lframe6_argument
    adds    x9, x21, x22
    b.cs    .Lframe6_argument
    b       .Lframe6_payload_checked
.Lframe6_payload_empty:
    mov     x9, x21
.Lframe6_payload_checked:
    mov     x17, x9                  // payload end
    add     x10, x22, #K18_TCP_FRAME6_HEADER_BYTES
    add     x11, x22, #K18_TCP_FRAME_TCP_BYTES
    cmp     x24, x10
    b.lo    .Lframe6_capacity
    cmp     x26, x11
    b.lo    .Lframe6_capacity
    adds    x12, x23, x10
    b.cs    .Lframe6_argument
    adds    x13, x25, x11
    b.cs    .Lframe6_argument
    mov     x18, x12                 // output end

    // Output and scratch may not alias any input or each other.
    cmp     x23, x27
    b.hs    .Lframe6_out_args
    cmp     x19, x18
    b.lo    .Lframe6_argument
.Lframe6_out_args:
    cmp     x23, x28
    b.hs    .Lframe6_out_payload
    cmp     x20, x18
    b.lo    .Lframe6_argument
.Lframe6_out_payload:
    cbz     x22, .Lframe6_out_tmp
    cmp     x23, x17
    b.hs    .Lframe6_out_tmp
    cmp     x21, x18
    b.lo    .Lframe6_argument
.Lframe6_out_tmp:
    cmp     x25, x27
    b.hs    .Lframe6_tmp_args
    cmp     x19, x13
    b.lo    .Lframe6_argument
.Lframe6_tmp_args:
    cmp     x25, x28
    b.hs    .Lframe6_tmp_payload
    cmp     x20, x13
    b.lo    .Lframe6_argument
.Lframe6_tmp_payload:
    cbz     x22, .Lframe6_output_tmp
    cmp     x25, x17
    b.hs    .Lframe6_output_tmp
    cmp     x21, x13
    b.lo    .Lframe6_argument
.Lframe6_output_tmp:
    cmp     x23, x13
    b.hs    .Lframe6_validate
    cmp     x25, x18
    b.lo    .Lframe6_argument

.Lframe6_validate:
    ldrb    w9, [x19, #K18_TCP_FRAME6_ADDR_HOP_LIMIT]
    cbz     w9, .Lframe6_format
    ldrb    w9, [x19, #K18_TCP_FRAME6_ADDR_SRC_MAC]
    tst     w9, #1
    b.ne    .Lframe6_format
    ldrb    w9, [x19, #K18_TCP_FRAME6_ADDR_DST_MAC]
    tst     w9, #1
    b.ne    .Lframe6_format
    mov     x10, xzr
    mov     x11, xzr
    mov     x12, xzr
.Lframe6_mac_check:
    ldrb    w13, [x19, x12]
    orr     x10, x10, x13
    add     x14, x19, #K18_TCP_FRAME6_ADDR_DST_MAC
    ldrb    w13, [x14, x12]
    orr     x11, x11, x13
    add     x12, x12, #1
    cmp     x12, #6
    b.lo    .Lframe6_mac_check
    cbz     x10, .Lframe6_format
    cbz     x11, .Lframe6_format
    // IPv6 source/destination must be non-unspecified unicast addresses.
    mov     x10, xzr
    mov     x11, xzr
    mov     x12, xzr
.Lframe6_ip_check:
    add     x14, x19, #K18_TCP_FRAME6_ADDR_SRC_IP
    ldrb    w13, [x14, x12]
    orr     x10, x10, x13
    add     x14, x19, #K18_TCP_FRAME6_ADDR_DST_IP
    ldrb    w13, [x14, x12]
    orr     x11, x11, x13
    add     x12, x12, #1
    cmp     x12, #16
    b.lo    .Lframe6_ip_check
    cbz     x10, .Lframe6_format
    cbz     x11, .Lframe6_format
    ldrb    w9, [x19, #K18_TCP_FRAME6_ADDR_SRC_IP]
    cmp     w9, #0xff
    b.eq    .Lframe6_format
    ldrb    w9, [x19, #K18_TCP_FRAME6_ADDR_DST_IP]
    cmp     w9, #0xff
    b.eq    .Lframe6_format

    // TCP builder consumes the common IP view, including IPv6 pseudoheader.
    add     x9, sp, #112
    stp     xzr, xzr, [x9]
    stp     xzr, xzr, [x9, #16]
    stp     xzr, xzr, [x9, #32]
    stp     xzr, xzr, [x9, #48]
    mov     w10, #6
    strb    w10, [x9, #K18_NET_IP_OUT_FAMILY]
    mov     w10, #6
    strb    w10, [x9, #K18_NET_IP_OUT_PROTOCOL]
    mov     w10, #40
    strh    w10, [x9, #K18_NET_IP_OUT_HEADER]
    add     x10, x22, #60
    str     w10, [x9, #K18_NET_IP_OUT_TOTAL]
    str     x21, [x9, #K18_NET_IP_OUT_PAYLOAD]
    str     x22, [x9, #K18_NET_IP_OUT_LENGTH]
    add     x10, x9, #K18_NET_IP_OUT_SOURCE
    add     x11, x19, #K18_TCP_FRAME6_ADDR_SRC_IP
    mov     x12, xzr
.Lframe6_copy_source:
    ldrb    w13, [x11, x12]
    strb    w13, [x10, x12]
    add     x12, x12, #1
    cmp     x12, #16
    b.lo    .Lframe6_copy_source
    add     x10, x9, #K18_NET_IP_OUT_DEST
    add     x11, x19, #K18_TCP_FRAME6_ADDR_DST_IP
    mov     x12, xzr
.Lframe6_copy_dest:
    ldrb    w13, [x11, x12]
    strb    w13, [x10, x12]
    add     x12, x12, #1
    cmp     x12, #16
    b.lo    .Lframe6_copy_dest
    mov     x0, x9
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x25
    mov     x5, x26
    bl      k18_net_tcp_build
    cbnz    x0, .Lframe6_tcp_error
    mov     x28, x1                 // TCP segment bytes

    // Build a fixed IPv6 header (zero flow label, no extension headers).
    add     x9, sp, #176
    ldrb    w10, [x19, #K18_TCP_FRAME6_ADDR_TRAFFIC_CLASS]
    lsr     w11, w10, #4
    orr     w11, w11, #0x60
    strb    w11, [x9, #0]
    lsl     w10, w10, #4
    strb    w10, [x9, #1]
    strb    wzr, [x9, #2]
    strb    wzr, [x9, #3]
    lsr     w10, w28, #8
    strb    w10, [x9, #4]
    strb    w28, [x9, #5]
    mov     w10, #6
    strb    w10, [x9, #6]
    ldrb    w10, [x19, #K18_TCP_FRAME6_ADDR_HOP_LIMIT]
    strb    w10, [x9, #7]
    add     x10, x19, #K18_TCP_FRAME6_ADDR_SRC_IP
    mov     x11, xzr
.Lframe6_header_source:
    ldrb    w12, [x10, x11]
    add     x13, x9, #8
    strb    w12, [x13, x11]
    add     x11, x11, #1
    cmp     x11, #16
    b.lo    .Lframe6_header_source
    add     x10, x19, #K18_TCP_FRAME6_ADDR_DST_IP
    mov     x11, xzr
.Lframe6_header_dest:
    ldrb    w12, [x10, x11]
    add     x13, x9, #24
    strb    w12, [x13, x11]
    add     x11, x11, #1
    cmp     x11, #16
    b.lo    .Lframe6_header_dest

    // Every fallible operation is complete; publish Ethernet, IPv6, TCP.
    mov     x10, xzr
.Lframe6_copy_mac:
    add     x11, x19, #K18_TCP_FRAME6_ADDR_DST_MAC
    ldrb    w12, [x11, x10]
    strb    w12, [x23, x10]
    add     x11, x19, #K18_TCP_FRAME6_ADDR_SRC_MAC
    ldrb    w12, [x11, x10]
    add     x13, x10, #6
    strb    w12, [x23, x13]
    add     x10, x10, #1
    cmp     x10, #6
    b.lo    .Lframe6_copy_mac
    mov     w10, #0x86
    strb    w10, [x23, #12]
    mov     w10, #0xdd
    strb    w10, [x23, #13]
    mov     x10, xzr
.Lframe6_copy_ip:
    ldrb    w11, [x9, x10]
    add     x12, x23, #K18_TCP_FRAME_ETH_BYTES
    strb    w11, [x12, x10]
    add     x10, x10, #1
    cmp     x10, #K18_TCP_FRAME6_IP_BYTES
    b.lo    .Lframe6_copy_ip
    mov     x10, xzr
.Lframe6_copy_tcp:
    ldrb    w11, [x25, x10]
    add     x12, x23, #54
    strb    w11, [x12, x10]
    add     x10, x10, #1
    cmp     x10, x28
    b.lo    .Lframe6_copy_tcp
    mov     x0, #K18_TCP_FRAME_OK
    add     x1, x22, #K18_TCP_FRAME6_HEADER_BYTES
    b       .Lframe6_return

.Lframe6_tcp_error:
    cmp     x0, #K18_TCP_ERR_ARGUMENT
    b.eq    .Lframe6_argument
    cmp     x0, #K18_TCP_ERR_LENGTH
    b.eq    .Lframe6_length
    cmp     x0, #K18_TCP_ERR_FORMAT
    b.eq    .Lframe6_format
    cmp     x0, #K18_TCP_ERR_CAPACITY
    b.eq    .Lframe6_capacity
    cmp     x0, #K18_TCP_ERR_CHECKSUM
    b.eq    .Lframe6_checksum
    b       .Lframe6_argument
.Lframe6_argument:
    mov     x0, #K18_TCP_FRAME_ARGUMENT
    mov     x1, xzr
    b       .Lframe6_return
.Lframe6_length:
    mov     x0, #K18_TCP_FRAME_LENGTH
    mov     x1, xzr
    b       .Lframe6_return
.Lframe6_format:
    mov     x0, #K18_TCP_FRAME_FORMAT
    mov     x1, xzr
    b       .Lframe6_return
.Lframe6_capacity:
    mov     x0, #K18_TCP_FRAME_CAPACITY
    mov     x1, xzr
    b       .Lframe6_return
.Lframe6_checksum:
    mov     x0, #K18_TCP_FRAME_CHECKSUM
    mov     x1, xzr
.Lframe6_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
.size k18_net_tcp_frame6_build, .-k18_net_tcp_frame6_build

.section .note.GNU-stack,"",%progbits
