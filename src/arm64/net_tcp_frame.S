// SPDX-License-Identifier: Apache-2.0
#include "net_tcp_frame_abi.inc"

.section .text.net_tcp_frame,"ax"
.balign 4

// Build an IPv4 TCP segment into caller scratch, then publish its complete
// Ethernet/IP prefix and segment only after all validation/checksums succeed.
.global k18_net_tcp_frame4_build
.type k18_net_tcp_frame4_build,%function
k18_net_tcp_frame4_build:
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                  // address record
    mov     x20, x1                  // TCP arguments
    mov     x21, x2                  // payload
    mov     x22, x3                  // payload bytes
    mov     x23, x4                  // output frame
    mov     x24, x5                  // output capacity
    mov     x25, x6                  // temporary TCP segment
    mov     x26, x7                  // temp capacity

    cbz     x19, .Lframe_argument
    cbz     x20, .Lframe_argument
    cbz     x23, .Lframe_argument
    cbz     x25, .Lframe_argument
    tst     x19, #7
    b.ne    .Lframe_argument
    tst     x20, #7
    b.ne    .Lframe_argument
    adds    x9, x19, #K18_TCP_FRAME_ADDR_BYTES
    b.cs    .Lframe_argument
    mov     x17, x9                  // preserve validated metadata end
    adds    x10, x20, #K18_TCP_BUILD_ARGS_BYTES
    b.cs    .Lframe_argument
    mov     x18, x10                 // preserve validated args end

    mov     x9, #K18_TCP_FRAME_MAX_PAYLOAD
    cmp     x22, x9
    b.hi    .Lframe_length
    cbz     x22, .Lframe_payload_empty
    cbz     x21, .Lframe_argument
    adds    x11, x21, x22
    b.cs    .Lframe_argument
.Lframe_payload_empty:
    add     x27, x22, #K18_TCP_FRAME_HEADER_BYTES // complete Ethernet frame
    add     x28, x22, #K18_TCP_FRAME_TCP_BYTES    // TCP scratch segment
    cmp     x24, x27
    b.lo    .Lframe_capacity
    cmp     x26, x28
    b.lo    .Lframe_capacity
    adds    x12, x23, x27
    b.cs    .Lframe_argument
    adds    x13, x25, x28
    b.cs    .Lframe_argument

    // Output and temporary spans may not overlap metadata or TCP arguments.
    cmp     x23, x17
    b.hs    .Lframe_out_addr_disjoint
    cmp     x19, x12
    b.lo    .Lframe_argument
.Lframe_out_addr_disjoint:
    cmp     x23, x18
    b.hs    .Lframe_out_args_disjoint
    cmp     x20, x12
    b.lo    .Lframe_argument
.Lframe_out_args_disjoint:
    cmp     x25, x17
    b.hs    .Lframe_tmp_addr_disjoint
    cmp     x19, x13
    b.lo    .Lframe_argument
.Lframe_tmp_addr_disjoint:
    cmp     x25, x18
    b.hs    .Lframe_tmp_args_disjoint
    cmp     x20, x13
    b.lo    .Lframe_argument
.Lframe_tmp_args_disjoint:
    cmp     x23, x13
    b.hs    .Lframe_out_tmp_disjoint
    cmp     x25, x12
    b.lo    .Lframe_argument
.Lframe_out_tmp_disjoint:
    cbz     x22, .Lframe_payload_disjoint
    cmp     x23, x21
    b.hs    .Lframe_out_payload_disjoint
    cmp     x21, x12
    b.lo    .Lframe_argument
.Lframe_out_payload_disjoint:
    cmp     x25, x11
    b.hs    .Lframe_payload_disjoint
    cmp     x21, x13
    b.lo    .Lframe_argument
.Lframe_payload_disjoint:

    // Validate the fixed address tuple before using it or modifying scratch.
    ldrh    w9, [x19, #K18_TCP_FRAME_ADDR_RESERVED]
    cbnz    w9, .Lframe_format
    ldrb    w9, [x19, #K18_TCP_FRAME_ADDR_TTL]
    cbz     w9, .Lframe_format
    ldrb    w9, [x19, #K18_TCP_FRAME_ADDR_SRC_MAC]
    tst     w9, #1
    b.ne    .Lframe_format
    ldrb    w10, [x19, #K18_TCP_FRAME_ADDR_DST_MAC]
    tst     w10, #1
    b.ne    .Lframe_format
    mov     x11, xzr
    mov     x12, xzr
    mov     x13, xzr
.Lframe_mac_check:
    ldrb    w14, [x19, x13]
    orr     x11, x11, x14
    add     x15, x19, #K18_TCP_FRAME_ADDR_DST_MAC
    ldrb    w14, [x15, x13]
    orr     x12, x12, x14
    add     x13, x13, #1
    cmp     x13, #6
    b.lo    .Lframe_mac_check
    cbz     x11, .Lframe_format
    cbz     x12, .Lframe_format
    ldrb    w9, [x19, #K18_TCP_FRAME_ADDR_SRC_MAC]
    tst     w9, #1
    b.ne    .Lframe_format
    ldrb    w9, [x19, #K18_TCP_FRAME_ADDR_DST_MAC]
    tst     w9, #1
    b.ne    .Lframe_format
    // Both IPv4 endpoints must be nonzero unicast addresses.
    ldrb    w9, [x19, #K18_TCP_FRAME_ADDR_SRC_IP]
    cbz     w9, .Lframe_format
    cmp     w9, #224
    b.hs    .Lframe_format
    ldrb    w9, [x19, #K18_TCP_FRAME_ADDR_DST_IP]
    cbz     w9, .Lframe_format
    cmp     w9, #224
    b.hs    .Lframe_format

    // Create the exact IPv4 tuple consumed by the existing TCP checksum path.
    add     x9, sp, #112
    stp     xzr, xzr, [x9]
    stp     xzr, xzr, [x9, #16]
    stp     xzr, xzr, [x9, #32]
    stp     xzr, xzr, [x9, #48]
    mov     w10, #4
    strb    w10, [x9, #K18_NET_IP_OUT_FAMILY]
    mov     w10, #6
    strb    w10, [x9, #K18_NET_IP_OUT_PROTOCOL]
    mov     w10, #20
    strh    w10, [x9, #K18_NET_IP_OUT_HEADER]
    add     x10, x22, #40
    str     w10, [x9, #K18_NET_IP_OUT_TOTAL]
    str     x21, [x9, #K18_NET_IP_OUT_PAYLOAD]
    str     x22, [x9, #K18_NET_IP_OUT_LENGTH]
    add     x10, x9, #K18_NET_IP_OUT_SOURCE
    add     x11, x19, #K18_TCP_FRAME_ADDR_SRC_IP
    ldr     w12, [x11]
    str     w12, [x10]
    add     x10, x9, #K18_NET_IP_OUT_DEST
    add     x11, x19, #K18_TCP_FRAME_ADDR_DST_IP
    ldr     w12, [x11]
    str     w12, [x10]

    mov     x0, x9
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x25
    mov     x5, x26
    bl      k18_net_tcp_build
    cbnz    x0, .Lframe_tcp_error
    mov     x28, x1

    // Build and checksum an IPv4 header in private stack storage first.
    add     x9, sp, #176
    mov     w10, #0x45
    strb    w10, [x9, #0]
    ldrb    w10, [x19, #K18_TCP_FRAME_ADDR_TOS]
    strb    w10, [x9, #1]
    add     x10, x28, #20
    lsr     w11, w10, #8
    strb    w11, [x9, #2]
    strb    w10, [x9, #3]
    stp     wzr, wzr, [x9, #4]       // identification, flags/fragment set below
    mov     w10, #0x40              // DF, no fragments
    strb    w10, [x9, #6]
    strb    wzr, [x9, #7]
    ldrb    w10, [x19, #K18_TCP_FRAME_ADDR_TTL]
    strb    w10, [x9, #8]
    mov     w10, #6
    strb    w10, [x9, #9]
    strh    wzr, [x9, #10]
    add     x10, x19, #K18_TCP_FRAME_ADDR_SRC_IP
    ldr     w11, [x10]
    str     w11, [x9, #12]
    add     x10, x19, #K18_TCP_FRAME_ADDR_DST_IP
    ldr     w11, [x10]
    str     w11, [x9, #16]
    mov     x0, x9
    mov     x1, #K18_TCP_FRAME_IP_BYTES
    bl      k18_net_checksum
    cbnz    x1, .Lframe_checksum
    add     x9, sp, #176
    lsr     w10, w0, #8
    strb    w10, [x9, #10]
    strb    w0, [x9, #11]

    // All fallible work is complete. Publish Ethernet, IPv4, then TCP bytes.
    mov     x10, #0
.Lframe_copy_mac:
    add     x11, x19, #K18_TCP_FRAME_ADDR_DST_MAC
    ldrb    w12, [x11, x10]
    strb    w12, [x23, x10]
    add     x11, x19, #K18_TCP_FRAME_ADDR_SRC_MAC
    ldrb    w12, [x11, x10]
    add     x13, x10, #6
    strb    w12, [x23, x13]
    add     x10, x10, #1
    cmp     x10, #6
    b.lo    .Lframe_copy_mac
    mov     w10, #8
    strb    w10, [x23, #12]
    strb    wzr, [x23, #13]
    mov     x10, #0
.Lframe_copy_ip:
    ldrb    w11, [x9, x10]
    add     x12, x23, #K18_TCP_FRAME_ETH_BYTES
    strb    w11, [x12, x10]
    add     x10, x10, #1
    cmp     x10, #K18_TCP_FRAME_IP_BYTES
    b.lo    .Lframe_copy_ip
    mov     x10, #0
.Lframe_copy_tcp:
    ldrb    w11, [x25, x10]
    add     x12, x23, #34
    strb    w11, [x12, x10]
    add     x10, x10, #1
    cmp     x10, x28
    b.lo    .Lframe_copy_tcp
    mov     x0, #K18_TCP_FRAME_OK
    add     x1, x22, #K18_TCP_FRAME_HEADER_BYTES
    b       .Lframe_return

.Lframe_tcp_error:
    cmp     x0, #K18_TCP_ERR_ARGUMENT
    b.eq    .Lframe_argument
    cmp     x0, #K18_TCP_ERR_LENGTH
    b.eq    .Lframe_length
    cmp     x0, #K18_TCP_ERR_FORMAT
    b.eq    .Lframe_format
    cmp     x0, #K18_TCP_ERR_CAPACITY
    b.eq    .Lframe_capacity
    cmp     x0, #K18_TCP_ERR_CHECKSUM
    b.eq    .Lframe_checksum
    b       .Lframe_argument
.Lframe_checksum:
    mov     x0, #K18_TCP_FRAME_CHECKSUM
    mov     x1, xzr
    b       .Lframe_return
.Lframe_argument:
    mov     x0, #K18_TCP_FRAME_ARGUMENT
    mov     x1, xzr
    b       .Lframe_return
.Lframe_length:
    mov     x0, #K18_TCP_FRAME_LENGTH
    mov     x1, xzr
    b       .Lframe_return
.Lframe_format:
    mov     x0, #K18_TCP_FRAME_FORMAT
    mov     x1, xzr
    b       .Lframe_return
.Lframe_capacity:
    mov     x0, #K18_TCP_FRAME_CAPACITY
    mov     x1, xzr
.Lframe_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret
.size k18_net_tcp_frame4_build, .-k18_net_tcp_frame4_build

.section .note.GNU-stack,"",%progbits
