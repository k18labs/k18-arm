// SPDX-License-Identifier: Apache-2.0
#include "net_udp_abi.inc"

.section .text.net_udp,"ax"
.balign 4

// x0=validated IP view, x1=UDP datagram, x2=24-byte result.
.global k18_net_udp_parse
.type k18_net_udp_parse,%function
k18_net_udp_parse:
    stp     x19, x20, [sp, #-80]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x29, x30, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    cbz     x19, .Ludp_parse_argument
    cbz     x20, .Ludp_parse_argument
    cbz     x21, .Ludp_parse_argument
    tst     x19, #7
    b.ne    .Ludp_parse_argument
    tst     x21, #7
    b.ne    .Ludp_parse_argument
    adds    x9, x19, #K18_NET_IP_OUT_BYTES
    b.cs    .Ludp_parse_argument
    mov     x26, x9
    adds    x10, x21, #K18_UDP_OUT_BYTES
    b.cs    .Ludp_parse_argument
    cmp     x21, x9
    b.hs    .Ludp_parse_view_disjoint
    cmp     x19, x10
    b.lo    .Ludp_parse_argument
.Ludp_parse_view_disjoint:
    ldrb    w9, [x19, #K18_NET_IP_OUT_FAMILY]
    cmp     w9, #4
    b.eq    .Ludp_parse_ipv4
    cmp     w9, #6
    b.ne    .Ludp_parse_unsupported
    mov     x24, #6
    b       .Ludp_parse_family_ok
.Ludp_parse_ipv4:
    mov     x24, #4
.Ludp_parse_family_ok:
    ldrb    w9, [x19, #K18_NET_IP_OUT_PROTOCOL]
    cmp     w9, #17
    b.ne    .Ludp_parse_unsupported
    ldr     x22, [x19, #K18_NET_IP_OUT_LENGTH]
    cmp     x22, #K18_UDP_HEADER_BYTES
    b.lo    .Ludp_parse_length
    mov     x9, #K18_UDP_MAX_BYTES
    cmp     x22, x9
    b.hi    .Ludp_parse_length
    mov     x10, #20
    cmp     x24, #4
    b.eq    .Ludp_parse_header_size_ready
    mov     x10, #40
.Ludp_parse_header_size_ready:
    ldrh    w9, [x19, #K18_NET_IP_OUT_HEADER]
    cmp     w9, w10
    b.ne    .Ludp_parse_argument
    ldr     w9, [x19, #K18_NET_IP_OUT_TOTAL]
    uxtw    x9, w9
    add     x10, x22, x10
    cmp     x9, x10
    b.ne    .Ludp_parse_argument
    ldr     x23, [x19, #K18_NET_IP_OUT_PAYLOAD]
    cmp     x23, x20
    b.ne    .Ludp_parse_argument
    adds    x9, x20, x22
    b.cs    .Ludp_parse_argument
    cmp     x20, x26
    b.hs    .Ludp_parse_packet_view_disjoint
    cmp     x19, x9
    b.lo    .Ludp_parse_argument
.Ludp_parse_packet_view_disjoint:
    // Recompute the output end: x10 previously held the IP/UDP total length
    // and is not a pointer. Use half-open span checks against the actual output.
    adds    x10, x21, #K18_UDP_OUT_BYTES
    b.cs    .Ludp_parse_argument
    cmp     x20, x10
    b.hs    .Ludp_parse_packet_disjoint
    cmp     x21, x9
    b.lo    .Ludp_parse_argument
.Ludp_parse_packet_disjoint:
    // The passed UDP bytes and length must match the validated IP view.
    ldrb    w9, [x20, #4]
    ldrb    w10, [x20, #5]
    orr     w25, w10, w9, lsl #8
    cmp     x25, x22
    b.ne    .Ludp_parse_length
    ldrb    w9, [x20, #6]
    ldrb    w10, [x20, #7]
    orr     w26, w10, w9, lsl #8
    cbz     w26, .Ludp_parse_zero_checksum
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    mov     x3, #17
    bl      k18_net_transport_checksum
    cbnz    x1, .Ludp_parse_argument
    cbnz    x0, .Ludp_parse_bad_checksum
    b       .Ludp_parse_write_output
.Ludp_parse_zero_checksum:
    cmp     x24, #4
    b.ne    .Ludp_parse_bad_checksum
.Ludp_parse_write_output:
    ldrb    w9, [x20, #0]
    ldrb    w10, [x20, #1]
    orr     w9, w10, w9, lsl #8
    strh    w9, [x21, #K18_UDP_OUT_SOURCE_PORT]
    ldrb    w9, [x20, #2]
    ldrb    w10, [x20, #3]
    orr     w9, w10, w9, lsl #8
    strh    w9, [x21, #K18_UDP_OUT_DEST_PORT]
    strh    w25, [x21, #K18_UDP_OUT_LENGTH]
    strh    wzr, [x21, #6]
    add     x9, x20, #K18_UDP_HEADER_BYTES
    str     x9, [x21, #K18_UDP_OUT_PAYLOAD]
    sub     x9, x22, #K18_UDP_HEADER_BYTES
    str     x9, [x21, #K18_UDP_OUT_PAYLOAD_LEN]
    mov     x0, #K18_UDP_ERR_OK
    b       .Ludp_parse_return
.Ludp_parse_argument:
    mov     x0, #K18_UDP_ERR_ARGUMENT
    b       .Ludp_parse_return
.Ludp_parse_length:
    mov     x0, #K18_UDP_ERR_LENGTH
    b       .Ludp_parse_return
.Ludp_parse_unsupported:
    mov     x0, #K18_UDP_ERR_UNSUPPORTED
    b       .Ludp_parse_return
.Ludp_parse_bad_checksum:
    mov     x0, #K18_UDP_ERR_CHECKSUM
.Ludp_parse_return:
    ldp     x29, x30, [sp, #64]
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #80
    ret

// x0=validated address tuple, x1=source port, x2=destination port,
// x3=payload, x4=payload length, x5=output, x6=output capacity.
.global k18_net_udp_build
.type k18_net_udp_build,%function
k18_net_udp_build:
    stp     x19, x20, [sp, #-80]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x29, x30, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, x5
    mov     x25, x6
    cbz     x19, .Ludp_build_argument
    cbz     x24, .Ludp_build_argument
    lsr     x9, x20, #16
    cbnz    x9, .Ludp_build_argument
    lsr     x9, x21, #16
    cbnz    x9, .Ludp_build_argument
    tst     x19, #7
    b.ne    .Ludp_build_argument
    adds    x9, x19, #K18_NET_IP_OUT_BYTES
    b.cs    .Ludp_build_argument
    ldrb    w10, [x19, #K18_NET_IP_OUT_FAMILY]
    cmp     w10, #4
    b.eq    .Ludp_build_family_ok
    cmp     w10, #6
    b.ne    .Ludp_build_unsupported
.Ludp_build_family_ok:
    ldrb    w10, [x19, #K18_NET_IP_OUT_PROTOCOL]
    cmp     w10, #17
    b.ne    .Ludp_build_unsupported
    adds    x26, x23, #K18_UDP_HEADER_BYTES
    b.cs    .Ludp_build_length
    mov     x9, #K18_UDP_MAX_BYTES
    cmp     x26, x9
    b.hi    .Ludp_build_length
    cmp     x25, x26
    b.lo    .Ludp_build_length
    cbz     x23, .Ludp_build_payload_empty
    cbz     x22, .Ludp_build_argument
    adds    x10, x22, x23
    b.cs    .Ludp_build_argument
    b       .Ludp_build_payload_checked
.Ludp_build_payload_empty:
    mov     x10, x22
.Ludp_build_payload_checked:
    adds    x11, x24, x26
    b.cs    .Ludp_build_argument
    // Output may not alias the tuple, payload, or any part of the other input.
    cmp     x24, x9
    b.hs    .Ludp_build_tuple_disjoint
    cmp     x19, x11
    b.lo    .Ludp_build_argument
.Ludp_build_tuple_disjoint:
    cbz     x23, .Ludp_build_payload_disjoint
    cmp     x24, x10
    b.hs    .Ludp_build_payload_disjoint
    cmp     x22, x11
    b.lo    .Ludp_build_argument
    cmp     x22, x9
    b.hs    .Ludp_build_payload_disjoint
    cmp     x19, x10
    b.lo    .Ludp_build_argument
.Ludp_build_payload_disjoint:
    // Ports and lengths are emitted bytewise, so output can be unaligned.
    lsr     w9, w20, #8
    strb    w9, [x24, #0]
    strb    w20, [x24, #1]
    lsr     w9, w21, #8
    strb    w9, [x24, #2]
    strb    w21, [x24, #3]
    lsr     w9, w26, #8
    strb    w9, [x24, #4]
    strb    w26, [x24, #5]
    strb    wzr, [x24, #6]
    strb    wzr, [x24, #7]
    mov     x12, #0
.Ludp_build_copy_payload:
    cmp     x12, x23
    b.hs    .Ludp_build_payload_copied
    ldrb    w9, [x22, x12]
    add     x10, x24, #K18_UDP_HEADER_BYTES
    strb    w9, [x10, x12]
    add     x12, x12, #1
    b       .Ludp_build_copy_payload
.Ludp_build_payload_copied:
    mov     x0, x19
    mov     x1, x24
    mov     x2, x26
    mov     x3, #17
    bl      k18_net_transport_checksum
    cbnz    x1, .Ludp_build_checksum_error
    // The helper returns the one's complement. A transmitted zero is reserved
    // for the IPv4 "checksum omitted" convention, so encode a computed zero as ffff.
    mov     w9, w0
    cbnz    w9, .Ludp_build_store_checksum
    mov     w9, #0xffff
.Ludp_build_store_checksum:
    lsr     w10, w9, #8
    strb    w10, [x24, #6]
    strb    w9, [x24, #7]
    mov     x0, #K18_UDP_ERR_OK
    mov     x1, x26
    b       .Ludp_build_return
.Ludp_build_argument:
    mov     x0, #K18_UDP_ERR_ARGUMENT
    mov     x1, xzr
    b       .Ludp_build_return
.Ludp_build_length:
    mov     x0, #K18_UDP_ERR_LENGTH
    mov     x1, xzr
    b       .Ludp_build_return
.Ludp_build_unsupported:
    mov     x0, #K18_UDP_ERR_UNSUPPORTED
    mov     x1, xzr
    b       .Ludp_build_return
.Ludp_build_checksum_error:
    mov     x0, #K18_UDP_ERR_CHECKSUM
    mov     x1, xzr
.Ludp_build_return:
    ldp     x29, x30, [sp, #64]
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #80
    ret

// x0=IP tuple, x1=transport segment, x2=length, x3=protocol.
// Returns one's-complement result in x0 and error in x1. The pseudoheader and
// segment are streamed without copying; the segment begins on an even checksum
// boundary because both IPv4 and IPv6 pseudoheaders have even lengths.
.global k18_net_transport_checksum
.type k18_net_transport_checksum,%function
k18_net_transport_checksum:
    stp     x19, x20, [sp, #-64]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x29, x30, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x23, x3
    mov     x22, xzr
    cbz     x19, .Ltransport_checksum_argument
    cbz     x20, .Ltransport_checksum_argument
    cbz     x21, .Ltransport_checksum_length
    lsr     x9, x21, #16
    cbnz    x9, .Ltransport_checksum_length
    lsr     x9, x23, #8
    cbnz    x9, .Ltransport_checksum_argument
    tst     x19, #7
    b.ne    .Ltransport_checksum_argument
    adds    x9, x19, #K18_NET_IP_OUT_BYTES
    b.cs    .Ltransport_checksum_argument
    adds    x9, x20, x21
    b.cs    .Ltransport_checksum_argument
    ldrb    w9, [x19, #K18_NET_IP_OUT_FAMILY]
    cmp     w9, #4
    b.eq    .Ltransport_checksum_v4
    cmp     w9, #6
    b.ne    .Ltransport_checksum_bad_family
    add     x0, x19, #K18_NET_IP_OUT_SOURCE
    mov     x1, #16
    mov     x2, x22
    bl      .Ltransport_sum_bytes
    mov     x22, x0
    add     x0, x19, #K18_NET_IP_OUT_DEST
    mov     x1, #16
    mov     x2, x22
    bl      .Ltransport_sum_bytes
    add     x22, x0, x21                // 32-bit pseudoheader length
    b       .Ltransport_checksum_protocol
.Ltransport_checksum_v4:
    add     x0, x19, #K18_NET_IP_OUT_SOURCE
    mov     x1, #4
    mov     x2, x22
    bl      .Ltransport_sum_bytes
    mov     x22, x0
    add     x0, x19, #K18_NET_IP_OUT_DEST
    mov     x1, #4
    mov     x2, x22
    bl      .Ltransport_sum_bytes
    add     x22, x0, x21                // protocol word and 16-bit length
.Ltransport_checksum_protocol:
    add     x22, x22, x23               // pseudoheader next-header/protocol
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    bl      .Ltransport_sum_bytes
    // Fold the bounded sum to 16 bits and complement it.
    lsr     x9, x0, #16
    and     x10, x0, #0xffff
    add     x9, x9, x10
    lsr     x10, x9, #16
    and     x9, x9, #0xffff
    add     x9, x9, x10
    mvn     w0, w9
    and     w0, w0, #0xffff
    mov     x1, #K18_UDP_ERR_OK
    b       .Ltransport_checksum_return
.Ltransport_checksum_argument:
    mov     x0, xzr
    mov     x1, #K18_UDP_ERR_ARGUMENT
    b       .Ltransport_checksum_return
.Ltransport_checksum_length:
    mov     x0, xzr
    mov     x1, #K18_UDP_ERR_LENGTH
    b       .Ltransport_checksum_return
.Ltransport_checksum_bad_family:
    mov     x0, #K18_UDP_ERR_UNSUPPORTED
.Ltransport_checksum_return:
    ldp     x29, x30, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #64
    ret

// x0=byte pointer, x1=byte count, x2=running big-endian word sum.
// Every pseudoheader part has even length; only the final segment may be odd.
.Ltransport_sum_bytes:
    mov     x3, x0
    mov     x4, x1
    mov     x5, x2
.Ltransport_sum_loop:
    cmp     x4, #2
    b.lo    .Ltransport_sum_odd
    ldrb    w9, [x3]
    ldrb    w10, [x3, #1]
    orr     w9, w10, w9, lsl #8
    add     x5, x5, x9
    add     x3, x3, #2
    sub     x4, x4, #2
    cbnz    x4, .Ltransport_sum_loop
    b       .Ltransport_sum_done
.Ltransport_sum_odd:
    cbz     x4, .Ltransport_sum_done
    ldrb    w9, [x3]
    lsl     w9, w9, #8
    add     x5, x5, x9
.Ltransport_sum_done:
    mov     x0, x5
    ret
