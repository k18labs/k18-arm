// SPDX-License-Identifier: Apache-2.0
#include "net_l2_abi.inc"

.section .text.net_l2,"ax"
.balign 4

// x0=frame, x1=actual frame length, x2=output record.
// Snapshot first so input/output aliasing is safe. The output's type is a host
// endian scalar; packet bytes are never read with unaligned multi-byte loads.
.global k18_net_eth_parse
.type k18_net_eth_parse,%function
k18_net_eth_parse:
    cbz     x0, .Leth_argument
    cbz     x2, .Leth_argument
    cmp     x1, #K18_ETH_HEADER_BYTES
    b.lo    .Lnet_length
    adds    x9, x0, #K18_ETH_HEADER_BYTES
    b.cs    .Leth_argument
    adds    x9, x2, #K18_ETH_OUT_BYTES
    b.cs    .Leth_argument
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x2
    // 6-byte destination and source MAC snapshots in the local frame.
    mov     x21, #0
.Leth_snapshot:
    ldrb    w9, [x19, x21]
    add     x10, sp, #48
    strb    w9, [x10, x21]
    add     x10, x19, #6
    ldrb    w9, [x10, x21]
    add     x10, sp, #56
    strb    w9, [x10, x21]
    add     x21, x21, #1
    cmp     x21, #6
    b.lo    .Leth_snapshot
    ldrb    w9, [x19, #12]
    ldrb    w10, [x19, #13]
    orr     w9, w10, w9, lsl #8
    strh    w9, [sp, #72]
    // Copy snapshot to output after every input byte needed has been read.
    mov     x21, #0
.Leth_copy_mac:
    add     x10, sp, #48
    ldrb    w9, [x10, x21]
    strb    w9, [x20, x21]
    add     x10, sp, #56
    ldrb    w9, [x10, x21]
    add     x10, x20, #6
    strb    w9, [x10, x21]
    add     x21, x21, #1
    cmp     x21, #6
    b.lo    .Leth_copy_mac
    ldrh    w9, [sp, #72]
    strb    w9, [x20, #K18_ETH_OUT_TYPE]
    lsr     w9, w9, #8
    strb    w9, [x20, #(K18_ETH_OUT_TYPE + 1)]
    mov     x0, #K18_NET_ERR_OK
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Leth_argument:
    mov     x0, #K18_NET_ERR_ARGUMENT
    ret

// x0=output, x1=capacity, x2=host-endian EtherType, x3=destination MAC,
// x4=source MAC. MAC inputs are snapshotted so any input/output overlap is safe.
.global k18_net_eth_write
.type k18_net_eth_write,%function
k18_net_eth_write:
    cbz     x0, .Leth_write_argument
    cbz     x3, .Leth_write_argument
    cbz     x4, .Leth_write_argument
    cmp     x1, #K18_ETH_WRITE_BYTES
    b.lo    .Leth_write_length
    lsr     x9, x2, #16
    cbnz    x9, .Leth_write_format
    cmp     x2, #0x0600
    b.lo    .Leth_write_format
    adds    x9, x0, #K18_ETH_WRITE_BYTES
    b.cs    .Leth_write_argument
    adds    x10, x3, #6
    b.cs    .Leth_write_argument
    adds    x11, x4, #6
    b.cs    .Leth_write_argument

    // Ethernet source addresses are nonzero unicast MACs. Destination may be
    // a broadcast or multicast MAC, as needed by ARP and DHCP.
    ldrb    w9, [x4]
    tst     w9, #1
    b.ne    .Leth_write_format
    mov     x12, xzr
    mov     x15, xzr
    mov     x13, xzr
.Leth_write_validate_source:
    ldrb    w14, [x4, x13]
    orr     x12, x12, x14
    ldrb    w14, [x3, x13]
    orr     x15, x15, x14
    add     x13, x13, #1
    cmp     x13, #6
    b.lo    .Leth_write_validate_source
    cbz     x12, .Leth_write_format
    cbz     x15, .Leth_write_format

    // Snapshot to a private 14-byte frame; no output is touched until every
    // input and semantic check has succeeded.
    stp     x29, x30, [sp, #-64]!
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x3
    mov     x21, x4
    mov     x22, x2
    add     x10, sp, #48
    mov     x11, xzr
.Leth_write_snapshot:
    ldrb    w9, [x20, x11]
    strb    w9, [x10, x11]
    add     x12, x11, #6
    ldrb    w9, [x21, x11]
    strb    w9, [x10, x12]
    add     x11, x11, #1
    cmp     x11, #6
    b.lo    .Leth_write_snapshot
    lsr     w9, w22, #8
    strb    w9, [x10, #12]
    strb    w22, [x10, #13]
    mov     x11, xzr
.Leth_write_publish:
    ldrb    w9, [x10, x11]
    strb    w9, [x19, x11]
    add     x11, x11, #1
    cmp     x11, #K18_ETH_WRITE_BYTES
    b.lo    .Leth_write_publish
    mov     x0, #K18_NET_ERR_OK
    mov     x1, #K18_ETH_WRITE_BYTES
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Leth_write_argument:
    mov     x0, #K18_NET_ERR_ARGUMENT
    mov     x1, xzr
    ret
.Leth_write_length:
    mov     x0, #K18_NET_ERR_LENGTH
    mov     x1, xzr
    ret
.Leth_write_format:
    mov     x0, #K18_NET_ERR_FORMAT
    mov     x1, xzr
    ret

// x0=ARP payload, x1=actual payload length, x2=24-byte output record.
// Fixed Ethernet/IPv4 ARP only: hrd=1, pro=0x0800, hlen=6, plen=4,
// opcode=request/reply. Trailing Ethernet padding is deliberately ignored.
.global k18_net_arp_parse
.type k18_net_arp_parse,%function
k18_net_arp_parse:
    cbz     x0, .Larp_parse_argument
    cbz     x2, .Larp_parse_argument
    cmp     x1, #K18_ARP_PACKET_BYTES
    b.lo    .Lnet_length
    adds    x9, x0, #K18_ARP_PACKET_BYTES
    b.cs    .Larp_parse_argument
    adds    x9, x2, #K18_ARP_OUT_BYTES
    b.cs    .Larp_parse_argument
    // Validate fixed fields without making any unaligned word loads.
    ldrb    w9, [x0, #0]
    ldrb    w10, [x0, #1]
    orr     w9, w10, w9, lsl #8
    cmp     w9, #1
    b.ne    .Lnet_format
    ldrb    w9, [x0, #2]
    ldrb    w10, [x0, #3]
    orr     w9, w10, w9, lsl #8
    cmp     w9, #0x0800
    b.ne    .Lnet_format
    ldrb    w9, [x0, #4]
    cmp     w9, #6
    b.ne    .Lnet_format
    ldrb    w9, [x0, #5]
    cmp     w9, #4
    b.ne    .Lnet_format
    ldrb    w9, [x0, #6]
    ldrb    w10, [x0, #7]
    orr     w9, w10, w9, lsl #8
    cbz     w9, .Lnet_format
    cmp     w9, #2
    b.hi    .Lnet_format
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x2
    mov     x21, #0
.Larp_snapshot:
    ldrb    w9, [x19, x21]
    add     x10, sp, #64
    strb    w9, [x10, x21]
    add     x21, x21, #1
    cmp     x21, #K18_ARP_PACKET_BYTES
    b.lo    .Larp_snapshot
    // Output opcode is host-endian; the remaining 20 packet bytes are copied.
    add     x10, sp, #64
    ldrb    w9, [x10, #6]
    ldrb    w10, [x10, #7]
    orr     w9, w10, w9, lsl #8
    strb    w9, [x20, #K18_ARP_OUT_OPCODE]
    lsr     w9, w9, #8
    strb    w9, [x20, #(K18_ARP_OUT_OPCODE + 1)]
    mov     x21, #0
.Larp_copy_sender_mac:
    add     x10, sp, #72
    ldrb    w9, [x10, x21]
    add     x11, x20, #K18_ARP_OUT_SHA
    strb    w9, [x11, x21]
    add     x21, x21, #1
    cmp     x21, #6
    b.lo    .Larp_copy_sender_mac
    // Input sender protocol address at packet byte 14, output byte 8.
    mov     x21, #0
.Larp_copy_sender_ip:
    add     x10, sp, #78
    ldrb    w9, [x10, x21]
    add     x11, x20, #K18_ARP_OUT_SPA
    strb    w9, [x11, x21]
    add     x21, x21, #1
    cmp     x21, #4
    b.lo    .Larp_copy_sender_ip
    mov     x21, #0
.Larp_copy_target_mac:
    add     x10, sp, #82
    ldrb    w9, [x10, x21]
    add     x11, x20, #K18_ARP_OUT_THA
    strb    w9, [x11, x21]
    add     x21, x21, #1
    cmp     x21, #6
    b.lo    .Larp_copy_target_mac
    mov     x21, #0
.Larp_copy_target_ip:
    add     x10, sp, #88
    ldrb    w9, [x10, x21]
    add     x11, x20, #K18_ARP_OUT_TPA
    strb    w9, [x11, x21]
    add     x21, x21, #1
    cmp     x21, #4
    b.lo    .Larp_copy_target_ip
    strb    wzr, [x20, #22]
    strb    wzr, [x20, #23]
    mov     x0, #K18_NET_ERR_OK
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Larp_parse_argument:
    mov     x0, #K18_NET_ERR_ARGUMENT
    ret

// x0=payload buffer, x1=capacity, x2=opcode 1|2, x3=SHA, x4=SPA,
// x5=THA, x6=TPA. All source fields are snapshotted before the first write.
.global k18_net_arp_write
.type k18_net_arp_write,%function
k18_net_arp_write:
    cbz     x0, .Larp_write_argument
    cbz     x3, .Larp_write_argument
    cbz     x4, .Larp_write_argument
    cbz     x5, .Larp_write_argument
    cbz     x6, .Larp_write_argument
    cmp     x1, #K18_ARP_PACKET_BYTES
    b.lo    .Lnet_length
    cmp     x2, #1
    b.lo    .Lnet_format
    cmp     x2, #2
    b.hi    .Lnet_format
    adds    x9, x0, #K18_ARP_PACKET_BYTES
    b.cs    .Larp_write_argument
    adds    x9, x3, #6
    b.cs    .Larp_write_argument
    adds    x9, x4, #4
    b.cs    .Larp_write_argument
    adds    x9, x5, #6
    b.cs    .Larp_write_argument
    adds    x9, x6, #4
    b.cs    .Larp_write_argument
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x2
    // Snapshot fields into separate local windows before writing output.
    mov     x21, #0
.Larp_write_snap_mac:
    ldrb    w9, [x3, x21]
    add     x10, sp, #64
    strb    w9, [x10, x21]
    ldrb    w9, [x5, x21]
    add     x10, sp, #80
    strb    w9, [x10, x21]
    add     x21, x21, #1
    cmp     x21, #6
    b.lo    .Larp_write_snap_mac
    mov     x21, #0
.Larp_write_snap_ip:
    ldrb    w9, [x4, x21]
    add     x10, sp, #72
    strb    w9, [x10, x21]
    ldrb    w9, [x6, x21]
    add     x10, sp, #88
    strb    w9, [x10, x21]
    add     x21, x21, #1
    cmp     x21, #4
    b.lo    .Larp_write_snap_ip
    // Fixed Ethernet/IPv4 ARP prefix.
    mov     w9, #1
    strb    wzr, [x19, #0]
    strb    w9, [x19, #1]
    mov     w9, #8
    strb    w9, [x19, #2]
    strb    wzr, [x19, #3]
    mov     w9, #6
    strb    w9, [x19, #4]
    mov     w9, #4
    strb    w9, [x19, #5]
    mov     w9, w20
    lsr     w10, w9, #8
    strb    w10, [x19, #6]
    strb    w9, [x19, #7]
    mov     x21, #0
.Larp_write_mac:
    add     x10, sp, #64
    ldrb    w9, [x10, x21]
    add     x10, x19, #8
    strb    w9, [x10, x21]
    add     x10, sp, #80
    ldrb    w9, [x10, x21]
    add     x10, x19, #18
    strb    w9, [x10, x21]
    add     x21, x21, #1
    cmp     x21, #6
    b.lo    .Larp_write_mac
    mov     x21, #0
.Larp_write_ip:
    add     x10, sp, #72
    ldrb    w9, [x10, x21]
    add     x10, x19, #14
    strb    w9, [x10, x21]
    add     x10, sp, #88
    ldrb    w9, [x10, x21]
    add     x10, x19, #24
    strb    w9, [x10, x21]
    add     x21, x21, #1
    cmp     x21, #4
    b.lo    .Larp_write_ip
    mov     x0, #K18_NET_ERR_OK
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Larp_write_argument:
    mov     x0, #K18_NET_ERR_ARGUMENT
    ret

.Lnet_length:
    mov     x0, #K18_NET_ERR_LENGTH
    ret
.Lnet_format:
    mov     x0, #K18_NET_ERR_FORMAT
    ret
