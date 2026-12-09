// SPDX-License-Identifier: Apache-2.0
// Private ABI for bounded untagged Ethernet/IPv4/TCP frame composition.
.ifndef K18_NET_TCP_FRAME_ABI_INC
.equ K18_NET_TCP_FRAME_ABI_INC, 1

#include "net_tcp_abi.inc"

.equ K18_TCP_FRAME_OK,        0
.equ K18_TCP_FRAME_ARGUMENT,  1
.equ K18_TCP_FRAME_LENGTH,    2
.equ K18_TCP_FRAME_FORMAT,    3
.equ K18_TCP_FRAME_CAPACITY,  4
.equ K18_TCP_FRAME_CHECKSUM,  5

.equ K18_TCP_FRAME_ADDR_BYTES, 24
.equ K18_TCP_FRAME_ADDR_SRC_MAC, 0  // six wire-order bytes
.equ K18_TCP_FRAME_ADDR_DST_MAC, 6  // six wire-order bytes
.equ K18_TCP_FRAME_ADDR_SRC_IP,  12 // four wire-order bytes
.equ K18_TCP_FRAME_ADDR_DST_IP,  16 // four wire-order bytes
.equ K18_TCP_FRAME_ADDR_TTL,     20
.equ K18_TCP_FRAME_ADDR_TOS,     21
.equ K18_TCP_FRAME_ADDR_RESERVED,22
.equ K18_TCP_FRAME_ETH_BYTES,    14
.equ K18_TCP_FRAME_IP_BYTES,     20
.equ K18_TCP_FRAME_TCP_BYTES,    20
.equ K18_TCP_FRAME_HEADER_BYTES, 54
.equ K18_TCP_FRAME_MAX_PAYLOAD,  65495

// IPv6 Ethernet/TCP composition uses the same TCP argument record and status
// codes as the IPv4 builder. Address bytes are kept in wire order.
.equ K18_TCP_FRAME6_ADDR_BYTES, 48
.equ K18_TCP_FRAME6_ADDR_SRC_MAC, 0
.equ K18_TCP_FRAME6_ADDR_DST_MAC, 6
.equ K18_TCP_FRAME6_ADDR_SRC_IP,  12
.equ K18_TCP_FRAME6_ADDR_DST_IP,  28
.equ K18_TCP_FRAME6_ADDR_HOP_LIMIT, 44
.equ K18_TCP_FRAME6_ADDR_TRAFFIC_CLASS, 45
.equ K18_TCP_FRAME6_ADDR_MTU,   46 // host-endian u16; at least IPv6 minimum MTU
.equ K18_TCP_FRAME6_IP_BYTES,    40
.equ K18_TCP_FRAME6_HEADER_BYTES, 74
.equ K18_TCP_FRAME6_MAX_PAYLOAD,  65515 // also bounded by the supplied MTU

// k18_net_tcp_frame4_build(x0=24-byte address record, x1=TCP build args,
//                          x2=payload, x3=payload bytes,
//                          x4=output frame, x5=output capacity,
//                          x6=temporary TCP segment, x7=temp capacity)
// -> x0=frame status, x1=frame bytes on success (zero on error).
// Output remains unchanged on errors. Input, output, and temporary spans must
// be valid; output/temp do not overlap one another or any input. The builder
// emits Ethernet-II IPv4/TCP without VLAN, options, or fragmentation.
// k18_net_tcp_frame6_build has the same register arguments and return values,
// but x0 points to the 48-byte IPv6 address tuple above, including a host-endian
// MTU. The resulting IPv6 packet must fit that MTU. It emits a fixed
// Ethernet-II/IPv6/TCP frame (no extensions, fragments, VLAN, or jumbograms).

.endif
