// SPDX-License-Identifier: Apache-2.0
// Private ABI for bounded IPv4/IPv6 UDP parsing and construction.
.ifndef K18_NET_UDP_ABI_INC
.equ K18_NET_UDP_ABI_INC, 1

#include "net_ip_abi.inc"

.equ K18_UDP_ERR_OK,          0
.equ K18_UDP_ERR_ARGUMENT,    1
.equ K18_UDP_ERR_LENGTH,      2
.equ K18_UDP_ERR_FORMAT,      3
.equ K18_UDP_ERR_CHECKSUM,    4
.equ K18_UDP_ERR_UNSUPPORTED, 5

.equ K18_UDP_HEADER_BYTES,    8
.equ K18_UDP_MAX_BYTES,       65535
.equ K18_UDP_OUT_BYTES,       24
.equ K18_UDP_OUT_SOURCE_PORT, 0  // host-endian u16
.equ K18_UDP_OUT_DEST_PORT,   2  // host-endian u16
.equ K18_UDP_OUT_LENGTH,      4  // host-endian u16
.equ K18_UDP_OUT_PAYLOAD,     8  // pointer
.equ K18_UDP_OUT_PAYLOAD_LEN, 16 // u64

// k18_net_transport_checksum(x0=validated IP view, x1=segment, x2=bytes,
//                            x3=IP protocol) -> x0=checksum, x1=error.
// The checksum includes the IPv4/IPv6 pseudoheader and streams bytes without
// copying. A zero return with K18_UDP_ERR_OK means a valid checksum on input.

// k18_net_udp_parse(x0=validated net_ip output, x1=UDP bytes, x2=output).
// The UDP length must exactly match the IP view. The 8-byte aligned output and
// packet/view spans must be disjoint. IPv4 checksum zero is accepted; IPv6
// checksum zero fails.
// k18_net_udp_build(x0=validated IP tuple, x1=source port, x2=destination port,
//   x3=payload, x4=payload bytes, x5=output, x6=capacity) -> x0=error,x1=size.
// The builder rejects all input/output aliasing and returns an IPv4/IPv6
// pseudo-header checksum. Checksum accumulation streams bytes without copying.

.endif
