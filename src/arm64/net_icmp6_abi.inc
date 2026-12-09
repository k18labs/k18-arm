// SPDX-License-Identifier: Apache-2.0
.ifndef K18_NET_ICMP6_ABI_INC
.equ K18_NET_ICMP6_ABI_INC, 1
#include "net_ip_abi.inc"
.equ K18_ICMP6_OK, 0
.equ K18_ICMP6_ARGUMENT, 1
.equ K18_ICMP6_LENGTH, 2
.equ K18_ICMP6_FORMAT, 3
.equ K18_ICMP6_CHECKSUM, 4
.equ K18_ICMP6_UNSUPPORTED, 5
.equ K18_ICMP6_CAPACITY, 6
.equ K18_ICMP6_MAX_BYTES, 65535
.equ K18_ICMP6_OUT_BYTES, 80
.equ K18_ICMP6_OUT_TYPE, 0
.equ K18_ICMP6_OUT_CODE, 1
.equ K18_ICMP6_OUT_RA_FLAGS, 2
.equ K18_ICMP6_OUT_FLAGS, 4
.equ K18_ICMP6_OUT_TARGET, 8
.equ K18_ICMP6_OUT_SLLA, 24
.equ K18_ICMP6_OUT_TLLA, 32
.equ K18_ICMP6_OUT_PREFIX, 44
.equ K18_ICMP6_OUT_PREFIX_LEN, 42
.equ K18_ICMP6_OUT_OPTION_MASK, 43
.equ K18_ICMP6_OUT_PREFIX_FLAGS, 60
.equ K18_ICMP6_OUT_RA_HOP_LIMIT, 61
.equ K18_ICMP6_OUT_ROUTER_LIFETIME, 62
.equ K18_ICMP6_OUT_PREFIX_VALID, 64
.equ K18_ICMP6_OUT_PREFIX_PREFERRED, 68
.equ K18_ICMP6_OUT_RA_REACHABLE, 72
.equ K18_ICMP6_OUT_RA_RETRANS, 76
.equ K18_ICMP6_OPT_SLLA, 1
.equ K18_ICMP6_OPT_TLLA, 2
.equ K18_ICMP6_OPT_PREFIX, 4
// parse(view, packet, hop_limit, out); view/payload must describe IPv6/58.
// Output is disjoint and 80 bytes aligned to 8; packet bytes may be unaligned.
// Parsing requires hop limit 255 and verifies the IPv6 pseudoheader checksum.
// Output is unchanged on error. IPv6 addresses are wire order. Router and
// prefix lifetimes are host-order seconds; RA reachable/retransmit timers
// are host-order milliseconds. A zero router lifetime withdraws a route.
// RA accepts at most one PIO. K18_ICMP6_OPT_PREFIX gates its published fields.
// build(view, type, target, lladdr-or-null, lladdr-len, out, capacity, flags).
// Builder output is disjoint and aligned to 4 bytes. Optional link-layer input
// spans six bytes and is checked for wrap and overlap before output writes.
.endif
