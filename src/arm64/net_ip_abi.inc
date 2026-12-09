// SPDX-License-Identifier: Apache-2.0
// Private ABI for bounded, fixed-header-only IPv4/IPv6 parsing.
.ifndef K18_NET_IP_ABI_INC
.equ K18_NET_IP_ABI_INC, 1

.equ K18_NET_IP_OK,          0
.equ K18_NET_IP_ARGUMENT,    1
.equ K18_NET_IP_LENGTH,      2
.equ K18_NET_IP_FORMAT,      3
.equ K18_NET_IP_CHECKSUM,    4
.equ K18_NET_IP_UNSUPPORTED, 5
.equ K18_NET_IP_MAX_PACKET,  65535

.equ K18_NET_IP_OUT_BYTES,   64
.equ K18_NET_IP_OUT_FAMILY,  0  // u8: 4 or 6
.equ K18_NET_IP_OUT_PROTOCOL,1  // u8: IPv4 protocol / IPv6 next header
.equ K18_NET_IP_OUT_HEADER,  2  // u16 host endian
.equ K18_NET_IP_OUT_TOTAL,   4  // u32 host endian
.equ K18_NET_IP_OUT_PAYLOAD, 8  // pointer
.equ K18_NET_IP_OUT_LENGTH,  16 // u64 payload bytes
.equ K18_NET_IP_OUT_SOURCE,  24 // 16 bytes, IPv4 zero extended
.equ K18_NET_IP_OUT_DEST,    40 // 16 bytes, IPv4 zero extended

.equ K18_IPV4_BUILD_ARGS_BYTES, 24
.equ K18_IPV4_BUILD_SOURCE,      0  // four wire-order bytes
.equ K18_IPV4_BUILD_DEST,        4  // four wire-order bytes
.equ K18_IPV4_BUILD_TOTAL,       8  // host-endian u16, includes 20-byte header
.equ K18_IPV4_BUILD_IDENT,      10  // host-endian u16
.equ K18_IPV4_BUILD_FLAGS,      12  // host-endian u16: 0 or DF (0x4000)
.equ K18_IPV4_BUILD_TTL,        14
.equ K18_IPV4_BUILD_PROTOCOL,   15
.equ K18_IPV4_BUILD_TOS,        16
.equ K18_IPV4_BUILD_RESERVED,   17 // bytes 17..23 must be zero

// k18_net_checksum(x0=bytes, x1=length) -> x0=checksum, x1=error.
// The checksum is one's complement of the big-endian 16-bit word sum. An odd
// final byte is treated as the high byte of a zero-padded word.
// k18_net_ipv4_parse(x0=packet, x1=actual bytes, x2=64-byte output) -> x0=error.
// k18_net_ipv4_write(x0=output, x1=capacity, x2=24-byte build args) ->
// x0=error, x1=20 on success and zero on error. Output is a fixed IPv4 header
// with no options; total length includes the header. Only DF or no-fragment
// flags are accepted. Args/output may overlap; errors leave output unchanged.
// IPv4 accepts only IHL=5 and no reserved/MF/offset fragment bits; DF is okay.
// k18_net_ipv6_parse has the same signature and accepts only upper protocols
// TCP (6), UDP (17), and ICMPv6 (58), without extension/fragment headers.
// Output must not overlap the input span. Parsing never performs MMIO or copies
// unvalidated payload bytes.

.endif
