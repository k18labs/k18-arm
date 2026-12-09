// SPDX-License-Identifier: Apache-2.0
// Private ABI for bounded TCP segment parsing and construction.
.ifndef K18_NET_TCP_ABI_INC
.equ K18_NET_TCP_ABI_INC, 1

#include "net_ip_abi.inc"

.equ K18_TCP_ERR_OK,          0
.equ K18_TCP_ERR_ARGUMENT,    1
.equ K18_TCP_ERR_LENGTH,      2
.equ K18_TCP_ERR_FORMAT,      3
.equ K18_TCP_ERR_CHECKSUM,    4
.equ K18_TCP_ERR_UNSUPPORTED, 5
.equ K18_TCP_ERR_CAPACITY,    6

.equ K18_TCP_MAX_BYTES,       65535
.equ K18_TCP_MIN_HEADER,      20
.equ K18_TCP_MAX_HEADER,      60
.equ K18_TCP_BUILD_ARGS_BYTES,24
.equ K18_TCP_OUT_BYTES,       40

.equ K18_TCP_FLAG_FIN,        0x001
.equ K18_TCP_FLAG_SYN,        0x002
.equ K18_TCP_FLAG_RST,        0x004
.equ K18_TCP_FLAG_PSH,        0x008
.equ K18_TCP_FLAG_ACK,        0x010
.equ K18_TCP_FLAG_URG,        0x020
.equ K18_TCP_FLAG_ECE,        0x040
.equ K18_TCP_FLAG_CWR,        0x080
.equ K18_TCP_FLAG_NS,         0x100
.equ K18_TCP_FLAG_MASK,       0x1ff

// Host-endian scalar output; payload is a validated zero-copy view.
.equ K18_TCP_OUT_SOURCE_PORT, 0
.equ K18_TCP_OUT_DEST_PORT,   2
.equ K18_TCP_OUT_HEADER_BYTES,4
.equ K18_TCP_OUT_FLAGS,       6
.equ K18_TCP_OUT_MSS,         8
.equ K18_TCP_OUT_MSS_PRESENT,10
.equ K18_TCP_OUT_SEQUENCE,    12
.equ K18_TCP_OUT_ACK_NUMBER,  16
.equ K18_TCP_OUT_WINDOW,      20
.equ K18_TCP_OUT_URGENT,      22
.equ K18_TCP_OUT_PAYLOAD,     24
.equ K18_TCP_OUT_PAYLOAD_LENGTH,32

// Builder input record: source/destination ports, seq, ack, flags, window,
// urgent pointer (all host-endian) plus reserved bytes that must be zero.
.equ K18_TCP_BUILD_SOURCE_PORT,0
.equ K18_TCP_BUILD_DEST_PORT,  2
.equ K18_TCP_BUILD_SEQUENCE,   4
.equ K18_TCP_BUILD_ACK_NUMBER, 8
.equ K18_TCP_BUILD_FLAGS,      12
.equ K18_TCP_BUILD_WINDOW,     14
.equ K18_TCP_BUILD_URGENT,     16

// k18_net_tcp_parse(x0=validated IP view, x1=TCP segment, x2=aligned output).
// k18_net_tcp_build(x0=address tuple, x1=aligned 24-byte args, x2=payload,
//                   x3=payload bytes, x4=output, x5=capacity)
//                   -> x0=error, x1=bytes written.

.endif
