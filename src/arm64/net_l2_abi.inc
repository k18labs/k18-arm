// SPDX-License-Identifier: Apache-2.0
// Private ABI for bounded Ethernet and ARP helpers. No function accesses MMIO.
.ifndef K18_NET_L2_ABI_INC
.equ K18_NET_L2_ABI_INC, 1

.equ K18_NET_ERR_OK,       0
.equ K18_NET_ERR_ARGUMENT, 1
.equ K18_NET_ERR_LENGTH,   2
.equ K18_NET_ERR_FORMAT,   3

.equ K18_ETH_HEADER_BYTES, 14
.equ K18_ETH_OUT_BYTES,    14
.equ K18_ETH_WRITE_BYTES,  14
.equ K18_ETH_OUT_DST,      0
.equ K18_ETH_OUT_SRC,      6
.equ K18_ETH_OUT_TYPE,     12 // host-endian u16

.equ K18_ARP_PACKET_BYTES, 28
.equ K18_ARP_OUT_BYTES,    24
.equ K18_ARP_OUT_OPCODE,   0  // host-endian u16
.equ K18_ARP_OUT_SHA,      2
.equ K18_ARP_OUT_SPA,      8
.equ K18_ARP_OUT_THA,      12
.equ K18_ARP_OUT_TPA,      18

// k18_net_eth_parse(x0=frame, x1=actual frame bytes, x2=output record).
// k18_net_eth_write(x0=output, x1=capacity, x2=host-endian EtherType,
//                   x3=destination MAC, x4=source MAC) -> x0=error,
//                   x1=14 on success and zero on error. Destination MAC may
//                   be multicast/broadcast; source must be nonzero unicast.
// k18_net_arp_parse(x0=ARP payload, x1=actual payload bytes, x2=output record).
// k18_net_arp_write(x0=payload buffer, x1=capacity, x2=opcode 1|2,
//                   x3=sender MAC, x4=sender IPv4, x5=target MAC, x6=target IPv4).
// Input and output buffers may overlap. All pointer and byte-length checks occur
// before data is read or written. ARP parsers accept Ethernet padding after byte 28.

.endif
