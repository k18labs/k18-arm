// Private ABI for bounded DHCPv4 message parsing and construction.
.ifndef K18_NET_DHCP_ABI_INC
.equ K18_NET_DHCP_ABI_INC, 1

.equ K18_DHCP_ERR_OK,       0
.equ K18_DHCP_ERR_ARGUMENT, 1
.equ K18_DHCP_ERR_LENGTH,   2
.equ K18_DHCP_ERR_FORMAT,   3
.equ K18_DHCP_ERR_CLIENT,   4
.equ K18_DHCP_ERR_OPTION,   5
.equ K18_DHCP_ERR_CAPACITY, 6

.equ K18_DHCP_MSG_DISCOVER, 1
.equ K18_DHCP_MSG_OFFER,    2
.equ K18_DHCP_MSG_REQUEST,  3
.equ K18_DHCP_MSG_ACK,      5
.equ K18_DHCP_MSG_NAK,      6
.equ K18_DHCP_BOOTP_BYTES,  240
.equ K18_DHCP_MAX_BYTES,    1500
.equ K18_DHCP_MAX_OPTIONS,  128
.equ K18_DHCP_DISCOVER_BYTES, 259
.equ K18_DHCP_REQUEST_BYTES,  271
.equ K18_DHCP_BOUND_REQUEST_BYTES, 259

// Output record (host-endian scalars, wire-order address octets), 32 bytes.
.equ K18_DHCP_OUT_BYTES,     32
.equ K18_DHCP_OUT_MESSAGE,   0  // u8 OFFER/ACK/NAK
.equ K18_DHCP_OUT_DNS_COUNT, 1  // u8, zero through two
.equ K18_DHCP_OUT_YIADDR,    4  // four wire-order bytes
.equ K18_DHCP_OUT_SERVER,    8
.equ K18_DHCP_OUT_SUBNET,    12
.equ K18_DHCP_OUT_ROUTER,    16
.equ K18_DHCP_OUT_DNS0,      20
.equ K18_DHCP_OUT_DNS1,      24
.equ K18_DHCP_OUT_LEASE,     28 // u32 host endian
.equ K18_DHCP_TIMED_OUT_BYTES, 48
.equ K18_DHCP_OUT_T1,        32 // u32 host-endian seconds, 0 if absent
.equ K18_DHCP_OUT_T2,        36 // u32 host-endian seconds, 0 if absent
.equ K18_DHCP_OUT_GIADDR,    40 // four wire-order relay address bytes

// k18_net_dhcp4_parse(x0=message, x1=actual bytes, x2=host xid,
//                     x3=expected six-byte MAC, x4=aligned 32-byte output).
// Both parsers reject client-only options 50, 55, and 57 in server replies.
// k18_net_dhcp4_parse_timed takes the same arguments with a 48-byte output.
// The last four bytes are zero padding. Errors leave the full output intact.
// It checks DHCPNAK address fields and options. If an Ethernet client ID is
// echoed, it must match the client MAC. Replies with no client ID are allowed.
// k18_net_dhcp4_build(x0=buffer, x1=capacity, x2=DISCOVER|REQUEST,
//                     x3=host xid, x4=MAC, x5=requested IP, x6=server ID).
// Request-only address arguments may be null for DISCOVER. The builder
// snapshots source fields before writing, so inputs may alias its output.
// k18_net_dhcp4_build_bound_request(x0=buffer, x1=capacity, x2=host xid,
//                     x3=MAC, x4=leased IPv4) writes a DHCPREQUEST with ciaddr.

.endif
