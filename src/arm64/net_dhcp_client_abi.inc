// Private ABI for a bounded DHCPv4 client state machine.
.ifndef K18_NET_DHCP_CLIENT_ABI_INC
.equ K18_NET_DHCP_CLIENT_ABI_INC, 1
#include "net_dhcp_abi.inc"

.equ K18_DHCPC_OK,          0
.equ K18_DHCPC_ARGUMENT,    1
.equ K18_DHCPC_STATE,       2
.equ K18_DHCPC_CAPACITY,    3
.equ K18_DHCPC_PACKET,      4
.equ K18_DHCPC_TIMEOUT,     5
.equ K18_DHCPC_EMPTY,       6
.equ K18_DHCPC_RESTART,     7

.equ K18_DHCPC_STOPPED,     0
.equ K18_DHCPC_SELECTING,   1
.equ K18_DHCPC_REQUESTING,  2
.equ K18_DHCPC_BOUND,       3
.equ K18_DHCPC_FAILED,      4
.equ K18_DHCPC_RENEWING,    5
.equ K18_DHCPC_REBINDING,   6

.equ K18_DHCPC_MAX_ATTEMPTS, 5
.equ K18_DHCPC_MAX_TICK_HZ,  1000000000
.equ K18_DHCPC_MAX_LEASE_SECONDS, 31536000
.equ K18_DHCPC_CONFIG_BYTES, 16
.equ K18_DHCPC_STATE_BYTES,  128

// Config: XID (u32 host endian), six-byte MAC, two zero bytes, tick Hz (u32).
.equ K18_DHCPC_CFG_XID,      0
.equ K18_DHCPC_CFG_MAC,      4
.equ K18_DHCPC_CFG_RESERVED, 10
.equ K18_DHCPC_CFG_TICK_HZ,  12

// State ABI. Lease is the 32-byte k18_net_dhcp4_parse output record.
.equ K18_DHCPC_ST_MAGIC,     0
.equ K18_DHCPC_ST_VERSION,   4
.equ K18_DHCPC_ST_MODE,      8
.equ K18_DHCPC_ST_ATTEMPTS,  12
.equ K18_DHCPC_ST_PENDING,   16
.equ K18_DHCPC_ST_XID,       20
.equ K18_DHCPC_ST_MAC,       24
.equ K18_DHCPC_ST_LEASE,     32
.equ K18_DHCPC_ST_OFFER_IP,  64
.equ K18_DHCPC_ST_SERVER,    68
.equ K18_DHCPC_ST_DEADLINE,  72
.equ K18_DHCPC_ST_TICK_HZ,   80
.equ K18_DHCPC_ST_REQUEST_SENT, 84
.equ K18_DHCPC_ST_LEASE_START,88
.equ K18_DHCPC_ST_T1_TICKS,  96
.equ K18_DHCPC_ST_T2_TICKS, 104
.equ K18_DHCPC_ST_REQUEST_AT,112
.equ K18_DHCPC_ST_RETRY_AT, 120

// init(state, config); start(state, now, tx-buffer, capacity);
// input(state, DHCP packet, length, now); next_tx(state, now, tx-buffer, cap);
// lease(state, now, aligned 32-byte DHCP output record). next_tx returns EMPTY
// when no output is due. Successful sends return x1 = payload length and
// w2 = destination IPv4 octets in wire order (all ones for broadcast). Both
// outputs are zero on error or EMPTY. start and next_tx record a successful
// send when they return a packet; the caller hands that packet to transport.
// Acquisition retries use 1,2,4,8 second deadlines, at most five sends.
// input matches transaction ID, Ethernet client address, and DHCP server ID.
// Transport validates frame, UDP ports, and server/relay provenance before input.
// All now arguments are u64 ticks from one monotonic counter. Deadline checks
// use signed modular differences, so intervals must remain below 2^63 ticks.
// A lease starts at the first REQUEST send for its exchange. Pending renewal
// and rebind keep it usable until expiry. Each phase increments the caller-
// seeded XID and retries halfway to the next phase or expiry (minimum 60s).
// Timeout clears the lease. An accepted NAK clears the lease and makes input
// return K18_DHCPC_RESTART. Call start to resume acquisition with a new XID.

.endif
