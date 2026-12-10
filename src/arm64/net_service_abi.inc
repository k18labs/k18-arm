// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
// ABI for K18's bounded, single-connection TCP service.
.ifndef K18_NET_SERVICE_ABI_INC
.equ K18_NET_SERVICE_ABI_INC, 1

#include "net_runtime_abi.inc"
#include "net_tcp_conn_abi.inc"
#include "net_tcp_frame_abi.inc"
#include "net_udp_abi.inc"
#include "net_l2_abi.inc"

.equ K18_NET_SERVICE_MAGIC,       0x3156435338314b // K18SCV1
.equ K18_NET_SERVICE_VERSION,     1
.equ K18_NET_SERVICE_STATE_BYTES, 5088
.equ K18_NET_SERVICE_RX_WINDOW,   1024
.equ K18_NET_SERVICE_MAX_DATA,    1024
.equ K18_NET_SERVICE_FRAME_BYTES, 1514
.equ K18_NET_SERVICE_SEG_BYTES,   1044
.equ K18_NET_SERVICE_IPV6_TX_KIND, 1

.equ K18_NET_SERVICE_ST_MAGIC,       0
.equ K18_NET_SERVICE_ST_VERSION,     8
.equ K18_NET_SERVICE_ST_STATUS,      12
.equ K18_NET_SERVICE_ST_ERROR,       16
.equ K18_NET_SERVICE_ST_PORT,        20
.equ K18_NET_SERVICE_ST_WINDOW,      22
.equ K18_NET_SERVICE_ST_TICK_HZ,     24
.equ K18_NET_SERVICE_ST_LOCAL_MAC,   32
.equ K18_NET_SERVICE_ST_LOCAL_IP,    40
.equ K18_NET_SERVICE_ST_REMOTE_MAC,  48
.equ K18_NET_SERVICE_ST_REMOTE_IP,   56
.equ K18_NET_SERVICE_ST_REMOTE_PORT, 60
.equ K18_NET_SERVICE_ST_CONN_CFG,    64
.equ K18_NET_SERVICE_ST_CONN,       80
.equ K18_NET_SERVICE_ST_ETH,       1232
.equ K18_NET_SERVICE_ST_IP,        1248
.equ K18_NET_SERVICE_ST_ARP,       K18_NET_SERVICE_ST_IP // mutually exclusive views
.equ K18_NET_SERVICE_ST_TCP,       1312
.equ K18_NET_SERVICE_ST_UDP,       K18_NET_SERVICE_ST_TCP // mutually exclusive views
.equ K18_NET_SERVICE_ST_RX_OUT,    1352
.equ K18_NET_SERVICE_ST_TCP_ARGS,  1368
.equ K18_NET_SERVICE_ST_FRAME_ADDR,1392
.equ K18_NET_SERVICE_ST_RX_DATA,   1424
.equ K18_NET_SERVICE_ST_RX_LEN,    2448
.equ K18_NET_SERVICE_ST_TX_PENDING_LEN, 2456
.equ K18_NET_SERVICE_ST_FRAME,     2464
.equ K18_NET_SERVICE_ST_SEGMENT,   3984
.equ K18_NET_SERVICE_ST_TX_PENDING_DEADLINE, 5032
.equ K18_NET_SERVICE_ST_NOW,       5040
.equ K18_NET_SERVICE_ST_WINDOW_REOPEN_PENDING, 5048 // receive() drained app slot
.equ K18_NET_SERVICE_ST_GENERATION, 5056
.equ K18_NET_SERVICE_ST_LIFECYCLE, 5064
.equ K18_NET_SERVICE_ST_EVENT_IP, 5068
.equ K18_NET_SERVICE_ST_EVENT_PORT, 5072
.if (K18_NET_SERVICE_ST_WINDOW_REOPEN_PENDING + 8) > K18_NET_SERVICE_STATE_BYTES
.error "K18 service state allocation does not cover pending-TX metadata"
.endif
.if (K18_NET_SERVICE_ST_EVENT_PORT + 2) > K18_NET_SERVICE_STATE_BYTES
.error "K18 service state allocation does not cover lifecycle snapshot"
.endif
.if (K18_NET_SERVICE_ST_UDP + K18_UDP_OUT_BYTES) > K18_NET_SERVICE_ST_RX_OUT
.error "K18 service UDP view overlaps RX borrow result"
.endif
.if (K18_NET_SERVICE_ST_ARP + K18_ARP_OUT_BYTES) > K18_NET_SERVICE_ST_TCP
.error "K18 service ARP view overlaps transport scratch"
.endif

.equ K18_NET_SERVICE_OK,           0
.equ K18_NET_SERVICE_ARGUMENT,     1
.equ K18_NET_SERVICE_STATE,        2
.equ K18_NET_SERVICE_EMPTY,        3
.equ K18_NET_SERVICE_BUSY,         4
.equ K18_NET_SERVICE_CAPACITY,     5
.equ K18_NET_SERVICE_PACKET,       6
.equ K18_NET_SERVICE_ENTROPY,      7
.equ K18_NET_SERVICE_RUNTIME,      8
.equ K18_NET_SERVICE_QUEUED,       9
.equ K18_NET_SERVICE_TCP,         10

.equ K18_NET_SERVICE_READY,        1
.equ K18_NET_SERVICE_FAILED,       2

.equ K18_NET_SERVICE_LIFE_IDLE,        0
.equ K18_NET_SERVICE_LIFE_CONNECTING,  1
.equ K18_NET_SERVICE_LIFE_ACTIVE,      2
.equ K18_NET_SERVICE_LIFE_ENDED,       3
.equ K18_NET_SERVICE_LIFE_FAILED,      4
.equ K18_NET_SERVICE_INFO_BYTES,       24
.equ K18_NET_SERVICE_INFO_GENERATION,  0
.equ K18_NET_SERVICE_INFO_LIFECYCLE,   8
.equ K18_NET_SERVICE_INFO_REMOTE_IP,  12
.equ K18_NET_SERVICE_INFO_REMOTE_PORT,16

// init(x0=listen port, x1=tick Hz) compatibility wrapper selects slot zero.
// init_ctx(x0=service state,x1=private IPv6 state,x2=shared IPv6 control,
// x3=listen port,x4=tick Hz)
// initializes that owner after the shared runtime reaches LEASE_BOUND.
// step_ctx(x0=service,x1=private IPv6,x2=shared control,x3=now),
// send_ctx(x0=service,x1=private IPv6,x2=shared control,x3=data,x4=bytes,x5=now),
// close_ctx(x0=service,x1=private IPv6,x2=shared control,x3=now)
// operate on explicit caller-owned state. The runtime DMA/RX/TX queue is still
// shared and must remain single-owner until Task 7 routing is integrated.
// init(x0=listen port, x1=tick Hz) initializes the global service after the
// canonical network runtime reaches LEASE_BOUND. It requires k18_random_bytes
// to be initialized and refuses to listen if an unpredictable ISN is unavailable.
// step(x0=now ticks) compatibility wrapper uses slot zero. step_ctx polls
// timers, receives at most one packet, copies delivered
// payload before RX rearm, and sends bounded zero-window/window-update ACKs.
// DHCP maintenance shares the service TX queue. ARP and DHCP replies are
// consumed by the same RX owner before TCP filtering.
// send(x0=data,x1=bytes,x2=now) compatibility wrapper uses slot zero.
// send_ctx queues up to 1024 bytes once. QUEUED means the
// TCP bytes were accepted but the frame awaits TX completion; do not resubmit.
// BUSY means the new bytes were not accepted because a prior frame is pending.
// receive(x0=output,x1=capacity) compatibility wrapper uses slot zero.
// receive_ctx(x0=service,x1=output,x2=capacity) returns x0=status,x1=bytes copied; EMPTY means
// no payload is pending. Draining schedules a window-update ACK on the next
// step; a one-byte probe also elicits an ACK without advancing RCV.NXT.
// close(x0=now) queues an active TCP close.
// connection_info(x0=aligned writable 24-byte record) snapshots lifecycle:
// generation is monotonically increased for each accepted bare SYN; lifecycle
// remains CONNECTING until the handshake completes, ACTIVE while connected,
// and ENDED after close/timeout. IDLE is before the first peer; FAILED reflects
// a terminal service error. Peer IPv4 bytes are in network order; the port is
// native-endian u16. Both remain in the snapshot after close. Snapshots are
// level-triggered until a new SYN is accepted. The record must not overlap
// service state.
// With K18_IPV6_SERVICE, both families share the one connection and DMA
// queues. The legacy IPv4 peer field is zero for an IPv6 connection. The
// service processes RA and neighbor control with the same RX owner.
// All output, state, input and internal buffers must be disjoint where stated
// by the called builders; all product code is hand-written AArch64 assembly.

.endif
