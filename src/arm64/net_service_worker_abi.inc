// SPDX-License-Identifier: Apache-2.0
// Caller-owned, DMA-free worker service interface for copied Ethernet frames.
.ifndef K18_NET_SERVICE_WORKER_ABI_INC
.equ K18_NET_SERVICE_WORKER_ABI_INC, 1
#include "net_ip_abi.inc"
#include "net_l2_abi.inc"
#include "net_tcp_frame_abi.inc"
#include "net_tcp_conn_abi.inc"

.equ K18_NET_WORKER_MAGIC,          0x3152575338314b // K18SWR1
.equ K18_NET_WORKER_VERSION,        1
.equ K18_NET_WORKER_STATE_BYTES,    3520
.equ K18_NET_WORKER_MAX_FRAME,      1514
.equ K18_NET_WORKER_MIN_FRAME,      54
.equ K18_NET_WORKER_SEGMENT_BYTES,  1044
.equ K18_NET_WORKER_RX_BYTES,       1024

.equ K18_NET_WORKER_ST_MAGIC,       0
.equ K18_NET_WORKER_ST_VERSION,     8
.equ K18_NET_WORKER_ST_STATUS,      12
.equ K18_NET_WORKER_ST_FAMILY,      16
.equ K18_NET_WORKER_ST_LOCAL_PORT,  18
.equ K18_NET_WORKER_ST_PEER_PORT,   20
.equ K18_NET_WORKER_ST_MTU,         22
.equ K18_NET_WORKER_ST_TICK_HZ,     24
.equ K18_NET_WORKER_ST_ISS,         28
.equ K18_NET_WORKER_ST_LOCAL_MAC,   32
.equ K18_NET_WORKER_ST_PEER_MAC,    40
.equ K18_NET_WORKER_ST_LOCAL_IP,    48
.equ K18_NET_WORKER_ST_PEER_IP,     64
.equ K18_NET_WORKER_ST_CONN,        80
.equ K18_NET_WORKER_ST_IP_VIEW,     1232
.equ K18_NET_WORKER_ST_TCP_VIEW,    1296
.equ K18_NET_WORKER_ST_TCP_ARGS,    1344
.equ K18_NET_WORKER_ST_FRAME_ADDR,  1376
.equ K18_NET_WORKER_ST_SEGMENT,     1424
.equ K18_NET_WORKER_ST_RX_LEN,      2480
.equ K18_NET_WORKER_ST_RX_DATA,     2488
.equ K18_NET_WORKER_ST_WINDOW_UPDATE_PENDING, 3512
.if (K18_NET_WORKER_ST_RX_DATA + K18_NET_WORKER_RX_BYTES) > K18_NET_WORKER_STATE_BYTES
.error "worker service state is too small"
.endif
.if (K18_NET_WORKER_ST_WINDOW_UPDATE_PENDING + 8) > K18_NET_WORKER_STATE_BYTES
.error "worker service state is too small for window-update metadata"
.endif

.equ K18_NET_WORKER_OK,             0
.equ K18_NET_WORKER_ARGUMENT,       1
.equ K18_NET_WORKER_STATE,          2
.equ K18_NET_WORKER_DROP,           3
.equ K18_NET_WORKER_CAPACITY,       4
.equ K18_NET_WORKER_TCP,            5
.equ K18_NET_WORKER_BUSY,           6
.equ K18_NET_WORKER_CLOSED,         7
.equ K18_NET_WORKER_MTU,            8

// Init takes a caller-initialized, 16-byte-aligned record. The caller must
// supply a per-worker unpredictable ISS from its independent DRBG. All tuple
// addresses and MACs are wire-order bytes. The API contains no runtime, DMA,
// virtio, allocator, or global-state references. IPv4 MTU must be 68..1500;
// IPv6 MTU must be at least 1280. Ingress IP totals and all generated frames
// are bounded by the configured family-specific MTU.
// init(x0=state) -> status
// step(x0=state,x1=copied-frame,x2=length,x3=now,x4=output,x5=capacity)
//   -> x0=status,x1=output bytes. Zero bytes means a validated packet that
//      requires no response or a rejected packet. TCP delivery is copied into
//      ST_RX_DATA and remains valid until consume or state wipe. The copied
//      frame pointer must be at least 2-byte aligned, as required by the fixed
//      Ethernet/IP/TCP halfword accesses in the parsers.
// rx_consume(x0=state) -> status. Call after consuming RX_DATA; wipes the
// bounded receive slot, clears RX_LEN and invalidates the TCP delivery view.
// The next poll emits an ACK advertising the reopened receive window.
// step requires output capacity of at least MAX_FRAME before it changes TCP
// state. It handles input-driven TCP actions (including duplicate-SYN reply
// and sequence ACKs) through net_tcp_conn; timer polling/retransmission and
// application/TLS scheduling are intentionally outside this frame primitive.
// While RX_LEN is nonzero, payload-bearing input is dropped before TCP state
// mutation; the peer may retransmit after rx_consume.
// queue_output(x0=state,x1=payload,x2=1..1024 bytes,x3=now,
//             x4=output,x5=capacity>=MAX_FRAME)
//   -> x0=status,x1=frame bytes. Queues one segment and builds its Ethernet
//      frame. BUSY means no bytes were queued. After dispatcher backpressure,
//      retry the same built frame; do not queue the payload a second time.
//      MTU means the output IP packet would exceed the configured path MTU.
// poll(x0=state,x1=now,x2=output,x3=capacity>=MAX_FRAME)
//   -> x0=status,x1=frame bytes. Emits a due retransmission or zero bytes if
//      no action is ready. CLOSED means TCP teardown completed.
// close(x0=state,x1=now,x2=output,x3=capacity>=MAX_FRAME)
//   -> x0=status,x1=FIN frame bytes. Requires no unread TCP delivery and
//      SND_UNA==SND_NXT with no pending TX flags. BUSY preserves state.
.endif
