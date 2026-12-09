// SPDX-License-Identifier: Apache-2.0
// Private ABI for the bounded, single-core TCP passive-open state machine.
.ifndef K18_NET_TCP_CONN_ABI_INC
.equ K18_NET_TCP_CONN_ABI_INC, 1

#include "net_tcp_abi.inc"

.equ K18_TCP_CONN_ERR_OK,          0
.equ K18_TCP_CONN_ERR_ARGUMENT,    1
.equ K18_TCP_CONN_ERR_STATE,       2
.equ K18_TCP_CONN_ERR_CAPACITY,    3
.equ K18_TCP_CONN_ERR_SEQUENCE,    4
.equ K18_TCP_CONN_ERR_CLOSED,      5
.equ K18_TCP_CONN_ERR_TIMEOUT,     6

.equ K18_TCP_CONN_CLOSED,          0
.equ K18_TCP_CONN_LISTEN,          1
.equ K18_TCP_CONN_SYN_RECEIVED,    2
.equ K18_TCP_CONN_ESTABLISHED,     3
.equ K18_TCP_CONN_CLOSE_WAIT,      4
.equ K18_TCP_CONN_LAST_ACK,        5
.equ K18_TCP_CONN_FIN_WAIT_1,      6
.equ K18_TCP_CONN_FIN_WAIT_2,      7
.equ K18_TCP_CONN_CLOSING,         8
.equ K18_TCP_CONN_TIME_WAIT,       9

.equ K18_TCP_CONN_ACTION_NONE,     0
.equ K18_TCP_CONN_ACTION_SEND,     1
.equ K18_TCP_CONN_ACTION_CLOSED,   2
.equ K18_TCP_CONN_ACTION_ERROR,    3
.equ K18_TCP_CONN_MAX_RX_WINDOW,   16384
.equ K18_TCP_CONN_MAX_TX_BYTES,    1024
.equ K18_TCP_CONN_MAX_TICK_HZ,     1000000000
.equ K18_TCP_CONN_TIME_WAIT_SECS,  120
.equ K18_TCP_CONN_FIN_WAIT_2_SECS, 120
.equ K18_TCP_CONN_MAX_RETRIES,    4
.equ K18_TCP_CONN_CONFIG_BYTES,    16
.equ K18_TCP_CONN_STATE_BYTES,     1152

// Config: local port, receive window, initial send sequence, tick Hz, reserved.
.equ K18_TCP_CONN_CFG_LOCAL_PORT,  0
.equ K18_TCP_CONN_CFG_RX_WINDOW,   2
.equ K18_TCP_CONN_CFG_ISS,         4
.equ K18_TCP_CONN_CFG_TICK_HZ,     8
.equ K18_TCP_CONN_CFG_RESERVED,    12

// State is caller-owned, 8-byte aligned, initialized only by init.
.equ K18_TCP_CONN_ST_MAGIC,        0
.equ K18_TCP_CONN_ST_VERSION,      4
.equ K18_TCP_CONN_ST_MODE,         8
.equ K18_TCP_CONN_ST_ERROR,        12
.equ K18_TCP_CONN_ST_LOCAL_PORT,   16
.equ K18_TCP_CONN_ST_REMOTE_PORT,  18
.equ K18_TCP_CONN_ST_RX_WINDOW,    20
.equ K18_TCP_CONN_ST_ISS,          24
.equ K18_TCP_CONN_ST_SND_UNA,      28
.equ K18_TCP_CONN_ST_SND_NXT,      32
.equ K18_TCP_CONN_ST_RCV_NXT,      36
.equ K18_TCP_CONN_ST_TICK_HZ,      40
.equ K18_TCP_CONN_ST_RETRIES,      44
.equ K18_TCP_CONN_ST_TX_FLAGS,     48
.equ K18_TCP_CONN_ST_TX_LEN,       52
.equ K18_TCP_CONN_ST_TX_SEQ,       56
.equ K18_TCP_CONN_ST_TX_ACK,       60
.equ K18_TCP_CONN_ST_DEADLINE,     64
.equ K18_TCP_CONN_ST_RTO,          72
.equ K18_TCP_CONN_ST_ACTION,       76
.equ K18_TCP_CONN_ST_ACTION_FLAGS, 80
.equ K18_TCP_CONN_ST_ACTION_SEQ,   84
.equ K18_TCP_CONN_ST_ACTION_ACK,   88
.equ K18_TCP_CONN_ST_ACTION_DATA,  96
.equ K18_TCP_CONN_ST_ACTION_LEN,   104
.equ K18_TCP_CONN_ST_DELIVER_DATA, 112
.equ K18_TCP_CONN_ST_DELIVER_LEN,  120
.equ K18_TCP_CONN_ST_TX_BUFFER,    128

// Input x1 points to a validated K18_TCP_OUT_BYTES record. The caller must
// demultiplex the network address tuple to this single connection before call.
// init(x0=state, x1=config), input(x0=state, x1=TCP output, x2=ticks),
// queue(x0=state, x1=payload, x2=bytes, x3=ticks),
// close(x0=state, x1=ticks), poll(x0=state,x1=ticks). Active close uses
// FIN_WAIT_1/FIN_WAIT_2; simultaneous close uses CLOSING/TIME_WAIT. TIME_WAIT
// lasts 120 seconds, then poll reports CLOSED. FIN_WAIT_2 is also bounded to
// 120 seconds and times out if the peer never completes its close. Passive
// close uses LAST_ACK.
// Each API clears per-call action/delivery fields first. SEND actions refer to
// action_data/action_len; retransmitted payload points into state.tx_buffer.
// Delivery is a borrowed RX packet view: consume it before that RX buffer is
// reused. This module does no RX buffering, allocation, locking, or MMIO.
// Sequence arithmetic is wrap-safe if live outstanding ranges remain <2^31.
// Tick deadlines use signed-difference comparisons; tick_hz is limited to
// 1 GHz so each bounded retransmit interval remains far below 2^63 ticks.

.endif
