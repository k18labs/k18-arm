// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
.ifndef K18_NET_HTTPS_APP_ABI_INC
.equ K18_NET_HTTPS_APP_ABI_INC, 1
#include "net_service_abi.inc"
#include "tls13_connection.inc"
#include "tls13_stream_abi.inc"
#include "net_http_abi.inc"

.equ K18_HTTPS_PORT,             443
.equ K18_HTTPS_TICK_HZ,          1
.equ K18_HTTPS_HANDSHAKE_SEC,    30
.equ K18_HTTPS_IDLE_SEC,         120
.equ K18_HTTPS_REQUEST_SEC,      30
.equ K18_HTTPS_RESPONSE_FRAGMENT, 8192
.equ K18_HTTPS_RX_BYTES,         1024
.equ K18_HTTPS_STATE_BYTES,      241024
.equ K18_HTTPS_CLIENT_INPUT_MAX,  K18_HTTPS_RX_BYTES

// Per-client byte API statuses. It is transport-free and never queues output.
.equ K18_HTTPS_CLIENT_OK,        0
.equ K18_HTTPS_CLIENT_BUSY,      1
.equ K18_HTTPS_CLIENT_ARGUMENT,  2
.equ K18_HTTPS_CLIENT_STATE,     3
.equ K18_HTTPS_CLIENT_FATAL,     4

// Publicly observable lifecycle and exact bounded product scratch offsets.
.equ HTTPS_RX_LEN,         0
.equ HTTPS_RX_OFF,         8
.equ HTTPS_WIRE_LEN,       16
.equ HTTPS_WIRE_OFF,       24
.equ HTTPS_AFTER_WIRE,     32
.equ HTTPS_GENERATION,     40
.equ HTTPS_TLS_ACTIVE,     48
.equ HTTPS_REQUEST_LEN,    56
.equ HTTPS_REQUEST,        64
.equ HTTPS_PLAIN,          16448
.equ HTTPS_WIRE,           32832
.equ HTTPS_STREAM,         98368
.equ HTTPS_STREAM_RESULT,  115040
.equ HTTPS_CONN_INFO,      115064
.equ HTTPS_HTTP_OUT,       115096
.equ HTTPS_RESP_PTR,       115136
.equ HTTPS_RESP_LEN,       115144
.equ HTTPS_RESP_OFF,       115152
.equ HTTPS_CONN,           115168
.equ HTTPS_RX_BUFFER,      238048
.equ HTTPS_TICK_HZ_VALUE,  240000
.equ HTTPS_SITE_DESC,      240016

.equ HTTPS_AFTER_NONE,       0
.equ HTTPS_AFTER_RESPONSE,   1
.equ HTTPS_AFTER_TCP_CLOSE,  2
.equ HTTPS_AFTER_FATAL,      3

// k18_https_client_prepare_ctx(state, tick_hz) -> x0=status. Clears one
// caller-owned HTTPS_STATE_BYTES region, installs the immutable product site
// descriptor and positive monotonic tick rate, and initializes its TLS stream.
// State must be 16-byte aligned and must not overlap the immutable site blob,
// TLS certificate flight, or private scalar. This initializes no TCP service.
// k18_https_client_start_ctx(state, peer_generation, current_tick) -> x0=status.
// Requires a prepared, inactive state after TCP establishment. Creates the
// TLS connection with a checked HANDSHAKE_SEC deadline and activates this
// context. Certificate and private key bytes remain shared and read-only.

// k18_https_client_input_ctx(state, copied_bytes, length, monotonic_tick)
// requires 16-byte-aligned caller-owned HTTPS_STATE_BYTES storage with an
// initialized TLS stream, live TLS connection, active flag, tick frequency,
// and immutable site descriptor. The TLS identity bytes and scalar referenced
// by the connection must remain valid and immutable for its lifetime. The byte
// span must be disjoint from state.
// length is bounded by K18_HTTPS_CLIENT_INPUT_MAX. Existing output must be
// acknowledged first. For a zero-length call, buffered RX suffix is resumed.
// Returns x0=status, x1=remaining output bytes, x2=next wire byte pointer,
// x3=HTTPS_AFTER_WIRE disposition. Output remains caller-owned until drained.
// This API never touches service, runtime, or DMA state and never queues TX.
// k18_https_client_output_consume_ctx(state, consumed_bytes, monotonic_tick)
// advances only the caller-confirmed queued portion. Once the current wire is
// fully consumed it seals a pending response fragment or resumes buffered RX.
// Returns the same four fields as input_ctx. It does not submit TCP output.
// A FATAL result is terminal: the owner must stop using and securely reap or
// wipe the client state before reuse.
.endif
