// SPDX-License-Identifier: Apache-2.0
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
.endif
