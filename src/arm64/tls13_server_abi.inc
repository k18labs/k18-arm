// SPDX-License-Identifier: Apache-2.0
// ABI for the bounded TLS 1.3 ServerHello handshake-message builder.
.ifndef K18_TLS13_SERVER_ABI_INC
.equ K18_TLS13_SERVER_ABI_INC, 1

#include "tls13_abi.inc"

.equ K18_TLS13_SERVER_OK,               0
.equ K18_TLS13_SERVER_RETRY,            1
.equ K18_TLS13_SERVER_ERR_ARGUMENT,     2
.equ K18_TLS13_SERVER_ERR_STATE,        3
.equ K18_TLS13_SERVER_ERR_PROFILE,      4
.equ K18_TLS13_SERVER_ERR_CAPACITY,     5
.equ K18_TLS13_SERVER_ERR_ALIAS,        6

.equ K18_TLS13_SERVER_HELLO_TYPE,       2
.equ K18_TLS13_SERVER_HELLO_BODY_FIXED, 86
.equ K18_TLS13_SERVER_HELLO_BYTES_FIXED,90
.equ K18_TLS13_SERVER_HELLO_MAX_BYTES,  122
.equ K18_TLS13_SERVER_HELLO_EXT_BYTES,  46
.equ K18_TLS13_SERVER_HELLO_MAGIC,      0x31534853 // SHS1

// k18_tls13_server_hello_build(x0=validated ClientHello view,
//                              x1=32-byte server random,
//                              x2=32-byte server X25519 public share,
//                              x3=output, x4=output capacity)
// returns x0=status, x1=bytes written on success. RETRY means the parser view
// offered X25519 but no key share; no output is written. The output is one
// complete ServerHello handshake message, excluding TLS record framing.
// Random/share bytes are caller supplied (TLS RNG and X25519 remain separate).
// The builder revalidates parser-view bounds and rejects output overlap with
// every input before writing, so all errors leave output unchanged.

.endif
