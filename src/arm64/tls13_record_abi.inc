// SPDX-License-Identifier: Apache-2.0
.ifndef K18_TLS13_RECORD_ABI_INC
.equ K18_TLS13_RECORD_ABI_INC, 1

.equ K18_TLS13_RECORD_OK,              0
.equ K18_TLS13_RECORD_ERR_ARGUMENT,    1
.equ K18_TLS13_RECORD_ERR_LENGTH,      2
.equ K18_TLS13_RECORD_ERR_FORMAT,      3
.equ K18_TLS13_RECORD_ERR_LIMIT,       4
.equ K18_TLS13_RECORD_ERR_OVERLAP,     5

.equ K18_TLS13_RECORD_APPLICATION_DATA,23
.equ K18_TLS13_RECORD_MIN_CIPHERTEXT,  17 // inner content type + 16-byte GCM tag
.equ K18_TLS13_RECORD_MAX_CIPHERTEXT,  16640 // RFC 9846 section 5.2 generic ciphertext limit
.equ K18_TLS13_RECORD_MAX_WIRE, (5+K18_TLS13_RECORD_MAX_CIPHERTEXT)
.equ K18_TLS13_RECORD_VIEW_BYTES,      24
.equ K18_TLS13_RECORD_VIEW_MAGIC,      0
.equ K18_TLS13_RECORD_VIEW_VERSION,    4
.equ K18_TLS13_RECORD_VIEW_RESERVED,   6
.equ K18_TLS13_RECORD_VIEW_PAYLOAD,    8
.equ K18_TLS13_RECORD_VIEW_LENGTH,     16
.equ K18_TLS13_RECORD_VIEW_TAIL,       20
.equ K18_TLS13_RECORD_VIEW_MAGIC_VALUE,0x31525654 // TVR1

// k18_tls13_record_view(x0=complete record, x1=exact bytes, x2=24-byte aligned view)
// accepts only a single outer application_data record with legacy version 0303,
// a bounded ciphertext length, and exact framing. It returns a borrowed payload
// pointer; it does not authenticate/decrypt the payload or change TLS state.
// Input and output spans are disjoint, and the result is untouched on failure.
// k18_tls13_record_nonce(x0=12-byte static IV, x1=uint64 sequence, x2=12-byte output)
// returns the TLS 1.3 XOR-derived nonce. IV/output must be non-null, non-wrapping,
// and disjoint. The caller owns sequence-limit enforcement and must not reuse a
// sequence number with the same traffic key.
.endif
