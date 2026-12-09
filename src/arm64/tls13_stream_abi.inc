// SPDX-License-Identifier: Apache-2.0
.ifndef K18_TLS13_STREAM_ABI_INC
.equ K18_TLS13_STREAM_ABI_INC, 1

.equ K18_TLS13_STREAM_INCOMPLETE, 0
.equ K18_TLS13_STREAM_READY,      1
.equ K18_TLS13_STREAM_ERR_ARGUMENT, 2
.equ K18_TLS13_STREAM_ERR_OVERLAP,  3
.equ K18_TLS13_STREAM_ERR_STATE,    4
.equ K18_TLS13_STREAM_ERR_FORMAT,   5
.equ K18_TLS13_STREAM_ERR_LIMIT,    6
.equ K18_TLS13_STREAM_ERR_BUSY,     7

.equ K18_TLS13_STREAM_HEADER_BYTES, 5
.equ K18_TLS13_STREAM_MAX_CIPHERTEXT, 16640
.equ K18_TLS13_STREAM_MAX_WIRE, (K18_TLS13_STREAM_HEADER_BYTES+K18_TLS13_STREAM_MAX_CIPHERTEXT)
.equ K18_TLS13_STREAM_BUFFER, 24
.equ K18_TLS13_STREAM_BUFFER_BYTES, K18_TLS13_STREAM_MAX_WIRE
.equ K18_TLS13_STREAM_STATE_BYTES, 16672
.equ K18_TLS13_STREAM_MAGIC, 0
.equ K18_TLS13_STREAM_USED, 8
.equ K18_TLS13_STREAM_NEED, 16
.equ K18_TLS13_STREAM_MAGIC_VALUE, 0x31525453 // STR1

.equ K18_TLS13_STREAM_RESULT_BYTES, 24
.equ K18_TLS13_STREAM_RESULT_CONSUMED, 0
.equ K18_TLS13_STREAM_RESULT_LENGTH, 4
.equ K18_TLS13_STREAM_RESULT_RECORD, 8
.equ K18_TLS13_STREAM_RESULT_RESERVED, 16

// k18_tls13_stream_init(x0=16672-byte aligned state)
// Initializes caller-owned storage; returns STREAM_OK (INCOMPLETE).
// k18_tls13_stream_feed(x0=state, x1=input, x2=input bytes, x3=24-byte result)
// consumes up to one whole TLS record and returns INCOMPLETE or READY. Result
// reports exact consumed bytes. READY borrows one complete wire record from
// state+BUFFER until release; the caller may re-submit unconsumed input only
// after calling release and using the borrowed record.
// feed accepts outer content types 20..23, ignores legacy_record_version as
// required by TLS 1.3, and bounds ciphertext length to 16640 bytes. It validates
// framing only; TLS semantics remain the connection layer's responsibility.
// State, input, and result spans must be disjoint. On errors, result is
// untouched. Invalid header errors wipe buffered bytes and reset used/need.
// k18_tls13_stream_release(x0=state) wipes a completed borrowed record and
// resets state. Releasing before READY returns ERR_STATE.

.endif
