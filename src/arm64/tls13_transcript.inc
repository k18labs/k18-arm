// SPDX-License-Identifier: Apache-2.0
.ifndef K18_TLS13_TRANSCRIPT_INC
.equ K18_TLS13_TRANSCRIPT_INC, 1

// Private AAPCS64 ABI, RFC 9846 section 4.1 (SHA-256 profile).
// k18_tls13_transcript_init(state, backing, capacity)
// k18_tls13_transcript_append(state, complete_handshake, bytes)
// k18_tls13_transcript_hash(state, output, output_bytes)
// k18_tls13_transcript_hrr(state)
// State is 8-byte aligned. The backing store (1..65536 bytes), message and
// output can be unaligned. All live spans must be pairwise disjoint. The
// caller owns mapped storage and serializes access to state and backing.
// Hash requires output_bytes to be exactly 32.
// Init sets length to zero. Append expects exactly one message, including
// its type and uint24 body length. The caller validates body and ordering.
// HRR requires exactly the first ClientHello and replaces it with message_hash.
// The caller appends the actual HelloRetryRequest and subsequent messages.
// Hash and HRR reserve the stack span below. x0 returns status. Failure
// preserves caller storage. Only the prefix of length USED is meaningful.
.equ K18_TLS13_TRANSCRIPT_MAGIC,       0
.equ K18_TLS13_TRANSCRIPT_VERSION,     4
.equ K18_TLS13_TRANSCRIPT_BUFFER,      8
.equ K18_TLS13_TRANSCRIPT_CAPACITY,   16
.equ K18_TLS13_TRANSCRIPT_USED,       24
.equ K18_TLS13_TRANSCRIPT_BYTES,      32
.equ K18_TLS13_TRANSCRIPT_TAG,        0x31525454  // TTR1
.equ K18_TLS13_TRANSCRIPT_V1,          1
.equ K18_TLS13_TRANSCRIPT_MAX,     65536
.equ K18_TLS13_TRANSCRIPT_STACK,     480  // 64 wrapper + 416 SHA-256

.equ K18_TLS13_TRANSCRIPT_OK,         0
.equ K18_TLS13_TRANSCRIPT_ARGUMENT,   1
.equ K18_TLS13_TRANSCRIPT_STATE,      2
.equ K18_TLS13_TRANSCRIPT_LENGTH,     3
.equ K18_TLS13_TRANSCRIPT_LIMIT,      4
.equ K18_TLS13_TRANSCRIPT_OVERLAP,    5
.equ K18_TLS13_TRANSCRIPT_CRYPTO,     6
.endif
