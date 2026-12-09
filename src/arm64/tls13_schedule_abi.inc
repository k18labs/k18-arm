// SPDX-License-Identifier: Apache-2.0
.ifndef K18_TLS13_SCHEDULE_ABI_INC
.equ K18_TLS13_SCHEDULE_ABI_INC, 1

// k18_tls13_handshake_keys(out, capacity, shared, shared_bytes, hash, hash_bytes)
// x0..x5 as listed, x0 returns status. Full TLS 1.3 handshake without a PSK,
// using X25519, SHA-256 and AES-128-GCM (RFC 9846 sections 7.1 and 7.3;
// originally specified in RFC 8446).
// shared and hash are 32-byte inputs. hash covers the handshake through
// ServerHello, including the RFC message_hash transformation after a retry.
// Caller supplies readable inputs and a writable, nonwrapping output span.
// Buffers may be unaligned. Read-only inputs may alias. The 216 result bytes
// must be disjoint from both inputs. No buffer may overlap the used stack.
// An all-zero shared secret is refused. Output is unchanged on every error.
// Only the fields below are published on success. Caller owns their lifetime
// and erasure, and must separately erase its input shared secret.
.equ K18_TLS13_SCHEDULE_OK,          0
.equ K18_TLS13_SCHEDULE_ARGUMENT,    1
.equ K18_TLS13_SCHEDULE_LENGTH,      2
.equ K18_TLS13_SCHEDULE_CAPACITY,    3
.equ K18_TLS13_SCHEDULE_OVERLAP,     4
.equ K18_TLS13_SCHEDULE_ZERO_SHARED, 5
.equ K18_TLS13_SCHEDULE_CRYPTO,      6

.equ K18_TLS13_SCHED_HANDSHAKE,       0  // 32 bytes
.equ K18_TLS13_SCHED_CLIENT_TRAFFIC, 32  // 32 bytes each
.equ K18_TLS13_SCHED_SERVER_TRAFFIC, 64
.equ K18_TLS13_SCHED_CLIENT_FINISHED,96  // 32 bytes each
.equ K18_TLS13_SCHED_SERVER_FINISHED,128
.equ K18_TLS13_SCHED_CLIENT_KEY,     160 // 16 bytes each
.equ K18_TLS13_SCHED_SERVER_KEY,     176
.equ K18_TLS13_SCHED_CLIENT_IV,      192 // 12 bytes each
.equ K18_TLS13_SCHED_SERVER_IV,      204
.equ K18_TLS13_SCHED_BYTES,          216
// Includes the deepest nested Expand-Label, HKDF, HMAC and SHA-256 frames.
// The complete region is erased after any call that starts derivation.
.equ K18_TLS13_SCHED_STACK,          5120
.endif
