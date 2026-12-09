// SPDX-License-Identifier: Apache-2.0
.ifndef K18_TLS13_APPLICATION_KEYS_ABI_INC
.equ K18_TLS13_APPLICATION_KEYS_ABI_INC, 1

// k18_tls13_application_keys(out, capacity, handshake, handshake_len,
//                            finished_hash, hash_len) -> status in x0
// TLS_AES_128_GCM_SHA256, RFC 9846 sections 7.1 and 7.3. x0..x5 in order.
// handshake is the 32-byte handshake secret at K18_TLS13_SCHED_HANDSHAKE.
// finished_hash is the 32-byte transcript digest after appending the complete
// server Finished handshake message, before any subsequent client messages.
// Mapped buffers may be unaligned; both read-only input spans may alias.
// The full output capacity must not wrap. The written prefix must be disjoint
// from both inputs, and all three live spans must be disjoint from the stack
// reservation below. Errors preserve caller buffers. Callers serialize access.
//
// Direction means sender. Copy the 28 contiguous key/IV bytes for each
// direction to the start of its fresh record AEAD context. Initialize the
// sequence and budget separately when activating that epoch. The caller owns
// all returned bytes and erases them on close/fatal error or supersession.
.equ K18_TLS13_APP_CLIENT_TRAFFIC, 0   // 32 bytes
.equ K18_TLS13_APP_SERVER_TRAFFIC, 32  // 32 bytes
.equ K18_TLS13_APP_CLIENT_KEY,     64  // 16 bytes
.equ K18_TLS13_APP_CLIENT_IV,      80  // 12 bytes
.equ K18_TLS13_APP_SERVER_KEY,     92  // 16 bytes
.equ K18_TLS13_APP_SERVER_IV,      108 // 12 bytes
.equ K18_TLS13_APP_BYTES,          120
.equ K18_TLS13_APP_STACK,          5120 // Includes nested HKDF/HMAC/SHA frames

.equ K18_TLS13_APP_OK,       0
.equ K18_TLS13_APP_ARGUMENT, 1
.equ K18_TLS13_APP_LENGTH,   2
.equ K18_TLS13_APP_CAPACITY, 3
.equ K18_TLS13_APP_OVERLAP,  4
.equ K18_TLS13_APP_CRYPTO,   5
.endif
