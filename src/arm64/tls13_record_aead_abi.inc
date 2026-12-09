// SPDX-License-Identifier: Apache-2.0
.ifndef K18_TLS13_RECORD_AEAD_ABI_INC
.equ K18_TLS13_RECORD_AEAD_ABI_INC, 1
#include "aes_gcm_abi.inc"

// One caller-owned, 8-byte aligned context per direction and traffic epoch.
// The caller installs a fresh key/IV, initializes seq=0, sets an exclusive
// record budget, serializes access, and erases the context on fatal error/close.
.equ K18_TLS13_AEAD_KEY,          0   // 16 bytes, TLS_AES_128_GCM_SHA256
.equ K18_TLS13_AEAD_IV,          16   // 12 bytes, followed by 4 unused bytes
.equ K18_TLS13_AEAD_SEQ,         32   // uint64, native endian
.equ K18_TLS13_AEAD_LIMIT,       40   // uint64, native endian
.equ K18_TLS13_AEAD_CTX_BYTES,   48
.equ K18_TLS13_AEAD_WRITE_LIMIT, (1 << 24) // conservative RFC 9846 §5.5 budget
.equ K18_TLS13_AEAD_MAX_CONTENT, 16384
.equ K18_TLS13_AEAD_MAX_INNER,   (K18_TLS13_AEAD_MAX_CONTENT+1)
.equ K18_TLS13_AEAD_MAX_WIRE,    (5 + K18_TLS13_AEAD_MAX_INNER + 16)
.equ K18_TLS13_AEAD_STACK,       (36*1024) // includes nested AES-GCM frames

.equ K18_TLS13_AEAD_OK,          0
.equ K18_TLS13_AEAD_ARGUMENT,    1
.equ K18_TLS13_AEAD_LENGTH,      2
.equ K18_TLS13_AEAD_FORMAT,      3
.equ K18_TLS13_AEAD_CAPACITY,    4
.equ K18_TLS13_AEAD_OVERLAP,     5
.equ K18_TLS13_AEAD_SEQUENCE,    6
.equ K18_TLS13_AEAD_AUTH,        7
.equ K18_TLS13_AEAD_CRYPTO,      8

// k18_tls13_record_seal(x0=ctx, x1=content, x2=len, x3=wire, x4=capacity,
//                       x5=inner type, x6=zero padding length)
// k18_tls13_record_open(x0=ctx, x1=wire, x2=exact len, x3=content, x4=capacity)
// Return x0=status, x1=bytes published, x2=inner type; both results are zero
// on error. Output and sequence are committed together after all checks pass.
// The caller provides mapped, nonwrapping, mutually disjoint spans for ctx,
// input, output capacity, and private stack. Zero-length spans may be null.
// Content types: handshake (nonempty), alert (two bytes), application_data.
// Callers handle handshake state, alerts, and negotiated record_size_limit.
// RFC 9846 section 5.4 allows 16385 bytes for content, type and padding.
.endif
