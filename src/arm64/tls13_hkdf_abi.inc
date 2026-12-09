// SPDX-License-Identifier: Apache-2.0
// ABI for strict TLS 1.3 HKDF-Expand-Label.
.ifndef K18_TLS13_HKDF_ABI_INC
.equ K18_TLS13_HKDF_ABI_INC, 1

#include "hmac_hkdf_abi.inc"

.equ K18_TLS13_HKDF_OK,        0
.equ K18_TLS13_HKDF_ARGUMENT,  1
.equ K18_TLS13_HKDF_LENGTH,    2
.equ K18_TLS13_HKDF_OVERLAP,   3
.equ K18_TLS13_HKDF_CRYPTO,    4
.equ K18_TLS13_HKDF_CAPACITY,  5

.equ K18_TLS13_HKDF_SECRET_BYTES, 32
.equ K18_TLS13_HKDF_MAX_OUTPUT,   255
.equ K18_TLS13_HKDF_MAX_LABEL,    249 // Prefix "tls13 " is six bytes.
.equ K18_TLS13_HKDF_MAX_CONTEXT,  255
.equ K18_TLS13_HKDF_MAX_INFO,     514
.equ K18_TLS13_HKDF_FRAME_BYTES,  640
.equ K18_TLS13_HKDF_INFO_OFFSET,   96

// k18_tls13_hkdf_expand_label(x0=out, x1=out_bytes, x2=secret32,
//                             x3=label, x4=label_bytes,
//                             x5=context, x6=context_bytes,
//                             x7=output_capacity) -> status.
// Implements the RFC 9846 TLS 1.3 HKDF-Expand-Label construction (originally
// specified in RFC 8446) with the mandatory "tls13 " prefix.
// Output length is 1..255 bytes, label is 1..249 bytes, and context is
// 0..255 bytes, and out_bytes must not exceed output_capacity. Inputs may alias
// each other; output must not overlap any input
// or this routine's private frame. Validation failures leave output untouched.
// Secret scratch is cleared on all post-validation exits.

.endif
