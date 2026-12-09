// SPDX-License-Identifier: Apache-2.0
.ifndef K18_CRYPTO_HMAC_HKDF_ABI_INC
.equ K18_CRYPTO_HMAC_HKDF_ABI_INC, 1

.equ K18_CRYPTO_OK,          0
.equ K18_CRYPTO_ARGUMENT,    1
.equ K18_CRYPTO_LENGTH,      2
.equ K18_CRYPTO_OVERLAP,     3

.equ K18_HMAC_SHA256_BYTES,  32
.equ K18_HMAC_MAX_KEY,       2048
.equ K18_HMAC_MAX_DATA,      2048
.equ K18_HKDF_MAX_INFO,      1024
.equ K18_HKDF_MAX_OUTPUT,    8160
.equ K18_HKDF_PRK_BYTES,     32

// hmac_sha256(out32, key, key_bytes, data, data_bytes) -> status.
// Empty key and message are valid and may use null pointers. Nonempty buffers
// must be non-null, non-wrapping, and pairwise disjoint from the output.
// key <= 2048 bytes; data <= 2048 bytes. Buffers may be unaligned.
// hkdf_sha256_extract(prk32, salt, salt_bytes, ikm, ikm_bytes) -> status.
// Empty salt is treated as 32 zero bytes per RFC 5869. Salt and IKM are each
// <= 2048 bytes. All inputs are byte spans, may be unaligned, and are disjoint
// from the 32-byte output.
// hkdf_sha256_expand(out, out_bytes, prk32, info, info_bytes) -> status.
// Output is <= 8160 bytes (255 blocks), info <= 1024 bytes. Zero output is a
// valid no-op and may use null out; info may be null only when empty. Output
// must not overlap PRK or info. Validation failures occur before output writes.
// A hardware/internal SHA failure during multi-block expansion may leave prior
// output blocks written; callers should discard output whenever status != OK.

.endif
