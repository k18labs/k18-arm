#ifndef K18_ARM_CRYPTO_H
#define K18_ARM_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t state[8];
    uint64_t total_bytes;
    uint8_t block[64];
    size_t used;
} arm_sha256_ctx;

bool arm_sha256_init(arm_sha256_ctx *ctx);
bool arm_sha256_update(arm_sha256_ctx *ctx, const uint8_t *data, size_t len);
bool arm_sha256_final(arm_sha256_ctx *ctx, uint8_t digest[32]);
bool arm_sha256(uint8_t digest[32], const uint8_t *data, size_t len);

bool arm_hmac_sha256(uint8_t digest[32], const uint8_t *key, size_t key_len,
                     const uint8_t *data, size_t data_len);
bool arm_hkdf_sha256_extract(uint8_t prk[32], const uint8_t *salt, size_t salt_len,
                             const uint8_t *ikm, size_t ikm_len);
bool arm_hkdf_sha256_expand(uint8_t *out, size_t out_len, const uint8_t prk[32],
                            const uint8_t *info, size_t info_len);

bool arm_aes128_gcm_seal(uint8_t *ciphertext, uint8_t tag[16],
                         const uint8_t key[16], const uint8_t nonce[12],
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *plaintext, size_t plaintext_len);
bool arm_aes128_gcm_open(uint8_t *plaintext, const uint8_t key[16],
                         const uint8_t nonce[12], const uint8_t *aad,
                         size_t aad_len, const uint8_t *ciphertext,
                         size_t ciphertext_len, const uint8_t tag[16]);

/* Internal crypto use. Inputs are staged first, so output may overlap either input. */
bool arm_aes128_encrypt_block(uint8_t out[16], const uint8_t key[16],
                              const uint8_t input[16]);

/*
 * RFC 7748 scalar and point byte order. Returns false for an all-zero result.
 * Output may exactly or partially overlap either input; inputs are staged first.
 */
bool arm_x25519(uint8_t shared[32], const uint8_t scalar[32],
                const uint8_t point[32]);
void arm_x25519_public(uint8_t public_key[32], const uint8_t scalar[32]);

/*
 * P-256 ECDSA with a caller-supplied nonce: big-endian 32-byte inputs and
 * fixed-width r||s output. Signature output may exactly or partially overlap
 * any input; inputs are staged first.
 */
bool arm_p256_sign(uint8_t signature[64], const uint8_t private_key[32],
                   const uint8_t nonce[32], const uint8_t digest[32]);

/* Seed only with UEFI RNG output; runtime requests fail closed before seeding. */
bool arm_drbg_seed(const uint8_t seed[32]);
bool arm_drbg_generate(uint8_t *out, size_t len);
bool arm_drbg_reseed(const uint8_t seed[32]);

/* Validate AES/PMULL/RNDR, enable SIMD at EL1, and seed the DRBG from UEFI. */
bool arm_crypto_platform_init(const uint8_t seed[32]);
bool arm_crypto_platform_ready(void);

#endif
