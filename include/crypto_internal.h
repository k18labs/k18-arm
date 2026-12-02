#ifndef K18_ARM_CRYPTO_INTERNAL_H
#define K18_ARM_CRYPTO_INTERNAL_H

#include <stdbool.h>
#include <stdint.h>

/* Kernel-only dispatch state and implementation entry point. */
bool arm_sha256_asm_active(void);
void arm_sha256_compress_sha2(uint32_t state[8], const uint8_t block[64]);

#endif
