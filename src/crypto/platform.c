#include "crypto.h"

static bool crypto_ready;

bool arm_crypto_platform_ready(void)
{
    return crypto_ready;
}

bool arm_crypto_platform_init(const uint8_t seed[32])
{
#if defined(__aarch64__)
    if (!seed) {
        crypto_ready = false;
        return false;
    }

    uint64_t isar0;
    __asm__ volatile("mrs %0, ID_AA64ISAR0_EL1" : "=r"(isar0));
    uint64_t aes = (isar0 >> 4) & 0xfu;
    uint64_t rndr = (isar0 >> 60) & 0xfu;
    if (aes < 2u) {
        crypto_ready = false;
        return false;
    }
#if defined(K18_TEST_CRYPTO)
    (void)rndr; /* The QEMU harness injects test-only random words. */
#else
    if (rndr == 0u) {
        crypto_ready = false;
        return false;
    }
#endif

    uint64_t cpacr;
    __asm__ volatile("mrs %0, CPACR_EL1" : "=r"(cpacr));
    cpacr |= UINT64_C(3) << 20; /* FPEN=0b11: EL0/EL1 SIMD and FP enabled. */
    __asm__ volatile("msr CPACR_EL1, %0\n\tisb" :: "r"(cpacr) : "memory");

    /* Make AES safe to call while CTR-DRBG is seeded below. */
    crypto_ready = true;
    if (!arm_drbg_seed(seed)) {
        crypto_ready = false;
        return false;
    }
    return true;
#else
    (void)seed;
    crypto_ready = false;
    return false;
#endif
}
