#include <stdbool.h>
#include <stdint.h>

/* Test-only source used by QEMU models without architectural RNDR support. */
static uint64_t test_rng_state = UINT64_C(0x6b18a64f2d391075);

bool arm_drbg_test_rndr_supported(void)
{
    return true;
}

bool arm_drbg_test_rndr_read(uint64_t *value)
{
    if (!value)
        return false;
    test_rng_state ^= test_rng_state << 13;
    test_rng_state ^= test_rng_state >> 7;
    test_rng_state ^= test_rng_state << 17;
    *value = test_rng_state;
    return true;
}
