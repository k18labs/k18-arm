#include "crypto.h"

#include <stdint.h>

#define DRBG_MAX_REQUEST_BYTES ((size_t)65536)
#define DRBG_RESEED_INTERVAL 64u

struct arm_drbg_state {
    uint8_t key[16];
    uint8_t value[16];
    uint64_t last_rndr;
    uint32_t requests;
    uint8_t initialized;
    uint8_t have_last_rndr;
};

static struct arm_drbg_state drbg;
static uint32_t drbg_lock_word;

static void drbg_lock(void)
{
    while (__atomic_exchange_n(&drbg_lock_word, 1u, __ATOMIC_ACQUIRE)) {
#if defined(__aarch64__)
        __asm__ volatile("yield" ::: "memory");
#endif
    }
}

static void drbg_unlock(void)
{
    __atomic_store_n(&drbg_lock_word, 0u, __ATOMIC_RELEASE);
}

#if defined(K18_DRBG_HOST_TEST) || defined(K18_DRBG_QEMU_TEST)
extern bool arm_drbg_test_rndr_supported(void);
extern bool arm_drbg_test_rndr_read(uint64_t *value);
static bool rndr_supported(void) { return arm_drbg_test_rndr_supported(); }
static bool rndr_read(uint64_t *value) { return arm_drbg_test_rndr_read(value); }
#else
extern bool arm_rndr_supported(void);
extern bool arm_rndr_read(uint64_t *value);
static bool rndr_supported(void) { return arm_rndr_supported(); }
static bool rndr_read(uint64_t *value) { return arm_rndr_read(value); }
#endif

#if defined(__aarch64__) && !defined(K18_DRBG_HOST_TEST)
extern bool arm_crypto_platform_ready(void);
static bool crypto_platform_ready(void) { return arm_crypto_platform_ready(); }
#else
static bool crypto_platform_ready(void) { return true; }
#endif

static void secure_zero(void *pointer, size_t bytes)
{
    volatile uint8_t *p = (volatile uint8_t *)pointer;
    while (bytes--)
        *p++ = 0;
}

static bool bytes_nonzero(const uint8_t *bytes, size_t length)
{
    uint8_t any = 0;
    for (size_t i = 0; i < length; ++i)
        any |= bytes[i];
    return any != 0;
}

static void clear_state(void)
{
    secure_zero(&drbg, sizeof(drbg));
}

static void increment_value(void)
{
    for (int i = 15; i >= 0; --i) {
        drbg.value[i]++;
        if (drbg.value[i] != 0)
            break;
    }
}

static bool update_state(const uint8_t provided[32])
{
    uint8_t temporary[32];
    uint8_t block[16];
    for (unsigned i = 0; i < 2; ++i) {
        increment_value();
        if (!arm_aes128_encrypt_block(block, drbg.key, drbg.value)) {
            secure_zero(block, sizeof(block));
            secure_zero(temporary, sizeof(temporary));
            return false;
        }
        for (unsigned j = 0; j < 16; ++j)
            temporary[i * 16 + j] = block[j] ^ provided[i * 16 + j];
    }
    for (unsigned i = 0; i < 16; ++i) {
        drbg.key[i] = temporary[i];
        drbg.value[i] = temporary[i + 16];
    }
    secure_zero(block, sizeof(block));
    secure_zero(temporary, sizeof(temporary));
    return true;
}

static bool collect_rndr_seed(uint8_t seed[32])
{
    if (!rndr_supported())
        return false;
    for (unsigned i = 0; i < 4; ++i) {
        uint64_t sample = 0;
        if (!rndr_read(&sample) ||
            (drbg.have_last_rndr && sample == drbg.last_rndr)) {
            secure_zero(&sample, sizeof(sample));
            secure_zero(seed, 32);
            return false;
        }
        drbg.last_rndr = sample;
        drbg.have_last_rndr = 1;
        for (unsigned j = 0; j < 8; ++j)
            seed[i * 8 + j] = (uint8_t)(sample >> (j * 8));
        secure_zero(&sample, sizeof(sample));
    }
    return true;
}

static bool reseed_from_rndr(void)
{
    uint8_t seed[32];
    if (!collect_rndr_seed(seed)) {
        secure_zero(seed, sizeof(seed));
        return false;
    }
    bool ok = update_state(seed);
    secure_zero(seed, sizeof(seed));
    if (ok)
        drbg.requests = 0;
    return ok;
}

bool arm_drbg_seed(const uint8_t seed[32])
{
    uint8_t staged[32];
    drbg_lock();
    if (!seed || !crypto_platform_ready()) {
        clear_state();
        drbg_unlock();
        return false;
    }
    for (unsigned i = 0; i < sizeof(staged); ++i)
        staged[i] = seed[i];
    clear_state();
    if (!bytes_nonzero(staged, sizeof(staged)) || !rndr_supported() ||
        !update_state(staged)) {
        clear_state();
        secure_zero(staged, sizeof(staged));
        drbg_unlock();
        return false;
    }
    drbg.initialized = 1;
    drbg.requests = 0;
    secure_zero(staged, sizeof(staged));
    drbg_unlock();
    return true;
}

bool arm_drbg_reseed(const uint8_t seed[32])
{
    uint8_t staged[32];
    drbg_lock();
    if (!seed || !crypto_platform_ready()) {
        clear_state();
        drbg_unlock();
        return false;
    }
    for (unsigned i = 0; i < sizeof(staged); ++i)
        staged[i] = seed[i];
    if (!drbg.initialized || !bytes_nonzero(staged, sizeof(staged)) ||
        !rndr_supported() || !update_state(staged)) {
        clear_state();
        secure_zero(staged, sizeof(staged));
        drbg_unlock();
        return false;
    }
    drbg.requests = 0;
    secure_zero(staged, sizeof(staged));
    drbg_unlock();
    return true;
}

bool arm_drbg_generate(uint8_t *out, size_t length)
{
    static const uint8_t zero_provided[32] = {0};
    if (length == 0)
        return crypto_platform_ready();
    if (!out || length > DRBG_MAX_REQUEST_BYTES)
        return false;
    drbg_lock();
    if (!crypto_platform_ready() || !drbg.initialized) {
        secure_zero(out, length);
        drbg_unlock();
        return false;
    }

    if (drbg.requests >= DRBG_RESEED_INTERVAL && !reseed_from_rndr()) {
        clear_state();
        secure_zero(out, length);
        drbg_unlock();
        return false;
    }

    size_t offset = 0;
    uint8_t block[16];
    while (offset < length) {
        increment_value();
        if (!arm_aes128_encrypt_block(block, drbg.key, drbg.value)) {
            secure_zero(block, sizeof(block));
            clear_state();
            secure_zero(out, length);
            drbg_unlock();
            return false;
        }
        size_t take = length - offset;
        if (take > sizeof(block))
            take = sizeof(block);
        for (size_t i = 0; i < take; ++i)
            out[offset + i] = block[i];
        offset += take;
    }
    secure_zero(block, sizeof(block));

    if (!update_state(zero_provided)) {
        clear_state();
        secure_zero(out, length);
        drbg_unlock();
        return false;
    }
    ++drbg.requests;
    drbg_unlock();
    return true;
}
