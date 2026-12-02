#include "crypto.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <pthread.h>

static bool entropy_available = true;
static bool entropy_succeeds = true;
static bool entropy_repeats;
static unsigned entropy_reads;
static uint64_t entropy_next = UINT64_C(0x243f6a8885a308d3);

enum { DRBG_THREADS=4, DRBG_OUTPUTS=8, DRBG_OUTPUT_SIZE=32 };
static uint8_t concurrent_output[DRBG_THREADS][DRBG_OUTPUTS][DRBG_OUTPUT_SIZE];

static void *generate_concurrently(void *argument)
{
    uintptr_t thread=(uintptr_t)argument;
    for(unsigned i=0;i<DRBG_OUTPUTS;i++)
        assert(arm_drbg_generate(concurrent_output[thread][i],DRBG_OUTPUT_SIZE));
    return NULL;
}

bool arm_drbg_test_rndr_supported(void) { return entropy_available; }

bool arm_drbg_test_rndr_read(uint64_t *value)
{
    if (!entropy_succeeds)
        return false;
    ++entropy_reads;
    *value = entropy_repeats ? UINT64_C(0x13198a2e03707344) : entropy_next;
    entropy_next += UINT64_C(0x9e3779b97f4a7c15);
    return true;
}

static void reset_entropy(void)
{
    entropy_available = true;
    entropy_succeeds = true;
    entropy_repeats = false;
    entropy_reads = 0;
    entropy_next = UINT64_C(0x243f6a8885a308d3);
}

static void from_hex(uint8_t *out, const char *hex, size_t bytes)
{
    for (size_t i = 0; i < bytes; ++i) {
        unsigned value = 0;
        assert(sscanf(hex + i * 2, "%2x", &value) == 1);
        out[i] = (uint8_t)value;
    }
}

static void test_k18_vectors(void)
{
    static const char expected64[] =
        "1686ffcf9f358be74452e647ba156aab05135797117fd1ab"
        "317d318c660e3d18f89a638f026010cfb9dcc706b34c789c"
        "07b94fd46dab90ec866a523bd05ef2ca";
    static const char expected24[] =
        "1686ffcf9f358be74452e647ba156aab05135797117fd1ab";
    static const char expected176[] =
        "1686ffcf9f358be74452e647ba156aab05135797117fd1ab"
        "317d318c660e3d1814810c15d85da5665c2518b4553fb155"
        "b85442c7900e7d827a11c60d18f424e5e4b3c024b1d42b2be"
        "20f5235d21d9f756278ce950089c748131487441dabc862d0c"
        "5050e72ed8022db15af755f6144ab96e302eb5f309234ed399"
        "78f6b217ee8bda24c9195a78bc941858155209064df12f8cb3"
        "e2a7a2df3cd2ae75197e3c6d122e64441b49deabc95944905"
        "e48de677";
    uint8_t seed[32], out[176], expected[176];
    for (unsigned i = 0; i < sizeof(seed); ++i)
        seed[i] = (uint8_t)i;

    reset_entropy();
    assert(arm_drbg_seed(seed));
    assert(arm_drbg_generate(out, 32));
    assert(arm_drbg_generate(out + 32, 32));
    from_hex(expected, expected64, 64);
    assert(memcmp(out, expected, 64) == 0);
    assert(entropy_reads == 0);

    reset_entropy();
    assert(arm_drbg_seed(seed));
    assert(arm_drbg_generate(out, 24));
    from_hex(expected, expected24, 24);
    assert(memcmp(out, expected, 24) == 0);

    reset_entropy();
    assert(arm_drbg_seed(seed));
    assert(arm_drbg_generate(out, sizeof(out)));
    from_hex(expected, expected176, sizeof(out));
    assert(memcmp(out, expected, sizeof(out)) == 0);
}

static void test_request_bounds_and_unseeded_failure(void)
{
    uint8_t out[64];
    memset(out, 0xa5, sizeof(out));
    assert(!arm_drbg_generate(out, sizeof(out)));
    for (size_t i = 0; i < sizeof(out); ++i)
        assert(out[i] == 0);
    assert(arm_drbg_generate(NULL, 0));
    memset(out, 0xa5, sizeof(out));
    assert(!arm_drbg_generate(out, 65537));
    for (size_t i = 0; i < sizeof(out); ++i)
        assert(out[i] == 0xa5);

    uint8_t seed[32] = {0};
    assert(!arm_drbg_seed(seed));
    for (size_t i = 0; i < sizeof(out); ++i)
        out[i] = 0xa5;
    assert(!arm_drbg_generate(out, sizeof(out)));
    for (size_t i = 0; i < sizeof(out); ++i)
        assert(out[i] == 0);
}

static void test_explicit_reseed_resets_request_count(void)
{
    uint8_t seed[32], reseed[32], out[1];
    memset(seed, 0x31, sizeof(seed));
    memset(reseed, 0x72, sizeof(reseed));
    reset_entropy();
    assert(arm_drbg_seed(seed));
    for (unsigned i = 0; i < 64; ++i)
        assert(arm_drbg_generate(out, sizeof(out)));
    assert(entropy_reads == 0);
    assert(arm_drbg_reseed(reseed));
    assert(entropy_reads == 0);
    assert(arm_drbg_generate(out, sizeof(out)));
    assert(entropy_reads == 0);
}

static void test_reseed_threshold_and_fail_closed_paths(void)
{
    uint8_t seed[32], out[32];
    memset(seed, 0x63, sizeof(seed));
    reset_entropy();
    assert(arm_drbg_seed(seed));
    for (unsigned i = 0; i < 64; ++i)
        assert(arm_drbg_generate(out, 1));
    assert(entropy_reads == 0);
    assert(arm_drbg_generate(out, sizeof(out)));
    assert(entropy_reads == 4);

    reset_entropy();
    assert(arm_drbg_seed(seed));
    for (unsigned i = 0; i < 64; ++i)
        assert(arm_drbg_generate(out, 1));
    entropy_available = false;
    memset(out, 0xa5, sizeof(out));
    assert(!arm_drbg_generate(out, sizeof(out)));
    assert(entropy_reads == 0);
    for (size_t i = 0; i < sizeof(out); ++i)
        assert(out[i] == 0);
    assert(!arm_drbg_generate(out, sizeof(out)));

    reset_entropy();
    assert(arm_drbg_seed(seed));
    for (unsigned i = 0; i < 64; ++i)
        assert(arm_drbg_generate(out, 1));
    entropy_succeeds = false;
    memset(out, 0xa5, sizeof(out));
    assert(!arm_drbg_generate(out, sizeof(out)));
    assert(entropy_reads == 0);
    for (size_t i = 0; i < sizeof(out); ++i)
        assert(out[i] == 0);

    reset_entropy();
    assert(arm_drbg_seed(seed));
    for (unsigned i = 0; i < 64; ++i)
        assert(arm_drbg_generate(out, 1));
    entropy_repeats = true;
    memset(out, 0xa5, sizeof(out));
    assert(!arm_drbg_generate(out, sizeof(out)));
    assert(entropy_reads == 2);
    for (size_t i = 0; i < sizeof(out); ++i)
        assert(out[i] == 0);
}

static void test_concurrent_generation_is_serialized(void)
{
    uint8_t seed[32];memset(seed,0x4c,sizeof(seed));reset_entropy();
    assert(arm_drbg_seed(seed));
    pthread_t threads[DRBG_THREADS];
    for(uintptr_t i=0;i<DRBG_THREADS;i++)
        assert(pthread_create(&threads[i],NULL,generate_concurrently,(void *)i)==0);
    for(unsigned i=0;i<DRBG_THREADS;i++)assert(pthread_join(threads[i],NULL)==0);
    for(unsigned i=0;i<DRBG_THREADS*DRBG_OUTPUTS;i++)
        for(unsigned j=i+1;j<DRBG_THREADS*DRBG_OUTPUTS;j++)
            assert(memcmp(concurrent_output[i/DRBG_OUTPUTS][i%DRBG_OUTPUTS],
                          concurrent_output[j/DRBG_OUTPUTS][j%DRBG_OUTPUTS],
                          DRBG_OUTPUT_SIZE)!=0);
}

int main(void)
{
    test_request_bounds_and_unseeded_failure();
    test_k18_vectors();
    test_explicit_reseed_resets_request_count();
    test_reseed_threshold_and_fail_closed_paths();
    test_concurrent_generation_is_serialized();
    puts("CTR-DRBG vectors, reseed policy, and fail-closed tests passed");
    return 0;
}
