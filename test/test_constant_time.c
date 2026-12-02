#include <stdint.h>
#include <string.h>
#include "crypto.h"
#include <valgrind/memcheck.h>

static volatile uint8_t regression_sink;

__attribute__((noinline)) static void intentionally_secret_branch(const uint8_t *secret)
{
    if (*secret)
        regression_sink = 1;
}

static int run_regression(void)
{
    uint8_t secret = 1;
    VALGRIND_MAKE_MEM_UNDEFINED(&secret, sizeof(secret));
    intentionally_secret_branch(&secret);
    VALGRIND_MAKE_MEM_DEFINED(&secret, sizeof(secret));
    return 0;
}

static int run_crypto_taint_checks(void)
{
    uint8_t scalar[32] = {0}, x_public[32];
    uint8_t private_key[32] = {0}, nonce[32] = {0}, digest[32] = {0}, signature[64];
    uint8_t aes_key[16] = {0}, iv[12] = {0}, plaintext[16] = {0};
    uint8_t ciphertext[16], tag[16];

    scalar[0] = 0x42;
    private_key[31] = 1;
    nonce[31] = 1;
    digest[7] = 0x81;
    aes_key[4] = 0x2a;
    plaintext[3] = 0x7c;

    VALGRIND_MAKE_MEM_UNDEFINED(scalar, sizeof(scalar));
    arm_x25519_public(x_public, scalar);
    VALGRIND_MAKE_MEM_DEFINED(scalar, sizeof(scalar));
    VALGRIND_MAKE_MEM_DEFINED(x_public, sizeof(x_public));

    VALGRIND_MAKE_MEM_UNDEFINED(private_key, sizeof(private_key));
    VALGRIND_MAKE_MEM_UNDEFINED(nonce, sizeof(nonce));
    VALGRIND_MAKE_MEM_UNDEFINED(digest, sizeof(digest));
    (void)arm_p256_sign(signature, private_key, nonce, digest);
    VALGRIND_MAKE_MEM_DEFINED(private_key, sizeof(private_key));
    VALGRIND_MAKE_MEM_DEFINED(nonce, sizeof(nonce));
    VALGRIND_MAKE_MEM_DEFINED(digest, sizeof(digest));
    VALGRIND_MAKE_MEM_DEFINED(signature, sizeof(signature));

    VALGRIND_MAKE_MEM_UNDEFINED(aes_key, sizeof(aes_key));
    VALGRIND_MAKE_MEM_UNDEFINED(plaintext, sizeof(plaintext));
    (void)arm_aes128_gcm_seal(ciphertext, tag, aes_key, iv, NULL, 0,
                              plaintext, sizeof(plaintext));
    VALGRIND_MAKE_MEM_DEFINED(aes_key, sizeof(aes_key));
    VALGRIND_MAKE_MEM_DEFINED(plaintext, sizeof(plaintext));
    VALGRIND_MAKE_MEM_DEFINED(ciphertext, sizeof(ciphertext));
    VALGRIND_MAKE_MEM_DEFINED(tag, sizeof(tag));
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--regression"))
        return run_regression();
    return run_crypto_taint_checks();
}
