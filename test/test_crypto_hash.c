#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crypto.h"

static unsigned from_hex(uint8_t *out, const char *hex)
{
    unsigned n = 0;
    while (hex[0] && hex[1]) {
        unsigned hi = hex[0] <= '9' ? (unsigned)(hex[0] - '0') : (unsigned)(hex[0] - 'a' + 10);
        unsigned lo = hex[1] <= '9' ? (unsigned)(hex[1] - '0') : (unsigned)(hex[1] - 'a' + 10);
        assert(hi < 16 && lo < 16);
        out[n++] = (uint8_t)((hi << 4) | lo);
        hex += 2;
    }
    assert(!hex[0]);
    return n;
}

static void check_hex(const uint8_t *actual, size_t len, const char *expected)
{
    uint8_t bytes[128];
    assert(len <= sizeof(bytes));
    assert(from_hex(bytes, expected) == len);
    if (memcmp(actual, bytes, len) != 0) {
        fprintf(stderr, "expected %s\nactual   ", expected);
        for (size_t i = 0; i < len; ++i) fprintf(stderr, "%02x", actual[i]);
        fputc('\n', stderr);
        abort();
    }
}

static void test_sha_vectors(void)
{
    static const struct {
        size_t len;
        const char *digest;
    } cases[] = {
        {0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
        {3, "6ab0dba1f4f1dfbb37b4f9eeb092c09fca4900ad32bdcd147d8dde35d6c87c35"},
        {55, "e7313d333c272e639f790978283f9eb392e843d0f29b7016828bb1daa4aac70b"},
        {56, "4324d65f3c103567f5589c710bc08f8523f929a9272e3af36fc968e52abc6c27"},
        {63, "81c80242132f230c3bd41b3e63bbcff16107339549214a99614ff26664625055"},
        {64, "39e3d7b6b5d075d37d053ad89b24b41bef4f3c29760c84447cab3f3be1882241"},
        {119, "9ce7368e4daf32341631b492e80359dc9f594b48453cd0dd5bf0b19279cc177e"},
        {1000, "1e9bc38cbf860b9ec31918b065f9b52476c549a782e0e7990bed8ce3868d2371"},
        {1999, "057aac62f9165040c900646672d1a6af1542111e0fcbce05a2e168c733b5d037"},
    };
    uint8_t message[2000], digest[32];
    for (size_t i = 0; i < sizeof(message); ++i)
        message[i] = (uint8_t)(i * 7u + 3u);

    for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); ++c) {
        arm_sha256_ctx ctx;
        assert(arm_sha256_init(&ctx));
        size_t off = 0;
        while (off < cases[c].len) {
            size_t n = (off % 17u) + 1u;
            if (n > cases[c].len - off) n = cases[c].len - off;
            assert(arm_sha256_update(&ctx, message + off, n));
            off += n;
        }
        assert(arm_sha256_update(&ctx, NULL, 0));
        assert(arm_sha256_final(&ctx, digest));
        check_hex(digest, sizeof(digest), cases[c].digest);
        assert(!arm_sha256_update(&ctx, message, 1));
        assert(!arm_sha256_final(&ctx, digest));
        assert(arm_sha256(digest, cases[c].len ? message : NULL, cases[c].len));
        check_hex(digest, sizeof(digest), cases[c].digest);
    }
    assert(!arm_sha256_init(NULL));
    assert(!arm_sha256_update(NULL, NULL, 0));
    assert(!arm_sha256_update((arm_sha256_ctx[1]){{0}}, NULL, 1));
    assert(!arm_sha256_final(NULL, digest));
    assert(!arm_sha256(digest, NULL, 1));
    assert(!arm_sha256(NULL, NULL, 0));
    arm_sha256_ctx limit;
    assert(arm_sha256_init(&limit));
    limit.total_bytes=UINT64_MAX/8u;
    limit.used=((size_t)1u<<(sizeof(size_t)*8u-1u))|(size_t)(limit.total_bytes&63u);
    assert(!arm_sha256_update(&limit,message,1));
    arm_sha256_ctx overlap;
    assert(arm_sha256_init(&overlap));
    assert(!arm_sha256_update(&overlap,overlap.block,1));
    assert(!arm_sha256_final(&overlap,(uint8_t *)&overlap));
    assert(arm_sha256_init(&overlap));
    assert(arm_sha256_update(&overlap,(const uint8_t *)"final",5));
    assert(arm_sha256_final(&overlap,digest));
    assert(!arm_sha256_update(&overlap,(const uint8_t *)"x",1));
    assert(!arm_sha256_final(&overlap,digest));
}

static void test_hmac_rfc4231(void)
{
    uint8_t key[131], digest[32];
    memset(key, 0x0b, 20);
    static const uint8_t text[] = "Hi There";
    assert(arm_hmac_sha256(digest, key, 20, text, sizeof(text) - 1));
    check_hex(digest, sizeof(digest),
              "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");

    memset(key, 0xaa, sizeof(key));
    static const uint8_t long_text[] = "Test Using Larger Than Block-Size Key - Hash Key First";
    assert(arm_hmac_sha256(digest, key, sizeof(key), long_text, sizeof(long_text) - 1));
    check_hex(digest, sizeof(digest),
              "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");

    assert(arm_hmac_sha256(digest, NULL, 0, NULL, 0));
    assert(!arm_hmac_sha256(NULL, NULL, 0, NULL, 0));
    assert(!arm_hmac_sha256(digest, NULL, 1, NULL, 0));
    assert(!arm_hmac_sha256(digest, NULL, 0, NULL, 1));
    uint8_t alias[32];memset(alias,0x0b,sizeof(alias));
    assert(arm_hmac_sha256(alias,alias,sizeof(alias),text,sizeof(text)-1));
    check_hex(alias,sizeof(alias),
              "198a607eb44bfbc69903a0f1cf2bbdc5ba0aa3f3d9ae3c1c7a3b1696a0b68cf7");
}

static void test_hkdf_rfc5869(void)
{
    uint8_t ikm[22], salt[13], info[10], prk[32], okm[42], extended[8161];
    memset(ikm, 0x0b, sizeof(ikm));
    for (unsigned i = 0; i < sizeof(salt); ++i) salt[i] = (uint8_t)i;
    for (unsigned i = 0; i < sizeof(info); ++i) info[i] = (uint8_t)(0xf0u + i);
    assert(arm_hkdf_sha256_extract(prk, salt, sizeof(salt), ikm, sizeof(ikm)));
    check_hex(prk, sizeof(prk),
              "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
    assert(arm_hkdf_sha256_expand(okm, sizeof(okm), prk, info, sizeof(info)));
    check_hex(okm, sizeof(okm),
              "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
    assert(arm_hkdf_sha256_expand(extended, sizeof(extended) - 1, prk, info, sizeof(info)));
    memset(extended, 0xa5, sizeof(extended));
    assert(!arm_hkdf_sha256_expand(extended, sizeof(extended), prk, info, sizeof(info)));
    for (size_t i = 0; i < sizeof(extended); ++i) assert(extended[i] == 0xa5);
    assert(arm_hkdf_sha256_expand(NULL, 0, prk, NULL, 0));
    assert(!arm_hkdf_sha256_extract(NULL, NULL, 0, NULL, 0));
    assert(!arm_hkdf_sha256_extract(prk, NULL, 1, ikm, sizeof(ikm)));
    assert(!arm_hkdf_sha256_extract(prk, salt, sizeof(salt), NULL, 1));
    assert(!arm_hkdf_sha256_expand(okm, sizeof(okm), NULL, info, sizeof(info)));
    assert(!arm_hkdf_sha256_expand(NULL, 1, prk, info, sizeof(info)));
    assert(!arm_hkdf_sha256_expand(okm, sizeof(okm), prk, NULL, 1));
    uint8_t overlap[64];memset(overlap,0xa5,sizeof(overlap));
    assert(!arm_hkdf_sha256_expand(overlap,16,prk,overlap+8,16));
    for(size_t i=0;i<sizeof(overlap);++i)assert(overlap[i]==0xa5);
    assert(arm_hkdf_sha256_expand(prk,sizeof(prk),prk,info,sizeof(info)));
}

int main(void)
{
    test_sha_vectors();
    test_hmac_rfc4231();
    test_hkdf_rfc5869();
    puts("SHA-256, HMAC, and HKDF tests passed");
    return 0;
}
