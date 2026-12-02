#include "crypto.h"

#include <limits.h>
#include <stdint.h>

/* Freestanding kernel byte routines, supplied by src/net/memory.c. */
void *memcpy(void *dst, const void *src, size_t len);
void *memset(void *dst, int value, size_t len);

#define AES128_RK_BYTES 176u
#define GCM_MAX_PLAINTEXT_BYTES ((UINT64_C(1) << 36) - 32u)
#define GCM_MAX_BLOCKS UINT64_C(0xfffffffe)

#if (defined(__aarch64__) && !defined(K18_AES_HOST_TEST)) || defined(K18_AES_TEST_PMULL)
extern void arm_aes128_encrypt_block_hw(uint8_t out[16], const uint8_t in[16],
                                        const uint8_t round_keys[AES128_RK_BYTES]);
extern void arm_pmull_64(uint64_t a, uint64_t b, uint64_t product[2]);
#endif

#if defined(__aarch64__) && !defined(K18_AES_HOST_TEST)
extern bool arm_crypto_platform_ready(void);
static bool crypto_hardware_ready(void) { return arm_crypto_platform_ready(); }
#else
static bool crypto_hardware_ready(void) { return true; }
#endif

static void secure_zero(void *p, size_t len);

static uint8_t gf8_mul(uint8_t a, uint8_t b) {
    uint8_t result = 0;
    for (unsigned i = 0; i < 8; ++i) {
        uint8_t bit_mask = (uint8_t)(0u - (uint8_t)(b & 1u));
        uint8_t high_mask = (uint8_t)(0u - (uint8_t)(a >> 7));
        result ^= (uint8_t)(a & bit_mask);
        a = (uint8_t)((uint8_t)(a << 1) ^ (uint8_t)(0x1bu & high_mask));
        b >>= 1;
    }
    return result;
}

static uint8_t aes_sbox(uint8_t x) {
    uint8_t x2 = gf8_mul(x, x);
    uint8_t x4 = gf8_mul(x2, x2);
    uint8_t x8 = gf8_mul(x4, x4);
    uint8_t x16 = gf8_mul(x8, x8);
    uint8_t x32 = gf8_mul(x16, x16);
    uint8_t x64 = gf8_mul(x32, x32);
    uint8_t x128 = gf8_mul(x64, x64);
    uint8_t inverse = gf8_mul(x2, x4);
    inverse = gf8_mul(inverse, x8);
    inverse = gf8_mul(inverse, x16);
    inverse = gf8_mul(inverse, x32);
    inverse = gf8_mul(inverse, x64);
    inverse = gf8_mul(inverse, x128);
    return (uint8_t)(inverse ^ (uint8_t)((inverse << 1) | (inverse >> 7)) ^
                     (uint8_t)((inverse << 2) | (inverse >> 6)) ^
                     (uint8_t)((inverse << 3) | (inverse >> 5)) ^
                     (uint8_t)((inverse << 4) | (inverse >> 4)) ^ 0x63u);
}

static void aes128_expand_key(uint8_t round_keys[AES128_RK_BYTES],
                              const uint8_t key[16]) {
    static const uint8_t rcon[10] = {1,2,4,8,16,32,64,128,27,54};
    uint8_t temp[4];
    memcpy(round_keys, key, 16);
    size_t generated = 16;
    unsigned round = 0;
    while (generated < AES128_RK_BYTES) {
        memcpy(temp, round_keys + generated - 4, sizeof(temp));
        if ((generated & 15u) == 0) {
            uint8_t first = temp[0];
            temp[0] = (uint8_t)(aes_sbox(temp[1]) ^ rcon[round++]);
            temp[1] = aes_sbox(temp[2]);
            temp[2] = aes_sbox(temp[3]);
            temp[3] = aes_sbox(first);
        }
        for (unsigned i = 0; i < 4; ++i) {
            round_keys[generated] = (uint8_t)(round_keys[generated - 16] ^ temp[i]);
            ++generated;
        }
    }
    volatile uint8_t *wipe = temp;
    for (size_t i = 0; i < sizeof(temp); ++i) wipe[i] = 0;
}

#if !defined(__aarch64__) || defined(K18_AES_HOST_TEST)
static void aes_add_round_key(uint8_t state[16], const uint8_t key[16]) {
    for (unsigned i = 0; i < 16; ++i) state[i] ^= key[i];
}

static void aes_sub_shift(uint8_t state[16]) {
    uint8_t shifted[16];
    for (unsigned row = 0; row < 4; ++row) {
        for (unsigned col = 0; col < 4; ++col) {
            shifted[4 * col + row] = aes_sbox(state[4 * ((col + row) & 3u) + row]);
        }
    }
    memcpy(state, shifted, sizeof(shifted));
    volatile uint8_t *wipe = shifted;
    for (size_t i = 0; i < sizeof(shifted); ++i) wipe[i] = 0;
}

static uint8_t aes_xtime(uint8_t x) {
    uint8_t high_mask = (uint8_t)(0u - (uint8_t)(x >> 7));
    return (uint8_t)((uint8_t)(x << 1) ^ (uint8_t)(0x1bu & high_mask));
}

static void aes_mix_columns(uint8_t state[16]) {
    for (unsigned c = 0; c < 4; ++c) {
        uint8_t *s = state + 4 * c;
        uint8_t a = s[0], b = s[1], d = s[2], e = s[3];
        uint8_t all = (uint8_t)(a ^ b ^ d ^ e);
        s[0] ^= (uint8_t)(all ^ aes_xtime((uint8_t)(a ^ b)));
        s[1] ^= (uint8_t)(all ^ aes_xtime((uint8_t)(b ^ d)));
        s[2] ^= (uint8_t)(all ^ aes_xtime((uint8_t)(d ^ e)));
        s[3] ^= (uint8_t)(all ^ aes_xtime((uint8_t)(e ^ a)));
    }
}

static void aes128_encrypt_soft(uint8_t out[16], const uint8_t in[16],
                                const uint8_t round_keys[AES128_RK_BYTES]) {
    uint8_t state[16];
    memcpy(state, in, sizeof(state));
    aes_add_round_key(state, round_keys);
    for (unsigned round = 1; round < 10; ++round) {
        aes_sub_shift(state);
        aes_mix_columns(state);
        aes_add_round_key(state, round_keys + 16 * round);
    }
    aes_sub_shift(state);
    aes_add_round_key(state, round_keys + 160);
    memcpy(out, state, sizeof(state));
    volatile uint8_t *wipe = state;
    for (size_t i = 0; i < sizeof(state); ++i) wipe[i] = 0;
}
#endif

static void aes128_encrypt(uint8_t out[16], const uint8_t in[16],
                           const uint8_t round_keys[AES128_RK_BYTES]) {
#if defined(__aarch64__) && !defined(K18_AES_HOST_TEST)
    arm_aes128_encrypt_block_hw(out, in, round_keys);
#else
    aes128_encrypt_soft(out, in, round_keys);
#endif
}

bool arm_aes128_encrypt_block(uint8_t out[16], const uint8_t key[16],
                              const uint8_t input[16]) {
    if (!out || !key || !input) return false;
    if (!crypto_hardware_ready()) return false;
    uint8_t key_copy[16], input_copy[16], result[16];
    uint8_t round_keys[AES128_RK_BYTES];
    memcpy(key_copy, key, sizeof(key_copy));
    memcpy(input_copy, input, sizeof(input_copy));
    aes128_expand_key(round_keys, key_copy);
    aes128_encrypt(result, input_copy, round_keys);
    memcpy(out, result, sizeof(result));
    secure_zero(key_copy, sizeof(key_copy));
    secure_zero(input_copy, sizeof(input_copy));
    secure_zero(result, sizeof(result));
    secure_zero(round_keys, sizeof(round_keys));
    return true;
}

static void write_be64(uint8_t *p, uint64_t x);

#if (defined(__aarch64__) && !defined(K18_AES_HOST_TEST)) || defined(K18_AES_TEST_PMULL)
static uint64_t read_be64(const uint8_t *p) {
    uint64_t x = 0;
    for (unsigned i = 0; i < 8; ++i) x = (x << 8) | p[i];
    return x;
}

static uint64_t reverse_bits64(uint64_t x) {
    x = ((x & UINT64_C(0x5555555555555555)) << 1) |
        ((x >> 1) & UINT64_C(0x5555555555555555));
    x = ((x & UINT64_C(0x3333333333333333)) << 2) |
        ((x >> 2) & UINT64_C(0x3333333333333333));
    x = ((x & UINT64_C(0x0f0f0f0f0f0f0f0f)) << 4) |
        ((x >> 4) & UINT64_C(0x0f0f0f0f0f0f0f0f));
    x = ((x & UINT64_C(0x00ff00ff00ff00ff)) << 8) |
        ((x >> 8) & UINT64_C(0x00ff00ff00ff00ff));
    x = ((x & UINT64_C(0x0000ffff0000ffff)) << 16) |
        ((x >> 16) & UINT64_C(0x0000ffff0000ffff));
    return (x << 32) | (x >> 32);
}

static void pmull_64(uint64_t a, uint64_t b, uint64_t product[2]) {
#if defined(__aarch64__) && !defined(K18_AES_HOST_TEST)
    arm_pmull_64(a, b, product);
#else
    product[0] = 0;
    product[1] = 0;
    for (unsigned i = 0; i < 64; ++i) {
        uint64_t mask = UINT64_C(0) - ((b >> i) & 1u);
        product[0] ^= (a << i) & mask;
        if (i) product[1] ^= (a >> (64 - i)) & mask;
        else product[1] ^= 0;
    }
#endif
}

static void polynomial_toggle(uint64_t product[4], unsigned bit, uint64_t mask) {
    product[bit >> 6] ^= (UINT64_C(1) << (bit & 63u)) & mask;
}

static void ghash_multiply(uint8_t x[16], const uint8_t h[16]) {
    uint64_t a0 = reverse_bits64(read_be64(x));
    uint64_t a1 = reverse_bits64(read_be64(x + 8));
    uint64_t b0 = reverse_bits64(read_be64(h));
    uint64_t b1 = reverse_bits64(read_be64(h + 8));
    uint64_t p0[2], p2[2], px[2];
    pmull_64(a0, b0, p0);
    pmull_64(a1, b1, p2);
    pmull_64(a0 ^ a1, b0 ^ b1, px);
    uint64_t p1lo = px[0] ^ p0[0] ^ p2[0];
    uint64_t p1hi = px[1] ^ p0[1] ^ p2[1];
    uint64_t product[4] = {
        p0[0], p0[1] ^ p1lo, p2[0] ^ p1hi, p2[1]
    };
    for (int bit = 255; bit >= 128; --bit) {
        uint64_t mask = UINT64_C(0) - ((product[(unsigned)bit >> 6] >> (bit & 63)) & 1u);
        unsigned base = (unsigned)bit - 128u;
        polynomial_toggle(product, (unsigned)bit, mask);
        polynomial_toggle(product, base, mask);
        polynomial_toggle(product, base + 1u, mask);
        polynomial_toggle(product, base + 2u, mask);
        polynomial_toggle(product, base + 7u, mask);
    }
    write_be64(x, reverse_bits64(product[0]));
    write_be64(x + 8, reverse_bits64(product[1]));
    volatile uint64_t *wipe = p0;
    for (size_t i = 0; i < 2; ++i) wipe[i] = 0;
    wipe = p2;
    for (size_t i = 0; i < 2; ++i) wipe[i] = 0;
    wipe = px;
    for (size_t i = 0; i < 2; ++i) wipe[i] = 0;
    wipe = product;
    for (size_t i = 0; i < 4; ++i) wipe[i] = 0;
}
#else
/* Constant-time reference path for host tests; ARM uses the PMULL path above. */
static void ghash_multiply(uint8_t x[16], const uint8_t h[16]) {
    uint8_t z[16] = {0}, v[16];
    memcpy(v, h, sizeof(v));
    for (unsigned i = 0; i < 128; ++i) {
        uint8_t mask = (uint8_t)(0u - (uint8_t)((x[i >> 3] >> (7u - (i & 7u))) & 1u));
        for (unsigned j = 0; j < 16; ++j) z[j] ^= (uint8_t)(v[j] & mask);
        uint8_t lsb = (uint8_t)(v[15] & 1u);
        for (unsigned j = 15; j > 0; --j)
            v[j] = (uint8_t)((v[j] >> 1) | (uint8_t)(v[j - 1] << 7));
        v[0] >>= 1;
        v[0] ^= (uint8_t)(0xe1u & (uint8_t)(0u - lsb));
    }
    memcpy(x, z, sizeof(z));
    volatile uint8_t *wipe = z;
    for (size_t i = 0; i < sizeof(z); ++i) wipe[i] = 0;
    wipe = v;
    for (size_t i = 0; i < sizeof(v); ++i) wipe[i] = 0;
}
#endif

static void ghash_block(uint8_t y[16], const uint8_t h[16], const uint8_t block[16]) {
    for (unsigned i = 0; i < 16; ++i) y[i] ^= block[i];
    ghash_multiply(y, h);
}

static void ghash_data(uint8_t y[16], const uint8_t h[16],
                       const uint8_t *data, size_t len) {
    while (len >= 16) {
        ghash_block(y, h, data);
        data += 16;
        len -= 16;
    }
    if (len) {
        uint8_t partial[16] = {0};
        memcpy(partial, data, len);
        ghash_block(y, h, partial);
        volatile uint8_t *wipe = partial;
        for (size_t i = 0; i < sizeof(partial); ++i) wipe[i] = 0;
    }
}

static uint32_t read_be32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 |
           (uint32_t)p[2] << 8 | p[3];
}

static void write_be32(uint8_t *p, uint32_t x) {
    p[0] = (uint8_t)(x >> 24);
    p[1] = (uint8_t)(x >> 16);
    p[2] = (uint8_t)(x >> 8);
    p[3] = (uint8_t)x;
}

static void write_be64(uint8_t *p, uint64_t x) {
    for (unsigned i = 0; i < 8; ++i) p[7 - i] = (uint8_t)(x >> (8 * i));
}

static void inc32(uint8_t counter[16]) {
    write_be32(counter + 12, read_be32(counter + 12) + 1u);
}

static void ctr_crypt(uint8_t *out, const uint8_t *in, size_t len,
                      const uint8_t j0[16], const uint8_t round_keys[AES128_RK_BYTES]) {
    uint8_t counter[16], stream[16];
    memcpy(counter, j0, sizeof(counter));
    while (len) {
        inc32(counter);
        aes128_encrypt(stream, counter, round_keys);
        size_t n = len < 16 ? len : 16;
        for (size_t i = 0; i < n; ++i) out[i] = (uint8_t)(in[i] ^ stream[i]);
        out += n;
        in += n;
        len -= n;
    }
    volatile uint8_t *wipe = counter;
    for (size_t i = 0; i < sizeof(counter); ++i) wipe[i] = 0;
    wipe = stream;
    for (size_t i = 0; i < sizeof(stream); ++i) wipe[i] = 0;
}

static bool range_overlap(const void *a, size_t an, const void *b, size_t bn) {
    if (!an || !bn) return false;
    uintptr_t ap = (uintptr_t)a, bp = (uintptr_t)b;
    if (ap > UINTPTR_MAX - an || bp > UINTPTR_MAX - bn) return true;
    return ap < bp + bn && bp < ap + an;
}

static void secure_zero(void *p, size_t len) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (len--) *v++ = 0;
}

static bool valid_lengths(size_t aad_len, size_t text_len) {
    if ((uint64_t)aad_len > UINT64_MAX / 8u || (uint64_t)text_len > GCM_MAX_PLAINTEXT_BYTES)
        return false;
    uint64_t blocks = ((uint64_t)text_len + 15u) / 16u;
    return blocks <= GCM_MAX_BLOCKS;
}

static bool common_args(const uint8_t *tag, const uint8_t *key,
                        const uint8_t *nonce, const uint8_t *aad, size_t aad_len,
                        const uint8_t *input, size_t input_len, const uint8_t *output) {
    if (!tag || !key || !nonce || !output || (!aad && aad_len) || (!input && input_len))
        return false;
    if (!valid_lengths(aad_len, input_len)) return false;
    if (range_overlap(tag, 16, input, input_len) ||
        range_overlap(tag, 16, output, input_len) ||
        range_overlap(tag, 16, key, 16) || range_overlap(tag, 16, nonce, 12) ||
        range_overlap(tag, 16, aad, aad_len) ||
        range_overlap(output, input_len, key, 16) ||
        range_overlap(output, input_len, nonce, 12) ||
        range_overlap(output, input_len, aad, aad_len) ||
        range_overlap(input, input_len, key, 16) ||
        range_overlap(input, input_len, nonce, 12) ||
        range_overlap(input, input_len, aad, aad_len)) return false;
    return true;
}

static bool make_tag(uint8_t tag[16], const uint8_t *nonce,
                     const uint8_t *aad, size_t aad_len, const uint8_t *ciphertext,
                     size_t ciphertext_len, const uint8_t round_keys[AES128_RK_BYTES]) {
    uint8_t h[16] = {0}, j0[16] = {0}, y[16] = {0}, lengths[16] = {0}, mask[16];
    aes128_encrypt(h, h, round_keys);
    memcpy(j0, nonce, 12);
    j0[15] = 1;
    ghash_data(y, h, aad, aad_len);
    ghash_data(y, h, ciphertext, ciphertext_len);
    write_be64(lengths, (uint64_t)aad_len * 8u);
    write_be64(lengths + 8, (uint64_t)ciphertext_len * 8u);
    ghash_block(y, h, lengths);
    aes128_encrypt(mask, j0, round_keys);
    for (unsigned i = 0; i < 16; ++i) tag[i] = (uint8_t)(mask[i] ^ y[i]);
    secure_zero(h, sizeof(h));
    secure_zero(j0, sizeof(j0));
    secure_zero(y, sizeof(y));
    secure_zero(lengths, sizeof(lengths));
    secure_zero(mask, sizeof(mask));
    return true;
}

bool arm_aes128_gcm_seal(uint8_t *ciphertext, uint8_t tag[16],
                         const uint8_t key[16], const uint8_t nonce[12],
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *plaintext, size_t plaintext_len) {
    if (!common_args(tag, key, nonce, aad, aad_len, plaintext, plaintext_len, ciphertext))
        return false;
    if (!crypto_hardware_ready()) return false;
    if (ciphertext != plaintext && range_overlap(ciphertext, plaintext_len, plaintext, plaintext_len))
        return false;
    uint8_t round_keys[AES128_RK_BYTES];
    aes128_expand_key(round_keys, key);
    uint8_t j0[16] = {0};
    memcpy(j0, nonce, 12);
    j0[15] = 1;
    ctr_crypt(ciphertext, plaintext, plaintext_len, j0, round_keys);
    bool ok = make_tag(tag, nonce, aad, aad_len, ciphertext, plaintext_len, round_keys);
    secure_zero(round_keys, sizeof(round_keys));
    secure_zero(j0, sizeof(j0));
    return ok;
}

bool arm_aes128_gcm_open(uint8_t *plaintext, const uint8_t key[16],
                         const uint8_t nonce[12], const uint8_t *aad,
                         size_t aad_len, const uint8_t *ciphertext,
                         size_t ciphertext_len, const uint8_t tag[16]) {
    if (!common_args(tag, key, nonce, aad, aad_len, ciphertext, ciphertext_len, plaintext))
        return false;
    if (!crypto_hardware_ready()) return false;
    if (plaintext != ciphertext && range_overlap(plaintext, ciphertext_len, ciphertext, ciphertext_len))
        return false;
    uint8_t round_keys[AES128_RK_BYTES], expected[16];
    aes128_expand_key(round_keys, key);
    make_tag(expected, nonce, aad, aad_len, ciphertext, ciphertext_len, round_keys);
    uint8_t diff = 0;
    for (unsigned i = 0; i < 16; ++i) diff |= (uint8_t)(expected[i] ^ tag[i]);
    if (diff) {
        secure_zero(plaintext, ciphertext_len);
        secure_zero(round_keys, sizeof(round_keys));
        secure_zero(expected, sizeof(expected));
        return false;
    }
    uint8_t j0[16] = {0};
    memcpy(j0, nonce, 12);
    j0[15] = 1;
    ctr_crypt(plaintext, ciphertext, ciphertext_len, j0, round_keys);
    secure_zero(round_keys, sizeof(round_keys));
    secure_zero(expected, sizeof(expected));
    secure_zero(j0, sizeof(j0));
    return true;
}
