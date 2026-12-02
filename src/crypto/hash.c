#include "crypto.h"
#if defined(K18_SHA2_ASM)
#include "crypto_internal.h"
#endif

#include <limits.h>
#include <stdint.h>

static const uint32_t round_constant[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

static const uint32_t initial_state[8] = {
    0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
    0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
};

#if defined(K18_SHA2_ASM)
bool arm_sha256_asm_active(void)
{
    /* Read the current CPU: an SMP machine may have heterogeneous cores. */
    uint64_t isar0;
    __asm__ volatile("mrs %0, ID_AA64ISAR0_EL1" : "=r"(isar0));
    return ((isar0 >> 12) & 0xfu) != 0;
}
#endif

/* Keep lifecycle validity in public metadata, never in secret-derived chaining state. */
#define SHA_CTX_ACTIVE ((size_t)1u << (sizeof(size_t) * CHAR_BIT - 1u))
#define SHA_CTX_USED_MASK (~SHA_CTX_ACTIVE)

static uint32_t rotate_right(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32u - n));
}

static uint32_t load_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void store_be32(uint8_t *p, uint32_t x)
{
    p[0] = (uint8_t)(x >> 24);
    p[1] = (uint8_t)(x >> 16);
    p[2] = (uint8_t)(x >> 8);
    p[3] = (uint8_t)x;
}

static void wipe(void *memory, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)memory;
    while (len--) *p++ = 0;
}

static void copy_bytes(void *destination, const void *source, size_t len)
{
    uint8_t *out=(uint8_t *)destination;
    const uint8_t *in=(const uint8_t *)source;
    while (len--) *out++=*in++;
}

static void zero_bytes(void *destination, size_t len)
{
    uint8_t *out=(uint8_t *)destination;
    while (len--) *out++=0;
}

static bool spans_overlap(const void *a, size_t a_len, const void *b, size_t b_len)
{
    if (!a_len || !b_len) return false;
    uintptr_t aa=(uintptr_t)a, bb=(uintptr_t)b;
    if (a_len > UINTPTR_MAX-aa || b_len > UINTPTR_MAX-bb) return true;
    return aa < bb+b_len && bb < aa+a_len;
}

static bool context_valid(const arm_sha256_ctx *ctx)
{
    if (!ctx || !(ctx->used & SHA_CTX_ACTIVE) || ctx->total_bytes > UINT64_MAX / 8u)
        return false;
    size_t used=ctx->used&SHA_CTX_USED_MASK;
    return used < sizeof(ctx->block) && used == (size_t)(ctx->total_bytes & 63u);
}

static void transform(arm_sha256_ctx *ctx, const uint8_t block[64])
{
#if defined(K18_SHA2_ASM)
    if (arm_sha256_asm_active()) {
        arm_sha256_compress_sha2(ctx->state, block);
        return;
    }
#endif
    uint32_t w[16];
    uint32_t a=ctx->state[0], b=ctx->state[1], c=ctx->state[2], d=ctx->state[3];
    uint32_t e=ctx->state[4], f=ctx->state[5], g=ctx->state[6], h=ctx->state[7];

    for (unsigned i = 0; i < 64; ++i) {
        uint32_t word;
        if (i < 16) {
            word = load_be32(block + i * 4u);
            w[i] = word;
        } else {
            unsigned j = i & 15u;
            uint32_t x = w[(j + 1u) & 15u];
            uint32_t y = w[(j + 14u) & 15u];
            uint32_t s0 = rotate_right(x, 7) ^ rotate_right(x, 18) ^ (x >> 3);
            uint32_t s1 = rotate_right(y, 17) ^ rotate_right(y, 19) ^ (y >> 10);
            word = w[j] + s0 + w[(j + 9u) & 15u] + s1;
            w[j] = word;
        }
        uint32_t sum1 = rotate_right(e, 6) ^ rotate_right(e, 11) ^ rotate_right(e, 25);
        uint32_t choose = (e & f) ^ (~e & g);
        uint32_t t1 = h + sum1 + choose + round_constant[i] + word;
        uint32_t sum0 = rotate_right(a, 2) ^ rotate_right(a, 13) ^ rotate_right(a, 22);
        uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = sum0 + majority;
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    ctx->state[0]+=a; ctx->state[1]+=b; ctx->state[2]+=c; ctx->state[3]+=d;
    ctx->state[4]+=e; ctx->state[5]+=f; ctx->state[6]+=g; ctx->state[7]+=h;
    wipe(w, sizeof(w));
}

bool arm_sha256_init(arm_sha256_ctx *ctx)
{
    if (!ctx) return false;
    copy_bytes(ctx->state, initial_state, sizeof(initial_state));
    ctx->total_bytes = 0;
    zero_bytes(ctx->block, sizeof(ctx->block));
    ctx->used = SHA_CTX_ACTIVE;
    return true;
}

bool arm_sha256_update(arm_sha256_ctx *ctx, const uint8_t *data, size_t len)
{
    if (!context_valid(ctx) || (!data && len) ||
        spans_overlap(ctx,sizeof(*ctx),data,len)) return false;
    if (len > (size_t)(UINT64_MAX / 8u - ctx->total_bytes)) return false;
    if (!len) return true;

    ctx->total_bytes += (uint64_t)len;
    size_t used=ctx->used&SHA_CTX_USED_MASK;
    while (len) {
        size_t n = sizeof(ctx->block) - used;
        if (n > len) n = len;
        copy_bytes(ctx->block + used, data, n);
        used += n;
        data += n;
        len -= n;
        if (used == sizeof(ctx->block)) {
            transform(ctx, ctx->block);
            used = 0;
        }
    }
    ctx->used=SHA_CTX_ACTIVE|used;
    return true;
}

bool arm_sha256_final(arm_sha256_ctx *ctx, uint8_t digest[32])
{
    if (!context_valid(ctx) || !digest ||
        spans_overlap(ctx,sizeof(*ctx),digest,32)) return false;
    uint64_t bit_count = ctx->total_bytes * 8u;
    size_t used=ctx->used&SHA_CTX_USED_MASK;
    ctx->block[used++] = 0x80;
    if (used > 56) {
        zero_bytes(ctx->block + used, sizeof(ctx->block) - used);
        transform(ctx, ctx->block);
        used = 0;
    }
    zero_bytes(ctx->block + used, 56 - used);
    for (unsigned i = 0; i < 8; ++i)
        ctx->block[63u - i] = (uint8_t)(bit_count >> (i * 8u));
    transform(ctx, ctx->block);
    for (size_t i = 0; i < 8; ++i) store_be32(digest + i * 4u, ctx->state[i]);
    wipe(ctx, sizeof(*ctx));
    return true;
}

bool arm_sha256(uint8_t digest[32], const uint8_t *data, size_t len)
{
    arm_sha256_ctx ctx;
    if (!digest || (!data && len)) return false;
    if (!arm_sha256_init(&ctx)) return false;
    if (!arm_sha256_update(&ctx, data, len) || !arm_sha256_final(&ctx, digest)) {
        wipe(&ctx, sizeof(ctx));
        return false;
    }
    return true;
}

static bool hmac_parts(uint8_t digest[32], const uint8_t *key, size_t key_len,
                       const uint8_t *prefix, size_t prefix_len,
                       const uint8_t *data, size_t data_len, uint8_t suffix)
{
    uint8_t key_block[64]={0}, inner_digest[32], pad[64];
    arm_sha256_ctx ctx;
    bool ok = false;

    if (!digest || (!key && key_len) || (!prefix && prefix_len) || (!data && data_len))
        goto done;
    if (key_len > sizeof(key_block)) {
        if (!arm_sha256(key_block, key, key_len)) goto done;
    } else if (key_len) {
        copy_bytes(key_block, key, key_len);
    }
    if (!arm_sha256_init(&ctx)) goto done;
    for (size_t i=0;i<sizeof(pad);++i) pad[i]=(uint8_t)(key_block[i]^0x36u);
    if (!arm_sha256_update(&ctx,pad,sizeof(pad)) ||
        !arm_sha256_update(&ctx,prefix,prefix_len) ||
        !arm_sha256_update(&ctx,data,data_len) ||
        (suffix && !arm_sha256_update(&ctx,&suffix,1)) ||
        !arm_sha256_final(&ctx,inner_digest)) goto done;
    for (size_t i=0;i<sizeof(pad);++i) pad[i]=(uint8_t)(key_block[i]^0x5cu);
    if (!arm_sha256_init(&ctx) || !arm_sha256_update(&ctx,pad,sizeof(pad)) ||
        !arm_sha256_update(&ctx,inner_digest,sizeof(inner_digest)) ||
        !arm_sha256_final(&ctx,digest)) goto done;
    ok = true;
done:
    wipe(&ctx,sizeof(ctx)); wipe(key_block,sizeof(key_block));
    wipe(inner_digest,sizeof(inner_digest)); wipe(pad,sizeof(pad));
    return ok;
}

bool arm_hmac_sha256(uint8_t digest[32], const uint8_t *key, size_t key_len,
                     const uint8_t *data, size_t data_len)
{
    uint8_t temporary[32];
    if (!hmac_parts(temporary,key,key_len,NULL,0,data,data_len,0)) {
        wipe(temporary,sizeof(temporary));
        return false;
    }
    if (!digest) { wipe(temporary,sizeof(temporary)); return false; }
    copy_bytes(digest,temporary,sizeof(temporary));
    wipe(temporary,sizeof(temporary));
    return true;
}

bool arm_hkdf_sha256_extract(uint8_t prk[32], const uint8_t *salt, size_t salt_len,
                             const uint8_t *ikm, size_t ikm_len)
{
    uint8_t temporary[32];
    if (!prk || (!salt && salt_len) || (!ikm && ikm_len) ||
        !arm_hmac_sha256(temporary,salt,salt_len,ikm,ikm_len)) {
        wipe(temporary,sizeof(temporary));
        return false;
    }
    copy_bytes(prk,temporary,sizeof(temporary));
    wipe(temporary,sizeof(temporary));
    return true;
}

bool arm_hkdf_sha256_expand(uint8_t *out, size_t out_len, const uint8_t prk[32],
                            const uint8_t *info, size_t info_len)
{
    enum { MAX_OUTPUT = 255u * 32u };
    uint8_t key[32], previous[32]={0}, block[32];
    size_t written=0, previous_len=0;
    bool ok=false;

    if (out_len > MAX_OUTPUT || (!out && out_len) || !prk || (!info && info_len) ||
        spans_overlap(out,out_len,info,info_len)) goto done;
    if (!out_len) return true;
    copy_bytes(key,prk,sizeof(key));
    for (uint16_t counter=1;written<out_len;++counter) {
        if (!hmac_parts(block,key,sizeof(key),previous,previous_len,info,info_len,(uint8_t)counter))
            goto done;
        previous_len=sizeof(previous);
        copy_bytes(previous,block,sizeof(previous));
        size_t n=out_len-written;if(n>sizeof(block))n=sizeof(block);
        copy_bytes(out+written,block,n);written+=n;
    }
    ok=true;
done:
    wipe(key,sizeof(key));wipe(previous,sizeof(previous));wipe(block,sizeof(block));
    return ok;
}
