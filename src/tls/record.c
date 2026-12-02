#include "tls.h"
#include "crypto.h"

void *memcpy(void *dst, const void *src, size_t len);
void *memset(void *dst, int value, size_t len);

static bool valid_inner_type(uint8_t type)
{
    return type == 21 || type == 22 || type == 23;
}

void arm_tls13_record_nonce(uint8_t nonce[12], const uint8_t iv[12],
                            uint64_t sequence)
{
    if (!nonce || !iv) return;
    memcpy(nonce, iv, 12);
    for (unsigned i = 0; i < 8; ++i) {
        nonce[11 - i] ^= (uint8_t)sequence;
        sequence >>= 8;
    }
}

bool arm_tls13_record_seal(uint8_t *record, size_t record_capacity,
                           size_t *record_len, const uint8_t key[16],
                           const uint8_t iv[12], uint64_t sequence,
                           uint8_t inner_content_type, const uint8_t *content,
                           size_t content_len)
{
    if (record_len) *record_len = 0;
    if (!record || !record_len || !key || !iv || !valid_inner_type(inner_content_type) ||
        (!content && content_len) || content_len > ARM_TLS13_MAX_PLAINTEXT ||
        content_len > SIZE_MAX - 22u ||
        (!content_len && inner_content_type != 23u)) return false;
    size_t encrypted_len = content_len + 1u + 16u;
    size_t total = 5u + encrypted_len;
    if (encrypted_len > ARM_TLS13_MAX_CIPHERTEXT || record_capacity < total) return false;
    if (content_len && content != record + 5) {
        uintptr_t dst = (uintptr_t)record;
        uintptr_t src = (uintptr_t)content;
        if (dst > UINTPTR_MAX - total || src > UINTPTR_MAX - content_len)
            return false;
        if (src < dst + total && dst < src + content_len) return false;
        memcpy(record + 5, content, content_len);
    }
    record[0] = 23;
    record[1] = 3;
    record[2] = 3;
    record[3] = (uint8_t)(encrypted_len >> 8);
    record[4] = (uint8_t)encrypted_len;
    record[5 + content_len] = inner_content_type;
    uint8_t nonce[12];
    arm_tls13_record_nonce(nonce, iv, sequence);
    bool ok = arm_aes128_gcm_seal(record + 5, record + total - 16,
                                  key, nonce, record, 5,
                                  record + 5, content_len + 1u);
    memset(nonce, 0, sizeof(nonce));
    if (!ok) {
        memset(record, 0, total);
        return false;
    }
    *record_len = total;
    return true;
}

bool arm_tls13_record_open(uint8_t *content, size_t content_capacity,
                           size_t *content_len, uint8_t *inner_content_type,
                           const uint8_t key[16], const uint8_t iv[12],
                           uint64_t sequence, const uint8_t *record,
                           size_t record_len)
{
    if (content_len) *content_len = 0;
    if (inner_content_type) *inner_content_type = 0;
    if (!content || !content_len || !inner_content_type || !key || !iv ||
        !record || record_len < 5u + 17u || record[0] != 23 ||
        record[1] != 3 || record[2] != 3) return false;
    size_t encrypted_len = ((size_t)record[3] << 8) | record[4];
    if (encrypted_len > ARM_TLS13_MAX_CIPHERTEXT || encrypted_len < 17u ||
        encrypted_len - 16u > ARM_TLS13_MAX_RECORD_CONTENT ||
        encrypted_len != record_len - 5u ||
        content_capacity < encrypted_len - 16u) return false;
    uint8_t nonce[12];
    arm_tls13_record_nonce(nonce, iv, sequence);
    bool ok = arm_aes128_gcm_open(content, key, nonce, record, 5,
                                  record + 5, encrypted_len - 16u,
                                  record + record_len - 16u);
    memset(nonce, 0, sizeof(nonce));
    if (!ok) return false;

    size_t n = encrypted_len - 16u;
    size_t i = n;
    while (i && content[i - 1] == 0) --i;
    if (!i || !valid_inner_type(content[i - 1]) ||
        i - 1u > ARM_TLS13_MAX_PLAINTEXT) {
        memset(content, 0, n);
        return false;
    }
    if (i == 1u && content[i - 1] != 23u) {
        memset(content, 0, n);
        return false;
    }
    *inner_content_type = content[i - 1];
    *content_len = i - 1;
    memset(content + i - 1, 0, n - (i - 1));
    return true;
}
