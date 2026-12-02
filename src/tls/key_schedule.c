#include "tls.h"
#include "crypto.h"

void *memcpy(void *dst, const void *src, size_t len);
void *memset(void *dst, int value, size_t len);

bool arm_tls13_expand_label(uint8_t *out, size_t out_len,
                            const uint8_t secret[32], const char *label,
                            size_t label_len, const uint8_t *context,
                            size_t context_len)
{
    static const uint8_t prefix[] = "tls13 ";
    if ((!out && out_len) || !secret || !label || label_len == 0 ||
        label_len > 249u || (!context && context_len) || context_len > 255u ||
        out_len > 255u * 32u) return false;
    uint8_t info[2u + 1u + sizeof(prefix) - 1u + 249u + 1u + 255u];
    size_t label_bytes = sizeof(prefix) - 1u + label_len;
    size_t n = 0;
    info[n++] = (uint8_t)(out_len >> 8);
    info[n++] = (uint8_t)out_len;
    info[n++] = (uint8_t)label_bytes;
    memcpy(info + n, prefix, sizeof(prefix) - 1u); n += sizeof(prefix) - 1u;
    memcpy(info + n, label, label_len); n += label_len;
    info[n++] = (uint8_t)context_len;
    if (context_len) { memcpy(info + n, context, context_len); n += context_len; }
    bool ok = arm_hkdf_sha256_expand(out, out_len, secret, info, n);
    memset(info, 0, sizeof(info));
    return ok;
}

bool arm_tls13_derive_secret(uint8_t out[32], const uint8_t secret[32],
                             const char *label, size_t label_len,
                             const uint8_t transcript_hash[32])
{
    return out && transcript_hash &&
           arm_tls13_expand_label(out, 32, secret, label, label_len,
                                  transcript_hash, 32);
}

bool arm_tls13_finished_verify_data(uint8_t out[32],
                                    const uint8_t finished_key[32],
                                    const uint8_t transcript_hash[32])
{
    return out && finished_key && transcript_hash &&
           arm_hmac_sha256(out, finished_key, 32, transcript_hash, 32);
}

bool arm_tls13_verify_finished(const uint8_t received[32],
                               const uint8_t finished_key[32],
                               const uint8_t transcript_hash[32])
{
    if (!received || !finished_key || !transcript_hash) return false;
    uint8_t expected[32];
    if (!arm_tls13_finished_verify_data(expected, finished_key, transcript_hash)) {
        memset(expected, 0, sizeof(expected));
        return false;
    }
    uint8_t difference = 0;
    for (size_t i = 0; i < sizeof(expected); ++i)
        difference |= (uint8_t)(expected[i] ^ received[i]);
    memset(expected, 0, sizeof(expected));
    return difference == 0;
}

bool arm_tls13_traffic_keys(uint8_t key[16], uint8_t iv[12],
                            const uint8_t traffic_secret[32])
{
    if (!key || !iv || !traffic_secret) return false;
    uint8_t key_tmp[16], iv_tmp[12];
    bool ok = arm_tls13_expand_label(key_tmp, sizeof(key_tmp), traffic_secret,
                                     "key", 3, NULL, 0) &&
              arm_tls13_expand_label(iv_tmp, sizeof(iv_tmp), traffic_secret,
                                     "iv", 2, NULL, 0);
    if (ok) { memcpy(key, key_tmp, sizeof(key_tmp)); memcpy(iv, iv_tmp, sizeof(iv_tmp)); }
    memset(key_tmp, 0, sizeof(key_tmp));
    memset(iv_tmp, 0, sizeof(iv_tmp));
    return ok;
}
