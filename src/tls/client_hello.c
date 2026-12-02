#include "tls.h"

void *memcpy(void *dst, const void *src, size_t len);

#define EXT_SUPPORTED_GROUPS 10u
#define EXT_SIGNATURE_ALGORITHMS 13u
#define EXT_SUPPORTED_VERSIONS 43u
#define EXT_KEY_SHARE 51u
#define GROUP_X25519 0x001du
#define SUITE_AES_128_GCM_SHA256 0x1301u
#define VERSION_TLS13 0x0304u
#define SIGN_ECDSA_SECP256R1_SHA256 0x0403u
#define MAX_CLIENT_HELLO 16384u

struct cursor {
    const uint8_t *p;
    size_t left;
};

static bool take(struct cursor *c, size_t n, const uint8_t **out)
{
    if (n > c->left) return false;
    if (out) *out = c->p;
    c->p += n;
    c->left -= n;
    return true;
}

static bool u8(struct cursor *c, uint8_t *out)
{
    const uint8_t *p;
    if (!take(c, 1, &p)) return false;
    *out = p[0];
    return true;
}

static bool u16(struct cursor *c, uint16_t *out)
{
    const uint8_t *p;
    if (!take(c, 2, &p)) return false;
    *out = (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
    return true;
}

static bool contains_u16(const uint8_t *p, size_t n, uint16_t value)
{
    if ((n & 1u) != 0) return false;
    for (size_t i = 0; i < n; i += 2) {
        if ((((uint16_t)p[i] << 8) | p[i + 1]) == value) return true;
    }
    return false;
}

bool arm_tls13_parse_client_hello_ex(const uint8_t *message, size_t message_len,
                                     struct arm_tls13_client_hello *out,
                                     uint8_t *alert_description)
{
    if (alert_description) *alert_description = 50; /* decode_error */
    if (!message || !out || message_len < 4 || message[0] != 1 ||
        message_len > MAX_CLIENT_HELLO) return false;
    size_t declared = ((size_t)message[1] << 16) |
                      ((size_t)message[2] << 8) | message[3];
    if (declared != message_len - 4) return false;

    struct arm_tls13_client_hello result = {0};
    struct cursor c = {message + 4, declared};
    uint16_t legacy_version, cipher_bytes;
    const uint8_t *p;
    uint8_t sid_len, compression_len, compression_method;
    if (!u16(&c, &legacy_version) || legacy_version != 0x0303 ||
        !take(&c, sizeof(result.random), &p)) return false;
    memcpy(result.random, p, sizeof(result.random));
    if (!u8(&c, &sid_len) || sid_len > sizeof(result.legacy_session_id) ||
        !take(&c, sid_len, &p)) return false;
    result.legacy_session_id_len = sid_len;
    memcpy(result.legacy_session_id, p, sid_len);

    if (!u16(&c, &cipher_bytes) || cipher_bytes < 2 || (cipher_bytes & 1u) ||
        !take(&c, cipher_bytes, &p)) return false;
    result.cipher_suites_len = cipher_bytes;
    if (!arm_sha256(result.cipher_suites_hash, p, cipher_bytes)) return false;
    result.offers_aes_128_gcm_sha256 = contains_u16(p, cipher_bytes,
                                                   SUITE_AES_128_GCM_SHA256);
    if (!u8(&c, &compression_len) || compression_len != 1 ||
        !u8(&c, &compression_method) || compression_method != 0) return false;

    if (c.left == 0) return false; /* TLS 1.3 negotiation is extension-based. */
    uint16_t ext_bytes;
    if (!u16(&c, &ext_bytes) || ext_bytes != c.left) return false;
    struct cursor exts = {c.p, ext_bytes};
    uint16_t seen_types[ARM_TLS13_MAX_EXTENSIONS];
    size_t seen_count = 0;
    bool saw_versions = false, saw_groups = false, saw_sigs = false;
    bool saw_key_share = false;
    while (exts.left) {
        uint16_t type, length;
        if (!u16(&exts, &type) || !u16(&exts, &length) || length > exts.left)
            return false;
        if (seen_count == sizeof(seen_types) / sizeof(seen_types[0])) return false;
        for (size_t i = 0; i < seen_count; ++i)
            if (seen_types[i] == type) return false;
        seen_types[seen_count++] = type;
        const uint8_t *data;
        if (!take(&exts, length, &data)) return false;
        struct cursor e = {data, length};
        if (type == EXT_SUPPORTED_VERSIONS) {
            uint8_t n;
            if (!u8(&e, &n) || n == 0 || (n & 1u) || n != e.left) return false;
            result.offers_tls13 = contains_u16(e.p, n, VERSION_TLS13);
            saw_versions = true;
        } else if (type == EXT_SUPPORTED_GROUPS ||
                   type == EXT_SIGNATURE_ALGORITHMS) {
            uint16_t n;
            if (!u16(&e, &n) || n == 0 || (n & 1u) || n != e.left) return false;
            if (type == EXT_SUPPORTED_GROUPS) {
                result.supports_x25519 = contains_u16(e.p, n, GROUP_X25519);
                saw_groups = true;
            } else {
                result.offers_ecdsa_p256_sha256 = contains_u16(
                    e.p, n, SIGN_ECDSA_SECP256R1_SHA256);
                saw_sigs = true;
            }
        } else if (type == EXT_KEY_SHARE) {
            uint16_t n;
            if (!u16(&e, &n) || n != e.left) return false;
            while (e.left) {
                uint16_t group, share_len;
                if (!u16(&e, &group) || !u16(&e, &share_len) ||
                    share_len == 0 || share_len > e.left) return false;
                if (group == GROUP_X25519) {
                    if (result.has_x25519_share || share_len != 32) {
                        if (alert_description) *alert_description = 47;
                        return false;
                    }
                    if (!take(&e, 32, &p)) return false;
                    memcpy(result.x25519_share, p, 32);
                    result.has_x25519_share = true;
                } else if (!take(&e, share_len, NULL)) {
                    return false;
                }
            }
            saw_key_share = true;
        }
    }
    if (!saw_versions || !saw_groups || !saw_sigs ||
        !result.offers_tls13 || !result.offers_aes_128_gcm_sha256 ||
        !result.supports_x25519 || !result.offers_ecdsa_p256_sha256) {
        if (alert_description) {
            *alert_description = saw_versions && !result.offers_tls13
                               ? 70 /* protocol_version */
                               : 40 /* handshake_failure */;
        }
        return false;
    }
    /* Missing/empty key_share is valid here: caller may send HelloRetryRequest. */
    (void)saw_key_share;
    *out = result;
    return true;
}

bool arm_tls13_parse_client_hello(const uint8_t *message, size_t message_len,
                                  struct arm_tls13_client_hello *out)
{
    return arm_tls13_parse_client_hello_ex(message, message_len, out, NULL);
}
