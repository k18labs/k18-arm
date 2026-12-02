#include "tls.h"

void *memcpy(void *dst, const void *src, size_t len);
void *memset(void *dst, int value, size_t len);
int memcmp(const void *left, const void *right, size_t len);

#define IDENTITY_HEADER 44u
#define IDENTITY_CERT_BODY_OFFSET 44u
#define MAX_IDENTITY_BYTES (IDENTITY_HEADER + ARM_TLS13_IDENTITY_MAX_CERT_BODY)
#define MAX_CERTIFICATES 8u
#define TLS_RECORD_LIMIT (UINT64_C(1) << 24)

static const uint8_t identity_magic[8] = {'K','1','8','I','D','1',0,0};

struct identity_view {
    const uint8_t *private_key;
    const uint8_t *certificate_body;
    size_t certificate_body_len;
};

static void secure_zero(void *pointer, size_t length)
{
    volatile uint8_t *p = (volatile uint8_t *)pointer;
    while (length--) *p++ = 0;
}

static void session_close(struct arm_tls13_session *session)
{
    secure_zero(session, sizeof(*session));
    session->state = ARM_TLS13_SESSION_CLOSED;
}

static uint16_t read16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t read24(const uint8_t *p)
{
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
}

static void write16(uint8_t *p, size_t value)
{
    p[0] = (uint8_t)(value >> 8); p[1] = (uint8_t)value;
}

static void write24(uint8_t *p, size_t value)
{
    p[0] = (uint8_t)(value >> 16); p[1] = (uint8_t)(value >> 8);
    p[2] = (uint8_t)value;
}

static bool der_sequence_valid(const uint8_t *der, size_t length)
{
    if (!der || length < 2 || der[0] != 0x30) return false;
    size_t header = 2, body = 0;
    if ((der[1] & 0x80u) == 0) {
        body = der[1];
    } else {
        size_t count = der[1] & 0x7fu;
        if (count == 0 || count > 4 || length < 2 + count || der[2] == 0)
            return false;
        header += count;
        for (size_t i = 0; i < count; ++i) {
            if (body > (SIZE_MAX >> 8)) return false;
            body = (body << 8) | der[2 + i];
        }
        if (body < 128) return false; /* DER requires short form when possible. */
    }
    return header <= length && body == length - header;
}

static bool identity_view(const uint8_t *identity, size_t identity_len,
                          struct identity_view *view)
{
    if (!identity || !view || identity_len < IDENTITY_HEADER ||
        identity_len > MAX_IDENTITY_BYTES ||
        memcmp(identity, identity_magic, sizeof(identity_magic)) != 0)
        return false;
    uint32_t body_len = ((uint32_t)identity[40] << 24) |
                       ((uint32_t)identity[41] << 16) |
                       ((uint32_t)identity[42] << 8) | identity[43];
    if (body_len == 0 || body_len > ARM_TLS13_IDENTITY_MAX_CERT_BODY ||
        identity_len != IDENTITY_HEADER + (size_t)body_len)
        return false;
    uint8_t private_nonzero = 0;
    for (size_t i = 8; i < 40; ++i) private_nonzero |= identity[i];
    if (!private_nonzero) return false;

    const uint8_t *body = identity + IDENTITY_CERT_BODY_OFFSET;
    size_t at = 0;
    if (body[at++] != 0 || body_len - at < 3) return false;
    size_t list_len = read24(body + at); at += 3;
    if (list_len == 0 || list_len != body_len - at) return false;
    size_t certificates = 0;
    while (at < body_len) {
        if (body_len - at < 3) return false;
        size_t cert_len = read24(body + at); at += 3;
        if (cert_len == 0 || cert_len > body_len - at ||
            !der_sequence_valid(body + at, cert_len)) return false;
        at += cert_len;
        if (body_len - at < 2 || read16(body + at) != 0) return false;
        at += 2;
        if (++certificates > MAX_CERTIFICATES) return false;
    }
    if (certificates == 0) return false;
    view->private_key = identity + 8;
    view->certificate_body = body;
    view->certificate_body_len = body_len;
    return true;
}

bool arm_tls13_identity_validate(const uint8_t *identity, size_t identity_len)
{
    struct identity_view view;
    return identity_view(identity, identity_len, &view);
}

static bool transcript_add(arm_sha256_ctx *transcript,
                           const uint8_t *message, size_t length)
{
    return arm_sha256_update(transcript, message, length);
}

static bool transcript_digest(const arm_sha256_ctx *transcript, uint8_t digest[32])
{
    arm_sha256_ctx copy = *transcript;
    bool ok = arm_sha256_final(&copy, digest);
    secure_zero(&copy, sizeof(copy));
    return ok;
}

static bool append_handshake_header(uint8_t *out, size_t capacity,
                                    size_t *length, uint8_t type,
                                    size_t body_len)
{
    if (!out || !length || body_len > 0xffffffu || *length > capacity ||
        capacity - *length < body_len + 4u) return false;
    out[*length] = type;
    write24(out + *length + 1, body_len);
    *length += 4;
    return true;
}

static bool derive_hs_secrets(const uint8_t shared[32],
                              const uint8_t transcript_hash[32],
                              uint8_t client_traffic[32],
                              uint8_t server_traffic[32],
                              uint8_t handshake_secret_out[32],
                              uint8_t client_finished[32])
{
    uint8_t zero[32] = {0}, empty_hash[32], early[32], derived[32];
    uint8_t handshake[32], finished_key[32];
    bool ok = arm_sha256(empty_hash, NULL, 0) &&
              arm_hkdf_sha256_extract(early, zero, sizeof(zero), zero, sizeof(zero)) &&
              arm_tls13_derive_secret(derived, early, "derived", 7, empty_hash) &&
              arm_hkdf_sha256_extract(handshake, derived, sizeof(derived), shared, 32) &&
              arm_tls13_derive_secret(client_traffic, handshake, "c hs traffic", 12,
                                      transcript_hash) &&
              arm_tls13_derive_secret(server_traffic, handshake, "s hs traffic", 12,
                                      transcript_hash) &&
              arm_tls13_expand_label(finished_key, sizeof(finished_key), client_traffic,
                                     "finished", 8, NULL, 0);
    if (ok) {
        memcpy(handshake_secret_out, handshake, sizeof(handshake));
        memcpy(client_finished, finished_key, sizeof(finished_key));
    }
    secure_zero(zero, sizeof(zero)); secure_zero(empty_hash, sizeof(empty_hash));
    secure_zero(early, sizeof(early)); secure_zero(derived, sizeof(derived));
    secure_zero(handshake, sizeof(handshake)); secure_zero(finished_key, sizeof(finished_key));
    return ok;
}

static bool derive_application_secrets(const uint8_t handshake_secret[32],
                                       const uint8_t transcript_hash[32],
                                       uint8_t client_traffic[32],
                                       uint8_t server_traffic[32])
{
    uint8_t zero[32] = {0}, empty_hash[32], derived[32], master[32];
    bool ok = arm_sha256(empty_hash, NULL, 0) &&
              arm_tls13_derive_secret(derived, handshake_secret, "derived", 7,
                                      empty_hash) &&
              arm_hkdf_sha256_extract(master, derived, sizeof(derived), zero, sizeof(zero)) &&
              arm_tls13_derive_secret(client_traffic, master, "c ap traffic", 12,
                                      transcript_hash) &&
              arm_tls13_derive_secret(server_traffic, master, "s ap traffic", 12,
                                      transcript_hash);
    secure_zero(zero, sizeof(zero)); secure_zero(empty_hash, sizeof(empty_hash));
    secure_zero(derived, sizeof(derived)); secure_zero(master, sizeof(master));
    return ok;
}

static bool p256_der_integer(uint8_t *out, size_t capacity, size_t *written,
                             const uint8_t value[32])
{
    size_t first = 0;
    while (first < 31 && value[first] == 0) ++first;
    size_t len = 32 - first;
    bool prefix_zero = (value[first] & 0x80u) != 0;
    if (capacity < len + (prefix_zero ? 3u : 2u)) return false;
    out[0] = 0x02; out[1] = (uint8_t)(len + (prefix_zero ? 1u : 0u));
    size_t at = 2;
    if (prefix_zero) out[at++] = 0;
    memcpy(out + at, value + first, len);
    *written = at + len;
    return true;
}

static bool make_der_signature(uint8_t out[72], size_t *out_len,
                               const uint8_t raw[64])
{
    uint8_t body[70];
    size_t r_len = 0, s_len = 0;
    if (!p256_der_integer(body, sizeof(body), &r_len, raw) ||
        !p256_der_integer(body + r_len, sizeof(body) - r_len, &s_len, raw + 32)) {
        secure_zero(body, sizeof(body));
        return false;
    }
    size_t body_len = r_len + s_len;
    if (body_len > 70) { secure_zero(body, sizeof(body)); return false; }
    out[0] = 0x30; out[1] = (uint8_t)body_len;
    memcpy(out + 2, body, body_len);
    *out_len = body_len + 2;
    secure_zero(body, sizeof(body));
    return true;
}

static bool append_cv(uint8_t *plain, size_t capacity, size_t *plain_len,
                      const struct identity_view *identity,
                      const arm_sha256_ctx *transcript)
{
    static const uint8_t context[] = "TLS 1.3, server CertificateVerify";
    uint8_t signed_input[64 + sizeof(context) + 32];
    uint8_t digest[32], nonce[32], signature[64], der[72];
    size_t der_len = 0;
    memset(signed_input, 0x20, 64);
    memcpy(signed_input + 64, context, sizeof(context) - 1);
    signed_input[64 + sizeof(context) - 1] = 0;
    size_t hash_at = 64 + sizeof(context);
    bool ok = transcript_digest(transcript, signed_input + hash_at) &&
              arm_sha256(digest, signed_input, sizeof(signed_input)) &&
              arm_drbg_generate(nonce, sizeof(nonce)) &&
              arm_p256_sign(signature, identity->private_key, nonce, digest) &&
              make_der_signature(der, &der_len, signature) &&
              append_handshake_header(plain, capacity, plain_len, 15,
                                      4 + der_len);
    if (ok) {
        plain[*plain_len] = 4; plain[*plain_len + 1] = 3;
        write16(plain + *plain_len + 2, der_len);
        memcpy(plain + *plain_len + 4, der, der_len);
        *plain_len += 4 + der_len;
    }
    secure_zero(signed_input, sizeof(signed_input)); secure_zero(digest, sizeof(digest));
    secure_zero(nonce, sizeof(nonce)); secure_zero(signature, sizeof(signature));
    secure_zero(der, sizeof(der));
    return ok;
}

static bool derive_master_apps(struct arm_tls13_session *session,
                               const uint8_t handshake_secret[32],
                               const arm_sha256_ctx *transcript)
{
    uint8_t hash[32], client[32], server[32];
    bool ok = transcript_digest(transcript, hash) &&
              derive_application_secrets(handshake_secret, hash, client, server) &&
              arm_tls13_traffic_keys(session->client_app_key,
                                     session->client_app_iv, client) &&
              arm_tls13_traffic_keys(session->server_app_key,
                                     session->server_app_iv, server);
    secure_zero(hash, sizeof(hash)); secure_zero(client, sizeof(client));
    secure_zero(server, sizeof(server));
    return ok;
}

static bool build_hello_retry_request(struct arm_tls13_session *session,
                                     const uint8_t *client_hello,
                                     size_t hello_len,
                                     const struct arm_tls13_client_hello *ch,
                                     uint8_t *flight, size_t flight_capacity,
                                     size_t *flight_len)
{
    static const uint8_t hrr_random[32] = {
        0xcf,0x21,0xad,0x74,0xe5,0x9a,0x61,0x11,
        0xbe,0x1d,0x8c,0x02,0x1e,0x65,0xb8,0x91,
        0xc2,0xa2,0x11,0x16,0x7a,0xbb,0x8c,0x5e,
        0x07,0x9e,0x09,0xe2,0xc8,0xa8,0x33,0x9c
    };
    size_t sid_len = ch->legacy_session_id_len;
    size_t body_len = 52u + sid_len;
    size_t message_len = 4u + body_len;
    size_t total = 5u + message_len;
    if (!flight || !flight_len || flight_capacity < total) return false;
    memset(session, 0, sizeof(*session));
    flight[0] = 22; flight[1] = 3; flight[2] = 3;
    write16(flight + 3, message_len);
    flight[5] = 2; write24(flight + 6, body_len);
    flight[9] = 3; flight[10] = 3;
    memcpy(flight + 11, hrr_random, sizeof(hrr_random));
    size_t at = 43;
    flight[at++] = (uint8_t)sid_len;
    memcpy(flight + at, ch->legacy_session_id, sid_len); at += sid_len;
    flight[at++] = 0x13; flight[at++] = 0x01; flight[at++] = 0;
    write16(flight + at, 12); at += 2;
    write16(flight + at, 43); write16(flight + at + 2, 2);
    flight[at + 4] = 3; flight[at + 5] = 4; at += 6;
    write16(flight + at, 51); write16(flight + at + 2, 2);
    write16(flight + at + 4, 29); at += 6;
    if (at != total) {
        secure_zero(flight, total);
        return false;
    }
    uint8_t client_hash[32];
    uint8_t message_hash[36] = {254,0,0,32};
    bool ok = arm_sha256(client_hash, client_hello, hello_len);
    if (ok) {
        memcpy(message_hash + 4, client_hash, 32);
        ok = arm_sha256_init(&session->transcript) &&
             transcript_add(&session->transcript, message_hash, sizeof(message_hash)) &&
             transcript_add(&session->transcript, flight + 5, message_len);
    }
    if (ok) {
        memcpy(session->client_random, ch->random, sizeof(ch->random));
        memcpy(session->legacy_session_id, ch->legacy_session_id, sid_len);
        session->legacy_session_id_len = (uint8_t)sid_len;
        session->cipher_suites_len = ch->cipher_suites_len;
        memcpy(session->cipher_suites_hash, ch->cipher_suites_hash,
               sizeof(ch->cipher_suites_hash));
        session->state = ARM_TLS13_SESSION_WAIT_SECOND_CLIENT_HELLO;
        *flight_len = total;
    } else {
        secure_zero(flight, total);
        secure_zero(session, sizeof(*session));
    }
    secure_zero(client_hash, sizeof(client_hash));
    secure_zero(message_hash, sizeof(message_hash));
    return ok;
}

bool arm_tls13_server_handshake(struct arm_tls13_session *session,
                                const uint8_t *identity, size_t identity_len,
                                const uint8_t *client_hello, size_t hello_len,
                                uint8_t *flight, size_t flight_capacity,
                                size_t *flight_len)
{
    if (flight_len) *flight_len = 0;
    if (!session || !client_hello || !flight || !flight_len || !flight_capacity ||
        (session->state != ARM_TLS13_SESSION_EMPTY &&
         session->state != ARM_TLS13_SESSION_WAIT_SECOND_CLIENT_HELLO))
        return false;
    struct identity_view id;
    struct arm_tls13_client_hello ch;
    if (!identity_view(identity, identity_len, &id)) {
        session->alert_description = 80;
        return false;
    }
    uint8_t parse_alert = 50;
    if (!arm_tls13_parse_client_hello_ex(client_hello, hello_len, &ch,
                                         &parse_alert)) {
        session->alert_description = parse_alert;
        return false;
    }
    bool second_hello = session->state == ARM_TLS13_SESSION_WAIT_SECOND_CLIENT_HELLO;
    if (second_hello &&
        (memcmp(ch.random, session->client_random, sizeof(ch.random)) != 0 ||
         ch.legacy_session_id_len != session->legacy_session_id_len ||
         memcmp(ch.legacy_session_id, session->legacy_session_id,
                session->legacy_session_id_len) != 0 ||
         ch.cipher_suites_len != session->cipher_suites_len ||
         memcmp(ch.cipher_suites_hash, session->cipher_suites_hash,
                sizeof(ch.cipher_suites_hash)) != 0)) {
        session->alert_description = 47;
        return false;
    }
    if (!ch.has_x25519_share) {
        if (second_hello) {
            session->alert_description = 40;
            return false;
        }
        return build_hello_retry_request(
            session, client_hello, hello_len, &ch, flight, flight_capacity,
            flight_len);
    }

    struct arm_tls13_session *next = session;
    arm_sha256_ctx saved_transcript = {0};
    if (second_hello) saved_transcript = next->transcript;
    uint8_t ephemeral[32], server_pub[32], shared[32];
    uint8_t client_traffic[32], server_traffic[32], handshake_secret[32];
    uint8_t digest[32], finished_key[32], verify_data[32];
    uint8_t server_hs_key[16], server_hs_iv[12];
    memset(next, 0, sizeof(*next)); memset(ephemeral, 0, sizeof(ephemeral));
    if (second_hello) next->transcript = saved_transcript;
    memset(server_pub, 0, sizeof(server_pub)); memset(shared, 0, sizeof(shared));
    memset(client_traffic, 0, sizeof(client_traffic));
    memset(server_traffic, 0, sizeof(server_traffic));
    memset(handshake_secret, 0, sizeof(handshake_secret));
    memset(digest, 0, sizeof(digest)); memset(finished_key, 0, sizeof(finished_key));
    memset(verify_data, 0, sizeof(verify_data));
    memset(server_hs_key, 0, sizeof(server_hs_key));
    memset(server_hs_iv, 0, sizeof(server_hs_iv));

    bool peer_share_invalid = false;
    bool ok = arm_drbg_generate(ephemeral, sizeof(ephemeral));
    if (ok) {
        arm_x25519_public(server_pub, ephemeral);
        ok = arm_x25519(shared, ephemeral, ch.x25519_share);
        peer_share_invalid = !ok;
    }
    size_t at = 0;
    size_t sid_len = ch.legacy_session_id_len;
    size_t sh_body_len = 86u + sid_len;
    size_t sh_msg_len = sh_body_len + 4u;
    if (ok && (flight_capacity < sh_msg_len + 5u + 6u + 5u + 16u + 6u)) ok = false;
    if (ok) {
        flight[at++] = 22; flight[at++] = 3; flight[at++] = 3;
        write16(flight + at, sh_msg_len); at += 2;
        flight[at++] = 2; write24(flight + at, sh_body_len); at += 3;
        flight[at++] = 3; flight[at++] = 3;
        memset(flight + at, 0, 32); at += 32;
        if (!arm_drbg_generate(flight + 5 + 4 + 2, 32)) ok = false;
        flight[at++] = (uint8_t)sid_len;
        memcpy(flight + at, ch.legacy_session_id, sid_len); at += sid_len;
        flight[at++] = 0x13; flight[at++] = 0x01; flight[at++] = 0;
        write16(flight + at, 46); at += 2;
        write16(flight + at, 43); write16(flight + at + 2, 2);
        flight[at + 4] = 3; flight[at + 5] = 4; at += 6;
        write16(flight + at, 51); write16(flight + at + 2, 36);
        write16(flight + at + 4, 29); write16(flight + at + 6, 32);
        memcpy(flight + at + 8, server_pub, 32); at += 40;
        if (at != sh_msg_len + 5u) ok = false;
    }
    /* Compatibility ChangeCipherSpec, as K18 sends between ServerHello and encryption. */
    if (ok) {
        static const uint8_t ccs[6] = {20,3,3,0,1,1};
        memcpy(flight + at, ccs, sizeof(ccs)); at += sizeof(ccs);
        if ((!second_hello && !arm_sha256_init(&next->transcript)) ||
            !transcript_add(&next->transcript, client_hello, hello_len) ||
            !transcript_add(&next->transcript, flight + 5, sh_msg_len) ||
            !transcript_digest(&next->transcript, digest) ||
            !derive_hs_secrets(shared, digest, client_traffic, server_traffic,
                               handshake_secret, next->client_hs_finished_key)) ok = false;
    }
    if (ok) {
        ok = arm_tls13_traffic_keys(next->client_hs_key, next->client_hs_iv,
                                    client_traffic) &&
             arm_tls13_traffic_keys(server_hs_key, server_hs_iv, server_traffic) &&
             arm_tls13_expand_label(finished_key, 32, server_traffic,
                                    "finished", 8, NULL, 0);
        if (ok) {
            memcpy(next->server_hs_key, server_hs_key, sizeof(server_hs_key));
            memcpy(next->server_hs_iv, server_hs_iv, sizeof(server_hs_iv));
            next->server_hs_sequence = 1;
        }
    }
    size_t inner_len = 0;
    uint8_t *inner = flight;
    size_t inner_capacity = 0;
    if (ok) {
        inner = flight + at + 5u;
        inner_capacity = flight_capacity - at - 5u;
    }
    if (ok) {
        /* EncryptedExtensions: empty extension list. */
        static const uint8_t ee[6] = {8,0,0,2,0,0};
        memcpy(inner + inner_len, ee, sizeof(ee)); inner_len += sizeof(ee);
        if (!transcript_add(&next->transcript, ee, sizeof(ee))) ok = false;
    }
    if (ok) {
        if (!append_handshake_header(inner, inner_capacity, &inner_len, 11,
                                     id.certificate_body_len)) ok = false;
        else {
            memcpy(inner + inner_len, id.certificate_body, id.certificate_body_len);
            size_t certmsg_len = 4u + id.certificate_body_len;
            if (!transcript_add(&next->transcript, inner + inner_len - 4u, certmsg_len))
                ok = false;
            inner_len += id.certificate_body_len;
        }
    }
    if (ok) {
        size_t cv_start = inner_len;
        if (!append_cv(inner, inner_capacity, &inner_len, &id, &next->transcript) ||
            !transcript_add(&next->transcript, inner + cv_start,
                            inner_len - cv_start)) ok = false;
    }
    if (ok) {
        ok = transcript_digest(&next->transcript, digest) &&
             arm_tls13_finished_verify_data(verify_data, finished_key, digest) &&
             append_handshake_header(inner, inner_capacity, &inner_len, 20, 32);
        if (ok) {
            memcpy(inner + inner_len, verify_data, 32); inner_len += 32;
            ok = transcript_add(&next->transcript, inner + inner_len - 36u, 36u);
        }
    }
    if (ok && inner_len > ARM_TLS13_MAX_PLAINTEXT) ok = false;
    if (ok) {
        size_t encrypted_record_len = 0;
        ok = arm_tls13_record_seal(flight + at, flight_capacity - at,
                                   &encrypted_record_len,
                                   server_hs_key, server_hs_iv, 0,
                                   22, inner, inner_len);
        if (ok) at += encrypted_record_len;
    }
    if (ok) ok = derive_master_apps(next, handshake_secret, &next->transcript);
    if (ok) {
        next->state = ARM_TLS13_SESSION_WAIT_CLIENT_FINISHED;
        *flight_len = at;
    } else {
        secure_zero(flight, flight_capacity);
        secure_zero(next, sizeof(*next));
        next->alert_description = peer_share_invalid ? 47 : 80;
    }
    secure_zero(ephemeral, sizeof(ephemeral)); secure_zero(server_pub, sizeof(server_pub));
    secure_zero(shared, sizeof(shared)); secure_zero(client_traffic, sizeof(client_traffic));
    secure_zero(server_traffic, sizeof(server_traffic)); secure_zero(handshake_secret, sizeof(handshake_secret));
    secure_zero(digest, sizeof(digest));
    secure_zero(finished_key, sizeof(finished_key)); secure_zero(verify_data, sizeof(verify_data));
    secure_zero(server_hs_key, sizeof(server_hs_key)); secure_zero(server_hs_iv, sizeof(server_hs_iv));
    secure_zero(&saved_transcript, sizeof(saved_transcript));
    return ok;
}

bool arm_tls13_server_finish(struct arm_tls13_session *session,
                             const uint8_t *record, size_t record_len)
{
    if (!session || session->state != ARM_TLS13_SESSION_WAIT_CLIENT_FINISHED ||
        !record || session->client_hs_sequence != 0) return false;
    size_t plaintext_len = 0;
    uint8_t type = 0;
    bool ok = arm_tls13_record_open(session->scratch, sizeof(session->scratch),
                                    &plaintext_len, &type, session->client_hs_key,
                                    session->client_hs_iv, 0, record, record_len) &&
              type == 22 && plaintext_len == 36 && session->scratch[0] == 20 &&
              session->scratch[1] == 0 && session->scratch[2] == 0 &&
              session->scratch[3] == 32;
    /* Finished uses the transcript up to and including the server Finished. */
    if (ok) {
        uint8_t hash[32];
        ok = transcript_digest(&session->transcript, hash) &&
             arm_tls13_verify_finished(session->scratch + 4,
                                       session->client_hs_finished_key, hash) &&
             transcript_add(&session->transcript, session->scratch, plaintext_len);
        secure_zero(hash, sizeof(hash));
    }
    secure_zero(session->scratch, sizeof(session->scratch));
    if (!ok) {
        session->alert_description = 20; /* bad_record_mac / invalid Finished */
        return false;
    }
    session->client_hs_sequence = 1;
    secure_zero(session->client_hs_key, sizeof(session->client_hs_key));
    secure_zero(session->client_hs_iv, sizeof(session->client_hs_iv));
    secure_zero(session->client_hs_finished_key,
                sizeof(session->client_hs_finished_key));
    secure_zero(session->server_hs_key, sizeof(session->server_hs_key));
    secure_zero(session->server_hs_iv, sizeof(session->server_hs_iv));
    session->server_hs_sequence = 0;
    session->state = ARM_TLS13_SESSION_ESTABLISHED;
    return true;
}

bool arm_tls13_server_open_application(struct arm_tls13_session *session,
                                       uint8_t *content, size_t content_capacity,
                                       size_t *content_len, const uint8_t *record,
                                       size_t record_len)
{
    if (content_len) *content_len = 0;
    if (!session || session->state != ARM_TLS13_SESSION_ESTABLISHED ||
        !content || !content_len || !record ||
        session->client_app_sequence >= TLS_RECORD_LIMIT) {
        if (session && session->state == ARM_TLS13_SESSION_ESTABLISHED) {
            session->alert_description = 80;
            session_close(session); /* no record number remains for a fatal alert */
        }
        return false;
    }
    uint8_t type = 0;
    if (!arm_tls13_record_open(content, content_capacity, content_len, &type,
                               session->client_app_key, session->client_app_iv,
                               session->client_app_sequence, record, record_len)) {
        if (*content_len) secure_zero(content, *content_len);
        *content_len = 0;
        session->alert_description = 20;
        return false;
    }
    if (type == 21) {
        bool close_notify = *content_len == 2 && content[0] == 1 && content[1] == 0;
        if (*content_len) secure_zero(content, *content_len);
        *content_len = 0;
        if (close_notify) {
            secure_zero(session->client_app_key, sizeof(session->client_app_key));
            secure_zero(session->client_app_iv, sizeof(session->client_app_iv));
            session->state = ARM_TLS13_SESSION_PEER_CLOSED;
        } else {
            session_close(session);
        }
        return close_notify;
    }
    if (type != 23) {
        if (*content_len) secure_zero(content, *content_len);
        *content_len = 0;
        session->alert_description = 10;
        return false;
    }
    ++session->client_app_sequence;
    return true;
}

bool arm_tls13_server_seal_application(struct arm_tls13_session *session,
                                       uint8_t *record, size_t record_capacity,
                                       size_t *record_len, const uint8_t *content,
                                       size_t content_len)
{
    if (record_len) *record_len = 0;
    if (!session || session->state != ARM_TLS13_SESSION_ESTABLISHED ||
        !record || !record_len || session->server_app_sequence >= TLS_RECORD_LIMIT) {
        if (session && session->state == ARM_TLS13_SESSION_ESTABLISHED)
            session_close(session);
        return false;
    }
    if (!arm_tls13_record_seal(record, record_capacity, record_len,
                               session->server_app_key, session->server_app_iv,
                               session->server_app_sequence, 23, content, content_len))
        return false;
    ++session->server_app_sequence;
    return true;
}

bool arm_tls13_server_seal_close_notify(struct arm_tls13_session *session,
                                        uint8_t *record, size_t record_capacity,
                                        size_t *record_len)
{
    if (record_len) *record_len = 0;
    if (!session || (session->state != ARM_TLS13_SESSION_ESTABLISHED &&
                     session->state != ARM_TLS13_SESSION_PEER_CLOSED) ||
        !record || !record_len || session->server_app_sequence >= TLS_RECORD_LIMIT) {
        if (session && session->state == ARM_TLS13_SESSION_ESTABLISHED)
            session_close(session);
        return false;
    }
    static const uint8_t alert[2] = {1, 0}; /* warning, close_notify */
    if (!arm_tls13_record_seal(record, record_capacity, record_len,
                               session->server_app_key, session->server_app_iv,
                               session->server_app_sequence, 21, alert,
                               sizeof(alert))) return false;
    ++session->server_app_sequence;
    session_close(session);
    return true;
}

bool arm_tls13_plain_fatal_alert(uint8_t description, uint8_t *record,
                                 size_t record_capacity, size_t *record_len)
{
    if (record_len) *record_len = 0;
    if (!record || !record_len || record_capacity < 7) return false;
    record[0] = 21; record[1] = 3; record[2] = 3;
    record[3] = 0; record[4] = 2;
    record[5] = 2; record[6] = description;
    *record_len = 7;
    return true;
}

bool arm_tls13_server_fatal_alert(struct arm_tls13_session *session,
                                  uint8_t description, uint8_t *record,
                                  size_t record_capacity, size_t *record_len)
{
    if (record_len) *record_len = 0;
    if (!session || !record || !record_len) return false;
    if (session->state == ARM_TLS13_SESSION_EMPTY ||
        session->state == ARM_TLS13_SESSION_WAIT_SECOND_CLIENT_HELLO) {
        bool ok = arm_tls13_plain_fatal_alert(description, record,
                                              record_capacity, record_len);
        if (ok) session_close(session);
        return ok;
    }
    const uint8_t alert[2] = {2, 0};
    uint64_t *sequence;
    const uint8_t *key, *iv;
    if (session->state == ARM_TLS13_SESSION_WAIT_CLIENT_FINISHED) {
        sequence = &session->server_hs_sequence;
        key = session->server_hs_key;
        iv = session->server_hs_iv;
    } else if (session->state == ARM_TLS13_SESSION_ESTABLISHED) {
        sequence = &session->server_app_sequence;
        key = session->server_app_key;
        iv = session->server_app_iv;
    } else {
        return false;
    }
    if (*sequence >= TLS_RECORD_LIMIT) {
        session_close(session);
        return false;
    }
    uint8_t contents[2] = {alert[0], description};
    bool ok = arm_tls13_record_seal(record, record_capacity, record_len,
                                    key, iv, *sequence, 21, contents,
                                    sizeof(contents));
    secure_zero(contents, sizeof(contents));
    if (ok) {
        ++*sequence;
        session_close(session);
    }
    return ok;
}
