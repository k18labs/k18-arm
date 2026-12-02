#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "crypto.h"
#include "tls.h"

static uint64_t test_entropy = UINT64_C(0x243f6a8885a308d3);
bool arm_drbg_test_rndr_supported(void) { return true; }
bool arm_drbg_test_rndr_read(uint64_t *value)
{
    *value = test_entropy;
    test_entropy += UINT64_C(0x9e3779b97f4a7c15);
    return true;
}

struct builder { uint8_t b[2048]; size_t n; };

static void put8(struct builder *b, unsigned v) { b->b[b->n++] = (uint8_t)v; }
static void put16(struct builder *b, unsigned v)
{ put8(b, v >> 8); put8(b, v); }
static void patch16(struct builder *b, size_t at, size_t v)
{ b->b[at] = (uint8_t)(v >> 8); b->b[at + 1] = (uint8_t)v; }
static void extension(struct builder *b, unsigned type, const uint8_t *p, size_t n)
{
    put16(b, type); put16(b, (unsigned)n);
    if (n) memcpy(b->b + b->n, p, n);
    b->n += n;
}

static size_t make_hello_with_extension_count(uint8_t *out, bool with_share,
                                             size_t extra_extensions)
{
    struct builder b = {{0}, 0};
    put8(&b, 1); put8(&b, 0); put8(&b, 0); put8(&b, 0);
    put16(&b, 0x0303);
    for (unsigned i = 0; i < 32; ++i) put8(&b, i);
    put8(&b, 0); /* session id */
    put16(&b, 2); put16(&b, 0x1301);
    put8(&b, 1); put8(&b, 0);
    size_t ext_len_at = b.n; put16(&b, 0);
    const uint8_t versions[] = {2, 3, 4};
    const uint8_t groups[] = {0, 2, 0, 29};
    const uint8_t sigs[] = {0, 2, 4, 3};
    extension(&b, 43, versions, sizeof(versions));
    extension(&b, 10, groups, sizeof(groups));
    extension(&b, 13, sigs, sizeof(sigs));
    if (with_share) {
        uint8_t share[38] = {0, 36, 0, 29, 0, 32};
        for (unsigned i = 0; i < 32; ++i) share[6 + i] = (uint8_t)(0xa0u + i);
        extension(&b, 51, share, sizeof(share));
    } else {
        const uint8_t empty_share[] = {0, 0};
        extension(&b, 51, empty_share, sizeof(empty_share));
    }
    for (size_t i = 0; i < extra_extensions; ++i)
        extension(&b, (unsigned)(0x5000u + i), NULL, 0);
    patch16(&b, ext_len_at, b.n - ext_len_at - 2);
    size_t body_len = b.n - 4;
    b.b[1] = (uint8_t)(body_len >> 16);
    b.b[2] = (uint8_t)(body_len >> 8);
    b.b[3] = (uint8_t)body_len;
    memcpy(out, b.b, b.n);
    return b.n;
}

static size_t make_hello(uint8_t *out, bool with_share)
{ return make_hello_with_extension_count(out, with_share, 0); }

static void test_identity_encoding(void)
{
    uint8_t identity[55] = {
        'K','1','8','I','D','1',0,0,
        [39] = 1, /* nonzero P-256 scalar */
        [43] = 11, /* body length */
        [44] = 0, 0,0,7, /* empty request context, seven-byte certificate list */
        [48] = 0,0,2, 0x30,0, 0,0 /* minimal DER SEQUENCE and no cert extensions */
    };
    assert(arm_tls13_identity_validate(identity, sizeof(identity)));
    assert(!arm_tls13_identity_validate(identity, sizeof(identity) - 1));
    identity[43]++;
    assert(!arm_tls13_identity_validate(identity, sizeof(identity)));
    identity[43]--;
    identity[51] = 0x31;
    assert(!arm_tls13_identity_validate(identity, sizeof(identity)));
    identity[51] = 0x30;
    memset(identity + 8, 0, 32);
    assert(!arm_tls13_identity_validate(identity, sizeof(identity)));
}

static void test_client_hello(void)
{
    uint8_t msg[2048];
    size_t n = make_hello(msg, true);
    struct arm_tls13_client_hello hello;
    memset(&hello, 0x5a, sizeof(hello));
    assert(arm_tls13_parse_client_hello(msg, n, &hello));
    assert(hello.offers_tls13 && hello.offers_aes_128_gcm_sha256);
    assert(hello.supports_x25519 && hello.offers_ecdsa_p256_sha256);
    assert(hello.has_x25519_share && hello.x25519_share[0] == 0xa0 &&
           hello.x25519_share[31] == 0xbf);
    assert(hello.legacy_session_id_len == 0 && hello.random[31] == 31);

    n = make_hello(msg, false);
    assert(arm_tls13_parse_client_hello(msg, n, &hello));
    assert(!hello.has_x25519_share); /* caller may choose HelloRetryRequest */
    for (size_t i = 0; i < n; ++i)
        assert(!arm_tls13_parse_client_hello(msg, i, &hello));

    msg[n] = 0;
    assert(!arm_tls13_parse_client_hello(msg, n + 1, &hello));
    msg[n - 1] ^= 1;
    assert(!arm_tls13_parse_client_hello(msg, n, &hello));
    msg[n - 1] ^= 1;

    /* Duplicate extensions are rejected even when the first copy was valid. */
    size_t ext_at = 4 + 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2;
    uint8_t copy[2048];
    memcpy(copy, msg, n);
    memcpy(copy + n, msg + ext_at, 7); /* repeat supported_versions */
    size_t duplicated = n + 7;
    copy[1] = (uint8_t)((duplicated - 4) >> 16);
    copy[2] = (uint8_t)((duplicated - 4) >> 8);
    copy[3] = (uint8_t)(duplicated - 4);
    size_t ext_len = ((size_t)copy[ext_at - 2] << 8) | copy[ext_at - 1];
    copy[ext_at - 2] = (uint8_t)((ext_len + 7) >> 8);
    copy[ext_at - 1] = (uint8_t)(ext_len + 7);
    assert(!arm_tls13_parse_client_hello(copy, duplicated, &hello));
    uint8_t alert = 0;
    assert(!arm_tls13_parse_client_hello_ex(copy, duplicated, &hello, &alert));
    assert(alert == 50);

    n = make_hello_with_extension_count(msg, true,
                                         ARM_TLS13_MAX_EXTENSIONS - 4u);
    assert(arm_tls13_parse_client_hello(msg, n, &hello));
    n = make_hello_with_extension_count(msg, true,
                                         ARM_TLS13_MAX_EXTENSIONS - 3u);
    assert(!arm_tls13_parse_client_hello(msg, n, &hello));

    n = make_hello(msg, true);
    size_t version_ext = 4 + 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2;
    msg[version_ext + 5] = 3; msg[version_ext + 6] = 3;
    assert(!arm_tls13_parse_client_hello_ex(msg, n, &hello, &alert));
    assert(alert == 70); /* TLS 1.3 was not offered. */
}

static void test_label_and_record(void)
{
    uint8_t secret[32], key[16], iv[12], nonce0[12], nonce1[12];
    for (unsigned i = 0; i < sizeof(secret); ++i) secret[i] = (uint8_t)i;
    assert(arm_tls13_traffic_keys(key, iv, secret));
    static const uint8_t expected_key[16] = {
        0x9c,0x97,0x83,0xcf,0x77,0xea,0x32,0xd4,
        0x4f,0x36,0x9d,0xa4,0x1f,0x19,0xf3,0xcc};
    static const uint8_t expected_iv[12] = {
        0x2f,0x41,0xc8,0x46,0xa4,0x31,0xa1,0x63,0x81,0x4b,0xcd,0x71};
    assert(memcmp(key, expected_key, sizeof(key)) == 0);
    assert(memcmp(iv, expected_iv, sizeof(iv)) == 0);
    uint8_t finished_key[32], transcript_hash[32], verify_data[32];
    memset(finished_key, 0x42, sizeof(finished_key));
    memset(transcript_hash, 0x24, sizeof(transcript_hash));
    assert(arm_tls13_finished_verify_data(verify_data, finished_key, transcript_hash));
    assert(arm_tls13_verify_finished(verify_data, finished_key, transcript_hash));
    verify_data[0] ^= 1;
    assert(!arm_tls13_verify_finished(verify_data, finished_key, transcript_hash));
    verify_data[0] ^= 1;
    arm_tls13_record_nonce(nonce0, iv, 0);
    arm_tls13_record_nonce(nonce1, iv, 1);
    assert(memcmp(nonce0, nonce1, sizeof(iv)) != 0);
    assert(memcmp(nonce0, iv, sizeof(iv)) == 0);

    static const uint8_t message[] = "bounded tls record";
    uint8_t record[128], opened[128], type = 0;
    size_t record_len = 0, opened_len = 0;
    assert(arm_tls13_record_seal(record, sizeof(record), &record_len,
                                 key, iv, 7, 23, message, sizeof(message) - 1));
    assert(record_len == 5 + sizeof(message) - 1 + 1 + 16);
    assert(record[0] == 23 && record[1] == 3 && record[2] == 3);
    assert(arm_tls13_record_open(opened, sizeof(opened), &opened_len, &type,
                                 key, iv, 7, record, record_len));
    assert(type == 23 && opened_len == sizeof(message) - 1);
    assert(memcmp(opened, message, opened_len) == 0);

    /* TLS padding follows the inner type and is stripped only after auth. */
    uint8_t inner[] = {'p', 22, 0, 0};
    uint8_t padded[5 + sizeof(inner) + 16] = {23, 3, 3, 0, 20};
    arm_tls13_record_nonce(nonce0, iv, 9);
    assert(arm_aes128_gcm_seal(padded + 5, padded + 5 + sizeof(inner), key,
                               nonce0, padded, 5, inner, sizeof(inner)));
    assert(arm_tls13_record_open(opened, sizeof(opened), &opened_len, &type,
                                 key, iv, 9, padded, sizeof(padded)));
    assert(type == 22 && opened_len == 1 && opened[0] == 'p');
    for (size_t i = 1; i < sizeof(inner); ++i) assert(opened[i] == 0);

    uint8_t empty_app[5 + 1 + 16] = {23, 3, 3, 0, 17};
    empty_app[5] = 23;
    arm_tls13_record_nonce(nonce0, iv, 10);
    assert(arm_aes128_gcm_seal(empty_app + 5, empty_app + 6, key, nonce0,
                               empty_app, 5, empty_app + 5, 1));
    assert(arm_tls13_record_open(opened, sizeof(opened), &opened_len, &type,
                                 key, iv, 10, empty_app, sizeof(empty_app)));
    assert(type == 23 && opened_len == 0);

    memset(opened, 0xa5, sizeof(opened));
    assert(!arm_tls13_record_open(opened, sizeof(opened), &opened_len, &type,
                                  key, iv, 8, record, record_len));
    assert(opened_len == 0 && type == 0);
    record[record_len - 1] ^= 1;
    assert(!arm_tls13_record_open(opened, sizeof(opened), &opened_len, &type,
                                  key, iv, 7, record, record_len));
    for (size_t i = 0; i < sizeof(message) - 1 + 1; ++i) assert(opened[i] == 0);
    record[record_len - 1] ^= 1;
    assert(!arm_tls13_record_open(opened, sizeof(opened), &opened_len, &type,
                                  key, iv, 7, record, record_len - 1));
    assert(!arm_tls13_record_seal(record, 8, &record_len,
                                  key, iv, 0, 23, message, sizeof(message) - 1));
}

static uint16_t get16(const uint8_t *p)
{ return (uint16_t)(((uint16_t)p[0] << 8) | p[1]); }

static void test_complete_server_handshake(void)
{
    uint8_t identity[55] = {
        'K','1','8','I','D','1',0,0, [39] = 1, [43] = 11,
        [44] = 0, 0,0,7, [48] = 0,0,2, 0x30,0, 0,0
    };
    uint8_t seed[32], client_scalar[32], client_share[32], message[2048];
    memset(seed, 0x5c, sizeof(seed)); memset(client_scalar, 0x33, sizeof(client_scalar));
    arm_x25519_public(client_share, client_scalar);
    size_t message_len = make_hello(message, true);
    memcpy(message + message_len - 32, client_share, 32);

    uint8_t expected_server_scalar[32], expected_server_random[32];
    assert(arm_drbg_seed(seed));
    assert(arm_drbg_generate(expected_server_scalar, sizeof(expected_server_scalar)));
    assert(arm_drbg_generate(expected_server_random, sizeof(expected_server_random)));
    assert(arm_drbg_seed(seed));

    static struct arm_tls13_session session;
    uint8_t flight[ARM_TLS13_MAX_CIPHERTEXT + 512];
    size_t flight_len = 0;
    memset(&session, 0, sizeof(session));
    assert(arm_tls13_server_handshake(&session, identity, sizeof(identity),
                                      message, message_len, flight, sizeof(flight),
                                      &flight_len));
    assert(session.state == ARM_TLS13_SESSION_WAIT_CLIENT_FINISHED);
    assert(flight_len > 100 && flight_len < sizeof(flight));

    size_t sh_record_len = (size_t)get16(flight + 3) + 5;
    assert(flight[0] == 22 && sh_record_len + 6 < flight_len);
    const uint8_t *server_hello = flight + 5;
    size_t sh_msg_len = sh_record_len - 5;
    assert(server_hello[0] == 2);
    assert(!memcmp(server_hello + 4 + 2, expected_server_random, 32));
    const uint8_t *body = server_hello + 4;
    size_t pos = 2 + 32;
    size_t sid_len = body[pos++]; pos += sid_len;
    pos += 2 + 1;
    size_t ext_len = get16(body + pos); pos += 2;
    assert(ext_len == sh_msg_len - (pos + 4));
    const uint8_t *server_pub = NULL;
    size_t ext_end = pos + ext_len;
    while (pos < ext_end) {
        uint16_t type = get16(body + pos), n = get16(body + pos + 2);
        const uint8_t *ext = body + pos + 4;
        if (type == 51) {
            assert(n == 36 && get16(ext) == 29 && get16(ext + 2) == 32);
            server_pub = ext + 4;
        }
        pos += 4 + n;
    }
    assert(server_pub);

    uint8_t shared[32], zero[32] = {0}, empty_hash[32], early[32], derived[32];
    uint8_t handshake_secret[32], client_hs[32], server_hs[32];
    uint8_t c_hs_key[16], c_hs_iv[12], s_hs_key[16], s_hs_iv[12];
    assert(arm_x25519(shared, client_scalar, server_pub));
    arm_sha256_ctx transcript;
    assert(arm_sha256_init(&transcript));
    assert(arm_sha256_update(&transcript, message, message_len));
    assert(arm_sha256_update(&transcript, server_hello, sh_msg_len));
    assert(arm_sha256(empty_hash, NULL, 0));
    assert(arm_hkdf_sha256_extract(early, zero, 32, zero, 32));
    assert(arm_tls13_derive_secret(derived, early, "derived", 7, empty_hash));
    assert(arm_hkdf_sha256_extract(handshake_secret, derived, 32, shared, 32));
    uint8_t transcript_hash[32];
    arm_sha256_ctx transcript_copy = transcript;
    assert(arm_sha256_final(&transcript_copy, transcript_hash));
    assert(arm_tls13_derive_secret(client_hs, handshake_secret, "c hs traffic", 12,
                                   transcript_hash));
    assert(arm_tls13_derive_secret(server_hs, handshake_secret, "s hs traffic", 12,
                                   transcript_hash));
    assert(arm_tls13_traffic_keys(c_hs_key, c_hs_iv, client_hs));
    assert(arm_tls13_traffic_keys(s_hs_key, s_hs_iv, server_hs));

    size_t ccs_at = sh_record_len;
    assert(flight[ccs_at] == 20 && flight[ccs_at + 5] == 1);
    size_t server_record_at = ccs_at + 6;
    size_t server_record_len = (size_t)get16(flight + server_record_at + 3) + 5;
    assert(server_record_at + server_record_len == flight_len);
    uint8_t server_plain[ARM_TLS13_MAX_RECORD_CONTENT], server_type = 0;
    size_t server_plain_len = 0;
    assert(arm_tls13_record_open(server_plain, sizeof(server_plain), &server_plain_len,
                                 &server_type, s_hs_key, s_hs_iv, 0,
                                 flight + server_record_at, server_record_len));
    assert(server_type == 22 && server_plain_len > 42);
    assert(arm_sha256_update(&transcript, server_plain, server_plain_len));
    arm_sha256_ctx through_server_finished = transcript;
    assert(arm_sha256_final(&through_server_finished, transcript_hash));
    uint8_t c_finished_key[32], client_finished[36], client_finished_record[64];
    assert(arm_tls13_expand_label(c_finished_key, 32, client_hs,
                                  "finished", 8, NULL, 0));
    assert(arm_tls13_finished_verify_data(client_finished + 4, c_finished_key,
                                          transcript_hash));
    uint8_t zero_hash[32], app_derived[32], master[32], client_app[32], server_app[32];
    assert(arm_sha256(zero_hash, NULL, 0));
    assert(arm_tls13_derive_secret(app_derived, handshake_secret, "derived", 7,
                                   zero_hash));
    assert(arm_hkdf_sha256_extract(master, app_derived, 32, zero, 32));
    assert(arm_tls13_derive_secret(client_app, master, "c ap traffic", 12,
                                   transcript_hash));
    assert(arm_tls13_derive_secret(server_app, master, "s ap traffic", 12,
                                   transcript_hash));
    uint8_t c_app_key[16], c_app_iv[12], s_app_key[16], s_app_iv[12];
    assert(arm_tls13_traffic_keys(c_app_key, c_app_iv, client_app));
    assert(arm_tls13_traffic_keys(s_app_key, s_app_iv, server_app));
    client_finished[0] = 20; client_finished[1] = 0;
    client_finished[2] = 0; client_finished[3] = 32;
    size_t client_finished_record_len = 0;
    assert(arm_tls13_record_seal(client_finished_record, sizeof(client_finished_record),
                                 &client_finished_record_len, c_hs_key, c_hs_iv,
                                 0, 22, client_finished, sizeof(client_finished)));
    assert(arm_tls13_server_finish(&session, client_finished_record,
                                   client_finished_record_len));
    assert(session.state == ARM_TLS13_SESSION_ESTABLISHED);

    assert(arm_sha256_update(&transcript, client_finished, sizeof(client_finished)));
    arm_sha256_ctx through_client_finished = transcript;
    assert(arm_sha256_final(&through_client_finished, transcript_hash));
    static const uint8_t request[] = "GET / HTTP/1.0\r\n\r\n";
    uint8_t app_record[128], app_content[128], response_record[128];
    size_t app_record_len = 0, app_content_len = 0, response_record_len = 0;
    assert(arm_tls13_record_seal(app_record, sizeof(app_record), &app_record_len,
                                 c_app_key, c_app_iv, 0, 23, request,
                                 sizeof(request) - 1));
    assert(arm_tls13_server_open_application(&session, app_content,
                                             sizeof(app_content), &app_content_len,
                                             app_record, app_record_len));
    assert(app_content_len == sizeof(request) - 1 &&
           !memcmp(app_content, request, app_content_len));
    static const uint8_t response[] = "HTTP/1.1 200 OK\r\n\r\nhi";
    assert(arm_tls13_server_seal_application(&session, response_record,
                                             sizeof(response_record),
                                             &response_record_len, response,
                                             sizeof(response) - 1));
    uint8_t response_open[128], response_type = 0;
    size_t response_len = 0;
    assert(arm_tls13_record_open(response_open, sizeof(response_open), &response_len,
                                 &response_type, s_app_key, s_app_iv, 0,
                                 response_record, response_record_len));
    assert(response_type == 23 && response_len == sizeof(response) - 1 &&
           !memcmp(response_open, response, response_len));

    uint8_t close_record[64]; size_t close_record_len = 0;
    assert(arm_tls13_server_seal_close_notify(&session, close_record,
                                              sizeof(close_record), &close_record_len));
    assert(session.state == ARM_TLS13_SESSION_CLOSED);

    (void)expected_server_scalar;
    memset(&session, 0, sizeof(session));
}

static size_t wrap_tls_record(uint8_t *out, uint8_t type, uint8_t minor,
                              const uint8_t *payload, size_t payload_len)
{
    assert(payload_len <= 0xffffu);
    out[0] = type; out[1] = 3; out[2] = minor;
    out[3] = (uint8_t)(payload_len >> 8); out[4] = (uint8_t)payload_len;
    memcpy(out + 5, payload, payload_len);
    return payload_len + 5;
}

static void test_stream_fragmentation(void)
{
    uint8_t identity[55] = {
        'K','1','8','I','D','1',0,0, [39] = 1, [43] = 11,
        [44] = 0, 0,0,7, [48] = 0,0,2, 0x30,0, 0,0
    };
    uint8_t seed[32], client_scalar[32], client_share[32], hello[2048];
    memset(seed, 0x66, sizeof(seed)); memset(client_scalar, 0x44, sizeof(client_scalar));
    assert(arm_drbg_seed(seed));
    arm_x25519_public(client_share, client_scalar);
    size_t hello_len = make_hello(hello, true);
    memcpy(hello + hello_len - 32, client_share, 32);
    uint8_t wire[512]; size_t wire_len = 0;
    wire_len += wrap_tls_record(wire + wire_len, 22, 1, hello, 2);
    wire_len += wrap_tls_record(wire + wire_len, 22, 3, hello + 2, 35);
    wire_len += wrap_tls_record(wire + wire_len, 22, 3, hello + 37, hello_len - 37);

    static struct arm_tls13_stream stream;
    arm_tls13_stream_init(&stream);
    uint8_t flight[ARM_TLS13_MAX_CIPHERTEXT + 512];
    uint8_t app[1024];
    size_t flight_len = 0, app_len = 0;
    enum arm_tls13_stream_event event = ARM_TLS13_EVENT_NEED_MORE;
    for (size_t at = 0; at < wire_len;) {
        size_t take = wire_len - at;
        if (take > 13) take = 13;
        event = arm_tls13_stream_feed(&stream, identity, sizeof(identity),
                                      wire + at, take, flight, sizeof(flight),
                                      &flight_len, app, sizeof(app), &app_len);
        at += take;
        if (at < wire_len) assert(event == ARM_TLS13_EVENT_NEED_MORE);
    }
    assert(event == ARM_TLS13_EVENT_SERVER_FLIGHT && flight_len > 100);
    assert(stream.state == ARM_TLS13_STREAM_CLIENT_FINISHED);

    static const uint8_t ccs[] = {1};
    uint8_t ccs_record[6];
    wrap_tls_record(ccs_record, 20, 3, ccs, sizeof(ccs));
    event = arm_tls13_stream_feed(&stream, identity, sizeof(identity), ccs_record,
                                  sizeof(ccs_record), flight, sizeof(flight),
                                  &flight_len, app, sizeof(app), &app_len);
    assert(event == ARM_TLS13_EVENT_NEED_MORE);

    uint8_t unexpected[6] = {22,3,3,0,1,1};
    event = arm_tls13_stream_feed(&stream, identity, sizeof(identity), unexpected,
                                  sizeof(unexpected), flight, sizeof(flight),
                                  &flight_len, app, sizeof(app), &app_len);
    assert(event == ARM_TLS13_EVENT_FATAL_ALERT && stream.state == ARM_TLS13_STREAM_CLOSED);
    assert(flight_len > 0 && flight[0] == 23); /* encrypted fatal alert after ServerHello */
    arm_tls13_stream_reset(&stream);
    assert(stream.state == ARM_TLS13_STREAM_CLIENT_HELLO && stream.pending_len == 0);

    uint8_t bad_hello[] = {2,0,0,0}, bad_record[16];
    size_t bad_len = wrap_tls_record(bad_record, 22, 3, bad_hello,
                                     sizeof(bad_hello));
    event = arm_tls13_stream_feed(&stream, identity, sizeof(identity), bad_record,
                                  bad_len, flight, sizeof(flight), &flight_len,
                                  app, sizeof(app), &app_len);
    assert(event == ARM_TLS13_EVENT_FATAL_ALERT && flight_len == 7 &&
           flight[0] == 21 && flight[5] == 2 && flight[6] == 50);
    arm_tls13_stream_reset(&stream);
}

static void test_fatal_alert_records(void)
{
    uint8_t record[64], plaintext[16], type = 0;
    size_t record_len = 0, plaintext_len = 0;
    assert(arm_tls13_plain_fatal_alert(50, record, sizeof(record), &record_len));
    assert(record_len == 7 && record[0] == 21 && record[1] == 3 &&
           record[2] == 3 && record[3] == 0 && record[4] == 2 &&
           record[5] == 2 && record[6] == 50);

    static struct arm_tls13_session session;
    memset(&session, 0, sizeof(session));
    session.state = ARM_TLS13_SESSION_ESTABLISHED;
    uint8_t key[16] = {0}, iv[12] = {0};
    memcpy(session.server_app_key, key, sizeof(key));
    memcpy(session.server_app_iv, iv, sizeof(iv));
    assert(arm_tls13_server_fatal_alert(&session, 10, record, sizeof(record),
                                        &record_len));
    assert(session.state == ARM_TLS13_SESSION_CLOSED);
    assert(arm_tls13_record_open(plaintext, sizeof(plaintext), &plaintext_len,
                                 &type, key, iv, 0, record, record_len));
    assert(type == 21 && plaintext_len == 2 && plaintext[0] == 2 &&
           plaintext[1] == 10);
}

static void test_hello_retry_request(void)
{
    static const uint8_t hrr_random[32] = {
        0xcf,0x21,0xad,0x74,0xe5,0x9a,0x61,0x11,
        0xbe,0x1d,0x8c,0x02,0x1e,0x65,0xb8,0x91,
        0xc2,0xa2,0x11,0x16,0x7a,0xbb,0x8c,0x5e,
        0x07,0x9e,0x09,0xe2,0xc8,0xa8,0x33,0x9c
    };
    uint8_t identity[55] = {
        'K','1','8','I','D','1',0,0, [39] = 1, [43] = 11,
        [44] = 0, 0,0,7, [48] = 0,0,2, 0x30,0, 0,0
    };
    uint8_t seed[32], scalar[32], share[32], ch1[2048], ch2[2048];
    memset(seed, 0x6b, sizeof(seed)); memset(scalar, 0x27, sizeof(scalar));
    assert(arm_drbg_seed(seed));
    arm_x25519_public(share, scalar);
    size_t ch1_len = make_hello(ch1, false);
    size_t ch2_len = make_hello(ch2, true);
    memcpy(ch2 + ch2_len - 32, share, sizeof(share));
    static struct arm_tls13_session session;
    memset(&session, 0, sizeof(session));
    uint8_t flight[ARM_TLS13_MAX_CIPHERTEXT + 512];
    size_t flight_len = 0;
    assert(arm_tls13_server_handshake(&session, identity, sizeof(identity),
                                      ch1, ch1_len, flight, sizeof(flight),
                                      &flight_len));
    assert(session.state == ARM_TLS13_SESSION_WAIT_SECOND_CLIENT_HELLO);
    assert(flight[0] == 22 && flight[5] == 2 &&
           !memcmp(flight + 11, hrr_random, sizeof(hrr_random)));
    assert(get16(flight + 5 + 4 + 2 + 32 + 1 + 2 + 1) == 12);

    size_t rejected_len = 0;
    assert(!arm_tls13_server_handshake(&session, identity, sizeof(identity),
                                       ch1, ch1_len, flight, sizeof(flight),
                                       &rejected_len));
    assert(session.alert_description == 40);
    memset(&session, 0, sizeof(session));
    assert(arm_drbg_seed(seed));
    assert(arm_tls13_server_handshake(&session, identity, sizeof(identity),
                                      ch1, ch1_len, flight, sizeof(flight),
                                      &flight_len));
    assert(arm_tls13_server_handshake(&session, identity, sizeof(identity),
                                      ch2, ch2_len, flight, sizeof(flight),
                                      &flight_len));
    assert(session.state == ARM_TLS13_SESSION_WAIT_CLIENT_FINISHED);
    assert(flight[0] == 22 && flight[5] == 2);
    memset(&session, 0, sizeof(session));
}

static void test_stream_hello_retry_request(void)
{
    uint8_t identity[55] = {
        'K','1','8','I','D','1',0,0, [39] = 1, [43] = 11,
        [44] = 0, 0,0,7, [48] = 0,0,2, 0x30,0, 0,0
    };
    uint8_t seed[32], scalar[32], share[32], ch1[2048], ch2[2048];
    memset(seed, 0x72, sizeof(seed)); memset(scalar, 0x18, sizeof(scalar));
    assert(arm_drbg_seed(seed)); arm_x25519_public(share, scalar);
    size_t n1 = make_hello(ch1, false), n2 = make_hello(ch2, true);
    memcpy(ch2 + n2 - sizeof(share), share, sizeof(share));
    uint8_t records[512]; size_t n = 0;
    n += wrap_tls_record(records + n, 22, 3, ch1, n1);
    static struct arm_tls13_stream stream;
    arm_tls13_stream_init(&stream);
    uint8_t flight[ARM_TLS13_MAX_CIPHERTEXT + 512], app[1024];
    size_t flight_len = 0, app_len = 0;
    enum arm_tls13_stream_event event = ARM_TLS13_EVENT_NEED_MORE;
    for (size_t offset = 0; offset < n; offset += 61) {
        size_t take = n - offset > 61 ? 61 : n - offset;
        event = arm_tls13_stream_feed(&stream, identity, sizeof(identity),
                                      records + offset, take, flight, sizeof(flight),
                                      &flight_len, app, sizeof(app), &app_len);
    }
    assert(event == ARM_TLS13_EVENT_SERVER_FLIGHT &&
           stream.state == ARM_TLS13_STREAM_CLIENT_HELLO);
    assert(flight[5] == 2 && stream.session.state ==
           ARM_TLS13_SESSION_WAIT_SECOND_CLIENT_HELLO);

    n = wrap_tls_record(records, 22, 3, ch2, n2);
    for (size_t offset = 0; offset < n; offset += 61) {
        size_t take = n - offset > 61 ? 61 : n - offset;
        event = arm_tls13_stream_feed(&stream, identity, sizeof(identity),
                                      records + offset, take, flight, sizeof(flight),
                                      &flight_len, app, sizeof(app), &app_len);
    }
    assert(event == ARM_TLS13_EVENT_SERVER_FLIGHT &&
           stream.state == ARM_TLS13_STREAM_CLIENT_FINISHED);
    arm_tls13_stream_reset(&stream);
}

static void test_close_notify_and_record_limits(void)
{
    static struct arm_tls13_session session;
    memset(&session, 0, sizeof(session));
    session.state = ARM_TLS13_SESSION_ESTABLISHED;
    uint8_t key[16] = {0};
    uint8_t alert[2] = {1, 0}, record[64], content[64];
    uint8_t iv[12] = {0};
    size_t record_len = 0, content_len = 0;
    assert(arm_tls13_record_seal(record, sizeof(record), &record_len,
                                 session.client_app_key, iv, 0, 21,
                                 alert, sizeof(alert)));
    assert(arm_tls13_server_open_application(&session, content, sizeof(content),
                                             &content_len, record, record_len));
    assert(session.state == ARM_TLS13_SESSION_PEER_CLOSED && content_len == 0);
    for (size_t i = 0; i < sizeof(session.client_app_key); ++i)
        assert(session.client_app_key[i] == 0);
    uint8_t close_record[64], close_plain[16], close_type = 0;
    size_t close_record_len = 0, close_plain_len = 0;
    assert(arm_tls13_server_seal_close_notify(&session, close_record,
                                              sizeof(close_record), &close_record_len));
    assert(session.state == ARM_TLS13_SESSION_CLOSED);
    assert(arm_tls13_record_open(close_plain, sizeof(close_plain), &close_plain_len,
                                 &close_type, key, iv, 0, close_record,
                                 close_record_len));
    assert(close_type == 21 && close_plain_len == 2 && close_plain[0] == 1 &&
           close_plain[1] == 0);

    memset(&session, 0, sizeof(session));
    session.state = ARM_TLS13_SESSION_ESTABLISHED;
    session.client_app_sequence = UINT64_C(1) << 24;
    assert(!arm_tls13_server_open_application(&session, content, sizeof(content),
                                              &content_len, record, record_len));
    assert(session.state == ARM_TLS13_SESSION_CLOSED);

    memset(&session, 0, sizeof(session));
    session.state = ARM_TLS13_SESSION_ESTABLISHED;
    session.server_app_sequence = UINT64_C(1) << 24;
    assert(!arm_tls13_server_seal_application(&session, record, sizeof(record),
                                              &record_len, alert, sizeof(alert)));
    assert(session.state == ARM_TLS13_SESSION_CLOSED);
}

int main(void)
{
    test_identity_encoding();
    test_client_hello();
    test_label_and_record();
    test_complete_server_handshake();
    test_stream_fragmentation();
    test_hello_retry_request();
    test_stream_hello_retry_request();
    test_close_notify_and_record_limits();
    test_fatal_alert_records();
    puts("TLS parser, key schedule, and record checks passed");
    return 0;
}
