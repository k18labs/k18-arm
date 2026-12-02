#ifndef K18_ARM_TLS_H
#define K18_ARM_TLS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "crypto.h"

#define ARM_TLS13_HASH_SIZE 32u
#define ARM_TLS13_KEY_SIZE 16u
#define ARM_TLS13_IV_SIZE 12u
#define ARM_TLS13_MAX_PLAINTEXT 16384u
#define ARM_TLS13_MAX_CIPHERTEXT 16640u
#define ARM_TLS13_MAX_RECORD_CONTENT (ARM_TLS13_MAX_PLAINTEXT + 1u)
#define ARM_TLS13_IDENTITY_MAX_CERT_BODY 8192u
#define ARM_TLS13_MAX_EXTENSIONS 128u
#define ARM_TLS13_STREAM_INPUT_MAX 1024u

enum arm_tls13_session_state {
    ARM_TLS13_SESSION_EMPTY = 0,
    ARM_TLS13_SESSION_WAIT_CLIENT_FINISHED = 1,
    ARM_TLS13_SESSION_ESTABLISHED = 2,
    ARM_TLS13_SESSION_CLOSED = 3,
    ARM_TLS13_SESSION_WAIT_SECOND_CLIENT_HELLO = 4,
    ARM_TLS13_SESSION_PEER_CLOSED = 5
};

struct arm_tls13_session {
    uint8_t state;
    uint8_t alert_description;
    uint8_t legacy_session_id_len;
    uint8_t client_random[32];
    uint8_t legacy_session_id[32];
    uint16_t cipher_suites_len;
    uint8_t cipher_suites_hash[32];
    uint8_t client_hs_finished_key[32];
    uint8_t client_hs_key[16], client_hs_iv[12];
    uint8_t server_hs_key[16], server_hs_iv[12];
    uint64_t server_hs_sequence;
    uint8_t scratch[ARM_TLS13_MAX_RECORD_CONTENT];
    uint8_t server_app_key[16], server_app_iv[12];
    uint8_t client_app_key[16], client_app_iv[12];
    uint64_t client_hs_sequence, client_app_sequence, server_app_sequence;
    arm_sha256_ctx transcript;
};

enum arm_tls13_stream_state {
    ARM_TLS13_STREAM_CLIENT_HELLO = 0,
    ARM_TLS13_STREAM_SERVER_FLIGHT = 1,
    ARM_TLS13_STREAM_CLIENT_FINISHED = 2,
    ARM_TLS13_STREAM_OPEN = 3,
    ARM_TLS13_STREAM_CLOSED = 4,
    ARM_TLS13_STREAM_ERROR = 5
};

enum arm_tls13_stream_event {
    ARM_TLS13_EVENT_NEED_MORE = 0,
    ARM_TLS13_EVENT_SERVER_FLIGHT = 1,
    ARM_TLS13_EVENT_ESTABLISHED = 2,
    ARM_TLS13_EVENT_APPLICATION = 3,
    ARM_TLS13_EVENT_PEER_CLOSED = 4,
    ARM_TLS13_EVENT_ERROR = -1,
    ARM_TLS13_EVENT_FATAL_ALERT = 5
};

/* One context per TCP slot. Memory use is static and bounded at about 50 KiB. */
struct arm_tls13_stream {
    struct arm_tls13_session session;
    uint8_t state;
    uint8_t record[5u + ARM_TLS13_MAX_CIPHERTEXT];
    size_t record_have, record_target;
    uint8_t hello[16384];
    size_t hello_have, hello_target;
    uint8_t pending[2u * ARM_TLS13_STREAM_INPUT_MAX];
    size_t pending_len;
};

struct arm_tls13_client_hello {
    uint8_t random[32];
    uint8_t legacy_session_id[32];
    uint8_t legacy_session_id_len;
    bool offers_aes_128_gcm_sha256;
    bool offers_tls13;
    bool supports_x25519;
    bool offers_ecdsa_p256_sha256;
    bool has_x25519_share;
    uint16_t cipher_suites_len;
    uint8_t cipher_suites_hash[32];
    uint8_t x25519_share[32];
};

/* Parses one complete TLS ClientHello handshake message, including type/length. */
bool arm_tls13_parse_client_hello(const uint8_t *message, size_t message_len,
                                  struct arm_tls13_client_hello *out);
bool arm_tls13_parse_client_hello_ex(const uint8_t *message, size_t message_len,
                                     struct arm_tls13_client_hello *out,
                                     uint8_t *alert_description);

/* RFC 8446 HKDF-Expand-Label and Derive-Secret for SHA-256. */
bool arm_tls13_expand_label(uint8_t *out, size_t out_len,
                            const uint8_t secret[32], const char *label,
                            size_t label_len, const uint8_t *context,
                            size_t context_len);
bool arm_tls13_derive_secret(uint8_t out[32], const uint8_t secret[32],
                             const char *label, size_t label_len,
                             const uint8_t transcript_hash[32]);
bool arm_tls13_finished_verify_data(uint8_t out[32],
                                    const uint8_t finished_key[32],
                                    const uint8_t transcript_hash[32]);
bool arm_tls13_verify_finished(const uint8_t received[32],
                               const uint8_t finished_key[32],
                               const uint8_t transcript_hash[32]);
bool arm_tls13_traffic_keys(uint8_t key[16], uint8_t iv[12],
                            const uint8_t traffic_secret[32]);
void arm_tls13_record_nonce(uint8_t nonce[12], const uint8_t iv[12],
                            uint64_t sequence);

/* TLS 1.3 encrypted record helpers. Padding is emitted/accepted as zero bytes. */
bool arm_tls13_record_seal(uint8_t *record, size_t record_capacity,
                           size_t *record_len, const uint8_t key[16],
                           const uint8_t iv[12], uint64_t sequence,
                           uint8_t inner_content_type, const uint8_t *content,
                           size_t content_len);
bool arm_tls13_record_open(uint8_t *content, size_t content_capacity,
                           size_t *content_len, uint8_t *inner_content_type,
                           const uint8_t key[16], const uint8_t iv[12],
                           uint64_t sequence, const uint8_t *record,
                           size_t record_len);

/*
 * IDENTITY.BIN: "K18ID1\0\0", private P-256 scalar (32-byte big-endian),
 * certificate-body length (u32 big-endian), then the TLS Certificate body.
 * The body is validated and its certificate-list encoding is bounded here.
 */
bool arm_tls13_identity_validate(const uint8_t *identity, size_t identity_len);

/* Builds ServerHello, compatibility CCS, and encrypted server handshake flight. */
bool arm_tls13_server_handshake(struct arm_tls13_session *session,
                                const uint8_t *identity, size_t identity_len,
                                const uint8_t *client_hello, size_t hello_len,
                                uint8_t *flight, size_t flight_capacity,
                                size_t *flight_len);
/* Verify the client's encrypted Finished after the server flight was accepted. */
bool arm_tls13_server_finish(struct arm_tls13_session *session,
                             const uint8_t *record, size_t record_len);
bool arm_tls13_server_open_application(struct arm_tls13_session *session,
                                       uint8_t *content, size_t content_capacity,
                                       size_t *content_len, const uint8_t *record,
                                       size_t record_len);
bool arm_tls13_server_seal_application(struct arm_tls13_session *session,
                                       uint8_t *record, size_t record_capacity,
                                       size_t *record_len, const uint8_t *content,
                                       size_t content_len);
bool arm_tls13_server_seal_close_notify(struct arm_tls13_session *session,
                                        uint8_t *record, size_t record_capacity,
                                        size_t *record_len);
bool arm_tls13_server_fatal_alert(struct arm_tls13_session *session,
                                  uint8_t description, uint8_t *record,
                                  size_t record_capacity, size_t *record_len);
bool arm_tls13_plain_fatal_alert(uint8_t description, uint8_t *record,
                                 size_t record_capacity, size_t *record_len);
void arm_tls13_stream_init(struct arm_tls13_stream *stream);
void arm_tls13_stream_reset(struct arm_tls13_stream *stream);
enum arm_tls13_stream_event arm_tls13_stream_feed(
    struct arm_tls13_stream *stream, const uint8_t *identity, size_t identity_len,
    const uint8_t *input, size_t input_len,
    uint8_t *server_flight, size_t flight_capacity, size_t *flight_len,
    uint8_t *application, size_t application_capacity, size_t *application_len);

#endif
