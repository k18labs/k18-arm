#include "tls.h"

#include <string.h>

static struct arm_tls13_stream stream;
static uint8_t identity[44u + ARM_TLS13_IDENTITY_MAX_CERT_BODY];
static size_t identity_len;
static uint64_t entropy = UINT64_C(0x243f6a8885a308d3);

bool arm_drbg_test_rndr_supported(void) { return true; }
bool arm_drbg_test_rndr_read(uint64_t *value)
{
    if (!value) return false;
    *value = entropy;
    entropy += UINT64_C(0x9e3779b97f4a7c15);
    return true;
}

int k18_tls_init(const uint8_t *id, size_t id_len, const uint8_t seed[32])
{
    if (!id || id_len > sizeof(identity) || !seed ||
        !arm_tls13_identity_validate(id, id_len)) return 0;
    memset(identity, 0, sizeof(identity));
    memcpy(identity, id, id_len);
    identity_len = id_len;
    arm_tls13_stream_init(&stream);
    return arm_drbg_seed(seed) ? 1 : 0;
}

int k18_tls_feed(const uint8_t *input, size_t input_len,
                 uint8_t *flight, size_t flight_capacity, size_t *flight_len,
                 uint8_t *application, size_t application_capacity,
                 size_t *application_len)
{
    return (int)arm_tls13_stream_feed(&stream, identity, identity_len,
                                      input, input_len, flight, flight_capacity,
                                      flight_len, application, application_capacity,
                                      application_len);
}

int k18_tls_seal(const uint8_t *content, size_t content_len,
                 uint8_t *record, size_t record_capacity, size_t *record_len)
{
    return arm_tls13_server_seal_application(&stream.session, record,
                                             record_capacity, record_len,
                                             content, content_len) ? 1 : 0;
}

void k18_tls_reset(void)
{
    arm_tls13_stream_reset(&stream);
    memset(identity, 0, sizeof(identity));
    identity_len = 0;
}
