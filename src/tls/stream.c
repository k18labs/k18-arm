#include "tls.h"

void *memcpy(void *dst, const void *src, size_t len);
void *memset(void *dst, int value, size_t len);

static void secure_zero(void *pointer, size_t length)
{
    volatile uint8_t *p = (volatile uint8_t *)pointer;
    while (length--) *p++ = 0;
}

static void fail_stream(struct arm_tls13_stream *stream)
{
    secure_zero(&stream->session, sizeof(stream->session));
    stream->session.state = ARM_TLS13_SESSION_CLOSED;
    secure_zero(stream->record, sizeof(stream->record));
    secure_zero(stream->hello, sizeof(stream->hello));
    secure_zero(stream->pending, sizeof(stream->pending));
    stream->record_have = stream->record_target = 0;
    stream->hello_have = stream->hello_target = 0;
    stream->pending_len = 0;
    stream->state = ARM_TLS13_STREAM_ERROR;
}

static enum arm_tls13_stream_event fail_stream_with_alert(
    struct arm_tls13_stream *stream, uint8_t description,
    uint8_t *flight, size_t flight_capacity, size_t *flight_len)
{
    if (stream->session.alert_description)
        description = stream->session.alert_description;
    bool sent = false;
    if (flight && flight_len) {
        if (stream->session.state == ARM_TLS13_SESSION_EMPTY ||
            stream->session.state == ARM_TLS13_SESSION_WAIT_SECOND_CLIENT_HELLO)
            sent = arm_tls13_plain_fatal_alert(description, flight,
                                               flight_capacity, flight_len);
        else
            sent = arm_tls13_server_fatal_alert(&stream->session, description,
                                                flight, flight_capacity,
                                                flight_len);
    }
    if (!sent) {
        fail_stream(stream);
        return ARM_TLS13_EVENT_ERROR;
    }
    secure_zero(stream->record, sizeof(stream->record));
    secure_zero(stream->hello, sizeof(stream->hello));
    secure_zero(stream->pending, sizeof(stream->pending));
    secure_zero(&stream->session, sizeof(stream->session));
    stream->session.state = ARM_TLS13_SESSION_CLOSED;
    stream->record_have = stream->record_target = 0;
    stream->hello_have = stream->hello_target = 0;
    stream->pending_len = 0;
    stream->state = ARM_TLS13_STREAM_CLOSED;
    return ARM_TLS13_EVENT_FATAL_ALERT;
}

void arm_tls13_stream_init(struct arm_tls13_stream *stream)
{
    if (!stream) return;
    memset(stream, 0, sizeof(*stream));
    stream->state = ARM_TLS13_STREAM_CLIENT_HELLO;
    stream->record_target = 5;
}

void arm_tls13_stream_reset(struct arm_tls13_stream *stream)
{
    if (!stream) return;
    secure_zero(stream, sizeof(*stream));
    stream->state = ARM_TLS13_STREAM_CLIENT_HELLO;
    stream->record_target = 5;
}

static bool configure_record(struct arm_tls13_stream *stream)
{
    const uint8_t *r = stream->record;
    size_t len = ((size_t)r[3] << 8) | r[4];
    if (stream->state == ARM_TLS13_STREAM_CLIENT_HELLO) {
        if (r[0] != 22 || (r[1] != 3 || (r[2] != 1 && r[2] != 3)) ||
            len == 0 || len > ARM_TLS13_MAX_PLAINTEXT) return false;
    } else if (r[0] == 20) {
        if (stream->state != ARM_TLS13_STREAM_CLIENT_FINISHED ||
            r[1] != 3 || r[2] != 3 || len != 1) return false;
    } else {
        if (r[0] != 23 || r[1] != 3 || r[2] != 3 || len < 17 ||
            len > ARM_TLS13_MAX_CIPHERTEXT) return false;
    }
    stream->record_target = 5u + len;
    return stream->record_target <= sizeof(stream->record);
}

static enum arm_tls13_stream_event process_record(
    struct arm_tls13_stream *stream, const uint8_t *identity, size_t identity_len,
    uint8_t *server_flight, size_t flight_capacity, size_t *flight_len,
    uint8_t *application, size_t application_capacity, size_t *application_len)
{
    const uint8_t *r = stream->record;
    size_t payload_len = stream->record_target - 5u;
    const uint8_t *payload = r + 5;
    if (stream->state == ARM_TLS13_STREAM_CLIENT_HELLO) {
        size_t at = 0;
        while (at < payload_len) {
            if (stream->hello_target && stream->hello_have >= stream->hello_target)
                return ARM_TLS13_EVENT_ERROR;
            size_t want;
            if (stream->hello_have < 4) {
                want = 4u - stream->hello_have;
            } else {
                if (!stream->hello_target) {
                    if (stream->hello[0] != 1) return ARM_TLS13_EVENT_ERROR;
                    size_t body_len = ((size_t)stream->hello[1] << 16) |
                                      ((size_t)stream->hello[2] << 8) |
                                      stream->hello[3];
                    if (body_len > sizeof(stream->hello) - 4u)
                        return ARM_TLS13_EVENT_ERROR;
                    stream->hello_target = 4u + body_len;
                    if (stream->hello_target == 4u) return ARM_TLS13_EVENT_ERROR;
                }
                want = stream->hello_target - stream->hello_have;
            }
            size_t take = payload_len - at;
            if (take > want) take = want;
            memcpy(stream->hello + stream->hello_have, payload + at, take);
            stream->hello_have += take;
            at += take;
            if (stream->hello_have == 4 && !stream->hello_target) {
                if (stream->hello[0] != 1) return ARM_TLS13_EVENT_ERROR;
                size_t body_len = ((size_t)stream->hello[1] << 16) |
                                  ((size_t)stream->hello[2] << 8) |
                                  stream->hello[3];
                if (body_len == 0 || body_len > sizeof(stream->hello) - 4u)
                    return ARM_TLS13_EVENT_ERROR;
                stream->hello_target = 4u + body_len;
            }
            if (stream->hello_target && stream->hello_have == stream->hello_target) {
                if (at != payload_len || !server_flight || !flight_len)
                    return ARM_TLS13_EVENT_ERROR;
                if (!arm_tls13_server_handshake(&stream->session, identity,
                                                identity_len, stream->hello,
                                                stream->hello_have, server_flight,
                                                flight_capacity, flight_len))
                    return ARM_TLS13_EVENT_ERROR;
                secure_zero(stream->hello, sizeof(stream->hello));
                stream->hello_have = stream->hello_target = 0;
                stream->state = stream->session.state ==
                                ARM_TLS13_SESSION_WAIT_SECOND_CLIENT_HELLO
                              ? ARM_TLS13_STREAM_CLIENT_HELLO
                              : ARM_TLS13_STREAM_CLIENT_FINISHED;
                return ARM_TLS13_EVENT_SERVER_FLIGHT;
            }
        }
        return ARM_TLS13_EVENT_NEED_MORE;
    }

    if (r[0] == 20) {
        if (payload[0] != 1 || stream->state == ARM_TLS13_STREAM_CLIENT_HELLO) {
            stream->session.alert_description = 10;
            return ARM_TLS13_EVENT_ERROR;
        }
        return ARM_TLS13_EVENT_NEED_MORE;
    }
    if (stream->state == ARM_TLS13_STREAM_CLIENT_FINISHED) {
        if (!arm_tls13_server_finish(&stream->session, r, stream->record_target))
            return ARM_TLS13_EVENT_ERROR;
        stream->state = ARM_TLS13_STREAM_OPEN;
        return ARM_TLS13_EVENT_ESTABLISHED;
    }
    if (stream->state == ARM_TLS13_STREAM_OPEN) {
        if (!application || !application_len ||
            !arm_tls13_server_open_application(&stream->session, application,
                                               application_capacity,
                                               application_len, r,
                                               stream->record_target))
            return ARM_TLS13_EVENT_ERROR;
        if (stream->session.state == ARM_TLS13_SESSION_CLOSED ||
            stream->session.state == ARM_TLS13_SESSION_PEER_CLOSED) {
            stream->state = ARM_TLS13_STREAM_CLOSED;
            return ARM_TLS13_EVENT_PEER_CLOSED;
        }
        return ARM_TLS13_EVENT_APPLICATION;
    }
    return ARM_TLS13_EVENT_ERROR;
}

enum arm_tls13_stream_event arm_tls13_stream_feed(
    struct arm_tls13_stream *stream, const uint8_t *identity, size_t identity_len,
    const uint8_t *input, size_t input_len,
    uint8_t *server_flight, size_t flight_capacity, size_t *flight_len,
    uint8_t *application, size_t application_capacity, size_t *application_len)
{
    if (flight_len) *flight_len = 0;
    if (application_len) *application_len = 0;
    if (!stream || (!input && input_len) || input_len > ARM_TLS13_STREAM_INPUT_MAX ||
        stream->state == ARM_TLS13_STREAM_ERROR) return ARM_TLS13_EVENT_ERROR;
    if (stream->state == ARM_TLS13_STREAM_CLOSED) return ARM_TLS13_EVENT_PEER_CLOSED;
    if (stream->pending_len + input_len > sizeof(stream->pending)) {
        fail_stream(stream);
        return ARM_TLS13_EVENT_ERROR;
    }
    if (input_len) {
        memcpy(stream->pending + stream->pending_len, input, input_len);
        stream->pending_len += input_len;
    }

    size_t consumed = 0;
    enum arm_tls13_stream_event event = ARM_TLS13_EVENT_NEED_MORE;
    while (consumed < stream->pending_len) {
        if (stream->record_have >= stream->record_target) {
            fail_stream(stream);
            return ARM_TLS13_EVENT_ERROR;
        }
        size_t need = stream->record_target - stream->record_have;
        size_t take = stream->pending_len - consumed;
        if (take > need) take = need;
        memcpy(stream->record + stream->record_have,
               stream->pending + consumed, take);
        stream->record_have += take;
        consumed += take;
        if (stream->record_have == 5 && stream->record_target == 5) {
            if (!configure_record(stream)) {
                return fail_stream_with_alert(stream, 50, server_flight,
                                              flight_capacity, flight_len);
            }
        }
        if (stream->record_have == stream->record_target &&
            stream->record_target > 5) {
            event = process_record(stream, identity, identity_len,
                                   server_flight, flight_capacity, flight_len,
                                   application, application_capacity,
                                   application_len);
            secure_zero(stream->record, stream->record_target);
            stream->record_have = 0;
            stream->record_target = 5;
            if (event == ARM_TLS13_EVENT_ERROR) {
                return fail_stream_with_alert(stream, 50, server_flight,
                                              flight_capacity, flight_len);
            }
            if (event != ARM_TLS13_EVENT_NEED_MORE) break;
        }
    }
    size_t remain = stream->pending_len - consumed;
    for (size_t i = 0; i < remain; ++i)
        stream->pending[i] = stream->pending[consumed + i];
    if (remain < stream->pending_len)
        secure_zero(stream->pending + remain, stream->pending_len - remain);
    stream->pending_len = remain;
    return event;
}
