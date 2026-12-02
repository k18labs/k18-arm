#ifndef K18_HTTP_H
#define K18_HTTP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define HTTP_SITE_HEADER_SIZE 60u
#define HTTP_SITE_MAX_SIZE (768u * 1024u * 1024u)
#define HTTP_REQUEST_MAX_SIZE 4096u
#define HTTP_SITE_NO_RESPONSE UINT16_MAX

struct http_site {
    const uint8_t *bytes;
    size_t size;
    uint32_t table_slots;
    uint32_t route_count;
    uint32_t response_count;
    uint32_t hash_offset;
    uint32_t response_offset;
    uint32_t path_offset;
    uint32_t blob_offset;
    uint16_t port80_response;
    uint16_t not_found_response;
    uint16_t method_not_allowed_response;
    uint16_t bad_request_response;
    uint16_t not_acceptable_response;
    bool valid;
};

struct http_response_view {
    const uint8_t *bytes;
    size_t length;
    size_t header_length;
    uint16_t status_code;
    uint8_t close_after_response;
    uint8_t head_only;
};

/* Validate an immutable packed site once at startup. No allocation is used. */
bool http_site_init(struct http_site *site, const void *bytes, size_t size);

/*
 * Select one prebuilt response. `is_tls == false` returns the configured port-80
 * response. TLS requests are strictly bounded; responses point directly into the
 * immutable site image so the caller can stream them without a body-sized copy.
 * An incomplete request returns false; malformed/unsupported complete requests
 * select prebuilt 400/405 responses and return true.
 */
bool http_respond(const struct http_site *site, const uint8_t *request,
                  size_t request_size, bool is_tls,
                  struct http_response_view *out);

#endif
