#include "http.h"

enum { HASH_ENTRY_SIZE = 8, RESPONSE_ENTRY_SIZE = 16, PATH_ENTRY_HEADER_SIZE = 14,
       RESPONSE_CLOSE = 1 };

static void http_zero(void *dst, size_t n)
{
    uint8_t *p = (uint8_t *)dst;
    while (n--) *p++ = 0;
}

static int http_compare(const void *a, const void *b, size_t n)
{
    const uint8_t *x = (const uint8_t *)a, *y = (const uint8_t *)b;
    while (n--) { if (*x != *y) return (int)*x - (int)*y; ++x; ++y; }
    return 0;
}

static uint16_t le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static bool range_ok(size_t total, uint32_t offset, size_t length)
{
    return (size_t)offset <= total && length <= total - (size_t)offset;
}

static bool power_of_two(uint32_t value)
{
    return value >= 2 && (value & (value - 1u)) == 0;
}

static uint32_t path_hash(const uint8_t *path, size_t length)
{
    uint32_t hash = UINT32_C(0x811c9dc5);
    for (size_t i = 0; i < length; ++i)
        hash = (hash ^ path[i]) * UINT32_C(0x01000193);
    return hash;
}

static bool valid_path(const uint8_t *path, size_t length)
{
    if (!path || !length || path[0] != '/') return false;
    for (size_t i = 0; i < length; ++i) {
        uint8_t c = path[i];
        if (c < 0x21 || c > 0x7e || c == '?' || c == '#' || c == '\\') return false;
    }
    return true;
}

static bool valid_host(const uint8_t *p, size_t n)
{
    if (!n || n > 255) return false;
    size_t host_end = n;
    if (p[0] == '[') {
        size_t close = 1;
        while (close < n && p[close] != ']') {
            uint8_t c = p[close++];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                  (c >= 'A' && c <= 'F') || c == ':' || c == '.')) return false;
        }
        if (close == 1 || close == n || p[close] != ']') return false;
        bool colon = false;
        for (size_t i = 1; i < close; ++i) if (p[i] == ':') colon = true;
        if (!colon) return false;
        host_end = close + 1;
        if (host_end < n) {
            if (p[host_end++] != ':' || host_end == n) return false;
        }
    } else {
        host_end = 0;
        while (host_end < n && p[host_end] != ':') ++host_end;
        if (!host_end || p[0] == '.' || p[host_end - 1] == '.') return false;
        size_t label = 0;
        for (size_t i = 0; i < host_end; ++i) {
            uint8_t c = p[i];
            if (c == '.') {
                if (!label || p[i - 1] == '-') return false;
                label = 0;
            } else {
                if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') || c == '-') || (!label && c == '-') ||
                    ++label > 63) return false;
            }
        }
        if (!label || p[host_end - 1] == '-') return false;
        if (host_end < n) {
            ++host_end;
            if (host_end == n) return false;
        }
    }
    if (host_end == n) return true;
    if (host_end > n) return false;
    unsigned port = 0;
    if (host_end == n) return false;
    for (size_t i = host_end; i < n; ++i) {
        if (p[i] < '0' || p[i] > '9') return false;
        port = port * 10u + (unsigned)(p[i] - '0');
        if (port > 65535) return false;
    }
    return port != 0;
}

static bool http_ascii_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        uint8_t x = a[i], y = b[i];
        if (x >= 'A' && x <= 'Z') x = (uint8_t)(x + ('a' - 'A'));
        if (y >= 'A' && y <= 'Z') y = (uint8_t)(y + ('a' - 'A'));
        if (x != y) return false;
    }
    return true;
}

static bool parse_quality(const uint8_t *p, size_t n, uint16_t *quality)
{
    while (n && (*p == ' ' || *p == '\t')) { ++p; --n; }
    while (n && (p[n - 1] == ' ' || p[n - 1] == '\t')) --n;
    if (n < 3 || (p[0] != 'q' && p[0] != 'Q')) return false;
    size_t i = 1;
    while (i < n && (p[i] == ' ' || p[i] == '\t')) ++i;
    if (i >= n || p[i++] != '=') return false;
    while (i < n && (p[i] == ' ' || p[i] == '\t')) ++i;
    if (i >= n || (p[i] != '0' && p[i] != '1')) return false;
    unsigned whole = (unsigned)(p[i++] - '0'), fraction = 0, digits = 0;
    if (i < n && p[i] == '.') {
        ++i;
        while (i < n && p[i] >= '0' && p[i] <= '9') {
            if (digits == 3) return false;
            fraction = fraction * 10u + (unsigned)(p[i++] - '0');
            ++digits;
        }
    }
    while (i < n && (p[i] == ' ' || p[i] == '\t')) ++i;
    if (i != n || (whole && fraction)) return false;
    while (digits++ < 3) fraction *= 10u;
    *quality = (uint16_t)(whole * 1000u + fraction);
    return true;
}

struct encoding_preferences {
    uint16_t br, gzip, wildcard, identity;
    bool br_seen, gzip_seen, wildcard_seen, identity_seen;
};

static void keep_lower_quality(uint16_t *current, bool *seen, uint16_t quality)
{
    if (!*seen || quality < *current) *current = quality;
    *seen = true;
}

static void scan_accept_encoding(const uint8_t *p, size_t n,
                                 struct encoding_preferences *preferences)
{
    size_t i = 0;
    while (i < n) {
        while (i < n && (p[i] == ' ' || p[i] == '\t' || p[i] == ',')) ++i;
        if (i == n) break;
        size_t start = i;
        while (i < n && p[i] != ',' && p[i] != ';') ++i;
        size_t end = i;
        while (end > start && (p[end - 1] == ' ' || p[end - 1] == '\t')) --end;
        uint16_t quality = 1000;
        bool valid = true;
        if (i < n && p[i] == ';') {
            size_t param = ++i;
            while (i < n && p[i] != ',') ++i;
            valid = parse_quality(p + param, i - param, &quality);
        }
        if (!valid) quality = 0;
        if (end - start == 2 && http_ascii_equal(p + start, (const uint8_t *)"br", 2))
            keep_lower_quality(&preferences->br, &preferences->br_seen, quality);
        else if (end - start == 4 && http_ascii_equal(p + start, (const uint8_t *)"gzip", 4))
            keep_lower_quality(&preferences->gzip, &preferences->gzip_seen, quality);
        else if (end - start == 1 && p[start] == '*')
            keep_lower_quality(&preferences->wildcard, &preferences->wildcard_seen, quality);
        else if (end - start == 8 && http_ascii_equal(p + start, (const uint8_t *)"identity", 8))
            keep_lower_quality(&preferences->identity, &preferences->identity_seen, quality);
        if (i < n && p[i] == ',') ++i;
    }
}

static void trim_ows(const uint8_t **bytes, size_t *length)
{
    while (*length && (**bytes == ' ' || **bytes == '\t')) {
        ++*bytes;
        --*length;
    }
    while (*length && ((*bytes)[*length - 1] == ' ' || (*bytes)[*length - 1] == '\t'))
        --*length;
}

static bool entity_tag_content(const uint8_t *tag, size_t length,
                               const uint8_t **content, size_t *content_length)
{
    trim_ows(&tag, &length);
    if (length >= 2 && tag[0] == 'W' && tag[1] == '/') {
        tag += 2;
        length -= 2;
    }
    if (length < 2 || tag[0] != '"' || tag[length - 1] != '"') return false;
    for (size_t i = 1; i + 1 < length; ++i) {
        uint8_t c = tag[i];
        if (!(c == 0x21 || (c >= 0x23 && c <= 0x7e) || c >= 0x80)) return false;
    }
    *content = tag + 1;
    *content_length = length - 2;
    return true;
}

static bool request_etag_field_matches(const uint8_t *field, size_t length,
                                       const uint8_t *current, size_t current_length,
                                       bool *matched)
{
    trim_ows(&field, &length);
    if (!length) return false;
    if (length == 1 && field[0] == '*') {
        *matched = true;
        return true;
    }

    size_t i = 0;
    bool have_tag = false;
    while (i < length) {
        while (i < length && (field[i] == ' ' || field[i] == '\t')) ++i;
        if (i == length) return false;
        if (field[i] == '*') return false;

        if (i + 2 <= length && field[i] == 'W' && field[i + 1] == '/') i += 2;
        if (i == length || field[i] != '"') return false;
        ++i;
        size_t content_start = i;
        while (i < length && field[i] != '"') {
            uint8_t c = field[i++];
            if (!(c == 0x21 || (c >= 0x23 && c <= 0x7e) || c >= 0x80)) return false;
        }
        if (i == length) return false;
        size_t content_length = i - content_start;
        ++i;
        have_tag = true;
        if (content_length == current_length &&
            http_compare(field + content_start, current, content_length) == 0)
            *matched = true;

        while (i < length && (field[i] == ' ' || field[i] == '\t')) ++i;
        if (i == length) break;
        if (field[i++] != ',') return false;
        if (i == length) return false;
    }
    return have_tag;
}

static bool response_etag_matches(const struct http_site *site, uint16_t response,
                                  const uint8_t *tags[], const size_t lengths[],
                                  size_t count)
{
    const uint8_t *entry = site->bytes + site->response_offset + (size_t)response * 16u;
    const uint8_t *p = site->bytes + le32(entry);
    size_t n = le32(entry + 8), i = 0;
    while (i + 5 < n && !(p[i] == '\r' && p[i + 1] == '\n' && p[i + 2] == '\r' && p[i + 3] == '\n')) {
        size_t start = i;
        while (i + 1 < n && !(p[i] == '\r' && p[i + 1] == '\n')) ++i;
        size_t end = i;
        if (end - start >= 6 && http_ascii_equal(p + start, (const uint8_t *)"ETag:", 5)) {
            size_t v = start + 5;
            while (v < end && (p[v] == ' ' || p[v] == '\t')) ++v;
            const uint8_t *current;
            size_t current_length;
            if (!entity_tag_content(p + v, end - v, &current, &current_length)) return false;
            bool matched = false, wildcard = false;
            for (size_t t = 0; t < count; ++t) {
                const uint8_t *field = tags[t];
                size_t field_length = lengths[t];
                trim_ows(&field, &field_length);
                if (field_length == 1 && field[0] == '*') {
                    wildcard = true;
                    continue;
                }
                if (!request_etag_field_matches(tags[t], lengths[t], current,
                                                current_length, &matched)) return false;
            }
            if (wildcard) return count == 1;
            return matched;
        }
        i += 2;
    }
    return false;
}

static bool response_valid(const uint8_t *site, size_t total,
                           uint32_t offset, uint32_t length,
                           uint32_t header_length, uint32_t flags)
{
    if (flags & ~RESPONSE_CLOSE || header_length < 4 || header_length > length ||
        !range_ok(total, offset, length)) return false;
    const uint8_t *response = site + offset;
    static const uint8_t prefix[] = "HTTP/1.1 ";
    if (header_length < sizeof(prefix) + 5 ||
        http_compare(response, prefix, sizeof(prefix) - 1) != 0 ||
        response[header_length - 4] != '\r' || response[header_length - 3] != '\n' ||
        response[header_length - 2] != '\r' || response[header_length - 1] != '\n')
        return false;
    for (unsigned i = 9; i < 12; ++i)
        if (response[i] < '0' || response[i] > '9') return false;
    return true;
}

bool http_site_init(struct http_site *site, const void *bytes, size_t size)
{
    if (!site) return false;
    http_zero(site, sizeof(*site));
    if (!bytes || size < HTTP_SITE_HEADER_SIZE || size > HTTP_SITE_MAX_SIZE) return false;
    const uint8_t *data = (const uint8_t *)bytes;
    if (http_compare(data, "K18S", 4) != 0 || le16(data + 4) != 2 ||
        le16(data + 6) != HTTP_SITE_HEADER_SIZE || le32(data + 8) != size)
        return false;

    uint32_t slots = le32(data + 12), routes = le32(data + 16);
    uint32_t responses = le32(data + 20), hash_offset = le32(data + 24);
    uint32_t response_offset = le32(data + 28), path_offset = le32(data + 32);
    uint32_t blob_offset = le32(data + 36);
    uint32_t p80 = le32(data + 40), not_found = le32(data + 44);
    uint32_t method = le32(data + 48), bad = le32(data + 52);
    uint32_t not_acceptable = le32(data + 56);
    if (!power_of_two(slots) || slots > (1u << 20) || routes > slots / 2 ||
        !responses || responses > 32767 || hash_offset != HTTP_SITE_HEADER_SIZE ||
        !range_ok(size, hash_offset, (size_t)slots * HASH_ENTRY_SIZE) ||
        response_offset != hash_offset + slots * HASH_ENTRY_SIZE ||
        !range_ok(size, response_offset, (size_t)responses * RESPONSE_ENTRY_SIZE) ||
        path_offset != response_offset + responses * RESPONSE_ENTRY_SIZE ||
        blob_offset < path_offset || blob_offset > size ||
        p80 >= responses || not_found >= responses || method >= responses || bad >= responses ||
        not_acceptable >= responses)
        return false;

    for (uint32_t i = 0; i < responses; ++i) {
        const uint8_t *entry = data + response_offset + (size_t)i * RESPONSE_ENTRY_SIZE;
        uint32_t offset = le32(entry), length = le32(entry + 4);
        uint32_t head_length = le32(entry + 8), flags = le32(entry + 12);
        if (offset < blob_offset || !response_valid(data, size, offset, length,
                                                     head_length, flags))
            return false;
    }

    uint32_t occupied = 0;
    for (uint32_t i = 0; i < slots; ++i) {
        const uint8_t *entry = data + hash_offset + (size_t)i * HASH_ENTRY_SIZE;
        uint32_t hash = le32(entry), path_record_offset = le32(entry + 4);
        if (!path_record_offset) {
            if (hash) return false;
            continue;
        }
        if (path_record_offset < path_offset ||
            !range_ok(blob_offset, path_record_offset, PATH_ENTRY_HEADER_SIZE))
            return false;
        const uint8_t *record = data + path_record_offset;
        uint16_t path_length = le16(record);
        if (!path_length || !range_ok(blob_offset, path_record_offset,
                                      PATH_ENTRY_HEADER_SIZE + (size_t)path_length))
            return false;
        for (unsigned j = 0; j < 6; ++j) {
            uint16_t index = le16(record + 2 + j * 2);
            if (index != HTTP_SITE_NO_RESPONSE && index >= responses) return false;
            if (j == 0 && index == HTTP_SITE_NO_RESPONSE) return false;
        }
        const uint8_t *path = record + PATH_ENTRY_HEADER_SIZE;
        if (!valid_path(path, path_length) || path_hash(path, path_length) != hash)
            return false;
        ++occupied;
    }
    if (occupied != routes) return false;

    site->bytes = data;
    site->size = size;
    site->table_slots = slots;
    site->route_count = routes;
    site->response_count = responses;
    site->hash_offset = hash_offset;
    site->response_offset = response_offset;
    site->path_offset = path_offset;
    site->blob_offset = blob_offset;
    site->port80_response = (uint16_t)p80;
    site->not_found_response = (uint16_t)not_found;
    site->method_not_allowed_response = (uint16_t)method;
    site->bad_request_response = (uint16_t)bad;
    site->not_acceptable_response = (uint16_t)not_acceptable;
    site->valid = true;
    return true;
}

static bool find_route(const struct http_site *site, const uint8_t *path,
                       size_t path_length, uint16_t indices[6])
{
    uint32_t hash = path_hash(path, path_length);
    uint32_t slot = hash & (site->table_slots - 1u);
    for (uint32_t probe = 0; probe < site->table_slots; ++probe) {
        const uint8_t *entry = site->bytes + site->hash_offset +
                               (size_t)slot * HASH_ENTRY_SIZE;
        uint32_t stored_hash = le32(entry), offset = le32(entry + 4);
        if (!offset) return false;
        const uint8_t *record = site->bytes + offset;
        uint16_t stored_length = le16(record);
        if (stored_hash == hash && stored_length == path_length &&
            http_compare(record + PATH_ENTRY_HEADER_SIZE, path, path_length) == 0) {
            for (unsigned i = 0; i < 6; ++i) indices[i] = le16(record + 2 + i * 2);
            return true;
        }
        slot = (slot + 1u) & (site->table_slots - 1u);
    }
    return false;
}

static bool set_response(const struct http_site *site, uint16_t index,
                         bool head_only, struct http_response_view *out)
{
    if (index >= site->response_count) return false;
    const uint8_t *entry = site->bytes + site->response_offset +
                           (size_t)index * RESPONSE_ENTRY_SIZE;
    uint32_t offset = le32(entry), length = le32(entry + 4);
    uint32_t header_length = le32(entry + 8), flags = le32(entry + 12);
    out->bytes = site->bytes + offset;
    out->length = head_only ? header_length : length;
    out->header_length = header_length;
    out->status_code = (uint16_t)((out->bytes[9] - '0') * 100u +
                                  (out->bytes[10] - '0') * 10u +
                                  out->bytes[11] - '0');
    out->close_after_response = (uint8_t)((flags & RESPONSE_CLOSE) != 0);
    out->head_only = (uint8_t)head_only;
    return true;
}

bool http_respond(const struct http_site *site, const uint8_t *request,
                  size_t request_size, bool is_tls,
                  struct http_response_view *out)
{
    if (out) http_zero(out, sizeof(*out));
    if (!site || !site->valid || !out) return false;
    if (!request || !request_size || request_size > HTTP_REQUEST_MAX_SIZE) return false;
    if (!is_tls) {
        size_t method_bytes = request_size < 5 ? request_size : 5;
        bool head_prefix = http_compare(request, "HEAD ", method_bytes) == 0;
        if (request_size < 5 && head_prefix) return false;
        bool head_only = request_size >= 5 && head_prefix;
        return set_response(site, site->port80_response, head_only, out);
    }
    if (request_size < 4) return false;

    size_t message_end = 0;
    for (size_t i = 0; i + 3 < request_size; ++i) {
        if (request[i] == '\r' && request[i + 1] == '\n' &&
            request[i + 2] == '\r' && request[i + 3] == '\n') {
            message_end = i + 4;
            break;
        }
    }
    if (!message_end) return false;
    bool bad = message_end != request_size;
    size_t line_end = 0;
    while (line_end + 1 < message_end &&
           !(request[line_end] == '\r' && request[line_end + 1] == '\n'))
        ++line_end;
    if (line_end + 1 >= message_end) bad = true;

    const uint8_t *path = NULL;
    size_t path_length = 0;
    bool head_only = false;
    bool method_ok = false;
    size_t method_end = 0, target_start = 0, target_end = 0;
    if (!bad) {
        method_end = 0;
        while (method_end < line_end && request[method_end] != ' ') ++method_end;
        if (!method_end || method_end == line_end) bad = true;
        target_start = method_end + 1;
        target_end = target_start;
        while (target_end < line_end && request[target_end] != ' ') ++target_end;
        if (target_end == target_start || target_end == line_end) bad = true;
        size_t version_start = target_end + 1;
        size_t version_length = line_end > version_start ? line_end - version_start : 0;
        if (version_length != 8 || http_compare(request + version_start, "HTTP/1.", 7) != 0 ||
            request[version_start + 7] != '1')
            bad = true;
        for (size_t i = 0; i < method_end; ++i)
            if (request[i] < 0x21 || request[i] > 0x7e) bad = true;
        if (!bad) {
            method_ok = method_end == 3 && http_compare(request, "GET", 3) == 0;
            head_only = method_end == 4 && http_compare(request, "HEAD", 4) == 0;
            if (method_ok || head_only) {
                path = request + target_start;
                path_length = target_end - target_start;
                if (!path_length || path[0] != '/') bad = true;
                else for (size_t i = 0; i < path_length; ++i) {
                    uint8_t c = path[i];
                    if (c < 0x21 || c > 0x7e || c == '#' || c == '\\') bad = true;
                    if (c == '?') { path_length = i; break; }
                }
            }
        }
    }

    bool host_seen = false;
    struct encoding_preferences preferences = {0};
    const uint8_t *if_none_match[16];
    size_t if_none_match_len[16], inm_count = 0;
    bool content_length_seen = false;
    size_t offset = line_end + 2;
    while (!bad && offset + 2 < message_end) {
        if (request[offset] == '\r' && request[offset + 1] == '\n') break;
        size_t end = offset;
        while (end + 1 < message_end && !(request[end] == '\r' && request[end + 1] == '\n'))
            ++end;
        if (end + 1 >= message_end || end == offset || request[offset] == ' ' || request[offset] == '\t') {
            bad = true; break;
        }
        size_t colon = offset;
        while (colon < end && request[colon] != ':') ++colon;
        if (colon == offset || colon == end) { bad = true; break; }
        for (size_t i = offset; i < colon; ++i)
            if (!((request[i] >= 'a' && request[i] <= 'z') ||
                  (request[i] >= 'A' && request[i] <= 'Z') ||
                  (request[i] >= '0' && request[i] <= '9') ||
                  request[i] == '-' || request[i] == '_')) bad = true;
        size_t value_start = colon + 1, value_end = end;
        while (value_start < value_end && (request[value_start] == ' ' || request[value_start] == '\t')) ++value_start;
        while (value_end > value_start && (request[value_end - 1] == ' ' || request[value_end - 1] == '\t')) --value_end;
        for (size_t i = value_start; i < value_end; ++i)
            if ((request[i] < 0x20 && request[i] != '\t') || request[i] == 0x7f) bad = true;
        size_t name_length = colon - offset, value_length = value_end - value_start;
#define HEADER_IS(literal) (name_length == sizeof(literal) - 1 && \
    http_ascii_equal(request + offset, (const uint8_t *)(literal), sizeof(literal) - 1))
        if (HEADER_IS("host")) {
            if (host_seen || !valid_host(request + value_start, value_length)) bad = true;
            host_seen = true;
        } else if (HEADER_IS("transfer-encoding")) {
            bad = true;
        } else if (HEADER_IS("content-length")) {
            if (content_length_seen || value_length != 1 || request[value_start] != '0') bad = true;
            content_length_seen = true;
        } else if (HEADER_IS("accept-encoding")) {
            scan_accept_encoding(request + value_start, value_length, &preferences);
        } else if (HEADER_IS("if-none-match")) {
            if (inm_count == sizeof(if_none_match) / sizeof(if_none_match[0])) bad = true;
            else {
                if_none_match[inm_count] = request + value_start;
                if_none_match_len[inm_count++] = value_length;
            }
        }
#undef HEADER_IS
        offset = end + 2;
    }
    if (!host_seen) bad = true;
    if (bad) return set_response(site, site->bad_request_response, false, out);
    if (!method_ok && !head_only)
        return set_response(site, site->method_not_allowed_response, false, out);

    uint16_t indices[6];
    if (!find_route(site, path, path_length, indices))
        return set_response(site, site->not_found_response, head_only, out);
    uint16_t q_br = preferences.br_seen ? preferences.br :
                    preferences.wildcard_seen ? preferences.wildcard : 0;
    uint16_t q_gzip = preferences.gzip_seen ? preferences.gzip :
                      preferences.wildcard_seen ? preferences.wildcard : 0;
    uint16_t q_identity = preferences.identity_seen ? preferences.identity :
                          preferences.wildcard_seen && preferences.wildcard == 0 ? 0 : 1000;

    /* Prefer a compressed form over identity at equal quality, and Brotli over
       gzip when both are equally acceptable. Explicit coding qualities override '*'. */
    uint16_t response_index = HTTP_SITE_NO_RESPONSE;
    uint16_t modified_index = HTTP_SITE_NO_RESPONSE;
    uint16_t selected_quality = 0;
    unsigned selected_rank = 0;
    if (q_identity) {
        response_index = indices[0];
        modified_index = indices[3];
        selected_quality = q_identity;
    }
    if (indices[1] != HTTP_SITE_NO_RESPONSE && q_gzip &&
        (q_gzip > selected_quality || (q_gzip == selected_quality && selected_rank < 1))) {
        response_index = indices[1];
        modified_index = indices[4];
        selected_quality = q_gzip;
        selected_rank = 1;
    }
    if (indices[2] != HTTP_SITE_NO_RESPONSE && q_br &&
        (q_br > selected_quality || (q_br == selected_quality && selected_rank < 2))) {
        response_index = indices[2];
        modified_index = indices[5];
        selected_quality = q_br;
        selected_rank = 2;
    }
    if (response_index == HTTP_SITE_NO_RESPONSE)
        return set_response(site, site->not_acceptable_response, head_only, out);
    if (inm_count && modified_index != HTTP_SITE_NO_RESPONSE &&
        response_etag_matches(site, response_index, if_none_match, if_none_match_len, inm_count))
        response_index = modified_index;
    return set_response(site, response_index, head_only, out);
}
