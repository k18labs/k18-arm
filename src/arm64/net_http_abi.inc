// SPDX-License-Identifier: Apache-2.0
// Private ABI for bounded HTTP/1.1 selection from an immutable K18 site blob.
.ifndef K18_NET_HTTP_ABI_INC
.equ K18_NET_HTTP_ABI_INC, 1

.equ K18_HTTP_OK,              0
.equ K18_HTTP_ERR_ARGUMENT,    1
.equ K18_HTTP_ERR_BOUNDS,      2
.equ K18_HTTP_ERR_TABLE,       3
.equ K18_HTTP_MAX_REQUEST,     16384
.equ K18_HTTP_MAX_PATH,        4096
.equ K18_HTTP_MAX_HEADERS,     128
.equ K18_HTTP_MAX_SLOTS,       1048576
.equ K18_HTTP_SITE_DESC_BYTES, 40
.equ K18_HTTP_SITE_BASE,       0
.equ K18_HTTP_SITE_LENGTH,     8
.equ K18_HTTP_SITE_PT_MASK,    16
.equ K18_HTTP_SITE_RESP_COUNT, 20
.equ K18_HTTP_SITE_AT_OFF,     24
.equ K18_HTTP_SITE_A400,       28
.equ K18_HTTP_SITE_A404,       30
.equ K18_HTTP_SITE_A405,       32
.equ K18_HTTP_SITE_RESERVED,   34
.equ K18_HTTP_SITE_END,        40

.equ K18_HTTP_OUT_BYTES,       32
.equ K18_HTTP_OUT_ID,          0
.equ K18_HTTP_OUT_FLAGS,       4
.equ K18_HTTP_OUT_POINTER,     8
.equ K18_HTTP_OUT_TOTAL,       16
.equ K18_HTTP_OUT_HEAD,        20
.equ K18_HTTP_OUT_SEND,        24
.equ K18_HTTP_OUT_BODY,        28
.equ K18_HTTP_OUT_CLOSE,       1
.equ K18_HTTP_OUT_HEAD_ONLY,   2
.equ K18_HTTP_OUT_NOT_MODIFIED,4
.equ K18_HTTP_OUT_ERROR,       8

.equ K18_HTTP_RESP_BYTES,      16
.equ K18_HTTP_RESP_OFFSET,     0
.equ K18_HTTP_RESP_TOTAL,      4
.equ K18_HTTP_RESP_HEAD,       8
.equ K18_HTTP_RESP_FLAGS,      12
.equ K18_HTTP_RESP_CLOSE,      1
.equ K18_HTTP_RESP_NOT_MOD,    8
.equ K18_HTTP_RESP_COMP_1,     2
.equ K18_HTTP_RESP_COMP_2,     4

// k18_http_route(x0=request, x1=request bytes, x2=site descriptor,
//                x3=aligned output descriptor) -> x0=API status,
//                x1=selected response pointer, x2=bytes to transmit.
// The caller supplies exact response_count and AT_OFF constants emitted from
// the same immutable site artifact. The module never writes the site blob or
// request. HEAD returns the GET header bytes with no body bytes.

.endif
