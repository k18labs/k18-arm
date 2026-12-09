// SPDX-License-Identifier: Apache-2.0
#include "net_http_abi.inc"

.macro CHECK_400 request, request_end, fail_label
    ldr     x0, =\request
    ldr     x1, =\request_end
    sub     x1, x1, x0
    bl      call_route
    cbnz    x0, \fail_label
    ldr     x9, =http_output
    ldr     w10, [x9, #K18_HTTP_OUT_ID]
    cbnz    w10, \fail_label
.endm

.macro CHECK_ID request, request_end, response_id, fail_label
    ldr     x0, =\request
    ldr     x1, =\request_end
    sub     x1, x1, x0
    bl      call_route
    cbnz    x0, \fail_label
    ldr     x9, =http_output
    ldr     w10, [x9, #K18_HTTP_OUT_ID]
    cmp     w10, #\response_id
    b.ne    \fail_label
.endm

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    adrp    x9, model_stack_top
    add     x9, x9, :lo12:model_stack_top
    mov     sp, x9
    bl      setup_site

    // GET with query string selects the exact encoded path and complete body.
    ldr     x0, =req_get
    ldr     x1, =req_get_end
    sub     x1, x1, x0
    ldr     x2, =site_desc
    ldr     x3, =http_output
    bl      k18_http_route
    cbnz    x0, fail_get_api
    ldr     x9, =http_output
    ldr     w10, [x9, #K18_HTTP_OUT_ID]
    cmp     w10, #3
    b.ne    fail_get_id
    ldr     x10, [x9, #K18_HTTP_OUT_POINTER]
    ldr     x11, =http_resp_plain
    cmp     x10, x11
    b.ne    fail_get_pointer
    ldr     w10, [x9, #K18_HTTP_OUT_SEND]
    ldr     w11, =http_plain_total
    cmp     w10, w11
    b.ne    fail_get_send
    ldr     w10, [x9, #K18_HTTP_OUT_BODY]
    cmp     w10, #5
    b.ne    fail_get_body

    // HEAD has identical response headers but transmits no body.
    ldr     x0, =req_head
    ldr     x1, =req_head_end
    sub     x1, x1, x0
    ldr     x2, =site_desc
    ldr     x3, =http_output
    bl      k18_http_route
    cbnz    x0, fail_head
    ldr     x9, =http_output
    ldr     w10, [x9, #K18_HTTP_OUT_SEND]
    ldr     w11, =http_plain_head
    cmp     w10, w11
    b.ne    fail_head
    ldr     w10, [x9, #K18_HTTP_OUT_FLAGS]
    tst     w10, #K18_HTTP_OUT_HEAD_ONLY
    b.eq    fail_head

    // Brotli is preferred over gzip when both are acceptable.
    ldr     x0, =req_br
    ldr     x1, =req_br_end
    sub     x1, x1, x0
    ldr     x2, =site_desc
    ldr     x3, =http_output
    bl      k18_http_route
    cbnz    x0, fail_br_api
    ldr     x9, =http_output
    ldr     w10, [x9, #K18_HTTP_OUT_ID]
    cmp     w10, #7
    b.eq    .Lbr_passed
    cmp     w10, #5
    b.eq    fail_br_is_gzip
    cmp     w10, #3
    b.eq    fail_br_is_plain
    b       fail_br_id
.Lbr_passed:

    // Higher q-value gzip wins over br; q=0 is never acceptable.
    ldr     x0, =req_q
    ldr     x1, =req_q_end
    sub     x1, x1, x0
    ldr     x2, =site_desc
    ldr     x3, =http_output
    bl      k18_http_route
    cbnz    x0, fail_gzip_q
    ldr     x9, =http_output
    ldr     w10, [x9, #K18_HTTP_OUT_ID]
    cmp     w10, #5
    b.ne    fail_gzip_q

    // A single coding with a fractional q-value remains eligible.
    ldr     x0, =req_br_q_half
    ldr     x1, =req_br_q_half_end
    sub     x1, x1, x0
    ldr     x2, =site_desc
    ldr     x3, =http_output
    bl      k18_http_route
    cbnz    x0, fail_br_q_half
    ldr     x9, =http_output
    ldr     w10, [x9, #K18_HTTP_OUT_ID]
    cmp     w10, #7
    b.ne    fail_br_q_half

    // Arbitrary thousandth q-values are compared numerically.
    CHECK_ID req_q_gzip_higher, req_q_gzip_higher_end, 5, fail_q_values
    CHECK_ID req_br_q_one, req_br_q_one_end, 7, fail_q_values
    CHECK_ID req_br_q_one_fractional, req_br_q_one_fractional_end, 7, fail_q_values
    CHECK_ID req_br_q_zero_only, req_br_q_zero_only_end, 3, fail_q_values
    CHECK_400 req_q_malformed, req_q_malformed_end, fail_q_values

    ldr     x0, =req_br_zero
    ldr     x1, =req_br_zero_end
    sub     x1, x1, x0
    ldr     x2, =site_desc
    ldr     x3, =http_output
    bl      k18_http_route
    cbnz    x0, fail_gzip_zero
    ldr     x9, =http_output
    ldr     w10, [x9, #K18_HTTP_OUT_ID]
    cmp     w10, #5
    b.ne    fail_gzip_zero

    // Exact ETag match chooses the adjacent prebuilt 304 response.
    ldr     x0, =req_not_modified
    ldr     x1, =req_not_modified_end
    sub     x1, x1, x0
    ldr     x2, =site_desc
    ldr     x3, =http_output
    bl      k18_http_route
    cbnz    x0, fail_not_modified
    ldr     x9, =http_output
    ldr     w10, [x9, #K18_HTTP_OUT_ID]
    cmp     w10, #4
    b.ne    fail_not_modified
    ldr     w10, [x9, #K18_HTTP_OUT_FLAGS]
    tst     w10, #K18_HTTP_OUT_NOT_MODIFIED
    b.eq    fail_not_modified

    // A similarly named extension field must not be mistaken for ETag.
    CHECK_ID req_x_etag, req_x_etag_end, 7, fail_x_etag

    // Duplicate exact ETag fields cannot produce a 304 response.
    CHECK_ID req_duplicate_etag, req_duplicate_etag_end, 5, fail_duplicate_etag
    ldr     x9, =http_output
    ldr     w10, [x9, #K18_HTTP_OUT_FLAGS]
    tst     w10, #K18_HTTP_OUT_NOT_MODIFIED
    b.ne    fail_duplicate_etag

    // An encoding name embedded in a larger token is not an accepted token.
    ldr     x0, =req_encoding_substring
    ldr     x1, =req_encoding_substring_end
    sub     x1, x1, x0
    ldr     x2, =site_desc
    ldr     x3, =http_output
    bl      k18_http_route
    cbnz    x0, fail_encoding_boundary
    ldr     x9, =http_output
    ldr     w10, [x9, #K18_HTTP_OUT_ID]
    cmp     w10, #3
    b.ne    fail_encoding_boundary

    // Unknown paths use the prebuilt 404 response.
    ldr     x0, =req_unknown
    ldr     x1, =req_unknown_end
    sub     x1, x1, x0
    ldr     x2, =site_desc
    ldr     x3, =http_output
    bl      k18_http_route
    cbnz    x0, fail_404
    ldr     x9, =http_output
    ldr     w10, [x9, #K18_HTTP_OUT_ID]
    cmp     w10, #1
    b.ne    fail_404

    // Unsupported method and missing Host use the prebuilt closed responses.
    ldr     x0, =req_post
    ldr     x1, =req_post_end
    sub     x1, x1, x0
    ldr     x2, =site_desc
    ldr     x3, =http_output
    bl      k18_http_route
    cbnz    x0, fail_405
    ldr     x9, =http_output
    ldr     w10, [x9, #K18_HTTP_OUT_ID]
    cmp     w10, #2
    b.ne    fail_405

    ldr     x0, =req_no_host
    ldr     x1, =req_no_host_end
    sub     x1, x1, x0
    ldr     x2, =site_desc
    ldr     x3, =http_output
    bl      k18_http_route
    cbnz    x0, fail_400
    ldr     x9, =http_output
    ldr     w10, [x9, #K18_HTTP_OUT_ID]
    cbnz    w10, fail_400

    // Bare LF, duplicate Host, obs-fold, request body, and invalid header byte
    // must select the prebuilt 400 response without reading beyond the request.
    ldr     x0, =req_bare_lf
    ldr     x1, =req_bare_lf_end
    sub     x1, x1, x0
    bl      call_route
    cbnz    x0, fail_400
    ldr     x9, =http_output
    ldr     w10, [x9, #K18_HTTP_OUT_ID]
    cbnz    w10, fail_400

    ldr     x0, =req_duplicate_host
    ldr     x1, =req_duplicate_host_end
    sub     x1, x1, x0
    bl      call_route
    cbnz    x0, fail_400
    ldr     x9, =http_output
    ldr     w10, [x9, #K18_HTTP_OUT_ID]
    cbnz    w10, fail_400

    ldr     x0, =req_folded
    ldr     x1, =req_folded_end
    sub     x1, x1, x0
    bl      call_route
    cbnz    x0, fail_400
    ldr     x9, =http_output
    ldr     w10, [x9, #K18_HTTP_OUT_ID]
    cbnz    w10, fail_400

    ldr     x0, =req_body
    ldr     x1, =req_body_end
    sub     x1, x1, x0
    bl      call_route
    cbnz    x0, fail_400
    ldr     x9, =http_output
    ldr     w10, [x9, #K18_HTTP_OUT_ID]
    cbnz    w10, fail_400

    ldr     x0, =req_control
    ldr     x1, =req_control_end
    sub     x1, x1, x0
    bl      call_route
    cbnz    x0, fail_400
    ldr     x9, =http_output
    ldr     w9, [x9, #K18_HTTP_OUT_ID]
    cbnz    w9, fail_400

    // Request framing headers are rejected even when Content-Length is zero.
    ldr     x0, =req_content_length
    ldr     x1, =req_content_length_end
    sub     x1, x1, x0
    bl      call_route
    cbnz    x0, fail_400
    ldr     x9, =http_output
    ldr     w9, [x9, #K18_HTTP_OUT_ID]
    cbnz    w9, fail_400

    ldr     x0, =req_transfer_encoding
    ldr     x1, =req_transfer_encoding_end
    sub     x1, x1, x0
    bl      call_route
    cbnz    x0, fail_400
    ldr     x9, =http_output
    ldr     w9, [x9, #K18_HTTP_OUT_ID]
    cbnz    w9, fail_400

    ldr     x0, =req_host_space
    ldr     x1, =req_host_space_end
    sub     x1, x1, x0
    bl      call_route
    cbnz    x0, fail_400
    ldr     x9, =http_output
    ldr     w9, [x9, #K18_HTTP_OUT_ID]
    cbnz    w9, fail_400

    ldr     x0, =req_host_bad_char
    ldr     x1, =req_host_bad_char_end
    sub     x1, x1, x0
    bl      call_route
    cbnz    x0, fail_400
    ldr     x9, =http_output
    ldr     w9, [x9, #K18_HTTP_OUT_ID]
    cbnz    w9, fail_400

    // Reject malformed DNS labels, IPv6 literals, and out-of-range ports.
    CHECK_400 req_host_leading_hyphen, req_host_leading_hyphen_end, fail_host_validation
    CHECK_400 req_host_trailing_hyphen, req_host_trailing_hyphen_end, fail_host_validation
    CHECK_400 req_host_empty_label, req_host_empty_label_end, fail_host_validation
    CHECK_400 req_host_port_overflow, req_host_port_overflow_end, fail_host_validation
    CHECK_400 req_host_ipv6_one_group, req_host_ipv6_one_group_end, fail_host_validation
    CHECK_400 req_host_ipv6_colons, req_host_ipv6_colons_end, fail_host_validation
    CHECK_400 req_host_ipv6_two_compress, req_host_ipv6_two_compress_end, fail_host_validation
    CHECK_ID req_host_ipv6_valid, req_host_ipv6_valid_end, 3, fail_host_validation
    CHECK_ID req_host_ipv6_embedded_ipv4, req_host_ipv6_embedded_ipv4_end, 3, fail_host_ipv4_valid
    CHECK_400 req_host_ipv6_bad_ipv4, req_host_ipv6_bad_ipv4_end, fail_host_ipv4_bad

    // Invalid response count and truncated blob are API table errors.
    ldr     x0, =req_get
    ldr     x1, =req_get_end
    sub     x1, x1, x0
    ldr     x2, =bad_count_desc
    ldr     x3, =http_output
    bl      k18_http_route
    cmp     x0, #K18_HTTP_ERR_TABLE
    b.ne    fail_bad_count

    ldr     x0, =req_get
    ldr     x1, =req_get_end
    sub     x1, x1, x0
    ldr     x2, =short_blob_desc
    ldr     x3, =http_output
    bl      k18_http_route
    cmp     x0, #K18_HTTP_ERR_TABLE
    b.ne    fail_bad_blob

    // Writable output may not wrap or overlap any input span; rejection must
    // leave all output words untouched.
    ldr     x9, =http_output
    mov     x10, #0x5a5a
    movk    x10, #0x5a5a, lsl #16
    movk    x10, #0x5a5a, lsl #32
    movk    x10, #0x5a5a, lsl #48
    mov     x11, #4
.Lfill_output_sentinel:
    str     x10, [x9], #8
    subs    x11, x11, #1
    b.ne    .Lfill_output_sentinel

    ldr     x0, =req_get
    ldr     x1, =req_get_end
    sub     x1, x1, x0
    ldr     x2, =site_desc
    mov     x3, #-32
    bl      k18_http_route
    cmp     x0, #K18_HTTP_ERR_ARGUMENT
    b.ne    fail_output_wrap
    ldr     x9, =req_get
    ldr     x10, =0x783f612f20544547 // "GET /a?x" in little endian
    ldr     x11, [x9]
    cmp     x11, x10
    b.ne    fail_output_request

    ldr     x0, =req_get
    ldr     x1, =req_get_end
    sub     x1, x1, x0
    ldr     x2, =site_desc
    ldr     x3, =req_get
    bl      k18_http_route
    cmp     x0, #K18_HTTP_ERR_ARGUMENT
    b.ne    fail_output_request
    ldr     x9, =req_get
    ldr     x10, =0x783f612f20544547
    ldr     x11, [x9]
    cmp     x10, x11
    b.ne    fail_output_request

    ldr     x0, =req_get
    ldr     x1, =req_get_end
    sub     x1, x1, x0
    ldr     x2, =site_desc
    ldr     x9, =site_desc
    ldr     x10, =descriptor_snapshot
    mov     x11, #4
.Lsave_descriptor_snapshot:
    ldr     x12, [x9], #8
    str     x12, [x10], #8
    subs    x11, x11, #1
    b.ne    .Lsave_descriptor_snapshot
    ldr     x3, =site_desc
    bl      k18_http_route
    cmp     x0, #K18_HTTP_ERR_ARGUMENT
    b.ne    fail_output_descriptor
    ldr     x9, =site_desc
    ldr     x10, [x9, #K18_HTTP_SITE_BASE]
    ldr     x11, =http_site
    cmp     x10, x11
    b.ne    fail_output_descriptor
    ldr     x10, [x9, #K18_HTTP_SITE_LENGTH]
    ldr     x11, =http_site_end-http_site
    cmp     x10, x11
    b.ne    fail_output_descriptor

    ldr     x9, =site_desc
    ldr     x10, =descriptor_snapshot
    mov     x11, #4
.Lcheck_descriptor_snapshot:
    ldr     x12, [x9], #8
    ldr     x13, [x10], #8
    cmp     x12, x13
    b.ne    fail_output_descriptor
    subs    x11, x11, #1
    b.ne    .Lcheck_descriptor_snapshot

    ldr     x0, =req_get
    ldr     x1, =req_get_end
    sub     x1, x1, x0
    ldr     x2, =site_desc
    ldr     x9, =http_site
    ldr     x10, =blob_snapshot
    mov     x11, #4
.Lsave_blob_snapshot:
    ldr     x12, [x9], #8
    str     x12, [x10], #8
    subs    x11, x11, #1
    b.ne    .Lsave_blob_snapshot
    ldr     x3, =http_site
    bl      k18_http_route
    cmp     x0, #K18_HTTP_ERR_ARGUMENT
    b.ne    fail_output_blob
    ldr     x9, =http_site
    ldr     x10, =blob_snapshot
    mov     x11, #4
.Lcheck_blob_snapshot:
    ldr     x12, [x9], #8
    ldr     x13, [x10], #8
    cmp     x12, x13
    b.ne    fail_output_blob
    subs    x11, x11, #1
    b.ne    .Lcheck_blob_snapshot

    ldr     x9, =http_output
    mov     x10, #0x5a5a
    movk    x10, #0x5a5a, lsl #16
    movk    x10, #0x5a5a, lsl #32
    movk    x10, #0x5a5a, lsl #48
    mov     x11, #4
.Lcheck_output_sentinel:
    ldr     x12, [x9], #8
    cmp     x12, x10
    b.ne    fail_output_alias
    subs    x11, x11, #1
    b.ne    .Lcheck_output_sentinel

    ldr     x0, =pass_marker
    bl      .Lsemihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_success
    hlt     #0xf000
1:  wfe
    b       1b

call_route:
    ldr     x2, =site_desc
    ldr     x3, =http_output
    b       k18_http_route

setup_site:
    ldr     x9, =site_desc
    ldr     x10, =http_site
    str     x10, [x9, #K18_HTTP_SITE_BASE]
    ldr     x10, =http_site_end
    sub     x10, x10, x10 // replaced below by literal site size at assembly time
    ldr     x10, =http_site_end-http_site
    str     x10, [x9, #K18_HTTP_SITE_LENGTH]
    mov     w10, #3
    str     w10, [x9, #K18_HTTP_SITE_PT_MASK]
    mov     w10, #9
    str     w10, [x9, #K18_HTTP_SITE_RESP_COUNT]
    mov     w10, #32
    str     w10, [x9, #K18_HTTP_SITE_AT_OFF]
    strh    wzr, [x9, #K18_HTTP_SITE_A400]
    mov     w10, #1
    strh    w10, [x9, #K18_HTTP_SITE_A404]
    mov     w10, #2
    strh    w10, [x9, #K18_HTTP_SITE_A405]
    strh    wzr, [x9, #K18_HTTP_SITE_RESERVED]

    ldr     x9, =bad_count_desc
    ldr     x10, =http_site
    str     x10, [x9, #K18_HTTP_SITE_BASE]
    ldr     x10, =http_site_end-http_site
    str     x10, [x9, #K18_HTTP_SITE_LENGTH]
    mov     w10, #3
    str     w10, [x9, #K18_HTTP_SITE_PT_MASK]
    mov     w10, #3
    str     w10, [x9, #K18_HTTP_SITE_RESP_COUNT]
    mov     w10, #32
    str     w10, [x9, #K18_HTTP_SITE_AT_OFF]
    strh    wzr, [x9, #K18_HTTP_SITE_A400]
    mov     w10, #1
    strh    w10, [x9, #K18_HTTP_SITE_A404]
    mov     w10, #2
    strh    w10, [x9, #K18_HTTP_SITE_A405]
    strh    wzr, [x9, #K18_HTTP_SITE_RESERVED]

    ldr     x9, =short_blob_desc
    ldr     x10, =http_site
    str     x10, [x9, #K18_HTTP_SITE_BASE]
    mov     w10, #40
    str     x10, [x9, #K18_HTTP_SITE_LENGTH]
    mov     w10, #3
    str     w10, [x9, #K18_HTTP_SITE_PT_MASK]
    mov     w10, #9
    str     w10, [x9, #K18_HTTP_SITE_RESP_COUNT]
    mov     w10, #32
    str     w10, [x9, #K18_HTTP_SITE_AT_OFF]
    strh    wzr, [x9, #K18_HTTP_SITE_A400]
    mov     w10, #1
    strh    w10, [x9, #K18_HTTP_SITE_A404]
    mov     w10, #2
    strh    w10, [x9, #K18_HTTP_SITE_A405]
    strh    wzr, [x9, #K18_HTTP_SITE_RESERVED]
    ret

fail_get_api:      ldr x1, =fail_get_api_message; b fail_message
fail_get_id:       ldr x1, =fail_get_id_message; b fail_message
fail_get_pointer:  ldr x1, =fail_get_pointer_message; b fail_message
fail_get_send:     ldr x1, =fail_get_send_message; b fail_message
fail_get_body:     ldr x1, =fail_get_body_message; b fail_message
fail_head:         ldr x1, =fail_head_message; b fail_message
fail_br:           ldr x1, =fail_br_message; b fail_message
fail_br_api:       ldr x1, =fail_br_api_message; b fail_message
fail_br_id:        ldr x1, =fail_br_id_message; b fail_message
fail_br_is_gzip:   ldr x1, =fail_br_gzip_message; b fail_message
fail_br_is_plain:  ldr x1, =fail_br_plain_message; b fail_message
fail_gzip_q:       ldr x1, =fail_gzip_q_message; b fail_message
fail_q_values:     ldr x1, =fail_q_values_message; b fail_message
fail_br_q_half:    ldr x1, =fail_br_q_half_message; b fail_message
fail_gzip_zero:    ldr x1, =fail_gzip_zero_message; b fail_message
fail_not_modified: ldr x1, =fail_not_modified_message; b fail_message
fail_duplicate_etag: ldr x1, =fail_duplicate_etag_message; b fail_message
fail_x_etag:       ldr x1, =fail_x_etag_message; b fail_message
fail_encoding_boundary: ldr x1, =fail_encoding_boundary_message; b fail_message
fail_404:           ldr x1, =fail_404_message; b fail_message
fail_405:           ldr x1, =fail_405_message; b fail_message
fail_400:           ldr x1, =fail_400_message; b fail_message
fail_host_validation: ldr x1, =fail_host_validation_message; b fail_message
fail_host_ipv4_valid: ldr x1, =fail_host_ipv4_valid_message; b fail_message
fail_host_ipv4_bad: ldr x1, =fail_host_ipv4_bad_message; b fail_message
fail_bad_count:     ldr x1, =fail_bad_count_message; b fail_message
fail_bad_blob:      ldr x1, =fail_bad_blob_message; b fail_message
fail_output_alias:  ldr x1, =fail_output_alias_message; b fail_message
fail_output_wrap:   ldr x1, =fail_output_wrap_message; b fail_message
fail_output_request: ldr x1, =fail_output_request_message; b fail_message
fail_output_descriptor: ldr x1, =fail_output_descriptor_message; b fail_message
fail_output_blob:   ldr x1, =fail_output_blob_message; b fail_message
fail_message:
    mov     x0, x1
    bl      .Lsemihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_failure
    hlt     #0xf000
.Lfail_park:
    wfe
    b       .Lfail_park
.Lsemihost_write0:
    mov     x1, x0
    mov     x0, #4
    hlt     #0xf000
    ret
fail:
    mov     x0, #0x04
    ldr     x1, =fail_marker
    hlt     #0xf000
    mov     x0, #1
    hlt     #0xf000

.section .rodata.http,"a"
pass_marker: .asciz "NET_HTTP_MODEL_PASS"
fail_marker: .asciz "NET_HTTP_MODEL_FAIL"
fail_get_message: .asciz "NET_HTTP_FAIL_GET"
fail_get_api_message: .asciz "NET_HTTP_FAIL_GET_API"
fail_get_id_message: .asciz "NET_HTTP_FAIL_GET_ID"
fail_get_pointer_message: .asciz "NET_HTTP_FAIL_GET_POINTER"
fail_get_send_message: .asciz "NET_HTTP_FAIL_GET_SEND"
fail_get_body_message: .asciz "NET_HTTP_FAIL_GET_BODY"
fail_head_message: .asciz "NET_HTTP_FAIL_HEAD"
fail_br_message: .asciz "NET_HTTP_FAIL_BR"
fail_br_api_message: .asciz "NET_HTTP_FAIL_BR_API"
fail_br_id_message: .asciz "NET_HTTP_FAIL_BR_ID"
fail_br_gzip_message: .asciz "NET_HTTP_FAIL_BR_GZIP"
fail_br_plain_message: .asciz "NET_HTTP_FAIL_BR_PLAIN"
fail_gzip_q_message: .asciz "NET_HTTP_FAIL_GZIP_Q"
fail_q_values_message: .asciz "NET_HTTP_FAIL_Q_VALUES"
fail_br_q_half_message: .asciz "NET_HTTP_FAIL_BR_Q_HALF"
fail_gzip_zero_message: .asciz "NET_HTTP_FAIL_GZIP_ZERO"
fail_not_modified_message: .asciz "NET_HTTP_FAIL_NOT_MODIFIED"
fail_duplicate_etag_message: .asciz "NET_HTTP_FAIL_DUPLICATE_ETAG"
fail_x_etag_message: .asciz "NET_HTTP_FAIL_X_ETAG"
fail_encoding_boundary_message: .asciz "NET_HTTP_FAIL_ENCODING_BOUNDARY"
fail_404_message: .asciz "NET_HTTP_FAIL_404"
fail_405_message: .asciz "NET_HTTP_FAIL_405"
fail_400_message: .asciz "NET_HTTP_FAIL_400"
fail_host_validation_message: .asciz "NET_HTTP_FAIL_HOST_VALIDATION"
fail_host_ipv4_valid_message: .asciz "NET_HTTP_FAIL_HOST_IPV4_VALID"
fail_host_ipv4_bad_message: .asciz "NET_HTTP_FAIL_HOST_IPV4_BAD"
fail_bad_count_message: .asciz "NET_HTTP_FAIL_COUNT"
fail_bad_blob_message: .asciz "NET_HTTP_FAIL_BLOB"
fail_output_alias_message: .asciz "NET_HTTP_FAIL_OUTPUT_ALIAS"
fail_output_wrap_message: .asciz "NET_HTTP_FAIL_OUTPUT_WRAP"
fail_output_request_message: .asciz "NET_HTTP_FAIL_OUTPUT_REQUEST"
fail_output_descriptor_message: .asciz "NET_HTTP_FAIL_OUTPUT_DESCRIPTOR"
fail_output_blob_message: .asciz "NET_HTTP_FAIL_OUTPUT_BLOB"
exit_success: .xword 0x20026, 0
exit_failure: .xword 0x20026, 1

// Hand-built blob using the documented packer format. Four path slots, nine
// response records, one exact /a path, and plain/gzip/Brotli response groups.
.balign 8
http_site:
    .word 0,0
    .word 1892816941, http_path_record-http_site
    .word 0,0
    .word 0,0
    .word http_resp_400-http_site, http_400_total, http_400_head, 1
    .word http_resp_404-http_site, http_404_total, http_404_head, 0
    .word http_resp_405-http_site, http_405_total, http_405_head, 1
    .word http_resp_plain-http_site, http_plain_total, http_plain_head, 14
    .word http_resp_plain_304-http_site, http_plain_304_total, http_plain_304_head, 0
    .word http_resp_gzip-http_site, http_gzip_total, http_gzip_head, 8
    .word http_resp_gzip_304-http_site, http_gzip_304_total, http_gzip_304_head, 0
    .word http_resp_br-http_site, http_br_total, http_br_head, 8
    .word http_resp_br_304-http_site, http_br_304_total, http_br_304_head, 0
http_path_record:
    .hword 3,2
    .ascii "/a"
    .balign 2
http_resp_400: .ascii "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n"
http_400_total = .-http_resp_400
http_400_head = http_400_total
http_resp_404: .ascii "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
http_404_total = .-http_resp_404
http_404_head = http_404_total
http_resp_405: .ascii "HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n"
http_405_total = .-http_resp_405
http_405_head = http_405_total
http_resp_plain: .ascii "HTTP/1.1 200 OK\r\netag: \"plain\"\r\nContent-Length: 5\r\n\r\nhello"
http_plain_head = .-http_resp_plain-5
http_plain_total = .-http_resp_plain
http_resp_plain_304: .ascii "HTTP/1.1 304 Not Modified\r\nETag: \"plain\"\r\n\r\n"
http_plain_304_head = .-http_resp_plain_304
http_plain_304_total = .-http_resp_plain_304
http_resp_gzip: .ascii "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nETag: \"gzip\"\r\neTaG: \"gzip\"\r\nContent-Length: 3\r\n\r\nxyz"
http_gzip_head = .-http_resp_gzip-3
http_gzip_total = .-http_resp_gzip
http_resp_gzip_304: .ascii "HTTP/1.1 304 Not Modified\r\nETag: \"gzip\"\r\n\r\n"
http_gzip_304_head = .-http_resp_gzip_304
http_gzip_304_total = .-http_resp_gzip_304
http_resp_br: .ascii "HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nX-ETag: \"decoy\"\r\nETag: \"brotli\"\r\nContent-Length: 3\r\n\r\nabc"
http_br_head = .-http_resp_br-3
http_br_total = .-http_resp_br
http_resp_br_304: .ascii "HTTP/1.1 304 Not Modified\r\nETag: \"brotli\"\r\n\r\n"
http_br_304_head = .-http_resp_br_304
http_br_304_total = .-http_resp_br_304
.balign 8
http_site_end:
req_get: .ascii "GET /a?x=1 HTTP/1.1\r\nHost: example.com\r\n\r\n"
req_get_end:
req_head: .ascii "HEAD /a HTTP/1.1\r\nHost: example.com\r\n\r\n"
req_head_end:
req_br: .ascii "GET /a HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: gzip, br\r\n\r\n"
req_br_end:
req_q: .ascii "GET /a HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: br;q=0.5, gzip;q=1\r\n\r\n"
req_q_end:
req_br_q_half: .ascii "GET /a HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: br;q=0.5\r\n\r\n"
req_br_q_half_end:
req_q_gzip_higher: .ascii "GET /a HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: br;q=0.2, gzip;q=0.8\r\n\r\n"
req_q_gzip_higher_end:
req_br_q_one: .ascii "GET /a HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: br;q=1\r\n\r\n"
req_br_q_one_end:
req_br_q_one_fractional: .ascii "GET /a HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: br;q=1.000\r\n\r\n"
req_br_q_one_fractional_end:
req_br_q_zero_only: .ascii "GET /a HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: br;q=0\r\n\r\n"
req_br_q_zero_only_end:
req_q_malformed: .ascii "GET /a HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: br;q=1.001\r\n\r\n"
req_q_malformed_end:
req_br_zero: .ascii "GET /a HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: br;q=0, gzip\r\n\r\n"
req_br_zero_end:
req_not_modified: .ascii "GET /a HTTP/1.1\r\nHost: example.com\r\nIf-None-Match: \"plain\"\r\n\r\n"
req_not_modified_end:
req_x_etag: .ascii "GET /a HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: br\r\nIf-None-Match: \"decoy\"\r\n\r\n"
req_x_etag_end:
req_duplicate_etag: .ascii "GET /a HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: gzip\r\nIf-None-Match: \"gzip\"\r\n\r\n"
req_duplicate_etag_end:
req_encoding_substring: .ascii "GET /a HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: xbr\r\n\r\n"
req_encoding_substring_end:
req_unknown: .ascii "GET /missing HTTP/1.1\r\nHost: example.com\r\n\r\n"
req_unknown_end:
req_post: .ascii "POST /a HTTP/1.1\r\nHost: example.com\r\n\r\n"
req_post_end:
req_no_host: .ascii "GET /a HTTP/1.1\r\nConnection: close\r\n\r\n"
req_no_host_end:
req_bare_lf: .ascii "GET /a HTTP/1.1\nHost: example.com\n\n"
req_bare_lf_end:
req_duplicate_host: .ascii "GET /a HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n"
req_duplicate_host_end:
req_folded: .ascii "GET /a HTTP/1.1\r\nHost: a\r\n folded\r\n\r\n"
req_folded_end:
req_body: .ascii "GET /a HTTP/1.1\r\nHost: a\r\n\r\nbody"
req_body_end:
req_control: .byte 71,69,84,32,47,97,32,72,84,84,80,47,49,46,49,13,10
            .ascii "Host: a"
            .byte 1
            .ascii "bad\r\n\r\n"
req_control_end:
.balign 8
req_content_length: .ascii "GET /a HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n"
req_content_length_end:
req_transfer_encoding: .ascii "GET /a HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"
req_transfer_encoding_end:
req_host_space: .ascii "GET /a HTTP/1.1\r\nHost: bad host\r\n\r\n"
req_host_space_end:
req_host_bad_char: .ascii "GET /a HTTP/1.1\r\nHost: bad@host\r\n\r\n"
req_host_bad_char_end:
req_host_leading_hyphen: .ascii "GET /a HTTP/1.1\r\nHost: -bad.example\r\n\r\n"
req_host_leading_hyphen_end:
req_host_trailing_hyphen: .ascii "GET /a HTTP/1.1\r\nHost: bad-.example\r\n\r\n"
req_host_trailing_hyphen_end:
req_host_empty_label: .ascii "GET /a HTTP/1.1\r\nHost: bad..example\r\n\r\n"
req_host_empty_label_end:
req_host_port_overflow: .ascii "GET /a HTTP/1.1\r\nHost: example.com:65536\r\n\r\n"
req_host_port_overflow_end:
req_host_ipv6_one_group: .ascii "GET /a HTTP/1.1\r\nHost: [1]\r\n\r\n"
req_host_ipv6_one_group_end:
req_host_ipv6_colons: .ascii "GET /a HTTP/1.1\r\nHost: [::::]\r\n\r\n"
req_host_ipv6_colons_end:
req_host_ipv6_two_compress: .ascii "GET /a HTTP/1.1\r\nHost: [1::2::3]\r\n\r\n"
req_host_ipv6_two_compress_end:
req_host_ipv6_valid: .ascii "GET /a HTTP/1.1\r\nHost: [2001:db8::1]:443\r\n\r\n"
req_host_ipv6_valid_end:
req_host_ipv6_embedded_ipv4: .ascii "GET /a HTTP/1.1\r\nHost: [::ffff:192.0.2.1]\r\n\r\n"
req_host_ipv6_embedded_ipv4_end:
req_host_ipv6_bad_ipv4: .ascii "GET /a HTTP/1.1\r\nHost: [::ffff:192.0.2.999]\r\n\r\n"
req_host_ipv6_bad_ipv4_end:

.section .bss,"aw",%nobits
.balign 8
site_desc: .zero K18_HTTP_SITE_DESC_BYTES
bad_count_desc: .zero K18_HTTP_SITE_DESC_BYTES
short_blob_desc: .zero K18_HTTP_SITE_DESC_BYTES
descriptor_snapshot: .zero 32
blob_snapshot: .zero 32
http_output: .zero K18_HTTP_OUT_BYTES
.balign 16
model_stack: .zero 8192
model_stack_top:

.section .note.GNU-stack,"",%progbits
