// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
#include "net_http_abi.inc"

// Bounded GET/HEAD selector over K18's immutable packed site image.
.section .text.net_http,"ax"
.balign 4
.global k18_http_route
.type k18_http_route,%function
k18_http_route:
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                  // Request start.
    mov     x20, x1                  // Exact request byte count.
    mov     x22, x2                  // Site descriptor.
    mov     x26, x3                  // Output descriptor.
    cbz     x19, .Larg
    cbz     x22, .Larg
    cbz     x26, .Larg
    tst     x22, #7
    b.ne    .Larg
    tst     x26, #7
    b.ne    .Larg
    cmp     x20, #4
    b.lo    .Lbounds
    cmp     x20, #K18_HTTP_MAX_REQUEST
    b.hi    .Lbounds
    adds    x9, x19, x20
    b.cs    .Larg
    str     x9, [sp, #96]            // Request end.
    str     wzr, [sp, #216]          // Output flags accumulated by routing.
    adds    x9, x26, #K18_HTTP_OUT_BYTES
    b.cs    .Larg
    str     x9, [sp, #232]            // Output end for disjoint-span checks.
    // The output descriptor is writable; keep it disjoint from every input
    // span so a caller cannot corrupt the request, descriptor, or site blob.
    cmp     x19, x9
    b.hs    .Lout_req_disjoint
    ldr     x11, [sp, #96]
    cmp     x26, x11
    b.hs    .Lout_req_disjoint
    b       .Larg
.Lout_req_disjoint:
    adds    x9, x22, #K18_HTTP_SITE_DESC_BYTES
    b.cs    .Larg
    ldr     x11, [sp, #232]
    cmp     x22, x11
    b.hs    .Lout_desc_disjoint
    cmp     x26, x9
    b.lo    .Larg
.Lout_desc_disjoint:

    // Descriptor shape, table arithmetic, and every response span are checked
    // before any response pointer can be returned.
    ldr     x21, [x22, #K18_HTTP_SITE_BASE]
    ldr     x10, [x22, #K18_HTTP_SITE_LENGTH]
    ldr     w23, [x22, #K18_HTTP_SITE_PT_MASK]
    ldr     w24, [x22, #K18_HTTP_SITE_RESP_COUNT]
    ldr     w25, [x22, #K18_HTTP_SITE_AT_OFF]
    ldrh    w9, [x22, #K18_HTTP_SITE_RESERVED]
    cbnz    w9, .Ltable
    cbz     x21, .Ltable
    cmp     x10, #0
    b.eq    .Ltable
    adds    x9, x21, x10
    b.cs    .Ltable
    ldr     x11, [sp, #232]
    cmp     x21, x11
    b.hs    .Lout_site_disjoint
    cmp     x26, x9
    b.lo    .Larg
.Lout_site_disjoint:
    str     x10, [sp, #104]          // Site length.
    cmp     w23, #1
    b.lo    .Ltable
    mov     w9, #K18_HTTP_MAX_SLOTS
    cmp     w23, w9
    b.hs    .Ltable
    // mask must be 2^n-1: mask & (mask+1) == 0.
    add     w9, w23, #1
    tst     w9, w23
    b.ne    .Ltable
    cbz     w24, .Ltable
    mov     w9, #0x7fff
    cmp     w24, w9
    b.hi    .Ltable
    lsl     w9, w23, #3
    add     w9, w9, #8
    cmp     w25, w9
    b.ne    .Ltable
    ldrh    w9, [x22, #K18_HTTP_SITE_A400]
    cmp     w9, w24
    b.hs    .Ltable
    ldrh    w9, [x22, #K18_HTTP_SITE_A404]
    cmp     w9, w24
    b.hs    .Ltable
    ldrh    w9, [x22, #K18_HTTP_SITE_A405]
    cmp     w9, w24
    b.hs    .Ltable
    lsl     x9, x24, #4
    add     x9, x9, x25
    cmp     x9, x10
    b.hi    .Ltable
    str     x9, [sp, #112]          // First allowed path-record byte.

    mov     w0, wzr
    str     w0, [sp, #120]
.Lvalidate_responses:
    cmp     w0, w24
    b.hs    .Lvalidate_done
    bl      .Lresponse
    cbnz    x0, .Ltable
    ldr     w0, [sp, #120]
    add     w0, w0, #1
    str     w0, [sp, #120]
    b       .Lvalidate_responses
.Lvalidate_done:

    // Request framing scan: controls, bare LF/CR, missing final CRLFCRLF, or
    // bytes after the header terminator are rejected as a bounded 400.
    ldr     x10, [sp, #96]
    sub     x9, x10, #4
    ldrb    w11, [x9]
    cmp     w11, #13
    b.ne    .Lbad_request
    ldrb    w11, [x9, #1]
    cmp     w11, #10
    b.ne    .Lbad_request
    ldrb    w11, [x9, #2]
    cmp     w11, #13
    b.ne    .Lbad_request
    ldrb    w11, [x9, #3]
    cmp     w11, #10
    b.ne    .Lbad_request
    mov     x11, x19
.Lframing_loop:
    cmp     x11, x10
    b.hs    .Lframing_done
    ldrb    w12, [x11]
    cmp     w12, #13
    b.eq    .Lframing_cr
    cmp     w12, #10
    b.eq    .Lbad_request
    cmp     w12, #32
    b.lo    .Lbad_request
    cmp     w12, #127
    b.eq    .Lbad_request
    add     x11, x11, #1
    b       .Lframing_loop
.Lframing_cr:
    add     x12, x11, #1
    cmp     x12, x10
    b.hs    .Lbad_request
    ldrb    w13, [x12]
    cmp     w13, #10
    b.ne    .Lbad_request
    add     x11, x11, #2
    b       .Lframing_loop
.Lframing_done:

    // Find and validate the request line.
    mov     x11, x19
.Lline_end:
    ldr     x10, [sp, #96]
    sub     x12, x10, #1
    cmp     x11, x12
    b.hs    .Lbad_request
    ldrb    w13, [x11]
    cmp     w13, #13
    b.eq    .Lline_found
    add     x11, x11, #1
    b       .Lline_end
.Lline_found:
    sub     x10, x11, x19           // Request-line bytes.
    cmp     x10, #14
    b.lo    .Lbad_request
    str     x11, [sp, #128]         // CR of request-line delimiter.

    // Locate first and second SP; method is GET, HEAD, or unsupported token.
    mov     x12, x19
.Lmethod_space:
    cmp     x12, x11
    b.hs    .Lbad_request
    ldrb    w13, [x12]
    cmp     w13, #32
    b.eq    .Lmethod_found
    add     x12, x12, #1
    b       .Lmethod_space
.Lmethod_found:
    sub     x10, x12, x19
    mov     w27, #2                // Unsupported method.
    cmp     x10, #3
    b.ne    .Lmethod_head_test
    ldrb    w13, [x19]
    cmp     w13, #'G'
    b.ne    .Lbad_request
    ldrb    w13, [x19, #1]
    cmp     w13, #'E'
    b.ne    .Lbad_request
    ldrb    w13, [x19, #2]
    cmp     w13, #'T'
    b.ne    .Lbad_request
    mov     w27, wzr
    b       .Lmethod_done
.Lmethod_head_test:
    cmp     x10, #4
    b.ne    .Lmethod_done
    ldrb    w13, [x19]
    cmp     w13, #'H'
    b.ne    .Lmethod_done
    ldrb    w13, [x19, #1]
    cmp     w13, #'E'
    b.ne    .Lmethod_done
    ldrb    w13, [x19, #2]
    cmp     w13, #'A'
    b.ne    .Lmethod_done
    ldrb    w13, [x19, #3]
    cmp     w13, #'D'
    b.ne    .Lmethod_done           // Syntactically valid other method -> 405.
    mov     w27, #1
.Lmethod_done:
    add     x13, x12, #1           // Target start.
    mov     x14, x13
.Ltarget_end:
    cmp     x14, x11
    b.hs    .Lbad_request
    ldrb    w15, [x14]
    cmp     w15, #32
    b.eq    .Ltarget_found
    add     x14, x14, #1
    b       .Ltarget_end
.Ltarget_found:
    sub     x15, x14, x13
    cbz     x15, .Lbad_request
    ldrb    w16, [x13]
    cmp     w16, #'/'
    b.ne    .Lbad_request
    cmp     x15, #K18_HTTP_MAX_PATH
    b.hi    .Lbad_request
    // Only origin-form paths; query is excluded, percent escapes are opaque.
    mov     x16, x13
    add     x17, x13, x15
.Lquery_scan:
    cmp     x16, x17
    b.hs    .Lquery_done
    ldrb    w18, [x16]
    cmp     w18, #'?'
    b.eq    .Lquery_found
    cmp     w18, #35                // Fragment delimiter is not origin-form.
    b.eq    .Lbad_request
    add     x16, x16, #1
    b       .Lquery_scan
.Lquery_found:
    mov     x17, x16
.Lquery_done:
    sub     x15, x17, x13
    str     x13, [sp, #136]         // Path start.
    str     x15, [sp, #144]         // Path length.
    // Require exactly HTTP/1.1 after the second SP.
    add     x16, x14, #1
    sub     x17, x11, x16
    cmp     x17, #8
    b.ne    .Lbad_request
    adr     x18, .Lhttp11
    mov     x15, #0
.Lversion_compare:
    cmp     x15, #8
    b.hs    .Lversion_done
    ldrb    w9, [x16, x15]
    ldrb    w10, [x18, x15]
    cmp     w9, w10
    b.ne    .Lbad_request
    add     x15, x15, #1
    b       .Lversion_compare
.Lversion_done:

    // Headers: require one Host, reject folds/duplicates, and retain bounded
    // views of Accept-Encoding and If-None-Match.
    str     xzr, [sp, #152]         // Host count.
    str     xzr, [sp, #160]         // Accept-Encoding pointer.
    str     xzr, [sp, #168]         // Accept-Encoding length.
    str     xzr, [sp, #176]         // If-None-Match pointer.
    str     xzr, [sp, #184]         // If-None-Match length.
    str     wzr, [sp, #192]         // No encoding preference selects plain.
    str     wzr, [sp, #196]
    add     x11, x11, #2            // First header.
    mov     w28, wzr                // Header count.
.Lheader_loop:
    ldr     x10, [sp, #96]
    cmp     x11, x10
    b.hs    .Lbad_request
    add     x12, x11, #1
    cmp     x12, x10
    b.hs    .Lbad_request
    ldrb    w13, [x11]
    ldrb    w14, [x12]
    cmp     w13, #13
    b.ne    .Lheader_nonempty
    cmp     w14, #10
    b.ne    .Lbad_request
    add     x11, x11, #2
    cmp     x11, x10
    b.ne    .Lbad_request           // No request body or trailing bytes.
    b       .Lheaders_done
.Lheader_nonempty:
    cmp     w28, #K18_HTTP_MAX_HEADERS
    b.hs    .Lbad_request
    add     w28, w28, #1
    mov     x14, x11                // Header line start.
    ldr     x15, [sp, #96]
.Lheader_find_end:
    cmp     x14, x15
    b.hs    .Lbad_request
    ldrb    w16, [x14]
    cmp     w16, #13
    b.eq    .Lheader_line_end
    add     x14, x14, #1
    b       .Lheader_find_end
.Lheader_line_end:
    sub     x16, x14, x11
    cbz     x16, .Lbad_request
    // Header value lines may not start with whitespace (obs-fold).
    ldrb    w17, [x11]
    cmp     w17, #' '
    b.eq    .Lbad_request
    cmp     w17, #9
    b.eq    .Lbad_request
    // Find colon and validate a nonempty field name.
    mov     x17, x11
.Lcolon_scan:
    cmp     x17, x14
    b.hs    .Lbad_request
    ldrb    w18, [x17]
    cmp     w18, #':'
    b.eq    .Lcolon_found
    cmp     w18, #33
    b.lo    .Lbad_request
    cmp     w18, #127
    b.hs    .Lbad_request
    add     x17, x17, #1
    b       .Lcolon_scan
.Lcolon_found:
    cmp     x17, x11
    b.eq    .Lbad_request
    add     x18, x17, #1           // Value start.
    str     x14, [sp, #232]         // Preserve current header line end across helpers.
    str     x18, [sp, #200]         // Preserve current header value start.
    mov     x15, x14
.Ltrim_header_end:
    cmp     x15, x18
    b.ls    .Ltrim_header_start
    ldrb    w9, [x15, #-1]
    cmp     w9, #' '
    b.ne    .Ltrim_header_start
    sub     x15, x15, #1
    b       .Ltrim_header_end
.Ltrim_header_start:
    mov     x14, x15
.Ltrim_header_start_loop:
    cmp     x18, x14
    b.hs    .Lbad_request
    ldrb    w9, [x18]
    cmp     w9, #' '
    b.ne    .Ltrim_header_done
    add     x18, x18, #1
    b       .Ltrim_header_start_loop
.Ltrim_header_done:
    str     x14, [sp, #208]         // Trimmed value end.
    str     x18, [sp, #200]         // Trimmed value start survives name comparisons.
    // Header name matching is ASCII case-insensitive.
    sub     x9, x17, x11
    cmp     x9, #4
    b.ne    .Lcheck_accept_encoding
    mov     x10, x11
    adr     x12, .Lhost_name
    mov     w13, #4
    bl      .Lcasecmp
    ldr     x14, [sp, #208]
    ldr     x18, [sp, #200]
    cbnz    w0, .Lcheck_accept_encoding
    ldr     x9, [sp, #152]
    cbnz    x9, .Lbad_request
    add     x9, x9, #1
    str     x9, [sp, #152]
    cmp     x18, x14
    b.hs    .Lbad_request
    // Host value must not be empty or padded with whitespace.
    ldrb    w9, [x18]
    cmp     w9, #' '
    b.eq    .Lbad_request
    cmp     w9, #9
    b.eq    .Lbad_request
    ldrb    w9, [x14, #-1]
    cmp     w9, #' '
    b.eq    .Lbad_request
    cmp     w9, #9
    b.eq    .Lbad_request
    mov     x0, x18
    mov     x1, x14
    bl      .Lvalidate_host
    cbnz    w0, .Lbad_request
    b       .Lnext_header

.Lcheck_accept_encoding:
    cmp     x9, #15
    b.ne    .Lcheck_if_none_match
    mov     x10, x11
    adr     x12, .Laccept_encoding_name
    mov     w13, #15
    bl      .Lcasecmp
    ldr     x14, [sp, #208]
    ldr     x18, [sp, #200]
    cbnz    w0, .Lcheck_if_none_match
    sub     x9, x14, x18
    cbz     x9, .Lbad_request
    str     x18, [sp, #160]
    str     x9, [sp, #168]
    // Presence means only explicitly listed encodings are accepted.
    str     wzr, [sp, #192]
    str     wzr, [sp, #196]
    b       .Lparse_encoding

.Lcheck_if_none_match:
    cmp     x9, #13
    b.ne    .Lcheck_content_length
    mov     x10, x11
    adr     x12, .Lif_none_match_name
    mov     w13, #13
    bl      .Lcasecmp
    ldr     x14, [sp, #208]
    ldr     x18, [sp, #200]
    cbnz    w0, .Lcheck_content_length
    ldr     x9, [sp, #176]
    cbnz    x9, .Lbad_request
    sub     x9, x14, x18
    cbz     x9, .Lbad_request
    str     x18, [sp, #176]
    str     x9, [sp, #184]
    b       .Lnext_header

.Lcheck_content_length:
    cmp     x9, #14
    b.ne    .Lcheck_transfer_encoding
    mov     x10, x11
    adr     x12, .Lcontent_length_name
    mov     w13, #14
    bl      .Lcasecmp
    ldr     x14, [sp, #208]
    ldr     x18, [sp, #200]
    cbz     w0, .Lbad_request

.Lcheck_transfer_encoding:
    cmp     x9, #17
    b.ne    .Lnext_header
    mov     x10, x11
    adr     x12, .Ltransfer_encoding_name
    mov     w13, #17
    bl      .Lcasecmp
    ldr     x14, [sp, #208]
    ldr     x18, [sp, #200]
    cbz     w0, .Lbad_request
    b       .Lnext_header

.Lparse_encoding:
    ldr     x0, [sp, #160]
    ldr     x1, [sp, #168]
    bl      .Lparse_accept_encoding
    cbnz    w2, .Lbad_request
    str     w0, [sp, #192]
    str     w1, [sp, #196]
    b       .Lnext_header

.Lnext_header:
    ldr     x14, [sp, #232]
    add     x11, x14, #2
    b       .Lheader_loop

.Lheaders_done:
    ldr     x9, [sp, #152]
    cmp     x9, #1
    b.ne    .Lbad_request
    cmp     w27, #2
    b.eq    .Lselect_405

    // Hash the exact path bytes with FNV-1a and probe the bounded table.
    ldr     w10, =0x811c9dc5
    ldr     x11, [sp, #136]
    ldr     x12, [sp, #144]
    add     x13, x11, x12
.Lhash_loop:
    cmp     x11, x13
    b.hs    .Lhash_done
    ldrb    w14, [x11], #1
    eor     w10, w10, w14
    mov     w15, #0x0193
    movk    w15, #0x0100, lsl #16
    mul     w10, w10, w15           // FNV-1a modulo 2^32.
    b       .Lhash_loop
.Lhash_done:
    str     w10, [sp, #224]         // Hash.
    and     w14, w10, w23           // Initial slot.
    str     w14, [sp, #228]
    str     wzr, [sp, #120]         // Probe count.
.Lprobe:
    ldr     w14, [sp, #120]
    add     w15, w23, #1
    cmp     w14, w15
    b.hs    .Lselect_404
    ldr     w14, [sp, #228]
    uxtw    x15, w14
    lsl     x15, x15, #3
    add     x15, x21, x15
    ldr     w16, [x15]
    ldr     w17, [x15, #4]
    cbz     w17, .Lselect_404
    ldr     w18, [sp, #224]
    cmp     w16, w18
    b.ne    .Lprobe_next
    // Path record must lie after both fixed tables and fit the blob.
    ldr     x9, [sp, #112]
    uxtw    x10, w17
    cmp     x10, x9
    b.lo    .Ltable
    ldr     x11, [sp, #104]
    sub     x12, x11, #4
    cmp     x10, x12
    b.hi    .Ltable
    add     x13, x21, x10
    // Path records are byte-packed and may be unaligned. Decode little-endian
    // 16-bit fields explicitly for strict-alignment CPUs.
    ldrb    w14, [x13]
    ldrb    w15, [x13, #1]
    orr     w14, w14, w15, lsl #8   // Response index.
    ldrb    w15, [x13, #2]
    ldrb    w16, [x13, #3]
    orr     w15, w15, w16, lsl #8   // Path byte count.
    cmp     w14, w24
    b.hs    .Ltable
    cbz     w15, .Ltable
    cmp     w15, #K18_HTTP_MAX_PATH
    b.hi    .Ltable
    add     x16, x10, #4
    uxtw    x17, w15
    adds    x18, x16, x17
    b.cs    .Ltable
    cmp     x18, x11
    b.hi    .Ltable
    ldr     x9, [sp, #144]
    cmp     x9, x17
    b.ne    .Lprobe_next
    ldr     x9, [sp, #136]
    add     x10, x21, x16
    mov     w11, wzr
.Lpath_compare:
    cmp     w11, w15
    b.hs    .Lpath_equal
    ldrb    w12, [x9, x11]
    ldrb    w13, [x10, x11]
    cmp     w12, w13
    b.ne    .Lprobe_next
    add     w11, w11, #1
    b       .Lpath_compare
.Lpath_equal:
    mov     w23, w14
    b       .Lpath_selected
.Lprobe_next:
    ldr     w14, [sp, #228]
    add     w14, w14, #1
    and     w14, w14, w23
    str     w14, [sp, #228]
    ldr     w14, [sp, #120]
    add     w14, w14, #1
    str     w14, [sp, #120]
    b       .Lprobe
.Lpath_selected:
    // Prefer Brotli, then gzip, only when the primary record advertises that
    // representation and the request accepts it.
    mov     w0, w23
    bl      .Lresponse
    cbnz    x0, .Ltable
    tst     w4, #K18_HTTP_RESP_COMP_2
    b.eq    .Lchoose_gzip
    ldr     w9, [sp, #192]
    cbz     w9, .Lchoose_gzip
    ldr     w10, [sp, #196]
    cmp     w9, w10
    b.lo    .Lchoose_gzip
    add     w23, w23, #4
    b       .Letag_check
.Lchoose_gzip:
    tst     w4, #K18_HTTP_RESP_COMP_1
    b.eq    .Letag_check
    ldr     w9, [sp, #196]
    cbz     w9, .Letag_check
    add     w23, w23, #2
.Letag_check:
    // Compare If-None-Match only with the selected representation's ETag.
    ldr     x9, [sp, #176]
    cbz     x9, .Lselected
    mov     w0, w23
    bl      .Lresponse
    cbnz    x0, .Ltable
    str     x1, [sp, #200]
    str     x3, [sp, #208]
    // Search each response line directly so lower-case field names work and
    // similarly named fields such as X-ETag cannot act as a substring gate.
    ldr     x10, [sp, #200]
    ldr     x11, [sp, #208]
    add     x12, x10, x11
.Letag_scan:
    cmp     x10, x12
    b.hs    .Lselected
    mov     x13, x10
    adr     x14, .Letag_prefix
    mov     w15, #6
.Letag_prefix_compare:
    cbz     w15, .Letag_found
    cmp     x13, x12
    b.hs    .Lselected
    ldrb    w16, [x13], #1
    ldrb    w17, [x14], #1
    cmp     w16, #'A'
    b.lo    .Letag_lhs_folded
    cmp     w16, #'Z'
    b.hi    .Letag_lhs_folded
    add     w16, w16, #32
.Letag_lhs_folded:
    cmp     w17, #'A'
    b.lo    .Letag_rhs_folded
    cmp     w17, #'Z'
    b.hi    .Letag_rhs_folded
    add     w17, w17, #32
.Letag_rhs_folded:
    cmp     w16, w17
    b.ne    .Letag_advance
    sub     w15, w15, #1
    b       .Letag_prefix_compare
.Letag_advance:
    add     x10, x10, #1
    b       .Letag_scan
.Letag_found:
    // A field name must begin at the start of a line. This prevents a
    // substring such as X-ETag from being treated as the ETag field.
    sub     x9, x13, #7
    ldrb    w9, [x9]
    cmp     w9, #10
    b.ne    .Letag_advance
.Letag_line_start:
    mov     x14, x13
.Letag_value_end:
    cmp     x14, x12
    b.hs    .Lselected
    ldrb    w15, [x14]
    cmp     w15, #13
    b.eq    .Letag_value_ready
    add     x14, x14, #1
    b       .Letag_value_end
.Letag_value_ready:
    ldr     x16, [sp, #176]
    ldr     x17, [sp, #184]
    sub     x18, x14, x13
    cmp     x17, x18
    b.ne    .Lselected
    mov     x9, xzr
.Letag_compare:
    cmp     x9, x17
    b.hs    .Letag_match
    ldrb    w10, [x16, x9]
    ldrb    w11, [x13, x9]
    cmp     w10, w11
    b.ne    .Lselected
    add     x9, x9, #1
    b       .Letag_compare
.Letag_match:
    add     x0, x14, #2             // Continue after this ETag line.
    mov     x1, x12                 // End of selected response.
    bl      .Lhas_duplicate_etag
    cbnz    w0, .Lselected
    add     w23, w23, #1
    mov     w9, #K18_HTTP_OUT_NOT_MODIFIED
    str     w9, [sp, #216]
    b       .Lselected

.Lselect_405:
    ldrh    w23, [x22, #K18_HTTP_SITE_A405]
    b       .Lselected
.Lbad_request:
    ldrh    w23, [x22, #K18_HTTP_SITE_A400]
    b       .Lselected
.Lselect_404:
    ldrh    w23, [x22, #K18_HTTP_SITE_A404]
.Lselected:
    mov     w0, w23
    bl      .Lresponse
    cbnz    x0, .Ltable
    // Final descriptor assembly and return tuple.
    str     w23, [x26, #K18_HTTP_OUT_ID]
    ldr     w9, [sp, #216]
    str     w9, [x26, #K18_HTTP_OUT_FLAGS]
    str     x1, [x26, #K18_HTTP_OUT_POINTER]
    str     w2, [x26, #K18_HTTP_OUT_TOTAL]
    str     w3, [x26, #K18_HTTP_OUT_HEAD]
    mov     w9, w2
    mov     w10, w3
    cmp     w27, #1
    b.ne    .Lsend_body
    mov     w9, w3
    mov     w10, wzr
    ldr     w11, [x26, #K18_HTTP_OUT_FLAGS]
    orr     w11, w11, #K18_HTTP_OUT_HEAD_ONLY
    str     w11, [x26, #K18_HTTP_OUT_FLAGS]
.Lsend_body:
    str     w9, [x26, #K18_HTTP_OUT_SEND]
    sub     w10, w2, w3
    cmp     w27, #1
    csel    w10, wzr, w10, eq
    str     w10, [x26, #K18_HTTP_OUT_BODY]
    tst     w4, #K18_HTTP_RESP_CLOSE
    b.eq    .Loutput_flags
    ldr     w9, [x26, #K18_HTTP_OUT_FLAGS]
    orr     w9, w9, #K18_HTTP_OUT_CLOSE
    str     w9, [x26, #K18_HTTP_OUT_FLAGS]
.Loutput_flags:
    mov     x0, #K18_HTTP_OK
    ldr     x1, [x26, #K18_HTTP_OUT_POINTER]
    ldr     w2, [x26, #K18_HTTP_OUT_SEND]
    b       .Lreturn
.Larg:
    mov     x0, #K18_HTTP_ERR_ARGUMENT
    b       .Lreturn
.Lbounds:
    mov     x0, #K18_HTTP_ERR_BOUNDS
    b       .Lreturn
.Ltable:
    mov     x0, #K18_HTTP_ERR_TABLE
.Lreturn:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret

// Lookup/validate response ID in w0. Returns x0 status, x1 response pointer,
// x2 total bytes, x3 head bytes, w4 response flags.
.Lresponse:
    cmp     w0, w24
    b.hs    .Lresponse_error
    lsl     x9, x0, #4
    add     x9, x9, x25
    ldr     x10, [x22, #K18_HTTP_SITE_BASE]
    add     x10, x10, x9
    ldr     w11, [x10, #K18_HTTP_RESP_OFFSET]
    ldr     w12, [x10, #K18_HTTP_RESP_TOTAL]
    ldr     w13, [x10, #K18_HTTP_RESP_HEAD]
    ldr     w14, [x10, #K18_HTTP_RESP_FLAGS]
    ldr     x15, [x22, #K18_HTTP_SITE_LENGTH]
    add     x16, x25, x24, lsl #4
    uxtw    x11, w11
    cmp     x11, x16
    b.lo    .Lresponse_error
    cmp     w13, w12
    b.hi    .Lresponse_error
    add     x17, x11, x12
    cmp     x17, x11
    b.lo    .Lresponse_error
    cmp     x17, x15
    b.hi    .Lresponse_error
    ldr     x1, [x22, #K18_HTTP_SITE_BASE]
    add     x1, x1, x11
    mov     x2, x12
    mov     x3, x13
    mov     w4, w14
    mov     x0, #K18_HTTP_OK
    ret
.Lresponse_error:
    mov     x0, #K18_HTTP_ERR_TABLE
    ret

// ASCII case-insensitive equality: x10 bytes vs x12 constant of w13 bytes.
// Returns w0=0 when equal, nonzero otherwise.
.Lcasecmp:
    mov     w14, wzr
.Lcasecmp_loop:
    cmp     w14, w13
    b.hs    .Lcasecmp_equal
    ldrb    w15, [x10, x14]
    ldrb    w16, [x12, x14]
    cmp     w15, #'A'
    b.lo    .Lcasecmp_lhs_done
    cmp     w15, #'Z'
    b.hi    .Lcasecmp_lhs_done
    add     w15, w15, #32
.Lcasecmp_lhs_done:
    cmp     w16, #'A'
    b.lo    .Lcasecmp_rhs_done
    cmp     w16, #'Z'
    b.hi    .Lcasecmp_rhs_done
    add     w16, w16, #32
.Lcasecmp_rhs_done:
    cmp     w15, w16
    b.ne    .Lcasecmp_not_equal
    add     w14, w14, #1
    b       .Lcasecmp_loop
.Lcasecmp_equal:
    mov     w0, wzr
    ret
.Lcasecmp_not_equal:
    mov     w0, #1
    ret

// Look for another exact ETag field before the response header terminator.
// x0 starts at the line after the candidate field; x1 is response end.
.Lhas_duplicate_etag:
    mov     x10, x0
    mov     x11, x1
.Ldup_etag_line:
    cmp     x10, x11
    b.hs    .Ldup_etag_no
    sub     x9, x11, x10
    cmp     x9, #2
    b.lo    .Ldup_etag_no
    ldrb    w9, [x10]
    cmp     w9, #13
    b.ne    .Ldup_etag_compare
    ldrb    w9, [x10, #1]
    cmp     w9, #10
    b.eq    .Ldup_etag_no          // End of response headers.
.Ldup_etag_compare:
    sub     x9, x11, x10
    cmp     x9, #6
    b.lo    .Ldup_etag_scan_line
    mov     x13, x10
    adr     x14, .Letag_prefix
    mov     w15, #6
.Ldup_etag_cmp_loop:
    ldrb    w16, [x13], #1
    ldrb    w17, [x14], #1
    cmp     w16, #'A'
    b.lo    .Ldup_lhs_folded
    cmp     w16, #'Z'
    b.hi    .Ldup_lhs_folded
    add     w16, w16, #32
.Ldup_lhs_folded:
    cmp     w17, #'A'
    b.lo    .Ldup_rhs_folded
    cmp     w17, #'Z'
    b.hi    .Ldup_rhs_folded
    add     w17, w17, #32
.Ldup_rhs_folded:
    cmp     w16, w17
    b.ne    .Ldup_etag_scan_line
    subs    w15, w15, #1
    b.ne    .Ldup_etag_cmp_loop
    b       .Ldup_etag_yes
.Ldup_etag_scan_line:
    cmp     x10, x11
    b.hs    .Ldup_etag_no
    ldrb    w9, [x10]
    cmp     w9, #13
    b.eq    .Ldup_etag_cr
    add     x10, x10, #1
    b       .Ldup_etag_scan_line
.Ldup_etag_cr:
    add     x10, x10, #1
    cmp     x10, x11
    b.hs    .Ldup_etag_no
    ldrb    w9, [x10]
    cmp     w9, #10
    b.ne    .Ldup_etag_no
    add     x10, x10, #1
    b       .Ldup_etag_line
.Ldup_etag_yes:
    mov     w0, #1
    ret
.Ldup_etag_no:
    mov     w0, wzr
    ret

// Bounded substring search: x10 bytes of x11 length, needle x12 of w13 len.
.Lparse_accept_encoding:
    add     x10, x0, x1
    mov     x9, x0
    mov     w11, wzr                // br q in thousandths.
    mov     w12, wzr                // gzip q in thousandths.
.Lae_item_start:
    cmp     x9, x10
    b.hs    .Lae_success
.Lae_skip_ows:
    cmp     x9, x10
    b.hs    .Lae_invalid
    ldrb    w17, [x9]
    cmp     w17, #' '
    b.eq    .Lae_skip_one
    cmp     w17, #9
    b.ne    .Lae_token_start
.Lae_skip_one:
    add     x9, x9, #1
    b       .Lae_skip_ows
.Lae_token_start:
    mov     x13, x9
.Lae_token_scan:
    cmp     x9, x10
    b.hs    .Lae_token_done
    ldrb    w17, [x9]
    cmp     w17, #';'
    b.eq    .Lae_token_done
    cmp     w17, #','
    b.eq    .Lae_token_done
    cmp     w17, #' '
    b.eq    .Lae_token_done
    cmp     w17, #9
    b.eq    .Lae_token_done
    add     x9, x9, #1
    b       .Lae_token_scan
.Lae_token_done:
    sub     x14, x9, x13           // coding token length.
    cbz     x14, .Lae_invalid
    mov     w18, wzr                // 1 = br, 2 = gzip, 0 = other.
    cmp     x14, #2
    b.ne    .Lae_check_gzip
    ldrb    w17, [x13]
    orr     w17, w17, #32
    cmp     w17, #'b'
    b.ne    .Lae_check_gzip
    ldrb    w17, [x13, #1]
    orr     w17, w17, #32
    cmp     w17, #'r'
    b.ne    .Lae_check_gzip
    mov     w18, #1
    b       .Lae_after_token
.Lae_check_gzip:
    cmp     x14, #4
    b.ne    .Lae_after_token
    ldrb    w17, [x13]
    orr     w17, w17, #32
    cmp     w17, #'g'
    b.ne    .Lae_after_token
    ldrb    w17, [x13, #1]
    orr     w17, w17, #32
    cmp     w17, #'z'
    b.ne    .Lae_after_token
    ldrb    w17, [x13, #2]
    orr     w17, w17, #32
    cmp     w17, #'i'
    b.ne    .Lae_after_token
    ldrb    w17, [x13, #3]
    orr     w17, w17, #32
    cmp     w17, #'p'
    b.ne    .Lae_after_token
    mov     w18, #2
.Lae_after_token:
    mov     w15, #1000              // default q-value.
.Lae_skip_param_ows:
    cmp     x9, x10
    b.hs    .Lae_store_item
    ldrb    w17, [x9]
    cmp     w17, #' '
    b.eq    .Lae_param_ows_one
    cmp     w17, #9
    b.ne    .Lae_param_start
.Lae_param_ows_one:
    add     x9, x9, #1
    b       .Lae_skip_param_ows
.Lae_param_start:
    cmp     w17, #','
    b.eq    .Lae_store_item
    cmp     w17, #';'
    b.ne    .Lae_invalid
    add     x9, x9, #1
.Lae_param_ows:
    cmp     x9, x10
    b.hs    .Lae_invalid
    ldrb    w17, [x9]
    cmp     w17, #' '
    b.eq    .Lae_param_ows_one
    cmp     w17, #9
    b.eq    .Lae_param_ows_one
    orr     w17, w17, #32
    cmp     w17, #'q'
    b.ne    .Lae_invalid
    add     x9, x9, #1
    cmp     x9, x10
    b.hs    .Lae_invalid
    ldrb    w17, [x9], #1
    cmp     w17, #'='
    b.ne    .Lae_invalid
.Lae_q_ows:
    cmp     x9, x10
    b.hs    .Lae_invalid
    ldrb    w17, [x9]
    cmp     w17, #' '
    b.eq    .Lae_q_ows_one
    cmp     w17, #9
    b.ne    .Lae_q_start
.Lae_q_ows_one:
    add     x9, x9, #1
    b       .Lae_q_ows
.Lae_q_start:
    ldrb    w17, [x9], #1
    cmp     w17, #'0'
    b.eq    .Lae_q_zero
    cmp     w17, #'1'
    b.ne    .Lae_invalid
    mov     w15, #1000
    mov     w16, wzr                // q=1 permits only zero fraction digits.
    b       .Lae_q_decimal
.Lae_q_zero:
    mov     w15, wzr
    mov     w16, wzr
.Lae_q_decimal:
    cmp     x9, x10
    b.hs    .Lae_q_done
    ldrb    w17, [x9]
    cmp     w17, #'.'
    b.ne    .Lae_q_done
    add     x9, x9, #1
.Lae_q_digits:
    cmp     x9, x10
    b.hs    .Lae_q_done
    ldrb    w17, [x9]
    cmp     w17, #' '
    b.eq    .Lae_q_done
    cmp     w17, #9
    b.eq    .Lae_q_done
    cmp     w17, #','
    b.eq    .Lae_q_done
    cmp     w17, #'0'
    b.lo    .Lae_invalid
    cmp     w17, #'9'
    b.hi    .Lae_invalid
    cmp     w16, #3
    b.hs    .Lae_invalid
    sub     w17, w17, #'0'
    cbz     w16, .Lae_q_digit_first
    cmp     w16, #1
    b.eq    .Lae_q_digit_second
    b       .Lae_q_digit_third
.Lae_q_digit_first:
    cmp     w15, #1000
    b.eq    .Lae_q_first_one
    add     w15, w15, w17, lsl #6
    add     w15, w15, w17, lsl #5
    add     w15, w15, w17, lsl #2
    b       .Lae_q_digit_count
.Lae_q_first_one:
    cbnz    w17, .Lae_invalid
    b       .Lae_q_digit_count
.Lae_q_digit_second:
    cmp     w15, #1000
    b.eq    .Lae_q_second_one
    add     w15, w15, w17, lsl #3
    add     w15, w15, w17, lsl #1
    b       .Lae_q_digit_count
.Lae_q_second_one:
    cbnz    w17, .Lae_invalid
    b       .Lae_q_digit_count
.Lae_q_digit_third:
    cmp     w15, #1000
    b.eq    .Lae_q_third_one
    add     w15, w15, w17
    b       .Lae_q_digit_count
.Lae_q_third_one:
    cbnz    w17, .Lae_invalid
.Lae_q_digit_count:
    add     w16, w16, #1
    add     x9, x9, #1
    b       .Lae_q_digits
.Lae_q_done:
    b       .Lae_skip_param_ows
.Lae_store_item:
    cbz     w18, .Lae_item_delimiter
    cmp     w18, #1
    csel    w11, w15, w11, eq
    cmp     w18, #2
    csel    w12, w15, w12, eq
.Lae_item_delimiter:
    cmp     x9, x10
    b.hs    .Lae_success
    ldrb    w17, [x9], #1
    cmp     w17, #','
    b.ne    .Lae_invalid
    b       .Lae_item_start
.Lae_success:
    mov     w0, w11
    mov     w1, w12
    mov     w2, wzr
    ret
.Lae_invalid:
    mov     w0, wzr
    mov     w1, wzr
    mov     w2, #1
    ret

.Lcontains:
    cbz     w13, .Lcontains_yes
    cmp     x11, x13
    b.lo    .Lcontains_no
    sub     x14, x11, x13
    mov     x15, xzr
.Lcontains_outer:
    cmp     x15, x14
    b.hi    .Lcontains_no
    mov     w16, wzr
.Lcontains_inner:
    cmp     w16, w13
    b.hs    .Lcontains_yes
    ldrb    w17, [x10, x15]
    ldrb    w18, [x12, x16]
    cmp     w17, w18
    b.ne    .Lcontains_next
    add     x15, x15, #1
    add     w16, w16, #1
    b       .Lcontains_inner
.Lcontains_next:
    sub     x15, x15, w16, uxtw
    add     x15, x15, #1
    b       .Lcontains_outer
.Lcontains_yes:
    mov     w0, #1
    ret
.Lcontains_no:
    mov     w0, wzr
    ret

// Bounded comma-list token match. Needle must have comma/OWS boundaries;
// this keeps "xbr" and q=0.5 from matching "br" and q=0 respectively.
.Lcontains_token:
    cbz     w13, .Ltoken_no
    cmp     x11, x13
    b.lo    .Ltoken_no
    sub     x14, x11, x13
    mov     x15, xzr
.Ltoken_outer:
    cmp     x15, x14
    b.hi    .Ltoken_no
    mov     w16, wzr
.Ltoken_inner:
    cmp     w16, w13
    b.hs    .Ltoken_boundary
    ldrb    w17, [x10, x15]
    ldrb    w18, [x12, x16]
    cmp     w17, w18
    b.ne    .Ltoken_next
    add     x15, x15, #1
    add     w16, w16, #1
    b       .Ltoken_inner
.Ltoken_boundary:
    // x15 now points just after the candidate token.
    sub     x9, x15, x13
    cbz     x9, .Ltoken_left_ok
    sub     x17, x9, #1
    ldrb    w17, [x10, x17]
    cmp     w17, #','
    b.eq    .Ltoken_left_ok
    cmp     w17, #' '
    b.eq    .Ltoken_left_ok
    cmp     w17, #9
    b.ne    .Ltoken_next
.Ltoken_left_ok:
    cmp     x15, x11
    b.hs    .Ltoken_yes
    ldrb    w17, [x10, x15]
    cmp     w17, #','
    b.eq    .Ltoken_yes
    cmp     w17, #' '
    b.eq    .Ltoken_yes
    cmp     w17, #9
    b.eq    .Ltoken_yes
    cmp     w17, #';'
    b.eq    .Ltoken_yes
    b       .Ltoken_next
.Ltoken_next:
    sub     x15, x15, w16, uxtw
    add     x15, x15, #1
    b       .Ltoken_outer
.Ltoken_yes:
    mov     w0, #1
    ret
.Ltoken_no:
    mov     w0, wzr
    ret

// Validate a nonempty DNS-style reg-name with optional numeric port, or a
// bracketed IPv6 literal with optional numeric port. x0=start, x1=end.
.Lvalidate_host:
    cmp     x0, x1
    b.hs    .Lhost_invalid
    mov     x10, x0
    mov     x11, x1
    ldrb    w9, [x10]
    cmp     w9, #'['
    b.eq    .Lhost_ipv6
    mov     x12, x10                // Current DNS label start.
    mov     w13, wzr                // Current DNS label length.
    mov     w16, wzr                // Total DNS name length.
.Lhost_dns_loop:
    cmp     x10, x11
    b.hs    .Lhost_dns_end
    ldrb    w9, [x10]
    cmp     w9, #':'
    b.eq    .Lhost_dns_port
    cmp     w9, #'.'
    b.eq    .Lhost_dns_dot
    cmp     w9, #'-'
    b.eq    .Lhost_dns_hyphen
    cmp     w9, #'0'
    b.lo    .Lhost_dns_alpha
    cmp     w9, #'9'
    b.ls    .Lhost_dns_alnum
.Lhost_dns_alpha:
    cmp     w9, #'A'
    b.lo    .Lhost_invalid
    cmp     w9, #'Z'
    b.ls    .Lhost_dns_alnum
    cmp     w9, #'a'
    b.lo    .Lhost_invalid
    cmp     w9, #'z'
    b.hi    .Lhost_invalid
.Lhost_dns_alnum:
    add     w13, w13, #1
    cmp     w13, #63
    b.hi    .Lhost_invalid
    add     w16, w16, #1
    cmp     w16, #253
    b.hi    .Lhost_invalid
    add     x10, x10, #1
    b       .Lhost_dns_loop
.Lhost_dns_hyphen:
    cbz     w13, .Lhost_invalid
    add     w13, w13, #1
    cmp     w13, #63
    b.hi    .Lhost_invalid
    add     w16, w16, #1
    cmp     w16, #253
    b.hi    .Lhost_invalid
    add     x10, x10, #1
    b       .Lhost_dns_loop
.Lhost_dns_dot:
    cbz     w13, .Lhost_invalid
    sub     x9, x10, #1
    ldrb    w9, [x9]
    cmp     w9, #'-'
    b.eq    .Lhost_invalid
    add     w16, w16, #1
    cmp     w16, #253
    b.hi    .Lhost_invalid
    add     x10, x10, #1
    mov     x12, x10
    mov     w13, wzr
    b       .Lhost_dns_loop
.Lhost_dns_port:
    cbz     w13, .Lhost_invalid
    sub     x9, x10, #1
    ldrb    w9, [x9]
    cmp     w9, #'-'
    b.eq    .Lhost_invalid
    add     x10, x10, #1
    b       .Lhost_port_parse
.Lhost_dns_end:
    cbz     w13, .Lhost_invalid
    sub     x9, x10, #1
    ldrb    w9, [x9]
    cmp     w9, #'-'
    b.eq    .Lhost_invalid
    b       .Lhost_valid
.Lhost_port_parse:
    mov     w14, wzr                // Port value.
    mov     w15, wzr                // Port digit count.
.Lhost_port_loop:
    cmp     x10, x11
    b.hs    .Lhost_port_done
    ldrb    w9, [x10]
    cmp     w9, #'0'
    b.lo    .Lhost_invalid
    cmp     w9, #'9'
    b.hi    .Lhost_invalid
    sub     w9, w9, #'0'
    mov     w16, #6553
    cmp     w14, w16
    b.hi    .Lhost_invalid
    b.lo    .Lhost_port_accumulate
    cmp     w9, #5
    b.hi    .Lhost_invalid
.Lhost_port_accumulate:
    mov     w16, #10
    madd    w14, w14, w16, w9
    add     w15, w15, #1
    cmp     w15, #5
    b.hi    .Lhost_invalid
    add     x10, x10, #1
    b       .Lhost_port_loop
.Lhost_port_done:
    cbz     w15, .Lhost_invalid
    cbz     w14, .Lhost_invalid
    b       .Lhost_valid

.Lhost_ipv6:
    add     x10, x10, #1
    mov     x12, x10                // IPv6 content start.
.Lhost_ipv6_find_end:
    cmp     x10, x11
    b.hs    .Lhost_invalid
    ldrb    w9, [x10]
    cmp     w9, #']'
    b.eq    .Lhost_ipv6_end_found
    add     x10, x10, #1
    b       .Lhost_ipv6_find_end
.Lhost_ipv6_end_found:
    mov     x14, x10                // Closing bracket.
    mov     x13, x12
    mov     w15, wzr                // Number of explicit groups.
    mov     w16, wzr                // Compression marker.
    cmp     x13, x14
    b.hs    .Lhost_invalid
    ldrb    w9, [x13]
    cmp     w9, #':'
    b.ne    .Lhost_ipv6_group
    add     x9, x13, #1
    cmp     x9, x14
    b.hs    .Lhost_invalid
    ldrb    w9, [x9]
    cmp     w9, #':'
    b.ne    .Lhost_invalid
    mov     w16, #1
    add     x13, x13, #2
.Lhost_ipv6_group:
    cmp     x13, x14
    b.hs    .Lhost_ipv6_count_check
    mov     x18, x13                // Start of current IPv6 component.
    mov     w17, wzr                // Hex digits in this group.
.Lhost_ipv6_hex_loop:
    cmp     x13, x14
    b.hs    .Lhost_ipv6_hex_done
    ldrb    w9, [x13]
    cmp     w9, #'.'
    b.eq    .Lhost_ipv6_ipv4
    cmp     w9, #':'
    b.eq    .Lhost_ipv6_hex_done
    cmp     w9, #'0'
    b.lo    .Lhost_ipv6_hex_alpha
    cmp     w9, #'9'
    b.ls    .Lhost_ipv6_hex_char
.Lhost_ipv6_hex_alpha:
    orr     w9, w9, #32
    cmp     w9, #'a'
    b.lo    .Lhost_invalid
    cmp     w9, #'f'
    b.hi    .Lhost_invalid
.Lhost_ipv6_hex_char:
    add     w17, w17, #1
    cmp     w17, #4
    b.hi    .Lhost_invalid
    add     x13, x13, #1
    b       .Lhost_ipv6_hex_loop
.Lhost_ipv6_ipv4:
    // An embedded IPv4 dotted quad is allowed only as the final 32 bits.
    mov     x13, x18
    mov     w8, wzr                 // Completed IPv4 octets.
.Lhost_ipv4_octet:
    mov     w17, wzr                // Octet value.
    mov     w7, wzr                 // Octet digit count.
.Lhost_ipv4_digits:
    cmp     x13, x14
    b.hs    .Lhost_ipv4_end_octet
    ldrb    w9, [x13]
    cmp     w9, #'.'
    b.eq    .Lhost_ipv4_dot
    cmp     w9, #'0'
    b.lo    .Lhost_ipv4_end_octet
    cmp     w9, #'9'
    b.hi    .Lhost_ipv4_end_octet
    cmp     w7, #3
    b.hs    .Lhost_invalid
    mov     w6, #10
    sub     w9, w9, #'0'
    madd    w17, w17, w6, w9
    cmp     w17, #255
    b.hi    .Lhost_invalid
    add     w7, w7, #1
    add     x13, x13, #1
    b       .Lhost_ipv4_digits
.Lhost_ipv4_dot:
    cbz     w7, .Lhost_invalid
    cmp     w7, #1
    b.eq    .Lhost_ipv4_dot_accept
    // Reject octal-looking multi-digit octets.
    sub     x9, x13, w7, uxtw
    ldrb    w9, [x9]
    cmp     w9, #'0'
    b.eq    .Lhost_invalid
.Lhost_ipv4_dot_accept:
    cmp     w8, #3
    b.hs    .Lhost_invalid
    add     w8, w8, #1
    add     x13, x13, #1
    b       .Lhost_ipv4_octet
.Lhost_ipv4_end_octet:
    cbz     w7, .Lhost_invalid
    cmp     w7, #1
    b.eq    .Lhost_ipv4_end_accept
    sub     x9, x13, w7, uxtw
    ldrb    w9, [x9]
    cmp     w9, #'0'
    b.eq    .Lhost_invalid
.Lhost_ipv4_end_accept:
    cmp     w8, #3
    b.ne    .Lhost_invalid
    cmp     x13, x14
    b.ne    .Lhost_invalid
    add     w15, w15, #2
    cmp     w15, #8
    b.hi    .Lhost_invalid
    b       .Lhost_ipv6_count_check
.Lhost_ipv6_hex_done:
    cbz     w17, .Lhost_invalid
    add     w15, w15, #1
    cmp     w15, #8
    b.hi    .Lhost_invalid
    cmp     x13, x14
    b.hs    .Lhost_ipv6_count_check
    add     x13, x13, #1           // Consume group separator.
    cmp     x13, x14
    b.hs    .Lhost_invalid         // A single trailing colon is invalid.
    ldrb    w9, [x13]
    cmp     w9, #':'
    b.ne    .Lhost_ipv6_group
    cbnz    w16, .Lhost_invalid
    mov     w16, #1
    add     x13, x13, #1           // Consume second colon.
    b       .Lhost_ipv6_group
.Lhost_ipv6_count_check:
    cbz     w16, .Lhost_ipv6_exact_eight
    cmp     w15, #8
    b.hs    .Lhost_invalid
    b       .Lhost_ipv6_after
.Lhost_ipv6_exact_eight:
    cmp     w15, #8
    b.ne    .Lhost_invalid
.Lhost_ipv6_after:
    add     x10, x14, #1
    cmp     x10, x11
    b.eq    .Lhost_valid
    ldrb    w9, [x10]
    cmp     w9, #':'
    b.ne    .Lhost_invalid
    add     x10, x10, #1
    b       .Lhost_port_parse
.Lhost_valid:
    mov     w0, wzr
    ret
.Lhost_invalid:
    mov     w0, #1
    ret

.section .rodata.net_http,"a"
.Lhttp11: .ascii "HTTP/1.1"
.Lhost_name: .ascii "Host"
.Laccept_encoding_name: .ascii "Accept-Encoding"
.Lif_none_match_name: .ascii "If-None-Match"
.Lcontent_length_name: .ascii "Content-Length"
.Ltransfer_encoding_name: .ascii "Transfer-Encoding"
.Lbr_token: .ascii "br"
.Lgzip_token: .ascii "gzip"
.Lbr_q_half: .ascii "br;q=0.5"
.Lbr_q_zero_string: .ascii "br;q=0"
.Lgzip_q_zero: .ascii "gzip;q=0"
.Letag_prefix: .ascii "ETag: "

.section .note.GNU-stack,"",%progbits
