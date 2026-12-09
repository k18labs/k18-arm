// SPDX-License-Identifier: Apache-2.0
#include "tls13_abi.inc"

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    adrp    x9, test_stack_top
    add     x9, x9, :lo12:test_stack_top
    mov     sp, x9

    ldr     x0, =client_hello
    ldr     x1, =client_hello_length
    ldr     x1, [x1]
    ldr     x2, =view
    bl      k18_tls13_client_hello_parse
    cbnz    x0, .Lfail_valid
    ldr     x9, =view
    ldr     w10, [x9, #K18_TLS13_VIEW_MAGIC]
    ldr     w11, =K18_TLS13_VIEW_MAGIC_VALUE
    cmp     w10, w11
    b.ne    .Lfail_valid
    ldrh    w10, [x9, #K18_TLS13_VIEW_FLAGS]
    cmp     w10, #K18_TLS13_COMPLETE_FLAGS
    b.ne    .Lfail_valid
    ldr     x10, [x9, #K18_TLS13_VIEW_SESSION_PTR]
    ldr     x11, =client_hello + 39
    cmp     x10, x11
    b.ne    .Lfail_valid
    ldr     w10, [x9, #K18_TLS13_VIEW_SESSION_LEN]
    cbnz    w10, .Lfail_valid
    ldr     x10, [x9, #K18_TLS13_VIEW_SHARE_PTR]
    ldr     x11, =client_hello + 80
    cmp     x10, x11
    b.ne    .Lfail_valid
    ldr     w10, [x9, #K18_TLS13_VIEW_SHARE_LEN]
    cmp     w10, #32
    b.ne    .Lfail_valid
    ldrh    w10, [x9, #K18_TLS13_VIEW_SUITE]
    mov     w11, #K18_TLS13_CIPHER_AES128_GCM_SHA256
    cmp     w10, w11
    b.ne    .Lfail_valid
    ldrh    w10, [x9, #K18_TLS13_VIEW_EXT_COUNT]
    cmp     w10, #4
    b.ne    .Lfail_valid

    ldr     x0, =client_hello_empty_share
    ldr     x1, =client_hello_empty_share_length
    ldr     x1, [x1]
    ldr     x2, =view
    bl      k18_tls13_client_hello_parse
    cmp     x0, #K18_TLS13_RETRY
    b.ne    .Lfail_retry
    ldr     x9, =view
    ldrh    w10, [x9, #K18_TLS13_VIEW_FLAGS]
    cmp     w10, #K18_TLS13_REQUIRED_FLAGS
    b.ne    .Lfail_retry
    ldr     x10, [x9, #K18_TLS13_VIEW_SHARE_PTR]
    cbnz    x10, .Lfail_retry

    // RFC 9846 §9.2 requires key_share when supported_groups is present.
    ldr     x0, =client_hello_no_share
    ldr     x1, =client_hello_no_share_length
    ldr     x1, [x1]
    ldr     x2, =view
    bl      k18_tls13_client_hello_parse
    cmp     x0, #K18_TLS13_ERR_UNSUPPORTED
    b.ne    .Lfail_retry

    // A malformed input must not partially overwrite a caller view.
    ldr     x9, =view
    mov     x10, #0x5a5a
    movk    x10, #0x5a5a, lsl #16
    movk    x10, #0x5a5a, lsl #32
    movk    x10, #0x5a5a, lsl #48
    mov     x11, #8
.Lfill_sentinel:
    str     x10, [x9], #8
    subs    x11, x11, #1
    b.ne    .Lfill_sentinel
    ldr     x0, =client_hello_bad_version
    ldr     x1, =client_hello_bad_version_length
    ldr     x1, [x1]
    ldr     x2, =view
    bl      k18_tls13_client_hello_parse
    cmp     x0, #K18_TLS13_ERR_UNSUPPORTED
    b.ne    .Lfail_bad_status
    ldr     x9, =view
    mov     x10, #0x5a5a
    movk    x10, #0x5a5a, lsl #16
    movk    x10, #0x5a5a, lsl #32
    movk    x10, #0x5a5a, lsl #48
    mov     x11, #8
.Lcheck_sentinel:
    ldr     x12, [x9], #8
    cmp     x12, x10
    b.ne    .Lfail_bad_sentinel
    subs    x11, x11, #1
    b.ne    .Lcheck_sentinel

    // Declared handshake body length must exactly match the supplied span.
    ldr     x9, =client_hello
    ldr     x10, =work_hello
    ldr     x11, =client_hello_length
    ldr     x11, [x11]
.Lcopy_bad_length:
    cbz     x11, .Lcopied_bad_length
    ldrb    w12, [x9], #1
    strb    w12, [x10], #1
    sub     x11, x11, #1
    b       .Lcopy_bad_length
.Lcopied_bad_length:
    ldr     x9, =work_hello
    mov     w10, #0x6b
    strb    w10, [x9, #3]            // 0x6b versus the actual 0x6c body.
    ldr     x0, =work_hello
    ldr     x1, =client_hello_length
    ldr     x1, [x1]
    ldr     x2, =view
    bl      k18_tls13_client_hello_parse
    cmp     x0, #K18_TLS13_ERR_LENGTH
    b.ne    .Lfail_bad_length

    // A duplicate supported_versions extension is rejected before use.
    ldr     x9, =client_hello
    ldr     x10, =work_hello
    ldr     x11, =client_hello_length
    ldr     x11, [x11]
.Lcopy_duplicate:
    cbz     x11, .Lcopied_duplicate
    ldrb    w12, [x9], #1
    strb    w12, [x10], #1
    sub     x11, x11, #1
    b       .Lcopy_duplicate
.Lcopied_duplicate:
    ldr     x9, =work_hello
    mov     w10, #0
    strb    w10, [x9, #54]           // Second extension type = 0x002b.
    mov     w10, #0x2b
    strb    w10, [x9, #55]
    ldr     x0, =work_hello
    ldr     x1, =client_hello_length
    ldr     x1, [x1]
    ldr     x2, =view
    bl      k18_tls13_client_hello_parse
    cmp     x0, #K18_TLS13_ERR_FORMAT
    b.ne    .Lfail_duplicate

    // X25519 key_exchange must contain exactly 32 bytes.
    ldr     x9, =client_hello
    ldr     x10, =work_hello
    ldr     x11, =client_hello_length
    ldr     x11, [x11]
.Lcopy_bad_share:
    cbz     x11, .Lcopied_bad_share
    ldrb    w12, [x9], #1
    strb    w12, [x10], #1
    sub     x11, x11, #1
    b       .Lcopy_bad_share
.Lcopied_bad_share:
    ldr     x9, =work_hello
    mov     w10, #31
    strb    w10, [x9, #79]           // Keep framing, make share length invalid.
    ldr     x0, =work_hello
    ldr     x1, =client_hello_length
    ldr     x1, [x1]
    ldr     x2, =view
    bl      k18_tls13_client_hello_parse
    cmp     x0, #K18_TLS13_ERR_FORMAT
    b.ne    .Lfail_bad_share

    // Both the supplied span and the configured handshake cap are enforced.
    ldr     x0, =client_hello
    mov     x1, #111
    ldr     x2, =view
    bl      k18_tls13_client_hello_parse
    cmp     x0, #K18_TLS13_ERR_LENGTH
    b.ne    .Lfail_truncated
    ldr     x0, =client_hello
    mov     x1, #(K18_TLS13_MAX_CLIENT_HELLO+5)
    ldr     x2, =view
    bl      k18_tls13_client_hello_parse
    cmp     x0, #K18_TLS13_ERR_LIMIT
    b.ne    .Lfail_limit
    ldr     x0, =work_hello
    ldr     x1, =client_hello_length
    ldr     x1, [x1]
    ldr     x2, =work_hello
    bl      k18_tls13_client_hello_parse
    cmp     x0, #K18_TLS13_ERR_OVERLAP
    b.ne    .Lfail_overlap

    // Session ID length must fit after its length byte before cursor advance.
    ldr     x0, =client_hello_short_session
    ldr     x1, =client_hello_short_session_length
    ldr     x1, [x1]
    ldr     x2, =view
    bl      k18_tls13_client_hello_parse
    cmp     x0, #K18_TLS13_ERR_LENGTH
    b.ne    .Lfail_session_bounds

    // Cipher-suite length must fit in the remaining ClientHello before addition.
    ldr     x0, =client_hello_short_ciphers
    ldr     x1, =client_hello_short_ciphers_length
    ldr     x1, [x1]
    ldr     x2, =view
    bl      k18_tls13_client_hello_parse
    cmp     x0, #K18_TLS13_ERR_LENGTH
    b.ne    .Lfail_cipher_bounds

    // Append standalone PSK mode advertisements to an otherwise valid hello.
    // Keep the handshake and extension-vector lengths consistent in each case.
.macro modes data, expected
    adr     x9, client_hello
    adr     x10, work_hello
    mov     x11, #112
1:  ldrb    w12, [x9], #1
    strb    w12, [x10], #1
    subs    x11, x11, #1
    b.ne    1b
    adr     x9, \data
    mov     x11, #(\data\()_end-\data)
2:  ldrb    w12, [x9], #1
    strb    w12, [x10], #1
    subs    x11, x11, #1
    b.ne    2b
    adr     x0, work_hello
    sub     x1, x10, x0
    sub     w9, w1, #4
    strb    w9, [x0, #3]
    sub     w9, w1, #47
    strb    w9, [x0, #46]
    adr     x2, view
    bl      k18_tls13_client_hello_parse
    cmp     x0, #\expected
    b.ne    .Lfail_bad_status
.endm
    modes valid_modes, K18_TLS13_OK
    modes empty_modes, K18_TLS13_ERR_FORMAT
    modes short_modes, K18_TLS13_ERR_FORMAT
    modes repeated_mode, K18_TLS13_ERR_FORMAT
    modes repeated_modes_extension, K18_TLS13_ERR_FORMAT
    modes actual_psk, K18_TLS13_ERR_UNSUPPORTED
    modes early_data, K18_TLS13_ERR_UNSUPPORTED

    ldr     x1, =pass_message
    ldr     x2, =exit_success
    b       .Lwrite_exit
.Lfail_valid:       ldr x1, =fail_valid_message; b .Lwrite_failure
.Lfail_retry:       ldr x1, =fail_retry_message; b .Lwrite_failure
.Lfail_bad_status:  ldr x1, =fail_bad_status_message; b .Lwrite_failure
.Lfail_bad_sentinel: ldr x1, =fail_bad_sentinel_message; b .Lwrite_failure
.Lfail_bad_length:  ldr x1, =fail_bad_length_message; b .Lwrite_failure
.Lfail_duplicate:   ldr x1, =fail_duplicate_message; b .Lwrite_failure
.Lfail_bad_share:   ldr x1, =fail_bad_share_message; b .Lwrite_failure
.Lfail_truncated:   ldr x1, =fail_truncated_message; b .Lwrite_failure
.Lfail_limit:       ldr x1, =fail_limit_message; b .Lwrite_failure
.Lfail_overlap:     ldr x1, =fail_overlap_message; b .Lwrite_failure
.Lfail_session_bounds: ldr x1, =fail_session_bounds_message; b .Lwrite_failure
.Lfail_cipher_bounds: ldr x1, =fail_cipher_bounds_message; b .Lwrite_failure
.Lwrite_failure:
    ldr     x2, =exit_failure
.Lwrite_exit:
    stp     x1, x2, [sp, #-16]!
    ldr     x1, [sp]
    mov     x0, #4
    hlt     #0xf000
    ldr     x1, [sp, #8]
    add     sp, sp, #16
    mov     x0, #0x20
    hlt     #0xf000
.Lhalt:
    wfe
    b       .Lhalt

.section .rodata,"a"
.global client_hello
client_hello:
    .byte 0x01,0x00,0x00,0x6c
    .byte 0x03,0x03
    .rept 32
    .byte 0x42
    .endr
    .byte 0x00
    .byte 0x00,0x02,0x13,0x01
    .byte 0x01,0x00
    .byte 0x00,0x41
    .byte 0x00,0x2b,0x00,0x03,0x02,0x03,0x04
    .byte 0x00,0x0a,0x00,0x04,0x00,0x02,0x00,0x1d
    .byte 0x00,0x0d,0x00,0x04,0x00,0x02,0x04,0x03
    .byte 0x00,0x33,0x00,0x26,0x00,0x24,0x00,0x1d,0x00,0x20
    .byte 0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42
    .byte 0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42
    .byte 0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42
    .byte 0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42
client_hello_end:
.balign 8
.global client_hello_length
client_hello_length: .quad client_hello_end-client_hello

// A present, empty key_share is eligible for HelloRetryRequest.
client_hello_empty_share:
    .byte 0x01,0x00,0x00,0x48
    .byte 0x03,0x03
    .rept 32
    .byte 0x43
    .endr
    .byte 0x00
    .byte 0x00,0x02,0x13,0x01
    .byte 0x01,0x00
    .byte 0x00,0x1d
    .byte 0x00,0x2b,0x00,0x03,0x02,0x03,0x04
    .byte 0x00,0x0a,0x00,0x04,0x00,0x02,0x00,0x1d
    .byte 0x00,0x0d,0x00,0x04,0x00,0x02,0x04,0x03
    .byte 0x00,0x33,0x00,0x02,0x00,0x00
client_hello_empty_share_end:
.balign 8
client_hello_empty_share_length: .quad client_hello_empty_share_end-client_hello_empty_share

// Same negotiation with the required key_share extension omitted: reject.
client_hello_no_share:
    .byte 0x01,0x00,0x00,0x42
    .byte 0x03,0x03
    .rept 32
    .byte 0x43
    .endr
    .byte 0x00 // session id
    .byte 0x00,0x02,0x13,0x01
    .byte 0x01,0x00
    .byte 0x00,0x17
    .byte 0x00,0x2b,0x00,0x03,0x02,0x03,0x04
    .byte 0x00,0x0a,0x00,0x04,0x00,0x02,0x00,0x1d
    .byte 0x00,0x0d,0x00,0x04,0x00,0x02,0x04,0x03
client_hello_no_share_end:
.balign 8
client_hello_no_share_length: .quad client_hello_no_share_end-client_hello_no_share

client_hello_bad_version:
    .byte 0x01,0x00,0x00,0x42
    .byte 0x03,0x03
    .rept 32
    .byte 0x44
    .endr
    .byte 0x00
    .byte 0x00,0x02,0x13,0x01
    .byte 0x01,0x00
    .byte 0x00,0x17
    .byte 0x00,0x2b,0x00,0x03,0x02,0x03,0x03
    .byte 0x00,0x0a,0x00,0x04,0x00,0x02,0x00,0x1d
    .byte 0x00,0x0d,0x00,0x04,0x00,0x02,0x04,0x03
client_hello_bad_version_end:
.balign 8
client_hello_bad_version_length: .quad client_hello_bad_version_end-client_hello_bad_version

// Minimal malformed vectors for cursor-boundary regression checks.
client_hello_short_session:
    .byte 0x01,0x00,0x00,0x23,0x03,0x03
    .rept 32
    .byte 0x45
    .endr
    .byte 0x01 // Claims one session byte, but the message ends here.
.balign 8
client_hello_short_session_length: .quad 39

client_hello_short_ciphers:
    .byte 0x01,0x00,0x00,0x25,0x03,0x03
    .rept 32
    .byte 0x46
    .endr
    .byte 0x00 // Empty session ID.
    .byte 0x00,0x02 // Claims a two-byte cipher suite with no bytes remaining.
.balign 8
client_hello_short_ciphers_length: .quad 41

valid_modes: .byte 0,45,0,4,3,1,0,0xda
valid_modes_end:
empty_modes: .byte 0,45,0,1,0
empty_modes_end:
short_modes: .byte 0,45,0,2,2,1
short_modes_end:
repeated_mode: .byte 0,45,0,3,2,1,1
repeated_mode_end:
repeated_modes_extension: .byte 0,45,0,2,1,0,0,45,0,2,1,1
repeated_modes_extension_end:
actual_psk: .byte 0,45,0,2,1,1,0,41,0,0
actual_psk_end:
early_data: .byte 0,45,0,2,1,1,0,42,0,0
early_data_end:

pass_message: .asciz "TLS13_PARSE_MODEL_PASS"
fail_valid_message: .asciz "TLS13_PARSE_FAIL_VALID"
fail_retry_message: .asciz "TLS13_PARSE_FAIL_RETRY"
fail_bad_status_message: .asciz "TLS13_PARSE_FAIL_BAD_STATUS"
fail_bad_sentinel_message: .asciz "TLS13_PARSE_FAIL_BAD_SENTINEL"
fail_bad_length_message: .asciz "TLS13_PARSE_FAIL_BAD_LENGTH"
fail_duplicate_message: .asciz "TLS13_PARSE_FAIL_DUPLICATE"
fail_bad_share_message: .asciz "TLS13_PARSE_FAIL_BAD_SHARE"
fail_truncated_message: .asciz "TLS13_PARSE_FAIL_TRUNCATED"
fail_limit_message: .asciz "TLS13_PARSE_FAIL_LIMIT"
fail_overlap_message: .asciz "TLS13_PARSE_FAIL_OVERLAP"
fail_session_bounds_message: .asciz "TLS13_PARSE_FAIL_SESSION_BOUNDS"
fail_cipher_bounds_message: .asciz "TLS13_PARSE_FAIL_CIPHER_BOUNDS"
exit_success: .xword 0x20026, 0
exit_failure: .xword 0x20026, 1

.section .bss,"aw",%nobits
.balign 8
view: .zero K18_TLS13_HS_VIEW_BYTES
work_hello: .zero 128
.Lstack: .zero 4096
test_stack_top:
