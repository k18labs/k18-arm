// SPDX-License-Identifier: Apache-2.0
#include "tls13_abi.inc"

.section .text.tls13_parse,"ax"
.balign 4
.global k18_tls13_client_hello_parse
.type k18_tls13_client_hello_parse,%function
k18_tls13_client_hello_parse:
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]

    mov     x19, x0                  // Complete Handshake ClientHello message.
    mov     x20, x1                  // Exact message bytes.
    mov     x23, x2                  // Caller-owned result view.
    cbz     x19, .Ltls_parse_argument
    cbz     x23, .Ltls_parse_argument
    tst     x23, #7
    b.ne    .Ltls_parse_argument
    cmp     x20, #4
    b.lo    .Ltls_parse_length
    mov     x9, #(K18_TLS13_MAX_CLIENT_HELLO+4)
    cmp     x20, x9
    b.hi    .Ltls_parse_limit
    adds    x22, x19, x20
    b.cs    .Ltls_parse_argument
    adds    x10, x23, #K18_TLS13_HS_VIEW_BYTES
    b.cs    .Ltls_parse_argument
    cmp     x19, x10
    b.hs    .Ltls_parse_disjoint_ok
    cmp     x23, x22
    b.lo    .Ltls_parse_overlap
.Ltls_parse_disjoint_ok:

    ldrb    w9, [x19]
    cmp     w9, #K18_TLS13_CLIENT_HELLO
    b.ne    .Ltls_parse_format
    ldrb    w9, [x19, #1]
    ldrb    w10, [x19, #2]
    ldrb    w11, [x19, #3]
    lsl     w9, w9, #16
    lsl     w10, w10, #8
    orr     w9, w9, w10
    orr     w9, w9, w11
    sub     x10, x20, #4
    cmp     x9, x10
    b.ne    .Ltls_parse_length

    mov     x21, x19
    add     x21, x21, #4
    mov     w24, wzr                // Negotiation flags, written only on success.
    mov     w25, wzr                // Legacy session ID length.
    mov     x26, xzr                // Legacy session ID pointer.
    mov     x27, xzr                // X25519 share pointer.
    mov     w28, wzr                // Extension count.

    sub     x9, x22, x21
    cmp     x9, #35                 // legacy_version + random + session_id length
    b.lo    .Ltls_parse_length
    ldrb    w9, [x21]
    ldrb    w10, [x21, #1]
    cmp     w9, #3
    b.ne    .Ltls_parse_unsupported
    cmp     w10, #3
    b.ne    .Ltls_parse_unsupported
    add     x21, x21, #34           // legacy_version and 32-byte random.
    ldrb    w25, [x21]
    cmp     w25, #32
    b.hi    .Ltls_parse_format
    add     x26, x21, #1
    sub     x9, x22, x26            // Prove the complete session ID is present.
    cmp     x25, x9
    b.hi    .Ltls_parse_length
    add     x21, x26, x25

    sub     x9, x22, x21
    cmp     x9, #2
    b.lo    .Ltls_parse_length
    ldrb    w10, [x21]
    ldrb    w11, [x21, #1]
    lsl     w10, w10, #8
    orr     w10, w10, w11           // Cipher-suite vector length.
    add     x21, x21, #2
    cmp     w10, #2
    b.lo    .Ltls_parse_format
    tst     w10, #1
    b.ne    .Ltls_parse_format
    sub     x9, x22, x21            // Validate before forming the vector end pointer.
    cmp     x10, x9
    b.hi    .Ltls_parse_length
    add     x12, x21, x10
    mov     x11, x21
.Ltls_parse_cipher_loop:
    cmp     x11, x12
    b.hs    .Ltls_parse_cipher_done
    ldrb    w9, [x11]
    ldrb    w13, [x11, #1]
    lsl     w9, w9, #8
    orr     w9, w9, w13
    mov     w13, #K18_TLS13_CIPHER_AES128_GCM_SHA256
    cmp     w9, w13
    b.ne    .Ltls_parse_cipher_next
    orr     w24, w24, #K18_TLS13_FLAG_CIPHER
.Ltls_parse_cipher_next:
    add     x11, x11, #2
    b       .Ltls_parse_cipher_loop
.Ltls_parse_cipher_done:
    cmp     x21, x12
    b.eq    .Ltls_parse_unsupported
    mov     x21, x12
    sub     x9, x22, x21
    cmp     x9, #1
    b.lo    .Ltls_parse_length
    ldrb    w10, [x21]
    cmp     w10, #1                 // TLS 1.3 compression vector is exactly {null}.
    b.ne    .Ltls_parse_unsupported
    add     x21, x21, #1
    cmp     x21, x22
    b.hs    .Ltls_parse_length
    ldrb    w10, [x21]
    cbnz    w10, .Ltls_parse_unsupported
    add     x21, x21, #1
    sub     x9, x22, x21
    cmp     x9, #2
    b.lo    .Ltls_parse_length
    ldrb    w10, [x21]
    ldrb    w11, [x21, #1]
    lsl     w10, w10, #8
    orr     w10, w10, w11
    add     x21, x21, #2
    sub     x9, x22, x21
    cmp     x10, x9
    b.ne    .Ltls_parse_length

    mov     w28, wzr
.Ltls_parse_extension_loop:
    cmp     x21, x22
    b.eq    .Ltls_parse_extensions_done
    sub     x9, x22, x21
    cmp     x9, #4
    b.lo    .Ltls_parse_length
    cmp     w28, #K18_TLS13_MAX_EXTENSIONS
    b.hs    .Ltls_parse_limit
    ldrb    w14, [x21]
    ldrb    w15, [x21, #1]
    lsl     w14, w14, #8
    orr     w14, w14, w15           // Extension type.
    ldrb    w15, [x21, #2]
    ldrb    w9, [x21, #3]
    lsl     w15, w15, #8
    orr     w15, w15, w9            // Extension bytes.
    add     x16, x21, #4            // Extension body.
    sub     x9, x22, x16
    cmp     x15, x9
    b.hi    .Ltls_parse_length
    add     x17, x16, x15           // Extension end.

    // Reject duplicate extension IDs using a bounded 64-entry stack ledger.
    mov     x10, xzr
    add     x11, sp, #96
.Ltls_parse_ext_duplicate_loop:
    cmp     w10, w28
    b.hs    .Ltls_parse_ext_unique
    ldrh    w9, [x11, x10, lsl #1]
    cmp     w9, w14
    b.eq    .Ltls_parse_format
    add     x10, x10, #1
    b       .Ltls_parse_ext_duplicate_loop
.Ltls_parse_ext_unique:
    strh    w14, [x11, x10, lsl #1]
    add     w28, w28, #1

    cmp     w14, #43                // supported_versions
    b.eq    .Ltls_parse_supported_versions
    cmp     w14, #10                // supported_groups
    b.eq    .Ltls_parse_supported_groups
    cmp     w14, #13                // signature_algorithms
    b.eq    .Ltls_parse_signature_algorithms
    cmp     w14, #51                // key_share
    b.ne    .Ltls_parse_key_share_dispatch
    // Record extension presence separately from its share count. RFC 9846
    // permits an empty client_shares vector, but requires key_share itself.
    mov     w9, #0x8000
    orr     w24, w24, w9
    b       .Ltls_parse_key_share
.Ltls_parse_key_share_dispatch:
    cmp     w14, #41                // pre_shared_key not in this profile
    b.eq    .Ltls_parse_unsupported
    cmp     w14, #42                // early_data not in this profile
    b.eq    .Ltls_parse_unsupported
    cmp     w14, #45                // May advertise modes without offering any PSK.
    b.eq    .Ltls_parse_psk_modes
    mov     x21, x17                // Unknown extensions are skipped by declared length.
    b       .Ltls_parse_extension_loop

.Ltls_parse_psk_modes:
    // RFC 9846 section 4.3.9. Validate the nonempty uint8 vector and reject
    // duplicates. Unknown codepoints are extensible and no mode is selected.
    cmp     w15, #2
    b.lo    .Ltls_parse_format
    ldrb    w9, [x16], #1
    sub     w10, w15, #1
    cmp     w9, w10
    b.ne    .Ltls_parse_format
    add     x10, sp, #224            // 256-bit ledger after extension ID ledger
    stp     xzr, xzr, [x10]
    stp     xzr, xzr, [x10, #16]
.Ltls_parse_psk_mode:
    ldrb    w11, [x16], #1
    lsr     w12, w11, #6
    mov     x13, #1
    lsl     x13, x13, x11
    ldr     x9, [x10, x12, lsl #3]
    tst     x9, x13
    b.ne    .Ltls_parse_format
    orr     x9, x9, x13
    str     x9, [x10, x12, lsl #3]
    cmp     x16, x17
    b.lo    .Ltls_parse_psk_mode
    mov     x21, x17
    b       .Ltls_parse_extension_loop

.Ltls_parse_supported_versions:
    cmp     w15, #3
    b.lo    .Ltls_parse_format
    ldrb    w9, [x16]
    sub     w10, w15, #1
    cmp     w9, w10
    b.ne    .Ltls_parse_format
    tst     w9, #1
    b.ne    .Ltls_parse_format
    add     x11, x16, #1
    mov     x12, x17
.Ltls_parse_versions_loop:
    cmp     x11, x12
    b.hs    .Ltls_parse_versions_done
    ldrb    w9, [x11]
    ldrb    w10, [x11, #1]
    lsl     w9, w9, #8
    orr     w9, w9, w10
    cmp     w9, #K18_TLS13_VERSION
    b.ne    .Ltls_parse_versions_next
    orr     w24, w24, #K18_TLS13_FLAG_VERSION
.Ltls_parse_versions_next:
    add     x11, x11, #2
    b       .Ltls_parse_versions_loop
.Ltls_parse_versions_done:
    mov     x21, x17
    b       .Ltls_parse_extension_loop

.Ltls_parse_supported_groups:
    cmp     w15, #4
    b.lo    .Ltls_parse_format
    ldrb    w9, [x16]
    ldrb    w10, [x16, #1]
    lsl     w9, w9, #8
    orr     w9, w9, w10
    sub     w11, w15, #2
    cmp     w9, w11
    b.ne    .Ltls_parse_format
    tst     w9, #1
    b.ne    .Ltls_parse_format
    add     x11, x16, #2
    mov     x12, x17
.Ltls_parse_groups_loop:
    cmp     x11, x12
    b.hs    .Ltls_parse_groups_done
    ldrb    w9, [x11]
    ldrb    w10, [x11, #1]
    lsl     w9, w9, #8
    orr     w9, w9, w10
    cmp     w9, #K18_TLS13_GROUP_X25519
    b.ne    .Ltls_parse_groups_next
    orr     w24, w24, #K18_TLS13_FLAG_GROUP
.Ltls_parse_groups_next:
    add     x11, x11, #2
    b       .Ltls_parse_groups_loop
.Ltls_parse_groups_done:
    mov     x21, x17
    b       .Ltls_parse_extension_loop

.Ltls_parse_signature_algorithms:
    cmp     w15, #4
    b.lo    .Ltls_parse_format
    ldrb    w9, [x16]
    ldrb    w10, [x16, #1]
    lsl     w9, w9, #8
    orr     w9, w9, w10
    sub     w11, w15, #2
    cmp     w9, w11
    b.ne    .Ltls_parse_format
    tst     w9, #1
    b.ne    .Ltls_parse_format
    add     x11, x16, #2
    mov     x12, x17
.Ltls_parse_sig_loop:
    cmp     x11, x12
    b.hs    .Ltls_parse_sig_done
    ldrb    w9, [x11]
    ldrb    w10, [x11, #1]
    lsl     w9, w9, #8
    orr     w9, w9, w10
    cmp     w9, #K18_TLS13_SIG_ECDSA_P256_SHA256
    b.ne    .Ltls_parse_sig_next
    orr     w24, w24, #K18_TLS13_FLAG_SIG
.Ltls_parse_sig_next:
    add     x11, x11, #2
    b       .Ltls_parse_sig_loop
.Ltls_parse_sig_done:
    mov     x21, x17
    b       .Ltls_parse_extension_loop

.Ltls_parse_key_share:
    cmp     w15, #2
    b.lo    .Ltls_parse_format
    ldrb    w9, [x16]
    ldrb    w10, [x16, #1]
    lsl     w9, w9, #8
    orr     w9, w9, w10
    sub     w11, w15, #2
    cmp     w9, w11
    b.ne    .Ltls_parse_format
    add     x11, x16, #2
    mov     x12, x17
.Ltls_parse_shares_loop:
    cmp     x11, x12
    b.eq    .Ltls_parse_shares_done
    sub     x9, x12, x11
    cmp     x9, #4
    b.lo    .Ltls_parse_format
    ldrb    w9, [x11]
    ldrb    w10, [x11, #1]
    lsl     w9, w9, #8
    orr     w9, w9, w10             // NamedGroup.
    ldrb    w13, [x11, #2]
    ldrb    w18, [x11, #3]
    lsl     w13, w13, #8
    orr     w13, w13, w18           // KeyExchange length.
    add     x14, x11, #4
    sub     x18, x12, x14
    cmp     x13, x18
    b.hi    .Ltls_parse_format
    cbz     w13, .Ltls_parse_format
    cmp     w9, #K18_TLS13_GROUP_X25519
    b.ne    .Ltls_parse_share_next
    cbnz    x27, .Ltls_parse_format  // A second X25519 share is ambiguous.
    cmp     w13, #32
    b.ne    .Ltls_parse_format
    mov     x27, x14
    orr     w24, w24, #K18_TLS13_FLAG_KEY_SHARE
.Ltls_parse_share_next:
    add     x11, x14, x13
    b       .Ltls_parse_shares_loop
.Ltls_parse_shares_done:
    mov     x21, x17
    b       .Ltls_parse_extension_loop

.Ltls_parse_extensions_done:
    and     w9, w24, #K18_TLS13_REQUIRED_FLAGS
    cmp     w9, #K18_TLS13_REQUIRED_FLAGS
    b.ne    .Ltls_parse_unsupported
    tbnz    w24, #15, .Ltls_parse_has_key_share
    b       .Ltls_parse_unsupported
.Ltls_parse_has_key_share:
    cmp     x27, #0
    b.eq    .Ltls_parse_write_retry
    tbnz    w24, #2, .Ltls_parse_write_ok // share requires offered X25519 group.
    b       .Ltls_parse_unsupported

.Ltls_parse_write_ok:
    ldr     w9, =K18_TLS13_VIEW_MAGIC_VALUE
    str     w9, [x23, #K18_TLS13_VIEW_MAGIC]
    mov     w9, #1
    strh    w9, [x23, #K18_TLS13_VIEW_VERSION]
    bic     w24, w24, #0x8000        // Internal extension-presence marker.
    strh    w24, [x23, #K18_TLS13_VIEW_FLAGS]
    str     x26, [x23, #K18_TLS13_VIEW_SESSION_PTR]
    str     w25, [x23, #K18_TLS13_VIEW_SESSION_LEN]
    str     wzr, [x23, #K18_TLS13_VIEW_SESSION_RESERVED]
    str     x27, [x23, #K18_TLS13_VIEW_SHARE_PTR]
    mov     w9, #32
    str     w9, [x23, #K18_TLS13_VIEW_SHARE_LEN]
    str     wzr, [x23, #K18_TLS13_VIEW_SHARE_RESERVED]
    add     x9, x19, #4
    str     x9, [x23, #K18_TLS13_VIEW_BODY_PTR]
    sub     w9, w20, #4
    str     w9, [x23, #K18_TLS13_VIEW_BODY_LEN]
    mov     w9, #K18_TLS13_CIPHER_AES128_GCM_SHA256
    strh    w9, [x23, #K18_TLS13_VIEW_SUITE]
    strh    w28, [x23, #K18_TLS13_VIEW_EXT_COUNT]
    str     xzr, [x23, #K18_TLS13_VIEW_RESERVED]
    mov     x0, #K18_TLS13_OK
    b       .Ltls_parse_return

.Ltls_parse_write_retry:
    ldr     w9, =K18_TLS13_VIEW_MAGIC_VALUE
    str     w9, [x23, #K18_TLS13_VIEW_MAGIC]
    mov     w9, #1
    strh    w9, [x23, #K18_TLS13_VIEW_VERSION]
    bic     w24, w24, #0x8000        // Internal extension-presence marker.
    strh    w24, [x23, #K18_TLS13_VIEW_FLAGS]
    str     x26, [x23, #K18_TLS13_VIEW_SESSION_PTR]
    str     w25, [x23, #K18_TLS13_VIEW_SESSION_LEN]
    str     wzr, [x23, #K18_TLS13_VIEW_SESSION_RESERVED]
    str     xzr, [x23, #K18_TLS13_VIEW_SHARE_PTR]
    str     wzr, [x23, #K18_TLS13_VIEW_SHARE_LEN]
    str     wzr, [x23, #K18_TLS13_VIEW_SHARE_RESERVED]
    add     x9, x19, #4
    str     x9, [x23, #K18_TLS13_VIEW_BODY_PTR]
    sub     w9, w20, #4
    str     w9, [x23, #K18_TLS13_VIEW_BODY_LEN]
    mov     w9, #K18_TLS13_CIPHER_AES128_GCM_SHA256
    strh    w9, [x23, #K18_TLS13_VIEW_SUITE]
    strh    w28, [x23, #K18_TLS13_VIEW_EXT_COUNT]
    str     xzr, [x23, #K18_TLS13_VIEW_RESERVED]
    mov     x0, #K18_TLS13_RETRY
    b       .Ltls_parse_return

.Ltls_parse_argument:
    mov     x0, #K18_TLS13_ERR_ARGUMENT
    b       .Ltls_parse_return
.Ltls_parse_overlap:
    mov     x0, #K18_TLS13_ERR_OVERLAP
    b       .Ltls_parse_return
.Ltls_parse_length:
    mov     x0, #K18_TLS13_ERR_LENGTH
    b       .Ltls_parse_return
.Ltls_parse_format:
    mov     x0, #K18_TLS13_ERR_FORMAT
    b       .Ltls_parse_return
.Ltls_parse_unsupported:
    mov     x0, #K18_TLS13_ERR_UNSUPPORTED
    b       .Ltls_parse_return
.Ltls_parse_limit:
    mov     x0, #K18_TLS13_ERR_LIMIT
.Ltls_parse_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
.size k18_tls13_client_hello_parse, .-k18_tls13_client_hello_parse

.section .note.GNU-stack,"",%progbits
