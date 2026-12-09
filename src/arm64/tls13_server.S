// SPDX-License-Identifier: Apache-2.0
#include "tls13_server_abi.inc"

.section .text.tls13_server,"ax"
.balign 4
.global k18_tls13_server_hello_build
.type k18_tls13_server_hello_build,%function
k18_tls13_server_hello_build:
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]

    mov     x19, x0                  // Validated ClientHello descriptor.
    mov     x20, x1                  // Server random.
    mov     x21, x2                  // Server X25519 public share.
    mov     x22, x3                  // Caller output.
    mov     x23, x4                  // Output capacity.
    cbz     x19, .Lsh_argument
    tst     x19, #7
    b.ne    .Lsh_argument
    adds    x27, x19, #K18_TLS13_HS_VIEW_BYTES
    b.cs    .Lsh_argument

    ldr     w9, [x19, #K18_TLS13_VIEW_MAGIC]
    ldr     w10, =K18_TLS13_VIEW_MAGIC_VALUE
    cmp     w9, w10
    b.ne    .Lsh_state
    ldrh    w9, [x19, #K18_TLS13_VIEW_VERSION]
    cmp     w9, #1
    b.ne    .Lsh_state
    ldr     w9, [x19, #K18_TLS13_VIEW_SESSION_RESERVED]
    cbnz    w9, .Lsh_state
    ldr     w9, [x19, #K18_TLS13_VIEW_SHARE_RESERVED]
    cbnz    w9, .Lsh_state
    ldr     x9, [x19, #K18_TLS13_VIEW_RESERVED]
    cbnz    x9, .Lsh_state
    ldrh    w9, [x19, #K18_TLS13_VIEW_SUITE]
    mov     w10, #K18_TLS13_CIPHER_AES128_GCM_SHA256
    cmp     w9, w10
    b.ne    .Lsh_profile
    ldrh    w24, [x19, #K18_TLS13_VIEW_FLAGS]
    cmp     w24, #K18_TLS13_REQUIRED_FLAGS
    b.eq    .Lsh_need_retry
    cmp     w24, #K18_TLS13_COMPLETE_FLAGS
    b.ne    .Lsh_profile

    ldr     x25, [x19, #K18_TLS13_VIEW_SESSION_PTR]
    ldr     w26, [x19, #K18_TLS13_VIEW_SESSION_LEN]
    cmp     w26, #32
    b.hi    .Lsh_state
    ldrh    w9, [x19, #K18_TLS13_VIEW_EXT_COUNT]
    cmp     w9, #K18_TLS13_MAX_EXTENSIONS
    b.hi    .Lsh_state
    ldr     x10, [x19, #K18_TLS13_VIEW_BODY_PTR]
    cbz     x10, .Lsh_state
    ldr     w11, [x19, #K18_TLS13_VIEW_BODY_LEN]
    cmp     w11, #K18_TLS13_MAX_CLIENT_HELLO
    b.hi    .Lsh_state
    adds    x12, x10, x11
    b.cs    .Lsh_state
    mov     x24, x12                // Preserve the complete ClientHello body end.
    cmp     x25, x10
    b.lo    .Lsh_state
    adds    x13, x25, x26
    b.cs    .Lsh_state
    cmp     x13, x12
    b.hi    .Lsh_state
    ldr     x14, [x19, #K18_TLS13_VIEW_SHARE_PTR]
    ldr     w15, [x19, #K18_TLS13_VIEW_SHARE_LEN]
    cmp     w15, #32
    b.ne    .Lsh_state
    cbz     x14, .Lsh_state
    adds    x16, x14, #32
    b.cs    .Lsh_state
    cmp     x14, x10
    b.lo    .Lsh_state
    cmp     x16, x12
    b.hi    .Lsh_state

    // Refuse a zero X25519 public share; it cannot represent a usable peer key.
    mov     x9, xzr
    mov     x11, xzr
.Lsh_share_nonzero:
    cmp     x11, #32
    b.hs    .Lsh_share_checked
    ldrb    w12, [x14, x11]
    orr     w9, w9, w12
    add     x11, x11, #1
    b       .Lsh_share_nonzero
.Lsh_share_checked:
    cbz     w9, .Lsh_profile

    // Compute exact output size before any store.
    add     x17, x26, #K18_TLS13_SERVER_HELLO_BYTES_FIXED
    cbz     x20, .Lsh_argument
    cbz     x21, .Lsh_argument
    cbz     x22, .Lsh_argument
    cmp     x23, x17
    b.lo    .Lsh_capacity
    adds    x9, x20, #32
    b.cs    .Lsh_argument
    adds    x10, x21, #32
    b.cs    .Lsh_argument
    adds    x28, x22, x17
    b.cs    .Lsh_argument

    // output must be disjoint from the descriptor, random, public share, and
    // borrowed legacy session ID; input spans may safely alias one another.
    cmp     x22, x27
    b.hs    .Lsh_view_disjoint
    cmp     x19, x28
    b.lo    .Lsh_alias
.Lsh_view_disjoint:
    // Keep the transcript source intact for the later handshake hash.
    cmp     x22, x24
    b.hs    .Lsh_body_disjoint
    ldr     x11, [x19, #K18_TLS13_VIEW_BODY_PTR]
    cmp     x11, x28
    b.lo    .Lsh_alias
.Lsh_body_disjoint:
    cmp     x22, x9
    b.hs    .Lsh_random_disjoint
    cmp     x20, x28
    b.lo    .Lsh_alias
.Lsh_random_disjoint:
    cmp     x22, x10
    b.hs    .Lsh_share_disjoint
    cmp     x21, x28
    b.lo    .Lsh_alias
.Lsh_share_disjoint:
    // Supplied ephemeral values must also be separate from ClientHello bytes.
    cmp     x20, x24
    b.hs    .Lsh_random_body_disjoint
    ldr     x11, [x19, #K18_TLS13_VIEW_BODY_PTR]
    cmp     x11, x9
    b.lo    .Lsh_alias
.Lsh_random_body_disjoint:
    cmp     x21, x24
    b.hs    .Lsh_share_body_disjoint
    ldr     x11, [x19, #K18_TLS13_VIEW_BODY_PTR]
    cmp     x11, x10
    b.lo    .Lsh_alias
.Lsh_share_body_disjoint:
    // The random and X25519 public key are distinct inputs with separate roles.
    cmp     x20, x10
    b.hs    .Lsh_random_share_disjoint
    cmp     x21, x9
    b.lo    .Lsh_alias
.Lsh_random_share_disjoint:
    cbz     x26, .Lsh_session_disjoint
    cmp     x22, x13
    b.hs    .Lsh_session_disjoint
    cmp     x25, x28
    b.lo    .Lsh_alias
.Lsh_session_disjoint:

    // Construct a TLS 1.3 ServerHello handshake message (RFC 9846 encoding).
    mov     w9, #K18_TLS13_SERVER_HELLO_TYPE
    strb    w9, [x22]
    strb    wzr, [x22, #1]
    strb    wzr, [x22, #2]
    sub     w9, w17, #4
    strb    w9, [x22, #3]
    add     x11, x22, #4
    mov     w9, #3
    strb    w9, [x11], #1
    strb    w9, [x11], #1          // legacy_version = 0303
    mov     x12, x20
    mov     x15, #32
.Lsh_copy_random:
    cbz     x15, .Lsh_random_done
    ldrb    w9, [x12], #1
    strb    w9, [x11], #1
    sub     x15, x15, #1
    b       .Lsh_copy_random
.Lsh_random_done:
    strb    w26, [x11], #1
    mov     x12, x25
    mov     x15, x26
.Lsh_copy_session:
    cbz     x15, .Lsh_session_done
    ldrb    w9, [x12], #1
    strb    w9, [x11], #1
    sub     x15, x15, #1
    b       .Lsh_copy_session
.Lsh_session_done:
    mov     w9, #0x13
    strb    w9, [x11], #1
    mov     w9, #0x01
    strb    w9, [x11], #1           // cipher_suite = 1301
    strb    wzr, [x11], #1          // legacy_compression_method = null
    strb    wzr, [x11], #1          // extensions length high byte = 0
    mov     w9, #K18_TLS13_SERVER_HELLO_EXT_BYTES
    strb    w9, [x11], #1
    // supported_versions extension: 002b, len 2, TLS 1.3 (0304).
    mov     w9, #0x00
    strb    wzr, [x11], #1
    mov     w9, #0x2b
    strb    w9, [x11], #1
    strb    wzr, [x11], #1
    mov     w9, #2
    strb    w9, [x11], #1
    mov     w9, #3
    strb    w9, [x11], #1
    mov     w9, #4
    strb    w9, [x11], #1
    // key_share extension: X25519 group, 32-byte key_exchange.
    mov     w9, #0
    strb    w9, [x11], #1
    mov     w9, #0x33
    strb    w9, [x11], #1
    mov     w9, #0
    strb    w9, [x11], #1
    mov     w9, #0x24               // group + length-prefixed 32-byte share
    strb    w9, [x11], #1
    mov     w9, #0
    strb    w9, [x11], #1
    mov     w9, #0x1d
    strb    w9, [x11], #1
    mov     w9, #0
    strb    w9, [x11], #1
    mov     w9, #0x20
    strb    w9, [x11], #1
    mov     x12, x21
    mov     x15, #32
.Lsh_copy_share:
    cbz     x15, .Lsh_success
    ldrb    w9, [x12], #1
    strb    w9, [x11], #1
    sub     x15, x15, #1
    b       .Lsh_copy_share
.Lsh_success:
    mov     x0, #K18_TLS13_SERVER_OK
    mov     x1, x17
    b       .Lsh_return

.Lsh_need_retry:
    // The parser marks this view only when X25519 was offered without a share.
    ldr     x9, [x19, #K18_TLS13_VIEW_SHARE_PTR]
    cbnz    x9, .Lsh_state
    ldr     w9, [x19, #K18_TLS13_VIEW_SHARE_LEN]
    cbnz    w9, .Lsh_state
    ldr     x25, [x19, #K18_TLS13_VIEW_SESSION_PTR]
    ldr     w26, [x19, #K18_TLS13_VIEW_SESSION_LEN]
    cmp     w26, #32
    b.hi    .Lsh_state
    ldr     x10, [x19, #K18_TLS13_VIEW_BODY_PTR]
    cbz     x10, .Lsh_state
    ldr     w11, [x19, #K18_TLS13_VIEW_BODY_LEN]
    cmp     w11, #K18_TLS13_MAX_CLIENT_HELLO
    b.hi    .Lsh_state
    adds    x12, x10, x11
    b.cs    .Lsh_state
    cmp     x25, x10
    b.lo    .Lsh_state
    adds    x13, x25, x26
    b.cs    .Lsh_state
    cmp     x13, x12
    b.hi    .Lsh_state
    ldrh    w9, [x19, #K18_TLS13_VIEW_EXT_COUNT]
    cmp     w9, #K18_TLS13_MAX_EXTENSIONS
    b.hi    .Lsh_state
    mov     x1, xzr
    mov     x0, #K18_TLS13_SERVER_RETRY
    b       .Lsh_return

.Lsh_argument:
    mov     x0, #K18_TLS13_SERVER_ERR_ARGUMENT
    b       .Lsh_error_return
.Lsh_state:
    mov     x0, #K18_TLS13_SERVER_ERR_STATE
    b       .Lsh_error_return
.Lsh_profile:
    mov     x0, #K18_TLS13_SERVER_ERR_PROFILE
    b       .Lsh_error_return
.Lsh_capacity:
    mov     x0, #K18_TLS13_SERVER_ERR_CAPACITY
    b       .Lsh_error_return
.Lsh_alias:
    mov     x0, #K18_TLS13_SERVER_ERR_ALIAS
.Lsh_error_return:
    mov     x1, xzr
.Lsh_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.size k18_tls13_server_hello_build, .-k18_tls13_server_hello_build

.section .note.GNU-stack,"",%progbits
