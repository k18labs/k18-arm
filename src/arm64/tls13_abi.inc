// SPDX-License-Identifier: Apache-2.0
// Private ABI for bounded TLS 1.3 ClientHello negotiation.
.ifndef K18_TLS13_ABI_INC
.equ K18_TLS13_ABI_INC, 1

.equ K18_TLS13_OK,             0
.equ K18_TLS13_RETRY,          1
.equ K18_TLS13_ERR_ARGUMENT,   2
.equ K18_TLS13_ERR_LENGTH,     3
.equ K18_TLS13_ERR_FORMAT,     4
.equ K18_TLS13_ERR_UNSUPPORTED,5
.equ K18_TLS13_ERR_LIMIT,      6
.equ K18_TLS13_ERR_OVERLAP,    7

.equ K18_TLS13_CLIENT_HELLO,   1
.equ K18_TLS13_CIPHER_AES128_GCM_SHA256, 0x1301
.equ K18_TLS13_VERSION,        0x0304
.equ K18_TLS13_GROUP_X25519,   0x001d
.equ K18_TLS13_SIG_ECDSA_P256_SHA256, 0x0403
.equ K18_TLS13_MAX_CLIENT_HELLO, 16384
.equ K18_TLS13_MAX_EXTENSIONS, 64

.equ K18_TLS13_FLAG_CIPHER,    0x0001
.equ K18_TLS13_FLAG_VERSION,   0x0002
.equ K18_TLS13_FLAG_GROUP,     0x0004
.equ K18_TLS13_FLAG_SIG,       0x0008
.equ K18_TLS13_FLAG_KEY_SHARE, 0x0010
.equ K18_TLS13_REQUIRED_FLAGS, 0x000f
.equ K18_TLS13_COMPLETE_FLAGS, 0x001f

.equ K18_TLS13_HS_VIEW_BYTES,  64
.equ K18_TLS13_VIEW_MAGIC,     0
.equ K18_TLS13_VIEW_VERSION,   4
.equ K18_TLS13_VIEW_FLAGS,     6
.equ K18_TLS13_VIEW_SESSION_PTR,8
.equ K18_TLS13_VIEW_SESSION_LEN,16
.equ K18_TLS13_VIEW_SESSION_RESERVED,20
.equ K18_TLS13_VIEW_SHARE_PTR, 24
.equ K18_TLS13_VIEW_SHARE_LEN, 32
.equ K18_TLS13_VIEW_SHARE_RESERVED,36
.equ K18_TLS13_VIEW_BODY_PTR,  40
.equ K18_TLS13_VIEW_BODY_LEN,  48
.equ K18_TLS13_VIEW_SUITE,     52
.equ K18_TLS13_VIEW_EXT_COUNT, 54
.equ K18_TLS13_VIEW_RESERVED,  56
.equ K18_TLS13_VIEW_MAGIC_VALUE, 0x31534854 // THS1

// k18_tls13_client_hello_parse(x0=complete Handshake ClientHello message,
//                              x1=message bytes, x2=64-byte aligned view).
// Message includes the four-byte handshake header and is capped at 16 KiB
// body. Input and output spans must be disjoint. On errors the output view is
// untouched. OK means a supported X25519 key share exists; RETRY means the
// client offered X25519 but omitted its share. Unknown extensions are skipped
// after framing validation; duplicate extension types and PSK/early-data are
// rejected. A standalone psk_key_exchange_modes vector is validated then
// ignored. The returned session/share pointers borrow from the input message.

.endif
