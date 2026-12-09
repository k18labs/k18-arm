.ifndef K18_AES_GCM_ABI_INC
.equ K18_AES_GCM_ABI_INC, 1

.equ K18_AES_GCM_OK,          0
.equ K18_AES_GCM_ARGUMENT,    1
.equ K18_AES_GCM_LENGTH,      2
.equ K18_AES_GCM_OVERLAP,     3
.equ K18_AES_GCM_AUTH,        4
.equ K18_AES_GCM_MODE,        5
.equ K18_AES_GCM_KEY_SIZE,    6

// arm_aes128_encrypt_block(x0=key16, x1=input16, x2=output16) -> status.
// All pointers must be non-null, each 16-byte span must not wrap, and output
// must be disjoint from both inputs. AES_GCM_ARGUMENT and AES_GCM_OVERLAP are
// returned before output is modified.

.equ K18_AES_GCM_SEAL,        0
.equ K18_AES_GCM_OPEN,        1
.equ K18_AES_GCM_MAX_AAD,     4096
.equ K18_AES_GCM_MAX_BYTES,   16385
.equ K18_AES_GCM_TAG_BYTES,   16
.equ K18_AES_GCM_NONCE_BYTES, 12
.equ K18_AES_GCM_REQ_BYTES,   96
.equ K18_AES_GCM_REQ_KEY,     0
.equ K18_AES_GCM_KEY_LEN,     8
.equ K18_AES_GCM_NONCE,       16
.equ K18_AES_GCM_AAD,         24
.equ K18_AES_GCM_AAD_LEN,     32
.equ K18_AES_GCM_INPUT,       40
.equ K18_AES_GCM_OUTPUT,      48
.equ K18_AES_GCM_DATA_LEN,    56
.equ K18_AES_GCM_TAG,         64
.equ K18_AES_GCM_SCRATCH,     72
.equ K18_AES_GCM_SCRATCH_LEN, 80
.equ K18_AES_GCM_MODE,        88
.equ K18_AES_GCM_RESERVED,    92

// arm_aes_gcm(x0=request) -> status. Request must be 8-byte aligned.
// key_len is 16 or 32; nonce is exactly 12 bytes; tag is exactly 16 bytes.
// AAD is capped at 4096 bytes, data and scratch at 16385 bytes. Zero-length input pointers may be null.
// SEAL writes ciphertext+tag and requires scratch fields to be zero.
// OPEN authenticates into caller scratch first; final plaintext is copied only
// after constant-time tag verification. For a structurally valid OPEN request,
// all scratch_len bytes are wiped before return. Invalid requests are rejected
// before any caller buffer is modified, so rejected scratch ranges are untouched.
// All writable spans must be disjoint from the request and all other spans.
// Buffers may otherwise be unaligned; caller supplies 8-byte aligned request.
.endif
