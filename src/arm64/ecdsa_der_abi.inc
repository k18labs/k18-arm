.ifndef K18_ECDSA_DER_ABI_INC
.equ K18_ECDSA_DER_ABI_INC, 1

.equ K18_ECDSA_DER_OK,        0
.equ K18_ECDSA_DER_ARGUMENT,  1
.equ K18_ECDSA_DER_CAPACITY,  2
.equ K18_ECDSA_DER_RAW_BYTES, 64
.equ K18_ECDSA_DER_MAX_BYTES, 72
.equ K18_ECDSA_DER_LENGTH_BYTES, 8

// x0=raw r||s big-endian byte string (64 bytes, may be unaligned),
// x1=output byte string, x2=capacity (0..72), x3=aligned 8-byte length
// result. Input, output-capacity span, and length result must be disjoint.
// Errors leave both output and length result untouched.
.endif
