// SPDX-License-Identifier: Apache-2.0
.ifndef K18_X25519_ABI_INC
.equ K18_X25519_ABI_INC, 1

.equ K18_X25519_OK,          0
.equ K18_X25519_ARGUMENT,    1
.equ K18_X25519_LOW_ORDER,   2
.equ K18_X25519_BYTES,       32
.equ K18_X25519_FE_LIMBS,   16
.equ K18_X25519_FE_BYTES,  128
.equ K18_X25519_FRAME_BYTES,2656
.equ K18_X25519_STACK_BYTES,3440

// k18_x25519(x0=out32, x1=scalar32, x2=u_coordinate32) -> status.
// Inputs may be unaligned and may overlap each other. Output must be disjoint
// from both inputs. Invalid arguments return ARGUMENT without writing output.
// LOW_ORDER means the constant-time ladder produced all zero; output remains
// unchanged. Scalars are clamped internally. The u-coordinate top bit is
// masked per RFC 7748. The routine reserves 3440 bytes including nested field
// helpers and wipes its scalar and field workspace before returning.
//
// Field elements are 16 little-endian u64 slots containing radix-2^16 limbs.
// Limbs are canonicalized to 0..65535 and values remain below p=2^255-19.
// Multiplication folds B^16 as 38 because B=2^16 and B^16=2^256 == 38 mod p.

.endif
