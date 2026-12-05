.ifndef K18_P256_ABI_INC
.equ K18_P256_ABI_INC, 1

.equ K18_P256_OK,       0
.equ K18_P256_ARGUMENT, 1
.equ K18_P256_RANGE,    2
.equ K18_P256_RNG,      3
.equ K18_P256_ARITHMETIC,4
.equ K18_P256_LENGTH,   5
.equ K18_P256_BYTES,    32
.equ K18_P256_LIMBS,     4
.equ K18_P256_POINT_BYTES, 96
.equ K18_P256_AFFINE_BYTES, 72
.equ K18_P256_TABLE_ENTRY_BYTES, 72
.equ K18_P256_TABLE_WINDOWS, 64

// Internal arithmetic ABI: x0=out32, x1=a32, x2=b32 for add/sub/mul;
// x0=out32, x1=a32 for inv. All buffers are 8-byte aligned. Output must be
// disjoint from inputs; input buffers may alias each other. Invalid spans
// return K18_P256_ARGUMENT without writing output. Inputs are little-endian
// four-limb Montgomery values, each below 2^256. A stored s represents
// s/R mod m, R=2^256. Inversion requires nonzero input; zero maps to zero.
// The helpers are internal primitives and do not validate limb ranges.

.endif
