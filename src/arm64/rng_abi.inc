// SPDX-License-Identifier: Apache-2.0
.equ K18_RNG_OK,          0
.equ K18_RNG_ARGUMENT,    1
.equ K18_RNG_UNSUPPORTED, 2
.equ K18_RNG_SOURCE,      3
.equ K18_RNG_HEALTH,      4
.equ K18_RNG_STATE,       5
.equ K18_RNG_LENGTH,      6
.equ K18_RNG_RESEED,      7
// Modified by K18 ARM contributors in 2026.

.equ K18_RNG_MAX_REQUEST, 64
.equ K18_RNG_RESEED_LIMIT,64
.equ K18_RNG_MAX_CPUS,  8
.equ K18_RNG_STATE_BYTES, 64
.equ K18_RNG_KEY,         0
.equ K18_RNG_V,           16
.equ K18_RNG_RESEED_COUNTER,32
.equ K18_RNG_INITIALIZED, 36
.equ K18_RNG_PREVIOUS_RAW,40
.equ K18_RNG_SOURCE_HEALTH,48

// k18_rng_init() -> status; k18_rng_reseed() -> status.
// k18_random_bytes(x0=output,x1=length) -> status. Requests are 1..64 bytes.
