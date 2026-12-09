# ARM entropy and DRBG design

## Goal

Provide cryptographic randomness for K18 ARM TLS using the user-selected Arm
FEAT_RNG/RNDR source. If the architecture does not expose this source or it
cannot provide a fresh value, the random API fails and TLS remains disabled.

## Existing behavior and constraints

The x86 K18 implementation seeds an AES-128 CTR_DRBG from hardware random
output and reseeds at a bounded request interval. K18 ARM currently has AES,
SHA-256, HMAC/HKDF, and X25519 assembly primitives with model tests, but no
entropy source, DRBG, TLS, or HTTP implementation. The product currently has a
single core and its live virtio/DMA path remains disabled.

Arm FEAT_RNG is optional and is identified by `ID_AA64ISAR0_EL1.RNDR`. It
provides 64-bit RNDR and RNDRRS registers; RNDRRS requests reseeding before its
value is generated. Therefore this design does not infer availability from a
CPU name and has no timer, boot-time, or device fallback.

## Proposed interface

- `k18_rng_init`: check the advertised RNDR feature before executing either
  random instruction, acquire initial seed material, initialize state, and
  return a named error if unsupported or unhealthy.
- `k18_random_bytes`: produce a bounded request from the per-core DRBG; reject
  zero/oversized requests, an uninitialized state, and reseed exhaustion.
- `k18_rng_reseed`: collect fresh RNDRRS material, update the DRBG, reset its
  request counter, and wipe temporary raw material.
- All non-success results propagate to the caller. TLS must not send a
  handshake or expose keys unless initialization and generation both succeed.

## Entropy and failure policy

Use four successful 64-bit RNDRRS values as the 256-bit AES-128 CTR_DRBG seed
input, matching K18's current no-derivation-function mechanism. Follow the Arm
architectural success indication for each read. Retry an unavailable read only
within a small fixed bound; a failed read, repeated adjacent raw word, feature
absence, or bounded retry exhaustion disables the random service. Never use
zeros, a timer, counters, MAC addresses, or predictable platform data as
fallback entropy. Clear partially collected seed bytes and DRBG state on every
initialization or reseed failure.

Reseed before the 65th generation request, preserving the x86 K18 request
bound. Cap each request to 64 bytes, sufficient for the planned TLS random,
nonce, and X25519 ephemeral inputs. The single-core product uses one state
record; enabling SMP requires a separate per-core state and reseed review.

## DRBG behavior

Implement AES-128 CTR_DRBG without a derivation function as defined in NIST
SP 800-90A Rev. 1 §10.2.1, including instantiate, generate, update, and reseed
counter rules. Use independent known-answer vectors and state-transition tests
for the implementation. This does not claim FIPS validation or certification.

## Test design

- Isolate the hardware source behind a test-only provider in model builds; the
  product entry point remains hardwired to RNDR feature detection and RNDRRS.
- Cover unsupported feature, unavailable output, bounded retries, repeated
  words, partial-seed wiping, generate limits, reseed boundary, update order,
  state clearing on error, and deterministic known-answer vectors.
- Add a QEMU acceptance probe for a profile that advertises FEAT_RNG. A profile
  without the feature must prove graceful fail-closed behavior without
  executing RNDR/RNDRRS.
- Keep this subsystem out of the product manifest until reviewed and all of
  these tests pass. Integrate it into TLS only after TLS state and certificate
  validation are separately implemented and reviewed.

## References

- [Arm FEAT_RNG feature description](https://support.arm.com/documentation/109697/2025_03/Feature-descriptions/The-Armv8-5-architecture-extension)
- [Arm ID_AA64ISAR0_EL1 register](https://support.arm.com/documentation/ddi0601/2022-06/AArch64-Registers/ID-AA64ISAR0-EL1--AArch64-Instruction-Set-Attribute-Register-0?lang=en)
- [NIST SP 800-90A Rev. 1](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-90Ar1.pdf)
