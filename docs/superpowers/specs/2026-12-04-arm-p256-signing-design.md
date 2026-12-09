# ARM P-256 signing design

## Goal

Add an assembly-only P-256 ECDSA signing path for the K18 ARM TLS 1.3 server.
It will sign the TLS `CertificateVerify` transcript hash with the build-local
P-256 private key and encode the result in the DER form expected by TLS.

## Existing behavior

The x86 K18 server uses a P-256 ECDSA signing key for `CertificateVerify`.
Its signer computes `r = x(kG) mod n` and `s = k^-1(z + r*d) mod n` using
four-limb 64-bit Montgomery arithmetic, Jacobian point operations, a
fixed-length scalar walk, and masked fixed-base table selection. The build
tools generate the certificate chain and matching private key; no runtime
X.509 chain parser is needed for this server-side signing operation.

K18 ARM has X25519, SHA-256/HMAC/HKDF, AES-GCM, and a new FEAT_RNG-backed
CTR_DRBG in progress, but no P-256 arithmetic or TLS handshake. Its X25519
radix-2^16 arithmetic cannot be reused for P-256.

## Chosen approach

Port the x86 signer's four-limb Montgomery and Jacobian method to AArch64. Use
a bounded, fixed-length scalar multiplication with table entries selected by
masking; branches and memory addresses must not depend on private key or nonce
bits. Store field and scalar values in four little-endian 64-bit limbs
internally, while public API inputs/outputs use fixed-width big-endian byte
strings. Reuse the same P-256 domain parameters and equation as x86 K18.

The signer obtains each runtime nonce from `k18_random_bytes`, rejects `k=0`
and `k>=n` with a small fixed retry bound, and fails closed when the RNG fails
or the bound is exhausted. The test-only signing core can receive a fixed
nonce to run published known-answer vectors. The product API does not accept a
caller-supplied nonce.

## Interfaces

- `k18_p256_sign_hash(hash32, private_d32, signature_raw64) -> status` produces
  fixed-width big-endian `r || s`, draws its nonce from the reviewed K18 RNG,
  and wipes nonce/key temporaries on every exit.
- `k18_ecdsa_der_encode(signature_raw64, output, capacity) -> status/length`
  emits canonical DER `SEQUENCE(INTEGER(r), INTEGER(s))`, including minimal
  leading-zero rules for positive integers.
- A test-only core accepts an explicit nonce and is excluded from every
  product manifest.

The generated private key stays local to the build and is never committed.
This work does not implement or claim runtime certificate-chain validation;
the TLS server presents a build-generated certificate chain.

## Security requirements

- Require private scalar and nonce in `1..n-1`; reject before output writes.
- Reduce the 256-bit transcript hash according to the P-256 ECDSA rules.
- Use fixed-iteration, data-independent arithmetic and masked selection for
  secret scalar windows; no secret-indexed tables or secret-dependent branch.
- On entropy, arithmetic, or encoding failure, wipe scratch state and discard
  signature output.
- Clear private scalar, nonce, inverse, and intermediate product buffers
  before returning.
- Keep the signing module out of the product manifest until independent
  arithmetic, side-channel, API, and integration review passes.

## Test design

- Field and scalar arithmetic tests compare boundary and randomized cases
  against Python big-integer references.
- Point multiplication tests compare known P-256 base-point multiples against
  independent `cryptography`/OpenSSL calculations, including scalar 1,
  scalar `n-1`, and invalid 0/`n`.
- Signing tests include RFC 6979 Appendix A.2.5 SHA-256 vectors with a
  test-only fixed nonce and independent signature verification. Runtime API
  tests verify the `k18_random_bytes` source is used and that entropy failure
  leaves no signature output.
- DER tests cover integers with no leading zero, required sign-protection
  zero, multiple leading zeros, and length boundaries.
- Review inspects the assembly control flow and table access for secret
  dependence; functional vectors alone do not establish constant time.

## References

- Local x86 implementation: `C:/Users/imattas/Desktop/k18/k18/src/curves.asm`
  (`sign`, `comb`, `MADD256`, `DBL256`, `TOAFF`, `FIN256`).
- Local arithmetic model: `C:/Users/imattas/Desktop/k18/k18/tools/ec.py`.
- [RFC 6979, Appendix A.2.5](https://www.rfc-editor.org/rfc/rfc6979.html#appendix-A.2.5).
- [NIST FIPS 186-5 Digital Signature Standard](https://csrc.nist.gov/pubs/fips/186-5/final).
