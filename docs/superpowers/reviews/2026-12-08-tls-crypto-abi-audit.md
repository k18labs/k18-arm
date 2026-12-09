<!-- SPDX-License-Identifier: Apache-2.0 -->
# TLS crypto ABI audit

Scope: source-level ABI and integration audit for the TLS plan's Task 1. No product
assembly or manifest was changed. Findings below are based on the ARM source and ABI
includes in this worktree; this is not an independent cryptographic correctness review.

## Interfaces and resource bounds

All callable routines use AArch64 register arguments (`x0` onward) and return status in
`x0`; `x19`–`x29` are saved where used, and stack allocations are multiples of 16 bytes.
The model runners exercise functional/error behavior, but there is no common ABI test that
sets sentinels for every callee-saved register or checks aggregate nested stack depth.

| Primitive | Source interface and limits | Stack / secret handling |
| --- | --- | --- |
| SHA-256 | `arm_sha256_digest(out32, input, bytes)`, status 0/1. Allows empty input with null pointer; accepts unaligned spans; rejects bit-length overflow and wrapping spans. One-shot only. | Fixed 416-byte frame, preserves `x19`–`x24`, wipes the full frame after output serialization. No caller-stack overlap check. |
| HMAC-SHA-256 | `k18_hmac_sha256(out32,key,key_bytes,data,data_bytes)`. Key and data each max 2048 bytes; empty spans may be null; output must be disjoint from inputs; key and data may alias. | 2368-byte frame plus nested SHA frame (416 bytes). Wipes pad, key hash, inner digest, and message workspace before restoring registers. |
| HKDF-SHA-256 | Extract uses salt/IKM up to 2048 bytes. Expand permits info up to 1024 and output up to 8160 bytes; zero output is a no-op. Output cannot overlap PRK/info. | 1280-byte frame plus nested HMAC/SHA frames. Wipes previous-block/message workspace. A late internal error may leave already-written output blocks; ABI directs callers to discard all output on nonzero status. |
| X25519 | `k18_x25519(out32, scalar32, u32)`, status OK/ARGUMENT/LOW_ORDER. Input bytes may be unaligned and inputs may alias; output must be disjoint. Scalar clamping and u-coordinate top-bit masking follow RFC 7748. Low-order/all-zero result leaves output unchanged. | Documented 3440-byte maximum including nested helpers. Wipes scalar/field frame and saved-register area on normal arithmetic completion. |
| AES block / GCM | `arm_aes128_encrypt_block(key16,input16,out16)`; `arm_aes_gcm(request96)`. GCM key length 16 or 32, nonce 12, tag 16, AAD max 4096, data and OPEN scratch max 16385 after full-size TLS record integration. OPEN authenticates to caller scratch then publishes plaintext only after full tag comparison; status distinguishes argument, length, overlap, auth, mode, and key-size errors. | AES-GCM frame is 512 bytes; nested block/key/S-box helpers add stack. Local expanded keys/state are wiped. Structurally valid OPEN wipes all advertised scratch bytes after success or auth failure. Invalid requests do not modify caller buffers. No TLS record sequence/nonce management is provided. |
| RNG / CTR_DRBG | `k18_random_bytes(out,len)`, lengths 1..64; statuses distinguish unsupported FEAT_RNG, source failure, repeated-word health failure, uninitialized state, length, and reseed failure. RNDRRS retries are bounded at eight per word; adjacent raw repeated words fail health check. | Global 64-byte DRBG state and 32-byte seed; one shared state, therefore single-core/non-reentrant. Reseed limit is 64 generate calls. Source/generation failures wipe DRBG/seed and the full requested output; 16-byte AES staging is cleared. Caller output may not overlap RNG state/seed. |
| P-256 ECDSA | Plan/source ABI: `k18_p256_sign_hash(hash32_be, private_d32_be, signature_raw64_be)`. Emits fixed-width big-endian `r||s`; output must be disjoint from inputs. Invalid scalar/range and RNG/arithmetic statuses are distinct. Production signing consumes four 64-byte RNG calls, selects the first valid of eight candidates without secret-dependent selection, and zeros output on RNG failure. DER encoding is a separate API (max 72 bytes). | Sign wrapper has 80 bytes of saved registers plus a 320-byte wiped frame; signer core adds 96 saved bytes plus an 832-byte wiped frame. Deeper point/base-multiply paths add further fixed frames; no aggregate signer maximum is stated in the ABI. Explicit-nonce signer and other test hooks are behind `K18_P256_TEST`. |

## Product and test isolation

`tools/phase2-build/arm-product.json` links SHA-256 for the EFI kernel pin, but does not
link HMAC/HKDF, X25519, AES-GCM, RNG, P-256, the ClientHello parser, or HTTP routing. The
isolated `p256-test` manifest defines `K18_P256_TEST` and uses
`test/p256_manifest_stub.S` for RNG; this is not evidence that the production signer is
linked with the production RNDR source. RNG, AES-GCM, HMAC/HKDF, and X25519 have separate
model tests. A bounded ClientHello parser and an HTTP route selector also have isolated
model coverage, but neither is linked to the product. The HTTP selector is not connected
to TCP or TLS. `tools/arm_site_pack.py` builds a bounded immutable site artifact, but the
packer and selector are not wired into the product build/release flow.

The standard product rule remains correct: TLS must not be enabled until the production
manifest contains only approved production primitives/RNG, test adapters/hooks are
excluded by product-source checks, and live TLS interoperability passes.

## TLS integration blockers

- There is no incremental SHA-256 context API. Transcript hashing must be designed around
  bounded transcript storage plus one-shot digest, or a separately reviewed context API.
- `src/arm64/tls13_parse.S` provides a bounded parser for a complete ClientHello handshake
  message (up to 16 KiB), with isolated QEMU model coverage in `test/test_tls13_parse.py`.
  It is not a TLS record parser and is not linked to the product. There is no integrated
  transcript/HKDF-label state machine, HelloRetryRequest builder, full handshake-flight
  builder, Finished verification, record framing, alert handling, or application-data
  sequence counter.
- AES-GCM expects caller-provided nonce/AAD and has no TLS nonce derivation, sequence
  exhaustion, inner-content parsing, or close-notify behavior.
- `tools/embed_tls_identity.py` with `test/test_tls_identity.py` implements and tests a
  host-side bounded PEM/DER identity tool. It accepts up to four certificates and a 48 KiB
  chain, checks the leaf P-256 public key against the private scalar, and emits a
  deterministic assembly include. It does not validate trust chains or certificate dates.
  The tool is not wired to the product TLS manifest or release flow, and the product has no
  certificate bytes in its manifest. A server need not parse X.509 at runtime if
  certificates are prevalidated and embedded at build time.
- RNG state is global and unsynchronized. The P-256 signer otherwise uses stack-local
  state and a read-only table, but concurrent signers would still contend on the RNG.
  SMP/concurrent TLS needs per-core RNG state or serialization before signing can be
  shared safely.
- No aggregate stack budget is recorded for the P-256 signer call tree or a future TLS
  handshake. Establish that bound before choosing per-connection buffers/stacks.

Apache 2.0 is preserved: the repository's full `LICENSE` remains authoritative; this
review note carries an SPDX identifier and introduces no copied implementation code.
