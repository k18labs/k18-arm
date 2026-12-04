# ARM RNG and DRBG Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a bounded assembly-only random-byte API for K18 ARM backed by FEAT_RNG/RNDR and AES-128 CTR_DRBG, with strict failure propagation.

**Architecture:** Detect `ID_AA64ISAR0_EL1.RNDR` before any RNDR instruction, collect bounded RNDRRS words, and seed one single-core DRBG state. Reuse the existing constant-time AES implementation through a validated single-block API; isolate deterministic entropy injection to test builds only. Failure wipes the DRBG and prevents callers from receiving output.

**Tech Stack:** AArch64 GNU-style assembly, existing AES-128 and SHA/HMAC assembly, freestanding linker scripts, Python unittest harness, QEMU RAM model.

**Spec:** `docs/superpowers/specs/2026-12-04-arm-rng-drbg-design.md`

## Global Constraints

- Product language remains assembly; Python is test/build tooling only.
- Only Arm FEAT_RNG is accepted as a live entropy source; no fallback entropy source is allowed.
- A random request is at most 64 bytes.
- Reseed before request 65.
- RNDR reads are attempted at most 8 times per 64-bit word; exhausted attempts fail closed.
- Repeated adjacent raw 64-bit words fail the source health check across collections and DRBG failure cleanup.
- No random source or DRBG object enters the product manifest until all model tests pass and independent review is complete.
- No TLS functionality is claimed by this change; no FIPS validation is claimed.

## Review Focus

- Feature absent: return `K18_RNG_UNSUPPORTED` without executing RNDR/RNDRRS.
- RNDRRS never produces a valid result: bounded retry, wipe partial seed, return `K18_RNG_SOURCE`.
- Repeated adjacent words: wipe seed and DRBG state, return `K18_RNG_HEALTH`.
- Invalid output pointer/length or overlap: reject before modifying caller output.
- Generate or reseed failure after state initialization: wipe state and caller output, leave the API disabled.

---

### Task 1: Export and test the AES-128 block primitive

**Files:**
- Modify: `src/arm64/aes_gcm.S`
- Modify: `src/arm64/aes_gcm_abi.inc`
- Create: `test/aes_block_model.S`
- Create: `test/aes_block_model.ld`
- Create: `test/test_aes_block.py`

**Interfaces:**
- Produces: `arm_aes128_encrypt_block(x0=key16, x1=input16, x2=output16) -> x0=status`.
- `output16` must be disjoint from `key16` and `input16`; null, wrapping, or overlapping spans return an error before output writes.
- Consumes the existing constant-time AES-128 key expansion and block-encryption internals.

- [x] **Step 1: Write the failing test**

Add the AES-128 known-answer vector `key=000102030405060708090a0b0c0d0e0f`, `input=00112233445566778899aabbccddeeff`, `output=69c4e0d86a7b0430d8cdb78070b4c55a`; add null, overlap, and invalid-span rejection assertions.

- [x] **Step 2: Run test to verify it fails**

Run: `python3 -m unittest discover -s test -p 'test_aes_block.py' -v`
Expected: FAIL because the block API is not exported.

- [x] **Step 3: Implement `arm_aes128_encrypt_block`**

Wrap the existing private AES-128 block helper, preserve callee-saved registers, validate spans and output disjointness, and wipe round keys and local block material before return.

- [x] **Step 4: Run test to verify it passes**

Run: `python3 -m unittest discover -s test -p 'test_aes_block.py' -v`
Expected: the known-answer vector and all invalid-span cases pass under QEMU.

---

### Task 2: Add the RNDR source gate and bounded collection

**Files:**
- Create: `src/arm64/rng.S`
- Create: `src/arm64/rng_abi.inc`
- Create: `test/rng_source_model.S`
- Create: `test/rng_source_model.ld`
- Create: `test/test_rng_source.py`

**Interfaces:**
- Produces: `k18_rng_source_init() -> status` and private `k18_rng_collect_seed(x0=seed32) -> status`.
- Test-only builds inject RNDR status and words through a test provider; product builds read `ID_AA64ISAR0_EL1.RNDR` and RNDRRS directly.
- Status values: `K18_RNG_OK=0`, `K18_RNG_ARGUMENT=1`, `K18_RNG_UNSUPPORTED=2`, `K18_RNG_SOURCE=3`, `K18_RNG_HEALTH=4`, `K18_RNG_STATE=5`, `K18_RNG_LENGTH=6`, `K18_RNG_RESEED=7`.

- [x] **Step 1: Write failing source-gate tests**

Cover feature absent (provider not called), four valid words, unavailable status with 8-attempt exhaustion, recovery before attempt 8, repeated adjacent word, and partial-seed wipe on all failure paths.

- [x] **Step 2: Run test to verify it fails**

Run: `python3 -m unittest discover -s test -p 'test_rng_source.py' -v`
Expected: FAIL because the RNG source API does not exist.

- [x] **Step 3: Implement feature detection and collection**

Check the RNDR feature field before reading RNDRRS. Honor the architectural validity indication for each read; limit each word to 8 attempts, collect four words, reject adjacent duplicates, and clear all seed bytes on failure.

- [x] **Step 4: Run source tests**

Run: `python3 -m unittest discover -s test -p 'test_rng_source.py' -v`
Expected: all feature, bounded retry, repeated word, and wipe cases pass under QEMU.

---

### Task 3: Implement the AES-128 CTR_DRBG API

**Files:**
- Modify: `src/arm64/rng.S`
- Modify: `src/arm64/rng_abi.inc`
- Create: `test/rng_drbg_model.S`
- Create: `test/rng_drbg_model.ld`
- Create: `test/test_rng_drbg.py`

**Interfaces:**
- Produces: `k18_rng_init() -> status` and `k18_random_bytes(x0=output, x1=length) -> status`.
- State is a single-core 64-byte aligned BSS record: 16-byte AES key, 16-byte V, 32-bit reseed counter, initialized flag, previous raw word, and source-health state; remaining bytes are reserved and zero.
- Generate requests are `1..64` bytes. Reseed happens before request 65. Any internal/source error wipes state and the full requested output span.

- [x] **Step 1: Write failing DRBG vectors and transition tests**

Add independent NIST SP 800-90A Rev. 1 no-DF AES-128 vectors covering instantiate, reseed, generate, post-generate update, 64-byte maximum, oversized/zero lengths, and the exact 64/65 reseed boundary; verify caller output/state are wiped after injected entropy failure.

- [x] **Step 2: Run test to verify it fails**

Run: `python3 -m unittest discover -s test -p 'test_rng_drbg.py' -v`
Expected: FAIL because the DRBG API does not exist.

- [x] **Step 3: Implement instantiate, reseed, generate, and wipe**

Use the no-DF AES-128 CTR_DRBG state transitions from SP 800-90A Rev. 1 §10.2.1. Seed with the exact 32-byte source material. Generate by incrementing V and encrypting blocks, then run the post-generate update and increment the reseed counter.

- [x] **Step 4: Run DRBG tests**

Run: `python3 -m unittest discover -s test -p 'test_rng_drbg.py' -v`
Expected: all independent vectors, bounds, state transitions, and failure wipes pass under QEMU.

---

### Task 4: Add reproducible test/build wiring and fail-closed platform check

**Files:**
- Create: `tools/phase2-build/rng-test.json`
- Modify: `Makefile`
- Modify: `test/test_phase2_build.py`
- Create: `test/test_rng_product_gate.py`
- Modify: `docs/architecture.md`
- Modify: `docs/roadmap.md`

**Interfaces:**
- Produces: isolated `rng-test` build and a source-level product gate proving the product calls RNG only after the feature check.
- RNG remains out of `tools/phase2-build/arm-product.json` for this task; a later whole-product security review must approve integration.

- [ ] **Step 1: Write failing build/gate tests**

Require the RNG model manifest to contain only declared assembly sources, reject test source in product manifests, and assert the product RNG source has no timer, counter, MAC, or virtio fallback.

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m unittest discover -s test -p 'test_phase2_build.py' -v && python3 -m unittest discover -s test -p 'test_rng_product_gate.py' -v`
Expected: FAIL because the RNG test target and source gate are absent.

- [ ] **Step 3: Add deterministic manifest and documentation**

Wire only the model manifest into `rng-test`, keep product linkage unchanged, and document FEAT_RNG floor, the failure policy, request/reseed limits, and lack of certification claim.

- [ ] **Step 4: Run final verification**

Run: `make host-check phase2-product-check rng-test`
Expected: all host tests pass, Phase 2 strict and stock firmware checks pass, and all RNG vectors pass.

---

## Execution Handoff

Execute tasks in order using subagents for isolated files, then perform one whole-branch review. Do not link RNG into the product manifest until the reviewer confirms the feature gate, source-health behavior, DRBG vectors, and error wiping.
