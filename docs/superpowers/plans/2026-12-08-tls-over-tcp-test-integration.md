# TLS-over-TCP Test Integration Plan

> **For agentic workers:** Use the subagent-driven implementation method for independent build/harness/review tasks; keep the assembly adapter and manifest changes coordinated.

**Goal:** Prove the isolated TLS 1.3 server over K18 ARM's current single-connection TCP service using a real OpenSSL client and live entropy.

**Architecture:** Add a test-only assembly callback and manifest. The callback adapts the TCP service's copied 1 KiB application chunks to the TLS stream framer and connection state machine, then serializes up to 65536 bytes of TLS output through the service's single pending TX frame. A Python harness creates an ephemeral P-256 SAN identity in ignored build output, boots strict QEMU, and verifies the endpoint with OpenSSL. Product manifests remain unchanged.

**Tech Stack:** Handwritten AArch64 assembly, existing K18 TCP/TLS/RNG modules, Python `cryptography` tooling, QEMU 10.2.1, OpenSSL 3.x.

**Spec:** `docs/superpowers/specs/2026-12-08-tls-over-tcp-test-integration.md`

## Global Constraints

- Apache-2.0 for first-party sources; generated identity stays under ignored `build/phase2/`.
- Never use deterministic test entropy or deterministic P-256 signing in the live path.
- No TLS, RNG, identity, or HTTP code enters `tools/phase2-build/arm-product.json` in this milestone.
- Keep TCP RX/TX and TLS framing buffers fixed and bounded; no dynamic allocation in assembly.
- Preserve the stream borrow/release rule and exact consumed-byte cursor across input suffixes.
- One TCP service connection only; no claim of general TLS compliance, concurrency, or physical support.

## Review Focus

- QEMU lacks RNDR or RNDR health fails: gate startup and emit no TLS success marker.
- A TCP segment contains partial/multiple TLS records: preserve all bytes and process exactly once.
- A TLS server flight spans many TCP frames: preserve buffer/offset through QUEUED/BUSY and do not double-submit.
- Peer closes during handshake/application: send the correct TLS close_notify and finish TCP close.
- Invalid authentication or timeout: never expose plaintext or claim successful interop.

---

### Task 1: Prove the live entropy profile

**Files:**
- Create: `test/rng_live_probe.S`
- Create: `test/test_rng_live_qemu.py`

**Interfaces:** Link production `src/arm64/rng.S` and `src/arm64/aes_gcm.S`; test must read FEAT_RNG and call `k18_rng_init` with real RNDRRS.

- [ ] Add a failing QEMU probe for the selected CPU profile, distinguishing FEAT_RNG absence, production source/health failure status, and successful real seed generation.
- [ ] Run on the proposed `-cpu max` profile; record QEMU version/CPU args and exact result.
- [ ] Exercise the repeated-value source-health failure using the isolated K18_RNG_TEST model; do not replace the live RNDR source with a test hook.
- [ ] Record the confirmed CPU profile for the live harness added in Task 4.
- [ ] If RNDR cannot be proven, stop live TLS interop and report no deterministic substitute.

### Task 2: Add the isolated test manifest and boot callback

**Files:**
- Create: `tools/phase2-build/tls13-tcp-test.json`
- Create: `src/arm64/net_tls_test.S`
- Create: `tools/tls_test_identity.py` (ephemeral identity helper used by build tests and live harness)
- Modify: `src/arm64/kernel_entry.S` to select `K18_TLS_TCP_TEST` only in this manifest.
- Test: `test/test_phase2_build.py`

**Interfaces:** Callback runs after DHCP lease. It calls `k18_rng_init()`, `k18_net_service_init(18443, tick_hz)`, then `k18_tls13_connection_init(ctx, identity_flight, identity_bytes, scalar32, absolute_deadline)`.

- [ ] Verify the manifest is not product-policy eligible and no deterministic test source/define is linked.
- [ ] Fail a manifest-isolation test before adding the valid test manifest.
- [ ] Generate SAN certificate/key material only in a temporary directory for the manifest build test; keep the reusable helper in `tools/tls_test_identity.py`.
- [ ] Build and inspect symbols/undefined imports/W+X after adding all runtime modules and generated identity include path.

### Task 3: Implement bounded TCP/TLS adaptation

**Files:**
- Modify: `src/arm64/net_tls_test.S`
- Use: `src/arm64/net_service.S`, `src/arm64/tls13_stream.S`, `src/arm64/tls13_connection.S`
- Test: `test/tls13_tcp_adapter_model.S`, `test/test_tls13_tcp_adapter.py`

**Interfaces:** RX is a 1024-byte copied TCP chunk; feed consumes part/all and returns a borrowed wire record; release follows TLS `input`. TLS output is staged in 65536 bytes and passed to service send as 1024-byte slices. Do not submit the next slice while `K18_NET_SERVICE_ST_TX_PENDING_LEN != 0`.

- [ ] Add failing assembly model vectors for a split header, split body, coalesced records, a handshake flight >1024 bytes, backpressure, and suffix resubmission.
- [ ] Implement persistent `rx_len/rx_offset` and `tx_len/tx_offset` fields with range checks and fixed buffer bounds.
- [ ] Dispatch `CONN_WIRE` to the TX pump, `CONN_DATA` to a fixed test HTTP response through `k18_tls13_connection_output`, `CONN_ESTABLISHED` to the active state, and `CONN_PEER_CLOSED` to `k18_tls13_connection_shutdown`.
- [ ] Verify all model vectors and that all TLS/network buffers remain disjoint.

### Task 4: Add ephemeral identity and live OpenSSL client

**Files:**
- Create: `tools/qemu_tls_tcp_smoke.py`
- Create: `test/test_qemu_tls_tcp_smoke.py`
- Modify: `src/arm64/net_tls_test.S` to include generated identity symbols.
- Use: `tools/tls_test_identity.py`
- Generated only: `build/phase2/tls13-tcp-identity/identity.inc` and certificate/key inputs.

**Interfaces:** Host harness generates P-256 key + `localhost` SAN certificate, calls `embed_tls_identity.encode_include`, builds the isolated manifest, boots strict QEMU, and connects OpenSSL via loopback host-forward.

- [ ] Test the Python harness's QEMU lifecycle, output markers, OpenSSL argv/profile, timeouts, and cleanup with mocked processes first.
- [ ] Run `openssl s_client` with TLS 1.3, AES-128-GCM, X25519, ECDSA P-256/SHA-256, CA verification, and hostname verification.
- [ ] Send a bounded HTTP GET, verify the exact TLS-protected response, and require a clean `close_notify` exchange.
- [ ] Verify bad trust, unsupported profile, stalled handshake, and RNG failure cannot produce the success marker.

### Task 5: Independent review and status update

**Files:**
- Update: `docs/roadmap.md`
- Update: `docs/architecture.md`
- Review: all newly added assembly, test manifest and harness.

- [ ] Run TLS tests, `make host-check`, `make phase2-product-check`, and the new live QEMU/OpenSSL gate.
- [ ] Independently review record cursor correctness, TX retries, deadline coverage, genuine entropy, identity hygiene, and fatal-alert limitations.
- [ ] Keep product manifest disabled until review and external interop pass; update roadmap to distinguish test-only interop from product service.
