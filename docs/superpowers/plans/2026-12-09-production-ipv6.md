# Production IPv6 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Each task needs an independent review before the next task starts.

**Goal:** Add tested dual-stack IPv6 HTTPS service to K18 ARM on the supported strict-QEMU profile.

**Architecture:** Extend the existing single-connection assembly service and single RX owner. Add bounded RA, SLAAC/DAD, and neighbor state; route IPv6 TCP through the shared guarded virtio path. Keep product IPv6 disabled until all layers and live tests pass.

**Tech Stack:** AArch64 assembly product, Python host/QEMU harnesses, existing QEMU and OpenSSL test tooling.

**Spec:** `docs/superpowers/specs/2026-12-09-production-ipv6-design.md`

## Global Constraints

- Product implementation remains hand-written AArch64 assembly.
- Keep one RX borrower/rearmer and the bounded single-core service loop.
- Use bounded static storage and the existing guarded shared-ring DMA/TX ownership path.
- Reject IPv6 extension headers and fragments; document this profile limit.
- Use RNDR-backed DRBG output for fresh SLAAC interface IDs and run DAD before enabling an address.
- Validate RA hop limit 255, link-local source, ICMPv6 checksum, message type/code, options, and lifetimes. RA is unauthenticated link input; first valid router candidate wins until expiry; conflicting live candidates cannot replace it.
- Bound neighbor cache, reachable lifetime, stale probing, and failed-probe recovery.
- Keep IPv6 out of the product manifest until Task 5 acceptance is complete.
- Root project license remains Apache-2.0; keep third-party license notices separate.

## Review Focus

- Malformed IPv6/ICMPv6 lengths, options, checksums, and hop limits must not change service or neighbor state; Task 1 and Task 2 models cover these.
- A conflicting or expired RA must not silently replace a live route or preserve an expired one; Task 3 tests this.
- DAD conflict and RNG failure must prevent address activation; Task 3 tests both.
- Neighbor exhaustion, stale entries, and failed probes must not trigger unbounded work or stale-MAC sends; Task 2 tests this.
- TCP peer/source/destination mismatch and queue contention must not corrupt the IPv4 service or DMA ownership; Task 4 tests this.

---

### Task 1: Router Advertisement parsing

**Files:**
- Modify: `src/arm64/net_icmp6.S`
- Modify: `src/arm64/net_icmp6_abi.inc`
- Modify: `test/net_icmp6_model.S`
- Modify: `test/test_net_icmp6_model.py`

**Interfaces:** Extend the existing `k18_net_icmp6_parse(view, payload, hop_limit, out)` output record with RA fields and prefix/router lifetimes. Preserve existing RS/NS/NA behavior and status values.

- [ ] Add model cases for valid RA, link-local source requirement, hop limit other than 255, bad checksum, invalid router lifetime/options, truncated option, and unsupported message code. Assert rejected input leaves output unchanged.
- [ ] Run `make phase2-builds` and `python -m pytest test/test_net_icmp6_model.py -q`.
- [ ] Implement bounded RA parsing with strict option lengths and output validation.
- [ ] Run the same tests and `git diff --check`.

### Task 2: Bounded IPv6 neighbor state

**Files:**
- Create: `src/arm64/net_ipv6_control.S`
- Create: `src/arm64/net_ipv6_control_abi.inc`
- Create: `test/net_ipv6_control_model.S`
- Create: `test/net_ipv6_control_model.ld`
- Create: `test/test_net_ipv6_control_model.py`
- Modify: `Makefile`

**Interfaces:** Define `k18_net_ipv6_control_init(state, tick_hz, local_mac)`, `k18_net_ipv6_control_input(state, parsed_ipv6, parsed_icmp6, ethernet_source_mac, now)`, `k18_net_ipv6_control_step(state, now)`, and `k18_net_ipv6_control_lookup(state, address, now, out)` in the new ABI. Use fixed-size bounded records and return explicit unresolved/pending/ready/expired/error statuses.

- [ ] Add model tests for neighbor insertion, duplicate/conflicting updates, capacity exhaustion, reachable-to-stale transition, bounded unicast NS retries, failed-probe invalidation, and exact expiry.
- [ ] Add model tests that unrelated TCP traffic cannot refresh or replace a neighbor mapping.
- [ ] Implement the fixed-size neighbor cache and bounded timer/retry state machine; no packet processing allocation.
- [ ] Run `python -m pytest test/test_net_ipv6_control_model.py -q` and `make phase2-builds`.

### Task 3: SLAAC, DAD, and default route lifetime

**Files:**
- Modify: `src/arm64/net_ipv6_control.S`
- Modify: `src/arm64/net_ipv6_control_abi.inc`
- Modify: `test/net_ipv6_control_model.S`
- Modify: `test/test_net_ipv6_control_model.py`
- Modify: `docs/architecture.md`

**Interfaces:** Extend the control API with RA application and local-address/route snapshots. Obtain IID bytes only through the existing `k18_random_bytes` API, then require a completed DAD interval without a conflicting NS/NA before marking the address usable.

- [ ] Add tests for RNDR/DRBG failure, fresh IID generation without MAC derivation, DAD success/conflict, valid and invalid prefix flags/lengths, first-router selection, conflicting RA rejection, and prefix/router lifetime expiry.
- [ ] Add tests that the one-second conservative output cutoff blocks sends before lifetime expiry and actual expiry fails closed.
- [ ] Implement bounded RA application, DAD, SLAAC address/router lifetimes, and no-route/address-expired status.
- [ ] Document unauthenticated RA trust, hostile-first-RA denial risk, and supported prefix/route limits.
- [ ] Run IPv6 control and ICMPv6 models plus `git diff --check`.

### Task 4: Dual-stack TCP service integration

**Files:**
- Modify: `src/arm64/net_service.S`
- Modify: `src/arm64/net_service_abi.inc`
- Modify: `src/arm64/net_runtime.S`
- Modify: `src/arm64/net_runtime_abi.inc`
- Modify: `tools/arm_https_manifest.py`
- Modify: `test/net_service_model.S`
- Modify: `test/test_net_service_model.py`
- Modify: `test/test_arm_https_manifest.py`

**Interfaces:** Extend connection/service state with an explicit address family and 16-byte local/peer address snapshots. Keep existing IPv4 ABI behavior compatible. Add IPv6 receive dispatch and use `k18_net_tcp_frame6_build` after successful next-hop lookup; all sends continue through the existing guarded queue submission.

- [ ] Add service model cases for IPv6 TCP handshake tuple validation, wrong local address, mismatched family, unresolved neighbor, TX pending contention, RX rearm exactly once, and unchanged IPv4 behavior.
- [ ] Add product-manifest assertions requiring `net_icmp6.S`, `net_tcp_frame6.S`, and `net_ipv6_control.S` only when IPv6 product enablement is explicit.
- [ ] Implement dual-stack dispatch and frame building while keeping IPv6 product enablement off by default.
- [ ] Run service models, manifest tests, `make check-assembly-only kernel-elf-check`, and the strict product build.

### Task 5: Controlled QEMU and HTTPS acceptance

**Files:**
- Create: `tools/qemu_ipv6_https_smoke.py`
- Create or modify: `test/test_qemu_ipv6_https_smoke.py`
- Modify: `Makefile`
- Modify: `docs/roadmap.md`
- Modify: `README.md`
- Modify: `docs/architecture.md`

**Interfaces:** The test harness starts the strict QEMU profile and a controlled IPv6 peer, applies RA/ND events, then checks live HTTPS behavior with OpenSSL. It must enforce finite boot, RA, neighbor, and TLS deadlines and use generated test identity material under ignored `build/` paths.

- [ ] Add harness tests for missing boot marker, malformed address result, missing HTTPS response, timeout, and QEMU startup failure.
- [ ] Add controlled-peer cases for RA/SLAAC/DAD, NS/NA resolution, malformed ND rejection, router/prefix expiry, and dual-stack GET/HEAD.
- [ ] Run focused models, `make host-check`, `make phase2-https-product-check`, the new IPv6 HTTPS gate, `make phase2-check`, and `git diff --check` using `TMPDIR=/home/imattas/k18-test-tmp` under WSL.
- [ ] Enable IPv6 in the product manifest only after all strict-QEMU acceptance checks pass; keep stock AAVMF fail-closed.
- [ ] Update roadmap/readme with tested profile, limits, and remaining physical-hardware caveats.

## Final review

Run an independent security review over RA/ND parsing, lifetime arithmetic, service family dispatch, neighbor-cache state transitions, and guarded TX integration. Resolve any high-impact findings, rerun the focused and aggregate gates, and verify the final source tree remains Apache-2.0 with accurate third-party notices.
