# Product DHCP Runtime Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Connect a reusable assembly virtio-net runtime to the K18-ARM product and acquire a real DHCPv4 lease only after existing strict platform and DMA proof gates pass.

**Architecture:** Extract reusable product runtime behavior from the isolated live probe without importing its deterministic peer or fixture MAC. Reuse the canonical platform/MMU proof, DMA records, transport, and bounded protocol modules; read the device MAC from the authorized virtio config window and obtain a dynamic lease through strict QEMU user networking. Keep the default network path fail-closed when any proof is absent, and keep stock AAVMF's existing `FDT_MISSING` result.

**Tech Stack:** AArch64 assembly for all product logic, Python 3 only for build/test harnesses, existing QEMU/AAVMF strict test profile, existing protocol RAM models.

**Spec:** `docs/superpowers/specs/2026-12-08-product-dhcp-runtime-design.md`

## Global Constraints

- Do not weaken UEFI FDT provenance, final EFI MMIO map coverage, audited MMU mapping, or candidate coherency checks.
- No MMIO register/config access before canonical `k18_virtio_mmio_hw_bind` succeeds for the exact candidate.
- Product DHCP uses the device MAC and a dynamic lease; never compile the deterministic loopback peer's fixture address into product code.
- Require virtio-net `VIRTIO_NET_F_MAC` (feature bit 5) before reading the MAC or publishing queues.
- Hardware config reads are limited to generation at `0x0fc` and device config `0x100..0x1ff`, through the active canonical binding with aperture checks; config writes remain unavailable.
- Product code is assembly only; Python is restricted to build, fixture and test tooling.
- Every queue wait has a physical-counter deadline and an independent finite poll/iteration limit.
- Device-owned pages are not reclaimed or reused after malformed completions, packets, failed DMA transitions, or timeouts.
- Preserve root Apache License 2.0 and add no incompatible dependencies or copied implementation code.
- Keep the Phase 2 baseline manifest hash `713ebdfe40bcecf3d2db7b611133335aea32ed0c` in the report; the product manifest is expected to change for network integration.
- No TCP, TLS, HTTP, renewal, SMP, release publishing, commits, or pushes in this milestone.

## Review Focus

- A candidate with no matching canonical MMU authorization must produce no MMIO access; test the register model's access counter.
- Missing MAC feature, stale or mismatched config generation, invalid MAC, and out-of-aperture config offsets must fail before publishing queues; test each case and prove no config access occurs before binding.
- DMA allocation or queue setup failure must not set `DRIVER_OK`; inspect transport status and owned pages.
- Malformed used entries and DHCP replies must not release/reuse device-owned memory or emit DHCP-ready; test each failure class.
- Stock AAVMF with `FDT_MISSING` must not enter the product network runtime; assert the negative boot marker and bounded completion.

---

### Task 1: Product device-config and runtime ABI

**Files:**
- Modify: `src/arm64/virtio_mmio_hw.S`, `src/arm64/virtio_mmio_hw_abi.inc`
- Create: `src/arm64/net_runtime.S`, `src/arm64/net_runtime_abi.inc`
- Test: `test/virtio_mmio_model.S`, `test/test_virtio_mmio_model.py`, new `test/net_runtime_model.S`, `test/net_runtime_model.ld`, `test/test_net_runtime_model.py`

**Interfaces:**
- Extend `k18_virtio_mmio_hw_bind(platform, mmu, candidate, transport_state)` so the singleton backend accepts only its backend-owned `k18_vmio_hw_transport_state` and clears that empty state before binding. Add `k18_virtio_mmio_hw_read_config(platform, mmu, candidate, aligned_offset) -> status/value`, allowing only generation at `0x0fc` and aligned device-config words through `0x1fc`. Add `k18_virtio_mmio_hw_read_mac(platform, mmu, candidate, out, capacity) -> status/6`; it must require active canonical proof and matching transport ops/proofs/candidate/aperture, FEATURES_OK or DRIVER_OK, and negotiated `K18_VMIO_NET_F_MAC`, then check stable generation and a valid MAC.
- Add `k18_net_runtime_init(state, platform, mmu, memory_context, clock_frequency)` and `k18_net_runtime_step(state, now, budget)`; define exact status/state ABI in `net_runtime_abi.inc`. Runtime owns at most one selected coherent candidate, bounded queue states, fixed DMA records, DHCP state, and lease result.
- Product runtime is separate from `test/virtio_hw_probe.S`; shared functions belong under `src/arm64` only after their inputs are product-valid.

- [x] Add RAM-model tests proving config reads require an active canonical proof and exact bounds, config writes are unavailable, and reads fail on generation change, invalid MAC, and insufficient output capacity.
- [x] Add runtime state-model tests for no candidates, non-coherent-only candidates, mismatched MMU proof, successful candidate selection, and failure before `DRIVER_OK`.
- [x] Add a virtio negotiation case rejecting missing `VIRTIO_NET_F_MAC` before config reads or queue publication. Task 1 covers config-read rejection with zero config loads; queue publication is not implemented until Task 2.
- [x] Implement the bounded read-only config API and product runtime ABI/state validation. Validate MAC as six bytes, nonzero, unicast, and not broadcast; use no test fixture fallback.
- [x] Run the focused model targets; see the report for verification results and the compile-time iteration history.

### Task 2: Queue-backed product DHCP runtime

**Files:**
- Modify: `src/arm64/net_runtime.S`, `src/arm64/net_runtime_abi.inc`
- Modify as needed: `src/arm64/dma.S`, `src/arm64/virtio_mmio.S`, `src/arm64/virtio_mmio_hw.S`, existing net ABI/source files
- Test: `test/net_runtime_model.S`, `test/test_net_runtime_model.py`, `test/test_net_dhcp_client_model.py`

**Interfaces:**
- Runtime entry uses the exact canonical `k18_platform_output` and `k18_mmu_output`; no caller-supplied copies or candidate base addresses.
- Select the first candidate whose validated coherent bit and MMU authorization both match; test fail-closed behavior for every skipped candidate.
- Initialize DMA with proven coherent mode, allocate zeroed ring and packet pages with exact provenance, activate RX/TX queues, and construct the DHCP configuration from the device MAC and physical clock frequency.
- `k18_net_runtime_step` performs at most its specified work budget and returns `RUNNING`, `LEASE_BOUND`, `DISABLED`, or a stable error; it never loops without a finite budget.

- [ ] Add failing tests for ownership-safe RX/TX submit/completion, retries within deadlines, DHCP malformed reply rejection, queue exhaustion, timeout, and stable disabled/error states.
- [ ] Implement one bounded DHCP acquisition using existing Ethernet/IPv4/UDP/DHCP code and a fixed descriptor/buffer pool. Reuse descriptors only after validated completion and DMA owner return.
- [ ] Call `k18_dhcp_client_lease` only after the client reaches `BOUND`; store the complete validated lease and emit one product-ready status only then.
- [ ] Ensure device errors leave device-owned pages unavailable and prevent further queue notification; test that invariant.
- [ ] Run DMA, virtio and runtime models plus all protocol models; inspect no runtime API depends on test-only symbols.

### Task 3: Product manifest and boot integration

**Files:**
- Modify: `tools/phase2-build/arm-product.json`
- Modify: `src/arm64/kernel_entry.S`
- Modify: product smoke wrapper under `tools/qemu-profile/` and its `test/` coverage
- Modify: `tools/phase2-build/` product symbol/provenance checks if needed

**Interfaces:**
- Link only production assembly objects needed by the runtime: DMA, transport, hardware backend, network runtime, Ethernet/IP/UDP/DHCP, plus their existing allocator/platform/MMU/clock dependencies.
- After successful Phase 2 and clock gates, call `k18_net_runtime_init` using canonical outputs. On `LEASE_BOUND`, log the address, prefix, router and remaining lease. On `DISABLED`/failure, follow the documented fail-closed non-network product behavior; never write a success marker.
- Do not include `K18_VIRTIO_HW_PROBE_TEST`, `test/` sources, loopback peer code, model hooks, explicit test nonce hooks, or deterministic test MACs in the product ELF.

- [ ] Add product manifest checks proving the runtime symbols are included and all test-only symbols are excluded.
- [ ] Add a strict-profile boot test with no virtio device and assert that no network success marker or MMIO access occurs.
- [ ] Add/adjust a stock AAVMF product test asserting the existing `FDT_MISSING` failure remains unchanged and networking is never entered.
- [ ] Integrate the product call after all Phase 2, MMU and clock success gates, and emit `K18 ARM product DHCP lease pass` only after the validated lease is stored.
- [ ] Run assembly-only, ELF import/relocation/W+X checks and confirm non-network Phase 2 boot paths retain their prior behavior.

### Task 4: Live strict-QEMU DHCP and release evidence

**Files:**
- Create or modify: `tools/qemu-profile/product_dhcp_smoke.py`
- Create or modify: `test/test_product_dhcp_smoke.py`
- Modify: `README.md`, `src/arm64/README.md`, `docs/architecture.md`, `docs/roadmap.md`, `docs/testing/strict-qemu-firmware.md`
- Create: `docs/superpowers/plans/.sdd/product-dhcp-runtime-report.md`

**Interfaces:**
- Boot the actual product EFI/kernel under the strict firmware profile with QEMU `virtio-net-device` and `-netdev user`; do not inject DHCP frames from the deterministic test peer.
- Harness enforces finite firmware, serial and network deadlines and parses a lease marker with dynamic values in the QEMU user-network range.
- Keep the existing separate test-only loopback peer and its deterministic negative fixtures.

- [ ] Add host harness tests for missing marker, malformed lease marker, deadline expiry and QEMU startup failure.
- [ ] Run strict product DHCP acquisition with installed QEMU and exact pinned QEMU `1:10.2.1+ds-1ubuntu3.3`; record the observed dynamic address and marker ordering.
- [ ] Run stock AAVMF and assert it remains at `FDT_MISSING` without network register access.
- [ ] Run `make host-check`, Phase 2 product checks, focused runtime/model tests, reproducible source build, and `git diff --check`.
- [ ] Record changed paths, Apache-2.0, old Phase 2 manifest hash and new product hashes, QEMU versions, negative paths, and explicit remaining TCP/TLS/HTTP limitations.

## Final review

Independently review canonical proof use, config-space bounds/generation/MAC checks, DMA ownership, queue progress and deadlines, fail-closed device errors, DHCP validation, product/test isolation, reproducible build evidence, and Apache-2.0 provenance before marking this milestone complete.
