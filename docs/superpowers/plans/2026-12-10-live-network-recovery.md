<!-- SPDX-License-Identifier: Apache-2.0 -->
# Live Network Recovery Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Recover K18 ARM networking after a confirmed virtio reset by coordinating SMP quiescence, starting a fresh network epoch with newly allocated DMA records, reacquiring DHCP, and resuming HTTPS safely.

**Architecture:** CPU0 closes admission and coordinates a bounded pause/ack barrier with workers and dispatcher. Once every lease and pending disposition is drained, CPU0 confirms reset, retains old DMA records, allocates fresh records, advances generations, clears client state, rebuilds queues, and starts DHCP with a fresh XID. Product service admission resumes only after a validated matching ACK; any uncertain transition remains disabled.

**Tech Stack:** Hand-written AArch64 assembly product, existing DMA/virtio and SMP ABIs, assembly RAM models, Python test harnesses, strict QEMU live network tests.

**Spec:** `docs/superpowers/specs/2026-12-10-live-network-recovery-design.md`

## Global Constraints

- CPU0 alone owns virtio MMIO, DMA rings, and device-owned packet buffers.
- Earlier DMA records are never reused or returned to the allocator during a boot.
- Worker/client/TLS state is wiped only after lease release and dispatcher quiescence.
- All bounds, waits, retries, memory use, and recovery epochs are fixed and checked.
- Recovery requires the existing validated platform/MMU proof and a confirmed status-zero reset.
- DHCP ACK must match a fresh nonzero transaction ID before service resumes.
- Product remains assembly-only and Apache-2.0.

## Review Focus

- Worker does not acknowledge pause while holding a client lease or pending TX disposition: pause barrier test with held lease and delayed release.
- Old DMA completion arrives after queue-generation change: stale generation completion test and quarantine assertion.
- Reset reports success while backend leaves queue-ready state set: RAM transport model asserts queue-ready clears only after status reaches zero.
- Replacement DMA allocation exhausts capacity: recovery remains disabled with old records pinned and no partially active queue.
- DHCP receives stale or malformed reply before valid ACK: runtime and live peer tests prove acquisition continues and the stale reply cannot bind.

---

### Task 1: Model reset completion semantics

**Files:** `src/arm64/virtio_mmio_hw.S`, `test/virtio_mmio_model.S`, `test/test_virtio_mmio_model.py`.

- [x] Add a failing backend-model assertion that writing STATUS=0 clears both modeled queue-ready registers only when the reset callback returns confirmed success.
- [x] Verify reset-stuck and backend-error cases retain failure status and do not simulate cleared queues.
- [x] Implement reset-to-zero queue-ready clearing in the RAM callback, preserving real-hardware register behavior.
- [x] Run `python3 -m unittest discover -s test -p test_virtio_mmio_model.py -v`.

### Task 2: Add bounded worker recovery barrier

**Files:** `src/arm64/smp_worker_sched.S`, `src/arm64/smp_worker_sched_abi.inc`, `src/arm64/net_smp_product.S`, `src/arm64/net_smp_route.S`, `src/arm64/net_smp_bridge.S`, dispatcher/client APIs, SMP model tests.

- [x] Add a failing-valid-SYN regression proving the listener gate closes both dual-stack and bootstrap-only TCP admission; direct route, both bridge APIs, and both dispatcher ingress submit APIs reject while closed.
- [x] Add a public CPU0 bridge-pin retry operation that releases only the saved slot/client-generation/qgen identity; retain the pin on bounded failure.
- [x] Add a generation-bound scheduler pause request/poll/cancel protocol. It requires both ingress gates closed, exact queue generation, and clean worker runtime; the secondary ACKs only after a completed idle turn and remains parked.
- [x] Add dispatcher-owned read-only quiescence validation for all four queue streams, endpoint sequences/indexes, all 32 slabs, and both egress pending records.
- [ ] Integrate those proofs into a bounded recovery coordinator that settles staged SYN-ACK and bridge pin, drops/releases old queue dispositions, and verifies every client lease before global pause success.
- [ ] Add recovery-only batch client abort after global quiescence. Validate exact fixed service/HTTPS/IPv6 pointer bindings and statuses under the client lock, require zero leases and old queue generation, prevent timer reaping, scrub all mutable row state, and preserve global/client generation counters and immutable site/timing configuration.
- [ ] Add a dispatcher rekey API that requires all queue directions empty, all slabs FREE, and product proof of zero client leases; advance a nonzero monotonic queue epoch without wrap and publish it to all endpoints.
- [ ] Add resume API that requires the exact paused token and dispatcher generation, then rebinds worker runtime state before reopening assignments; reject stale acknowledgements and generations.
- [ ] Add tests for worker timeout, stale ACK, held lease, staged SYN-ACK, bridge-held pin, held TX disposition, queue full, active row lease, and resume with stale message.
- [ ] Run the worker scheduler, client lease, dispatcher, bridge, and routing model tests.

### Task 3: Allocate fresh bounded DMA epochs

**Files:** `src/arm64/net_runtime_abi.inc`, `src/arm64/net_runtime.S`, `src/arm64/dma.S`, runtime models and linker memory budget assertions.

- [ ] Add tests for initial epoch and one recovery epoch, asserting all eight replacement record handles/bases differ from the first epoch, old records remain allocated and unchanged, and per-epoch cap exhaustion fails before activation.
- [ ] Add a fixed epoch counter and fixed maximum epoch count derived from the reviewed BSS/physical-memory budget; reject overflow and wrap.
- [ ] Refactor attachment so each epoch uses a distinct eight-record bank, clears ring ledgers/rings, and never zeroes or releases an old DMA allocation.
- [ ] Re-run image size, BSS, stack, allocator provenance, and DMA cache ownership checks.

### Task 4: Implement runtime recovery state transition

**Files:** `src/arm64/virtio_mmio.S`/ABI, `src/arm64/net_runtime.S`/ABI, `src/arm64/virtio_mmio_hw.S`, `test/net_runtime_model.S`, `test/test_net_runtime_model.py`.

- [ ] Add a runtime model that injects a device NEEDS_RESET while service is active; first assert current product fails closed and the test demonstrates the missing recovery behavior.
- [ ] Add `k18_net_runtime_recover(runtime, now)` restricted to the canonical runtime, CPU0 binding, proof-validated candidate, exactly one bounded recovery attempt per fault, and the worker barrier from Task 2.
- [ ] Confirm virtio reset status reaches zero before incrementing the epoch or allocating new DMA records.
- [ ] Rebind transport with existing proofs, configure fresh queues from the new record bank, post fresh RX, send a new DHCPDISCOVER, and keep admission disabled.
- [ ] On matching ACK, refresh lease/ARP/IPv6 runtime configuration, resume workers on the new generation, then reopen HTTPS admission. All other results keep runtime DISABLED and preserve every old record.
- [ ] Exercise stuck reset, backend errors, proof mutation, stale completions, malformed used entries, DMA exhaustion, and stale DHCP replies.
- [ ] Run both `test_net_runtime_model.py` variants plus product-policy and ownership suites.

### Task 5: Integrate product event recovery and live acceptance

**Files:** `src/arm64/net_service.S`, kernel/product loop, `tools/qemu_*`, `Makefile`, `.github/workflows/ci.yml`, docs.

- [ ] Add a strict-QEMU network peer that triggers one device reset after initial DHCP/TLS service, offers a different IPv4 address, and rejects the old XID.
- [ ] Add live acceptance for worker pause, new epoch queues, retained old DMA, DHCP ACK, and a subsequent certificate-verified HTTPS request.
- [ ] Add malformed/stuck reset negative live cases and require no post-failure TX or readiness marker.
- [ ] Include the recovery gate in `phase2-check` and CI, run the full `make clean && make phase2-check && make reproduce-check`, and measure final image/BSS/worker timeout bounds.
- [ ] Update architecture, roadmap, README, and SECURITY only to claims supported by test evidence; retain source-preview and physical-board caveats.
- [ ] Obtain a final independent code/security review and resolve every high/critical finding before pushing the release-ready state.
