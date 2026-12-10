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
- [x] Integrate those proofs into a bounded recovery coordinator that settles staged SYN-ACK and bridge pin, drops/releases old queue dispositions, and verifies every client lease before global pause success.
- [x] Add recovery-only batch client abort after global quiescence. Validate exact fixed service/HTTPS/IPv6 pointer bindings and statuses under the client lock, require zero leases and old queue generation, prevent timer reaping, scrub all mutable row state, and preserve global/client generation counters and immutable site/timing configuration. The isolated QEMU model covers two live rows, staged SYN-ACK cleanup, immutable config/generation preservation, idempotent repeat, and second-row pointer corruption with no partial mutation.
- [x] Add a dispatcher rekey API that requires all queue directions empty, all slabs FREE, and product proof of zero client leases; advance a nonzero monotonic queue epoch without wrap and publish it to all endpoints.
- [x] Add resume API that requires the exact paused token and dispatcher generation, then rebinds worker runtime state before reopening assignments; reject stale acknowledgements and generations.
- [x] Add tests for worker timeout, stale ACK, held lease, staged SYN-ACK, bridge-held pin, held TX disposition, queue full, active row lease, and resume with stale message.
- [x] Run the worker scheduler, client lease, dispatcher, bridge, and routing model tests.

### Task 3: Allocate fresh bounded DMA epochs

**Files:** `src/arm64/net_runtime_abi.inc`, `src/arm64/net_runtime.S`, `src/arm64/dma.S`, runtime models and linker memory budget assertions.

- [x] Add tests for initial epoch and one recovery epoch, asserting all eight replacement record handles/bases differ from the first epoch, old records remain allocated and unchanged, and per-epoch cap exhaustion fails before activation.
- [x] Add a fixed epoch counter and fixed maximum epoch count derived from the reviewed BSS/physical-memory budget; reject overflow and wrap.
- [x] Refactor attachment so each epoch uses a distinct eight-record bank, clears ring ledgers/rings, and never zeroes or releases an old DMA allocation.
- [x] Re-run image size, BSS, stack, allocator provenance, and DMA cache ownership checks.

### Task 4: Implement runtime recovery state transition

**Files:** `src/arm64/virtio_mmio.S`/ABI, `src/arm64/net_runtime.S`/ABI, `src/arm64/virtio_mmio_hw.S`, `test/net_runtime_model.S`, `test/test_net_runtime_model.py`.

- [ ] Add a runtime model that injects a device NEEDS_RESET while service is active; first assert current product fails closed and the test demonstrates the missing recovery behavior.
- [x] Add `k18_net_runtime_recover(runtime, now)` restricted to the canonical runtime, CPU0 binding, proof-validated candidate, exactly one bounded recovery attempt per fault, and the worker barrier from Task 2.
- [x] Confirm virtio reset status reaches zero before incrementing the epoch or allocating new DMA records.
- [x] Rebind transport with existing proofs, configure fresh queues from the new record bank, post fresh RX, send a new DHCPDISCOVER, and keep admission disabled.
- [x] On matching ACK, refresh lease/ARP/IPv6 runtime configuration, resume workers on the new generation, then reopen HTTPS admission. All other results keep runtime DISABLED and preserve every old record.
- [x] Exercise backend reset errors, stuck/timeout reset results, and stale DHCP replies. A compiled AArch64 fixture links the real recovery entry and asserts lockout, disabled status, lease scrubbing, retained DMA, and no rekey on backend-error and timeout returns; the live peer injects a stale DHCP ACK.
- [x] Exercise reset-proof mutation in the compiled virtio RAM model: after a confirmed reset, change device STATUS, require init to reject the proof without another MMIO write or reset.
- [ ] Exercise malformed used entries and replacement-DMA exhaustion through the full coordinator, plus live malformed/stuck-reset rejection cases. The lower-level models and coordinator reset-error fixture cover adjacent primitives, but these paths still lack direct failure injection.
- [x] Run both `test_net_runtime_model.py` variants plus product-policy and ownership suites.

### Task 5: Integrate product event recovery and live acceptance

**Files:** `src/arm64/net_service.S`, kernel/product loop, `tools/qemu_*`, `Makefile`, `.github/workflows/ci.yml`, docs.

- [x] Add a strict-QEMU network peer that triggers one device reset after initial DHCP/TLS service, offers a different IPv4 address, and rejects the old XID.
- [x] Add live acceptance for worker pause, new epoch queues, retained old DMA, DHCP ACK, and a subsequent certificate-verified HTTPS request.
- [ ] Add malformed/stuck reset negative live cases and require no post-failure TX or readiness marker.
- [x] Include the recovery gate in `phase2-check` and CI, run `make phase2-check` and `make reproduce-check`, and measure final image/BSS/worker timeout bounds.
- [x] Update testing guidance with claims supported by test evidence; retain source-preview and physical-board caveats.
- [x] Obtain a final independent code/security review; no high or critical findings were reported.

### Verified implementation status (2026-12-10)

The strict QEMU recovery gate passed end to end with two workers, a confirmed virtio reset, a second DMA epoch, rejection of a stale DHCP ACK, lease acquisition at `192.0.2.16`, and a certificate-verified HTTPS request. The complete `make phase2-check` passed with 455 host/model tests, product assembly/build checks, strict QEMU DHCP renewal/rebind/NAK/expiry tests, IPv6 service checks, and concurrent two/four-vCPU HTTPS checks. `make reproduce-check` passed. The DHCP NAK case remains terminal and preserves its original error; only live runtime faults with the two-worker coordinator enter automatic recovery. The source preview is Apache-2.0 and remains subject to physical-board validation.

Still open: coordinator-level malformed-used-descriptor and replacement-DMA-exhaustion tests, plus live malformed/stuck-reset cases. Backend-error and stuck/timeout reset results are injected into the compiled recovery coordinator fixture. Reset-proof mutation is rejected by the compiled virtio transport model before any additional MMIO write; it is not injected through the entire recovery coordinator.

Five structural tests cover coordinator ordering and fail-closed cleanup, epoch-cap-before-allocation, old-bank pinning, and reset-proof readback. The compiled recovery fault fixture covers backend-error and timeout/stuck reset results. Fixed an existing `qemu_handoff_reject.py` missing-tail error-path reference discovered by `make check`; the focused 8-test host suite and real `qemu-handoff-reject-check` now pass. The current host suite passes 462 tests.
