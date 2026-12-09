# Virtio Ring Reuse and DHCP Lease Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Safely append split-virtqueue work after device activation and prove a live DHCP Discover/Offer/Request/ACK exchange reaches BOUND.

**Architecture:** Add a coherent-only DMA shared-write/read state for descriptor and available rings, plus a queue append operation whose software ledger and release barrier precede the visible available index. Extend the isolated probe to rearm one completed RX page and reuse a completed TX descriptor for DHCP Request, then validate ACK and the bounded lease.

**Tech Stack:** AArch64 assembly, Python 3 host tests, QEMU 10.2.1 pinned package, existing DHCP/IP/UDP/virtio/DMA helpers.

**Spec:** `docs/superpowers/specs/2026-12-08-virtio-ring-reuse-dhcp-lease-design.md`

## Global Constraints

- The new shared-write DMA state is allowed only on proven coherent allocations.
- Descriptor and available ring memory stays CPU-write/device-read shared after activation; used rings stay device-write/CPU-read shared.
- Queue publication must validate the descriptor ledger and capacity before advancing `avail.idx`.
- Acquire shared used-ring ownership before reading used entries; validate ID, length and completion movement before releasing buffers.
- The test probe must require `MRG_RXBUF` and reject RX `num_buffers` other than 1.
- No timeout, malformed packet, malformed completion, or failed DMA transition may make device-owned memory reusable.
- Preserve the product manifest blob hash `713ebdfe40bcecf3d2db7b611133335aea32ed0c` and keep all test sources out of the product ELF.

## Review Focus

- A failed queue submission must not advance the visible available index or leave software ledger ownership set; test each.
- Available index and ring-slot calculations must wrap modulo 16 bits and queue size; test wrap and exhausted queue state.
- CPU descriptor mutation after activation is allowed only after that exact ID has completed; test duplicate submit rejection.
- RX page must make the `DEVICE_WRITE -> CPU -> DEVICE_WRITE` transitions only after valid used completion and bounded Offer parsing.
- DHCP ACK must match transaction ID, client MAC, server ID and offered address; test wrong-XID/server/address ACK rejection.

---

### Task 1: Shared DMA writer state and queue append

**Files:**
- Modify: `src/arm64/dma.S`, `src/arm64/dma_abi.inc`
- Modify: `src/arm64/virtio_mmio.S`, `src/arm64/virtio_mmio_abi.inc`
- Test: `test/dma_model.S`, `test/test_dma_model.py`, `test/virtio_mmio_model.S`, `test/test_virtio_mmio_model.py`

**Interfaces:**
- Add `K18_DMA_OWNER_DEVICE_READ_SHARED_WRITE=4`.
- Add `k18_dma_for_device_read_shared_write(record, 0, full_bytes)` and `k18_dma_shared_write_release(record, 0, full_bytes)`.
- Add `K18_VMIO_Q_NEXT_AVAIL` in the existing queue-state padding at offset 6; do not increase `K18_VMIO_Q_STATE_BYTES`.
- Add `k18_virtio_queue_submit(queue_state, descriptor_id, avail_ring_base, avail_dma_record)`. It writes the avail ring slot from `NEXT_AVAIL`, calls the exact-record coherent release barrier, validates/publishes the descriptor through the existing queue ledger, then advances the visible and software indices only on success.
- Queue activation accepts owner 4 only for descriptor/available records and owner 3 only for used records.

- [x] Write failing DMA tests for allowed coherent transition/release and rejection cases: wrong owner, non-coherent, forged/interior/stale record, partial range, and exclusive transition while shared.
- [x] Write failing transport vectors for initial submit, resubmit after completion, ring wrap, full outstanding capacity, invalid ID/capacity, and no visible-index/ledger mutation on rejected submission.
- [x] Implement the owner state, ABI helpers, queue-submit API, and queue-activation checks. Keep the release barrier before the visible index store.
- [x] Run focused DMA and virtio model tests; require all tests to pass.

### Task 2: Live DHCP Request/ACK and descriptor reuse

**Files:**
- Modify: `test/virtio_hw_probe.S`, `test/virtio_hw_probe_rx.inc`
- Modify: `tools/phase2-build/virtio-hw-probe-test.json`
- Modify: `tools/qemu_virtio_hw_probe_smoke.py`, `test/test_virtio_hw_probe_smoke.py`
- Modify: `test/virtio_mmio_model.S` and its Python wrapper for RX header and completion reuse cases.

**Interfaces:**
- Use the Task 1 shared-write owner APIs and `k18_virtio_queue_submit` for RX/TX avail updates.
- Reuse existing `k18_dhcp_client_next_tx`, `k18_dhcp_client_input`, and `k18_dhcp_client_lease` plus IPv4/UDP builders/parsers.
- Keep one RX buffer and one TX packet page; each first completion must be validated before its page/descriptor is reposted.

- [x] Extend the test peer to require Discover, send one Offer, require the DHCP Request matching offered IP/server/XID/client, send one ACK, and reject extra frames. Add bad ACK and timeout host tests.
- [x] After Offer completion and parsing, return the RX page to the device-write owner, rebuild descriptor 0, append it to RX avail index 2, and notify queue 0.
- [x] Obtain DHCP Request from the existing client, rebuild the bounded Ethernet/IPv4/UDP packet, publish descriptor 0 on TX avail index 2, and notify queue 1 only after valid TX completion reclaimed its packet page.
- [x] Poll the second TX and RX used entries using `last_used & (queue_size-1)` ring slots. Validate repeated descriptor ID 0 and exact bounded lengths.
- [x] Feed the ACK through existing parsers/client; require `BOUND` and verify the lease record address `10.0.2.15`, server/router `10.0.2.2`, subnet `255.255.255.0`, lease `3600`.
- [x] Emit `K18 ARM virtio DHCP lease pass` only after the BOUND lease is verified. Test wrong XID, server and leased address rejection.
- [x] Keep serial, peer, TX and RX deadlines finite; update the test-only manifest only.

### Task 3: Documentation and release checks

**Files:**
- Modify: `README.md`, `src/arm64/README.md`, `docs/architecture.md`, `docs/roadmap.md`, `docs/testing/strict-qemu-firmware.md`
- Create: `docs/superpowers/plans/.sdd/virtio-ring-reuse-dhcp-lease-report.md`

- [x] Run focused host tests, relevant network/DMA/virtio models, `make phase2-virtio-hw-probe-check`, `make phase2-product-check`, `make host-check`, and `git diff --check`.
- [x] Repeat the DHCP exchange and strict/stock product smoke using the extracted exact pinned QEMU executable `1:10.2.1+ds-1ubuntu3.3` from Ubuntu snapshot `20261203T164701Z`; do not change installed system QEMU packages.
- [x] Verify the product manifest blob hash and inspect product ELF symbols.
- [x] Record positive/negative exchange evidence, exact environment and review results in the report.

## Final review

Independently review DMA ownership state transitions, submit failure atomicity, ring wrap/order, TX/RX descriptor reuse, DHCP ACK validation, deadlines, and product isolation before closing this milestone.
