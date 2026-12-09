# Virtio RX and DHCP Offer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Extend the isolated strict-QEMU virtio probe to send one DHCP Discover, receive one deterministic DHCP Offer, and validate safe RX completion and ownership.

**Architecture:** Keep all product files/manifests unchanged. The test-only guest posts fixed bounded RX buffers, builds and sends a DHCP Discover, then validates TX and RX used-ring entries before parsing the returned Offer. A host-side loopback TCP peer validates the Discover and sends one fixed Offer using QEMU's length-prefixed Ethernet socket framing.

**Tech Stack:** Handwritten AArch64 assembly, Python 3 test tooling, QEMU 10.2.1 socket netdev, existing DMA/virtio/DHCP/IP/UDP helpers.

**Spec:** `docs/superpowers/specs/2026-12-08-virtio-rx-dhcp-design.md`

## Global Constraints

- Keep strict FDT, EFI memory-map, MMU authorization, DMA coherency, and 39-bit aperture checks fail-closed.
- The normal product manifest and normal product ELF must remain unchanged.
- All guest and host packet lengths, queue indices, IDs, used lengths, and deadlines are bounded and validated before access.
- Never reclaim or reuse device-owned memory until a valid used-ring completion is acquired and validated.
- RX/TX probe and protocol helpers remain test-only.
- Host socket peer binds only to loopback and uses finite connect/read/write deadlines.

## Review Focus

- Host socket records must reject truncated, zero, oversized, or out-of-order packet frames; test each.
- DHCP Offer data must match transaction ID and client MAC and reject malformed values; test accepted and rejected inputs.
- RX used-ring index/descriptor/length corruption must not reclaim memory; test invalid ID, duplicate completion, and over-capacity length.
- Shared used-ring must be acquired before reading used elements; preserve the existing ownership API.
- Product isolation must be verified by manifest hash and ELF symbol inspection.

---

### Task 1: Deterministic loopback QEMU peer

**Files:**
- Modify: `tools/qemu_virtio_hw_probe_smoke.py`
- Test: `test/test_virtio_hw_probe_smoke.py`
- Modify: `tools/qemu_asm_smoke.py` only if a reusable bounded callback is needed; avoid changing generic harness unless required.

**Interfaces:**
- Produce a test helper that accepts one QEMU TCP socket connection on `127.0.0.1`, reads one four-byte big-endian length plus one Ethernet frame, validates a DHCP Discover, writes one length-prefixed Offer, then rejects extra frames.
- Keep frame constructors/parsers pure and unit-testable. Exact expected XID and MAC are constants shared with the guest probe.

- [x] Write unit tests for QEMU packet framing in both partial-read and partial-write conditions, valid Discover acceptance, malformed DHCP/UDP/IP/Ethernet rejection, duplicate or extra frames, and bounded frame sizes.
- [x] Run `wsl.exe -e python3 -m unittest discover -s test -p test_virtio_hw_probe_smoke.py -v` and verify the new tests fail before the helper exists.
- [x] Implement the loopback peer with finite socket timeouts and exact single-frame protocol. Offer values: offered address `10.0.2.15`, server `10.0.2.2`, subnet `255.255.255.0`, router `10.0.2.2`, lease 3600 seconds. Reject any Discover whose op/htype/hlen, XID, client MAC, UDP ports, IP protocol, or lengths do not match.
- [x] Run focused tests and require all peer/framing tests to pass.

### Task 2: Test-only RX descriptors and DHCP probe

**Files:**
- Modify: `test/virtio_hw_probe.S`
- Modify: `tools/phase2-build/virtio-hw-probe-test.json`
- Test: extend `test/virtio_mmio_model.S` and/or add a focused RX completion model only if existing model interfaces cannot express required malformed cases.

**Interfaces:**
- Reuse `k18_dma_alloc`, `k18_dma_for_device_read`, `k18_dma_for_device_write_shared_read`, `k18_dma_shared_read_acquire`, `k18_dma_device_read_done`, `k18_virtio_queue_publish`, `k18_virtio_queue_complete`, and `k18_virtio_queue_notify`.
- Reuse existing DHCP client/parser and IPv4/UDP helpers from `src/arm64`; inspect their ABI includes and preserve exact signatures.
- RX queue is index 0, TX queue is index 1, and queue size remains 8. The strict test device remains coherent and identity-mapped inside the existing 39-bit DMA aperture.

- [x] Add failing model vectors for successful RX completion and invalid used descriptor ID, duplicate completion, and used length exceeding the posted buffer; verify failure retains DMA ownership.
- [x] Add RX buffer pages and descriptors before queue activation. Publish descriptors/available entries while CPU-owned, then hand buffers to device-write ownership and ring pages to their existing valid owners. Do not modify device-owned ring entries after activation.
- [x] Require `MRG_RXBUF` for the test probe so QEMU writes `num_buffers`. Validate the complete RX header and accept exactly one buffer. Exercise counts 0, 1, and 2 in the RAM model.
- [x] Build one bounded DHCP Discover payload and wrap it in Ethernet/IPv4/UDP with valid lengths and checksums as required by existing code. Send it through TX queue 1.
- [x] Poll TX and RX used rings with independent one-second counter deadlines plus finite iteration caps. Acquire the shared used-ring before reading used elements. Require RX completion ID/length to refer to the posted descriptor and a payload within the allocated page.
- [x] Parse Ethernet, IPv4, UDP, and DHCP layers with exact actual lengths; pass the Offer to the existing DHCP client/parser. Emit `K18 ARM virtio DHCP offer pass` only after one matching Offer is accepted.
- [x] Re-run focused assembly model tests and confirm no new symbols enter `arm-product.json`.

### Task 3: Strict QEMU exchange, documentation, and verification

**Files:**
- Modify: `tools/qemu_virtio_hw_probe_smoke.py`
- Modify: `test/test_virtio_hw_probe_smoke.py`
- Modify: `README.md`, `src/arm64/README.md`, and `docs/testing/strict-qemu-firmware.md`
- Create: `docs/superpowers/plans/.sdd/virtio-rx-dhcp-report.md`

- [x] Bind a host listener to `127.0.0.1:0` and keep it open through the test. Start the bounded peer concurrently and pass the selected port to QEMU via `-netdev socket,id=net0,connect=127.0.0.1:<ephemeral-port> -device virtio-net-device,netdev=net0`. Terminate the peer and QEMU and remove temporary files on every exit path.
- [x] Require ordered guest markers for TX completion, Offer acceptance, and probe completion. Require peer confirmation that exactly one valid Discover was received and one Offer sent.
- [x] Run focused smoke tests; `wsl.exe -e make phase2-virtio-hw-probe-check`; `wsl.exe -e make phase2-product-check`; relevant DMA/virtio/DHCP/IP/UDP model tests; `wsl.exe -e make host-check`; and `git diff --check`.
- [x] Compare `tools/phase2-build/arm-product.json` blob hash with the pre-task value `713ebdfe40bcecf3d2db7b611133335aea32ed0c`; inspect product ELF symbols to confirm the normal product still excludes DMA, virtio, and network helpers.
- [x] Record environment, commands, observed serial/peer evidence, test results, product hash, and review notes in `.sdd/virtio-rx-dhcp-report.md`.

## Final review

Independently review the completed task for protocol bounds, QEMU host framing, deadlines, DMA ownership transitions, used-ring acquire ordering, exception/timeout cleanup, and product isolation before marking this milestone complete.

- [x] Independent review approved the fixed `num_buffers` guard, bounded RX completion path, loopback peer, and product isolation. Exact pinned QEMU `1:10.2.1+ds-1ubuntu3.3` passed the DHCP smoke and strict/stock product checks.
