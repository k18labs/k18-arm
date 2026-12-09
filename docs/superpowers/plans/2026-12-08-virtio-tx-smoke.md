# Test-only virtio TX and completion milestone

## Goal

Extend the strict QEMU virtio probe from queue activation to one real transmitted Ethernet frame, a polled used-ring completion, and a host-side packet capture assertion. The shipped product manifest remains at Phase 2.

## Design

- Reuse the validated strict QEMU platform/MMU authorization, coherent DMA registry, six existing ring pages, shared-read used-ring state, `k18_virtio_queue_publish`, `k18_virtio_queue_notify`, `k18_dma_shared_read_acquire`, `k18_virtio_queue_complete`, and `k18_dma_device_read_done`.
- Allocate a seventh zeroed DMA page for one TX buffer. Before queue activation, create one descriptor, one available-ring entry, and one software ownership-ledger entry. The descriptor and packet are device-read-owned; the used ring is device-write/shared-read-owned. The CPU must not write the available ring after activation.
- Build a single 60-byte Ethernet broadcast ARP request (18 bytes of zero padding) after a 12-byte zeroed modern virtio-net header. The negotiated driver feature set remains `VERSION_1` only, so no checksum, segmentation, or other offload metadata is used. Virtio 1.2 requires `num_buffers` to be zero on transmit and says the header and packet are sent as one output descriptor.
- After `DRIVER_OK`, notify TX queue 1 using the MMIO queue-index notification. Poll with both a physical-counter deadline and an independent iteration limit. After reading an advanced `used.idx`, acquire shared-read ownership before inspecting the corresponding used element. Accept only descriptor ID 0 and used length 0; only then retire software ownership and return the packet DMA allocation to CPU ownership.
- Any notify failure, malformed completion, or timeout returns an error while the packet allocation remains device-owned. There is no queue reset/reuse path in this milestone.
- QEMU's `filter-dump` writes a temporary pcap for `net0`. Host tooling must parse the pcap safely and require exactly one matching complete 60-byte Ethernet frame; serial `DRIVER_OK` alone is not proof of TX.

## Source changes

- Modify `test/virtio_hw_probe.S` only for the live test path.
- Add `src/arm64/net_l2.S` to `tools/phase2-build/virtio-hw-probe-test.json` if the probe uses the existing bounded ARP writer.
- Update `tools/qemu_virtio_hw_probe_smoke.py` to capture and validate a temporary pcap and require the ordered TX-completion marker.
- Update `test/test_virtio_hw_probe_smoke.py` with pcap parser and marker-order regression tests.
- Update the test-only probe README/docs to describe packet transfer and completion accurately.
- Do not modify `tools/phase2-build/arm-product.json` or enable networking in product.

## Verification

1. Add host tooling tests first and show the focused smoke tests fail before the probe can provide the completion marker/capture result.
2. Run `make phase2-virtio-hw-probe-check`; expect strict QEMU to boot, activate queues, send the ARP frame, complete descriptor 0 with used length 0, and produce exactly one matching 60-byte packet capture.
3. Run `make phase2-product-check`, focused virtio model tests, `make host-check`, and `git diff --check`.
4. Verify the product manifest remains unchanged and the probe/backend/network helper symbols stay test-only.
5. Obtain independent review focused on DMA ownership, ring write ordering, poll bounds, used-ring acquire-before-read ordering, pcap parsing, and test/product isolation.

## Constraints

- No CPU writes to a device-owned ring page.
- No used-ring element read before shared acquire.
- No packet buffer reclaim until a structurally valid completion.
- Keep all addresses inside the validated 39-bit aperture and all frame operations bounded.
- Preserve assembly-only product policy; Python is host-side test tooling only.
