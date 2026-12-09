# Shared Virtio Ring Reuse and DHCP Lease Design

## Intent

Extend the test-only DHCP Discover/Offer path through DHCP Request/ACK, while reusing TX and RX descriptors safely after completion. This is the next foundation toward a reusable single-core virtio driver; it does not enable networking in the shipped product.

## Goals

- Add a coherent DMA ownership state for pages that the CPU writes while a device reads, for descriptor and available rings.
- Add a validated release barrier API and queue submission operation that appends a descriptor using a bounded split-ring index and software ownership ledger.
- Reuse one completed TX descriptor and its packet buffer for DHCP Request after the Offer.
- Reclaim and re-post the completed RX buffer before receiving ACK; verify it can complete a second time without corrupting the used-ring sequence.
- Complete the existing DHCP client state machine to BOUND and verify the leased IPv4, server, subnet, router, and lease duration.
- Keep the test-only peer on loopback and the live guest flow bounded by one-second per-operation counter deadlines plus finite poll limits.
- Leave the normal product manifest and ELF unchanged.

## Non-goals

- No product networking activation, generic TCP/IPv6 listener, TLS, or HTTP.
- No queue reset, interrupt mode, non-coherent cache maintenance, or unbounded buffering.
- No multi-buffer receive reassembly. The probe uses one posted full-size RX descriptor and negotiates `MRG_RXBUF` so it can verify `num_buffers=1`.

## Approaches

1. **Reset and rebuild the device between Offer and ACK.** This avoids live ring updates but increases state transitions and loses evidence that a queue can be safely reused.
2. **Add coherent shared CPU-write/device-read ownership for descriptor and available rings (selected).** This preserves coherent ring memory while allowing the driver to publish new entries after completion. Software queue ownership and a release barrier gate every submission.
3. **Pre-post all possible DHCP packets.** DHCP Request depends on the Offer, so the packet cannot be safely prepared before receiving it.

The shared-ring approach is selected because it models the ownership required by a long-running network driver and permits the two-message DHCP state machine to use the real queue path.

## Architecture

Add `K18_DMA_OWNER_DEVICE_READ_SHARED_WRITE` as a coherent-only state. `k18_dma_for_device_read_shared_write(record,0,full_bytes)` transitions an exact registered allocation from CPU ownership after its initial contents are prepared. `k18_dma_shared_write_release(record,0,full_bytes)` validates the same provenance, coherency and state and executes `dmb oshst` without changing ownership. It orders later descriptor/ring/index publication while the device may concurrently read the allocation. It rejects non-coherent, stale, forged, partial, or wrong-owner records. MMIO queue activation accepts this state only for descriptor and available rings; used rings retain device-write/shared-read ownership.

Extend queue state with a 16-bit next-available index. A queue submit operation accepts one CPU-prepared descriptor whose software capacity/ownership is valid, writes the descriptor ID into `avail.ring[next_available & (size-1)]`, executes the shared write-release barrier, reserves ownership through the queue ledger, then advances the device-visible available index and software next-available index. Queue completion remains the only operation that returns a published descriptor to CPU ownership, and used elements are consumed in the ring slot implied by `last_used`.

The strict-QEMU probe initially posts one RX descriptor and one TX descriptor. After validating the Offer, it reacquires the completed RX page with the device-write API, rebuilds/reposts the RX descriptor, and notifies queue 0. It then obtains DHCP Request from `k18_dhcp_client_next_tx`, rebuilds its UDP/IP/Ethernet packet in the completed TX page, reposts descriptor 0 and notifies queue 1. A second TX completion and the reused RX descriptor's second completion are validated before `k18_dhcp_client_input` accepts ACK and `k18_dhcp_client_lease` returns the expected BOUND lease.

## Security and resource rules

- Shared writer state is coherent-only. Never infer coherency from QEMU or CPU identity.
- CPU writes only descriptors whose software queue ledger says CPU-owned. Device-readable descriptor and available pages are never reclaimed during an active queue.
- The queue index is advanced only after the descriptor ID is valid in the ledger and the shared write-release barrier succeeded.
- The used ring is acquired before its entry is read. Used ID and length are checked against the outstanding ledger before DMA ownership is returned.
- RX buffer reuse requires `k18_dma_for_cpu_read` after valid completion, bounded packet parsing, then `k18_dma_for_device_write` before repost.
- Any malformed completion, parser error, or timeout leaves outstanding buffers device-owned and unavailable for reuse.
- Keep all code and manifests test-only; do not modify `arm-product.json`.

## Acceptance

- DMA model tests cover allowed coherent shared-write transitions and release barriers plus rejection of non-coherent, partial, stale, interior, forged, wrong-owner, and exclusive-transition cases.
- Virtio queue model tests cover first submission, descriptor reuse after valid completion, available index advancement and wrap, outstanding capacity, malformed IDs and lengths, and no index advance on rejection.
- Strict QEMU completes Discover, Offer, Request, ACK, two TX completions, two RX completions using the same RX descriptor ID, and a BOUND lease with the expected values.
- Host peer tests validate each frame and checksum, reject wrong transaction/address/options, extra frames, malformed lengths, and timeout.
- `make host-check`, `make phase2-product-check`, focused strict DHCP exchange, exact pinned QEMU run, and `git diff --check` pass.
- Product manifest hash and normal product ELF symbols remain unchanged.

## Implementation calls

Use only coherent DMA for live queue reuse. No reset path is added. If the DHCP client's generated REQUEST uses different packet lengths or source fields than DISCOVER, compute exact lengths from its output and keep the descriptor capacity within the existing page allocation. Product integration remains a later milestone after broader network driver review.
