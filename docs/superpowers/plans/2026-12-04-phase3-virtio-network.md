# Phase 3 execution plan: virtio and network

## Scope

Implement the assembly-only, single-core, polled virtio-net and network stack defined in [`2026-12-04-phase3-virtio-network-design.md`](../specs/2026-12-04-phase3-virtio-network-design.md). Preserve strict EFI FDT and memory-map validation. Model tests may run before device activation; no live MMIO is enabled until the full platform gate is proven.

## Tasks

1. **Tighten firmware DTB contract.** Require the UEFI-defined ACPI-reclaim memory type for the copied configuration-table DTB range, with bounded size, overflow-safe range checks, and adversarial fixtures.
2. **Authorize virtio MMIO.** Extend platform/MMU contracts with a versioned candidate-to-authorized transition. Prove complete page-rounded type-11 coverage, reject overlap/ambiguity, enforce PA/VA bounds, map only authorized pages Device-nGnRnE/XN, and test malformed ranges and EFI maps.
3. **Define DMA allocations.** Add allocator records for page-aligned zeroed DMA regions with provenance, overflow and overlap checks, plus explicit CPU/device ownership transitions and cache-maintenance interface. Coherency must be proven by validated platform data or live networking stays disabled.
4. **Implement virtio-mmio transport.** Add bounded reset, identity checks, required feature negotiation, queue sizing/configuration, notify bounds, split-ring wrap/ownership, polling deadlines, and fail-closed reset/disable behavior behind an injectable register backend.
5. **Test transport with a RAM model.** Add host tests and assembly guest vectors for supported/rejected features, status transitions, queue wrap, malformed used entries, reset timeout, and exhaustion.
6. **Implement packet/link layer.** Add bounded Ethernet, ARP, and checksum handling with reference fixtures.
7. **Implement IP setup and parsing.** Add DHCPv4, bounded IPv4, configured IPv6, neighbor discovery/ICMPv6; reject unsupported options, extensions, fragments, and malformed lengths.
8. **Implement TCP and service transport.** Add bounded connection state, sequence/window checks, checksums, retransmission deadlines, and backpressure while preserving K18 wire behavior.
9. **Live platform and network gate.** Find or build a QEMU/AAVMF profile that publishes the standard UEFI DTB table and proves required EFI MMIO coverage. Only then activate the driver and run DHCP, IPv4/IPv6 TCP, failure, and exhaustion integration cases.
10. **Release verification.** Run assembly-only provenance, clean reproducible builds, all host fixtures, QEMU Phase 1/2 matrices, transport/model tests, and live network acceptance if a compliant firmware profile exists. Update roadmap and support claims to match observed results.

## Parallel work boundaries

- MMIO authorization changes are limited to platform/MMU ABI, implementation, and focused test fixtures.
- Virtio transport work is limited to new transport ABI/source and its isolated model tests/build manifest.
- Do not change shared EFI handoff code or the build graph from both tasks at once; integrate those changes sequentially.
- Every task requires independent review before a later subsystem consumes its output.

## Completion rule

Phase 3 is not live-complete when only model fixtures pass. Live device access requires validated UEFI FDT provenance, complete final-map MMIO authorization, audited MMU mappings, and known DMA coherency/cache behavior. If no compliant QEMU/AAVMF profile can be made available, report that integration gap and keep the device disabled.
