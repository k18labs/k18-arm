# Phase 3: virtio and network design

## Goal

Add an assembly-only, single-core, polled virtio-net and network stack to K18 ARM while preserving the bounded wire behavior of x86 K18. Device discovery, memory mapping, and device access remain separate gates. Synthetic/RAM-backed device models can validate logic before live hardware activation.

## Existing constraints

- The loader accepts only the standard UEFI configuration-table DTB pointer and copies a validated bounded FDT before `ExitBootServices`.
- Platform discovery parses virtio MMIO candidates but records them only. It does not authorize, map, or access them.
- MMU construction currently has a UART-specific path that proves full page-rounded EFI `MemoryMappedIO` descriptor coverage before a Device mapping. Virtio needs the same standard-based proof, with rejection on any RAM, retained-object, conflicting-device, or descriptor ambiguity.
- The allocator returns zeroed pages from EFI conventional memory but has no DMA ownership/provenance API yet.
- Interrupts/GIC are not enabled. The first network implementation will be single-core and polled.
- x86 K18 uses bounded packet parsing and deadlines. Its PCI, TSC/PIT, and opportunistic TSO paths are not ARM assumptions.

## Design

### Device authorization and MMIO

Platform discovery produces a candidate record only. A separate authorization routine accepts a candidate only when its checked, page-rounded range is covered entirely by EFI `MemoryMappedIO` descriptors, lies within supported PA/VA limits, and does not overlap RAM, retained boot objects, or another device range. It returns a versioned authorization record consumed by the MMU builder. The resulting mapping is Device-nGnRnE, read/write, and execute-never. No register access occurs unless both authorization and MMU activation succeed. No RAM-base DTB fallback, hard-coded device base, or guessed aperture is permitted.

MMIO register operations use the widths required by virtio-mmio. All register offsets and queue-notify offsets are checked against the authorized aperture with overflow-safe arithmetic. Accessors are kept behind a small assembly transport interface so the same state machine can be driven by a RAM-backed test model.

### Virtio-mmio transport

Use the modern virtio-mmio v2 interface only. Validate magic, version, device ID, vendor ID, and all queue limits before configuring the device. Reset with bounded physical-counter deadlines and require status zero. Negotiate only supported required features, including `VERSION_1`; set and re-read `FEATURES_OK` before queue setup. Use one bounded RX split queue and one bounded TX split queue, with power-of-two sizes capped by a compile-time maximum. Check descriptor, available, and used ring arithmetic, alignment, addresses, and physical-width limits before publishing addresses. Validate `notify_off_multiplier` and each calculated notify register against the authorized window.

The driver is polled and uses no interrupts. It validates every used-ring index, descriptor ID, length, flag, and ownership transition before following a descriptor. Corruption, timeout, or failed negotiation resets the device within a fixed retry bound and then disables it. Barriers order ownership publication and observation; barriers alone are not treated as cache maintenance.

### DMA memory and cache policy

Queue rings and packet buffers come only from zeroed EFI conventional pages allocated through the kernel allocator. A DMA allocation record carries physical base, size, alignment, and allocator provenance; the driver rejects overlap with the kernel, stacks, FDT, memory map, or device apertures. CPU mappings for DMA pages remain Normal cacheable memory.

The live platform gate must establish DMA coherency from a validated FDT property and its bus ancestry. Coherent platforms use the required barriers. Non-coherent platforms require implemented, cache-line-aligned clean/invalidate operations derived from architectural cache-line registers, with ownership transitions specified for each ring and buffer. Unknown coherency fails closed; it is never inferred from QEMU or the CPU model.

### Network stack

Packet parsing takes an explicit buffer and actual byte length at every layer. Each layer validates lengths and arithmetic before reading or advancing. Start with Ethernet, ARP, DHCPv4, IPv4 (fixed header only, no options or fragments), IPv6 base headers (no extension or fragment headers), neighbor discovery/ICMPv6, TCP checksums and bounded state. Preserve x86 K18’s optional configured/static IPv6 behavior where the ARM configuration ABI supports it. Do not negotiate TSO or other optional offloads initially.

Use the existing physical counter for finite deadlines, retransmission, device polling, DHCP, and TCP. RX/TX and connection queues use fixed limits with explicit backpressure. Malformed frames are dropped; malformed device state disables the transport.

## Test strategy

Host tests validate register offsets, feature negotiation, status transitions, queue arithmetic, notify calculations, descriptor ownership, ring wrap, reset and deadline behavior using an in-memory device model. Assembly guest wrappers expose deterministic test vectors without linking test code into the product. Protocol host fixtures compare accepted/rejected inputs and computed checksums with an independent reference implementation. QEMU live tests are added only after a supported firmware profile provides the standard DTB table and the final EFI map proves MMIO coverage. No fixture result counts as live device activation.

Acceptance includes malformed register and descriptor cases, queue wrap and reset, exhaustion and backpressure, DHCPv4, IPv4/IPv6 TCP round trips, connection loss, and repeated resource exhaustion. It also requires a live QEMU boot with validated FDT, MMIO authorization, MMU mapping, and DMA coherency proof before any virtio register access.

## Rollout

1. Keep the strict live activation gate and search for a compliant QEMU/AAVMF profile.
2. Add reusable virtio MMIO authorization and DMA allocator contracts, with model and adversarial tests.
3. Implement a RAM-model-testable virtio-mmio state machine and split queues.
4. Add bounded Ethernet/IP/ARP/ND/DHCP/TCP layers with host reference tests.
5. Enable live MMIO and networking only after the entire FDT, memory-map, MMU, and DMA gate passes.

The product remains assembly-first; Python is limited to build, model, fixture, and test tooling.
