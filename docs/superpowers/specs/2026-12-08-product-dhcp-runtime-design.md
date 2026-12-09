# K18-ARM Product DHCP Runtime Design

## Goal

Link an assembly-only, single-core, polled virtio-net runtime into the K18-ARM product. After the existing Phase 2 firmware, MMU, clock, candidate, and DMA-coherency gates pass, it will safely acquire and report a DHCPv4 lease on the strict QEMU profile. Missing or invalid proof must keep the device path disabled. Stock AAVMF must continue to fail its existing strict boot gate with `FDT_MISSING`.

This is one product-integration milestone toward full K18 behavior. It does not add a TCP service, TLS, HTTP, DHCP renewal, multi-client scheduling, queue reset/recovery, SMP, or physical-board support.

## Current state

- `tools/phase2-build/arm-product.json` builds EFI handoff, FDT/platform discovery, memory, MMU and clock code. It omits the DMA, virtio and network modules.
- `kernel_entry.S` completes Phase 2, emits the diagnostic-ready marker, and parks. Only the test-only `K18_VIRTIO_HW_PROBE_TEST` path calls the live virtio probe.
- `virtio_mmio.S` has a modelable transport behind injected operations. `virtio_mmio_hw.S` binds only canonical platform/MMU records and rechecks the exact candidate proof before MMIO access.
- `dma.S` supplies provenance-tracked allocations and coherent ownership transitions. Platform discovery reports validated coherency; device access must use only the corresponding candidate proof.
- Assembly Ethernet, IPv4/UDP, DHCP codec and DHCP client code have RAM-model coverage. The strict test probe completed Discover/Offer/Request/ACK and safely reused one TX and one RX descriptor, but uses a deterministic test MAC/peer and then parks.
- The repository's root `LICENSE` is Apache License 2.0. Product code remains hand-written AArch64 assembly; Python stays in build and test tooling.

## Approaches

1. **Link the current test probe into the product.** This is the smallest diff, but it carries a deterministic peer, fixture MAC and test-only behavior into a product entry point. It does not provide a reusable product runtime.
2. **Extract a bounded product network runtime and connect it after Phase 2 gates (selected).** This adds a product API around the existing transport, DMA, codecs and DHCP client, reads the actual virtio-net MAC from the authorized device config space, and performs a real DHCP exchange with QEMU user networking. It is a larger change, but exercises the shipped code and keeps tests separate.
3. **Build a full TCP/TLS/HTTP server before first product networking.** This would combine several unvalidated layers and make failures difficult to isolate. The current code has no live network runtime, so this is deferred until product DHCP and sustained queue ownership are established.

The selected path consumes the existing proof records; it does not weaken FDT, EFI MMIO, MMU, or coherency checks. Product startup reports a bounded network-disabled outcome when no supported coherent candidate exists, while the boot's existing strict platform failure behavior remains unchanged.

## Product runtime behavior

1. Run only after the existing Phase 2 entry has validated boot info/FDT, discovered the final EFI memory map, built and enabled audited MMU mappings, and initialized the physical counter.
2. Enumerate the platform candidates already recorded in canonical `k18_platform_output`. Consider only candidates whose validated coherent bit is set and whose matching canonical `k18_mmu_output` authorization exists. Bind the selected candidate with `k18_virtio_mmio_hw_bind` and the backend-owned canonical `k18_vmio_hw_transport_state`; no caller-supplied state copy, guessed address, or fallback DTB source is allowed. Binding clears the prior empty transport state before initialization. Config access revalidates the active transport ops, platform/MMU pointers, candidate, aperture, status, and MAC feature against that binding.
3. Initialize the DMA allocator only from the proven coherent mode. Allocate all queue and packet pages through the existing allocator and retain exact provenance records. Reject partial, overlapping, out-of-range or non-coherent records.
4. Initialize the modern virtio-mmio transport, requiring `VIRTIO_NET_F_MAC` (feature bit 5) and `VERSION_1`. The hardware backend may read the generation register at `0x0fc` and device config at `0x100..0x1ff` only through the active canonical binding and after aperture bounds checks. Read MAC bytes from aligned config words, require a stable generation before/after, and validate nonzero unicast/nonbroadcast form. Do not add any config-write path. Configure RX/TX queues and set `DRIVER_OK` only after all queue and DMA ownership checks pass.
5. Use a small fixed number of RX/TX descriptors and fixed packet buffers. Recycle a descriptor only after the validated used-ring completion and required DMA ownership transition. Poll with physical-counter deadlines and a separate finite read/iteration cap. No interrupts or heap are introduced.
6. Start the existing DHCP client with the actual device MAC and clock frequency. Build Ethernet/IPv4/UDP frames from DHCP client output, accept only bounded replies matched by the existing client/parser, and reach `BOUND` before emitting a product DHCP-ready marker. Report the dynamically obtained address/prefix/router/lease through the existing polled diagnostic path without treating test fixture values as product constants.
7. On missing candidate proof, unsupported device/config, DMA failure, malformed completion or packet, or timeout, do not reuse device-owned memory. Reset/disable the transport within the existing bounded policy if available; otherwise park the networking substate and continue only the product's documented non-network behavior. Never access MMIO before bind and transport authorization succeed.

## Product boundary and compatibility

- Extend the actual product manifest to link only required assembly runtime, driver, DMA, protocol, clock and diagnostic modules. Do not link test assemblies, fixture tables, deterministic peer code, test-only defines, Python, libc, or external runtime libraries into EFI/kernel product images.
- The Phase 2 manifest is a baseline reference, not an immutable hash for the new product. Record the existing Phase 2 manifest blob hash `713ebdfe40bcecf3d2db7b611133335aea32ed0c` in the implementation report and report the new product manifest/artifact hashes separately.
- Preserve the standard UEFI DTB contract, EFI `MemoryMappedIO` coverage checks, MMU Device-nGnRnE/XN mapping rules, candidate-specific DMA coherency proof, and canonical record identity checks.
- Keep product and test DHCP behavior separate. Product code must discover the device MAC and accept a dynamically assigned lease; the loopback fake peer remains a protocol test only.
- Keep all code and docs under Apache-2.0; do not copy third-party implementation code without a compatible license and recorded attribution.

## Test and security strategy

- Exercise the runtime through an assembly RAM-model executable before live QEMU. Cover no candidate, incoherent/unauthorized candidate, missing `VIRTIO_NET_F_MAC`, config read before bind, out-of-aperture config offsets, attempted config writes, bad MAC/config generation, queue setup rejection, DMA allocation failure, DHCP malformed packets, timeout, and descriptor ownership failures.
- Add a product QEMU harness that uses the strict EDK2/AAVMF profile, `virtio-net-device`, and QEMU user networking. Require the product marker only after a dynamic lease has passed client validation. Keep firmware startup and guest deadlines finite.
- Keep stock AAVMF's `FDT_MISSING` negative result as an explicit regression check and prove no network/MMIO path is reached from that boot.
- Verify product ELFs remain assembly-only with no undefined imports/relocations/W+X segments; inspect symbols to ensure test probe/peer symbols are absent.
- Run focused model/runtime tests, `make host-check`, strict and stock product smoke, pinned QEMU DHCP boot, reproducibility checks, license/manifest review, and `git diff --check`.

## Remaining work after this design

This milestone is not the completed K18-ARM product. The following still require separate implementation and review: sustained RX/TX service, bounded reset and recovery, DHCP renewal/rebind/expiry in the live runtime, backpressure and resource exhaustion under traffic, live TCP and IPv6 service integration, entropy/DRBG and certificate-chain/hostname validation, TLS 1.3, HTTP GET/HEAD, SMP, physical-board validation, and release/signing/anti-rollback work.
