# K18 ARM roadmap

The project is an assembly-first port of K18 for AArch64. Only the hand-written assembly kernel and EFI application are product code; host-side build, fixture, test, and deployment tooling may use Python or shell. Each phase requires a design, implementation, security review, and runnable acceptance evidence before the following phase depends on it.

## Phase 1: firmware handoff and terminal exceptions

**Status: complete.** The whole-scope review of `b4db084..21a4180` found no remaining issues. The phase defines boot-info ABI v1, hashes and validates a restricted raw kernel ELF, copies its segments, retries stale UEFI memory-map keys within fixed bounds, transitions to EL1h, validates the first-instruction state, installs all EL1 exception vectors, and records terminal faults. QEMU/AAVMF is the validated environment. The early PL011 profile is temporary and QEMU-specific. See the [Phase 1 review register](superpowers/reviews/2026-12-03-firmware-handoff-review.md).

Acceptance includes deterministic assembly-only EFI and kernel outputs, no undefined symbols/imports/relocations or W+X ELF segments, host parser and harness tests, SHA/ELF known-answer QEMU tests, normal handoff, tamper and malformed-input rejection, real ExitBootServices stale-key recovery/exhaustion, and a fault record followed by a silent halt. These checks do not establish physical hardware support, Secure Boot, signing, anti-rollback, or measured hardware performance.

Final verification: `make clean && make check` passed with 85 host tests and the full QEMU acceptance matrix; `make reproduce-check` confirmed identical outputs across clean builds.

## Phase 2: FDT, memory, MMU and platform discovery

**Status: platform discovery and Phase 2 QEMU acceptance pass on the checked-in strict test profile.** Assembly subsystems provide bounded FDT validation, strict MMIO discovery, reservation-aware memory extents and allocation, audited EL1 tables, guarded MMU enable, terminal permission faults, and polled physical-counter access. The EFI loader requires an `EFI_DTB_TABLE_GUID` entry whose full source range is EFI ACPI Reclaim Memory (type 9). Stock AAVMF still has no boot-info FDT pointer and lacks full EFI `MemoryMappedIO` descriptor coverage, so it correctly fails closed with `FDT_MISSING`. The optional, source-built strict EDK2 profile supplies the DTB and descriptors needed by the complete live matrix. Live device queues and DMA remain disabled until the network integration validates cache-coherency authorization and ownership.

The final EFI map remains the allocator authority, and Device mappings require unambiguous descriptor proof. The strict live tests establish the Phase 2 memory, MMU, permission, exception, and counter gates. Explicit cache and DMA ownership checks are still required before enabling the later virtio driver.

Acceptance: valid and malformed generated DTBs; allocator boundary, exhaustion and overlap cases; QEMU permission faults for writes to read-only memory, execution from NX memory, and W+X rejection; timer monotonicity and interrupt behavior; FDT-based device discovery without hard-coded UART addresses; QEMU page-table and mapping audits.

Latest host verification: `make host-check` passes under WSL with 245 tests. The full strict-profile QEMU matrix passes with a locally source-built 64 MiB code image, including 16 MMU/fault cases, EL1/EL2/VHE counter cases, page-table/allocator audits, and attached/detached EL1/EL2 MMIO probes. The 63-case platform fixture set passes separately under both strict and stock QEMU profiles; strict mode reports status 0 and a coherency mask of `0xffffffff` for the 32 live virtio candidates, while stock AAVMF reports `FDT_MISSING`. The DMA-coherency proof remains test-only and does not enable live DMA or queues in the shipped product.

The optional profile build, patch, wrapper, and instructions are in [`docs/testing/strict-qemu-firmware.md`](testing/strict-qemu-firmware.md). Passing these platform checks does not mean the network driver is active.

## Phase 3: virtio and network stack

The assembly DHCPv4 client has isolated QEMU RAM-model coverage for lease acquisition, unicast renewal, broadcast rebinding, and expiration. Live DHCP integration remains blocked by the AAVMF gate above.

**Status: assembly protocol codecs and single-connection state models are tested; live networking remains blocked.** Virtio feature negotiation, split-queue setup, notify bounds, completion ownership checks, DMA allocator provenance/cache ownership, Ethernet/ARP, bounded IPv4/IPv6 parsing and checksums, UDP parse/build, DHCPv4 parse/build, TCP segment parsing and bounded connection state, and IPv6 Neighbor Discovery have isolated QEMU RAM-model coverage. They are not linked as a live network service. Queue/device polling integration and cache/DMA ownership on a live device remain unfinished. The AAVMF gate above still blocks queue activation and all live MMIO/DMA.

Complete live split-queue configuration/activation, device polling, reset behavior, and network service integration. Integrate the model-tested Ethernet/ARP/IP/UDP/DHCP/ICMPv6/TCP layers behind those components. Keep packet and queue parsing bounded and fail closed on malformed device data.

Acceptance: malformed descriptor/packet corpus, ring wrap and reset tests, QEMU DHCP and IPv4/IPv6 TCP connections, connection loss and backpressure tests, repeated resource exhaustion, and memory-corruption checks.

## Phase 4: cryptography, TLS and HTTP service

**Status: primitive implementations are isolated and model-tested; secure service integration remains future work.** Assembly SHA-256, HMAC/HKDF, X25519, AES-GCM, P-256 ECDSA signing, and ECDSA DER encoding have QEMU known-answer/reference tests. HMAC/HKDF, AES-GCM, X25519, and the P-256 arithmetic, point, signer, and DER stages received independent code review. The signer has a separate `make p256-test` manifest; its explicit-nonce entry point is enabled only for testing. These modules are not linked into the product or used by a network service. Production signing obtains nonce bytes through the RNG ABI and fails closed on entropy-source failure. Private keys belong only in the local build/deployment environment and must not be stored in source or public artifacts. Still required: certificate signature verification, a restricted TLS 1.3 profile with certificate and hostname validation, bounded parsing, deadlines, and secret wiping. Then add HTTP GET/HEAD and deterministic serving of the immutable precompressed site, with authenticated artifact verification before serving.

Acceptance: published known-answer tests and host reference comparisons; entropy failure refuses TLS; malformed TLS/certificate fuzz corpus; TLS 1.3 interoperability with a current external client; certificate expiry/hostname/chain rejection; handshake and request timeout recovery; HTTP range/length/encoding limits; tampered artifacts are rejected before use.

## Phase 5: SMP and release readiness

Add PSCI secondary-CPU startup, per-CPU stacks and vectors, bounded SPSC queues, explicit ownership for virtio and crypto state, and worker scheduling. Enable optional hardware crypto paths only after per-core feature and heterogeneous-core requirements are defined. Finish reproducible source releases, supported-platform and recovery docs, signing and anti-rollback design, and physical AArch64 validation.

Acceptance: multi-vCPU ring wrap/reset and concurrent-client tests, queue ownership stress, stalled TLS handshakes followed by successful requests, per-core fault isolation, reproducible artifacts, physical-board boot and network tests, and an auditable release/signing/recovery procedure.

## Dependency order

FDT and platform discovery must come before memory/MMU policy; valid mappings and DMA ownership must come before virtio networking; networking and entropy must be ready before TLS/HTTP; SMP comes after single-core ownership and timeout behavior is stable. The completed target is full K18 functionality in assembly, not merely a bootable kernel or QEMU smoke image.
