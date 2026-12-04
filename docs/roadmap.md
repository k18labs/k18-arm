# K18 ARM roadmap

The project is an assembly-first port of K18 for AArch64. Only the hand-written assembly kernel and EFI application are product code; host-side build, fixture, test, and deployment tooling may use Python or shell. Each phase requires a design, implementation, security review, and runnable acceptance evidence before the following phase depends on it.

## Phase 1: firmware handoff and terminal exceptions

**Status: complete.** The whole-scope review of `b4db084..21a4180` found no remaining issues. The phase defines boot-info ABI v1, hashes and validates a restricted raw kernel ELF, copies its segments, retries stale UEFI memory-map keys within fixed bounds, transitions to EL1h, validates the first-instruction state, installs all EL1 exception vectors, and records terminal faults. QEMU/AAVMF is the validated environment. The early PL011 profile is temporary and QEMU-specific. See the [Phase 1 review register](superpowers/reviews/2026-12-03-firmware-handoff-review.md).

Acceptance includes deterministic assembly-only EFI and kernel outputs, no undefined symbols/imports/relocations or W+X ELF segments, host parser and harness tests, SHA/ELF known-answer QEMU tests, normal handoff, tamper and malformed-input rejection, real ExitBootServices stale-key recovery/exhaustion, and a fault record followed by a silent halt. These checks do not establish physical hardware support, Secure Boot, signing, anti-rollback, or measured hardware performance.

Final verification: `make clean && make check` passed with 85 host tests and the full QEMU acceptance matrix; `make reproduce-check` confirmed identical outputs across clean builds.

## Phase 2: FDT, memory, MMU and platform discovery

**Status: implementation and test matrix integrated; live activation remains blocked.** Assembly subsystems now provide bounded FDT validation, strict MMIO discovery, reservation-aware memory extents and allocation, audited EL1 tables, guarded MMU enable, terminal permission faults, and polled physical-counter access. The pinned AAVMF profile has no boot-info FDT pointer and lacks full EFI `MemoryMappedIO` descriptor coverage for the measured PL011 range. It must continue to fail closed with `FDT_MISSING`; the test harness treats that exact rejection as a negative live-profile result, not a successful platform boot. Bounded-valid FDT fixtures and test-only QEMU variants demonstrate subsystem behavior only. Phase 2 is not complete until a supported QEMU/AAVMF profile passes live FDT discovery, MMU/cache activation, permission/guard handling, terminal faults, and counter checks after both EL1- and EL2-origin handoffs. Virtio windows remain record-only and unmapped. No Phase 3 work should rely on live device access before that gate passes.

Remaining Phase 2 acceptance requires a supported live QEMU/AAVMF profile with a firmware-provided FDT and complete page-rounded EFI `MemoryMappedIO` coverage for the selected PL011 range. The final EFI map remains the allocator authority, and Device mappings require unambiguous descriptor proof. Establish explicit cache and DMA ownership rules before starting the later virtio driver.

Acceptance: valid and malformed generated DTBs; allocator boundary, exhaustion and overlap cases; QEMU permission faults for writes to read-only memory, execution from NX memory, and W+X rejection; timer monotonicity and interrupt behavior; FDT-based device discovery without hard-coded UART addresses; QEMU page-table and mapping audits.

## Phase 3: virtio and network stack

The assembly DHCPv4 client has isolated QEMU RAM-model coverage for lease acquisition, unicast renewal, broadcast rebinding, and expiration. Live DHCP integration remains blocked by the AAVMF gate above.

Implement virtio-net MMIO negotiation, bounded queue configuration, descriptor and buffer ownership, reset behavior, and cache/barrier rules. Add DHCP, ARP, IPv4, IPv6 neighbor discovery and ICMPv6, then TCP state, checksums, retransmission, deadlines, and backpressure. Keep packet and queue parsing bounded and fail closed on malformed device data.

Acceptance: malformed descriptor/packet corpus, ring wrap and reset tests, QEMU DHCP and IPv4/IPv6 TCP connections, connection loss and backpressure tests, repeated resource exhaustion, and memory-corruption checks.

## Phase 4: cryptography, TLS and HTTP service

Add hardware entropy discovery and fail-closed DRBG; SHA-256, HMAC/HKDF, X25519, certificate signature verification, and AES-GCM in assembly. Implement a restricted TLS 1.3 profile with certificate and hostname validation, bounded parsing, deadlines, and secret wiping. Add HTTP GET/HEAD and deterministic serving of the immutable precompressed site, with authenticated artifact verification before serving.

Acceptance: published known-answer tests and host reference comparisons; entropy failure refuses TLS; malformed TLS/certificate fuzz corpus; TLS 1.3 interoperability with a current external client; certificate expiry/hostname/chain rejection; handshake and request timeout recovery; HTTP range/length/encoding limits; tampered artifacts are rejected before use.

## Phase 5: SMP and release readiness

Add PSCI secondary-CPU startup, per-CPU stacks and vectors, bounded SPSC queues, explicit ownership for virtio and crypto state, and worker scheduling. Enable optional hardware crypto paths only after per-core feature and heterogeneous-core requirements are defined. Finish reproducible source releases, supported-platform and recovery docs, signing and anti-rollback design, and physical AArch64 validation.

Acceptance: multi-vCPU ring wrap/reset and concurrent-client tests, queue ownership stress, stalled TLS handshakes followed by successful requests, per-core fault isolation, reproducible artifacts, physical-board boot and network tests, and an auditable release/signing/recovery procedure.

## Dependency order

FDT and platform discovery must come before memory/MMU policy; valid mappings and DMA ownership must come before virtio networking; networking and entropy must be ready before TLS/HTTP; SMP comes after single-core ownership and timeout behavior is stable. The completed target is full K18 functionality in assembly, not merely a bootable kernel or QEMU smoke image.
