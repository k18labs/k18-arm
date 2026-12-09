# K18 ARM roadmap

The project is an assembly-first port of K18 for AArch64. Only the hand-written assembly kernel and EFI application are product code; host-side build, fixture, test, and deployment tooling may use Python or shell. Each phase requires a design, implementation, security review, and runnable acceptance evidence before the following phase depends on it.

## Phase 1: firmware handoff and terminal exceptions

**Status: complete.** The whole-scope review of `b4db084..21a4180` found no remaining issues. The phase defines boot-info ABI v1, hashes and validates a restricted raw kernel ELF, copies its segments, retries stale UEFI memory-map keys within fixed bounds, transitions to EL1h, validates the first-instruction state, installs all EL1 exception vectors, and records terminal faults. QEMU/AAVMF is the validated environment. The early PL011 profile is temporary and QEMU-specific. See the [Phase 1 review register](superpowers/reviews/2026-12-03-firmware-handoff-review.md).

Acceptance includes deterministic assembly-only EFI and kernel outputs, no undefined symbols/imports/relocations or W+X ELF segments, host parser and harness tests, SHA/ELF known-answer QEMU tests, normal handoff, tamper and malformed-input rejection, real ExitBootServices stale-key recovery/exhaustion, and a fault record followed by a silent halt. These checks do not establish physical hardware support, Secure Boot, signing, anti-rollback, or measured hardware performance.

Final verification: `make clean && make check` passed with 85 host tests and the full QEMU acceptance matrix; `make reproduce-check` confirmed identical outputs across clean builds.

## Phase 2: FDT, memory, MMU and platform discovery

**Status: strict platform discovery and product DHCP pass on the checked-in strict QEMU profile.** Assembly subsystems provide bounded FDT validation, strict MMIO discovery, reservation-aware memory extents and allocation, audited EL1 tables, guarded MMU enable, terminal permission faults, and polled physical-counter access. The EFI loader requires an `EFI_DTB_TABLE_GUID` entry whose full source range is EFI ACPI Reclaim Memory (type 9). Stock AAVMF still has no boot-info FDT pointer and lacks full EFI `MemoryMappedIO` descriptor coverage, so it correctly fails closed with `FDT_MISSING`. The optional, source-built strict EDK2 profile supplies the DTB and descriptors needed by the complete live matrix. The product validates a per-candidate DMA coherency proof before activating the live virtio-net path; strict-QEMU DHCP acceptance exercises that product path. This is still QEMU-specific evidence, not physical-board support.

The final EFI map remains the allocator authority, and Device mappings require unambiguous descriptor proof. The strict live tests establish the memory, MMU, permission, exception, counter, MMIO authorization, and coherent-DMA gates. The shipped product links its DMA/virtio/DHCP runtime; the deterministic loopback probe and peer remain test-only. Stock AAVMF still has no validated live networking path.

Acceptance: valid and malformed generated DTBs; allocator boundary, exhaustion and overlap cases; QEMU permission faults for writes to read-only memory, execution from NX memory, and W+X rejection; timer monotonicity and interrupt behavior; FDT-based device discovery without hard-coded UART addresses; QEMU page-table and mapping audits.

Latest verification: `make host-check` passed under WSL with 326 tests. The phase-two QEMU matrix has also completed in this workspace, including strict-profile MMU permission cases, EL1/EL2/VHE counter cases, page-table/allocator audits, and attached/detached EL1/EL2 MMIO probes. The 63-case platform fixture set passes separately under strict and stock QEMU profiles; strict mode reports the validated coherency candidates, while stock AAVMF reports `FDT_MISSING`. These results are QEMU-only and should be rerun on the final release commit.

The optional profile build, patch, wrapper, and instructions are in [`docs/testing/strict-qemu-firmware.md`](testing/strict-qemu-firmware.md). Product networking is supported only on the validated strict-QEMU profile described above; stock AAVMF remains fail-closed at `FDT_MISSING`.

## Phase 3: virtio and network stack

The assembly DHCPv4 client has isolated QEMU RAM-model coverage for lease acquisition, unicast renewal, broadcast rebinding, and expiration. A test-only strict QEMU probe completes DHCP lease acquisition with a deterministic loopback peer. It reclaims and reposts one RX buffer and one TX buffer after the Offer, then accepts the ACK and verifies the lease from the existing DHCP client. Stock AAVMF remains rejected by the strict FDT/MMIO gate.

**Status: product maintains a DHCPv4 lease and serves one HTTPS connection at a time on the strict QEMU profile.** The live short-lease test exercises T1 unicast renewal and T2 broadcast rebinding to an alternate server. It checks request addressing and checksums on the wire and verifies the same TLS socket past the original cutoff. NAK and expiry cases verify stopped service, cleared public lease metadata, wiped mutable HTTPS state, and a parked CPU. One expiry case retains unacknowledged TCP data through cutoff. Assembly models separately cover the bounded device reset and retained DMA ownership when a descriptor is still device-owned. The test peer and deterministic test entropy remain excluded from the product manifest. Stock AAVMF stays fail-closed at `FDT_MISSING`.

The configured HTTPS product enables IPv4 and IPv6 by default. The strict QEMU gate verifies address configuration, Duplicate Address Detection, neighbor resolution, malformed ND rejection, certificate verified IPv6 HTTPS, router and prefix expiry, and continued IPv4 service. An explicit `--ipv4-only` build remains available. See the [architecture](architecture.md) for supported IPv6 behavior and Router Advertisement trust.

Complete queue reinitialization and automatic address reacquisition. Expand IPv6 interoperability and add concurrent service clients after single-client ownership and recovery behavior is stable. Keep packet and queue parsing bounded and fail closed on malformed device data. Physical hardware validation remains open.

Acceptance: malformed descriptor/packet corpus, ring wrap and reset tests, live QEMU DHCP lease acquisition and renewal, IPv4/IPv6 TCP connections, connection loss and backpressure tests, repeated resource exhaustion, and memory-corruption checks.

## Phase 4: cryptography, TLS and HTTP service

**Status: a static HTTPS service is integrated into the source product and passes strict-QEMU live checks. Broader conformance and platform coverage remain open.** The assembly product manifest includes RNG/DRBG, P-256 ECDSA signing, DER encoding, TLS 1.3, TCP service, HTTP routing, and packed site content. The local product build validates a P-256 TLS identity, keeps private material under ignored `build/`, and serves a configured static site. `make phase2-https-product-check` verifies TLS 1.3 GET and HEAD responses and service across sequential TCP connections with OpenSSL. `make phase2-dhcp-maintenance-check` verifies the same TLS socket survives a same-address lease refresh. The product drains fatal TLS alerts after valid established-state failures and cleans up connection state afterward. Isolated assembly models and reference vectors cover the crypto, handshake, record, and connection components. Prior independent reviews cover HMAC/HKDF, AES-GCM, X25519, and P-256 arithmetic/signing. The validated CPU profile is `neoverse-n2`. QEMU `-cpu max` exposes RNDR in a direct feature probe but hangs with this strict UEFI firmware before boot markers. `tools/embed_tls_identity.py` validates local PEM/DER inputs and matches the private key to the leaf public key. External clients must validate the configured certificate chain. `tools/arm_site_pack.py` bounds traversal and compression for deterministic static-site packaging. Private keys must remain in the local build/deployment environment and stay out of source and public artifacts. Remaining work includes wider malformed TLS/certificate interoperability coverage, concurrent service, and physical-board validation.

Acceptance: published known-answer tests and host reference comparisons; entropy failure refuses TLS; malformed TLS/certificate corpus; live product TLS 1.3 GET/HEAD and sequential reuse with OpenSSL 3.5.5 on QEMU 10.2.1 `neoverse-n2`; certificate expiry/hostname/chain rejection; handshake and request timeout recovery; HTTP length/encoding bounds; tampered artifacts rejected before use. The live result is limited to the tested QEMU profile and does not establish physical-board behavior, broad TLS conformance, or concurrent-client support.

## Phase 5: SMP and release readiness

Add PSCI secondary-CPU startup, per-CPU stacks and vectors, bounded SPSC queues, explicit ownership for virtio and crypto state, and worker scheduling. Enable optional hardware crypto paths only after per-core feature and heterogeneous-core requirements are defined. Finish reproducible source releases, supported-platform and recovery docs, signing and anti-rollback design, and physical AArch64 validation.

Acceptance: multi-vCPU ring wrap/reset and concurrent-client tests, queue ownership stress, stalled TLS handshakes followed by successful requests, per-core fault isolation, reproducible artifacts, physical-board boot and network tests, and an auditable release/signing/recovery procedure.

## Dependency order

FDT and platform discovery must come before memory/MMU policy; valid mappings and DMA ownership must come before virtio networking; networking and entropy must be ready before TLS/HTTP; SMP comes after single-core ownership and timeout behavior is stable. The completed target is full K18 functionality in assembly, not merely a bootable kernel or QEMU smoke image.
