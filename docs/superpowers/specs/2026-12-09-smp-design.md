# K18 ARM SMP and Concurrent Service Design

## Intent

Complete Phase 5 by bringing up multiple AArch64 cores safely, assigning each core private execution and entropy state, and using bounded work queues to serve multiple TLS clients while keeping direct virtio DMA ownership on CPU0. Product code remains hand-written AArch64 assembly. The existing single-core build and its fail-closed behavior remain available throughout implementation.

## Current state

- The EFI handoff enters one EL1 CPU with boot-info v1, one 64-KiB kernel stack, one 4-KiB exception stack, and masked interrupts.
- `kernel_entry.S` validates the CPU0 register/stack contract and installs one `VBAR_EL1`.
- `exception_vectors.S` uses one exception stack and one terminal fault record.
- `mmu_tables.S` maps one guarded kernel stack alias and one guarded exception stack alias. `k18_mmu_enable` programs translation state only on the boot CPU.
- FDT/platform discovery has no PSCI conduit, CPU affinity, or `enable-method` output. No PSCI CPU_ON implementation exists.
- Virtio RX/TX, DHCP, TCP/TLS/HTTP state, and the single HTTPS context are polled from one CPU. RNDR/DRBG and scratch state were designed for that single-core execution model.
- The strict QEMU profile supplies a controlled virtio/FDT environment. Physical-board SMP behavior is not validated.

## Goals

- Discover and validate PSCI and CPU topology only from the validated FDT; never infer core IDs or PSCI method from hard-coded QEMU assumptions.
- Start a bounded, explicitly configured number of secondary cores through PSCI CPU_ON. Unknown, duplicate, unsupported, or failed CPUs remain parked and cannot touch service state.
- Give every online CPU a guarded kernel stack, guarded exception stack, per-core fault record, capability record, and independently seeded DRBG state.
- Provide bounded single-producer/single-consumer queues with explicit acquire/release ordering, overflow behavior, backpressure, and ownership rules.
- Keep all virtio MMIO, DMA rings, packet-buffer ownership, RX borrowing/rearm, and device reset decisions on CPU0.
- Route bounded copied work to sticky worker ownership so each client’s TCP/TLS state is accessed by one CPU at a time.
- Support concurrent TLS clients without sharing mutable TLS contexts, DRBG state, transcript state, record sequence numbers, request buffers, or response cursors.
- Preserve service availability and recovery rules: queue exhaustion, worker failure, CPU_ON failure, malformed traffic, and timeouts are bounded and fail closed for only the affected client where possible.
- Keep all existing IPv4, IPv6, DHCP, TLS, HTTP, lease maintenance, and DMA safety contracts.

## Non-goals

- Enabling IRQ-driven virtio, timer interrupts, or preemptive scheduling in the first SMP milestones. The initial scheduler is cooperative and bounded.
- Allowing secondary CPUs to access virtio MMIO or device-owned DMA memory directly.
- Sharing one TLS or DRBG state across CPUs.
- Claiming physical hardware support from QEMU-only tests.
- Changing Apache-2.0 licensing or the separate EDK II third-party notices.

## Design

### 1. Validated PSCI and CPU topology

Extend bounded FDT discovery to report the PSCI node’s compatible/version and `method` (`smc` or `hvc`), plus a fixed-size CPU table containing each CPU’s complete MPIDR affinity and `enable-method`. Reject malformed property sizes, duplicate affinities, unsupported CPU methods, invalid affinity bits, and a missing or ambiguous boot-CPU entry. Accept only a supported PSCI CPU_ON function after a bounded PSCI_VERSION/FEATURES probe. The secondary count is capped by a compile-time product maximum and by discovered enabled CPUs.

The CPU_ON entry uses the standard 64-bit PSCI function and passes a validated per-core slot in `context_id`. All address and affinity values are checked before the call. The boot CPU’s MPIDR_EL1 must match exactly one FDT CPU entry. A failed CPU_ON is recorded and the slot is never reused during that boot.

### 2. Per-core memory and exception state

Create a fixed per-core runtime table indexed only after MPIDR affinity validation. Each record contains MPIDR, startup state, kernel-stack physical range and alias top, exception-stack range and alias top, fault record, capability bits, DRBG status/state pointer, queue indices, and assigned worker/client ownership. Use explicit ABI constants and static size assertions in assembler includes.

Allocate fixed-size, page-aligned kernel and exception stacks before enabling MMU. Reserve guard pages in each alias mapping, preserve identity aliases needed by CPU_ON bootstrap, and verify all ranges against the finalized EFI-derived memory allocator. Clear stacks and per-core sensitive state before publishing an online state. CPU0 also transitions to a per-core record so all online CPUs follow the same invariants.

Exception entry derives the CPU slot from MPIDR_EL1, switches to that CPU’s exception stack, and writes only that CPU’s fault record. An atomic claim controls any one-time console report. A fatal exception masks interrupts and parks the faulting CPU; the supervisor observes its state and fails or recovers the affected worker according to policy. No vector path may use CPU0’s stack or fault record from another core.

### 3. Secondary bootstrap and publication

The secondary trampoline is a relocation-safe assembly entry reachable through the identity map. It starts with interrupts masked, verifies the PSCI context slot against MPIDR_EL1 and the immutable boot topology, selects only its assigned physical stack, installs VBAR_EL1 and the approved TTBR0/TCR/MAIR values, invalidates local TLB state, enables the MMU/cache with required barriers, switches to its guarded stack alias, initializes per-core capability and RNDR/DRBG state, and publishes `ONLINE` with release ordering. It then waits for work using WFE; producers use release publication followed by SEV. No secondary enters network state before its queue and capability state are fully initialized.

Startup uses explicit states such as `OFFLINE`, `STARTING`, `ONLINE`, and `FAILED`. CPU_ON return success alone is not evidence of readiness; CPU0 waits for `ONLINE` with a monotonic deadline and marks a timed-out slot unavailable. Late arrivals after timeout re-check the slot generation and remain parked if it is no longer eligible.

### 4. Per-core capabilities and entropy

Each CPU independently checks the required architectural feature set, including FEAT_RNG/RNDR. TLS-capable workers must have valid per-core DRBG state seeded and health-checked before assignment. The service never copies an active DRBG context between CPUs. If one worker lacks entropy or another required feature, it is excluded from TLS work while the remaining eligible CPUs continue; if no eligible worker remains, the service remains in its documented CPU0 single-worker mode or fails TLS closed according to configuration. Capability checks are repeated at startup on each CPU; no CPU0-only feature result is reused.

### 5. Bounded SPSC queues

Queue storage is fixed-size and statically owned. Each queue has exactly one producer and one consumer, monotonically wrapping indices with a documented power-of-two capacity, and assembly release/acquire operations. A slot is not reused until the consumer publishes completion. Queue messages contain a type, boot generation, client slot/generation, bounded length, and copied payload or immutable descriptor. Raw pointers to stack memory, DMA memory, or another CPU’s mutable TLS state are forbidden.

Queue full is a normal backpressure result. Producers retain no unbounded pending work, do not overwrite a live slot, and do not busy-spin without a deadline. Queue-full policy may pause acceptance, drop a newly received request with a bounded response/close, or keep one bounded per-client pending marker. Tests cover wraparound, stale generation, duplicate completion, full/empty transitions, CPU failure, and data visibility ordering under QEMU SMP.

### 6. CPU0-only virtio and worker ownership

CPU0 remains the sole owner of virtio MMIO registers, shared-ring publication/completion, DMA allocation/ownership transitions, packet buffers, and device reset. RX data is copied into a bounded CPU-owned frame/work record before dispatch; no worker receives a borrowed DMA pointer. CPU0 performs link/device and DHCP control-plane work. TCP client work is assigned to a sticky worker so all mutable TCP/TLS/HTTP state for a client remains on one CPU. Workers return copied bounded Ethernet frames or validated output records through a CPU0-owned TX queue; CPU0 revalidates size, client generation, and service state before using the existing guarded DMA/TX path.

The implementation must define the exact packet boundary between CPU0 and workers before connecting the queues. It must prove that concurrent workers cannot mutate virtio indices, RX rearm state, shared queue owners, global service counters, or another client’s buffers.

### 7. Concurrent TCP/TLS clients

Replace the single mutable connection region with a fixed-capacity client table. Each entry includes a generation, tuple, TCP state, TLS connection/stream/transcript/record state, handshake and request deadlines, request/response buffers, close state, and assigned worker slot. Allocation, lookup, eviction, timeout, and generation reuse are bounded. A client is not recycled until its worker is quiescent and all queued work/completions bearing the old generation are drained or rejected.

TLS contexts and worker scratch remain CPU-local or client-owned, never shared mutably. If a client migrates, migration requires an explicit ownership handoff that stops processing, drains its queue, and transfers the entire validated context under a documented protocol; the initial implementation should use sticky assignment instead. Per-client limits preserve the existing request, record, site, and deadline bounds multiplied by a fixed maximum client count. Memory sizing is reviewed before increasing that count.

### 8. Compatibility and rollout

Keep a single-core build/runtime mode. The initial SMP product mode is enabled only when FDT/PSCI validation and all-core startup tests pass on the documented QEMU profile. CPU0-only virtio ownership is invariant in both modes. Product manifests must not include test-only PSCI backends, deterministic entropy, or hooks. Unsupported firmware and missing PSCI fail closed to the single-core mode if policy explicitly permits it; otherwise boot stops before exposing networking.

## Acceptance

- FDT tests cover PSCI node variants, SMC/HVC, supported PSCI IDs, absent/ambiguous PSCI, malformed cells, disabled CPUs, duplicate/invalid MPIDR affinities, and topology count limits.
- QEMU strict profile with 1, 2, and 4 CPUs proves the expected online set, exact MPIDR-to-slot mapping, per-core MMU/vector/stack installation, and masked interrupt state.
- CPU_ON failure, delayed startup, late arrival, duplicate affinity, unknown context, one CPU lacking RNDR, and per-core exception faults do not corrupt another core or reuse its stack/state.
- Stack guard and per-core fault tests prove isolation; memory-map, allocator, and page-table audits cover all stack ranges and guard holes.
- Per-core RNG tests prove independent initialization, no cross-core state aliasing, fail-closed behavior, and successful TLS work only on eligible workers.
- SPSC model and live SMP stress tests cover wrap, full/empty, ordering, generation changes, worker stop/restart, and backpressure.
- Virtio audit/test instrumentation proves only CPU0 accesses MMIO and DMA ring/packet ownership; workers see copied CPU-owned data only.
- Live parallel OpenSSL clients complete GET/HEAD and close/reconnect while DHCP maintenance runs. A stalled or malformed client does not block healthy clients; one worker’s timeout/fault does not expose another client’s data.
- Existing single-core host, phase2, DHCP, IPv4, IPv6, TLS, and virtio tests remain green; product and test manifests remain isolated; clean builds remain reproducible.
- Independent security review covers PSCI inputs, per-core stack/vector/fault ownership, atomic queue ordering, worker failure recovery, and per-client TLS isolation.
- Documentation records the tested QEMU topology and limits. Physical-board validation, release signing, and anti-rollback remain explicit release requirements until tested/designed.

## Risks and decisions

- PSCI execution level and MMU state differ by firmware; the trampoline must establish its own state and cannot assume CPU0’s handoff contract.
- A single exception stack or global fault record is immediately unsafe once cores run concurrently.
- RNDR availability is per CPU. A heterogeneous system may have fewer TLS-capable workers than online CPUs.
- SPSC correctness depends on strict producer/consumer ownership and acquire/release instructions; a generic MPMC queue is out of scope.
- CPU0-owned virtio can become a throughput bottleneck, but moving DMA ownership is not part of this phase because it would expand the coherency and failure model.
- Per-client TLS contexts increase memory use substantially. The maximum client count must follow measured image BSS and stack budgets, not an arbitrary target.
- Concurrent-client behavior cannot be established from sequential TLS reuse tests; genuine overlapping clients and fault isolation are mandatory acceptance evidence.
- QEMU success is not evidence of physical PSCI, cache-coherency, RNDR, or interrupt-controller behavior.
