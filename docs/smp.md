# SMP bring-up and worker ownership

## Firmware contract

The bounded FDT parser accepts PSCI 0.2/1.0/1.1 nodes with an explicit `method` of
`hvc` or `smc`. It records the enable method and optional fixed-width 64-bit
`cpu-release-addr` for each validated CPU node. The current bootstrap starts only CPUs
whose enable method is explicitly `psci`; it does not guess a conduit or use a spin-table
address. QEMU's four-vCPU `virt` FDT reports HVC and PSCI-enabled CPU nodes.

`smp_start()` is called by the boot CPU after the final MMU, vector table, and timer are
ready. It checks the MPIDR topology, snapshots the live EL1 translation registers, and
calls PSCI `CPU_ON` for each secondary. Each secondary verifies its context against the
FDT MPIDR, installs a private 16 KiB stack and the same W^X page-table configuration,
then enters the supplied worker. Failed PSCI calls close the worker start gate so any
secondary already launched parks safely. Each secondary also enables its own EL1
FP/SIMD access before a worker can call AES/PMULL routines; this control is per CPU.

## Work queue ownership

The per-core request and completion rings are fixed-capacity SPSC queues with four slots
and 1,024 bytes of data per item. Producers publish a ring index with release ordering;
consumers acquire it before copying the item. A full ring returns `false` so the caller
can apply backpressure. The connection-slot mapping is sticky for a given slot number,
which lets a worker retain TLS/HTTP state. Production callers must also use a generation
number so a completion from an earlier connection cannot be applied after slot reuse.

The production service keeps CPU0 as the sole owner of virtio RX/TX and `net_ctx`. CPU0 copies
bounded stream chunks into the selected worker's request ring. That worker owns the
connection's TLS/HTTP state, reads immutable site data, and returns bounded response
chunks through its completion ring. CPU0 validates the slot/generation and writes the
chunks through the existing TCP API. Queue ownership checks enforce one producer and one
consumer per ring. `smp_wait_for_work()` uses `WFE`; each publish sends an event so idle
workers do not spin. Startup fails closed when configured CPUs fail to come online;
single-CPU systems use the synchronous service path.

Do not call `net_poll`, `virtio_rx`, or `virtio_tx` on multiple CPUs. The networking and
virtio state are not generally protected for concurrent access. TLS/HTTP request dispatch
and response completion use the worker queues in the production kernel.

## Verification boundary

The standalone QEMU SMP test boots with four vCPUs, checks that all three secondaries
come online, submits one job to each, and verifies each distinct CPU returns its own
completion. Product QEMU HTTP and certificate-verified TLS tests confirm service dispatch
through worker CPUs. This does not prove throughput or fairness under sustained
multi-client load, network queue ownership under arbitrary load, CPU hotplug, spin-table
startup, or recovery after a secondary stops responding.
