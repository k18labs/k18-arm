<!-- SPDX-License-Identifier: Apache-2.0 -->
# K18 ARM live network recovery design

## Intent

Recover the product network after a proof-validated virtio device reset or bounded queue/runtime failure, reacquire DHCP, and resume HTTPS without reusing DMA memory or letting stale worker messages affect the replacement network epoch.

## Current state

`k18_net_runtime_quiesce` disables output, clears the published lease, makes one bounded whole-device reset attempt, and deliberately never reclaims DMA. Startup allocates eight DMA records, activates RX/TX queues, posts one receive buffer, and sends DHCPDISCOVER. The live SMP product has two workers and fixed client contexts. There is no runtime restart transition. The current RAM model helper manually clears device queue-ready state before initializing the replacement transport and therefore does not prove product recovery.

## Goals

- Recover only when the virtio backend identity and platform/MMU proof remain valid and reset completion is explicitly observed as `STATUS=0`.
- Quiesce all worker and dispatcher ownership before resetting or clearing client/TLS state.
- Close CPU0 product routing/assignment admission before requesting worker pause. Settle the staged SYN-ACK path and retry any bridge-held client pin from CPU0 before declaring global quiescence.
- Require zero client-row leases and no bridge rollback pin in addition to worker acknowledgements, empty ingress/egress queues, and free dispatcher slabs.
- After those proofs, batch-abort the old client epoch only after validating the exact manager-bound service/HTTPS/IPv6 pointers, legal row statuses, old queue generations, and zero leases; preserve table-global and product configuration generations while wiping all per-client mutable bytes.
- Suppress timer-driven client reaping during admission closure through completion of the batch-abort/rebind phase.
- Keep every prior DMA record pinned forever for the rest of the boot. Allocate fresh ring and packet pages for each recovery epoch, with a fixed maximum number of epochs and a fixed total memory budget.
- Reinitialize all queue ledgers and ring memory from zero, bind the same authorized candidate, and post fresh RX storage before transmitting.
- Generate a fresh nonzero DHCP XID per epoch. Ignore malformed, stale-XID, and unrelated replies without stopping acquisition; accept only a valid matching ACK.
- Resume client admission and HTTPS only after DHCP has bound the new epoch and all worker contexts are reset and generation-advanced.
- Fail closed on a worker timeout, reset timeout, proof mismatch, DMA allocation failure, malformed used entry, epoch exhaustion, or stale completion.

## Non-goals

- Reuse or reclaim a DMA record from an earlier epoch, even after reset.
- Recover from a device whose reset does not reach zero status.
- Preserve active TCP/TLS sessions across device reset. Existing client sessions are terminated and wiped after worker/dispatcher quiescence.
- Change the UEFI, FDT, MMU, or DMA authorization policy, or add unbounded retries.

## Approaches considered

1. **CPU0-only reset/reacquire while workers continue:** smallest change, but permits workers to mutate client contexts or publish TX while queues are being rebuilt. Rejected as unsafe.
2. **Disable forever after any reset:** current fail-closed behavior and safest minimum, but does not meet the requested resilient product behavior. Retained as the failure path.
3. **Epoch-based coordinated recovery (selected):** CPU0 closes product route/assignment/bridge admission and settles any staged SYN-ACK. It requests worker pause; each worker drops its current turn only after returning any lease. CPU0 retries bridge-held pins, drops/releases old egress messages, and proves queues/slabs/client leases empty before reset. It then allocates fresh DMA state, wipes client contexts, advances queue/client generations, starts DHCP, and reopens service after a verified ACK. This has more state and tests, but matches the current ownership architecture.

## Invariants

- CPU0 remains the only owner of virtio MMIO and DMA rings/buffers.
- Worker pause acknowledgement is release-published only after no row lease, mutable context access, or pending TX disposition remains for that worker.
- Queue generation is monotonic and never wraps; every old message/completion fails generation validation.
- Client state is not wiped until its leases are zero and dispatcher ownership is proven quiescent; normal reaping remains bound to TCP CLOSED.
- A global pause cannot report success while CPU0 has a staged SYN-ACK, a pending bridge rollback pin, a row lease, or an egress disposition to release.
- Recovery-only batch abort must validate exact service, HTTPS, private-IPv6, and shared-control pointer bindings; corrupted or mid-reap rows remain quarantined and block recovery.
- A confirmed device reset ends device access to old buffers only when the backend's documented status says zero; software still retains old allocations to avoid relying on reuse assumptions.
- Every loop, wait, retry, allocation, and recovery epoch has a fixed upper bound.
- Apache-2.0 remains the project license; new sources and tests carry SPDX identifiers.

## Acceptance evidence

- Assembly RAM models prove reset-to-zero clears model queue readiness without test-side queue manipulation.
- Runtime recovery tests prove both IPv4-only and dual-stack builds allocate a different set of DMA records, preserve old records and ownership metadata, reset ring ledgers, reject stale XID/completions, and bind only after a new matching DHCP ACK.
- SMP tests inject pause delay, active row lease, held TX disposition, stale worker message, and worker non-response; only fully quiescent workers allow reset, and all bounded failures leave admission closed and old DMA pinned.
- Stuck reset, backend identity/proof mismatch, allocation exhaustion, malformed used descriptors, invalid ACK, and epoch exhaustion fail closed.
- Live strict-QEMU gate resets a running two-worker product, reacquires DHCP on the new epoch, and completes a verified HTTPS request. Physical-board validation remains a separate release gate.
