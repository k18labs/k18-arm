// SPDX-License-Identifier: Apache-2.0
// CPU0-only dispatcher egress to the validated network runtime.
.ifndef K18_NET_SMP_EGRESS_ABI_INC
.equ K18_NET_SMP_EGRESS_ABI_INC, 1
#include "smp_dispatch_abi.inc"
#include "net_runtime_abi.inc"
#include "net_client_abi.inc"
#include "smp_abi.inc"

.equ K18_NET_SMP_EGRESS_PENDING_BYTES, 64
.equ K18_NET_SMP_EGRESS_PENDING_VALID, 0  // u32
.equ K18_NET_SMP_EGRESS_PENDING_WORKER, 4 // u32
.equ K18_NET_SMP_EGRESS_PENDING_QGEN, 8  // u64
.equ K18_NET_SMP_EGRESS_PENDING_SLAB, 16 // u64
.equ K18_NET_SMP_EGRESS_PENDING_LENGTH, 24 // u32
.equ K18_NET_SMP_EGRESS_PENDING_SLOT, 28 // u32
.equ K18_NET_SMP_EGRESS_PENDING_CLIENT_GEN, 32 // u64
.equ K18_NET_SMP_EGRESS_PENDING_CLIENT_SLOT, 40 // u32
.equ K18_NET_SMP_EGRESS_PENDING_POISON, 44 // u32
.equ K18_NET_SMP_EGRESS_PENDING_RESULT, 48 // u32
.equ K18_NET_SMP_EGRESS_RELEASE_PENDING, 2
.equ K18_NET_SMP_EGRESS_RESERVED,       3 // published before queue take

.equ K18_NET_SMP_EGRESS_OK,       0
.equ K18_NET_SMP_EGRESS_EMPTY,     1
.equ K18_NET_SMP_EGRESS_BUSY,      2
.equ K18_NET_SMP_EGRESS_ARGUMENT,  3
.equ K18_NET_SMP_EGRESS_NOT_CPU0,  4
.equ K18_NET_SMP_EGRESS_STATE,     5
.equ K18_NET_SMP_EGRESS_DISPATCH,  6
.equ K18_NET_SMP_EGRESS_RUNTIME,   7
.equ K18_NET_SMP_EGRESS_STALE,     8
.equ K18_NET_SMP_EGRESS_RECOVERY_DROP, 9

// cpu0_drain_tx(x0=worker,x1=queue_generation,x2=now) -> status.
// Consumes at most one dispatcher egress frame. A TX_BUSY retains the
// CPU-owned slab and retries that exact frame on the next call. Once the
// runtime copies the frame or reports a terminal error, releases the slab.
// The CPU0 caller must serialize per-worker calls and hold one runtime TX
// owner, as required by k18_net_runtime_tx_submit.
// cpu0_discard_tx(x0=worker,x1=queue_generation) -> status. Product-only;
// requires authenticated CPU0 and both product/dispatcher ingress gates closed.
// May run while waiting for ACK to free capacity for a backpressured worker.
// Settles at most one pending or queued egress frame as DROPPED, never calls
// runtime TX, and retains exact release state on BUSY. POISON is permanent.
.endif
