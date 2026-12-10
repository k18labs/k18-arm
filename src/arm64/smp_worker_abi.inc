// SPDX-License-Identifier: Apache-2.0
// Bounded nonblocking worker execution over copied dispatcher frames.
.ifndef K18_SMP_WORKER_ABI_INC
.equ K18_SMP_WORKER_ABI_INC, 1
#include "smp_dispatch_abi.inc"
#include "net_service_worker_abi.inc"

.equ K18_SMP_WORKER_MAGIC,        0x31524b5738314b // K18WK R1
.equ K18_SMP_WORKER_VERSION,      1
.equ K18_SMP_WORKER_MAX_FRAME,    K18_DISPATCH_FRAME_STRIDE
.equ K18_SMP_WORKER_HEADER_BYTES, 80
.equ K18_SMP_WORKER_STATE_BYTES,  (K18_SMP_WORKER_HEADER_BYTES+K18_SMP_WORKER_MAX_FRAME)

.equ K18_SMP_WORKER_ST_MAGIC,      0
.equ K18_SMP_WORKER_ST_VERSION,    8
.equ K18_SMP_WORKER_ST_PHASE,      12
.equ K18_SMP_WORKER_ST_WORKER,     16
.equ K18_SMP_WORKER_ST_CLIENT,     20
.equ K18_SMP_WORKER_ST_RX_SLOT,    24
.equ K18_SMP_WORKER_ST_FLAGS,      28
.equ K18_SMP_WORKER_ST_CLIENT_GEN, 32
.equ K18_SMP_WORKER_ST_QUEUE_GEN,  40
.equ K18_SMP_WORKER_ST_CONTEXTS,   48
.equ K18_SMP_WORKER_ST_TX_LEN,     56
.equ K18_SMP_WORKER_ST_RESERVED,   60
.equ K18_SMP_WORKER_ST_TERMINAL_MAP, 60
.equ K18_SMP_WORKER_ST_TERMINAL_GEN0, 64
.equ K18_SMP_WORKER_ST_TERMINAL_GEN1, 72
.equ K18_SMP_WORKER_ST_TX_FRAME,   80

.equ K18_SMP_WORKER_PHASE_IDLE,       0
.equ K18_SMP_WORKER_PHASE_RX_RELEASE, 1
.equ K18_SMP_WORKER_PHASE_TX_PENDING, 2
.equ K18_SMP_WORKER_PHASE_TX_PUBLISHED_RELEASE, 3
.equ K18_SMP_WORKER_PHASE_TIMER_RELEASE, 4
.equ K18_SMP_WORKER_FLAG_FATAL,       1
.equ K18_SMP_WORKER_FLAG_CLIENT_LEASE, 2
.equ K18_SMP_WORKER_FLAG_TX_LEASE,     4
.equ K18_SMP_WORKER_FLAG_DRAIN_PENDING,8

.equ K18_SMP_WORKER_IDLE,   0
.equ K18_SMP_WORKER_WORK,   1
.equ K18_SMP_WORKER_DONE,   2
.equ K18_SMP_WORKER_FATAL,  3

// init(x0=runtime_state,x1=worker,x2=queue_generation,x3=client_states)
// -> status. The caller initializes each per-client net worker state before
// submitting frames. Runtime state and client states must be disjoint.
// step(x0=runtime_state,x1=dispatcher_state,x2=monotonic_tick)
// -> x0=IDLE/WORK/DONE/FATAL. WORK also returns the pending client slot,
// output length, and client generation in x1/x2/x3; other statuses zero them.
// Each call performs bounded work for at most one RX descriptor. WORK means
// release or TX submission is backpressured; call again later, do not spin.
// Before TCP mutation, step resolves the current ACTIVE client generation
// through net_client_context and verifies its sticky worker, independent queue
// generation, and service pointer against this runtime's selected array row.
// Stale/DRAINING descriptors are dropped with their RX lease released; invalid
// ownership/configuration reports FATAL after releasing the exact RX lease.
// Two-bit per-slot terminal disposition and per-slot generation are retained
// until an ACK-gated FIN is queued. No routine touches virtio, DMA, or global
// runtime state.
.if K18_SMP_WORKER_STATE_BYTES != 1616
.error "worker runtime layout changed"
.endif
.endif
