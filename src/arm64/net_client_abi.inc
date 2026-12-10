// SPDX-License-Identifier: Apache-2.0
// Fixed two-client metadata and caller-owned context interface.
.ifndef K18_NET_CLIENT_ABI_INC
.equ K18_NET_CLIENT_ABI_INC, 1
#include "net_service_abi.inc"
#include "net_service_worker_abi.inc"
#include "net_https_app_abi.inc"

.equ K18_NET_CLIENT_MAX,                 2
.equ K18_NET_CLIENT_MAGIC,               0x31544e4338314b // K18CNT1
.equ K18_NET_CLIENT_VERSION,             3
.equ K18_NET_CLIENT_HEADER_BYTES,        64
.equ K18_NET_CLIENT_ROW_BYTES,           128
.equ K18_NET_CLIENT_TABLE_BYTES,         (K18_NET_CLIENT_HEADER_BYTES + K18_NET_CLIENT_MAX*K18_NET_CLIENT_ROW_BYTES)
.equ K18_NET_CLIENT_SERVICE_BYTES,       K18_NET_WORKER_STATE_BYTES
.equ K18_NET_CLIENT_HTTPS_BYTES,         K18_HTTPS_STATE_BYTES
.equ K18_NET_CLIENT_IPV6_PRIVATE_BYTES,  544
.equ K18_NET_CLIENT_SLOT1_BYTES,         (K18_NET_CLIENT_SERVICE_BYTES + K18_NET_CLIENT_HTTPS_BYTES + K18_NET_CLIENT_IPV6_PRIVATE_BYTES)
#if K18_IPV6_SERVICE
.equ K18_NET_CLIENT_SLOT0_IPV6_BYTES,    K18_NET_CLIENT_IPV6_PRIVATE_BYTES
#else
.equ K18_NET_CLIENT_SLOT0_IPV6_BYTES,    0
#endif
.equ K18_NET_CLIENT_ADDED_BSS_BYTES,     (K18_NET_CLIENT_TABLE_BYTES + K18_NET_CLIENT_SERVICE_BYTES + K18_NET_CLIENT_HTTPS_BYTES + K18_NET_CLIENT_SLOT1_BYTES + K18_NET_CLIENT_SLOT0_IPV6_BYTES)

.equ K18_NET_CLIENT_H_MAGIC,             0
.equ K18_NET_CLIENT_H_VERSION,           8
.equ K18_NET_CLIENT_H_COUNT,             12
.equ K18_NET_CLIENT_H_GENERATION,        16
.equ K18_NET_CLIENT_H_LOCK,              24
.equ K18_NET_CLIENT_ROWS,                 K18_NET_CLIENT_HEADER_BYTES

.equ K18_NET_CLIENT_R_STATUS,            0
.equ K18_NET_CLIENT_R_FAMILY,            4
.equ K18_NET_CLIENT_R_GENERATION,        8
.equ K18_NET_CLIENT_R_QUEUE_GENERATION,  16
.equ K18_NET_CLIENT_R_WORKER,            24
.equ K18_NET_CLIENT_R_FLAGS,             28
.equ K18_NET_CLIENT_R_LOCAL_PORT,        32
.equ K18_NET_CLIENT_R_REMOTE_PORT,       34
.equ K18_NET_CLIENT_R_LOCAL_ADDRESS,     40
.equ K18_NET_CLIENT_R_REMOTE_ADDRESS,    56
.equ K18_NET_CLIENT_R_SERVICE_STATE,     72
.equ K18_NET_CLIENT_R_HTTPS_STATE,       80
.equ K18_NET_CLIENT_R_IPV6_PRIVATE,      88
.equ K18_NET_CLIENT_R_IPV6_CONTROL,      96
.equ K18_NET_CLIENT_R_RESERVED,          104
.equ K18_NET_CLIENT_R_LEASE_COUNT,       104
.if K18_NET_CLIENT_R_RESERVED > K18_NET_CLIENT_ROW_BYTES
.error "client metadata row exceeds its ABI size"
.endif

.equ K18_NET_CLIENT_FREE,                0
.equ K18_NET_CLIENT_ACTIVE,              1
.equ K18_NET_CLIENT_DRAINING,            2
.equ K18_NET_CLIENT_ALLOCATING,          3
.equ K18_NET_CLIENT_REAPING,              4
.equ K18_NET_CLIENT_IPV4,                4
.equ K18_NET_CLIENT_IPV6,                6

.equ K18_NET_CLIENT_OK,                  0
.equ K18_NET_CLIENT_ARGUMENT,            1
.equ K18_NET_CLIENT_STATE,               2
.equ K18_NET_CLIENT_CAPACITY,             3
.equ K18_NET_CLIENT_STALE,                4
.equ K18_NET_CLIENT_BUSY,                 5
.equ K18_NET_CLIENT_NOT_FOUND,            6

// Recovery-only batch abort. CPU0 passes the exact closed old dispatcher
// queue generation; all workers, dispatcher ownership, bridge pins and both
// client rows must be proven quiescent before either context is wiped.
.equ K18_NET_CLIENT_ABORT_OK,             K18_NET_CLIENT_OK
.equ K18_NET_CLIENT_ABORT_BUSY,           K18_NET_CLIENT_BUSY
.equ K18_NET_CLIENT_ABORT_STATE,           K18_NET_CLIENT_STATE

// This manager is fixed at two tuple rows and the two-worker dispatcher limit.
// Metadata critical sections have a 64-attempt bounded lock. Large bounded
// state wipes occur only after a row has been atomically marked ALLOCATING or
// REAPING. CPU0 remains the sole network/runtime/DMA owner until Task 7 routing
// integration; the table is not a multi-client listener by itself.
// Each row owns its service and HTTPS state. Slot 0 also owns private IPv6
// state, keeping it disjoint from the legacy CPU0 listener and DMA authority.

// init() -> status. Initializes metadata and installs fixed context pointers.
// acquire(x0=family,x1=local-address,x2=local-port,x3=remote-address,
//        x4=remote-port,x5=requested-worker,x6=worker-queue-generation)
//        -> x0=status,x1=slot,x2=client-generation,x3=sticky-worker,
//           x4=worker-queue-generation. Duplicate tuples preserve both owner
//           and queue generation; queue generation is never derived from the
//           client generation.
// IPv4 addresses are 4 wire-order bytes; IPv6 addresses are 16 wire-order bytes.
// An existing tuple returns its original sticky worker and generation.
// reserve has the same inputs as acquire. Only CPU0's route creator uses it.
// On success x1..x4 identify a new ALLOCATING row and x5 points to its
// private TCP context. An existing tuple returns BUSY. Workers cannot pin
// an ALLOCATING row. The creator calls publish(slot, client_gen, queue_gen)
// after staging its SYN-ACK, or cancel(slot, client_gen, queue_gen) to wipe
// the partial TCP context and release the slot. Both reject stale tokens.
// lookup(x0=family,x1=local-address,x2=local-port,x3=remote-address,
//        x4=remote-port,x5=expected-generation-or-zero)
//        -> x0=status,x1=slot,x2=generation,x3=sticky-worker,
//           x4=worker-queue-generation. It never allocates. A nonzero
// expected generation detects stale tuple reuse; DRAINING/transition rows
// return BUSY and absent tuples return NOT_FOUND.
// context(x0=slot,x1=generation) -> x0=status,x1=service,x2=https,
//        x3=private-ipv6,x4=shared-ipv6-control,x5=sticky-worker,
//        x6=queue-generation. Snapshot only; callers needing mutable state
// must use context_acquire/context_release.
// context_acquire(x0=slot,x1=generation) -> same outputs as context() and
//        increments a bounded row lease under the same lock as draining.
//        The lease pins the row against drain/reuse races until released.
// context_release(x0=slot,x1=generation) -> status. May release while row is
//        DRAINING; requires matching generation and a nonzero lease count.
// draining(x0=slot,x1=generation) -> status. A draining slot cannot be reused.
// draining(x0=slot,x1=generation) -> status. A draining slot cannot be reused.
// reap(x0=slot,x1=generation) -> status. Reuse is published only after the
// lease count is zero, TCP is CLOSED, assigned-worker state is quiescent for
// this generation, and all mutable context bytes are wiped. Legacy x2/x3
// inputs are ignored and cannot authorize reuse. The routed product returns
// BUSY during recovery admission closure.
// completion_valid(x0=slot,x1=client-generation,x2=queue-generation)->status.
// Generation never wraps; malformed or uncertain state fails closed.
// prepare_abort_epoch(x0=exact closed old qgen) -> client status. Proves both
// worker ACKs, dispatcher, bridge and client leases, then validates and retires
// staged SYN-ACK storage while leaving client rows and contexts intact.
// validate_aborted_epoch(x0=exact closed old qgen) -> client status. Rechecks
// the same proofs and requires both rows FREE and no staged SYN-ACK.
// abort_epoch(x0=exact closed old queue-generation)->OK/BUSY/STATE. Product
// candidate only. This CPU0 recovery operation preflights both rows and the
// staged SYN-ACK before atomically committing a complete mutable-state scrub.
.endif
