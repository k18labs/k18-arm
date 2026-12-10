// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
// Candidate product-side ownership bootstrap for the SMP HTTPS path.
.ifndef K18_NET_SMP_PRODUCT_ABI_INC
.equ K18_NET_SMP_PRODUCT_ABI_INC, 1
#include "smp_worker_sched_abi.inc"
#include "net_client_abi.inc"

.equ K18_NET_SMP_PRODUCT_STATE_BYTES, 64
.equ K18_NET_SMP_PRODUCT_CONFIG_BYTES, 48
.equ K18_NET_SMP_PRODUCT_ROUTE_FRAME_BYTES, 1536
.equ K18_NET_SMP_PRODUCT_MAGIC,       0x3150534d38314b
.equ K18_NET_SMP_PRODUCT_VERSION,     2
.equ K18_NET_SMP_PRODUCT_MAGIC_OFF,   0
.equ K18_NET_SMP_PRODUCT_VERSION_OFF, 8
.equ K18_NET_SMP_PRODUCT_WORKERS_OFF, 12
.equ K18_NET_SMP_PRODUCT_QGEN_OFF,    16
.equ K18_NET_SMP_PRODUCT_SLOT0_OFF,   24
.equ K18_NET_SMP_PRODUCT_SLOT1_OFF,   28

.equ K18_NET_SMP_PRODUCT_CLOSED_OFF,  32 // u32; zero while accepting TCP
.equ K18_NET_SMP_PRODUCT_PAUSE_TOKEN_OFF, 40 // u64; exact proven old epoch
// CPU0 publishes this record at k18_net_smp_product_pending_synack_len.
// A nonzero length identifies a staged frame and its exact published route.
.equ K18_NET_SMP_SYNACK_LEN,          0
.equ K18_NET_SMP_SYNACK_SLOT,         8
.equ K18_NET_SMP_SYNACK_CLIENT_GEN,   16
.equ K18_NET_SMP_SYNACK_WORKER,       24
.equ K18_NET_SMP_SYNACK_QGEN,         32
.equ K18_NET_SMP_SYNACK_BYTES,        40

.equ K18_NET_SMP_PRODUCT_OK,          0
.equ K18_NET_SMP_PRODUCT_NO_WORKERS,  1
.equ K18_NET_SMP_PRODUCT_ARGUMENT,    2
.equ K18_NET_SMP_PRODUCT_INIT,        3
.equ K18_NET_SMP_PRODUCT_DISPATCH,    4
.equ K18_NET_SMP_PRODUCT_ASSIGN,      5
.equ K18_NET_SMP_PRODUCT_ENABLE,      6
.equ K18_NET_SMP_PRODUCT_BUSY,        7
.equ K18_NET_SMP_PRODUCT_FATAL,       8
.equ K18_NET_SMP_PRODUCT_NOT_USED,    9
.equ K18_NET_SMP_PRODUCT_TIMEOUT,    10
.equ K18_NET_SMP_PRODUCT_PAUSE_MAX_ROUNDS, (1 << 20)

// k18_net_smp_product_init(x0=tick_hz) -> x0=status,x1=eligible workers.
// Called once by CPU0 after RNDR/DRBG startup and before any client routing.
// Prepares both caller-owned HTTPS contexts and their table, initializes a
// fresh per-boot dispatcher generation, then assigns at most two distinct
// ONLINE/TLS-capable secondary CPUs. It does not access runtime RX/TX or alter
// the singleton service loop; candidate callers must keep route/egress dark
// until their ownership integration is separately selected and tested.
// close_admission(x0=exact product and dispatcher queue generation) -> status.
// The CPU0 coordinator calls this between service turns, after its route,
// bridge, TX flush and dispatcher callbacks have returned. Exception handlers
// must defer the request to that coordinator. Publish product CLOSED first,
// then dispatcher CLOSED. Every product ingress publisher checks the former.
// Authenticated CPU0 closes both ingress gates idempotently. OK describes
// admission only. Existing workers, pins, slabs and staged TX remain owned.
// pause(x0=old qgen) -> product status. Routed two-worker product only.
// Closes admission, settles software ownership and the staged SYN-ACK, and
// publishes the old epoch as the pause token. Both gates stay closed on
// timeout/failure. Call between CPU0 service turns, with no live borrow.
// rekey(x0=exact pause token) -> x0=product status,x1=new qgen or zero.
// After confirmed device reset, batch-aborts the old clients and rekeys all
// dispatcher endpoints. The workers and both ingress gates remain parked.
// resume(x0=exact old pause token,x1=exact new qgen) -> product status.
// CPU0 calls after the matching DHCP ACK and product config refresh. Both
// worker runtimes are rebound before ingress is reopened.
// Candidate-only service seam:
// route_borrowed(x0=already-validated borrowed frame,x1=len,x2=now,
//                x3=preferred worker 0 or 1,x4=parsed TCP flags,
//                x5=parsed TCP payload length)
//   -> OK when consumed/dropped by the bounded client route, NOT_USED when no
//      worker is available and the caller should retain the singleton path,
//      FATAL on an internal ownership/configuration failure.
// flush_synack(x0=now) -> OK/BUSY/FATAL. Call before borrowing another frame;
// BUSY preserves the pending SYN-ACK and pauses RX. A closed gate preserves
// a staged reply for later disposition. The ordinary flush checks its saved
// client slot/generation, worker and queue generation before TX.
// drain_tx(x0=now) -> OK/BUSY/FATAL. CPU0 drains at most one frame per worker.
.endif
