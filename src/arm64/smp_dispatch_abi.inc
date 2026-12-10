// SPDX-License-Identifier: Apache-2.0
// Modified to define exact descriptor binding, sole-owner transitions, and wake events.
// CPU0-owned copied-frame queues and worker-local slab ownership.
.ifndef SMP_DISPATCH_ABI_INC
.equ SMP_DISPATCH_ABI_INC, 1
#include "smp_queue_abi.inc"

.equ K18_DISPATCH_MAGIC,             0x3150534438314b
.equ K18_DISPATCH_VERSION,           3
.equ K18_DISPATCH_MAX_WORKERS,       2
.equ K18_DISPATCH_MAX_CLIENTS,       2
.equ K18_DISPATCH_MAX_FRAME_BYTES,   1514
.equ K18_DISPATCH_FRAME_STRIDE,      1536
.equ K18_DISPATCH_WORKER_SLOTS,      K18_SMPQ_CAPACITY
.equ K18_DISPATCH_META_BYTES,        40
.equ K18_DISPATCH_WORKER_META_BYTES,  (K18_DISPATCH_WORKER_SLOTS*K18_DISPATCH_META_BYTES)
.equ K18_DISPATCH_WORKER_FRAME_BYTES, (K18_DISPATCH_WORKER_SLOTS*K18_DISPATCH_FRAME_STRIDE)
.equ K18_DISPATCH_HEADER_BYTES,      64

.equ K18_DISPATCH_MAGIC_OFF,         0
.equ K18_DISPATCH_VERSION_OFF,       8
.equ K18_DISPATCH_WORKER_COUNT_OFF,  12
.equ K18_DISPATCH_GENERATION_OFF,    16
.equ K18_DISPATCH_STATUS_OFF,        24
.equ K18_DISPATCH_INGRESS_CLOSED_OFF,28 // u32; take/complete stay enabled

.equ K18_DISPATCH_META_STATE,        0
.equ K18_DISPATCH_META_LENGTH,       4
.equ K18_DISPATCH_META_CLIENT_GEN,   8
.equ K18_DISPATCH_META_CLIENT_SLOT,  16
.equ K18_DISPATCH_META_SEQUENCE,     24
.equ K18_DISPATCH_META_FLAGS,        32
.equ K18_DISPATCH_META_FLAG_CLIENT_LEASE, 1

// Dispatch owns these words in the producer/consumer cache-line padding of
// each private SPSC queue. Each endpoint tracks successful publications or
// consumed heads independently, including malformed heads the queue discarded.
.equ K18_DISPATCH_PRODUCER_SEQUENCE, (K18_SMPQ_PRODUCER_OFF + 8)
.equ K18_DISPATCH_CONSUMER_SEQUENCE, (K18_SMPQ_CONSUMER_OFF + 8)
.equ K18_DISPATCH_MSG_SLOT,          K18_SMPQ_MSG_PAYLOAD
.equ K18_DISPATCH_MSG_FRAME_LENGTH,  (K18_SMPQ_MSG_PAYLOAD + 4)
.equ K18_DISPATCH_MSG_SEQUENCE,      (K18_SMPQ_MSG_PAYLOAD + 8)
.equ K18_DISPATCH_MSG_BYTES,         16

.equ K18_DISPATCH_OWNER_FREE,        0
.equ K18_DISPATCH_OWNER_FILLING,     1
.equ K18_DISPATCH_OWNER_QUEUED,      2
.equ K18_DISPATCH_OWNER_WORKING,     3
.equ K18_DISPATCH_OWNER_CPU,         4

.equ K18_DISPATCH_MSG_INGRESS,       1
.equ K18_DISPATCH_MSG_EGRESS,        2
.equ K18_DISPATCH_RELEASE_SENT,      1
.equ K18_DISPATCH_RELEASE_DROPPED,   2

.equ K18_DISPATCH_OK,                K18_SMPQ_OK
.equ K18_DISPATCH_FULL,              K18_SMPQ_FULL
.equ K18_DISPATCH_EMPTY,             K18_SMPQ_EMPTY
.equ K18_DISPATCH_STALE,             K18_SMPQ_STALE
.equ K18_DISPATCH_INVALID,           K18_SMPQ_INVALID
.equ K18_DISPATCH_BUSY,              5
.equ K18_DISPATCH_STATE,             6
.equ K18_DISPATCH_CLOSED,            7 // both ingress submit APIs
.equ K18_DISPATCH_FRAME_MIN,         14

// The dispatcher owns fixed ingress/egress queues, slot metadata, and slabs.
// Ingress is CPU0 producer -> worker consumer; egress is worker producer ->
// CPU0 consumer. Queue messages hold a slab slot, length, and sequence.
// Queue generation is stable for one network epoch and independent of client
// generation. Init/rekey bind it into the dispatcher and every worker queue;
// queue_pop validates the message generation before dispatch consumes it.
// Dispatch is initialized once per boot (no reinitialization / generation
// reuse). The head sequence must match the candidate slab's metadata before
// either take or recovery may change ownership. Sequence zero is reserved
// and a producer stops if the 64-bit sequence would wrap.
// Every queue is SPSC; only its consumer transitions QUEUED to WORKING/CPU.
// Only that direction's producer allocates FREE slabs. Only the ingress
// consumer releases its WORKING slab, and CPU0 may reuse it after FREE.
// Client teardown must quiesce outstanding worker leases before slot reuse.
// init(x0=&state,x1=nonzero queue generation) -> status
// submit_rx(x0=&state,x1=worker,x2=qgen,x3=clientgen,x4=borrowed_frame,x5=len,x6=client_slot)
//   -> status. Copies the full frame and wakes the worker on publication.
//   On return the caller may release/rearm the RX borrow.
// take_rx(x0=&state,x1=worker,x2=qgen) -> x0=status,x1=slab,x2=len,x3=slot,x4=clientgen,x5=client_slot
//   Worker must keep the ingress slab read-only until complete_rx succeeds.
//   A consumed malformed descriptor is reclaimed only when its queue/client
//   generations, head/slab sequence, slot, QUEUED ownership, and bounded
//   slab metadata agree.
//   Stale or ambiguous lease metadata stays quarantined; capacity fails closed.
// complete_rx(x0=&state,x1=worker,x2=qgen,x3=slot,x4=clientgen,x7=client_slot) -> status;
//   wipes/frees. The current queue generation is checked before any release.
// submit_tx(x0=&state,x1=worker,x2=qgen,x3=clientgen,x4=frame,x5=len,x6=client_slot) -> status
//   Copies worker output to an egress slab before publishing its descriptor
//   and emitting the CPU0 wake event.
// take_tx(x0=&state,x1=worker,x2=qgen) -> x0=status,x1=slab,x2=len,x3=slot,x4=clientgen,x5=client_slot
// release_tx(x0=&state,x1=worker,x2=qgen,x3=slot,x4=clientgen,x5=disposition,x7=client_slot)
//   -> status
//   Call only after TX submit copied the bytes or the frame was terminally
//   dropped. On TX_BUSY, retain the CPU-owned slab and retry the same frame.
//   A successful release or validated malformed TX recovery wakes the worker.
// Product-candidate recovery API (dispatcher-owned proof only):
// validate_quiescent(x0=expected nonzero qgen) -> status. CPU0-only; requires
// product and dispatcher ingress closed. OK proves all four queue streams are
// empty with matching endpoint ledgers, all 32 slabs are FREE with cleared
// lease metadata, and both egress pending records are empty/nonpoisoned. It
// does not prove worker runtime or client-table quiescence. BUSY means an
// owner/queue/pending disposition remains; STATE means damaged metadata.
// rekey(x0=exact old qgen) -> x0=status,x1=new generation or zero. Requires
// validate_quiescent, both parked workers and both batch-aborted client rows.
// Rekey wipes all queue entries and resets endpoint ledgers before
// publishing old+1 to both headers and all queue endpoints. Both gates stay closed.
// validate_tx_lease(x0=&state,x1=worker,x2=qgen,x3=slot,x4=clientgen,
//                   x5=client_slot,x6=length,x7=slab) -> status.
//   Read-only validation for CPU0 before runtime submission; checks exact
//   CPU-owned metadata, queue-consumer sequence, client identity, length, and
//   dispatcher-owned slab address. It never transfers or releases ownership.
.if K18_DISPATCH_MSG_BYTES > K18_SMPQ_MSG_PAYLOAD_MAX || K18_DISPATCH_MSG_SEQUENCE + 8 != K18_SMPQ_MSG_PAYLOAD + K18_DISPATCH_MSG_BYTES
.error "dispatch descriptor payload does not fit in one queue message"
.endif
.if K18_DISPATCH_PRODUCER_SEQUENCE + 8 > K18_SMPQ_CONSUMER_OFF || K18_DISPATCH_CONSUMER_SEQUENCE + 8 > K18_SMPQ_ENTRIES_OFF
.error "dispatch sequences must stay within their endpoint cache lines"
.endif
.if K18_DISPATCH_FRAME_STRIDE < K18_DISPATCH_MAX_FRAME_BYTES || (K18_DISPATCH_FRAME_STRIDE & 63) != 0
.error "dispatch frame stride must cover and align the maximum Ethernet frame"
.endif
.if K18_DISPATCH_WORKER_META_BYTES != 320 || K18_DISPATCH_WORKER_FRAME_BYTES != 12288
.error "dispatch slab geometry differs from the fixed queue capacity"
.endif
.endif
