// SPDX-License-Identifier: Apache-2.0
// Modified to bind leases to exact queue heads, bound transitions, and signal wakes.
#include "smp_dispatch_abi.inc"
#if defined(K18_SMP_PRODUCT_CANDIDATE) || defined(K18_SMP_PRODUCT_ROUTE_CANDIDATE)
#include "net_smp_product_abi.inc"
#include "net_smp_egress_abi.inc"
#include "smp_abi.inc"
#endif
#ifdef K18_DISPATCH_CLIENT_LEASES
#include "net_client_abi.inc"
#endif

#ifndef K18_SMP_DISPATCH_TX_NOTIFY
#define K18_SMP_DISPATCH_TX_NOTIFY sev
#endif
#ifndef K18_SMP_DISPATCH_WORKER_NOTIFY
#define K18_SMP_DISPATCH_WORKER_NOTIFY sev
#endif

.section .text,"ax"
.balign 4

// CPU0 initializes this once before it publishes dispatch endpoints.
.global k18_smp_dispatch_init
.type k18_smp_dispatch_init, %function
k18_smp_dispatch_init:
    stp     x19, x30, [sp, #-64]!
    stp     x20, x21, [sp, #16]
    stp     x22, x23, [sp, #32]
    stp     x24, x25, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    adrp    x9, k18_smp_dispatch_state
    add     x9, x9, :lo12:k18_smp_dispatch_state
    cmp     x19, x9
    b.ne    .Ldispatch_init_invalid
    cbz     x20, .Ldispatch_init_invalid
    ldar    x10, [x19]
    cbnz    x10, .Ldispatch_init_state
    mov     w9, #K18_DISPATCH_VERSION
    str     w9, [x19, #K18_DISPATCH_VERSION_OFF]
    mov     w9, #K18_DISPATCH_MAX_WORKERS
    str     w9, [x19, #K18_DISPATCH_WORKER_COUNT_OFF]
    str     x20, [x19, #K18_DISPATCH_GENERATION_OFF]
    str     wzr, [x19, #K18_DISPATCH_STATUS_OFF]
    str     wzr, [x19, #K18_DISPATCH_INGRESS_CLOSED_OFF]
    // Initialize all four SPSC endpoints before release-publishing the header.
    adrp    x21, k18_smp_dispatch_ingress_queues
    add     x21, x21, :lo12:k18_smp_dispatch_ingress_queues
    mov     x22, #K18_DISPATCH_MAX_WORKERS
1:
    mov     x0, x21
    mov     x1, x20
    bl      k18_smp_queue_init
    cbnz    x0, .Ldispatch_init_fail
    add     x21, x21, #K18_SMPQ_BYTES
    subs    x22, x22, #1
    b.ne    1b
    adrp    x21, k18_smp_dispatch_egress_queues
    add     x21, x21, :lo12:k18_smp_dispatch_egress_queues
    mov     x22, #K18_DISPATCH_MAX_WORKERS
2:
    mov     x0, x21
    mov     x1, x20
    bl      k18_smp_queue_init
    cbnz    x0, .Ldispatch_init_fail
    add     x21, x21, #K18_SMPQ_BYTES
    subs    x22, x22, #1
    b.ne    2b
    adrp    x21, k18_smp_dispatch_ingress_meta
    add     x21, x21, :lo12:k18_smp_dispatch_ingress_meta
    mov     x22, #(K18_DISPATCH_MAX_WORKERS*K18_DISPATCH_WORKER_META_BYTES/8)
3:
    str     xzr, [x21], #8
    subs    x22, x22, #1
    b.ne    3b
    adrp    x21, k18_smp_dispatch_egress_meta
    add     x21, x21, :lo12:k18_smp_dispatch_egress_meta
    mov     x22, #(K18_DISPATCH_MAX_WORKERS*K18_DISPATCH_WORKER_META_BYTES/8)
4:
    str     xzr, [x21], #8
    subs    x22, x22, #1
    b.ne    4b
    mov     w9, #1
    str     w9, [x19, #K18_DISPATCH_STATUS_OFF]
    ldr     x9, =K18_DISPATCH_MAGIC
    stlr    x9, [x19, #K18_DISPATCH_MAGIC_OFF]
    mov     x0, #K18_DISPATCH_OK
    b       .Ldispatch_init_return
.Ldispatch_init_fail:
    mov     x0, #K18_DISPATCH_STATE
    b       .Ldispatch_init_return
.Ldispatch_init_invalid:
    mov     x0, #K18_DISPATCH_INVALID
    b       .Ldispatch_init_return
.Ldispatch_init_state:
    mov     x0, #K18_DISPATCH_STATE
.Ldispatch_init_return:
    ldp     x24, x25, [sp, #48]
    ldp     x22, x23, [sp, #32]
    ldp     x20, x21, [sp, #16]
    ldp     x19, x30, [sp], #64
    ret
.size k18_smp_dispatch_init, .-k18_smp_dispatch_init

// Shared validation: x0=state,x1=queue_generation,x2=worker -> status.
.Ldispatch_validate:
    cbz     x0, .Ldispatch_invalid
    cbz     x1, .Ldispatch_invalid
    cmp     x2, #K18_DISPATCH_MAX_WORKERS
    b.hs    .Ldispatch_invalid
    adrp    x9, k18_smp_dispatch_state
    add     x9, x9, :lo12:k18_smp_dispatch_state
    cmp     x0, x9
    b.ne    .Ldispatch_invalid
    ldar    x9, [x0]
    ldr     x10, =K18_DISPATCH_MAGIC
    cmp     x9, x10
    b.ne    .Ldispatch_state
    ldr     w9, [x0, #K18_DISPATCH_VERSION_OFF]
    cmp     w9, #K18_DISPATCH_VERSION
    b.ne    .Ldispatch_state
    ldr     w9, [x0, #K18_DISPATCH_WORKER_COUNT_OFF]
    cmp     w9, #K18_DISPATCH_MAX_WORKERS
    b.ne    .Ldispatch_state
    ldr     w9, [x0, #K18_DISPATCH_STATUS_OFF]
    cmp     w9, #1
    b.ne    .Ldispatch_state
    ldr     x9, [x0, #K18_DISPATCH_GENERATION_OFF]
    cmp     x9, x1
    b.ne    .Ldispatch_stale
    mov     x0, #K18_DISPATCH_OK
    ret
.Ldispatch_stale:
    mov     x0, #K18_DISPATCH_STALE
    ret
.Ldispatch_state:
    mov     x0, #K18_DISPATCH_STATE
    ret
.Ldispatch_invalid:
    mov     x0, #K18_DISPATCH_INVALID
    ret

#if defined(K18_SMP_PRODUCT_CANDIDATE) || defined(K18_SMP_PRODUCT_ROUTE_CANDIDATE)
// Dispatcher-owned read-only recovery proof. This proves queue/slab/egress
// ownership only; the recovery coordinator must separately prove workers and
// client leases quiescent before treating the whole product as paused.
.global k18_smp_dispatch_validate_quiescent
.type k18_smp_dispatch_validate_quiescent, %function
k18_smp_dispatch_validate_quiescent:
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                 // expected generation
    cbz     x19, .Lquiescent_invalid
    k18_require_cpu0 .Lquiescent_invalid
    adrp    x20, k18_smp_dispatch_state
    add     x20, x20, :lo12:k18_smp_dispatch_state
    mov     x0, x20
    mov     x1, x19
    mov     x2, xzr
    bl      .Ldispatch_validate
    cbnz    x0, .Lquiescent_return

    // Both gates must be closed before this read-only snapshot is meaningful.
    adrp    x21, k18_net_smp_product_state
    add     x21, x21, :lo12:k18_net_smp_product_state
    ldr     x9, [x21, #K18_NET_SMP_PRODUCT_MAGIC_OFF]
    ldr     x10, =K18_NET_SMP_PRODUCT_MAGIC
    cmp     x9, x10
    b.ne    .Lquiescent_state
    ldr     w9, [x21, #K18_NET_SMP_PRODUCT_VERSION_OFF]
    cmp     w9, #K18_NET_SMP_PRODUCT_VERSION
    b.ne    .Lquiescent_state
    ldr     x9, [x21, #K18_NET_SMP_PRODUCT_QGEN_OFF]
    cmp     x9, x19
    b.ne    .Lquiescent_stale
    add     x9, x21, #K18_NET_SMP_PRODUCT_CLOSED_OFF
    ldar    w9, [x9]
    cmp     w9, #1
    b.ne    .Lquiescent_busy
    add     x9, x20, #K18_DISPATCH_INGRESS_CLOSED_OFF
    ldar    w9, [x9]
    cmp     w9, #1
    b.ne    .Lquiescent_busy

    // Every queue, including the unused worker's streams, has one exact empty
    // index and matching successful producer/consumer sequence.
    adrp    x21, k18_smp_dispatch_ingress_queues
    add     x21, x21, :lo12:k18_smp_dispatch_ingress_queues
    mov     x22, #K18_DISPATCH_MAX_WORKERS
.Lquiescent_check_ingress:
    ldar    x9, [x21]
    ldr     x10, =K18_SMPQ_MAGIC
    cmp     x9, x10
    b.ne    .Lquiescent_state
    ldr     w9, [x21, #K18_SMPQ_VERSION_OFF]
    cmp     w9, #K18_SMPQ_VERSION
    b.ne    .Lquiescent_state
    ldr     w9, [x21, #K18_SMPQ_CAPACITY_OFF]
    cmp     w9, #K18_SMPQ_CAPACITY
    b.ne    .Lquiescent_state
    ldr     x9, [x21, #K18_SMPQ_GENERATION_OFF]
    cmp     x9, x19
    b.ne    .Lquiescent_stale
    ldr     w9, [x21, #K18_SMPQ_PRODUCER_OFF]
    ldr     w10, [x21, #K18_SMPQ_CONSUMER_OFF]
    cmp     w9, w10
    b.ne    .Lquiescent_busy
    mov     w11, w9
    mov     w12, w10
    ldr     x9, [x21, #K18_DISPATCH_PRODUCER_SEQUENCE]
    ldr     x10, [x21, #K18_DISPATCH_CONSUMER_SEQUENCE]
    cmp     x9, x10
    b.ne    .Lquiescent_busy
    cmp     w9, w11
    b.ne    .Lquiescent_state
    cmp     w10, w12
    b.ne    .Lquiescent_state
    add     x21, x21, #K18_SMPQ_BYTES
    subs    x22, x22, #1
    b.ne    .Lquiescent_check_ingress

    adrp    x21, k18_smp_dispatch_egress_queues
    add     x21, x21, :lo12:k18_smp_dispatch_egress_queues
    mov     x22, #K18_DISPATCH_MAX_WORKERS
.Lquiescent_check_egress:
    ldar    x9, [x21]
    ldr     x10, =K18_SMPQ_MAGIC
    cmp     x9, x10
    b.ne    .Lquiescent_state
    ldr     w9, [x21, #K18_SMPQ_VERSION_OFF]
    cmp     w9, #K18_SMPQ_VERSION
    b.ne    .Lquiescent_state
    ldr     w9, [x21, #K18_SMPQ_CAPACITY_OFF]
    cmp     w9, #K18_SMPQ_CAPACITY
    b.ne    .Lquiescent_state
    ldr     x9, [x21, #K18_SMPQ_GENERATION_OFF]
    cmp     x9, x19
    b.ne    .Lquiescent_stale
    ldr     w9, [x21, #K18_SMPQ_PRODUCER_OFF]
    ldr     w10, [x21, #K18_SMPQ_CONSUMER_OFF]
    cmp     w9, w10
    b.ne    .Lquiescent_busy
    mov     w11, w9
    mov     w12, w10
    ldr     x9, [x21, #K18_DISPATCH_PRODUCER_SEQUENCE]
    ldr     x10, [x21, #K18_DISPATCH_CONSUMER_SEQUENCE]
    cmp     x9, x10
    b.ne    .Lquiescent_busy
    cmp     w9, w11
    b.ne    .Lquiescent_state
    cmp     w10, w12
    b.ne    .Lquiescent_state
    add     x21, x21, #K18_SMPQ_BYTES
    subs    x22, x22, #1
    b.ne    .Lquiescent_check_egress

    // Owner FREE alone is insufficient: all lease identity must be cleared.
    adrp    x23, k18_smp_dispatch_ingress_meta
    add     x23, x23, :lo12:k18_smp_dispatch_ingress_meta
    mov     x24, #K18_DISPATCH_MAX_WORKERS
    bl      .Lquiescent_check_slabs
    adrp    x23, k18_smp_dispatch_egress_meta
    add     x23, x23, :lo12:k18_smp_dispatch_egress_meta
    mov     x24, #K18_DISPATCH_MAX_WORKERS
    bl      .Lquiescent_check_slabs

    // Runtime egress may retain a CPU-owned slab after its queue is empty.
    adrp    x23, k18_net_smp_egress_pending
    add     x23, x23, :lo12:k18_net_smp_egress_pending
    mov     x24, #K18_DISPATCH_MAX_WORKERS
.Lquiescent_check_pending:
    add     x9, x23, #K18_NET_SMP_EGRESS_PENDING_VALID
    ldar    w9, [x9]
    cbnz    w9, .Lquiescent_busy
    ldr     w9, [x23, #K18_NET_SMP_EGRESS_PENDING_POISON]
    cbnz    w9, .Lquiescent_busy
    add     x23, x23, #K18_NET_SMP_EGRESS_PENDING_BYTES
    subs    x24, x24, #1
    b.ne    .Lquiescent_check_pending
    mov     x0, #K18_DISPATCH_OK
    b       .Lquiescent_return

.Lquiescent_check_slabs:
.Lquiescent_check_slab_worker:
    mov     x25, #K18_DISPATCH_WORKER_SLOTS
.Lquiescent_slab_loop:
    ldar    w9, [x23]
    cmp     w9, #K18_DISPATCH_OWNER_FREE
    b.ne    .Lquiescent_busy
    ldr     w9, [x23, #K18_DISPATCH_META_LENGTH]
    cbnz    w9, .Lquiescent_state
    ldr     x9, [x23, #K18_DISPATCH_META_CLIENT_GEN]
    cbnz    x9, .Lquiescent_state
    ldr     x9, [x23, #K18_DISPATCH_META_CLIENT_SLOT]
    cbnz    x9, .Lquiescent_state
    ldr     w9, [x23, #K18_DISPATCH_META_FLAGS]
    cbnz    w9, .Lquiescent_state
    add     x23, x23, #K18_DISPATCH_META_BYTES
    subs    x25, x25, #1
    b.ne    .Lquiescent_slab_loop
    subs    x24, x24, #1
    b.ne    .Lquiescent_check_slab_worker
    ret
.Lquiescent_busy:
    mov     x0, #K18_DISPATCH_BUSY
    b       .Lquiescent_return
.Lquiescent_stale:
    mov     x0, #K18_DISPATCH_STALE
    b       .Lquiescent_return
.Lquiescent_state:
    mov     x0, #K18_DISPATCH_STATE
    b       .Lquiescent_return
.Lquiescent_invalid:
    mov     x0, #K18_DISPATCH_INVALID
.Lquiescent_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.size k18_smp_dispatch_validate_quiescent, .-k18_smp_dispatch_validate_quiescent
#endif

#if defined(K18_SMP_PRODUCT_ROUTE_CANDIDATE) && defined(K18_SMP_WORKER_ASSIGNMENT)
.global k18_smp_dispatch_rekey
.type k18_smp_dispatch_rekey,%function
k18_smp_dispatch_rekey:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    adds    x20, x19, #1
    b.cs    .Lrekey_state
    bl      k18_smp_dispatch_validate_quiescent
    cbnz    x0, .Lrekey_failed
    mov     x0, x19
    bl      k18_net_client_validate_aborted_epoch
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.eq    .Lrekey_busy
    cbnz    x0, .Lrekey_state

    // Both SPSC endpoints are stopped. Scrub all message entries and
    // indices/sequences before publishing the replacement epoch.
    adrp    x21, k18_smp_dispatch_ingress_queues
    add     x21, x21, :lo12:k18_smp_dispatch_ingress_queues
    bl      .Lrekey_endpoints
    adrp    x21, k18_smp_dispatch_egress_queues
    add     x21, x21, :lo12:k18_smp_dispatch_egress_queues
    bl      .Lrekey_endpoints
    adrp    x9, k18_net_smp_product_state
    add     x9, x9, :lo12:k18_net_smp_product_state
    str     x20, [x9, #K18_NET_SMP_PRODUCT_QGEN_OFF]
    adrp    x9, k18_smp_dispatch_state
    add     x9, x9, :lo12:k18_smp_dispatch_state
    add     x9, x9, #K18_DISPATCH_GENERATION_OFF
    stlr    x20, [x9]
    mov     x0, #K18_DISPATCH_OK
    mov     x1, x20
    b       .Lrekey_return

.Lrekey_endpoints:
    mov     w9, #K18_DISPATCH_MAX_WORKERS
.Lrekey_endpoint:
    add     x10, x21, #K18_SMPQ_PRODUCER_OFF
    add     x11, x21, #K18_SMPQ_BYTES
1:  stp     xzr, xzr, [x10], #16
    cmp     x10, x11
    b.lo    1b
    add     x10, x21, #K18_SMPQ_GENERATION_OFF
    stlr    x20, [x10]
    mov     x21, x11
    subs    w9, w9, #1
    b.ne    .Lrekey_endpoint
    ret
.Lrekey_state:
    mov     x0, #K18_DISPATCH_STATE
    b       .Lrekey_failed
.Lrekey_busy:
    mov     x0, #K18_DISPATCH_BUSY
.Lrekey_failed:
    mov     x1, xzr
.Lrekey_return:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.size k18_smp_dispatch_rekey, .-k18_smp_dispatch_rekey
#endif

// Input x0=worker,x1=slot,x2=direction (0 ingress, 1 egress).
// Return x0=metadata pointer,x1=frame slab pointer.
.Ldispatch_slot_addresses:
    cbnz    x2, .Ldispatch_egress_addresses
    adrp    x9, k18_smp_dispatch_ingress_meta
    add     x9, x9, :lo12:k18_smp_dispatch_ingress_meta
    mov     x11, #K18_DISPATCH_WORKER_META_BYTES
    madd    x9, x0, x11, x9
    mov     x11, #K18_DISPATCH_META_BYTES
    madd    x9, x1, x11, x9
    adrp    x10, k18_smp_dispatch_ingress_frames
    add     x10, x10, :lo12:k18_smp_dispatch_ingress_frames
    add     x10, x10, x0, lsl #12
    add     x10, x10, x0, lsl #13
    add     x10, x10, x1, lsl #9
    add     x10, x10, x1, lsl #10
    mov     x0, x9
    mov     x1, x10
    ret
.Ldispatch_egress_addresses:
    adrp    x9, k18_smp_dispatch_egress_meta
    add     x9, x9, :lo12:k18_smp_dispatch_egress_meta
    mov     x11, #K18_DISPATCH_WORKER_META_BYTES
    madd    x9, x0, x11, x9
    mov     x11, #K18_DISPATCH_META_BYTES
    madd    x9, x1, x11, x9
    adrp    x10, k18_smp_dispatch_egress_frames
    add     x10, x10, :lo12:k18_smp_dispatch_egress_frames
    add     x10, x10, x0, lsl #12
    add     x10, x10, x0, lsl #13
    add     x10, x10, x1, lsl #9
    add     x10, x10, x1, lsl #10
    mov     x0, x9
    mov     x1, x10
    ret

// Reject source ranges that alias dispatch queues, metadata, or slab storage.
// x0=source,x1=length -> x0=OK/INVALID.
.Ldispatch_source_disjoint:
    cbz     x0, .Ldispatch_invalid
    adds    x9, x0, x1
    b.cs    .Ldispatch_invalid
    adrp    x10, __k18_dispatch_owned_start
    add     x10, x10, :lo12:__k18_dispatch_owned_start
    adrp    x11, __k18_dispatch_owned_end
    add     x11, x11, :lo12:__k18_dispatch_owned_end
    cmp     x0, x11
    b.hs    .Ldispatch_source_ok
    cmp     x9, x10
    b.ls    .Ldispatch_source_ok
    b       .Ldispatch_invalid
.Ldispatch_source_ok:
    mov     x0, #K18_DISPATCH_OK
    ret

.global k18_smp_dispatch_submit_rx
.type k18_smp_dispatch_submit_rx, %function
k18_smp_dispatch_submit_rx:
    mov     x7, xzr
    b       .Ldispatch_submit_frame
.size k18_smp_dispatch_submit_rx, .-k18_smp_dispatch_submit_rx

#ifdef K18_DISPATCH_CLIENT_LEASES
.global k18_smp_dispatch_submit_rx_leased
.type k18_smp_dispatch_submit_rx_leased, %function
k18_smp_dispatch_submit_rx_leased:
    mov     x7, #2
    b       .Ldispatch_submit_frame
.size k18_smp_dispatch_submit_rx_leased, .-k18_smp_dispatch_submit_rx_leased
#endif

.global k18_smp_dispatch_submit_tx
.type k18_smp_dispatch_submit_tx, %function
k18_smp_dispatch_submit_tx:
    mov     x7, #1
    b       .Ldispatch_submit_frame
.size k18_smp_dispatch_submit_tx, .-k18_smp_dispatch_submit_tx

#ifdef K18_DISPATCH_CLIENT_LEASES
.global k18_smp_dispatch_submit_tx_leased
.type k18_smp_dispatch_submit_tx_leased, %function
k18_smp_dispatch_submit_tx_leased:
    mov     x7, #3
    b       .Ldispatch_submit_frame
.size k18_smp_dispatch_submit_tx_leased, .-k18_smp_dispatch_submit_tx_leased
#endif

// Shared submission path. x7 selects ingress/egress; all source bytes are
// copied before a descriptor becomes visible to the other CPU.
.Ldispatch_submit_frame:
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, x5
    str     x6, [sp, #176]
    mov     x25, x7
    cmp     x6, #K18_DISPATCH_MAX_CLIENTS
    b.hs    .Lsubmit_invalid
    cmp     x24, #K18_DISPATCH_FRAME_MIN
    b.lo    .Lsubmit_invalid
    cmp     x24, #K18_DISPATCH_MAX_FRAME_BYTES
    b.hi    .Lsubmit_invalid
    cbz     x22, .Lsubmit_invalid
    mov     x0, x19
    mov     x1, x21
    mov     x2, x20
    bl      .Ldispatch_validate
    cbnz    x0, .Lsubmit_return
    tbnz    x25, #0, .Lsubmit_admitted
#if defined(K18_SMP_PRODUCT_CANDIDATE) || defined(K18_SMP_PRODUCT_ROUTE_CANDIDATE)
    // Serialize every product ingress publisher with the boot PE's close.
    k18_require_cpu0 .Lsubmit_invalid
    adrp    x9, k18_net_smp_product_state
    add     x9, x9, :lo12:k18_net_smp_product_state
    add     x9, x9, #K18_NET_SMP_PRODUCT_CLOSED_OFF
    ldar    w10, [x9]
    cbnz    w10, .Lsubmit_closed
#endif
    add     x9, x19, #K18_DISPATCH_INGRESS_CLOSED_OFF
    ldar    w10, [x9]
    cbnz    w10, .Lsubmit_closed
.Lsubmit_admitted:
    mov     x0, x23
    mov     x1, x24
    bl      .Ldispatch_source_disjoint
    cbnz    x0, .Lsubmit_return
    adrp    x26, k18_smp_dispatch_ingress_queues
    add     x26, x26, :lo12:k18_smp_dispatch_ingress_queues
    tbz     x25, #0, 1f
    adrp    x26, k18_smp_dispatch_egress_queues
    add     x26, x26, :lo12:k18_smp_dispatch_egress_queues
1:
    mov     x9, #K18_SMPQ_BYTES
    madd    x26, x20, x9, x26
    ldr     x9, [x26, #K18_DISPATCH_PRODUCER_SEQUENCE]
    adds    x9, x9, #1
    b.eq    .Lsubmit_exhausted
    str     x9, [sp, #184]
    mov     x27, xzr
.Lsubmit_find_slot:
    mov     x0, x20
    mov     x1, x27
    and     x2, x25, #1
    bl      .Ldispatch_slot_addresses
    mov     x28, x0
    mov     x9, x1
    ldar    w10, [x28]
    cmp     w10, #K18_DISPATCH_OWNER_FREE
    b.ne    .Lsubmit_next_slot
    // Each direction has one allocator. Only the previous consumer can
    // publish FREE, and it stops touching the slot before doing so.
    mov     w11, #K18_DISPATCH_OWNER_FILLING
    stlr    w11, [x28]
    str     w24, [x28, #K18_DISPATCH_META_LENGTH]
    str     x22, [x28, #K18_DISPATCH_META_CLIENT_GEN]
    ldr     x9, [sp, #176]
    str     x9, [x28, #K18_DISPATCH_META_CLIENT_SLOT]
    lsr     x9, x25, #1
    and     w9, w9, #1
    str     w9, [x28, #K18_DISPATCH_META_FLAGS]
    ldr     x9, [sp, #184]
    str     x9, [x28, #K18_DISPATCH_META_SEQUENCE]
    mov     x0, x1
    mov     x1, x23
    mov     x2, x24
    bl      .Ldispatch_copy
    mov     w9, #K18_DISPATCH_OWNER_QUEUED
    stlr    w9, [x28, #K18_DISPATCH_META_STATE]
    // Message local storage is aligned and contains no address into a slab.
    add     x9, sp, #96
    str     x21, [x9, #K18_SMPQ_MSG_QUEUE_GEN]
    str     x22, [x9, #K18_SMPQ_MSG_CLIENT_GEN]
    mov     w10, #K18_DISPATCH_MSG_INGRESS
    tbz     x25, #0, 2f
    mov     w10, #K18_DISPATCH_MSG_EGRESS
2:
    str     w10, [x9, #K18_SMPQ_MSG_TYPE]
    mov     w10, #K18_DISPATCH_MSG_BYTES
    str     w10, [x9, #K18_SMPQ_MSG_LENGTH]
    str     w27, [x9, #K18_DISPATCH_MSG_SLOT]
    str     w24, [x9, #K18_DISPATCH_MSG_FRAME_LENGTH]
    ldr     x10, [sp, #184]
    str     x10, [x9, #K18_DISPATCH_MSG_SEQUENCE]
    mov     x0, x26
    mov     x1, x21
    mov     x2, x9
    bl      k18_smp_queue_push
    cbnz    x0, .Lsubmit_rollback
    ldr     x9, [sp, #184]
    str     x9, [x26, #K18_DISPATCH_PRODUCER_SEQUENCE]
    // Either consumer may be sleeping. Complete descriptor publication
    // before signaling, including when CPU0 calls submit_rx directly.
    dsb     ishst
    tbz     x25, #0, .Lsubmit_notify_worker
    K18_SMP_DISPATCH_TX_NOTIFY
    b       .Lsubmit_return
.Lsubmit_notify_worker:
    K18_SMP_DISPATCH_WORKER_NOTIFY
    b       .Lsubmit_return
.Lsubmit_rollback:
    mov     x26, x0
    // A failed push did not publish the message; wipe and return its slot.
    mov     x0, x20
    mov     x1, x27
    tbnz    x25, #0, 6f
3:
    mov     x2, xzr
    bl      .Ldispatch_slot_addresses
    b       4f
6:  mov     x2, #1
    bl      .Ldispatch_slot_addresses
4:
    mov     x28, x0
    mov     x0, x1
    ldr     w1, [x28, #K18_DISPATCH_META_LENGTH]
    bl      .Ldispatch_wipe
    str     wzr, [x28, #K18_DISPATCH_META_LENGTH]
    stp     xzr, xzr, [x28, #K18_DISPATCH_META_CLIENT_GEN]
    stp     xzr, xzr, [x28, #K18_DISPATCH_META_CLIENT_SLOT]
    str     wzr, [x28, #K18_DISPATCH_META_FLAGS]
    stlr    wzr, [x28, #K18_DISPATCH_META_STATE]
    mov     x0, x26
    b       .Lsubmit_return
.Lsubmit_next_slot:
    add     x27, x27, #1
    cmp     x27, #K18_DISPATCH_WORKER_SLOTS
    b.lo    .Lsubmit_find_slot
    mov     x0, #K18_DISPATCH_FULL
    b       .Lsubmit_return
.Lsubmit_closed:
    mov     x0, #K18_DISPATCH_CLOSED
    b       .Lsubmit_return
.Lsubmit_invalid:
    mov     x0, #K18_DISPATCH_INVALID
    b       .Lsubmit_return
.Lsubmit_exhausted:
    mov     x0, #K18_DISPATCH_STATE
.Lsubmit_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret

// x0=base,x1=source,x2=length. Length was bounded before this helper.
.Ldispatch_copy:
    mov     x9, xzr
1:
    cmp     x9, x2
    b.hs    2f
    ldrb    w10, [x1, x9]
    strb    w10, [x0, x9]
    add     x9, x9, #1
    b       1b
2:  ret

// x0=address,x1=length. Wipes only previously exposed bytes.
.Ldispatch_wipe:
    mov     x9, xzr
1:
    cmp     x9, x1
    b.hs    2f
    strb    wzr, [x0, x9]
    add     x9, x9, #1
    b       1b
2:  ret

.global k18_smp_dispatch_take_rx
.type k18_smp_dispatch_take_rx, %function
k18_smp_dispatch_take_rx:
    mov     x3, xzr
    b       .Ldispatch_take_frame
.size k18_smp_dispatch_take_rx, .-k18_smp_dispatch_take_rx

.global k18_smp_dispatch_take_tx
.type k18_smp_dispatch_take_tx, %function
k18_smp_dispatch_take_tx:
    mov     x3, #1
    b       .Ldispatch_take_frame
.size k18_smp_dispatch_take_tx, .-k18_smp_dispatch_take_tx

// x3 selects direction; result is x0=status,x1=slab,x2=len,x3=slot,x4=clientgen.
.Ldispatch_take_frame:
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x0, x19
    mov     x1, x21
    mov     x2, x20
    bl      .Ldispatch_validate
    cbnz    x0, .Ltake_return_status
    adrp    x23, k18_smp_dispatch_ingress_queues
    add     x23, x23, :lo12:k18_smp_dispatch_ingress_queues
    cbz     x22, 1f
    adrp    x23, k18_smp_dispatch_egress_queues
    add     x23, x23, :lo12:k18_smp_dispatch_egress_queues
1:
    mov     x9, #K18_SMPQ_BYTES
    madd    x23, x20, x9, x23
    add     x24, sp, #96
    mov     x0, x23
    mov     x1, x21
    mov     x2, x24
    // Remember the pre-pop consumer index. The sole consumer owns the entry
    // until it advances CONSUMER, so read the entry actually consumed after
    // pop; this also covers a producer racing the initial empty observation.
    mov     x25, xzr
    add     x9, x23, #K18_SMPQ_CONSUMER_OFF
    ldr     w10, [x9]
    str     w10, [sp, #224]
    bl      k18_smp_queue_pop
    mov     x26, x0
    cbz     x26, .Ltake_consumed
    cmp     x26, #K18_SMPQ_INVALID
    b.eq    .Ltake_recover_consumed_error
    cmp     x26, #K18_SMPQ_STALE
    b.ne    .Ltake_return_saved_status
    // Queue-level stale can mean either "not consumed" (bad queue header) or
    // "consumed stale message". Reclaim only in the latter case.
.Ltake_recover_consumed_error:
    ldr     w9, [sp, #224]
    add     w9, w9, #1
    add     x10, x23, #K18_SMPQ_CONSUMER_OFF
    ldar    w10, [x10]
    cmp     w9, w10
    b.ne    .Ltake_return_saved_status
    // Recompute the consumed entry address from queue base and saved index.
    add     x11, x23, #K18_SMPQ_ENTRIES_OFF
    ldr     w12, [sp, #224]
    and     x12, x12, #K18_SMPQ_MASK
    add     x11, x11, x12, lsl #6
    add     x25, sp, #160
    mov     x12, xzr
.Ltake_recover_copy:
    ldr     x13, [x11, x12]
    str     x13, [x25, x12]
    add     x12, x12, #8
    cmp     x12, #K18_SMPQ_MSG_BYTES
    b.lo    .Ltake_recover_copy
.Ltake_consumed:
    // Advance for every consumed head, even if malformed and unavailable
    // in either output buffer. Leave the sequence unchanged on EMPTY or on
    // a queue-level failure before consumption.
    ldr     x9, [x23, #K18_DISPATCH_CONSUMER_SEQUENCE]
    adds    x9, x9, #1
    b.eq    .Ltake_invalid
    str     x9, [x23, #K18_DISPATCH_CONSUMER_SEQUENCE]
    str     x9, [sp, #240]
    cbz     x26, .Ltake_popped
    cbz     x25, .Ltake_return_saved_status
    mov     x0, x20
    mov     x1, x22
    mov     x2, x21
    mov     x3, x25
    mov     x4, x9
    bl      .Ldispatch_reclaim_message
.Ltake_return_saved_status:
    mov     x0, x26
    b       .Ltake_return_status
.Ltake_popped:
    str     x24, [sp, #232]
    ldr     x10, [x24, #K18_DISPATCH_MSG_SEQUENCE]
    cmp     x10, x9
    b.ne    .Ltake_invalid
    ldr     w9, [x24, #K18_SMPQ_MSG_TYPE]
    mov     w10, #K18_DISPATCH_MSG_INGRESS
    cbz     x22, 2f
    mov     w10, #K18_DISPATCH_MSG_EGRESS
2:
    cmp     w9, w10
    b.ne    .Ltake_recover_invalid
    ldr     w9, [x24, #K18_SMPQ_MSG_LENGTH]
    cmp     w9, #K18_DISPATCH_MSG_BYTES
    b.ne    .Ltake_recover_invalid
    ldr     x26, [x24, #K18_SMPQ_MSG_CLIENT_GEN]
    cbz     x26, .Ltake_invalid
    ldr     w27, [x24, #K18_DISPATCH_MSG_SLOT]
    cmp     w27, #K18_DISPATCH_WORKER_SLOTS
    b.hs    .Ltake_invalid
    ldr     w28, [x24, #K18_DISPATCH_MSG_FRAME_LENGTH]
    cmp     w28, #K18_DISPATCH_FRAME_MIN
    b.lo    .Ltake_recover_invalid
    cmp     w28, #K18_DISPATCH_MAX_FRAME_BYTES
    b.hi    .Ltake_recover_invalid
    mov     x0, x20
    mov     x1, x27
    mov     x2, x22
    bl      .Ldispatch_slot_addresses
    mov     x25, x0
    mov     x24, x1
    ldar    w9, [x25]
    cmp     w9, #K18_DISPATCH_OWNER_QUEUED
    b.ne    .Ltake_invalid
    ldr     x9, [x25, #K18_DISPATCH_META_SEQUENCE]
    ldr     x10, [sp, #240]
    cmp     x9, x10
    b.ne    .Ltake_invalid
    ldr     w9, [x25, #K18_DISPATCH_META_LENGTH]
    cmp     w9, w28
    b.ne    .Ltake_recover_invalid
    ldr     x9, [x25, #K18_DISPATCH_META_CLIENT_GEN]
    cmp     x9, x26
    b.ne    .Ltake_stale
    ldr     x9, [x25, #K18_DISPATCH_META_CLIENT_SLOT]
    cmp     x9, #K18_DISPATCH_MAX_CLIENTS
    b.hs    .Ltake_recover_invalid
    ldr     w10, [x25, #K18_DISPATCH_META_FLAGS]
    cmp     w10, #K18_DISPATCH_META_FLAG_CLIENT_LEASE
    b.hi    .Ltake_recover_invalid
    mov     x17, x9
    and     x16, x10, #K18_DISPATCH_META_FLAG_CLIENT_LEASE
    // Queue pop has transferred exactly one descriptor to its sole consumer.
    // Only this worker can claim this QUEUED ingress slot; CPU0 allocates only
    // FREE slots, and client reap waits for all leases to complete. An acquire
    // check plus release store is sufficient and cannot lose a consumed item.
    cmp     x22, #0
    b.ne    3f
    mov     w10, #K18_DISPATCH_OWNER_WORKING
    b       4f
3:  mov     w10, #K18_DISPATCH_OWNER_CPU
4:  stlr    w10, [x25]
    mov     x0, #K18_DISPATCH_OK
    mov     x1, x24
    mov     x2, x28
    mov     x3, x27
    mov     x4, x26
    mov     x5, x17
    mov     x6, x16
    b       .Ltake_return
.Ltake_stale:
    mov     x0, #K18_DISPATCH_STALE
    b       .Ltake_return_status
.Ltake_recover_invalid:
    // The descriptor was consumed, but one or more routing fields failed.
    // Reclaim only if the message still names a queued slab with matching
    // queue/client generations, the consumed head sequence and bounded metadata.
    mov     x0, x20
    mov     x1, x22
    mov     x2, x21
    ldr     x3, [sp, #232]
    ldr     x4, [sp, #240]
    bl      .Ldispatch_reclaim_message
    mov     x0, #K18_DISPATCH_INVALID
    b       .Ltake_return_status
.Ltake_invalid:
    mov     x0, #K18_DISPATCH_INVALID
.Ltake_return_status:
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, xzr
    mov     x6, xzr
.Ltake_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret

// Reclaim one consumed descriptor only when the queue generation, client
// generation, slot index, owner state, bounded metadata length, and client
// slot prove the lease together with the consumed head sequence. x0=worker,
// x1=direction (0 ingress/1 egress), x2=queue generation, x3=message pointer,
// x4=expected sequence of the consumed queue head.
// Any mismatch leaves the slot quarantined; recovery never guesses ownership.
.type .Ldispatch_reclaim_message,%function
.Ldispatch_reclaim_message:
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    str     x27, [sp, #80]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    ldr     x9, [x22, #K18_DISPATCH_MSG_SEQUENCE]
    cmp     x9, x4
    b.ne    .Lreclaim_done
    ldr     x9, [x22, #K18_SMPQ_MSG_QUEUE_GEN]
    cmp     x9, x21
    b.ne    .Lreclaim_done
    ldr     x9, [x22, #K18_SMPQ_MSG_CLIENT_GEN]
    cbz     x9, .Lreclaim_done
    ldr     w10, [x22, #K18_DISPATCH_MSG_SLOT]
    cmp     w10, #K18_DISPATCH_WORKER_SLOTS
    b.hs    .Lreclaim_done
    mov     x0, x19
    mov     x1, x10
    mov     x2, x20
    bl      .Ldispatch_slot_addresses
    mov     x23, x0
    mov     x24, x1
    ldar    w10, [x23]
    cmp     w10, #K18_DISPATCH_OWNER_QUEUED
    b.ne    .Lreclaim_done
    ldr     x10, [x23, #K18_DISPATCH_META_SEQUENCE]
    ldr     x11, [x22, #K18_DISPATCH_MSG_SEQUENCE]
    cmp     x10, x11
    b.ne    .Lreclaim_done
    ldr     w9, [x23, #K18_DISPATCH_META_LENGTH]
    cmp     w9, #K18_DISPATCH_FRAME_MIN
    b.lo    .Lreclaim_done
    cmp     w9, #K18_DISPATCH_MAX_FRAME_BYTES
    b.hi    .Lreclaim_done
    ldr     x10, [x23, #K18_DISPATCH_META_CLIENT_GEN]
    ldr     x11, [x22, #K18_SMPQ_MSG_CLIENT_GEN]
    cmp     x10, x11
    b.ne    .Lreclaim_done
    ldr     x10, [x23, #K18_DISPATCH_META_CLIENT_SLOT]
    cmp     x10, #K18_DISPATCH_MAX_CLIENTS
    b.hs    .Lreclaim_done
    ldr     w9, [x23, #K18_DISPATCH_META_FLAGS]
    cmp     w9, #K18_DISPATCH_META_FLAG_CLIENT_LEASE
    b.hi    .Lreclaim_done
    mov     x25, x10
    ldr     x26, [x23, #K18_DISPATCH_META_CLIENT_GEN]
    cbz     w9, .Lreclaim_wipe
#ifdef K18_DISPATCH_CLIENT_LEASES
    // The malformed head has already been consumed. Retry its pin locally
    // while the exact identity is still available, with a fixed upper bound.
    mov     w27, #8
.Lreclaim_release:
    mov     x0, x25
    mov     x1, x26
    bl      k18_net_client_context_release
    cbz     x0, .Lreclaim_wipe
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.ne    .Lreclaim_done
    subs    w27, w27, #1
    b.ne    .Lreclaim_release
    b       .Lreclaim_done
#endif
.Lreclaim_wipe:
    // The sole consumer owns transitions from this exact QUEUED lease.
    mov     w11, #K18_DISPATCH_OWNER_FILLING
    stlr    w11, [x23]
    mov     x0, x24
    ldr     w1, [x23, #K18_DISPATCH_META_LENGTH]
    bl      .Ldispatch_wipe
    str     wzr, [x23, #K18_DISPATCH_META_LENGTH]
    stp     xzr, xzr, [x23, #K18_DISPATCH_META_CLIENT_GEN]
    stp     xzr, xzr, [x23, #K18_DISPATCH_META_CLIENT_SLOT]
    str     wzr, [x23, #K18_DISPATCH_META_FLAGS]
    stlr    wzr, [x23, #K18_DISPATCH_META_STATE]
    cbz     x20, .Lreclaim_done
    // A malformed egress head can free the only slot a worker needs.
    dsb     ishst
    K18_SMP_DISPATCH_WORKER_NOTIFY
.Lreclaim_done:
    ldr     x27, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret

.global k18_smp_dispatch_validate_tx_lease
.type k18_smp_dispatch_validate_tx_lease, %function
// Read-only preflight for CPU0 before a copied egress frame reaches runtime.
k18_smp_dispatch_validate_tx_lease:
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    str     x27, [sp, #80]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, x5
    mov     x25, x6
    mov     x26, x7
    mov     x0, x19
    mov     x1, x21
    mov     x2, x20
    bl      .Ldispatch_validate
    cbnz    x0, .Lvalidate_tx_return
    cmp     x22, #K18_DISPATCH_WORKER_SLOTS
    b.hs    .Lvalidate_tx_invalid
    cbz     x23, .Lvalidate_tx_invalid
    cmp     x24, #K18_DISPATCH_MAX_CLIENTS
    b.hs    .Lvalidate_tx_invalid
    cmp     x25, #K18_DISPATCH_FRAME_MIN
    b.lo    .Lvalidate_tx_invalid
    cmp     x25, #K18_DISPATCH_MAX_FRAME_BYTES
    b.hi    .Lvalidate_tx_invalid
    mov     x0, x20
    mov     x1, x22
    mov     x2, #1
    bl      .Ldispatch_slot_addresses
    mov     x27, x0
    cmp     x1, x26
    b.ne    .Lvalidate_tx_stale
    add     x10, x27, #K18_DISPATCH_META_STATE
    ldar    w9, [x10]
    cmp     w9, #K18_DISPATCH_OWNER_CPU
    b.ne    .Lvalidate_tx_stale
    ldr     w9, [x27, #K18_DISPATCH_META_LENGTH]
    cmp     w9, w25
    b.ne    .Lvalidate_tx_stale
    ldr     x9, [x27, #K18_DISPATCH_META_CLIENT_GEN]
    cmp     x9, x23
    b.ne    .Lvalidate_tx_stale
    ldr     x9, [x27, #K18_DISPATCH_META_CLIENT_SLOT]
    cmp     x9, x24
    b.ne    .Lvalidate_tx_stale
    ldr     x9, [x27, #K18_DISPATCH_META_SEQUENCE]
    cbz     x9, .Lvalidate_tx_stale
    adrp    x10, k18_smp_dispatch_egress_queues
    add     x10, x10, :lo12:k18_smp_dispatch_egress_queues
    mov     x11, #K18_SMPQ_BYTES
    madd    x10, x20, x11, x10
    ldr     x11, [x10, #K18_DISPATCH_CONSUMER_SEQUENCE]
    cmp     x9, x11
    b.ne    .Lvalidate_tx_stale
    mov     x0, #K18_DISPATCH_OK
    b       .Lvalidate_tx_return
.Lvalidate_tx_invalid:
    mov     x0, #K18_DISPATCH_INVALID
    b       .Lvalidate_tx_return
.Lvalidate_tx_stale:
    mov     x0, #K18_DISPATCH_STALE
.Lvalidate_tx_return:
    ldr     x27, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.size k18_smp_dispatch_validate_tx_lease, .-k18_smp_dispatch_validate_tx_lease

.global k18_smp_dispatch_complete_rx
.type k18_smp_dispatch_complete_rx, %function
k18_smp_dispatch_complete_rx:
    mov     x5, xzr
    mov     x6, xzr
    b       .Ldispatch_release_frame
.size k18_smp_dispatch_complete_rx, .-k18_smp_dispatch_complete_rx

.global k18_smp_dispatch_release_tx
.type k18_smp_dispatch_release_tx, %function
k18_smp_dispatch_release_tx:
    // Preserve caller disposition: SENT=1 or DROPPED=2. A BUSY caller must
    // retain the CPU-owned slab and call again after the retry succeeds.
    mov     x6, #1
    b       .Ldispatch_release_frame
.size k18_smp_dispatch_release_tx, .-k18_smp_dispatch_release_tx

// x0=state,x1=worker,x2=qgen,x3=slot,x4=clientgen,x5=release kind.
.Ldispatch_release_frame:
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    str     x27, [sp, #80]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, x5
    mov     x25, x6
    str     x7, [sp, #88]
    mov     x0, x19
    mov     x1, x21
    mov     x2, x20
    bl      .Ldispatch_validate
    cbnz    x0, .Lrelease_return
    cmp     x22, #K18_DISPATCH_WORKER_SLOTS
    b.hs    .Lrelease_invalid
    cbz     x23, .Lrelease_invalid
    cbnz    x25, .Lrelease_tx
    mov     x0, x20
    mov     x1, x22
    mov     x2, xzr
    bl      .Ldispatch_slot_addresses
    b       .Lrelease_verify
.Lrelease_tx:
    cmp     x24, #K18_DISPATCH_RELEASE_SENT
    b.lo    .Lrelease_invalid
    cmp     x24, #K18_DISPATCH_RELEASE_DROPPED
    b.hi    .Lrelease_invalid
    mov     x0, x20
    mov     x1, x22
    mov     x2, #1
    bl      .Ldispatch_slot_addresses
.Lrelease_verify:
    mov     x25, x0
    mov     x26, x1
    ldr     x9, [x25, #K18_DISPATCH_META_CLIENT_GEN]
    cmp     x9, x23
    b.ne    .Lrelease_stale
    ldr     x9, [x25, #K18_DISPATCH_META_CLIENT_SLOT]
    ldr     x10, [sp, #88]
    cmp     x9, x10
    b.ne    .Lrelease_stale
    ldr     w9, [x25, #K18_DISPATCH_META_FLAGS]
    cmp     w9, #K18_DISPATCH_META_FLAG_CLIENT_LEASE
    b.hi    .Lrelease_invalid
    ldr     w27, [x25, #K18_DISPATCH_META_LENGTH]
    cmp     w27, #K18_DISPATCH_MAX_FRAME_BYTES
    b.hi    .Lrelease_invalid
    // Only the ingress consumer releases a WORKING slab and only CPU0
    // releases a CPU-owned egress slab. The producers wait for FREE.
    cmp     x24, #0
    mov     w10, #K18_DISPATCH_OWNER_WORKING
    mov     w11, #K18_DISPATCH_OWNER_CPU
    csel    w10, w10, w11, eq
    ldar    w9, [x25]
    cmp     w9, w10
    b.ne    .Lrelease_busy
#ifdef K18_DISPATCH_CLIENT_LEASES
    ldr     w9, [x25, #K18_DISPATCH_META_FLAGS]
    cbz     w9, .Lrelease_wipe
    // Keep the slab and its metadata intact while the row lock is busy.
    // After the pin drops, only this consumer can publish the slab FREE.
    ldr     x0, [sp, #88]
    mov     x1, x23
    bl      k18_net_client_context_release
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.eq    .Lrelease_busy
    cbnz    x0, .Lrelease_state
.Lrelease_wipe:
#endif
    mov     w10, #K18_DISPATCH_OWNER_FILLING
    stlr    w10, [x25]
    mov     x0, x26
    mov     x1, x27
    bl      .Ldispatch_wipe
    str     wzr, [x25, #K18_DISPATCH_META_LENGTH]
    stp     xzr, xzr, [x25, #K18_DISPATCH_META_CLIENT_GEN]
    stp     xzr, xzr, [x25, #K18_DISPATCH_META_CLIENT_SLOT]
    str     wzr, [x25, #K18_DISPATCH_META_FLAGS]
    stlr    wzr, [x25, #K18_DISPATCH_META_STATE]
    mov     x0, #K18_DISPATCH_OK
    cbz     x24, .Lrelease_return
    dsb     ishst
    K18_SMP_DISPATCH_WORKER_NOTIFY
    b       .Lrelease_return
.Lrelease_stale:
    mov     x0, #K18_DISPATCH_STALE
    b       .Lrelease_return
.Lrelease_busy:
    mov     x0, #K18_DISPATCH_BUSY
    b       .Lrelease_return
.Lrelease_invalid:
    mov     x0, #K18_DISPATCH_INVALID
    b       .Lrelease_return
.Lrelease_state:
    mov     x0, #K18_DISPATCH_STATE
.Lrelease_return:
    ldr     x27, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.size k18_smp_dispatch_release_tx, .-k18_smp_dispatch_release_tx

.section .bss.smp_dispatch,"aw",%nobits
.balign 64
.global __k18_dispatch_owned_start
__k18_dispatch_owned_start:
.global k18_smp_dispatch_state
k18_smp_dispatch_state:
    .zero K18_DISPATCH_HEADER_BYTES
.balign 64
.global k18_smp_dispatch_ingress_queues
k18_smp_dispatch_ingress_queues:
    .zero K18_SMPQ_BYTES*K18_DISPATCH_MAX_WORKERS
.balign 64
.global k18_smp_dispatch_egress_queues
k18_smp_dispatch_egress_queues:
    .zero K18_SMPQ_BYTES*K18_DISPATCH_MAX_WORKERS
.balign 64
k18_smp_dispatch_ingress_meta:
    .zero K18_DISPATCH_WORKER_META_BYTES*K18_DISPATCH_MAX_WORKERS
.balign 64
k18_smp_dispatch_egress_meta:
    .zero K18_DISPATCH_WORKER_META_BYTES*K18_DISPATCH_MAX_WORKERS
.balign 64
k18_smp_dispatch_ingress_frames:
    .zero K18_DISPATCH_WORKER_FRAME_BYTES*K18_DISPATCH_MAX_WORKERS
.balign 64
.global k18_smp_dispatch_egress_frames
k18_smp_dispatch_egress_frames:
    .zero K18_DISPATCH_WORKER_FRAME_BYTES*K18_DISPATCH_MAX_WORKERS
.balign 64
.global __k18_dispatch_owned_end
__k18_dispatch_owned_end:

.section .note.GNU-stack,"",%progbits
