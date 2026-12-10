// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
// CPU0-only dispatcher egress drain with retained TX backpressure.
#include "net_smp_egress_abi.inc"
#if defined(K18_SMP_PRODUCT_CANDIDATE) || defined(K18_SMP_PRODUCT_ROUTE_CANDIDATE)
#include "net_smp_product_abi.inc"
#endif

.if K18_NET_SMP_EGRESS_PENDING_RESULT + 4 > K18_NET_SMP_EGRESS_PENDING_BYTES
.error "egress pending record does not cover its terminal result"
.endif

.section .text.net_smp_egress,"ax"
.balign 4

.global k18_net_smp_cpu0_drain_tx
.type k18_net_smp_cpu0_drain_tx,%function
k18_net_smp_cpu0_drain_tx:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 // worker
    mov     x20, x1                 // queue generation
    mov     x21, x2                 // now
    cmp     x19, #K18_DISPATCH_MAX_WORKERS
    b.hs    .Legress_argument
    cbz     x20, .Legress_argument

    // Only the authenticated logical CPU0 may submit packets to runtime.
    mrs     x9, TPIDR_EL1
    ldr     x10, =0xffff000000000000
    and     x11, x9, x10
    ldr     x10, =K18_SMP_BINDING_TAG
    cmp     x11, x10
    b.ne    .Legress_not_cpu0
    ubfx    x11, x9, #K18_SMP_BINDING_SLOT_SHIFT, #8
    cbnz    x11, .Legress_not_cpu0
    mrs     x10, MPIDR_EL1
    ldr     x11, =K18_MPIDR_AFFINITY_MASK
    and     x10, x10, x11
    adrp    x9, k18_smp_state
    add     x9, x9, :lo12:k18_smp_state
    ldr     x11, [x9, #K18_SMP_MAGIC_OFFSET]
    ldr     x12, =K18_SMP_MAGIC
    cmp     x11, x12
    b.ne    .Legress_not_cpu0
    ldr     w11, [x9, #K18_SMP_BOOT_SLOT_OFFSET]
    cbnz    w11, .Legress_not_cpu0
    ldr     x9, [x9, #K18_SMP_CPUS_OFFSET + K18_SMP_CPU_MPIDR]
    ldr     x11, =K18_MPIDR_AFFINITY_MASK
    and     x9, x9, x11
    cmp     x9, x10
    b.ne    .Legress_not_cpu0

    adrp    x22, k18_smp_dispatch_state
    add     x22, x22, :lo12:k18_smp_dispatch_state
    ldr     x9, [x22, #K18_DISPATCH_MAGIC_OFF]
    ldr     x10, =K18_DISPATCH_MAGIC
    cmp     x9, x10
    b.ne    .Legress_state_error
    ldr     w9, [x22, #K18_DISPATCH_VERSION_OFF]
    cmp     w9, #K18_DISPATCH_VERSION
    b.ne    .Legress_state_error
    ldr     x9, [x22, #K18_DISPATCH_GENERATION_OFF]
    cmp     x9, x20
    b.ne    .Legress_state_error
    ldr     w9, [x22, #K18_DISPATCH_STATUS_OFF]
    cmp     w9, #1
    b.ne    .Legress_state_error

    // There is one pending owner record per worker. Refuse corrupted or
    // mismatched records instead of taking another slab or guessing a lease.
    adrp    x23, k18_net_smp_egress_pending
    add     x23, x23, :lo12:k18_net_smp_egress_pending
    add     x23, x23, x19, lsl #6
    ldr     w9, [x23, #K18_NET_SMP_EGRESS_PENDING_POISON]
    cbnz    w9, .Legress_state_error
    ldr     w9, [x23, #K18_NET_SMP_EGRESS_PENDING_VALID]
    cmp     w9, #1
    b.eq    .Legress_validate_pending
    cmp     w9, #K18_NET_SMP_EGRESS_RELEASE_PENDING
    b.eq    .Legress_validate_pending
    cbnz    w9, .Legress_state_error

    mov     x0, x22
    mov     x1, x19
    mov     x2, x20
    bl      k18_smp_dispatch_take_tx
    cbz     x0, .Legress_save_pending
    cmp     x0, #K18_DISPATCH_EMPTY
    b.eq    .Legress_empty
    b       .Legress_dispatch_error
.Legress_save_pending:
    str     x20, [x23, #K18_NET_SMP_EGRESS_PENDING_QGEN]
    str     x1, [x23, #K18_NET_SMP_EGRESS_PENDING_SLAB]
    str     w2, [x23, #K18_NET_SMP_EGRESS_PENDING_LENGTH]
    str     w3, [x23, #K18_NET_SMP_EGRESS_PENDING_SLOT]
    str     x4, [x23, #K18_NET_SMP_EGRESS_PENDING_CLIENT_GEN]
    str     w5, [x23, #K18_NET_SMP_EGRESS_PENDING_CLIENT_SLOT]
    str     w19, [x23, #K18_NET_SMP_EGRESS_PENDING_WORKER]
    mov     w9, #1
    stlr    w9, [x23, #K18_NET_SMP_EGRESS_PENDING_VALID]
.Legress_validate_pending:
    ldr     x9, [x23, #K18_NET_SMP_EGRESS_PENDING_QGEN]
    cmp     x9, x20
    b.ne    .Legress_state_error
    ldr     w9, [x23, #K18_NET_SMP_EGRESS_PENDING_WORKER]
    cmp     w9, w19
    b.ne    .Legress_state_error
    ldr     w9, [x23, #K18_NET_SMP_EGRESS_PENDING_SLOT]
    cmp     w9, #K18_DISPATCH_WORKER_SLOTS
    b.hs    .Legress_state_error
    adrp    x10, k18_smp_dispatch_egress_frames
    add     x10, x10, :lo12:k18_smp_dispatch_egress_frames
    mov     x11, #K18_DISPATCH_WORKER_FRAME_BYTES
    madd    x10, x19, x11, x10
    mov     x11, #K18_DISPATCH_FRAME_STRIDE
    madd    x10, x9, x11, x10
    ldr     x1, [x23, #K18_NET_SMP_EGRESS_PENDING_SLAB]
    cbz     x1, .Legress_state_error
    cmp     x1, x10
    b.ne    .Legress_state_error
    ldr     w2, [x23, #K18_NET_SMP_EGRESS_PENDING_LENGTH]
    cmp     w2, #K18_DISPATCH_FRAME_MIN
    b.lo    .Legress_state_error
    cmp     w2, #K18_DISPATCH_MAX_FRAME_BYTES
    b.hi    .Legress_state_error
    mov     x0, x22
    mov     x1, x19
    mov     x2, x20
    ldr     w3, [x23, #K18_NET_SMP_EGRESS_PENDING_SLOT]
    ldr     x4, [x23, #K18_NET_SMP_EGRESS_PENDING_CLIENT_GEN]
    ldr     w5, [x23, #K18_NET_SMP_EGRESS_PENDING_CLIENT_SLOT]
    ldr     w6, [x23, #K18_NET_SMP_EGRESS_PENDING_LENGTH]
    ldr     x7, [x23, #K18_NET_SMP_EGRESS_PENDING_SLAB]
    bl      k18_smp_dispatch_validate_tx_lease
    cbnz    x0, .Legress_state_error
    ldr     w9, [x23, #K18_NET_SMP_EGRESS_PENDING_VALID]
    cmp     w9, #K18_NET_SMP_EGRESS_RELEASE_PENDING
    b.eq    .Legress_resume_release
    ldr     w0, [x23, #K18_NET_SMP_EGRESS_PENDING_CLIENT_SLOT]
    ldr     x1, [x23, #K18_NET_SMP_EGRESS_PENDING_CLIENT_GEN]
    mov     x2, x20
    bl      k18_net_client_completion_valid
    cbz     x0, .Legress_client_ok
    cmp     x0, #K18_NET_CLIENT_STALE
    b.eq    .Legress_drop_stale
    b       .Legress_drop_client_error
.Legress_client_ok:
    ldr     x1, [x23, #K18_NET_SMP_EGRESS_PENDING_SLAB]
    ldr     w2, [x23, #K18_NET_SMP_EGRESS_PENDING_LENGTH]
    adrp    x0, k18_net_runtime_state
    add     x0, x0, :lo12:k18_net_runtime_state
    mov     x3, x21
    bl      k18_net_runtime_tx_submit
    cmp     x0, #K18_NETRT_ERR_BUSY
    b.eq    .Legress_busy
    cmp     x0, #K18_NETRT_OK
    mov     w9, #K18_NET_SMP_EGRESS_RUNTIME
    csel    w24, wzr, w9, eq
    b       .Legress_save_result
.Legress_drop_stale:
    mov     x24, #K18_NET_SMP_EGRESS_STALE
    b       .Legress_save_result
.Legress_drop_client_error:
    mov     x24, #K18_NET_SMP_EGRESS_STATE
.Legress_save_result:
    // Once copied or dropped, the retained slab is only eligible for release.
    str     w24, [x23, #K18_NET_SMP_EGRESS_PENDING_RESULT]
    mov     w9, #K18_NET_SMP_EGRESS_RELEASE_PENDING
    str     w9, [x23, #K18_NET_SMP_EGRESS_PENDING_VALID]
    b       .Legress_release
.Legress_resume_release:
    ldr     w24, [x23, #K18_NET_SMP_EGRESS_PENDING_RESULT]
    cbz     w24, .Legress_release
    cmp     w24, #K18_NET_SMP_EGRESS_STATE
    b.eq    .Legress_release
    cmp     w24, #K18_NET_SMP_EGRESS_RUNTIME
    b.eq    .Legress_release
    cmp     w24, #K18_NET_SMP_EGRESS_STALE
    b.ne    .Legress_poison
.Legress_release:
    mov     x0, x22
    mov     x1, x19
    mov     x2, x20
    ldr     w3, [x23, #K18_NET_SMP_EGRESS_PENDING_SLOT]
    ldr     x4, [x23, #K18_NET_SMP_EGRESS_PENDING_CLIENT_GEN]
    mov     x5, #K18_DISPATCH_RELEASE_SENT
    cbz     x24, 1f
    mov     x5, #K18_DISPATCH_RELEASE_DROPPED
1:  ldr     w7, [x23, #K18_NET_SMP_EGRESS_PENDING_CLIENT_SLOT]
    bl      k18_smp_dispatch_release_tx
    cmp     x0, #K18_DISPATCH_BUSY
    b.eq    .Legress_busy
    cbnz    x0, .Legress_poison
    str     wzr, [x23, #K18_NET_SMP_EGRESS_PENDING_RESULT]
    stlr    wzr, [x23, #K18_NET_SMP_EGRESS_PENDING_VALID]
    mov     x0, x24
    b       .Legress_return
.Legress_busy:
    mov     x0, #K18_NET_SMP_EGRESS_BUSY
    b       .Legress_return
.Legress_empty:
    mov     x0, #K18_NET_SMP_EGRESS_EMPTY
    b       .Legress_return
.Legress_dispatch_error:
    mov     x0, #K18_NET_SMP_EGRESS_DISPATCH
    b       .Legress_return
.Legress_poison:
    // TX outcome is already terminal; never submit it again after a failed
    // release. Keep the lease quarantined and make this worker fail closed.
    mov     w9, #1
    str     w9, [x23, #K18_NET_SMP_EGRESS_PENDING_POISON]
    mov     x0, #K18_NET_SMP_EGRESS_STATE
    b       .Legress_return
.Legress_argument:
    mov     x0, #K18_NET_SMP_EGRESS_ARGUMENT
    b       .Legress_return
.Legress_not_cpu0:
    mov     x0, #K18_NET_SMP_EGRESS_NOT_CPU0
    b       .Legress_return
.Legress_state_error:
    mov     x0, #K18_NET_SMP_EGRESS_STATE
    b       .Legress_return
.Legress_return:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.size k18_net_smp_cpu0_drain_tx, .-k18_net_smp_cpu0_drain_tx

#if defined(K18_SMP_PRODUCT_CANDIDATE) || defined(K18_SMP_PRODUCT_ROUTE_CANDIDATE)
// Recovery-only egress disposition. After admission closes, CPU0 remains the
// sole consumer while workers finish old turns. One call handles at most one slab.
.global k18_net_smp_cpu0_discard_tx
.type k18_net_smp_cpu0_discard_tx,%function
k18_net_smp_cpu0_discard_tx:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 // worker
    mov     x20, x1                 // queue generation
    cmp     x19, #K18_DISPATCH_MAX_WORKERS
    b.hs    .Ldiscard_argument
    cbz     x20, .Ldiscard_argument
    k18_require_cpu0 .Ldiscard_not_cpu0

    adrp    x22, k18_smp_dispatch_state
    add     x22, x22, :lo12:k18_smp_dispatch_state
    ldar    x9, [x22]
    ldr     x10, =K18_DISPATCH_MAGIC
    cmp     x9, x10
    b.ne    .Ldiscard_state
    ldr     w9, [x22, #K18_DISPATCH_VERSION_OFF]
    cmp     w9, #K18_DISPATCH_VERSION
    b.ne    .Ldiscard_state
    ldr     w9, [x22, #K18_DISPATCH_WORKER_COUNT_OFF]
    cmp     w9, #K18_DISPATCH_MAX_WORKERS
    b.ne    .Ldiscard_state
    ldr     w9, [x22, #K18_DISPATCH_STATUS_OFF]
    cmp     w9, #1
    b.ne    .Ldiscard_state
    ldr     x9, [x22, #K18_DISPATCH_GENERATION_OFF]
    cmp     x9, x20
    b.ne    .Ldiscard_stale
    add     x9, x22, #K18_DISPATCH_INGRESS_CLOSED_OFF
    ldar    w9, [x9]
    cmp     w9, #1
    b.ne    .Ldiscard_state
    adrp    x9, k18_net_smp_product_state
    add     x9, x9, :lo12:k18_net_smp_product_state
    ldr     x10, [x9, #K18_NET_SMP_PRODUCT_MAGIC_OFF]
    ldr     x11, =K18_NET_SMP_PRODUCT_MAGIC
    cmp     x10, x11
    b.ne    .Ldiscard_state
    ldr     w10, [x9, #K18_NET_SMP_PRODUCT_VERSION_OFF]
    cmp     w10, #K18_NET_SMP_PRODUCT_VERSION
    b.ne    .Ldiscard_state
    ldr     x10, [x9, #K18_NET_SMP_PRODUCT_QGEN_OFF]
    cmp     x10, x20
    b.ne    .Ldiscard_stale
    add     x9, x9, #K18_NET_SMP_PRODUCT_CLOSED_OFF
    ldar    w9, [x9]
    cmp     w9, #1
    b.ne    .Ldiscard_state

    adrp    x21, k18_net_smp_egress_pending
    add     x21, x21, :lo12:k18_net_smp_egress_pending
    add     x21, x21, x19, lsl #6
    ldr     w9, [x21, #K18_NET_SMP_EGRESS_PENDING_POISON]
    cbnz    w9, .Ldiscard_state
    ldar    w9, [x21]
    cmp     w9, #1
    b.eq    .Ldiscard_validate
    cmp     w9, #K18_NET_SMP_EGRESS_RELEASE_PENDING
    b.eq    .Ldiscard_validate
    cbnz    w9, .Ldiscard_state

    // If no CPU-owned slab is pending, dequeue no more than one descriptor.
    // Publish a reservation first so a fault after dequeue cannot make an
    // owned slab invisible to the quiescence validator.
    mov     w9, #K18_NET_SMP_EGRESS_RESERVED
    stlr    w9, [x21, #K18_NET_SMP_EGRESS_PENDING_VALID]
    mov     x0, x22
    mov     x1, x19
    mov     x2, x20
    bl      k18_smp_dispatch_take_tx
    cbz     x0, .Ldiscard_save
    cmp     x0, #K18_DISPATCH_EMPTY
    b.eq    .Ldiscard_no_entry
    b       .Ldiscard_dequeue_error
.Ldiscard_save:
    str     x20, [x21, #K18_NET_SMP_EGRESS_PENDING_QGEN]
    str     x1, [x21, #K18_NET_SMP_EGRESS_PENDING_SLAB]
    str     w2, [x21, #K18_NET_SMP_EGRESS_PENDING_LENGTH]
    str     w3, [x21, #K18_NET_SMP_EGRESS_PENDING_SLOT]
    str     x4, [x21, #K18_NET_SMP_EGRESS_PENDING_CLIENT_GEN]
    str     w5, [x21, #K18_NET_SMP_EGRESS_PENDING_CLIENT_SLOT]
    str     w19, [x21, #K18_NET_SMP_EGRESS_PENDING_WORKER]
    str     wzr, [x21, #K18_NET_SMP_EGRESS_PENDING_RESULT]
    mov     w9, #1
    stlr    w9, [x21, #K18_NET_SMP_EGRESS_PENDING_VALID]

.Ldiscard_validate:
    // Recompute and validate the exact saved DMA-independent slab lease.
    ldr     x9, [x21, #K18_NET_SMP_EGRESS_PENDING_QGEN]
    cmp     x9, x20
    b.ne    .Ldiscard_poison
    ldr     w9, [x21, #K18_NET_SMP_EGRESS_PENDING_WORKER]
    cmp     w9, w19
    b.ne    .Ldiscard_poison
    ldr     w9, [x21, #K18_NET_SMP_EGRESS_PENDING_SLOT]
    cmp     w9, #K18_DISPATCH_WORKER_SLOTS
    b.hs    .Ldiscard_poison
    ldr     w10, [x21, #K18_NET_SMP_EGRESS_PENDING_CLIENT_SLOT]
    cmp     w10, #K18_DISPATCH_MAX_CLIENTS
    b.hs    .Ldiscard_poison
    ldr     x10, [x21, #K18_NET_SMP_EGRESS_PENDING_CLIENT_GEN]
    cbz     x10, .Ldiscard_poison
    adrp    x11, k18_smp_dispatch_egress_frames
    add     x11, x11, :lo12:k18_smp_dispatch_egress_frames
    mov     x12, #K18_DISPATCH_WORKER_FRAME_BYTES
    madd    x11, x19, x12, x11
    mov     x12, #K18_DISPATCH_FRAME_STRIDE
    madd    x11, x9, x12, x11
    ldr     x12, [x21, #K18_NET_SMP_EGRESS_PENDING_SLAB]
    cmp     x12, x11
    b.ne    .Ldiscard_poison
    ldr     w11, [x21, #K18_NET_SMP_EGRESS_PENDING_LENGTH]
    cmp     w11, #K18_DISPATCH_FRAME_MIN
    b.lo    .Ldiscard_poison
    cmp     w11, #K18_DISPATCH_MAX_FRAME_BYTES
    b.hi    .Ldiscard_poison
    mov     x0, x22
    mov     x1, x19
    mov     x2, x20
    ldr     w3, [x21, #K18_NET_SMP_EGRESS_PENDING_SLOT]
    ldr     x4, [x21, #K18_NET_SMP_EGRESS_PENDING_CLIENT_GEN]
    ldr     w5, [x21, #K18_NET_SMP_EGRESS_PENDING_CLIENT_SLOT]
    ldr     w6, [x21, #K18_NET_SMP_EGRESS_PENDING_LENGTH]
    ldr     x7, [x21, #K18_NET_SMP_EGRESS_PENDING_SLAB]
    bl      k18_smp_dispatch_validate_tx_lease
    cbnz    x0, .Ldiscard_poison

    // A pending nonrelease frame was never copied to runtime. Publish a
    // release-only record before dropping it; retries cannot send it later.
    ldar    w9, [x21]
    cmp     w9, #K18_NET_SMP_EGRESS_RELEASE_PENDING
    b.eq    .Ldiscard_release_saved
    ldr     w9, [x21, #K18_NET_SMP_EGRESS_PENDING_RESULT]
    cmp     w9, #0
    b.ne    .Ldiscard_poison
    mov     w9, #K18_NET_SMP_EGRESS_RECOVERY_DROP
    str     w9, [x21, #K18_NET_SMP_EGRESS_PENDING_RESULT]
    mov     w9, #K18_NET_SMP_EGRESS_RELEASE_PENDING
    stlr    w9, [x21, #K18_NET_SMP_EGRESS_PENDING_VALID]

.Ldiscard_release_saved:
    ldr     w9, [x21, #K18_NET_SMP_EGRESS_PENDING_RESULT]
    cmp     w9, #K18_NET_SMP_EGRESS_RECOVERY_DROP
    b.eq    .Ldiscard_release_dropped
    cmp     w9, #K18_NET_SMP_EGRESS_STATE
    b.eq    .Ldiscard_release_dropped
    cmp     w9, #K18_NET_SMP_EGRESS_RUNTIME
    b.eq    .Ldiscard_release_dropped
    cmp     w9, #K18_NET_SMP_EGRESS_STALE
    b.eq    .Ldiscard_release_dropped
    cbnz    w9, .Ldiscard_state
    mov     x5, #K18_DISPATCH_RELEASE_SENT
    b       .Ldiscard_release
.Ldiscard_release_dropped:
    mov     x5, #K18_DISPATCH_RELEASE_DROPPED
.Ldiscard_release:
    mov     x0, x22
    mov     x1, x19
    mov     x2, x20
    ldr     w3, [x21, #K18_NET_SMP_EGRESS_PENDING_SLOT]
    ldr     x4, [x21, #K18_NET_SMP_EGRESS_PENDING_CLIENT_GEN]
    ldr     w7, [x21, #K18_NET_SMP_EGRESS_PENDING_CLIENT_SLOT]
    bl      k18_smp_dispatch_release_tx
    cmp     x0, #K18_DISPATCH_BUSY
    b.eq    .Ldiscard_busy
    cbnz    x0, .Ldiscard_poison
    str     wzr, [x21, #K18_NET_SMP_EGRESS_PENDING_RESULT]
    stlr    wzr, [x21, #K18_NET_SMP_EGRESS_PENDING_VALID]
    mov     x0, #K18_NET_SMP_EGRESS_OK
    b       .Ldiscard_return
.Ldiscard_no_entry:
    stlr    wzr, [x21, #K18_NET_SMP_EGRESS_PENDING_VALID]
    mov     x0, #K18_NET_SMP_EGRESS_EMPTY
    b       .Ldiscard_return
.Ldiscard_dequeue_error:
    mov     w9, #1
    str     w9, [x21, #K18_NET_SMP_EGRESS_PENDING_POISON]
    mov     x0, #K18_NET_SMP_EGRESS_DISPATCH
    b       .Ldiscard_return
.Ldiscard_busy:
    mov     x0, #K18_NET_SMP_EGRESS_BUSY
    b       .Ldiscard_return
.Ldiscard_poison:
    mov     w9, #1
    str     w9, [x21, #K18_NET_SMP_EGRESS_PENDING_POISON]
    mov     x0, #K18_NET_SMP_EGRESS_STATE
    b       .Ldiscard_return
.Ldiscard_state:
    mov     x0, #K18_NET_SMP_EGRESS_STATE
    b       .Ldiscard_return
.Ldiscard_stale:
    mov     x0, #K18_NET_SMP_EGRESS_STALE
    b       .Ldiscard_return
.Ldiscard_argument:
    mov     x0, #K18_NET_SMP_EGRESS_ARGUMENT
    b       .Ldiscard_return
.Ldiscard_not_cpu0:
    mov     x0, #K18_NET_SMP_EGRESS_NOT_CPU0
.Ldiscard_return:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.size k18_net_smp_cpu0_discard_tx, .-k18_net_smp_cpu0_discard_tx
#endif

.section .bss.net_smp_egress,"aw",%nobits
.balign 64
.global k18_net_smp_egress_pending
k18_net_smp_egress_pending:
    .zero (K18_DISPATCH_MAX_WORKERS * K18_NET_SMP_EGRESS_PENDING_BYTES)
