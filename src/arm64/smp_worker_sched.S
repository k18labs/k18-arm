// SPDX-License-Identifier: Apache-2.0
#include "smp_worker_sched_abi.inc"
#if defined(K18_SMP_PRODUCT_CANDIDATE) || defined(K18_SMP_PRODUCT_ROUTE_CANDIDATE)
#include "net_smp_product_abi.inc"
#define K18_SMP_WORKER_PAUSE_GATED_PRODUCT 1
#endif

// QEMU TCG can treat WFE as a yield. The isolated model can substitute a
// sticky event register while the normal build uses the architectural hints.
#ifndef K18_SMP_SCHED_WAIT
#define K18_SMP_SCHED_WAIT(site) wfe
#endif
#ifndef K18_SMP_SCHED_NOTIFY
#define K18_SMP_SCHED_NOTIFY sev
#endif

.section .text.smp_worker_sched,"ax"
.balign 4

// Fixed scheduler storage indexed by validated logical CPU slot. BSS is zero
// before CPU0 can publish any per-core assignment.
.section .bss.smp_worker_sched,"aw",%nobits
.balign K18_SMP_WORKER_SCHED_ALIGN
.global k18_smp_worker_sched_states
k18_smp_worker_sched_states:
    .zero (K18_SMP_WORKER_SCHED_COUNT*K18_SMP_WORKER_SCHED_BYTES)

.section .text.smp_worker_sched,"ax"
.balign 4

#ifdef K18_SMP_WORKER_ASSIGNMENT
// CPU0 assigns one dispatcher worker to one already-online, TLS-capable CPU.
// x0=CPU slot,x1=dispatcher worker,x2=qgen,x3=client contexts,x4=dispatcher.
.global k18_smp_worker_assign
.type k18_smp_worker_assign,%function
k18_smp_worker_assign:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                  // target CPU slot
    mov     x20, x1                  // dispatcher worker
    mov     x21, x2                  // queue generation
    mov     x22, x3                  // per-client contexts
    mov     x23, x4                  // dispatcher state
    cbz     x21, .Lassign_argument
    cbz     x22, .Lassign_argument
    cbz     x23, .Lassign_argument
    cmp     x19, #1
    b.lo    .Lassign_argument
    cmp     x20, #K18_DISPATCH_MAX_WORKERS
    b.hs    .Lassign_argument
    bl      .Lsched_validate_cpu0
    cbnz    x0, .Lassign_return
    adrp    x24, k18_smp_state
    add     x24, x24, :lo12:k18_smp_state
    ldr     w9, [x24, #K18_SMP_CPU_COUNT_OFFSET]
    cmp     x19, x9
    b.hs    .Lassign_argument
    // Bind only to the one live dispatcher generation supplied by the
    // caller. A stale or partially initialized queue set is rejected.
    ldr     x9, [x23, #K18_DISPATCH_MAGIC_OFF]
    ldr     x10, =K18_DISPATCH_MAGIC
    cmp     x9, x10
    b.ne    .Lassign_state
    ldr     w9, [x23, #K18_DISPATCH_VERSION_OFF]
    cmp     w9, #K18_DISPATCH_VERSION
    b.ne    .Lassign_state
    ldr     w9, [x23, #K18_DISPATCH_STATUS_OFF]
    cmp     w9, #1
    b.ne    .Lassign_state
    ldr     x9, [x23, #K18_DISPATCH_GENERATION_OFF]
    cmp     x9, x21
    b.ne    .Lassign_state
    add     x10, x24, #K18_SMP_CPUS_OFFSET
    add     x10, x10, x19, lsl #7
    add     x11, x10, #K18_SMP_CPU_STATE
    ldar    w9, [x11]
    cmp     w9, #K18_SMP_CPU_ONLINE
    b.ne    .Lassign_state
    ldr     w9, [x10, #K18_SMP_CPU_CAPABILITIES]
    and     w9, w9, #(K18_SMP_CAP_RNDR | K18_SMP_CAP_DRBG_READY | K18_SMP_CAP_TLS)
    cmp     w9, #(K18_SMP_CAP_RNDR | K18_SMP_CAP_DRBG_READY | K18_SMP_CAP_TLS)
    b.ne    .Lassign_capability
    add     x11, x10, #K18_SMP_CPU_WORKER_ASSIGN
    ldar    w9, [x11]
    cbnz    w9, .Lassign_busy
    // A dispatcher worker has one SPSC consumer. Refuse duplicate assignment
    // before initializing any scheduler record.
    mov     w11, #1
.Lassign_scan:
    ldr     w12, [x24, #K18_SMP_CPU_COUNT_OFFSET]
    cmp     w11, w12
    b.hs    .Lassign_scheduler
    add     x12, x24, #K18_SMP_CPUS_OFFSET
    add     x12, x12, x11, lsl #7
    add     x14, x12, #K18_SMP_CPU_WORKER_ASSIGN
    ldar    w13, [x14]
    cbz     w13, .Lassign_scan_next
    lsr     w14, w13, #2
    ldr     w15, =((K18_SMP_WORKER_ASSIGN_TAG_VALUE) >> 2)
    cmp     w14, w15
    b.ne    .Lassign_state
    and     w14, w13, #3
    cbz     w14, .Lassign_state
    sub     w14, w14, #1
    cmp     w14, w20
    b.eq    .Lassign_busy
.Lassign_scan_next:
    add     w11, w11, #1
    b       .Lassign_scan
.Lassign_scheduler:
    adrp    x0, k18_smp_worker_sched_states
    add     x0, x0, :lo12:k18_smp_worker_sched_states
    mov     x9, #K18_SMP_WORKER_SCHED_BYTES
    madd    x0, x19, x9, x0
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      k18_smp_worker_sched_init
    cmp     x0, #K18_SMP_WORKER_DONE
    b.ne    .Lassign_state
    // Publish a small tagged capability only after the immutable scheduler
    // binding is fully initialized. CPU0 enables it separately after product
    // networking/client initialization.
    adrp    x10, k18_smp_state
    add     x10, x10, :lo12:k18_smp_state
    add     x10, x10, #K18_SMP_CPUS_OFFSET
    add     x10, x10, x19, lsl #7
    add     x10, x10, #K18_SMP_CPU_WORKER_ASSIGN
    add     w9, w20, #1
    ldr     w11, =K18_SMP_WORKER_ASSIGN_TAG_VALUE
    orr     w9, w9, w11
    stlr    w9, [x10]
    dsb     ishst
    sev
    mov     x0, #K18_SMP_WORKER_ASSIGN_OK
    b       .Lassign_return
.Lassign_argument:
    mov     x0, #K18_SMP_WORKER_ASSIGN_ARGUMENT
    b       .Lassign_return
.Lassign_capability:
    mov     x0, #K18_SMP_WORKER_ASSIGN_CAPABILITY
    b       .Lassign_return
.Lassign_busy:
    mov     x0, #K18_SMP_WORKER_ASSIGN_BUSY
    b       .Lassign_return
.Lassign_state:
    mov     x0, #K18_SMP_WORKER_ASSIGN_STATE
.Lassign_return:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.size k18_smp_worker_assign, .-k18_smp_worker_assign

// CPU0 opens a previously published assignment. x0=CPU slot.
.global k18_smp_worker_enable_assigned
.type k18_smp_worker_enable_assigned,%function
k18_smp_worker_enable_assigned:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    bl      .Lsched_validate_cpu0
    cbnz    x0, .Lenable_return
    cmp     x19, #1
    b.lo    .Lenable_argument
    adrp    x20, k18_smp_state
    add     x20, x20, :lo12:k18_smp_state
    ldr     w9, [x20, #K18_SMP_CPU_COUNT_OFFSET]
    cmp     x19, x9
    b.hs    .Lenable_argument
    add     x20, x20, #K18_SMP_CPUS_OFFSET
    add     x20, x20, x19, lsl #7
    add     x21, x20, #K18_SMP_CPU_WORKER_ASSIGN
    ldar    w9, [x21]
    and     w10, w9, #K18_SMP_WORKER_ASSIGN_TAG_MASK
    ldr     w11, =K18_SMP_WORKER_ASSIGN_TAG_VALUE
    cmp     w10, w11
    b.ne    .Lenable_state
    and     w9, w9, #3
    cbz     w9, .Lenable_state
    sub     w9, w9, #1
    cmp     w9, #K18_DISPATCH_MAX_WORKERS
    b.hs    .Lenable_state
    adrp    x20, k18_smp_worker_sched_states
    add     x20, x20, :lo12:k18_smp_worker_sched_states
    mov     x10, #K18_SMP_WORKER_SCHED_BYTES
    madd    x20, x19, x10, x20
    ldr     x10, [x20, #K18_SMP_WORKER_SCHED_DISPATCH]
    cbz     x10, .Lenable_state
    add     x10, x20, #K18_SMP_WORKER_SCHED_RUNTIME
    ldr     x11, [x10, #K18_SMP_WORKER_ST_MAGIC]
    ldr     x12, =K18_SMP_WORKER_MAGIC
    cmp     x11, x12
    b.ne    .Lenable_state
    ldr     w11, [x10, #K18_SMP_WORKER_ST_VERSION]
    cmp     w11, #K18_SMP_WORKER_VERSION
    b.ne    .Lenable_state
    ldr     w11, [x10, #K18_SMP_WORKER_ST_WORKER]
    cmp     w11, w9
    b.ne    .Lenable_state
    ldr     x11, [x10, #K18_SMP_WORKER_ST_QUEUE_GEN]
    cbz     x11, .Lenable_state
    ldr     x11, [x10, #K18_SMP_WORKER_ST_CONTEXTS]
    cbz     x11, .Lenable_state
    mov     x0, x20
    bl      k18_smp_worker_sched_enable
    cmp     x0, #K18_SMP_WORKER_DONE
    b.ne    .Lenable_state
    mov     x0, #K18_SMP_WORKER_ASSIGN_OK
    b       .Lenable_return
.Lenable_state:
    mov     x0, #K18_SMP_WORKER_ASSIGN_STATE
    b       .Lenable_return
.Lenable_argument:
    mov     x0, #K18_SMP_WORKER_ASSIGN_ARGUMENT
.Lenable_return:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.size k18_smp_worker_enable_assigned, .-k18_smp_worker_enable_assigned

// Check that only the boot PE controls assignment publication.
.type .Lsched_validate_cpu0,%function
.Lsched_validate_cpu0:
    mrs     x9, TPIDR_EL1
    ldr     x10, =0xffff000000000000
    and     x11, x9, x10
    ldr     x10, =K18_SMP_BINDING_TAG
    cmp     x11, x10
    b.ne    .Lsched_not_cpu0
    ubfx    x11, x9, #K18_SMP_BINDING_SLOT_SHIFT, #8
    cbnz    x11, .Lsched_not_cpu0
    mrs     x10, MPIDR_EL1
    ldr     x11, =K18_MPIDR_AFFINITY_MASK
    and     x10, x10, x11
    adrp    x9, k18_smp_state
    add     x9, x9, :lo12:k18_smp_state
    ldr     x11, [x9, #K18_SMP_MAGIC_OFFSET]
    ldr     x12, =K18_SMP_MAGIC
    cmp     x11, x12
    b.ne    .Lsched_not_cpu0
    ldr     w11, [x9, #K18_SMP_VERSION_OFFSET]
    cmp     w11, #K18_SMP_VERSION
    b.ne    .Lsched_not_cpu0
    ldr     w11, [x9, #K18_SMP_BOOT_SLOT_OFFSET]
    cbnz    w11, .Lsched_not_cpu0
    ldr     x9, [x9, #K18_SMP_CPUS_OFFSET + K18_SMP_CPU_MPIDR]
    ldr     x11, =K18_MPIDR_AFFINITY_MASK
    and     x9, x9, x11
    cmp     x9, x10
    b.ne    .Lsched_not_cpu0
    mov     x0, #K18_SMP_WORKER_ASSIGN_OK
    ret
.Lsched_not_cpu0:
    mov     x0, #K18_SMP_WORKER_ASSIGN_CPU
    ret

// Resolve an exact assigned scheduler, worker runtime, dispatcher and qgen.
// x0=CPU slot,x1=runtime token,x2=dispatcher epoch (zero uses the token)
// -> x0=status,x2=scheduler,x3=runtime,x4=dispatcher.
.type .Lsched_pause_resolve,%function
.Lsched_pause_resolve:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    str     x25, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    cmp     x2, #0
    csel    x25, x2, x20, ne
    cbz     x20, .Lpause_argument
    bl      .Lsched_validate_cpu0
    cbnz    x0, .Lpause_cpu
    cmp     x19, #1
    b.lo    .Lpause_argument
    adrp    x21, k18_smp_state
    add     x21, x21, :lo12:k18_smp_state
    ldr     x9, [x21, #K18_SMP_MAGIC_OFFSET]
    ldr     x10, =K18_SMP_MAGIC
    cmp     x9, x10
    b.ne    .Lpause_state
    ldr     w9, [x21, #K18_SMP_VERSION_OFFSET]
    cmp     w9, #K18_SMP_VERSION
    b.ne    .Lpause_state
    ldr     w9, [x21, #K18_SMP_CPU_COUNT_OFFSET]
    cmp     w9, #K18_SMP_MAX_CPUS
    b.hi    .Lpause_state
    cmp     x19, x9
    b.hs    .Lpause_argument
    add     x22, x21, #K18_SMP_CPUS_OFFSET
    add     x22, x22, x19, lsl #7
    add     x9, x22, #K18_SMP_CPU_STATE
    ldar    w10, [x9]
    cmp     w10, #K18_SMP_CPU_ONLINE
    b.ne    .Lpause_state
    add     x9, x22, #K18_SMP_CPU_WORKER_ASSIGN
    ldar    w10, [x9]
    and     w11, w10, #K18_SMP_WORKER_ASSIGN_TAG_MASK
    ldr     w12, =K18_SMP_WORKER_ASSIGN_TAG_VALUE
    cmp     w11, w12
    b.ne    .Lpause_state
    and     w10, w10, #3
    cbz     w10, .Lpause_state
    sub     w10, w10, #1
    cmp     w10, #K18_DISPATCH_MAX_WORKERS
    b.hs    .Lpause_state
    adrp    x23, k18_smp_worker_sched_states
    add     x23, x23, :lo12:k18_smp_worker_sched_states
    mov     x9, #K18_SMP_WORKER_SCHED_BYTES
    madd    x23, x19, x9, x23
    add     x9, x23, #K18_SMP_WORKER_SCHED_ENABLED
    ldar    w9, [x9]
    cmp     w9, #1
    b.ne    .Lpause_state
    ldr     x24, [x23, #K18_SMP_WORKER_SCHED_DISPATCH]
    adrp    x9, k18_smp_dispatch_state
    add     x9, x9, :lo12:k18_smp_dispatch_state
    cmp     x24, x9
    b.ne    .Lpause_state
    add     x3, x23, #K18_SMP_WORKER_SCHED_RUNTIME
    ldr     x9, [x3, #K18_SMP_WORKER_ST_MAGIC]
    ldr     x11, =K18_SMP_WORKER_MAGIC
    cmp     x9, x11
    b.ne    .Lpause_state
    ldr     w9, [x3, #K18_SMP_WORKER_ST_VERSION]
    cmp     w9, #K18_SMP_WORKER_VERSION
    b.ne    .Lpause_state
    ldr     w9, [x3, #K18_SMP_WORKER_ST_WORKER]
    cmp     w9, w10
    b.ne    .Lpause_state
    ldr     x9, [x3, #K18_SMP_WORKER_ST_QUEUE_GEN]
    cmp     x9, x20
    b.ne    .Lpause_stale
    ldr     x9, [x3, #K18_SMP_WORKER_ST_CONTEXTS]
    cbz     x9, .Lpause_state
    ldr     x9, [x24, #K18_DISPATCH_MAGIC_OFF]
    ldr     x11, =K18_DISPATCH_MAGIC
    cmp     x9, x11
    b.ne    .Lpause_state
    ldr     w9, [x24, #K18_DISPATCH_VERSION_OFF]
    cmp     w9, #K18_DISPATCH_VERSION
    b.ne    .Lpause_state
    ldr     w9, [x24, #K18_DISPATCH_STATUS_OFF]
    cmp     w9, #1
    b.ne    .Lpause_state
    add     x9, x24, #K18_DISPATCH_GENERATION_OFF
    ldar    x9, [x9]
    cmp     x9, x25
    b.ne    .Lpause_stale
#ifdef K18_SMP_WORKER_PAUSE_GATED_PRODUCT
    // A scheduler ACK is meaningful only after both independent ingress
    // gates are closed for this exact product and dispatcher generation.
    adrp    x9, k18_net_smp_product_state
    add     x9, x9, :lo12:k18_net_smp_product_state
    ldr     x11, [x9, #K18_NET_SMP_PRODUCT_MAGIC_OFF]
    ldr     x12, =K18_NET_SMP_PRODUCT_MAGIC
    cmp     x11, x12
    b.ne    .Lpause_state
    ldr     w11, [x9, #K18_NET_SMP_PRODUCT_VERSION_OFF]
    cmp     w11, #K18_NET_SMP_PRODUCT_VERSION
    b.ne    .Lpause_state
    ldr     x11, [x9, #K18_NET_SMP_PRODUCT_QGEN_OFF]
    cmp     x11, x25
    b.ne    .Lpause_stale
    add     x11, x9, #K18_NET_SMP_PRODUCT_CLOSED_OFF
    ldar    w11, [x11]
    cmp     w11, #1
    b.ne    .Lpause_state
    add     x11, x24, #K18_DISPATCH_INGRESS_CLOSED_OFF
    ldar    w11, [x11]
    cmp     w11, #1
    b.ne    .Lpause_state
#else
    // Recovery pause is unavailable in non-product scheduler builds.
    b       .Lpause_state
#endif
    mov     x2, x23
    mov     x4, x24
    mov     x0, #K18_SMP_WORKER_PAUSE_OK
    b       .Lpause_resolve_return
.Lpause_argument:
    mov     x0, #K18_SMP_WORKER_PAUSE_ARGUMENT
    b       .Lpause_resolve_return
.Lpause_cpu:
    mov     x0, #K18_SMP_WORKER_PAUSE_CPU
    b       .Lpause_resolve_return
.Lpause_stale:
    mov     x0, #K18_SMP_WORKER_PAUSE_STALE
    b       .Lpause_resolve_return
.Lpause_state:
    mov     x0, #K18_SMP_WORKER_PAUSE_STATE
.Lpause_resolve_return:
    ldr     x25, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret

.global k18_smp_worker_sched_pause_request
.type k18_smp_worker_sched_pause_request,%function
k18_smp_worker_sched_pause_request:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x2, xzr
    bl      .Lsched_pause_resolve
    cbnz    x0, .Lpause_request_return
    add     x9, x2, #K18_SMP_WORKER_SCHED_PAUSE_REQUEST
    ldar    x9, [x9]
    cbz     x9, 1f
    cmp     x9, x20
    b.eq    .Lpause_request_ok
    mov     x0, #K18_SMP_WORKER_PAUSE_BUSY
    b       .Lpause_request_return
1:  add     x9, x2, #K18_SMP_WORKER_SCHED_PAUSE_ACK
    stlr    xzr, [x9]
    add     x9, x2, #K18_SMP_WORKER_SCHED_PAUSE_REQUEST
    stlr    x20, [x9]
    dsb     ishst
    K18_SMP_SCHED_NOTIFY
.Lpause_request_ok:
    mov     x0, #K18_SMP_WORKER_PAUSE_OK
.Lpause_request_return:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.size k18_smp_worker_sched_pause_request, .-k18_smp_worker_sched_pause_request

.global k18_smp_worker_sched_pause_poll
.type k18_smp_worker_sched_pause_poll,%function
k18_smp_worker_sched_pause_poll:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x2, xzr
    bl      .Lsched_pause_resolve
    cbnz    x0, .Lpause_poll_return
    mov     x1, x20
    bl      .Lpause_check_ack
.Lpause_poll_return:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.size k18_smp_worker_sched_pause_poll, .-k18_smp_worker_sched_pause_poll

// x1=old token,x2=scheduler,x3=runtime. Keeps both pointers intact.
.Lpause_check_ack:
    add     x9, x2, #K18_SMP_WORKER_SCHED_PAUSE_REQUEST
    ldar    x9, [x9]
    cmp     x9, x1
    b.ne    .Lpause_poll_stale
    add     x9, x2, #K18_SMP_WORKER_SCHED_PAUSE_ACK
    ldar    x9, [x9]
    cbz     x9, .Lpause_poll_busy
    cmp     x9, x1
    b.ne    .Lpause_poll_stale
    ldr     w9, [x2, #K18_SMP_WORKER_SCHED_LAST]
    cmp     w9, #K18_SMP_WORKER_IDLE
    b.ne    .Lpause_poll_state
    ldr     w9, [x3, #K18_SMP_WORKER_ST_PHASE]
    cmp     w9, #K18_SMP_WORKER_PHASE_IDLE
    b.ne    .Lpause_poll_state
    ldr     w9, [x3, #K18_SMP_WORKER_ST_FLAGS]
    cbnz    w9, .Lpause_poll_state
    ldr     w9, [x3, #K18_SMP_WORKER_ST_TX_LEN]
    cbnz    w9, .Lpause_poll_state
    ldr     w9, [x3, #K18_SMP_WORKER_ST_TERMINAL_MAP]
    cbnz    w9, .Lpause_poll_state
    mov     x0, #K18_SMP_WORKER_PAUSE_OK
    ret
.Lpause_poll_stale:
    mov     x0, #K18_SMP_WORKER_PAUSE_STALE
    ret
.Lpause_poll_busy:
    mov     x0, #K18_SMP_WORKER_PAUSE_BUSY
    ret
.Lpause_poll_state:
    mov     x0, #K18_SMP_WORKER_PAUSE_STATE
    ret

.global k18_smp_worker_sched_pause_cancel
.type k18_smp_worker_sched_pause_cancel,%function
k18_smp_worker_sched_pause_cancel:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x2, xzr
    bl      .Lsched_pause_resolve
    cbnz    x0, .Lpause_cancel_return
    add     x9, x2, #K18_SMP_WORKER_SCHED_PAUSE_REQUEST
    ldar    x9, [x9]
    cmp     x9, x20
    b.ne    .Lpause_cancel_stale
    add     x9, x2, #K18_SMP_WORKER_SCHED_PAUSE_REQUEST
    stlr    xzr, [x9]
    add     x9, x2, #K18_SMP_WORKER_SCHED_PAUSE_ACK
    stlr    xzr, [x9]
    dsb     ishst
    K18_SMP_SCHED_NOTIFY
    mov     x0, #K18_SMP_WORKER_PAUSE_OK
    b       .Lpause_cancel_return
.Lpause_cancel_stale:
    mov     x0, #K18_SMP_WORKER_PAUSE_STALE
.Lpause_cancel_return:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.size k18_smp_worker_sched_pause_cancel, .-k18_smp_worker_sched_pause_cancel

.global k18_smp_worker_sched_resume_check
.type k18_smp_worker_sched_resume_check,%function
k18_smp_worker_sched_resume_check:
    mov     x3, xzr
    b       .Lresume_worker
.size k18_smp_worker_sched_resume_check, .-k18_smp_worker_sched_resume_check

.global k18_smp_worker_sched_resume
.type k18_smp_worker_sched_resume,%function
k18_smp_worker_sched_resume:
    mov     x3, #1
.Lresume_worker:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x1                 // exact parked token
    mov     x20, x2                 // successor dispatcher generation
    mov     x21, x3                 // zero for a read-only check
    cbz     x19, .Lworker_resume_stale
    adds    x9, x19, #1
    b.cs    .Lworker_resume_stale
    cmp     x9, x20
    b.ne    .Lworker_resume_stale
    bl      .Lsched_pause_resolve
    cbnz    x0, .Lworker_resume_return
    mov     x1, x19
    bl      .Lpause_check_ack
    cbnz    x0, .Lworker_resume_return
    cbz     x21, .Lworker_resume_return

    // Until PAUSE_REQUEST is cleared, the secondary only reads that word.
    // Reinitialize CPU-owned scratch with the same worker/context bindings.
    mov     x22, x2
    mov     x0, x3
    ldr     w1, [x3, #K18_SMP_WORKER_ST_WORKER]
    mov     x2, x20
    ldr     x3, [x3, #K18_SMP_WORKER_ST_CONTEXTS]
    bl      k18_smp_worker_init
    cmp     x0, #K18_SMP_WORKER_DONE
    b.ne    .Lworker_resume_state
    add     x9, x22, #K18_SMP_WORKER_SCHED_PAUSE_ACK
    stlr    xzr, [x9]
    add     x9, x22, #K18_SMP_WORKER_SCHED_PAUSE_REQUEST
    stlr    xzr, [x9]
    dsb     ishst
    K18_SMP_SCHED_NOTIFY
    mov     x0, #K18_SMP_WORKER_PAUSE_OK
    b       .Lworker_resume_return
.Lworker_resume_stale:
    mov     x0, #K18_SMP_WORKER_PAUSE_STALE
    b       .Lworker_resume_return
.Lworker_resume_state:
    mov     x0, #K18_SMP_WORKER_PAUSE_STATE
.Lworker_resume_return:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.size k18_smp_worker_sched_resume, .-k18_smp_worker_sched_resume
#endif

.global k18_smp_worker_sched_init
.type k18_smp_worker_sched_init,%function
k18_smp_worker_sched_init:
    cbz     x0, .Lsched_fatal
    tst     x0, #(K18_SMP_WORKER_SCHED_ALIGN - 1)
    b.ne    .Lsched_fatal
    adds    x9, x0, #K18_SMP_WORKER_SCHED_BYTES
    b.cs    .Lsched_fatal
    cbz     x4, .Lsched_fatal
    // The caller supplies zeroed storage. Do not rewrite the gate while a
    // secondary may already be waiting for the release publication.
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x0, x4, [sp, #16]
    add     x0, x0, #K18_SMP_WORKER_SCHED_RUNTIME
    bl      k18_smp_worker_init
    ldp     x9, x10, [sp, #16]
    cmp     x0, #K18_SMP_WORKER_DONE
    b.ne    1f
    mov     w11, #K18_SMP_WORKER_SCHED_DISABLED
    str     w11, [x9, #K18_SMP_WORKER_SCHED_LAST]
    str     x10, [x9, #K18_SMP_WORKER_SCHED_DISPATCH]
1:  ldp     x29, x30, [sp], #32
    ret
.size k18_smp_worker_sched_init, .-k18_smp_worker_sched_init

.global k18_smp_worker_sched_enable
.type k18_smp_worker_sched_enable,%function
k18_smp_worker_sched_enable:
    cbz     x0, .Lsched_fatal
    tst     x0, #(K18_SMP_WORKER_SCHED_ALIGN - 1)
    b.ne    .Lsched_fatal
    ldr     x9, [x0, #K18_SMP_WORKER_SCHED_DISPATCH]
    cbz     x9, .Lsched_fatal
    mov     w9, #1
    stlr    w9, [x0]
    dsb     ishst
    K18_SMP_SCHED_NOTIFY
    mov     x0, #K18_SMP_WORKER_DONE
    ret
.size k18_smp_worker_sched_enable, .-k18_smp_worker_sched_enable

.global k18_smp_worker_sched_step
.type k18_smp_worker_sched_step,%function
k18_smp_worker_sched_step:
    cbz     x0, .Lsched_fatal
    tst     x0, #(K18_SMP_WORKER_SCHED_ALIGN - 1)
    b.ne    .Lsched_fatal
    ldar    w9, [x0]
    cbnz    w9, .Lsched_turn
    mov     x0, #K18_SMP_WORKER_SCHED_DISABLED
    b       .Lsched_clear_outputs
.size k18_smp_worker_sched_step, .-k18_smp_worker_sched_step

// The caller has acquired the gate. Keep the underlying return registers.
.type .Lsched_turn,%function
.Lsched_turn:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x0, [sp, #16]
    mov     x2, x1
    ldr     x1, [x0, #K18_SMP_WORKER_SCHED_DISPATCH]
    add     x0, x0, #K18_SMP_WORKER_SCHED_RUNTIME
    bl      k18_smp_worker_step
    ldr     x9, [sp, #16]
    add     x9, x9, #K18_SMP_WORKER_SCHED_LAST
    stlr    w0, [x9]
    ldp     x29, x30, [sp], #32
    ret
.size .Lsched_turn, .-.Lsched_turn

// x19 is the enabled scheduler. A matching request is acknowledged only
// after the cooperative turn has completed and every worker-owned resource
// has been returned. The secondary cannot execute another turn until CPU0
// clears this exact request token.
.type .Lsched_pause_after_turn,%function
.Lsched_pause_after_turn:
    cmp     x0, #K18_SMP_WORKER_IDLE
    b.ne    .Lsched_pause_return
    add     x13, x19, #K18_SMP_WORKER_SCHED_PAUSE_REQUEST
    ldar    x9, [x13]
    cbz     x9, .Lsched_pause_return
    add     x12, x19, #K18_SMP_WORKER_SCHED_RUNTIME
    ldr     x10, [x12, #K18_SMP_WORKER_ST_QUEUE_GEN]
    cmp     x9, x10
    b.ne    .Lsched_pause_return
    ldr     x11, [x19, #K18_SMP_WORKER_SCHED_DISPATCH]
    cbz     x11, .Lsched_pause_return
    add     x13, x11, #K18_DISPATCH_GENERATION_OFF
    ldar    x10, [x13]
    cmp     x9, x10
    b.ne    .Lsched_pause_return
#ifdef K18_SMP_WORKER_PAUSE_GATED_PRODUCT
    adrp    x13, k18_net_smp_product_state
    add     x13, x13, :lo12:k18_net_smp_product_state
    ldr     x10, [x13, #K18_NET_SMP_PRODUCT_MAGIC_OFF]
    ldr     x14, =K18_NET_SMP_PRODUCT_MAGIC
    cmp     x10, x14
    b.ne    .Lsched_pause_return
    ldr     w10, [x13, #K18_NET_SMP_PRODUCT_VERSION_OFF]
    cmp     w10, #K18_NET_SMP_PRODUCT_VERSION
    b.ne    .Lsched_pause_return
    ldr     x10, [x13, #K18_NET_SMP_PRODUCT_QGEN_OFF]
    cmp     x10, x9
    b.ne    .Lsched_pause_return
    add     x13, x13, #K18_NET_SMP_PRODUCT_CLOSED_OFF
    ldar    w10, [x13]
    cmp     w10, #1
    b.ne    .Lsched_pause_return
    add     x13, x11, #K18_DISPATCH_INGRESS_CLOSED_OFF
    ldar    w10, [x13]
    cmp     w10, #1
    b.ne    .Lsched_pause_return
#else
    b       .Lsched_pause_return
#endif
    ldr     w10, [x12, #K18_SMP_WORKER_ST_PHASE]
    cmp     w10, #K18_SMP_WORKER_PHASE_IDLE
    b.ne    .Lsched_pause_return
    ldr     w10, [x12, #K18_SMP_WORKER_ST_FLAGS]
    cbnz    w10, .Lsched_pause_return
    ldr     w10, [x12, #K18_SMP_WORKER_ST_TX_LEN]
    cbnz    w10, .Lsched_pause_return
    // A deferred terminal disposition can trigger more TCP/TLS work. Keep
    // servicing it; a parked ACK requires the owner to have settled it.
    ldr     w10, [x12, #K18_SMP_WORKER_ST_TERMINAL_MAP]
    cbnz    w10, .Lsched_pause_return
    add     x13, x19, #K18_SMP_WORKER_SCHED_PAUSE_REQUEST
    ldar    x10, [x13]
    cmp     x9, x10
    b.ne    .Lsched_pause_return
    add     x13, x19, #K18_SMP_WORKER_SCHED_PAUSE_ACK
    stlr    x9, [x13]
    dsb     ishst
.Lsched_pause_wait:
    add     x13, x19, #K18_SMP_WORKER_SCHED_PAUSE_REQUEST
    ldar    x10, [x13]
    cmp     x10, x9
    b.ne    .Lsched_pause_resumed
    K18_SMP_SCHED_WAIT(2)
    b       .Lsched_pause_wait
.Lsched_pause_resumed:
    // Cancellation can coalesce with a concurrent ingress wake while this
    // WFE consumes its event. Force one immediate probe before normal WFE.
    mov     x0, #K18_SMP_WORKER_DONE
.Lsched_pause_return:
    ret
.size .Lsched_pause_after_turn, .-.Lsched_pause_after_turn

.global k18_smp_worker_sched_secondary
.type k18_smp_worker_sched_secondary,%function
k18_smp_worker_sched_secondary:
    cbz     x0, .Lsched_fatal
    tst     x0, #(K18_SMP_WORKER_SCHED_ALIGN - 1)
    b.ne    .Lsched_fatal
    cbz     x1, .Lsched_fatal
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
.Lsched_wait_enable:
    ldar    w9, [x19]
    cbnz    w9, .Lsched_run
#ifdef K18_SMP_ASSIGN_TEST
    bl      k18_smp_test_sched_wait
#endif
    K18_SMP_SCHED_WAIT(0)
    b       .Lsched_wait_enable
.Lsched_run:
    blr     x20
    mov     x1, x0
    mov     x0, x19
    bl      .Lsched_turn
    bl      .Lsched_pause_after_turn
    cmp     x0, #K18_SMP_WORKER_FATAL
    b.ne    1f
#ifdef K18_LIFECYCLE_DIAG
    adr     x1, .Lsched_life_fatal
    mov     x2, #(.Lsched_life_fatal_end-.Lsched_life_fatal)
    bl      write_qemu_line
#endif
    b       .Lsched_return
1:
    cmp     x0, #K18_SMP_WORKER_DONE
    b.eq    .Lsched_run
#ifdef K18_LIFECYCLE_DIAG
    cmp     x0, #K18_SMP_WORKER_IDLE
    b.ne    2f
    adrp    x9, .Lsched_life_idle_once
    add     x9, x9, :lo12:.Lsched_life_idle_once
    ldar    w10, [x9]
    cbnz    w10, 2f
    mov     w10, #1
    stlr    w10, [x9]
    adr     x1, .Lsched_life_idle
    mov     x2, #(.Lsched_life_idle_end-.Lsched_life_idle)
    bl      write_qemu_line
2:
#endif
    // The turn checks ingress or retries pending work before this WFE. An
    // event racing that check stays latched until WFE consumes it, and the
    // next turn checks again. Never clear the event register between the
    // last work check and the blocking WFE. DONE drains more work directly
    // because multiple publications can coalesce into one event.
    K18_SMP_SCHED_WAIT(1)
    b       .Lsched_run
.Lsched_return:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.size k18_smp_worker_sched_secondary, .-k18_smp_worker_sched_secondary

#ifdef K18_LIFECYCLE_DIAG
.section .rodata.smp_worker_sched,"a"
.Lsched_life_fatal:
    .ascii "K18_LIFE_SCHED_FATAL\r\n"
.Lsched_life_fatal_end:
.Lsched_life_idle:
    .ascii "K18_LIFE_SCHED_IDLE\r\n"
.Lsched_life_idle_end:
.section .bss.smp_worker_sched,"aw",%nobits
.balign 4
.Lsched_life_idle_once:
    .zero 4
.section .text.smp_worker_sched,"ax"
#endif

.Lsched_fatal:
    mov     x0, #K18_SMP_WORKER_FATAL
.Lsched_clear_outputs:
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    ret

// Retain the scheduler entry points. Dispatch now signals after either
// operation regardless of the entry point used by CPU0.
.macro FORWARD_DISPATCH operation
.global k18_smp_worker_sched_\operation
.type k18_smp_worker_sched_\operation,%function
k18_smp_worker_sched_\operation:
    b       k18_smp_dispatch_\operation
.size k18_smp_worker_sched_\operation, .-k18_smp_worker_sched_\operation
.endm

FORWARD_DISPATCH submit_rx
FORWARD_DISPATCH release_tx

.section .note.GNU-stack,"",%progbits
