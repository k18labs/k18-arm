// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
// CPU0-only bridge from a runtime RX borrow to copied worker ingress.
#include "net_smp_bridge_abi.inc"
#include "net_smp_product_abi.inc"

.section .text.net_smp_bridge,"ax"
.balign 4

// x0=expected epoch. Leave x13=product and x14=dispatcher on success.
.macro check_epoch failure
    cbz     x0, \failure
    adrp    x13, k18_net_smp_product_state
    add     x13, x13, :lo12:k18_net_smp_product_state
    ldr     x9, [x13, #K18_NET_SMP_PRODUCT_MAGIC_OFF]
    ldr     x10, =K18_NET_SMP_PRODUCT_MAGIC
    cmp     x9, x10
    b.ne    \failure
    ldr     w9, [x13, #K18_NET_SMP_PRODUCT_VERSION_OFF]
    cmp     w9, #K18_NET_SMP_PRODUCT_VERSION
    b.ne    \failure
    ldr     x9, [x13, #K18_NET_SMP_PRODUCT_QGEN_OFF]
    cmp     x9, x0
    b.ne    \failure
    adrp    x14, k18_smp_dispatch_state
    add     x14, x14, :lo12:k18_smp_dispatch_state
    ldar    x9, [x14]
    ldr     x10, =K18_DISPATCH_MAGIC
    cmp     x9, x10
    b.ne    \failure
    ldr     w9, [x14, #K18_DISPATCH_VERSION_OFF]
    cmp     w9, #K18_DISPATCH_VERSION
    b.ne    \failure
    ldr     w9, [x14, #K18_DISPATCH_STATUS_OFF]
    cmp     w9, #1
    b.ne    \failure
    ldr     x9, [x14, #K18_DISPATCH_GENERATION_OFF]
    cmp     x9, x0
    b.ne    \failure
.endm

.global k18_net_smp_product_close_admission
.type k18_net_smp_product_close_admission,%function
k18_net_smp_product_close_admission:
    k18_require_cpu0 .Lclose_invalid
    check_epoch .Lclose_invalid
    mov     w9, #1
    add     x13, x13, #K18_NET_SMP_PRODUCT_CLOSED_OFF
    stlr    w9, [x13]
    add     x14, x14, #K18_DISPATCH_INGRESS_CLOSED_OFF
    stlr    w9, [x14]
    mov     x0, #K18_NET_SMP_PRODUCT_OK
    ret
.Lclose_invalid:
    mov     x0, #K18_NET_SMP_PRODUCT_ARGUMENT
    ret
.size k18_net_smp_product_close_admission, .-k18_net_smp_product_close_admission

.global k18_net_smp_cpu0_retry_pin
.type k18_net_smp_cpu0_retry_pin,%function
k18_net_smp_cpu0_retry_pin:
    k18_require_cpu0 .Lretry_not_cpu0
    check_epoch .Lretry_invalid
    ldr     w9, [x13, #K18_NET_SMP_PRODUCT_CLOSED_OFF]
    cmp     w9, #1
    b.ne    .Lretry_invalid
    ldr     w9, [x14, #K18_DISPATCH_INGRESS_CLOSED_OFF]
    cmp     w9, #1
    b.ne    .Lretry_invalid
    b       .Lbridge_flush_pin
.Lretry_not_cpu0:
    mov     x0, #K18_NET_SMP_BRIDGE_NOT_CPU0
    ret
.Lretry_invalid:
    mov     x0, #K18_NET_SMP_BRIDGE_CLIENT
    ret
.size k18_net_smp_cpu0_retry_pin, .-k18_net_smp_cpu0_retry_pin

.global k18_net_smp_cpu0_dispatch_rx
.type k18_net_smp_cpu0_dispatch_rx,%function
k18_net_smp_cpu0_dispatch_rx:
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    str     x27, [sp, #80]
    mov     x19, x0                  // client slot
    mov     x20, x1                  // client generation
    mov     x27, xzr

    // The boot binding carries the affinity and slot. Only logical CPU0
    // (slot zero) may borrow or rearm a device-owned buffer.
    k18_require_cpu0 .Lbridge_not_cpu0
    adrp    x9, k18_net_smp_product_state
    add     x9, x9, :lo12:k18_net_smp_product_state
    ldr     w10, [x9, #K18_NET_SMP_PRODUCT_CLOSED_OFF]
    cbnz    w10, .Lbridge_closed

    // Resolve the manager-owned sticky assignment and independent qgen.
    bl      .Lbridge_flush_pin
    cbnz    x0, .Lbridge_client_error
    mov     x0, x19
    mov     x1, x20
    bl      k18_net_client_context_acquire
    cbnz    x0, .Lbridge_client_error
    mov     x27, #1                  // lease is local until RX publish succeeds
    mov     x23, x5                  // sticky worker
    mov     x24, x6                  // dispatcher queue generation
    mov     x0, x19
    mov     x1, x20
    mov     x2, x24
    bl      k18_net_client_completion_valid
    cbnz    x0, .Lbridge_client_error

    // Borrow into this bounded stack record. The pointer is used only as the
    // synchronous submit_rx source; the dispatcher copies before returning.
    mov     x22, sp
    add     x22, x22, #96
    adrp    x0, k18_net_runtime_state
    add     x0, x0, :lo12:k18_net_runtime_state
    mov     x1, x22
    bl      k18_net_runtime_rx_borrow
    cbz     x0, .Lbridge_borrow_ok
    cmp     x0, #K18_NETRT_ERR_PACKET
    b.eq    .Lbridge_rearm_consumed_packet
    b       .Lbridge_return
.Lbridge_borrow_ok:
    ldr     x21, [x22, #K18_NETRT_RX_OUT_PTR]
    ldr     x25, [x22, #K18_NETRT_RX_OUT_LEN]
    cbz     x21, .Lbridge_bad_borrow
    cmp     x25, #K18_DISPATCH_FRAME_MIN
    b.lo    .Lbridge_bad_borrow
    cmp     x25, #K18_DISPATCH_MAX_FRAME_BYTES
    b.hi    .Lbridge_bad_borrow

    adrp    x0, k18_smp_dispatch_state
    add     x0, x0, :lo12:k18_smp_dispatch_state
    mov     x1, x23
    mov     x2, x24
    mov     x3, x20
    mov     x4, x21
    mov     x5, x25
    mov     x6, x19                  // client slot in slab metadata
    bl      k18_smp_dispatch_submit_rx_leased
    mov     x26, x0
    cbnz    x26, .Lbridge_rearm_rx
    mov     x27, xzr                  // ownership transferred to ingress slab
.Lbridge_rearm_rx:

    // The RX borrow ends only after the copied-frame submit attempt. Full or
    // malformed queues drop this frame but still return ownership to CPU0.
    adrp    x0, k18_net_runtime_state
    add     x0, x0, :lo12:k18_net_runtime_state
    bl      k18_net_runtime_rx_rearm
    cbnz    x0, .Lbridge_return
    mov     x0, x26
    b       .Lbridge_return
.Lbridge_bad_borrow:
    // A malformed borrow cannot be sent to a worker, but must still be
    // retired on CPU0. Report the dispatch argument error after rearm.
    mov     x26, #K18_DISPATCH_INVALID
    b       .Lbridge_rearm_rx
.Lbridge_rearm_consumed_packet:
    // ERR_PACKET means the used entry was consumed and DMA ownership returned
    // to CPU without creating an active borrow. Runtime rearm supports this
    // exact no-active-borrow state; other DMA/queue errors fail closed above.
    mov     x26, #K18_NETRT_ERR_PACKET
    b       .Lbridge_rearm_rx
.Lbridge_closed:
    mov     x0, #K18_NET_SMP_BRIDGE_CLOSED
    b       .Lbridge_return
.Lbridge_not_cpu0:
    mov     x0, #K18_NET_SMP_BRIDGE_NOT_CPU0
    b       .Lbridge_return
.Lbridge_client_error:
    mov     x0, #K18_NET_SMP_BRIDGE_CLIENT
.Lbridge_return:
    mov     x26, x0
    cbz     x27, .Lbridge_original_status
    bl      .Lbridge_release_or_retain
    cbnz    x0, .Lbridge_release_error
.Lbridge_original_status:
    mov     x0, x26
    b       .Lbridge_return_epilogue
.Lbridge_release_error:
    mov     x0, #K18_NET_SMP_BRIDGE_CLIENT
.Lbridge_return_epilogue:
    ldr     x27, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.size k18_net_smp_cpu0_dispatch_rx, .-k18_net_smp_cpu0_dispatch_rx

.type .Lbridge_release_pin_bounded,%function
.Lbridge_release_pin_bounded:
    // The caller owns a local pin with x19=slot and x20=generation.
    // A failed rollback leaves the row pinned and returns a bridge error.
    stp     x21, x30, [sp, #-16]!
    mov     w21, #8
.Lbridge_release_retry:
    mov     x0, x19
    mov     x1, x20
    bl      k18_net_client_context_release
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.ne    .Lbridge_release_done
    subs    w21, w21, #1
    b.ne    .Lbridge_release_retry
.Lbridge_release_done:
    ldp     x21, x30, [sp], #16
    ret

.type .Lbridge_release_or_retain,%function
.Lbridge_release_or_retain:
    stp     x29, x30, [sp, #-16]!
    bl      .Lbridge_release_pin_bounded
    cbz     x0, .Lbridge_release_or_retain_done
    // A call cannot acquire another pin until this exact rollback succeeds.
    adrp    x9, .Lbridge_pending_pin
    add     x9, x9, :lo12:.Lbridge_pending_pin
    stp     x19, x20, [x9]
    str     x24, [x9, #16]          // epoch at client acquisition
.Lbridge_release_or_retain_done:
    ldp     x29, x30, [sp], #16
    ret

.type .Lbridge_flush_pin,%function
.Lbridge_flush_pin:
    // Both entry points are serialized on authenticated CPU0. A pending
    // generation means the stored slot still carries the bridge's one pin.
    adrp    x9, .Lbridge_pending_pin
    add     x9, x9, :lo12:.Lbridge_pending_pin
    ldr     x0, [x9, #8]
    cbz     x0, .Lbridge_flush_done
    adrp    x10, k18_smp_dispatch_state
    add     x10, x10, :lo12:k18_smp_dispatch_state
    ldr     x10, [x10, #K18_DISPATCH_GENERATION_OFF]
    ldr     x11, [x9, #16]
    cmp     x10, x11
    b.ne    .Lretry_invalid
    stp     x19, x20, [sp, #-32]!
    stp     x9, x30, [sp, #16]
    ldp     x19, x20, [x9]
    bl      .Lbridge_release_pin_bounded
    ldp     x9, x30, [sp, #16]
    ldp     x19, x20, [sp], #32
    cbnz    x0, .Lbridge_flush_done
    stp     xzr, xzr, [x9]
    str     xzr, [x9, #16]
.Lbridge_flush_done:
    ret

// Enqueue a frame borrowed by an existing CPU0 service turn. This entry point
// deliberately has no runtime borrow/rearm calls: callers retain that one
// borrow until after dispatcher_submit_rx has synchronously copied the bytes.
.global k18_net_smp_cpu0_dispatch_borrowed
.type k18_net_smp_cpu0_dispatch_borrowed,%function
k18_net_smp_cpu0_dispatch_borrowed:
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                 // client slot
    mov     x20, x1                 // client generation
    mov     x21, x2                 // borrowed frame
    mov     x22, x3                 // borrowed length
    mov     x25, xzr
    cmp     x19, #K18_NET_CLIENT_MAX
    b.hs    .Lborrowed_argument
    cbz     x20, .Lborrowed_argument
    cbz     x21, .Lborrowed_argument
    cmp     x22, #K18_DISPATCH_FRAME_MIN
    b.lo    .Lborrowed_argument
    cmp     x22, #K18_DISPATCH_MAX_FRAME_BYTES
    b.hi    .Lborrowed_argument
    adds    x9, x21, x22
    b.cs    .Lborrowed_argument

    // Match the authenticated logical CPU0 binding and boot MPIDR, as the
    // RX-owning bridge does. Workers cannot submit frames back into ingress.
    k18_require_cpu0 .Lborrowed_not_cpu0
    adrp    x9, k18_net_smp_product_state
    add     x9, x9, :lo12:k18_net_smp_product_state
    ldr     w10, [x9, #K18_NET_SMP_PRODUCT_CLOSED_OFF]
    cbnz    w10, .Lborrowed_closed

    bl      .Lbridge_flush_pin
    cbnz    x0, .Lborrowed_client_unpinned
    mov     x0, x19
    mov     x1, x20
    bl      k18_net_client_context_acquire
    cbnz    x0, .Lborrowed_client
    mov     x25, #1
    mov     x23, x5
    mov     x24, x6
    mov     x0, x19
    mov     x1, x20
    mov     x2, x24
    bl      k18_net_client_completion_valid
    cbnz    x0, .Lborrowed_client

    adrp    x0, k18_smp_dispatch_state
    add     x0, x0, :lo12:k18_smp_dispatch_state
    mov     x1, x23
    mov     x2, x24
    mov     x3, x20
    mov     x4, x21
    mov     x5, x22
    mov     x6, x19
    bl      k18_smp_dispatch_submit_rx_leased
    cbnz    x0, .Lborrowed_release_pin
    mov     x25, xzr
    b       .Lborrowed_return
.Lborrowed_release_pin:
    mov     x26, x0
    b       .Lborrowed_rollback
.Lborrowed_argument:
    mov     x0, #K18_NET_SMP_BRIDGE_CLIENT
    b       .Lborrowed_return
.Lborrowed_closed:
    mov     x0, #K18_NET_SMP_BRIDGE_CLOSED
    b       .Lborrowed_return
.Lborrowed_not_cpu0:
    mov     x0, #K18_NET_SMP_BRIDGE_NOT_CPU0
    b       .Lborrowed_return
.Lborrowed_client:
    cbz     x25, .Lborrowed_client_unpinned
    mov     x26, #K18_NET_SMP_BRIDGE_CLIENT
.Lborrowed_rollback:
    bl      .Lbridge_release_or_retain
    cbnz    x0, .Lborrowed_lease_error
    mov     x0, x26
    b       .Lborrowed_return
.Lborrowed_client_unpinned:
    mov     x0, #K18_NET_SMP_BRIDGE_CLIENT
    b       .Lborrowed_return
.Lborrowed_return:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lborrowed_lease_error:
    mov     x0, #K18_NET_SMP_BRIDGE_CLIENT
    b       .Lborrowed_return
.size k18_net_smp_cpu0_dispatch_borrowed, .-k18_net_smp_cpu0_dispatch_borrowed

.section .bss.net_smp_bridge,"aw",%nobits
.balign 16
.Lbridge_pending_pin:
    .zero 24
