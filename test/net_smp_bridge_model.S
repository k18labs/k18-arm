// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
#include "net_smp_bridge_abi.inc"
#include "net_smp_product_abi.inc"
#include "net_smp_egress_abi.inc"

.equ MODEL_FRAME_BYTES, 64
.equ MODEL_QGEN,        0x123
.equ MODEL_CLIENT_GEN,  0x44

.macro FAIL label, message
.global \label
\label:
    ldr     x0, =\message
    bl      semihost_write0
    mov     x0, #1
    b       exit
.endm

.macro closed_submit name
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #MODEL_QGEN
    mov     x3, #MODEL_CLIENT_GEN
    ldr     x4, =model_expected_frame
    mov     x5, #MODEL_FRAME_BYTES
    mov     x6, #0
    bl      \name
    cmp     x0, #K18_DISPATCH_CLOSED
    b.ne    fail_gate
.endm

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    ldr     x9, =model_stack_top
    mov     sp, x9
    mrs     x9, MPIDR_EL1
    ldr     x10, =K18_MPIDR_AFFINITY_MASK
    and     x9, x9, x10
    ldr     x10, =K18_SMP_BINDING_TAG
    orr     x9, x9, x10
    msr     TPIDR_EL1, x9
    adrp    x9, k18_smp_state
    add     x9, x9, :lo12:k18_smp_state
    ldr     x10, =K18_SMP_MAGIC
    str     x10, [x9, #K18_SMP_MAGIC_OFFSET]
    mov     w10, #K18_SMP_VERSION
    str     w10, [x9, #K18_SMP_VERSION_OFFSET]
    mrs     x10, MPIDR_EL1
    ldr     x11, =K18_MPIDR_AFFINITY_MASK
    and     x10, x10, x11
    str     x10, [x9, #K18_SMP_CPUS_OFFSET + K18_SMP_CPU_MPIDR]

    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #MODEL_QGEN
    bl      k18_smp_dispatch_init
    cbnz    x0, fail_init
    bl      reset_frame
    mov     x0, #0
    mov     x1, #MODEL_CLIENT_GEN
    bl      k18_net_smp_cpu0_dispatch_rx
    cbnz    x0, fail_ingress
    ldr     x9, =model_client_leases
    ldr     w10, [x9]
    cmp     w10, #1
    b.ne    fail_lease_publish
    ldr     x9, =model_rearm_count
    ldr     w10, [x9]
    cmp     w10, #1
    b.ne    fail_rearm_order
    ldr     x9, =model_borrow_count
    ldr     w10, [x9]
    cmp     w10, #1
    b.ne    fail_borrow_count

    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #MODEL_QGEN
    bl      k18_smp_dispatch_take_rx
    cmp     x0, #K18_DISPATCH_INVALID
    b.eq    fail_take_invalid
    cmp     x0, #K18_DISPATCH_STALE
    b.eq    fail_take_stale
    cbnz    x0, fail_take
    cmp     x2, #MODEL_FRAME_BYTES
    b.ne    fail_length
    cmp     x4, #MODEL_CLIENT_GEN
    b.ne    fail_client_generation
    cbnz    x5, fail_client_slot
    mov     x19, x1
    mov     x20, x3
    mov     x21, x4
    ldr     x22, =model_expected_frame
    mov     x23, #0
.Lcheck_copied_frame:
    cmp     x23, #MODEL_FRAME_BYTES
    b.hs    .Lcopied_frame_ok
    ldrb    w9, [x19, x23]
    ldrb    w10, [x22, x23]
    cmp     w9, w10
    b.ne    fail_copy_before_rearm
    add     x23, x23, #1
    b       .Lcheck_copied_frame
.Lcopied_frame_ok:
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #MODEL_QGEN
    mov     x3, x20
    mov     x4, x21
    mov     x7, #0
    bl      k18_smp_dispatch_complete_rx
    cbnz    x0, fail_complete
    ldr     x9, =model_client_leases
    ldr     w10, [x9]
    cbnz    w10, fail_lease_complete

    // A nonzero logical binding cannot touch runtime RX or rearm.
    mrs     x9, TPIDR_EL1
    orr     x9, x9, #(1 << K18_SMP_BINDING_SLOT_SHIFT)
    msr     TPIDR_EL1, x9
    mov     x0, #0
    mov     x1, #MODEL_CLIENT_GEN
    bl      k18_net_smp_cpu0_dispatch_rx
    cmp     x0, #K18_NET_SMP_BRIDGE_NOT_CPU0
    b.ne    fail_cpu_owner
    ldr     x9, =model_borrow_count
    ldr     w10, [x9]
    cmp     w10, #1
    b.ne    fail_cpu_owner
    mrs     x9, TPIDR_EL1
    bic     x9, x9, #(1 << K18_SMP_BINDING_SLOT_SHIFT)
    msr     TPIDR_EL1, x9

    // Stale client context is rejected before any DMA borrow.
    ldr     x9, =model_stale_client
    mov     w10, #1
    str     w10, [x9]
    mov     x0, #0
    mov     x1, #MODEL_CLIENT_GEN
    bl      k18_net_smp_cpu0_dispatch_rx
    cmp     x0, #K18_NET_SMP_BRIDGE_CLIENT
    b.ne    fail_stale_client
    ldr     x9, =model_borrow_count
    ldr     w10, [x9]
    cmp     w10, #1
    b.ne    fail_stale_client
    ldr     x9, =model_stale_client
    str     wzr, [x9]

    // Fill the ingress queue; a full-queue drop must still rearm the borrowed
    // runtime buffer after submit_rx has returned without publishing it.
    mov     x19, #0
.Lfill_ingress:
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #MODEL_QGEN
    mov     x3, #MODEL_CLIENT_GEN
    ldr     x4, =model_expected_frame
    mov     x5, #MODEL_FRAME_BYTES
    mov     x6, #0
    bl      k18_smp_dispatch_submit_rx
    cbnz    x0, fail_fill
    add     x19, x19, #1
    cmp     x19, #K18_DISPATCH_WORKER_SLOTS
    b.lo    .Lfill_ingress
    bl      reset_frame
    ldr     x9, =model_release_busy
    mov     w10, #2
    str     w10, [x9]
    mov     x0, #0
    mov     x1, #MODEL_CLIENT_GEN
    bl      k18_net_smp_cpu0_dispatch_rx
    cmp     x0, #K18_DISPATCH_FULL
    b.ne    fail_full_status
    ldr     x9, =model_client_leases
    ldr     w10, [x9]
    cbnz    w10, fail_lease_rollback
    ldr     x9, =model_rearm_count
    ldr     w10, [x9]
    cmp     w10, #2
    b.ne    fail_full_rearm

    // If all synchronous retries are busy, retain one exact rollback.
    // The next bridge turn must retire it before acquiring a new pin.
    ldr     x9, =model_release_busy
    mov     w10, #8
    str     w10, [x9]
    mov     x0, #0
    mov     x1, #MODEL_CLIENT_GEN
    ldr     x2, =model_source_frame
    mov     x3, #MODEL_FRAME_BYTES
    bl      k18_net_smp_cpu0_dispatch_borrowed
    cmp     x0, #K18_NET_SMP_BRIDGE_CLIENT
    b.ne    fail_lease_rollback
    ldr     w9, model_client_leases
    cmp     w9, #1
    b.ne    fail_lease_rollback
    mov     x0, #0
    mov     x1, #MODEL_CLIENT_GEN
    ldr     x2, =model_source_frame
    mov     x3, #MODEL_FRAME_BYTES
    bl      k18_net_smp_cpu0_dispatch_borrowed
    cmp     x0, #K18_DISPATCH_FULL
    b.ne    fail_lease_rollback
    ldr     w9, model_client_leases
    cbnz    w9, fail_lease_rollback
    mov     x19, #0
.Ldrain_ingress:
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #MODEL_QGEN
    bl      k18_smp_dispatch_take_rx
    cbnz    x0, fail_drain
    cbnz    x5, fail_client_slot
    mov     x20, x3
    mov     x21, x4
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #MODEL_QGEN
    mov     x3, x20
    mov     x4, x21
    mov     x7, #0
    bl      k18_smp_dispatch_complete_rx
    cbnz    x0, fail_complete
    add     x19, x19, #1
    cmp     x19, #K18_DISPATCH_WORKER_SLOTS
    b.lo    .Ldrain_ingress

    // An empty runtime poll does not manufacture a rearm.
    ldr     x9, =model_empty_rx
    mov     w10, #1
    str     w10, [x9]
    mov     x0, #0
    mov     x1, #MODEL_CLIENT_GEN
    bl      k18_net_smp_cpu0_dispatch_rx
    cmp     x0, #K18_NETRT_RX_EMPTY
    b.ne    fail_empty
    ldr     x9, =model_rearm_count
    ldr     w10, [x9]
    cmp     w10, #2
    b.ne    fail_empty

    // An existing CPU0 service turn can dispatch its currently borrowed frame
    // without asking the runtime for a second borrow or rearming it early.
    bl      reset_frame
    ldr     x9, =model_borrow_count
    ldr     w19, [x9]
    ldr     x9, =model_rearm_count
    ldr     w20, [x9]
    mov     x0, #0
    mov     x1, #MODEL_CLIENT_GEN
    ldr     x2, =model_source_frame
    mov     x3, #MODEL_FRAME_BYTES
    bl      k18_net_smp_cpu0_dispatch_borrowed
    cbnz    x0, fail_borrowed
    ldr     x9, =model_client_leases
    ldr     w10, [x9]
    cmp     w10, #1
    b.ne    fail_lease_publish
    ldr     x9, =model_borrow_count
    ldr     w10, [x9]
    cmp     w10, w19
    b.ne    fail_borrowed_lifetime
    ldr     x9, =model_rearm_count
    ldr     w10, [x9]
    cmp     w10, w20
    b.ne    fail_borrowed_lifetime
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #MODEL_QGEN
    bl      k18_smp_dispatch_take_rx
    cbnz    x0, fail_borrowed
    cmp     x2, #MODEL_FRAME_BYTES
    b.ne    fail_borrowed
    ldr     x9, =model_source_frame
    ldr     x10, =model_expected_frame
    mov     x11, #0
.Lcheck_borrowed:
    cmp     x11, #MODEL_FRAME_BYTES
    b.hs    .Lborrowed_copied
    ldrb    w12, [x9, x11]
    ldrb    w13, [x10, x11]
    cmp     w12, w13
    b.ne    fail_borrowed
    add     x11, x11, #1
    b       .Lcheck_borrowed
.Lborrowed_copied:
    mov     x19, x3
    mov     x20, x4
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #MODEL_QGEN
    mov     x3, x19
    mov     x4, x20
    mov     x7, #0
    bl      k18_smp_dispatch_complete_rx
    cbnz    x0, fail_borrowed
    ldr     x9, =model_client_leases
    ldr     w10, [x9]
    cbnz    w10, fail_lease_complete

    // A consumed malformed descriptor may release its pin only if the
    // validated slab identity matches, including during transient BUSY.
    mov     x0, #0
    mov     x1, #MODEL_CLIENT_GEN
    ldr     x2, =model_expected_frame
    mov     x3, #MODEL_FRAME_BYTES
    bl      k18_net_smp_cpu0_dispatch_borrowed
    cbnz    x0, fail_borrowed
    ldr     x9, =k18_smp_dispatch_ingress_queues
    add     x9, x9, #K18_SMPQ_BYTES
    ldr     w10, [x9, #K18_SMPQ_CONSUMER_OFF]
    and     x10, x10, #K18_SMPQ_MASK
    add     x9, x9, x10, lsl #6
    str     wzr, [x9, #(K18_SMPQ_ENTRIES_OFF + K18_SMPQ_MSG_TYPE)]
    ldr     x9, =model_release_busy
    mov     w10, #2
    str     w10, [x9]
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #MODEL_QGEN
    bl      k18_smp_dispatch_take_rx
    cmp     x0, #K18_DISPATCH_INVALID
    b.ne    fail_take_invalid
    ldr     w9, model_client_leases
    cbnz    w9, fail_lease_complete

    // Leave a published frame and create a separate local rollback pin by
    // forcing a failed runtime borrow with a temporarily busy client lock.
    mov     x0, #0
    mov     x1, #MODEL_CLIENT_GEN
    ldr     x2, =model_expected_frame
    mov     x3, #MODEL_FRAME_BYTES
    bl      k18_net_smp_cpu0_dispatch_borrowed
    cbnz    x0, fail_gate
    ldr     x9, =model_release_busy
    mov     w10, #8
    str     w10, [x9]
    mov     x0, #0
    mov     x1, #MODEL_CLIENT_GEN
    bl      k18_net_smp_cpu0_dispatch_rx
    cmp     x0, #K18_NET_SMP_BRIDGE_CLIENT
    b.ne    fail_gate
    ldr     w9, model_client_leases
    cmp     w9, #2
    b.ne    fail_gate
    ldr     w21, model_borrow_count
    ldr     x19, =k18_net_smp_product_state
    ldr     x9, =K18_NET_SMP_PRODUCT_MAGIC
    str     x9, [x19, #K18_NET_SMP_PRODUCT_MAGIC_OFF]
    mov     w9, #K18_NET_SMP_PRODUCT_VERSION
    str     w9, [x19, #K18_NET_SMP_PRODUCT_VERSION_OFF]
    mov     x9, #MODEL_QGEN
    str     x9, [x19, #K18_NET_SMP_PRODUCT_QGEN_OFF]
    mrs     x20, TPIDR_EL1
    msr     TPIDR_EL1, xzr
    mov     x0, #MODEL_QGEN
    bl      k18_net_smp_product_close_admission
    cbz     x0, fail_gate
    msr     TPIDR_EL1, x20
    mov     x0, #(MODEL_QGEN+1)
    bl      k18_net_smp_product_close_admission
    cbz     x0, fail_gate
    ldr     w9, [x19, #K18_NET_SMP_PRODUCT_CLOSED_OFF]
    cbnz    w9, fail_gate
    // Exercise each ingress entry in the interval between the release stores.
    ldr     x9, =k18_smp_dispatch_state
    ldr     w10, [x9, #K18_DISPATCH_INGRESS_CLOSED_OFF]
    cbnz    w10, fail_gate
    mov     w9, #1
    str     w9, [x19, #K18_NET_SMP_PRODUCT_CLOSED_OFF]
    closed_submit k18_smp_dispatch_submit_rx
    closed_submit k18_smp_dispatch_submit_rx_leased
    str     wzr, [x19, #K18_NET_SMP_PRODUCT_CLOSED_OFF]
    mov     x0, #MODEL_QGEN
    bl      k18_net_smp_product_close_admission
    cbnz    x0, fail_gate
    mov     x0, #MODEL_QGEN
    bl      k18_net_smp_product_close_admission
    cbnz    x0, fail_gate
    mov     x0, #0
    mov     x1, #MODEL_CLIENT_GEN
    bl      k18_net_smp_cpu0_dispatch_rx
    cmp     x0, #K18_NET_SMP_BRIDGE_CLOSED
    b.ne    fail_gate
    mov     x0, #0
    mov     x1, #MODEL_CLIENT_GEN
    ldr     x2, =model_expected_frame
    mov     x3, #MODEL_FRAME_BYTES
    bl      k18_net_smp_cpu0_dispatch_borrowed
    cmp     x0, #K18_NET_SMP_BRIDGE_CLOSED
    b.ne    fail_gate
    ldr     w9, model_borrow_count
    cmp     w9, w21
    b.ne    fail_gate
    closed_submit k18_smp_dispatch_submit_rx
    closed_submit k18_smp_dispatch_submit_rx_leased
    msr     TPIDR_EL1, xzr
    mov     x0, #MODEL_QGEN
    bl      k18_net_smp_cpu0_retry_pin
    cbz     x0, fail_gate
    msr     TPIDR_EL1, x20
    mov     x0, #(MODEL_QGEN+1)
    bl      k18_net_smp_cpu0_retry_pin
    cbz     x0, fail_gate
    ldr     x9, =model_release_busy
    mov     w10, #8
    str     w10, [x9]
    mov     x0, #MODEL_QGEN
    bl      k18_net_smp_cpu0_retry_pin
    cbz     x0, fail_gate
    // A release that reports a stale client must also retain the exact pin.
    ldr     x9, =model_stale_client
    mov     w10, #1
    str     w10, [x9]
    mov     x0, #MODEL_QGEN
    bl      k18_net_smp_cpu0_retry_pin
    cbz     x0, fail_gate
    ldr     x9, =model_stale_client
    str     wzr, [x9]
    ldr     w9, model_client_leases
    cmp     w9, #2
    b.ne    fail_gate
    mov     x0, #MODEL_QGEN
    bl      k18_net_smp_cpu0_retry_pin
    cbnz    x0, fail_gate
    mov     x0, #MODEL_QGEN
    bl      k18_net_smp_cpu0_retry_pin
    cbnz    x0, fail_gate
    ldr     w9, model_client_leases
    cmp     w9, #1
    b.ne    fail_gate
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #MODEL_QGEN
    bl      k18_smp_dispatch_take_rx
    cbnz    x0, fail_gate
    mov     x7, x5
    mov     x1, #1
    mov     x2, #MODEL_QGEN
    ldr     x0, =k18_smp_dispatch_state
    bl      k18_smp_dispatch_complete_rx
    cbnz    x0, fail_gate
    ldr     w9, model_client_leases
    cbnz    w9, fail_gate
    ldr     x0, =msg_pass
    bl      semihost_write0
    mov     x0, #0
    b       exit

FAIL fail_gate, msg_gate
FAIL fail_init, msg_init
FAIL fail_ingress, msg_ingress
FAIL fail_rearm_order, msg_rearm_order
FAIL fail_borrow_count, msg_borrow_count
FAIL fail_take, msg_take
FAIL fail_take_invalid, msg_take_invalid
FAIL fail_take_stale, msg_take_stale
FAIL fail_length, msg_length
FAIL fail_client_generation, msg_client_generation
FAIL fail_client_slot, msg_client_slot
FAIL fail_copy_before_rearm, msg_copy
FAIL fail_complete, msg_complete
FAIL fail_cpu_owner, msg_cpu_owner
FAIL fail_stale_client, msg_stale
FAIL fail_fill, msg_fill
FAIL fail_full_status, msg_full_status
FAIL fail_full_rearm, msg_full_rearm
FAIL fail_drain, msg_drain
FAIL fail_empty, msg_empty
FAIL fail_borrowed, msg_borrowed
FAIL fail_borrowed_lifetime, msg_borrowed_lifetime
FAIL fail_lease_publish, msg_lease_publish
FAIL fail_lease_complete, msg_lease_complete
FAIL fail_lease_rollback, msg_lease_rollback

exit:
    cbnz    x0, exit_failure
    mov     x0, #0x20
    ldr     x1, =exit_success
    hlt     #0xf000
    b       exit
exit_failure:
    mov     x0, #0x20
    ldr     x1, =exit_failure_block
    hlt     #0xf000
    b       exit

reset_frame:
    ldr     x9, =model_source_frame
    ldr     x10, =model_expected_frame
    mov     x11, #0
1:
    cmp     x11, #MODEL_FRAME_BYTES
    b.hs    2f
    add     w12, w11, #0x40
    strb    w12, [x9, x11]
    strb    w12, [x10, x11]
    add     x11, x11, #1
    b       1b
2:  ret

// Mock CPU0 runtime. Rearm deliberately overwrites the device-owned source so
// the consumer can prove the dispatcher copied all bytes before this point.
.global k18_net_runtime_rx_borrow
k18_net_runtime_rx_borrow:
    ldr     x9, =model_borrow_count
    ldr     w10, [x9]
    add     w10, w10, #1
    str     w10, [x9]
    ldr     x9, =model_empty_rx
    ldr     w10, [x9]
    cbnz    w10, 1f
    ldr     x9, =model_source_frame
    str     x9, [x1, #K18_NETRT_RX_OUT_PTR]
    mov     x9, #MODEL_FRAME_BYTES
    str     x9, [x1, #K18_NETRT_RX_OUT_LEN]
    mov     x0, xzr
    ret
1:  mov     x0, #K18_NETRT_RX_EMPTY
    ret

.global k18_net_runtime_rx_rearm
k18_net_runtime_rx_rearm:
    ldr     x9, =model_rearm_count
    ldr     w10, [x9]
    add     w10, w10, #1
    str     w10, [x9]
    ldr     x9, =model_source_frame
    mov     x10, #0
1:
    cmp     x10, #MODEL_FRAME_BYTES
    b.hs    2f
    mov     w11, #0xee
    strb    w11, [x9, x10]
    add     x10, x10, #1
    b       1b
2:  mov     x0, xzr
    ret

.global k18_net_client_context
k18_net_client_context:
    ldr     x9, =model_stale_client
    ldr     w10, [x9]
    cbnz    w10, 1f
    cmp     x0, #0
    b.ne    1f
    cmp     x1, #MODEL_CLIENT_GEN
    b.ne    1f
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, #1
    mov     x6, #MODEL_QGEN
    mov     x0, xzr
    ret
1:  mov     x0, #K18_NET_CLIENT_STALE
    ret

.global k18_net_client_completion_valid
k18_net_client_completion_valid:
    cmp     x0, #0
    b.ne    1f
    cmp     x1, #MODEL_CLIENT_GEN
    b.ne    1f
    cmp     x2, #MODEL_QGEN
    b.ne    1f
    mov     x0, xzr
    ret
1:  mov     x0, #K18_NET_CLIENT_STALE
    ret

.global k18_net_client_context_acquire
k18_net_client_context_acquire:
    stp     x29, x30, [sp, #-16]!
    bl      k18_net_client_context
    cbnz    x0, 1f
    adrp    x9, model_client_leases
    add     x9, x9, :lo12:model_client_leases
    ldr     w10, [x9]
    add     w10, w10, #1
    str     w10, [x9]
1:  ldp     x29, x30, [sp], #16
    ret

.global k18_net_client_context_release
k18_net_client_context_release:
    ldr     w9, model_stale_client
    cbnz    w9, 1f
    cbnz    x0, 1f
    cmp     x1, #MODEL_CLIENT_GEN
    b.ne    1f
    ldr     x9, =model_release_busy
    ldr     w10, [x9]
    cbz     w10, 2f
    sub     w10, w10, #1
    str     w10, [x9]
    mov     x0, #K18_NET_CLIENT_BUSY
    ret
2:
    adrp    x9, model_client_leases
    add     x9, x9, :lo12:model_client_leases
    ldr     w10, [x9]
    cbz     w10, 1f
    sub     w10, w10, #1
    str     w10, [x9]
    mov     x0, #K18_NET_CLIENT_OK
    ret
1:  mov     x0, #K18_NET_CLIENT_STALE
    ret

.global semihost_write0
semihost_write0:
    mov     x1, x0
    mov     x0, #4
    hlt     #0xf000
    ret

.section .rodata,"a"
msg_pass: .asciz "NET_SMP_BRIDGE_MODEL_PASS\n"
msg_gate: .asciz "NET_SMP_BRIDGE_FAIL_ADMISSION_OR_PIN\n"
msg_init: .asciz "NET_SMP_BRIDGE_FAIL_INIT\n"
msg_ingress: .asciz "NET_SMP_BRIDGE_FAIL_INGRESS\n"
msg_rearm_order: .asciz "NET_SMP_BRIDGE_FAIL_REARM\n"
msg_borrow_count: .asciz "NET_SMP_BRIDGE_FAIL_BORROW_COUNT\n"
msg_take: .asciz "NET_SMP_BRIDGE_FAIL_TAKE\n"
msg_take_invalid: .asciz "NET_SMP_BRIDGE_FAIL_TAKE_INVALID\n"
msg_take_stale: .asciz "NET_SMP_BRIDGE_FAIL_TAKE_STALE\n"
msg_length: .asciz "NET_SMP_BRIDGE_FAIL_LENGTH\n"
msg_client_generation: .asciz "NET_SMP_BRIDGE_FAIL_CLIENT_GEN\n"
msg_client_slot: .asciz "NET_SMP_BRIDGE_FAIL_CLIENT_SLOT\n"
msg_copy: .asciz "NET_SMP_BRIDGE_FAIL_COPY_BEFORE_REARM\n"
msg_complete: .asciz "NET_SMP_BRIDGE_FAIL_COMPLETE\n"
msg_cpu_owner: .asciz "NET_SMP_BRIDGE_FAIL_CPU_OWNER\n"
msg_stale: .asciz "NET_SMP_BRIDGE_FAIL_STALE\n"
msg_fill: .asciz "NET_SMP_BRIDGE_FAIL_FILL\n"
msg_full_status: .asciz "NET_SMP_BRIDGE_FAIL_FULL_STATUS\n"
msg_full_rearm: .asciz "NET_SMP_BRIDGE_FAIL_FULL_REARM\n"
msg_drain: .asciz "NET_SMP_BRIDGE_FAIL_DRAIN\n"
msg_empty: .asciz "NET_SMP_BRIDGE_FAIL_EMPTY\n"
msg_borrowed: .asciz "NET_SMP_BRIDGE_FAIL_BORROWED\n"
msg_borrowed_lifetime: .asciz "NET_SMP_BRIDGE_FAIL_BORROWED_LIFETIME\n"
msg_lease_publish: .asciz "NET_SMP_BRIDGE_FAIL_LEASE_PUBLISH\n"
msg_lease_complete: .asciz "NET_SMP_BRIDGE_FAIL_LEASE_COMPLETE\n"
msg_lease_rollback: .asciz "NET_SMP_BRIDGE_FAIL_LEASE_ROLLBACK\n"
exit_success: .word 0x20026
exit_failure_block: .word 0x20026, 1

.section .bss,"aw",%nobits
.balign 16
model_stack: .zero 4096
model_stack_top:
model_source_frame: .zero MODEL_FRAME_BYTES
model_expected_frame: .zero MODEL_FRAME_BYTES
.global k18_net_runtime_state
k18_net_runtime_state: .zero 64
.global k18_smp_state
k18_smp_state: .zero K18_SMP_STATE_BYTES
.balign 8
.global k18_net_smp_product_state
k18_net_smp_product_state: .zero K18_NET_SMP_PRODUCT_STATE_BYTES
.balign 64
.global k18_net_smp_egress_pending
k18_net_smp_egress_pending: .zero (K18_DISPATCH_MAX_WORKERS*K18_NET_SMP_EGRESS_PENDING_BYTES)
model_borrow_count: .zero 4
model_rearm_count: .zero 4
model_stale_client: .zero 4
model_client_leases: .zero 4
model_release_busy: .zero 4
model_empty_rx: .zero 4
