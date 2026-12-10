// SPDX-License-Identifier: Apache-2.0
// Isolated tests for the dispatcher-owned recovery quiescence proof.
#include "net_smp_product_abi.inc"
#include "net_smp_egress_abi.inc"

.macro EXPECT_STATUS expected, failure
    mov     x0, #0x77
    bl      k18_smp_dispatch_validate_quiescent
    cmp     x0, #\expected
    b.ne    \failure
.endm

.macro FAIL label, message
\label:
    ldr     x0, =\message
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_failure
    b       semihost_exit
.endm

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    ldr     x9, =stack_top
    mov     sp, x9

    // Authenticate the boot PE using the same MPIDR record/binding as product.
    ldr     x9, =k18_smp_state
    ldr     x10, =K18_SMP_MAGIC
    str     x10, [x9, #K18_SMP_MAGIC_OFFSET]
    mov     w10, #K18_SMP_VERSION
    str     w10, [x9, #K18_SMP_VERSION_OFFSET]
    str     wzr, [x9, #K18_SMP_BOOT_SLOT_OFFSET]
    mrs     x10, MPIDR_EL1
    ldr     x11, =K18_MPIDR_AFFINITY_MASK
    and     x10, x10, x11
    str     x10, [x9, #K18_SMP_CPUS_OFFSET + K18_SMP_CPU_MPIDR]
    ldr     x11, =K18_SMP_BINDING_TAG
    orr     x11, x11, x10
    msr     TPIDR_EL1, x11

    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0x77
    bl      k18_smp_dispatch_init
    cbnz    x0, fail_init

    ldr     x19, =k18_net_smp_product_state
    ldr     x9, =K18_NET_SMP_PRODUCT_MAGIC
    str     x9, [x19, #K18_NET_SMP_PRODUCT_MAGIC_OFF]
    mov     w9, #K18_NET_SMP_PRODUCT_VERSION
    str     w9, [x19, #K18_NET_SMP_PRODUCT_VERSION_OFF]
    mov     x9, #0x77
    str     x9, [x19, #K18_NET_SMP_PRODUCT_QGEN_OFF]
    mov     w9, #1
    str     w9, [x19, #K18_NET_SMP_PRODUCT_CLOSED_OFF]
    ldr     x20, =k18_smp_dispatch_state
    str     w9, [x20, #K18_DISPATCH_INGRESS_CLOSED_OFF]

    // All initialized queue, slab, and egress owner state is free.
    EXPECT_STATUS K18_DISPATCH_OK, fail_empty

    // Old or zero epochs and open gates cannot authorize a proof.
    mov     x0, #0x78
    bl      k18_smp_dispatch_validate_quiescent
    cmp     x0, #K18_DISPATCH_STALE
    b.ne    fail_stale
    str     wzr, [x19, #K18_NET_SMP_PRODUCT_CLOSED_OFF]
    EXPECT_STATUS K18_DISPATCH_BUSY, fail_open_product
    mov     w9, #1
    str     w9, [x19, #K18_NET_SMP_PRODUCT_CLOSED_OFF]
    str     wzr, [x20, #K18_DISPATCH_INGRESS_CLOSED_OFF]
    EXPECT_STATUS K18_DISPATCH_BUSY, fail_open_dispatch
    str     w9, [x20, #K18_DISPATCH_INGRESS_CLOSED_OFF]

    // A nonempty unused-worker queue is checked even though worker 1 is idle.
    adrp    x21, k18_smp_dispatch_ingress_queues
    add     x21, x21, :lo12:k18_smp_dispatch_ingress_queues
    add     x21, x21, #K18_SMPQ_BYTES
    mov     w9, #1
    str     w9, [x21, #K18_SMPQ_PRODUCER_OFF]
    EXPECT_STATUS K18_DISPATCH_BUSY, fail_unused_queue
    str     wzr, [x21, #K18_SMPQ_PRODUCER_OFF]

    // Matching indices are not enough: the independent endpoint ledger must
    // also show that every successful publication was consumed.
    adrp    x21, k18_smp_dispatch_egress_queues
    add     x21, x21, :lo12:k18_smp_dispatch_egress_queues
    add     x21, x21, #K18_SMPQ_BYTES
    mov     x9, #1
    str     x9, [x21, #K18_DISPATCH_PRODUCER_SEQUENCE]
    EXPECT_STATUS K18_DISPATCH_BUSY, fail_sequence
    str     xzr, [x21, #K18_DISPATCH_PRODUCER_SEQUENCE]
    adrp    x21, k18_smp_dispatch_ingress_queues
    add     x21, x21, :lo12:k18_smp_dispatch_ingress_queues
    mov     x9, #2
    str     x9, [x21, #K18_DISPATCH_PRODUCER_SEQUENCE]
    str     x9, [x21, #K18_DISPATCH_CONSUMER_SEQUENCE]
    ldr     x10, [x21, #K18_DISPATCH_PRODUCER_SEQUENCE]
    cmp     x9, x10
    b.ne    fail_sequence_setup
    ldr     w10, [x21, #K18_SMPQ_PRODUCER_OFF]
    cbnz    w10, fail_sequence_setup
    ldr     w10, [x21, #K18_SMPQ_CONSUMER_OFF]
    cbnz    w10, fail_sequence_setup
    mov     x0, #0x77
    bl      k18_smp_dispatch_validate_quiescent
    cbz     x0, fail_sequence_index
    str     xzr, [x21, #K18_DISPATCH_PRODUCER_SEQUENCE]
    str     xzr, [x21, #K18_DISPATCH_CONSUMER_SEQUENCE]

    // A consumed ingress queue can be empty while a CPU-owned slab remains.
    // Create the held slab before closing admission, as the recovery barrier
    // must account for work that was accepted immediately before the close.
    str     wzr, [x19, #K18_NET_SMP_PRODUCT_CLOSED_OFF]
    str     wzr, [x20, #K18_DISPATCH_INGRESS_CLOSED_OFF]
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x77
    mov     x3, #0x99
    ldr     x4, =source_frame
    mov     x5, #64
    mov     x6, #0
    bl      k18_smp_dispatch_submit_rx
    cbnz    x0, fail_slab_setup
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x77
    bl      k18_smp_dispatch_take_rx
    cbnz    x0, fail_slab_setup
    mov     x22, x3
    mov     x23, x4
    mov     w9, #1
    str     w9, [x19, #K18_NET_SMP_PRODUCT_CLOSED_OFF]
    str     w9, [x20, #K18_DISPATCH_INGRESS_CLOSED_OFF]
    EXPECT_STATUS K18_DISPATCH_BUSY, fail_held_slab
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x77
    mov     x3, x22
    mov     x4, x23
    mov     x7, #0
    bl      k18_smp_dispatch_complete_rx
    cbnz    x0, fail_slab_setup
    EXPECT_STATUS K18_DISPATCH_OK, fail_released_slab

    // An egress owner can be outside the queue; VALID and POISON both block.
    ldr     x24, =k18_net_smp_egress_pending
    mov     w9, #1
    str     w9, [x24, #K18_NET_SMP_EGRESS_PENDING_VALID]
    EXPECT_STATUS K18_DISPATCH_BUSY, fail_pending
    str     wzr, [x24, #K18_NET_SMP_EGRESS_PENDING_VALID]
    str     w9, [x24, #K18_NET_SMP_EGRESS_PENDING_POISON]
    EXPECT_STATUS K18_DISPATCH_BUSY, fail_poison
    str     wzr, [x24, #K18_NET_SMP_EGRESS_PENDING_POISON]
    add     x24, x24, #K18_NET_SMP_EGRESS_PENDING_BYTES
    str     w9, [x24, #K18_NET_SMP_EGRESS_PENDING_VALID]
    EXPECT_STATUS K18_DISPATCH_BUSY, fail_unused_pending
    str     wzr, [x24, #K18_NET_SMP_EGRESS_PENDING_VALID]
    EXPECT_STATUS K18_DISPATCH_OK, fail_final

    ldr     x0, =msg_pass
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_success
    b       semihost_exit

FAIL fail_init, msg_init
FAIL fail_empty, msg_empty
FAIL fail_stale, msg_stale
FAIL fail_open_product, msg_open_product
FAIL fail_open_dispatch, msg_open_dispatch
FAIL fail_unused_queue, msg_unused_queue
FAIL fail_sequence, msg_sequence
FAIL fail_sequence_setup, msg_sequence_setup
FAIL fail_sequence_index, msg_sequence_index
FAIL fail_slab_setup, msg_slab_setup
FAIL fail_held_slab, msg_held_slab
FAIL fail_released_slab, msg_released_slab
FAIL fail_pending, msg_pending
FAIL fail_poison, msg_poison
FAIL fail_unused_pending, msg_unused_pending
FAIL fail_final, msg_final

semihost_write0:
    mov     x1, x0
    mov     x0, #4
    hlt     #0xf000
    ret
semihost_exit:
    hlt     #0xf000
1:  wfe
    b       1b

.section .rodata,"a"
msg_pass: .asciz "SMP_DISPATCH_QUIESCENCE_MODEL_PASS\n"
msg_init: .asciz "quiescence model init failed\n"
msg_empty: .asciz "empty dispatcher did not validate\n"
msg_stale: .asciz "stale qgen accepted\n"
msg_open_product: .asciz "open product admission accepted\n"
msg_open_dispatch: .asciz "open dispatcher admission accepted\n"
msg_unused_queue: .asciz "unused worker queue was not checked\n"
msg_sequence: .asciz "endpoint sequence mismatch was not checked\n"
msg_sequence_setup: .asciz "could not create equal sequence/index mismatch\n"
msg_sequence_index: .asciz "equal sequence values inconsistent with endpoint indices accepted\n"
msg_slab_setup: .asciz "could not create/release held slab\n"
msg_held_slab: .asciz "empty queue with CPU-owned slab accepted\n"
msg_released_slab: .asciz "released slab failed to validate\n"
msg_pending: .asciz "retained egress record accepted\n"
msg_poison: .asciz "poisoned egress record accepted\n"
msg_unused_pending: .asciz "unused worker egress record was not checked\n"
msg_final: .asciz "final quiescence check failed\n"
exit_success: .xword 0x20026, 0
exit_failure: .xword 0x20026, 1

.section .bss,"aw",%nobits
.balign 16
stack: .zero 4096
stack_top:
.global k18_smp_state
k18_smp_state: .zero K18_SMP_STATE_BYTES
.balign 64
.global k18_net_smp_product_state
k18_net_smp_product_state: .zero K18_NET_SMP_PRODUCT_STATE_BYTES
.balign 64
.global k18_net_smp_egress_pending
k18_net_smp_egress_pending: .zero (K18_DISPATCH_MAX_WORKERS*K18_NET_SMP_EGRESS_PENDING_BYTES)
.balign 64
source_frame: .zero 64
