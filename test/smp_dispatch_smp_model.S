// SPDX-License-Identifier: Apache-2.0
// Modified to exercise same-client descriptor corruption and ordered events.
#include "smp_dispatch_abi.inc"

.equ PSCI_CPU_ON64, 0xc4000003
.equ FRAME_BYTES, 64
.equ FRAME_COUNT, 128

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    ldr     x9, =cpu0_stack_top
    mov     sp, x9
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0x123
    bl      k18_smp_dispatch_init
    cbnz    x0, fail_init

    // Reject a CPU-owned dispatcher address as source before touching slots.
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x123
    mov     x3, #0x44
    ldr     x4, =k18_smp_dispatch_state
    mov     x5, #FRAME_BYTES
    mov     x6, #0
    bl      k18_smp_dispatch_submit_rx
    cmp     x0, #K18_DISPATCH_INVALID
    b.ne    fail_source_alias

    // Exercise bounded backpressure before a worker starts: eight copied
    // slabs fill the ring, the ninth is rejected without partial ownership,
    // then completion returns capacity for a successful retry.
    mov     x19, #0
.Lfill_slots:
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x123
    add     x3, x19, #0x50
    ldr     x4, =source_frame
    mov     x5, #FRAME_BYTES
    mov     x6, #0
    bl      k18_smp_dispatch_submit_rx
    cbnz    x0, fail_slot_fill
    add     x19, x19, #1
    cmp     x19, #K18_DISPATCH_WORKER_SLOTS
    b.lo    .Lfill_slots
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x123
    mov     x3, #0x60
    ldr     x4, =source_frame
    mov     x5, #FRAME_BYTES
    mov     x6, #0
    bl      k18_smp_dispatch_submit_rx
    cmp     x0, #K18_DISPATCH_FULL
    b.ne    fail_slot_full
    mov     x19, #0
.Ldrain_slots:
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x123
    bl      k18_smp_dispatch_take_rx
    cbnz    x0, fail_slot_drain
    cbnz    x5, fail_client_slot
    add     x20, x19, #0x50
    cmp     x4, x20
    b.ne    fail_slot_generation
    mov     x21, x3
    mov     x22, x4
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x123
    mov     x3, x21
    mov     x4, x22
    mov     x7, #0
    bl      k18_smp_dispatch_complete_rx
    cbnz    x0, fail_slot_complete
    add     x19, x19, #1
    cmp     x19, #K18_DISPATCH_WORKER_SLOTS
    b.lo    .Ldrain_slots
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x123
    mov     x3, #0x60
    ldr     x4, =source_frame
    mov     x5, #FRAME_BYTES
    mov     x6, #0
    bl      k18_smp_dispatch_submit_rx
    cbnz    x0, fail_slot_retry
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x123
    bl      k18_smp_dispatch_take_rx
    cbnz    x0, fail_slot_drain
    cbnz    x5, fail_client_slot
    mov     x21, x3
    mov     x22, x4
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x123
    mov     x3, x21
    mov     x4, x22
    mov     x7, #0
    bl      k18_smp_dispatch_complete_rx
    cbnz    x0, fail_slot_complete

    // Client slot is distinct from both the worker queue generation and the
    // per-client generation, and must survive the queue metadata round trip.
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #0x123
    mov     x3, #0x66
    ldr     x4, =source_frame
    mov     x5, #FRAME_BYTES
    mov     x6, #1
    bl      k18_smp_dispatch_submit_rx
    cbnz    x0, fail_client_slot_submit
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #0x123
    bl      k18_smp_dispatch_take_rx
    cbnz    x0, fail_client_slot_take
    cmp     x4, #0x66
    b.ne    fail_client_slot_generation
    cmp     x5, #1
    b.ne    fail_client_slot_take
    mov     x21, x3
    mov     x22, x4
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #0x123
    mov     x3, x21
    mov     x4, x22
    mov     x7, #1
    bl      k18_smp_dispatch_complete_rx
    cbnz    x0, fail_client_slot_complete

    // One actual secondary CPU acts as the copied-frame worker.
    movz    x0, #(PSCI_CPU_ON64 & 0xffff)
    movk    x0, #((PSCI_CPU_ON64 >> 16) & 0xffff), lsl #16
    mov     x1, #1
    adr     x2, secondary_entry
    mov     x3, #0x5a5a
    hvc     #0
    cbnz    x0, fail_cpu_on
    bl      model_deadline
    mov     x19, x9
.Lwait_online:
    ldr     x9, =worker_online
    ldar    w10, [x9]
    cbnz    w10, .Lproducer_begin
    yield
    mrs     x9, cntvct_el0
    cmp     x9, x19
    b.lo    .Lwait_online
    b       fail_worker_start_timeout

.Lproducer_begin:
    mov     x19, #0
.Lproducer_loop:
    // Each frame has sequence and deterministic contents. The dispatch API
    // must copy it before return, so overwrite the producer source immediately.
    ldr     x9, =source_frame
    mov     x10, #0
.Lfill_frame:
    add     x11, x19, x10
    strb    w11, [x9, x10]
    add     x10, x10, #1
    cmp     x10, #FRAME_BYTES
    b.lo    .Lfill_frame
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x123
    mov     x3, #0x77
    ldr     x4, =source_frame
    mov     x5, #FRAME_BYTES
    mov     x6, #0
    bl      k18_smp_dispatch_submit_rx
    cbnz    x0, fail_submit_rx
    // The submit API must own a copy before it returns; poison immediately.
    ldr     x9, =source_frame
    mov     x10, #FRAME_BYTES
.Lpoison_source:
    mov     w11, #0xee
    strb    w11, [x9], #1
    subs    x10, x10, #1
    b.ne    .Lpoison_source
    cbnz    x19, .Ldescriptor_checked
    // The queue record carries a slot, length, and descriptor sequence.
    // Inspect the submitted slot and confirm its unused payload is zero.
    ldr     x9, =k18_smp_dispatch_ingress_queues
    ldr     w10, [x9, #K18_SMPQ_PRODUCER_OFF]
    sub     w10, w10, #1
    and     x10, x10, #K18_SMPQ_MASK
    add     x9, x9, #K18_SMPQ_ENTRIES_OFF
    add     x9, x9, x10, lsl #6
    ldr     w10, [x9, #K18_DISPATCH_MSG_SLOT]
    cbnz    w10, fail_descriptor_slot
    ldr     w10, [x9, #K18_DISPATCH_MSG_FRAME_LENGTH]
    cmp     w10, #FRAME_BYTES
    b.ne    fail_descriptor_length
    ldr     x10, [x9, #K18_DISPATCH_MSG_SEQUENCE]
    cmp     x10, #(K18_SMPQ_CAPACITY + 2)
    b.ne    fail_descriptor_sequence
    add     x9, x9, #(K18_SMPQ_MSG_PAYLOAD + K18_DISPATCH_MSG_BYTES)
    mov     x10, #(K18_SMPQ_MSG_PAYLOAD_MAX - K18_DISPATCH_MSG_BYTES)
.Lcheck_descriptor_tail:
    ldrb    w11, [x9], #1
    cbnz    w11, fail_descriptor_pointer
    subs    x10, x10, #1
    b.ne    .Lcheck_descriptor_tail
.Ldescriptor_checked:
    // Wait for CPU1's response while boundedly polling its SPSC endpoint.
    bl      model_deadline
    mov     x20, x9
.Lpoll_tx:
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x123
    bl      k18_smp_dispatch_take_tx
    cbz     x0, .Lgot_tx
    cmp     x0, #K18_DISPATCH_EMPTY
    b.ne    fail_take_tx
    ldr     x9, =worker_done
    ldar    w10, [x9]
    // Completion is published after the worker's final submit_tx release
    // store. Retry the queue after acquiring that completion flag before
    // concluding an entry was lost; this also makes the model robust to a
    // consumer poll that raced the publication boundary.
    cbnz    w10, .Lpoll_tx_done
    yield
    mrs     x9, cntvct_el0
    cmp     x9, x20
    b.lo    .Lpoll_tx
    b       fail_tx_timeout

.Lpoll_tx_done:
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x123
    bl      k18_smp_dispatch_take_tx
    cbz     x0, .Lgot_tx
    cmp     x0, #K18_DISPATCH_EMPTY
    b.ne    fail_take_tx
    b       fail_missing_tx

.Lgot_tx:
    mov     x21, x1              // egress slab, now CPU-owned
    mov     x22, x2              // length
    mov     x23, x3              // slot
    mov     x24, x4              // client generation
    cbnz    x5, fail_client_slot
    cmp     x22, #FRAME_BYTES
    b.ne    fail_frame_length
    cmp     x24, #0x77
    b.ne    fail_frame_generation
    // Worker rewrites byte 63. Verify copied source + worker output.
    mov     x10, #0
.Lcheck_tx_frame:
    ldrb    w11, [x21, x10]
    cmp     x10, #63
    b.eq    .Lcheck_last_byte
    add     w12, w19, w10
    cmp     w11, w12
    b.ne    fail_frame_bytes
    add     x10, x10, #1
    cmp     x10, #FRAME_BYTES
    b.lo    .Lcheck_tx_frame
    b       fail_frame_bytes
.Lcheck_last_byte:
    cmp     w11, #0xa7
    b.ne    fail_frame_bytes
    // Simulate runtime_tx_submit copying into a DMA page. Only then may the
    // egress slab be released. A stale queue generation must not release it.
    ldr     x9, =dma_sink
    mov     x10, xzr
.Lcopy_dma:
    ldrb    w11, [x21, x10]
    strb    w11, [x9, x10]
    add     x10, x10, #1
    cmp     x10, #FRAME_BYTES
    b.lo    .Lcopy_dma
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x124
    mov     x3, x23
    mov     x4, x24
    mov     x5, #K18_DISPATCH_RELEASE_SENT
    movz    x26, #0x2626
    movz    x27, #0x2727
    mov     x7, #0
    bl      k18_smp_dispatch_release_tx
    movz    x9, #0x2626
    cmp     x26, x9
    b.ne    fail_abi_preserve
    movz    x9, #0x2727
    cmp     x27, x9
    b.ne    fail_abi_preserve
    cmp     x0, #K18_DISPATCH_STALE
    b.ne    fail_stale_release
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x123
    mov     x3, x23
    mov     x4, x24
    mov     x5, xzr
    mov     x7, #0
    bl      k18_smp_dispatch_release_tx
    cmp     x0, #K18_DISPATCH_INVALID
    b.ne    fail_busy_release
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x123
    mov     x3, x23
    mov     x4, #0x78
    mov     x5, #K18_DISPATCH_RELEASE_SENT
    mov     x7, #0
    bl      k18_smp_dispatch_release_tx
    cmp     x0, #K18_DISPATCH_STALE
    b.ne    fail_client_stale
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x123
    mov     x3, x23
    mov     x4, x24
    mov     x5, #K18_DISPATCH_RELEASE_SENT
    mov     x7, #1
    bl      k18_smp_dispatch_release_tx
    cmp     x0, #K18_DISPATCH_STALE
    b.ne    fail_client_slot_release
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x123
    mov     x3, x23
    mov     x4, x24
    mov     x5, #K18_DISPATCH_RELEASE_SENT
    mov     x7, #0
    bl      k18_smp_dispatch_release_tx
    cbnz    x0, fail_release_tx
    // The DMA copy survives the egress slab wipe/reuse.
    ldr     x9, =dma_sink
    ldrb    w10, [x9, #63]
    cmp     w10, #0xa7
    b.ne    fail_dma_copy
    add     x19, x19, #1
    cmp     x19, #FRAME_COUNT
    b.lo    .Lproducer_loop

    // The last TX may become visible before CPU1 releases its matching RX
    // lease. Wait for the worker to finish all 128 completion transitions.
    bl      model_deadline
    mov     x19, x9
.Lwait_worker_done:
    ldr     x9, =worker_done
    ldar    w10, [x9]
    cbnz    w10, .Ldispatch_recovery_tests
    yield
    mrs     x9, cntvct_el0
    cmp     x9, x19
    b.lo    .Lwait_worker_done
    b       fail_worker_done_timeout
.Ldispatch_recovery_tests:

    // A zeroed type is consumed as queue INVALID. The dispatch layer must
    // reclaim the corresponding slab only after the copied message lease
    // matches QUEUED metadata, leaving one slot for an immediate retry.
    mov     x19, xzr
.Lcorrupt_fill:
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x123
    add     x3, x19, #0x500
    ldr     x4, =source_frame
    mov     x5, #FRAME_BYTES
    mov     x6, #0
    bl      k18_smp_dispatch_submit_rx
    cbnz    x0, fail_corrupt_init
    add     x19, x19, #1
    cmp     x19, #K18_DISPATCH_WORKER_SLOTS
    b.lo    .Lcorrupt_fill
    ldr     x9, =k18_smp_dispatch_ingress_queues
    add     x10, x9, #K18_SMPQ_CONSUMER_OFF
    ldr     w11, [x10]
    and     x11, x11, #K18_SMPQ_MASK
    lsl     x11, x11, #6
    add     x9, x9, #K18_SMPQ_ENTRIES_OFF
    add     x9, x9, x11
    str     wzr, [x9, #K18_SMPQ_MSG_TYPE]
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x123
    bl      k18_smp_dispatch_take_rx
    cmp     x0, #K18_DISPATCH_INVALID
    b.ne    fail_corrupt_drain
    // Seven valid descriptors remain. Recovered capacity admits exactly one
    // replacement, then all eight leases can be drained and completed.
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x123
    mov     x3, #0x600
    ldr     x4, =source_frame
    mov     x5, #FRAME_BYTES
    mov     x6, #0
    bl      k18_smp_dispatch_submit_rx
    cbnz    x0, fail_corrupt_recovery
    mov     x19, #0
.Lcorrupt_drain:
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x123
    bl      k18_smp_dispatch_take_rx
    cbnz    x0, fail_corrupt_drain
    mov     x21, x3
    mov     x22, x4
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x123
    mov     x3, x21
    mov     x4, x22
    mov     x7, #0
    bl      k18_smp_dispatch_complete_rx
    cbnz    x0, fail_corrupt_drain
    add     x19, x19, #1
    cmp     x19, #K18_DISPATCH_WORKER_SLOTS
    b.lo    .Lcorrupt_drain

    // A mismatched client generation is stale, not owned by the metadata
    // lease. It is consumed but remains quarantined; with all eight slabs
    // leased, an otherwise-valid new submit must fail closed.
    mov     x19, xzr
.Lstale_fill:
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x123
    add     x3, x19, #0x700
    ldr     x4, =source_frame
    mov     x5, #FRAME_BYTES
    mov     x6, #0
    bl      k18_smp_dispatch_submit_rx
    cbnz    x0, fail_stale_take
    add     x19, x19, #1
    cmp     x19, #K18_DISPATCH_WORKER_SLOTS
    b.lo    .Lstale_fill
    ldr     x9, =k18_smp_dispatch_ingress_queues
    add     x10, x9, #K18_SMPQ_CONSUMER_OFF
    ldr     w11, [x10]
    and     x11, x11, #K18_SMPQ_MASK
    lsl     x11, x11, #6
    add     x9, x9, #K18_SMPQ_ENTRIES_OFF
    add     x9, x9, x11
    ldr     x10, [x9, #K18_SMPQ_MSG_CLIENT_GEN]
    add     x10, x10, #0x1000
    str     x10, [x9, #K18_SMPQ_MSG_CLIENT_GEN]
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x123
    bl      k18_smp_dispatch_take_rx
    cmp     x0, #K18_DISPATCH_STALE
    b.ne    fail_stale_take
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x123
    mov     x3, #0x900
    ldr     x4, =source_frame
    mov     x5, #FRAME_BYTES
    mov     x6, #0
    bl      k18_smp_dispatch_submit_rx
    cmp     x0, #K18_DISPATCH_FULL
    b.ne    fail_stale_not_quarantined
    mov     x19, #0
.Lstale_drain:
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x123
    bl      k18_smp_dispatch_take_rx
    cbnz    x0, fail_stale_drain
    mov     x21, x3
    mov     x22, x4
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x123
    mov     x3, x21
    mov     x4, x22
    mov     x7, #0
    bl      k18_smp_dispatch_complete_rx
    cbnz    x0, fail_stale_drain
    add     x19, x19, #1
    cmp     x19, #(K18_DISPATCH_WORKER_SLOTS - 1)
    b.lo    .Lstale_drain

    // Redirect a descriptor to the next QUEUED slab of the same client and
    // length. Exercise both a well-formed head and a zeroed type that takes
    // the queue-level MALFORMED/INVALID recovery path. Neither may take or
    // free the second slab; each original head must stay quarantined.
    mov     x19, #0
.Lsame_client_case:
    mov     x20, #K18_DISPATCH_WORKER_SLOTS
    sub     x20, x20, x19
    mov     x21, x20
.Lsame_client_fill:
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #0x123
    mov     x3, #0xabc
    ldr     x4, =source_frame
    mov     x5, #FRAME_BYTES
    mov     x6, #1
    bl      k18_smp_dispatch_submit_rx
    cbnz    x0, fail_same_client
    subs    x21, x21, #1
    b.ne    .Lsame_client_fill
    ldr     x9, =k18_smp_dispatch_ingress_queues
    add     x9, x9, #K18_SMPQ_BYTES
    ldr     w10, [x9, #K18_SMPQ_CONSUMER_OFF]
    and     x11, x10, #K18_SMPQ_MASK
    add     w10, w10, #1
    and     x10, x10, #K18_SMPQ_MASK
    add     x9, x9, #K18_SMPQ_ENTRIES_OFF
    add     x11, x9, x11, lsl #6
    add     x10, x9, x10, lsl #6
    ldr     w12, [x10, #K18_SMPQ_MSG_PAYLOAD]
    str     w12, [x11, #K18_SMPQ_MSG_PAYLOAD]
    cbz     x19, .Lsame_client_take
    str     wzr, [x11, #K18_SMPQ_MSG_TYPE]
.Lsame_client_take:
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #0x123
    bl      k18_smp_dispatch_take_rx
    cmp     x0, #K18_DISPATCH_INVALID
    b.ne    fail_same_client
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #0x123
    mov     x3, #0xabc
    ldr     x4, =source_frame
    mov     x5, #FRAME_BYTES
    mov     x6, #1
    bl      k18_smp_dispatch_submit_rx
    cmp     x0, #K18_DISPATCH_FULL
    b.ne    fail_same_client
    sub     x21, x20, #1
.Lsame_client_drain:
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #0x123
    bl      k18_smp_dispatch_take_rx
    cbnz    x0, fail_same_client
    mov     x7, x5
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #0x123
    bl      k18_smp_dispatch_complete_rx
    cbnz    x0, fail_same_client
    subs    x21, x21, #1
    b.ne    .Lsame_client_drain
    add     x19, x19, #1
    cmp     x19, #2
    b.lo    .Lsame_client_case

    ldr     x0, =pass_message
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_success
    hlt     #0xf000
    wfe
    b       .-4

.balign 16
secondary_entry:
    msr     daifset, #15
    ldr     x9, =cpu1_stack_top
    mov     sp, x9
    ldr     x9, =worker_online
    mov     w10, #1
    stlr    w10, [x9]
    dsb     ishst
    sev
    mov     x19, xzr
.Lworker_loop:
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x123
    bl      k18_smp_dispatch_take_rx
    cbz     x0, .Lworker_got_rx
    cmp     x0, #K18_DISPATCH_EMPTY
    b.ne    fail_worker_take
    wfe
    b       .Lworker_loop
.Lworker_got_rx:
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    cbnz    x5, fail_worker_client_slot
    cmp     x21, #FRAME_BYTES
    b.ne    fail_worker_length
    cmp     x23, #0x77
    b.ne    fail_worker_generation
    // Queue and client generations are checked independently before freeing.
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x124
    mov     x3, x22
    mov     x4, x23
    mov     x7, #0
    bl      k18_smp_dispatch_complete_rx
    cmp     x0, #K18_DISPATCH_STALE
    b.ne    fail_worker_stale_queue
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x123
    mov     x3, x22
    mov     x4, #0x78
    mov     x7, #0
    bl      k18_smp_dispatch_complete_rx
    cmp     x0, #K18_DISPATCH_STALE
    b.ne    fail_worker_stale_client
    mov     x10, #0
.Lworker_check_frame:
    ldrb    w11, [x20, x10]
    add     w12, w19, w10
    cmp     w11, w12
    b.ne    fail_worker_bytes
    add     x10, x10, #1
    cmp     x10, #FRAME_BYTES
    b.lo    .Lworker_check_frame
    // Copied-frame worker response uses its own temporary, then submit_tx
    // copies to the egress slab before this temporary is poisoned.
    ldr     x9, =worker_frame
    mov     x10, #0
.Lworker_fill_tx:
    ldrb    w11, [x20, x10]
    strb    w11, [x9, x10]
    add     x10, x10, #1
    cmp     x10, #FRAME_BYTES
    b.lo    .Lworker_fill_tx
    mov     w11, #0xa7
    strb    w11, [x9, #63]
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x123
    mov     x3, x23
    mov     x4, x9
    mov     x5, #FRAME_BYTES
    mov     x6, #0
    bl      k18_smp_dispatch_submit_tx
    cbnz    x0, fail_worker_submit
    // CPU0 observes this release-published completion before validating the
    // egress copy, so source poisoning is deterministic on the second core.
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x123
    mov     x3, x22
    mov     x4, x23
    mov     x7, #0
    bl      k18_smp_dispatch_complete_rx
    cbnz    x0, fail_complete_rx
    add     x19, x19, #1
    cmp     x19, #FRAME_COUNT
    b.lo    .Lworker_loop
    ldr     x9, =worker_done
    mov     w10, #1
    stlr    w10, [x9]
    dsb     ishst
    sev
.Lworker_park:
    wfe
    b       .Lworker_park

// Wall-clock budgets keep QEMU CPU0 polling bounded under scheduler load.
model_deadline:
    mrs     x9, cntfrq_el0
    mrs     x10, cntvct_el0
    add     x9, x10, x9, lsl #2
    ret

.macro FAIL label, msg
\label:
    ldr     x0, =\msg
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_failure
    hlt     #0xf000
    wfe
    b       .-4
.endm
FAIL fail_init, msg_init
FAIL fail_source_alias, msg_source_alias
FAIL fail_slot_fill, msg_slot_fill
FAIL fail_slot_full, msg_slot_full
FAIL fail_slot_drain, msg_slot_drain
FAIL fail_slot_generation, msg_slot_generation
FAIL fail_slot_complete, msg_slot_complete
FAIL fail_slot_retry, msg_slot_retry
FAIL fail_cpu_on, msg_cpu_on
FAIL fail_timeout, msg_timeout
FAIL fail_submit_rx, msg_submit_rx
FAIL fail_take_tx, msg_take_tx
FAIL fail_missing_tx, msg_missing_tx
FAIL fail_frame_length, msg_frame_length
FAIL fail_frame_generation, msg_frame_generation
FAIL fail_frame_bytes, msg_frame_bytes
FAIL fail_stale_release, msg_stale_release
FAIL fail_release_tx, msg_release_tx
FAIL fail_dma_copy, msg_dma_copy
FAIL fail_abi_preserve, msg_abi_preserve
FAIL fail_busy_release, msg_busy_release
FAIL fail_client_stale, msg_client_stale
FAIL fail_descriptor_slot, msg_descriptor_slot
FAIL fail_descriptor_length, msg_descriptor_length
FAIL fail_descriptor_sequence, msg_descriptor_sequence
FAIL fail_descriptor_pointer, msg_descriptor_pointer
FAIL fail_worker_take, msg_worker_take
FAIL fail_worker_length, msg_worker_length
FAIL fail_worker_generation, msg_worker_generation
FAIL fail_worker_client_slot, msg_worker_client_slot
FAIL fail_client_slot, msg_client_slot
FAIL fail_worker_bytes, msg_worker_bytes
FAIL fail_worker_submit, msg_worker_submit
FAIL fail_complete_rx, msg_complete_rx
FAIL fail_worker_stale_queue, msg_worker_stale_queue
FAIL fail_worker_stale_client, msg_worker_stale_client
FAIL fail_client_slot_submit, msg_client_slot_submit
FAIL fail_client_slot_take, msg_client_slot_take
FAIL fail_client_slot_generation, msg_client_slot_generation
FAIL fail_client_slot_complete, msg_client_slot_complete
FAIL fail_client_slot_release, msg_client_slot_release
FAIL fail_corrupt_init, msg_corrupt_init
FAIL fail_corrupt_drain, msg_corrupt_drain
FAIL fail_corrupt_recovery, msg_corrupt_recovery
FAIL fail_stale_take, msg_stale_take
FAIL fail_stale_not_quarantined, msg_stale_not_quarantined
FAIL fail_stale_drain, msg_stale_drain
FAIL fail_same_client, msg_same_client
FAIL fail_worker_done_timeout, msg_worker_done_timeout
FAIL fail_worker_start_timeout, msg_worker_start_timeout
FAIL fail_tx_timeout, msg_tx_timeout

semihost_write0:
    mov     x1, x0
    mov     x0, #4
    hlt     #0xf000
    ret

.section .rodata,"a"
pass_message: .asciz "SMP_DISPATCH_SMP_MODEL_PASS"
msg_init: .asciz "dispatch init failed"
msg_source_alias: .asciz "dispatcher-owned source was accepted"
msg_slot_fill: .asciz "slot fill failed before capacity"
msg_slot_full: .asciz "full ingress queue accepted extra frame"
msg_slot_drain: .asciz "slot drain failed"
msg_slot_generation: .asciz "slot generation changed while queued"
msg_slot_complete: .asciz "slot completion failed"
msg_slot_retry: .asciz "slot not reusable after completion"
msg_cpu_on: .asciz "PSCI CPU_ON failed"
msg_timeout: .asciz "dispatch test timeout"
msg_submit_rx: .asciz "RX dispatch submit failed"
msg_take_tx: .asciz "TX dispatch take failed"
msg_missing_tx: .asciz "worker ended before TX"
msg_frame_length: .asciz "TX frame length mismatch"
msg_frame_generation: .asciz "TX client generation mismatch"
msg_frame_bytes: .asciz "frame copy/worker mutation mismatch"
msg_stale_release: .asciz "stale queue generation released TX slab"
msg_release_tx: .asciz "TX slab release failed"
msg_dma_copy: .asciz "DMA copy changed after slab release"
msg_abi_preserve: .asciz "dispatch release clobbered callee-saved registers"
msg_busy_release: .asciz "BUSY disposition released TX slab"
msg_client_stale: .asciz "stale client generation released TX slab"
msg_descriptor_slot: .asciz "descriptor slot field invalid"
msg_descriptor_length: .asciz "descriptor length field invalid"
msg_descriptor_sequence: .asciz "descriptor sequence field invalid"
msg_descriptor_pointer: .asciz "descriptor contains slab pointer"
msg_worker_take: .asciz "worker RX take failed"
msg_worker_length: .asciz "worker RX length mismatch"
msg_worker_generation: .asciz "worker RX generation mismatch"
msg_worker_client_slot: .asciz "worker RX client slot mismatch"
msg_client_slot: .asciz "client slot mismatch"
msg_worker_bytes: .asciz "worker RX copy mismatch"
msg_worker_submit: .asciz "worker TX submit failed"
msg_complete_rx: .asciz "worker RX completion failed"
msg_worker_stale_queue: .asciz "stale queue generation completed RX"
msg_worker_stale_client: .asciz "stale client generation completed RX"
msg_client_slot_submit: .asciz "client slot 1 ingress submit failed"
msg_client_slot_take: .asciz "client slot 1 ingress metadata missing"
msg_client_slot_generation: .asciz "client slot 1 generation metadata mismatch"
msg_client_slot_complete: .asciz "client slot 1 completion failed"
msg_client_slot_release: .asciz "wrong client slot released TX slab"
msg_corrupt_init: .asciz "corruption scenario failed to fill ingress slabs"
msg_corrupt_drain: .asciz "corrupt ingress descriptor was not consumed safely"
msg_corrupt_recovery: .asciz "validated corrupt lease did not free one bounded slab"
msg_stale_take: .asciz "stale client-generation descriptor status mismatch"
msg_stale_not_quarantined: .asciz "stale descriptor freed a slab without matching lease"
msg_stale_drain: .asciz "valid descriptors failed after stale lease quarantine"
msg_same_client: .asciz "redirected descriptor disturbed a live same-client slab"
msg_worker_done_timeout: .asciz "worker did not finish after producer completed"
msg_worker_start_timeout: .asciz "worker did not start"
msg_tx_timeout: .asciz "worker did not return the expected TX frame"
exit_success: .word 0x20026
exit_failure: .word 0x20023

.section .data,"aw"
.balign 64
source_frame: .zero FRAME_BYTES
worker_frame: .zero FRAME_BYTES
dma_sink: .zero FRAME_BYTES
.balign 64
worker_online: .word 0
worker_done: .word 0

.section .bss,"aw",%nobits
.balign 16
cpu0_stack: .skip 4096
cpu0_stack_top:
cpu1_stack: .skip 4096
cpu1_stack_top:

.section .note.GNU-stack,"",%progbits

