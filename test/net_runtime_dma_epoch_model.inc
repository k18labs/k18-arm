// SPDX-License-Identifier: Apache-2.0
// Exercise production attachment and reset with a live RAM transport and DMA.
.pushsection .text.model,"ax"
test_dma_epochs:
    stp     x29, x30, [sp, #-96]!
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    ldr     x19, =k18_net_runtime_state
    ldr     x20, =k18_dma_state
    ldr     x21, =k18_memory_state
    ldr     x22, =test_dma_epoch_snapshot
    ldr     x23, =k18_vmio_hw_model_queue_ready
    ldr     x24, =msg_dma_epoch_first
    ldr     x9, =test_loss_case
    stp     wzr, wzr, [x9]
    ldr     x9, =test_clock_script
    str     wzr, [x9]
    ldr     x9, =k18_vmio_hw_model_reset_stuck
    str     wzr, [x9]
    ldr     w25, [x20, #K18_DMA_STATE_COUNT]
    bl      .Lreset_queues_and_init
    cbnz    x0, .Ltest_dma_epoch_failed
    ldr     w9, [x19, #K18_NETRT_ST_DMA_EPOCH]
    cmp     w9, #1
    b.ne    .Ltest_dma_epoch_failed
    ldr     w9, [x20, #K18_DMA_STATE_COUNT]
    add     w25, w25, #8
    cmp     w9, w25
    b.ne    .Ltest_dma_epoch_failed
    ldp     w9, w10, [x23]
    cmp     w9, #1
    ccmp    w10, #1, #0, eq
    b.ne    .Ltest_dma_epoch_failed

    // Corrupt software ledgers and populate every old page before reset so
    // a replacement must clear the former and leave the latter intact.
    mov     w9, #6
    strh    w9, [x19, #K18_NETRT_ST_RX_QUEUE + K18_VMIO_Q_LAST_USED]
    strh    w9, [x19, #K18_NETRT_ST_TX_QUEUE + K18_VMIO_Q_LAST_USED]
    strb    w9, [x19, #K18_NETRT_ST_RX_OWNERS + 7]
    strb    w9, [x19, #K18_NETRT_ST_TX_OWNERS + 7]
    str     w9, [x19, #K18_NETRT_ST_RX_CAPACITIES + 28]
    str     w9, [x19, #K18_NETRT_ST_TX_CAPACITIES + 28]
    bl      .Lsnapshot_dma_epoch

    ldr     x24, =msg_dma_epoch_second
    // A live device cannot attach again even while allocation capacity exists.
    mov     x0, x19
    bl      k18_net_runtime_attach_epoch
    cbz     x0, .Ltest_dma_epoch_failed
    ldr     w9, [x20, #K18_DMA_STATE_COUNT]
    cmp     w9, w25
    b.ne    .Ltest_dma_epoch_failed
    bl      .Lconfirm_dma_epoch_reset
    cbnz    x0, .Ltest_dma_epoch_failed
    mov     x0, x19
    bl      k18_net_runtime_attach_epoch
    cbnz    x0, .Ltest_dma_epoch_failed
    ldr     w9, [x19, #K18_NETRT_ST_DMA_EPOCH]
    cmp     w9, #2
    b.ne    .Ltest_dma_epoch_failed
    ldr     w9, [x20, #K18_DMA_STATE_COUNT]
    add     w25, w25, #8
    cmp     w9, w25
    b.ne    .Ltest_dma_epoch_failed
    ldp     w9, w10, [x23]
    cmp     w9, #1
    ccmp    w10, #1, #0, eq
    b.ne    .Ltest_dma_epoch_failed
    add     x26, x19, #K18_NETRT_ST_RX_QUEUE
    bl      .Lfresh_dma_queue_ledger
    cbnz    x0, .Ltest_dma_epoch_failed
    add     x26, x19, #K18_NETRT_ST_TX_QUEUE
    bl      .Lfresh_dma_queue_ledger
    cbnz    x0, .Ltest_dma_epoch_failed
    ldr     x24, =msg_dma_epoch_quarantine
    bl      .Lcheck_dma_epoch_unchanged
    cbnz    x0, .Ltest_dma_epoch_failed
    add     x26, x19, #K18_NETRT_ST_DMA_RECORDS
    add     x27, x19, #K18_NETRT_ST_DMA_BANKS
    add     x27, x27, #64
    mov     x28, #8
.Lcheck_fresh_dma_record:
    ldr     x9, [x26], #8
    ldr     x10, [x27], #8
    cmp     x9, x10
    b.ne    .Ltest_dma_epoch_failed
    ldr     x10, [x9, #K18_DMA_REC_BASE]
    ldr     x11, [x10, #(K18_DMA_PAGE_BYTES - 8)]
    cbnz    x11, .Ltest_dma_epoch_failed
    mov     x12, x22
    mov     w13, #8
1:  ldr     x14, [x12], #8
    cmp     x9, x14
    b.eq    .Ltest_dma_epoch_failed
    ldr     x14, [x14, #K18_DMA_REC_BASE]
    cmp     x10, x14
    b.eq    .Ltest_dma_epoch_failed
    subs    w13, w13, #1
    b.ne    1b
    subs    x28, x28, #1
    b.ne    .Lcheck_fresh_dma_record

    // A third epoch must fail before allocation, notification or activation.
    ldr     x24, =msg_dma_epoch_cap
    str     wzr, [x19, #K18_NETRT_ST_QUIESCE_RESET_ATTEMPTED]
    bl      .Lconfirm_dma_epoch_reset
    cbnz    x0, .Ltest_dma_epoch_failed
    ldr     x27, =k18_vmio_hw_model_notify_count
    ldr     w28, [x27]
    mov     x0, x19
    bl      k18_net_runtime_attach_epoch
    cbz     x0, .Ltest_dma_epoch_failed
    ldr     w9, [x19, #K18_NETRT_ST_DMA_EPOCH]
    cmp     w9, #2
    b.ne    .Ltest_dma_epoch_failed
    ldr     w9, [x20, #K18_DMA_STATE_COUNT]
    cmp     w9, w25
    b.ne    .Ltest_dma_epoch_failed
    ldr     w9, [x27]
    cmp     w9, w28
    b.ne    .Ltest_dma_epoch_failed
    bl      .Lassert_dma_epoch_inactive
    cbnz    x0, .Ltest_dma_epoch_failed
    bl      .Lcheck_dma_epoch_unchanged
    cbnz    x0, .Ltest_dma_epoch_failed

    // Simulate a separate model boot with four free pages for replacement.
    // Any successful prefix remains pinned and never becomes the live bank.
    ldr     x24, =msg_dma_epoch_capacity
    bl      .Lreset_queues_and_init
    cbnz    x0, .Ltest_dma_epoch_failed
    add     w25, w25, #8
    bl      .Lsnapshot_dma_epoch
    bl      .Lconfirm_dma_epoch_reset
    cbnz    x0, .Ltest_dma_epoch_failed
    add     x9, x21, #K18_MEMORY_EXTENTS_OFFSET
    ldr     x10, [x9, #K18_MEMORY_EXTENT_START]
    add     x10, x10, #4, lsl #12
    str     x10, [x9, #K18_MEMORY_EXTENT_END]
    ldr     w28, [x27]
    mov     x0, x19
    bl      k18_net_runtime_attach_epoch
    cbz     x0, .Ltest_dma_epoch_failed
    ldr     w9, [x20, #K18_DMA_STATE_COUNT]
    sub     w9, w9, w25
    cmp     w9, #4
    b.hi    .Ltest_dma_epoch_failed
    ldr     w9, [x27]
    cmp     w9, w28
    b.ne    .Ltest_dma_epoch_failed
    bl      .Lassert_dma_epoch_inactive
    cbnz    x0, .Ltest_dma_epoch_failed
    add     x0, x19, #K18_NETRT_ST_DMA_RECORDS
    mov     x1, x22
    mov     x2, #64
    bl      .Lsame_bytes
    cbnz    x0, .Ltest_dma_epoch_failed
    bl      .Lcheck_dma_epoch_unchanged
    cbnz    x0, .Ltest_dma_epoch_failed
    b       .Ltest_dma_epoch_return
.Ltest_dma_epoch_failed:
    mov     x0, x24
.Ltest_dma_epoch_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret

.Lconfirm_dma_epoch_reset:
    str     x30, [sp, #-16]!
    mov     w0, #K18_NETRT_ERR_QUEUE
    bl      k18_net_runtime_quiesce
    ldr     w0, [x19, #K18_NETRT_ST_QUIESCE_RESET_RESULT]
    cbnz    w0, 1f
    ldp     w9, w10, [x23]
    orr     w0, w9, w10
1:  ldr     x30, [sp], #16
    ret

.Lassert_dma_epoch_inactive:
    ldr     w9, [x19, #K18_NETRT_ST_STATUS]
    cmp     w9, #K18_NETRT_DISABLED
    b.ne    1f
    ldr     w9, [x19, #K18_NETRT_ST_DRIVER_OK]
    cbnz    w9, 1f
    ldp     w9, w10, [x23]
    orr     w0, w9, w10
    ret
1:  mov     x0, #1
    ret

.Lfresh_dma_queue_ledger:
    ldrh    w9, [x26, #K18_VMIO_Q_LAST_USED]
    cbnz    w9, 1f
    ldrh    w9, [x26, #K18_VMIO_Q_OUTSTANDING]
    cmp     w9, #1
    b.ne    1f
    ldrh    w9, [x26, #K18_VMIO_Q_NEXT_AVAIL]
    cmp     w9, #1
    b.ne    1f
    ldr     x9, [x26, #K18_VMIO_Q_OWNERS]
    ldr     x9, [x9]
    cmp     x9, #1
    b.ne    1f
    ldr     x9, [x26, #K18_VMIO_Q_CAPACITIES]
    ldr     w0, [x9, #28]
    ret
1:  mov     x0, #1
    ret

.Lsnapshot_dma_epoch:
    add     x9, x19, #K18_NETRT_ST_DMA_RECORDS
    mov     x10, x22
    add     x11, x22, #64
    mov     w12, #8
1:  ldr     x13, [x9], #8
    str     x13, [x10], #8
    ldr     x14, [x13, #K18_DMA_REC_BASE]
    str     x13, [x14, #(K18_DMA_PAGE_BYTES - 8)]
    mov     w15, #K18_DMA_RECORD_BYTES
2:  ldr     x16, [x13], #8
    str     x16, [x11], #8
    subs    w15, w15, #8
    b.ne    2b
    mov     w15, #K18_DMA_PAGE_BYTES
3:  ldr     x16, [x14], #8
    str     x16, [x11], #8
    subs    w15, w15, #8
    b.ne    3b
    subs    w12, w12, #1
    b.ne    1b
    ret

.Lcheck_dma_epoch_unchanged:
    add     x9, x19, #K18_NETRT_ST_DMA_BANKS
    mov     x10, x22
    add     x11, x22, #64
    mov     w12, #8
1:  ldr     x13, [x9], #8
    ldr     x14, [x10], #8
    cmp     x13, x14
    b.ne    4f
    ldr     x14, [x13, #K18_DMA_REC_BASE]
    mov     w15, #K18_DMA_RECORD_BYTES
2:  ldr     x16, [x13], #8
    ldr     x17, [x11], #8
    cmp     x16, x17
    b.ne    4f
    subs    w15, w15, #8
    b.ne    2b
    mov     w15, #K18_DMA_PAGE_BYTES
3:  ldr     x16, [x14], #8
    ldr     x17, [x11], #8
    cmp     x16, x17
    b.ne    4f
    subs    w15, w15, #8
    b.ne    3b
    subs    w12, w12, #1
    b.ne    1b
    mov     x0, #0
    ret
4:  mov     x0, #1
    ret
.popsection

.pushsection .rodata,"a"
msg_dma_epoch_first: .asciz "NETRT_DMA_EPOCH_STARTUP_FAIL\n"
msg_dma_epoch_second: .asciz "NETRT_DMA_EPOCH_REPLACEMENT_FAIL\n"
msg_dma_epoch_quarantine: .asciz "NETRT_DMA_EPOCH_QUARANTINE_FAIL\n"
msg_dma_epoch_cap: .asciz "NETRT_DMA_EPOCH_CAP_FAIL\n"
msg_dma_epoch_capacity: .asciz "NETRT_DMA_EPOCH_PHYSICAL_CAPACITY_FAIL\n"
.popsection

.pushsection .bss,"aw",%nobits
.balign 8
test_dma_epoch_snapshot: .zero (64 + 8 * (K18_DMA_RECORD_BYTES + K18_DMA_PAGE_BYTES))
.popsection
