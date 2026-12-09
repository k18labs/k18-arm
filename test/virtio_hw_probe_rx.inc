// SPDX-License-Identifier: Apache-2.0
// This probe reuses a single RX buffer and accepts one completion at a time.
.equ K18_PROBE_VNET_HEADER, 12
.equ K18_PROBE_VNET_NUM_BUFFERS, 10
.equ K18_PROBE_RX_MIN,      (K18_PROBE_VNET_HEADER + 14)
.equ K18_PROBE_RX_CAPACITY, (K18_PROBE_VNET_HEADER + 1514)

// x0 = CPU-owned RX packet, x1 = actual bytes. No offloads are negotiated.
// Virtio 1.2 §5.1.6.4.1 requires num_buffers to be 1 without MRG_RXBUF.
// This probe requires the same count with MRG_RXBUF for its single-buffer case.
.type k18_probe_validate_rx_header,%function
k18_probe_validate_rx_header:
    cmp     x1, #K18_PROBE_VNET_HEADER
    b.lo    .Lprobe_header_short
    ldr     x9, [x0]
    ldrh    w10, [x0, #8]
    orr     x9, x9, x10
    cbnz    x9, .Lprobe_header_invalid
    ldrh    w9, [x0, #K18_PROBE_VNET_NUM_BUFFERS]
    cmp     w9, #1
    b.ne    .Lprobe_header_invalid
    mov     x0, #K18_VMIO_OK
    ret
.Lprobe_header_short:
    mov     x0, #K18_VMIO_ERR_LENGTH
    ret
.Lprobe_header_invalid:
    mov     x0, #K18_VMIO_ERR_QUEUE
    ret
.size k18_probe_validate_rx_header, .-k18_probe_validate_rx_header

// x0 = software queue, x1 = RX DMA record, x2 = used.idx,
// x3 = used ID, x4 = used length. Caller has acquired the used entry.
// Return status, then CPU-owned packet base and actual bytes on success.
.type k18_probe_complete_rx,%function
k18_probe_complete_rx:
    ldrh    w9, [x0, #K18_VMIO_Q_LAST_USED]
    add     w9, w9, #1
    uxth    w9, w9
    cmp     x2, x9
    b.ne    .Lprobe_rx_index
    cbnz    x3, .Lprobe_rx_index
    cmp     x4, #K18_PROBE_RX_MIN
    b.lo    .Lprobe_rx_length
    cmp     x4, #K18_PROBE_RX_CAPACITY
    b.hi    .Lprobe_rx_length
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x1
    mov     x20, x4
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    bl      k18_virtio_queue_complete
    cbnz    x0, .Lprobe_rx_clear
    mov     x0, x19
    mov     x1, xzr
    mov     x2, #K18_DMA_PAGE_BYTES
    bl      k18_dma_for_cpu_read
    cbnz    x0, .Lprobe_rx_clear
    ldr     x1, [x19, #K18_DMA_REC_BASE]
    mov     x2, x20
    b       .Lprobe_rx_ret
.Lprobe_rx_clear:
    mov     x1, xzr
    mov     x2, xzr
.Lprobe_rx_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lprobe_rx_index:
    mov     x0, #K18_VMIO_ERR_INDEX
    b       .Lprobe_rx_clear_leaf
.Lprobe_rx_length:
    mov     x0, #K18_VMIO_ERR_LENGTH
.Lprobe_rx_clear_leaf:
    mov     x1, xzr
    mov     x2, xzr
    ret
.size k18_probe_complete_rx, .-k18_probe_complete_rx
