// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
#include "net_runtime_abi.inc"
#include "phase2_memory_abi.inc"
#include "phase2_platform_abi.inc"
#include "phase2_mmu_abi.inc"
#include "virtio_mmio_hw_abi.inc"
#include "virtio_mmio_abi.inc"
#include "dma_abi.inc"
#include "net_dhcp_client_abi.inc"
#include "net_ip_abi.inc"
#include "net_l2_abi.inc"
#include "net_udp_abi.inc"
#if defined(K18_SMP_PRODUCT_ROUTE_CANDIDATE) && defined(K18_SMP_WORKER_ASSIGNMENT)
#include "smp_abi.inc"
#include "net_smp_product_abi.inc"
#endif

// Product runtime proof gate and fixed virtio queue attachment.
.section .text.net_runtime,"ax"
.balign 4


// x0=state, x1=canonical platform, x2=canonical MMU, x3=canonical memory,
// x4=physical counter frequency. -> x0=status, x1=selected candidate.
.global k18_net_runtime_init
.type k18_net_runtime_init,%function
k18_net_runtime_init:
    stp     x29, x30, [sp, #-96]!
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

    adrp    x9, k18_net_runtime_state
    add     x9, x9, :lo12:k18_net_runtime_state
    cmp     x19, x9
    b.ne    .Lnet_init_argument
    tst     x19, #7
    b.ne    .Lnet_init_argument
    ldr     w9, [x19, #K18_NETRT_ST_DMA_EPOCH]
    cbnz    w9, .Lnet_init_epoch_live
    mov     x0, x19
    mov     x1, #K18_NETRT_STATE_BYTES
.Lnet_state_clear:
    cbz     x1, .Lnet_state_init
    stp     xzr, xzr, [x0], #16
    sub     x1, x1, #16
    b       .Lnet_state_clear
.Lnet_state_init:
    ldr     x9, =K18_NETRT_MAGIC
    str     x9, [x19, #K18_NETRT_ST_MAGIC]
    mov     w9, #K18_NETRT_VERSION
    str     w9, [x19, #K18_NETRT_ST_VERSION]
    mov     w9, #0xffff
    strh    w9, [x19, #K18_NETRT_ST_CANDIDATE]

    adrp    x9, k18_platform_output
    add     x9, x9, :lo12:k18_platform_output
    cmp     x20, x9
    b.ne    .Lnet_fail_platform
    adrp    x9, k18_mmu_output
    add     x9, x9, :lo12:k18_mmu_output
    cmp     x21, x9
    b.ne    .Lnet_fail_mmu
    adrp    x9, k18_memory_state
    add     x9, x9, :lo12:k18_memory_state
    cmp     x22, x9
    b.ne    .Lnet_fail_memory
    cbz     x23, .Lnet_fail_clock
    ldr     x9, =K18_NETRT_MAX_TICK_HZ
    cmp     x23, x9
    b.hi    .Lnet_fail_clock

    ldr     x9, [x22, #K18_MEMORY_MAGIC_OFFSET]
    ldr     x10, =K18_MEMORY_MAGIC
    cmp     x9, x10
    b.ne    .Lnet_fail_memory
    ldr     w9, [x22, #K18_MEMORY_VERSION_OFFSET]
    cmp     w9, #K18_MEMORY_VERSION
    b.ne    .Lnet_fail_memory
    ldr     w9, [x22, #K18_MEMORY_STATUS_OFFSET]
    cbnz    w9, .Lnet_fail_memory

    ldr     x9, [x20, #K18_PLATFORM_OUT_MAGIC]
    ldr     x10, =K18_PLATFORM_MAGIC
    cmp     x9, x10
    b.ne    .Lnet_fail_platform
    ldr     w9, [x20, #K18_PLATFORM_OUT_VERSION]
    cmp     w9, #K18_PLATFORM_ABI_VERSION
    b.ne    .Lnet_fail_platform
    ldr     w9, [x20, #K18_PLATFORM_OUT_STATUS]
    cbnz    w9, .Lnet_fail_platform
    ldr     w9, [x20, #K18_PLATFORM_OUT_FLAGS]
    mov     w10, #(K18_PLATFORM_FLAG_CANDIDATES_VALID | K18_PLATFORM_FLAG_VIRTIO_RECORDED)
    and     w9, w9, w10
    cmp     w9, w10
    b.ne    .Lnet_fail_platform
    ldr     w24, [x20, #K18_PLATFORM_OUT_VIRTIO_COUNT]
    cmp     w24, #K18_PLATFORM_MAX_VIRTIO
    b.hi    .Lnet_fail_platform
    cbz     w24, .Lnet_fail_no_candidate

    ldr     x9, [x21, #K18_MMU_OUT_MAGIC]
    ldr     x10, =K18_MMU_MAGIC
    cmp     x9, x10
    b.ne    .Lnet_fail_mmu
    ldr     w9, [x21, #K18_MMU_OUT_VERSION]
    cmp     w9, #K18_MMU_ABI_VERSION
    b.ne    .Lnet_fail_mmu
    ldr     w9, [x21, #K18_MMU_OUT_STATUS]
    cbnz    w9, .Lnet_fail_mmu
    ldr     w9, [x21, #K18_MMU_OUT_AUTH_RECORD_VERSION]
    cmp     w9, #K18_MMU_AUTH_RECORD_VERSION
    b.ne    .Lnet_fail_mmu
    ldr     w9, [x21, #K18_MMU_OUT_VIRTIO_COUNT]
    cmp     w9, w24
    b.ne    .Lnet_fail_mmu
    ldr     x25, [x20, #K18_PLATFORM_OUT_VIRTIO_COHERENT_MASK]
    add     x26, x20, #K18_PLATFORM_OUT_VIRTIO_OFFSET
    add     x27, x21, #K18_MMU_OUT_VIRTIO_OFFSET
    mov     w28, wzr                 // Number of coherent candidates seen.
    mov     w9, wzr                  // Candidate index.
.Lnet_candidate_loop:
    cmp     w9, w24
    b.hs    .Lnet_candidate_end
    mov     x10, #1
    lsl     x10, x10, x9
    tst     x25, x10
    b.eq    .Lnet_candidate_next
    add     w28, w28, #1
    add     x10, x26, x9, lsl #4
    ldp     x11, x12, [x10]
    cbz     x11, .Lnet_candidate_next
    cmp     x12, #K18_VMIO_HW_APERTURE
    b.ne    .Lnet_candidate_next
    tst     x11, #0xfff
    b.ne    .Lnet_candidate_next
    adds    x13, x11, x12
    b.cs    .Lnet_candidate_next
    lsr     x14, x13, #52
    cbnz    x14, .Lnet_candidate_next
    add     x10, x27, x9, lsl #4
    ldp     x14, x15, [x10]
    cmp     x14, x11
    b.ne    .Lnet_candidate_next
    cmp     x15, x12
    b.ne    .Lnet_candidate_next
    str     w9, [x19, #K18_NETRT_ST_CANDIDATE]
    str     x20, [x19, #K18_NETRT_ST_PLATFORM]
    str     x21, [x19, #K18_NETRT_ST_MMU]
    str     x22, [x19, #K18_NETRT_ST_MEMORY]
    str     x23, [x19, #K18_NETRT_ST_TICK_HZ]
    str     x11, [x19, #K18_NETRT_ST_DEVICE_BASE]
    str     x12, [x19, #K18_NETRT_ST_DEVICE_BYTES]
    mov     w10, #K18_NETRT_PROOF_READY
    str     w10, [x19, #K18_NETRT_ST_STATUS]
    mov     x0, x19
    bl      k18_net_runtime_attach_epoch
    cbz     x0, .Lnet_attach_success
    // Coherent virtio candidates can include a block boot device before the
    // network device. Retry only an identity mismatch; every candidate still
    // passes the same platform/MMU proof, and all other attach failures stop.
    ldr     w10, [x19, #K18_NETRT_ST_LAST_RX]
    cmp     w10, #2
    b.ne    .Lnet_attach_fail
    ldr     w10, [x19, #K18_NETRT_ST_LAST_TX]
    cmp     w10, #K18_VMIO_ERR_IDENTITY
    b.ne    .Lnet_attach_fail
    ldr     w9, [x19, #K18_NETRT_ST_CANDIDATE]
    add     w9, w9, #1
    b       .Lnet_candidate_loop
.Lnet_attach_success:
    mov     w10, #K18_NETRT_RUNNING
    str     w10, [x19, #K18_NETRT_ST_STATUS]
    mov     x0, #K18_NETRT_OK
    ldrh    w1, [x19, #K18_NETRT_ST_CANDIDATE]
    b       .Lnet_init_return
.Lnet_candidate_next:
    add     w9, w9, #1
    b       .Lnet_candidate_loop
.Lnet_candidate_end:
    cbz     w28, .Lnet_fail_no_coherent
    b       .Lnet_fail_auth

.Lnet_init_argument:
    mov     x0, #K18_NETRT_ERR_ARGUMENT
    b       .Lnet_init_error
.Lnet_fail_platform:
    mov     x0, #K18_NETRT_ERR_PLATFORM
    b       .Lnet_init_error
.Lnet_fail_mmu:
    mov     x0, #K18_NETRT_ERR_MMU
    b       .Lnet_init_error
.Lnet_fail_memory:
    mov     x0, #K18_NETRT_ERR_MEMORY
    b       .Lnet_init_error
.Lnet_fail_clock:
    mov     x0, #K18_NETRT_ERR_CLOCK
    b       .Lnet_init_error
.Lnet_fail_no_candidate:
    mov     x0, #K18_NETRT_ERR_NO_CANDIDATE
    b       .Lnet_init_error
.Lnet_fail_no_coherent:
    mov     x0, #K18_NETRT_ERR_NO_COHERENT
    b       .Lnet_init_error
.Lnet_fail_auth:
    mov     x0, #K18_NETRT_ERR_AUTH
    b       .Lnet_init_error
.Lnet_attach_fail:
    bl      k18_net_runtime_quiesce
    b       .Lnet_init_return
.Lnet_init_epoch_live:
    mov     x0, #K18_NETRT_ERR_STATE
    mov     x1, xzr
    b       .Lnet_init_return
.Lnet_init_error:
    mov     x19, x0
    adrp    x9, k18_net_runtime_state
    add     x9, x9, :lo12:k18_net_runtime_state
    cmp     x19, #K18_NETRT_ERR_ARGUMENT
    b.eq    .Lnet_init_error_return
    mov     w10, #K18_NETRT_DISABLED
    str     w10, [x9, #K18_NETRT_ST_STATUS]
    str     w19, [x9, #K18_NETRT_ST_ERROR]
    mov     w10, #0xffff
    strh    w10, [x9, #K18_NETRT_ST_CANDIDATE]
.Lnet_init_error_return:
    mov     x0, x19
    mov     x1, xzr
.Lnet_init_return:
    ldp     x25, x26, [sp, #64]
    ldp     x27, x28, [sp, #80]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.size k18_net_runtime_init, .-k18_net_runtime_init

// Allocate and activate the fixed one-descriptor RX/TX product queues.
.global k18_net_runtime_attach_epoch
.hidden k18_net_runtime_attach_epoch
.type k18_net_runtime_attach_epoch,%function
k18_net_runtime_attach_epoch:
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0
    adrp    x9, k18_net_runtime_state
    add     x9, x9, :lo12:k18_net_runtime_state
    cmp     x19, x9
    b.ne    .Lnet_attach_argument
    mov     w28, #11                  // DMA epoch admission
    ldr     w26, [x19, #K18_NETRT_ST_DMA_EPOCH]
    cmp     w26, #K18_NETRT_DMA_MAX_EPOCHS
    b.hs    .Lnet_attach_epoch_capacity
    ldr     w9, [x19, #K18_NETRT_ST_STATUS]
    cbnz    w26, .Lnet_attach_replacement
    cmp     w9, #K18_NETRT_PROOF_READY
    b.ne    .Lnet_attach_epoch_state
    b       .Lnet_attach_bind
.Lnet_attach_replacement:
    cmp     w9, #K18_NETRT_DISABLED
    b.ne    .Lnet_attach_epoch_state
    ldr     w9, [x19, #K18_NETRT_ST_QUIESCE_RESET_ATTEMPTED]
    cmp     w9, #1
    b.ne    .Lnet_attach_epoch_state
    ldr     w9, [x19, #K18_NETRT_ST_QUIESCE_RESET_RESULT]
    cbnz    w9, .Lnet_attach_epoch_state
    adrp    x9, k18_vmio_hw_transport_state
    add     x9, x9, :lo12:k18_vmio_hw_transport_state
    ldr     w10, [x9, #K18_VMIO_STATE_STATUS]
    ldr     w11, [x9, #K18_VMIO_STATE_ERROR]
    orr     w10, w10, w11
    cbnz    w10, .Lnet_attach_epoch_state
    b       .Lnet_attach_rebind
.Lnet_attach_bind:
    mov     w28, #1
    adrp    x0, k18_vmio_hw_transport_state
    add     x0, x0, :lo12:k18_vmio_hw_transport_state
    mov     x3, x0
    ldrh    w2, [x19, #K18_NETRT_ST_CANDIDATE]
    ldr     x0, [x19, #K18_NETRT_ST_PLATFORM]
    ldr     x1, [x19, #K18_NETRT_ST_MMU]
    bl      k18_virtio_mmio_hw_bind
    cbnz    x0, .Lnet_attach_error
    mov     x20, x1                    // canonical MMIO ops
    mov     x21, x2                    // exact aperture
    mov     x22, x3                    // canonical authorization context
    b       .Lnet_attach_bound
.Lnet_attach_rebind:
    // Preserve the reset proof while validating the exact old candidate and
    // rebuilding only the canonical callback vector; this performs no MMIO.
    mov     w28, #1
    adrp    x3, k18_vmio_hw_transport_state
    add     x3, x3, :lo12:k18_vmio_hw_transport_state
    ldr     x0, [x19, #K18_NETRT_ST_PLATFORM]
    ldr     x1, [x19, #K18_NETRT_ST_MMU]
    ldrh    w2, [x19, #K18_NETRT_ST_CANDIDATE]
    bl      k18_virtio_mmio_hw_rebind_after_reset
    cbnz    x0, .Lnet_attach_error
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
.Lnet_attach_bound:
    // Identify the device through the proof-bound callback before virtio init
    // writes STATUS=0. The first coherent candidate can be the boot block
    // device; leave non-network devices completely untouched and try the next.
    mov     w28, #2
    ldr     x9, [x20, #K18_VMIO_OPS_READ32]
    mov     x0, x22
    mov     w1, #K18_VMIO_REG_DEVICE_ID
    blr     x9
    cbnz    x1, .Lnet_attach_probe_backend
    cmp     w0, #K18_VMIO_DEVICE_NET
    b.ne    .Lnet_attach_probe_identity
    adrp    x0, k18_vmio_hw_transport_state
    add     x0, x0, :lo12:k18_vmio_hw_transport_state
    mov     x1, x20
    mov     x2, x21
    mov     x3, #(K18_VMIO_NET_F_MAC | K18_VMIO_NET_F_MRG_RXBUF)
    mov     x4, xzr
    ldr     x5, [x19, #K18_NETRT_ST_TICK_HZ]
    mov     x6, x22
    bl      k18_virtio_mmio_init
    cbnz    x0, .Lnet_attach_error

    // Config access is allowed only after FEATURES_OK and MAC negotiation.
    mov     w28, #3
    ldr     x0, [x19, #K18_NETRT_ST_PLATFORM]
    ldr     x1, [x19, #K18_NETRT_ST_MMU]
    ldrh    w2, [x19, #K18_NETRT_ST_CANDIDATE]
    add     x3, x19, #K18_NETRT_ST_MAC
    mov     x4, #6
    bl      k18_virtio_mmio_hw_read_mac
    cbnz    x0, .Lnet_attach_error

    // Coherent DMA is derived from the selected platform candidate above.
    mov     w28, #4
    mov     x0, #K18_DMA_COHERENT
    bl      k18_dma_init
    cbnz    x0, .Lnet_attach_error
    // Reserve the next bank before any pages can be issued. If allocation
    // fails midway, those handles stay pinned and this bank stays consumed.
    mov     w28, #11
    add     x24, x19, #K18_NETRT_ST_DMA_BANKS
    add     x24, x24, x26, lsl #K18_NETRT_DMA_BANK_SHIFT
    mov     x23, #K18_NETRT_DMA_RECORDS_PER_EPOCH
.Lnet_check_unused_bank:
    sub     x23, x23, #1
    ldr     x9, [x24, x23, lsl #3]
    cbnz    x9, .Lnet_attach_epoch_state
    cbnz    x23, .Lnet_check_unused_bank
    add     w26, w26, #1
    str     w26, [x19, #K18_NETRT_ST_DMA_EPOCH]
    mov     w28, #5
.Lnet_alloc_loop:
    mov     x0, #1
    mov     x1, #1
    ldr     x2, =0x42000000
    bl      k18_dma_alloc
    cbnz    x0, .Lnet_attach_error
    str     x1, [x24, x23, lsl #3]
    add     x23, x23, #1
    cmp     x23, #K18_NETRT_DMA_RECORDS_PER_EPOCH
    b.lo    .Lnet_alloc_loop

    // Clear old software cursors, owners, capacities, and borrow metadata.
    // The monotonic page allocator already zeroed all eight new pages.
    add     x9, x19, #K18_NETRT_ST_RX_QUEUE
    stp     xzr, xzr, [x9]
    stp     xzr, xzr, [x9, #16]
    stp     xzr, xzr, [x9, #32]
    add     x10, x19, #K18_NETRT_ST_RX_OWNERS
    add     x11, x19, #K18_NETRT_ST_DHCP_CONFIG
.Lnet_clear_ledger:
    stp     xzr, xzr, [x10], #16
    cmp     x10, x11
    b.lo    .Lnet_clear_ledger
    add     x10, x19, #K18_NETRT_ST_RX_BORROW_ACTIVE
    stp     xzr, xzr, [x10]
    str     xzr, [x10, #K18_NETRT_ST_RX_BORROW_LEN - K18_NETRT_ST_RX_BORROW_ACTIVE]
    mov     w10, #8
    strh    w10, [x9, #K18_VMIO_Q_SIZE]
    add     x10, x19, #K18_NETRT_ST_RX_OWNERS
    str     x10, [x9, #K18_VMIO_Q_OWNERS]
    add     x10, x19, #K18_NETRT_ST_RX_CAPACITIES
    str     x10, [x9, #K18_VMIO_Q_CAPACITIES]
    add     x9, x19, #K18_NETRT_ST_TX_QUEUE
    mov     w10, #8
    strh    w10, [x9, #K18_VMIO_Q_SIZE]
    add     x10, x19, #K18_NETRT_ST_TX_OWNERS
    str     x10, [x9, #K18_VMIO_Q_OWNERS]
    add     x10, x19, #K18_NETRT_ST_TX_CAPACITIES
    str     x10, [x9, #K18_VMIO_Q_CAPACITIES]
    // Every split ring is a separate zeroed page. The used rings are device
    // writers, descriptor rings device readers, and available rings shared.
    mov     x23, #0
.Lnet_ring_owner_loop:
    cmp     x23, #6
    b.hs    .Lnet_packet_owners
    ldr     x0, [x24, x23, lsl #3]
    mov     x1, xzr
    mov     x2, #K18_DMA_PAGE_BYTES
    mov     x9, #3
    udiv    x10, x23, x9
    msub    x11, x10, x9, x23       // ring index 0/1/2
    cmp     x11, #2
    b.eq    .Lnet_ring_used
    bl      k18_dma_for_device_read_shared_write
    cbnz    x0, .Lnet_attach_error
    b       .Lnet_ring_owner_next
.Lnet_ring_used:
    bl      k18_dma_for_device_write_shared_read
    cbnz    x0, .Lnet_attach_error
.Lnet_ring_owner_next:
    add     x23, x23, #1
    b       .Lnet_ring_owner_loop
.Lnet_packet_owners:
    mov     w28, #6
    ldr     x0, [x24, #48]           // RX data buffer
    mov     x1, xzr
    mov     x2, #K18_DMA_PAGE_BYTES
    bl      k18_dma_for_device_write
    cbnz    x0, .Lnet_attach_error
    ldr     x0, [x24, #56]           // TX data buffer remains CPU-owned
    ldr     x1, [x0, #K18_DMA_REC_BASE]
    str     x1, [x19, #K18_NETRT_ST_LAST_TX]

    // Queue setup records use the six ring handles in RX then TX order.
    add     x25, x19, #K18_NETRT_ST_QCFG
    mov     w9, wzr
    str     w9, [x25, #K18_VMIO_QCFG_INDEX]
    mov     w9, #8
    str     w9, [x25, #K18_VMIO_QCFG_SIZE]
    ldp     x10, x11, [x24]
    stp     x10, x11, [x25, #K18_VMIO_QCFG_DESC_REC]
    ldr     x10, [x24, #16]
    str     x10, [x25, #K18_VMIO_QCFG_USED_REC]
    add     x25, x25, #K18_VMIO_QCFG_BYTES
    mov     w9, #1
    str     w9, [x25, #K18_VMIO_QCFG_INDEX]
    mov     w9, #8
    str     w9, [x25, #K18_VMIO_QCFG_SIZE]
    ldr     x10, [x24, #24]
    ldr     x11, [x24, #32]
    stp     x10, x11, [x25, #K18_VMIO_QCFG_DESC_REC]
    ldr     x10, [x24, #40]
    str     x10, [x25, #K18_VMIO_QCFG_USED_REC]
    adrp    x0, k18_vmio_hw_transport_state
    add     x0, x0, :lo12:k18_vmio_hw_transport_state
    add     x1, x19, #K18_NETRT_ST_QCFG
    mov     x2, #2
    mov     w28, #7
    bl      k18_virtio_queue_activate
    cbnz    x0, .Lnet_attach_error
    // All six rings are validated and installed. Publish all eight handles
    // together while CPU0 owns the runtime and packet admission is disabled.
    add     x9, x19, #K18_NETRT_ST_DMA_RECORDS
    ldp     x10, x11, [x24]
    stp     x10, x11, [x9]
    ldp     x10, x11, [x24, #16]
    stp     x10, x11, [x9, #16]
    ldp     x10, x11, [x24, #32]
    stp     x10, x11, [x9, #32]
    ldp     x10, x11, [x24, #48]
    stp     x10, x11, [x9, #48]
    mov     w9, #1
    str     w9, [x19, #K18_NETRT_ST_DRIVER_OK]
    // Post exactly one RX buffer. The device-written page and RX descriptor
    // use separate DMA records; capacity includes the 12-byte net header.
    ldr     x10, [x24]
    ldr     x10, [x10, #K18_DMA_REC_BASE]
    ldr     x11, [x24, #48]
    ldr     x11, [x11, #K18_DMA_REC_BASE]
    str     x11, [x10]
    mov     w12, #1526
    str     w12, [x10, #8]
    mov     w12, #2                  // VIRTQ_DESC_F_WRITE
    strh    w12, [x10, #12]
    strh    wzr, [x10, #14]
    add     x10, x19, #K18_NETRT_ST_RX_CAPACITIES
    mov     w12, #1526
    str     w12, [x10]
    mov     w28, #8                  // RX queue submission
    add     x0, x19, #K18_NETRT_ST_RX_QUEUE
    mov     x1, xzr
    ldr     x9, [x24, #8]
    ldr     x2, [x9, #K18_DMA_REC_BASE]
    mov     x3, x9
    bl      k18_virtio_queue_submit
    cbnz    x0, .Lnet_attach_error
    mov     w28, #9                  // RX queue notification
    adrp    x0, k18_vmio_hw_transport_state
    add     x0, x0, :lo12:k18_vmio_hw_transport_state
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    bl      k18_virtio_queue_notify
    cbnz    x0, .Lnet_attach_error
    mov     x0, x19
    mov     w28, #10                 // DHCP Discover construction/submission
    bl      .Lnet_start_discover
    cbnz    x0, .Lnet_attach_error
    mov     x0, #K18_NETRT_OK
    b       .Lnet_attach_return
.Lnet_attach_argument:
    mov     x0, #K18_NETRT_ERR_ARGUMENT
    b       .Lnet_attach_return
.Lnet_attach_epoch_capacity:
    mov     x0, #K18_DMA_STATUS_CAPACITY
    b       .Lnet_attach_error
.Lnet_attach_epoch_state:
    mov     x0, #K18_DMA_STATUS_STATE
    b       .Lnet_attach_error
.Lnet_attach_probe_backend:
    mov     x0, #K18_VMIO_ERR_BACKEND
    b       .Lnet_attach_error
.Lnet_attach_probe_identity:
    mov     x0, #K18_VMIO_ERR_IDENTITY
    b       .Lnet_attach_error
.Lnet_attach_error:
    str     w28, [x19, #K18_NETRT_ST_LAST_RX]
    str     w0, [x19, #K18_NETRT_ST_LAST_TX]
    mov     x0, #K18_NETRT_ERR_NOT_ACTIVE
.Lnet_attach_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.size k18_net_runtime_attach_epoch, .-k18_net_runtime_attach_epoch

// Build and submit a DHCPDISCOVER using the configured device MAC. The client
// payload is staged separately because the UDP builder rejects input/output
// aliasing. The packet page and descriptor are handed to DMA only at the end.
.Lnet_start_discover:
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0
    add     x20, x19, #K18_NETRT_ST_DHCP_CONFIG
    add     x21, x19, #K18_NETRT_ST_DHCP_CLIENT
    add     x22, x19, #K18_NETRT_ST_DHCP_PAYLOAD
    add     x23, x19, #K18_NETRT_ST_MAC
    add     x24, x19, #K18_NETRT_ST_DMA_RECORDS
    ldr     x0, [x24, #56]
    ldr     x25, [x0, #K18_DMA_REC_BASE]
    // Seed startup from monotonic time and the real MAC. A replacement epoch
    // increments the prior XID so it is guaranteed fresh even if the clock
    // sample and MAC are unchanged across recovery.
    bl      k18_clock_read
    ldr     w10, [x19, #K18_NETRT_ST_DMA_EPOCH]
    cmp     w10, #1
    b.eq    .Lnet_discover_initial_xid
    ldr     w9, [x21, #K18_DHCPC_ST_XID]
    add     w9, w9, #1
    cbnz    w9, .Lnet_discover_xid_ready
    mov     w9, #1
    b       .Lnet_discover_xid_ready
.Lnet_discover_initial_xid:
    ldr     w9, [x23]
    eor     x10, x0, x0, lsr #32
    eor     w9, w9, w10
    orr     w9, w9, #1
.Lnet_discover_xid_ready:
    str     w9, [x20, #K18_DHCPC_CFG_XID]
    add     x9, x20, #K18_DHCPC_CFG_MAC
    ldr     x10, [x23]
    str     w10, [x9]
    ldrh    w10, [x23, #4]
    strh    w10, [x9, #4]
    ldr     w10, [x19, #K18_NETRT_ST_TICK_HZ]
    str     w10, [x20, #K18_DHCPC_CFG_TICK_HZ]
    mov     x0, x21
    mov     x1, x20
    bl      k18_dhcp_client_init
    cbnz    x0, .Lnet_discover_return
    bl      k18_clock_read
    mov     x1, #10
    ldr     w10, [x19, #K18_NETRT_ST_TICK_HZ]
    umull   x11, w10, w1
    add     x11, x0, x11
    str     x11, [x19, #K18_NETRT_ST_IO_DEADLINE]
    mov     x1, x0
    mov     x0, x21
    mov     x2, x22
    mov     x3, #K18_DHCP_DISCOVER_BYTES
    bl      k18_dhcp_client_start
    cbnz    x0, .Lnet_discover_return
    mov     x3, x2                  // Destination IPv4 octets.
    mov     x2, x1                  // DHCP payload length.
    mov     x1, x22                 // Staged DHCP payload.
    mov     x0, x19
    bl      .Lnet_build_dhcp_frame
.Lnet_discover_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Lnet_discover_bad:
    mov     x0, #K18_NETRT_ERR_NOT_ACTIVE
    b       .Lnet_discover_return

// x0=runtime, x1=DHCP payload, x2=length, x3=IPv4 destination.
.Lnet_build_dhcp_frame:
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    add     x23, x19, #K18_NETRT_ST_MAC
    add     x24, x19, #K18_NETRT_ST_DMA_RECORDS
    ldr     x9, [x24, #56]
    ldr     w10, [x9, #K18_DMA_REC_OWNER]
    cbnz    w10, .Lnet_frame_busy
    add     x25, x19, #K18_NETRT_ST_TX_QUEUE
    ldrh    w10, [x25, #K18_VMIO_Q_OUTSTANDING]
    cbnz    w10, .Lnet_frame_busy
    cmn     w22, #1
    b.eq    .Lnet_frame_packet
    mov     x0, #K18_NETRT_ERR_DHCP
    b       .Lnet_frame_return
.Lnet_frame_packet:
    cmp     x21, #K18_DHCP_DISCOVER_BYTES
    b.eq    .Lnet_frame_size_ok
    cmp     x21, #K18_DHCP_REQUEST_BYTES
    b.ne    .Lnet_frame_bad
.Lnet_frame_size_ok:
    ldr     x0, [x24, #56]
    ldr     x26, [x0, #K18_DMA_REC_BASE]
    // Reinitialize the 12-byte virtio-net header for each frame.
    stp     xzr, xzr, [x26]
    str     xzr, [x26, #8]
    // UDP payload at frame offset 46; the builder enforces non-aliasing.
    add     x9, x26, #46
    adrp    x0, .Lnet_dhcp_ip_tuple
    add     x0, x0, :lo12:.Lnet_dhcp_ip_tuple
    mov     x1, #68
    mov     x2, #67
    mov     x3, x20
    mov     x4, x21
    mov     x5, x9
    add     x6, x21, #K18_UDP_HEADER_BYTES
    bl      k18_net_udp_build
    cbnz    x0, .Lnet_frame_packet_error
    add     x10, x21, #K18_UDP_HEADER_BYTES
    cmp     x1, x10
    b.ne    .Lnet_frame_bad
    // Broadcast Ethernet destination, then the actual configured device MAC.
    mov     x9, #0
.Lnet_frame_eth_dst:
    cmp     x9, #6
    b.hs    .Lnet_frame_eth_src
    mov     w10, #0xff
    add     x11, x26, #12
    strb    w10, [x11, x9]
    add     x9, x9, #1
    b       .Lnet_frame_eth_dst
.Lnet_frame_eth_src:
    mov     x9, #0
.Lnet_frame_copy_mac:
    cmp     x9, #6
    b.hs    .Lnet_frame_eth_type
    ldrb    w10, [x23, x9]
    add     x11, x26, #18
    strb    w10, [x11, x9]
    add     x9, x9, #1
    b       .Lnet_frame_copy_mac
.Lnet_frame_eth_type:
    mov     w10, #8
    strb    w10, [x26, #24]
    strb    wzr, [x26, #25]
    mov     w10, #0x45
    strb    w10, [x26, #26]
    strb    wzr, [x26, #27]
    add     w10, w21, #(20 + K18_UDP_HEADER_BYTES)
    lsr     w11, w10, #8
    strb    w11, [x26, #28]
    strb    w10, [x26, #29]
    strh    wzr, [x26, #30]
    strh    wzr, [x26, #32]
    mov     w10, #64
    strb    w10, [x26, #34]
    mov     w10, #17
    strb    w10, [x26, #35]
    strh    wzr, [x26, #36]
    strb    wzr, [x26, #38]
    strb    wzr, [x26, #39]
    strb    wzr, [x26, #40]
    strb    wzr, [x26, #41]
    mov     w10, #-1
    strb    w10, [x26, #42]
    strb    w10, [x26, #43]
    strb    w10, [x26, #44]
    strb    w10, [x26, #45]
    add     x0, x26, #26
    mov     x1, #20
    bl      k18_net_checksum
    cbnz    x1, .Lnet_frame_packet_error
    lsr     w10, w0, #8
    strb    w10, [x26, #36]
    strb    w0, [x26, #37]
    ldr     x0, [x24, #56]
    mov     x1, xzr
    mov     x2, #K18_DMA_PAGE_BYTES
    bl      k18_dma_for_device_read
    cbnz    x0, .Lnet_frame_dma_error
    ldr     x9, [x24, #24]
    ldr     x9, [x9, #K18_DMA_REC_BASE]
    str     x26, [x9]
    add     w10, w21, #54             // vnet + Ethernet + IPv4 + UDP.
    str     w10, [x9, #8]
    stp     wzr, wzr, [x9, #12]
    add     x11, x19, #K18_NETRT_ST_TX_CAPACITIES
    str     w10, [x11]
    mov     x0, x25
    mov     x1, xzr
    ldr     x3, [x24, #32]
    ldr     x2, [x3, #K18_DMA_REC_BASE]
    bl      k18_virtio_queue_submit
    cbnz    x0, .Lnet_frame_queue_error
    adrp    x0, k18_vmio_hw_transport_state
    add     x0, x0, :lo12:k18_vmio_hw_transport_state
    mov     x1, #1
    mov     x2, xzr
    mov     x3, xzr
    bl      k18_virtio_queue_notify
    cbnz    x0, .Lnet_frame_queue_error
    mov     x0, #K18_NETRT_OK
    b       .Lnet_frame_return
.Lnet_frame_busy:
    mov     x0, #K18_NETRT_ERR_QUEUE
    b       .Lnet_frame_return
.Lnet_frame_packet_error:
    mov     x0, #K18_NETRT_ERR_PACKET
    b       .Lnet_frame_return
.Lnet_frame_dma_error:
    mov     x0, #K18_NETRT_ERR_DMA
    b       .Lnet_frame_return
.Lnet_frame_queue_error:
    mov     x0, #K18_NETRT_ERR_QUEUE
    b       .Lnet_frame_return
.Lnet_frame_bad:
    mov     x0, #K18_NETRT_ERR_PACKET
.Lnet_frame_return:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret

// x0=state, x1=current tick, x2=finite work budget.
// Before Task 2 adds queue ownership, a proof-ready runtime reports
// NOT_ACTIVE and performs no MMIO or memory ownership transition.
.global k18_net_runtime_step
.type k18_net_runtime_step,%function
k18_net_runtime_step:
    adrp    x9, k18_net_runtime_state
    add     x9, x9, :lo12:k18_net_runtime_state
    cmp     x0, x9
    b.ne    .Lnet_step_state
    cbz     x2, .Lnet_step_budget
    cmp     x2, #K18_NETRT_MAX_STEP_BUDGET
    b.hi    .Lnet_step_budget
    ldr     x10, [x0, #K18_NETRT_ST_MAGIC]
    ldr     x11, =K18_NETRT_MAGIC
    cmp     x10, x11
    b.ne    .Lnet_step_state
    ldr     w10, [x0, #K18_NETRT_ST_VERSION]
    cmp     w10, #K18_NETRT_VERSION
    b.ne    .Lnet_step_state
    ldr     w10, [x0, #K18_NETRT_ST_STATUS]
    cmp     w10, #K18_NETRT_LEASE_BOUND
    b.eq    .Lnet_step_success
    cmp     w10, #K18_NETRT_DISABLED
    b.eq    .Lnet_step_disabled
    cmp     w10, #K18_NETRT_RUNNING
    b.ne    .Lnet_step_state
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    str     x20, [x19, #K18_NETRT_ST_NOW]
    mov     x22, xzr
.Lnet_step_loop:
    cmp     x22, x21
    b.hs    .Lnet_step_running
    tst     x22, #1
    b.ne    .Lnet_step_rx
    mov     x0, x19
    mov     x1, x20
    bl      .Lnet_step_poll_tx
    cbnz    x0, .Lnet_step_fail
    b       .Lnet_step_next
.Lnet_step_rx:
    mov     x0, x19
    mov     x1, x20
    bl      .Lnet_step_poll_rx
    cbnz    x0, .Lnet_step_fail
.Lnet_step_next:
    add     x22, x22, #1
    b       .Lnet_step_loop
.Lnet_step_running:
    ldrh    w9, [x19, #K18_NETRT_ST_TX_QUEUE + K18_VMIO_Q_OUTSTANDING]
    cbz     w9, 1f
    ldr     x10, [x19, #K18_NETRT_ST_IO_DEADLINE]
    sub     x11, x20, x10
    tbnz    x11, #63, 1f
    mov     x0, #K18_NETRT_ERR_TIMEOUT
    b       .Lnet_step_fail
1:
    mov     x0, #K18_NETRT_OK
    mov     x1, #K18_NETRT_RUNNING
    b       .Lnet_step_return
.Lnet_step_fail:
    // A fatal queue/transport error can leave the posted RX buffer device-
    // owned even when TX is idle. Use the same one-shot reset barrier as
    // lease loss; quiesce stores and returns the original runtime error.
    bl      k18_net_runtime_quiesce
    mov     x1, #K18_NETRT_DISABLED
.Lnet_step_return:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lnet_step_disabled:
    ldr     w11, [x0, #K18_NETRT_ST_ERROR]
    mov     x1, x10
    mov     x0, x11
    ret
.Lnet_step_success:
    str     x30, [sp, #-16]!
    bl      k18_net_runtime_lease_check
    ldr     x30, [sp], #16
    cbnz    x0, .Lnet_step_bound_expired
    mov     x0, #K18_NETRT_OK
    mov     x1, #K18_NETRT_LEASE_BOUND
    ret
.Lnet_step_bound_expired:
    mov     x1, #K18_NETRT_DISABLED
    ret
.Lnet_step_budget:
    mov     x0, #K18_NETRT_ERR_BUDGET
    mov     x1, xzr
    ret
.Lnet_step_state:
    mov     x0, #K18_NETRT_ERR_STATE
    mov     x1, xzr
    ret
.size k18_net_runtime_step, .-k18_net_runtime_step

// Refresh the public lease snapshot and stop ordinary network work one second
// before its absolute expiry. x0=runtime singleton, x1=current monotonic ticks.
.global k18_net_runtime_lease_check
.type k18_net_runtime_lease_check,%function
k18_net_runtime_lease_check:
    stp     x19, x20, [sp, #-32]!
    str     x30, [sp, #16]
    adrp    x9, k18_net_runtime_state
    add     x9, x9, :lo12:k18_net_runtime_state
    cmp     x0, x9
    b.ne    .Lnet_lease_arg
    mov     x19, x0
    mov     x20, x1
    ldr     x9, [x19, #K18_NETRT_ST_MAGIC]
    ldr     x10, =K18_NETRT_MAGIC
    cmp     x9, x10
    b.ne    .Lnet_lease_state
    ldr     w9, [x19, #K18_NETRT_ST_VERSION]
    cmp     w9, #K18_NETRT_VERSION
    b.ne    .Lnet_lease_state
    ldr     w9, [x19, #K18_NETRT_ST_STATUS]
    cmp     w9, #K18_NETRT_LEASE_BOUND
    b.ne    .Lnet_lease_state
    // A service turn may have started before cutoff. Use the later sample
    // so a stale caller cannot keep the old lease live or unblock TX.
    bl      k18_clock_read
    subs    x9, x0, x20
    csel    x20, x20, x0, mi
    add     x0, x19, #K18_NETRT_ST_DHCP_CLIENT
    mov     x1, x20
    add     x2, x19, #K18_NETRT_ST_LEASE
    bl      k18_dhcp_client_lease
    cbz     x0, .Lnet_lease_valid
    cmp     x0, #K18_DHCPC_TIMEOUT
    b.eq    .Lnet_lease_quiesce
    b       .Lnet_lease_bad_dhcp
.Lnet_lease_valid:
    // Derive cutoff from the active DHCP lease each time. A renewal ACK moves
    // ST_DEADLINE, and this refresh moves the cutoff forward with it.
    add     x9, x19, #K18_NETRT_ST_DHCP_CLIENT
    ldr     x10, [x9, #K18_DHCPC_ST_DEADLINE]
    ldr     w11, [x9, #K18_DHCPC_ST_TICK_HZ]
    cbz     w11, .Lnet_lease_bad_dhcp
    subs    x12, x10, x11            // One second before actual expiry.
    b.cs    .Lnet_lease_cutoff_ready
    mov     x12, xzr                 // Saturate very short leases at tick zero.
.Lnet_lease_cutoff_ready:
    str     x12, [x19, #K18_NETRT_ST_LEASE_CUTOFF]
    str     wzr, [x19, #K18_NETRT_ST_QUIESCE_RESET_RESULT]
    str     wzr, [x19, #K18_NETRT_ST_QUIESCE_RESET_ATTEMPTED]
    sub     x9, x20, x12
    tbnz    x9, #63, .Lnet_lease_ok
    b       .Lnet_lease_quiesce
.Lnet_lease_bad_dhcp:
    mov     w0, #K18_NETRT_ERR_DHCP
    b       .Lnet_lease_lost
.Lnet_lease_quiesce:
    mov     w0, #K18_NETRT_ERR_TIMEOUT
.Lnet_lease_lost:
    bl      k18_net_runtime_quiesce
    b       .Lnet_lease_return
.Lnet_lease_ok:
    mov     x0, #K18_NETRT_OK
    b       .Lnet_lease_return
.Lnet_lease_arg:
    mov     x0, #K18_NETRT_ERR_ARGUMENT
    b       .Lnet_lease_return
.Lnet_lease_state:
    mov     x0, #K18_NETRT_ERR_STATE
.Lnet_lease_return:
    ldr     x30, [sp, #16]
    ldp     x19, x20, [sp], #32
    ret
.size k18_net_runtime_lease_check, .-k18_net_runtime_lease_check

.equ .Lmaintenance_frame_bytes, (K18_ETH_HEADER_BYTES + 20 + K18_UDP_HEADER_BYTES + K18_DHCP_BOUND_REQUEST_BYTES)
.equ .Lmaintenance_frame_offset, 80
.equ .Lmaintenance_stack_bytes, (.Lmaintenance_frame_offset + ((.Lmaintenance_frame_bytes + 15) & -16))

// Poll the bound lease without borrowing RX. Service pending frames always
// get the slot first. Staging a DHCP request mutates the client, so do it
// only after route resolution and validated TX completion.
.global k18_net_runtime_maintenance
.type k18_net_runtime_maintenance,%function
k18_net_runtime_maintenance:
    stp     x29, x30, [sp, #-.Lmaintenance_stack_bytes]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      k18_net_runtime_lease_check
    cbnz    x0, .Lnet_maintenance_return
    cbnz    x21, .Lnet_maintenance_phase
    mov     x0, x19
    bl      .Lnet_reap_tx
    cbnz    x0, .Lnet_maintenance_fail
    mov     x0, x19
    bl      .Lnet_tx_slot
    mov     w21, w0
.Lnet_maintenance_phase:
    add     x22, x19, #K18_NETRT_ST_DHCP_CLIENT
    add     x24, x19, #K18_NETRT_ST_ARP_TARGET
    ldr     x9, [x22, #K18_DHCPC_ST_LEASE_START]
    sub     x9, x20, x9
    ldp     x10, x11, [x22, #K18_DHCPC_ST_T1_TICKS]
    cmp     x9, x11
    b.hs    .Lnet_maintenance_rebind
    cmp     x9, x10
    b.lo    .Lnet_maintenance_ok
    cbnz    x21, .Lnet_maintenance_ok
    ldr     w9, [x22, #K18_DHCPC_ST_REQUEST_SENT]
    cbz     w9, .Lnet_maintenance_route
    ldr     x9, [x22, #K18_DHCPC_ST_RETRY_AT]
    sub     x9, x20, x9
    tbnz    x9, #63, .Lnet_maintenance_ok
.Lnet_maintenance_route:
    mov     x0, x19
    bl      .Lnet_renewal_target
    cbz     w0, .Lnet_maintenance_ok
    ldr     w9, [x24]
    cmp     w9, w0
    b.eq    .Lnet_maintenance_neighbor
    stp     xzr, xzr, [x24]
    str     xzr, [x24, #K18_NETRT_ST_ARP_MAC - K18_NETRT_ST_ARP_TARGET]
    str     w0, [x24]
.Lnet_maintenance_neighbor:
    add     x23, x19, #K18_NETRT_ST_ARP_MAC
    ldr     x9, [x23]
    cbnz    x9, .Lnet_maintenance_request
    ldr     w9, [x19, #K18_NETRT_ST_ARP_ATTEMPTS]
    cmp     w9, #K18_NETRT_ARP_MAX_ATTEMPTS
    b.hs    .Lnet_maintenance_ok
    cbz     w9, .Lnet_maintenance_probe
    ldr     x9, [x19, #K18_NETRT_ST_ARP_RETRY_AT]
    sub     x9, x20, x9
    tbnz    x9, #63, .Lnet_maintenance_ok
.Lnet_maintenance_probe:
    ldr     x9, [x22, #K18_DHCPC_ST_LEASE_START]
    ldr     x10, [x22, #K18_DHCPC_ST_T2_TICKS]
    add     x21, x9, x10
    str     x21, [sp, #64]
    bl      k18_clock_read
    sub     x9, x0, x21
    tbz     x9, #63, .Lnet_maintenance_probe_late
    mov     x0, x19
    add     x1, sp, #.Lmaintenance_frame_offset
    bl      .Lnet_maintenance_arp_frame
    cbnz    x0, .Lnet_maintenance_packet
    mov     x2, #(K18_ETH_HEADER_BYTES + K18_ARP_PACKET_BYTES)
    mov     x0, x19
    add     x1, sp, #.Lmaintenance_frame_offset
    mov     x3, x20
    add     x4, sp, #64
    bl      .Lnet_tx_submit_until
    cmp     x0, #K18_NETRT_TX_DEFERRED
    b.eq    .Lnet_maintenance_arp_end
    cbnz    x0, .Lnet_maintenance_fail
    // Measure the spacing from the actual publication, not the turn start.
    bl      k18_clock_read
    ldr     w9, [x19, #K18_NETRT_ST_TICK_HZ]
    lsr     w9, w9, #2
    cmp     w9, #0
    csinc   w9, w9, wzr, ne
    add     x9, x0, x9
    str     x9, [x19, #K18_NETRT_ST_ARP_RETRY_AT]
    ldr     w9, [x19, #K18_NETRT_ST_ARP_ATTEMPTS]
    add     w9, w9, #1
    str     w9, [x19, #K18_NETRT_ST_ARP_ATTEMPTS]
    b       .Lnet_maintenance_ok
.Lnet_maintenance_probe_late:
    // Even if T2 elapsed while preparing this turn, enforce lease cutoff.
    mov     x1, x0
    mov     x0, x19
    bl      k18_net_runtime_lease_check
    cbnz    x0, .Lnet_maintenance_return
.Lnet_maintenance_arp_end:
    stp     xzr, xzr, [x24]
    str     xzr, [x19, #K18_NETRT_ST_ARP_MAC]
    b       .Lnet_maintenance_ok
.Lnet_maintenance_rebind:
    // Disable ARP before RX can consume a late reply, including while a
    // pending TCP frame prevents the DHCP client from emitting T2.
    stp     xzr, xzr, [x24]
    str     xzr, [x19, #K18_NETRT_ST_ARP_MAC]
    cbnz    x21, .Lnet_maintenance_ok
    adrp    x23, .Lnet_broadcast_mac
    add     x23, x23, :lo12:.Lnet_broadcast_mac
.Lnet_maintenance_request:
    mov     x0, x22
    mov     x1, x20
    add     x2, x19, #K18_NETRT_ST_DHCP_PAYLOAD
    mov     x3, #K18_NETRT_ST_DHCP_PAYLOAD_BYTES
    bl      k18_dhcp_client_next_tx
    cmp     x0, #K18_DHCPC_EMPTY
    b.eq    .Lnet_maintenance_ok
    cbnz    x0, .Lnet_maintenance_dhcp_error
    cmp     x1, #K18_DHCP_BOUND_REQUEST_BYTES
    b.ne    .Lnet_maintenance_packet
    mov     w3, w2
    mov     x2, x1
    mov     x0, x19
    add     x1, sp, #.Lmaintenance_frame_offset
    mov     x4, x23
    bl      .Lnet_maintenance_dhcp_frame
    cbnz    x0, .Lnet_maintenance_packet
    mov     x0, x19
    add     x1, sp, #.Lmaintenance_frame_offset
    mov     x2, #.Lmaintenance_frame_bytes
    mov     x3, x20
    bl      k18_net_runtime_tx_submit
    cbnz    x0, .Lnet_maintenance_fail
.Lnet_maintenance_ok:
    mov     x0, #K18_NETRT_OK
    b       .Lnet_maintenance_return
.Lnet_maintenance_dhcp_error:
    mov     x0, #K18_NETRT_ERR_DHCP
    b       .Lnet_maintenance_fail
.Lnet_maintenance_packet:
    mov     x0, #K18_NETRT_ERR_PACKET
.Lnet_maintenance_fail:
    bl      k18_net_runtime_quiesce
.Lnet_maintenance_return:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #.Lmaintenance_stack_bytes
    ret
.size k18_net_runtime_maintenance, .-k18_net_runtime_maintenance

// x0=runtime -> w0=wire-order next-hop IPv4, or zero if missing/unusable.
.Lnet_renewal_target:
    add     x9, x0, #K18_NETRT_ST_LEASE
    ldr     w10, [x9, #K18_DHCP_OUT_YIADDR]
    ldp     w0, w11, [x9, #K18_DHCP_OUT_SERVER]
    cbz     w11, .Lnet_renewal_no_route // No subnet mask was supplied.
    eor     w12, w0, w10
    tst     w12, w11
    b.eq    .Lnet_renewal_unicast
    ldr     w0, [x9, #K18_DHCP_OUT_ROUTER]
    eor     w12, w0, w10
    tst     w12, w11
    b.ne    .Lnet_renewal_no_route
.Lnet_renewal_unicast:
    uxtb    w9, w0
    cbz     w9, .Lnet_renewal_no_route
    cmp     w9, #127
    b.eq    .Lnet_renewal_no_route
    cmp     w9, #224
    b.hs    .Lnet_renewal_no_route
    cmp     w0, w10
    b.eq    .Lnet_renewal_no_route
    mvn     w11, w11
    rev     w9, w11
    add     w12, w9, #1
    tst     w9, w12
    b.ne    .Lnet_renewal_no_route
    // With at least two host bits, neither subnet endpoint is a host.
    cmp     w9, #3
    b.lo    .Lnet_renewal_route
    and     w9, w0, w11
    cbz     w9, .Lnet_renewal_no_route
    cmp     w9, w11
    b.eq    .Lnet_renewal_no_route
.Lnet_renewal_route:
    ret
.Lnet_renewal_no_route:
    mov     w0, #0
    ret

// x0=runtime, x1=42-byte scratch frame -> x0=packet build status.
.Lnet_maintenance_arp_frame:
    stp     x19, x20, [sp, #-32]!
    str     x30, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x0, x20
    mov     x1, #K18_ETH_HEADER_BYTES
    mov     x2, #0x0806
    adrp    x3, .Lnet_broadcast_mac
    add     x3, x3, :lo12:.Lnet_broadcast_mac
    add     x4, x19, #K18_NETRT_ST_MAC
    bl      k18_net_eth_write
    cbnz    x0, .Lnet_maintenance_arp_frame_done
    add     x0, x20, #K18_ETH_HEADER_BYTES
    mov     x1, #K18_ARP_PACKET_BYTES
    mov     x2, #1
    add     x3, x19, #K18_NETRT_ST_MAC
    add     x4, x19, #K18_NETRT_ST_LEASE + K18_DHCP_OUT_YIADDR
    adrp    x5, .Lnet_zero_mac
    add     x5, x5, :lo12:.Lnet_zero_mac
    add     x6, x19, #K18_NETRT_ST_ARP_TARGET
    bl      k18_net_arp_write
.Lnet_maintenance_arp_frame_done:
    ldr     x30, [sp, #16]
    ldp     x19, x20, [sp], #32
    ret

// x0=runtime, x1=scratch frame, x2=bound payload length, w3=destination IP,
// x4=destination MAC. Keep UDP pseudoheader and IPv4 header addresses equal.
.Lnet_maintenance_dhcp_frame:
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x4
    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    ldr     w9, [x19, #K18_NETRT_ST_LEASE + K18_DHCP_OUT_YIADDR]
    str     w9, [sp, #64 + K18_NET_IP_OUT_SOURCE]
    str     w3, [sp, #64 + K18_NET_IP_OUT_DEST]
    mov     w10, #0x1104            // IPv4, UDP.
    strh    w10, [sp, #64]
    stp     w9, w3, [sp, #128]
    stp     xzr, xzr, [sp, #136]
    add     w9, w21, #(20 + K18_UDP_HEADER_BYTES)
    strh    w9, [sp, #128 + K18_IPV4_BUILD_TOTAL]
    mov     w9, #0x1140            // TTL 64, UDP protocol.
    strh    w9, [sp, #128 + K18_IPV4_BUILD_TTL]
    mov     x0, x20
    mov     x1, #K18_ETH_HEADER_BYTES
    mov     x2, #0x0800
    mov     x3, x22
    add     x4, x19, #K18_NETRT_ST_MAC
    bl      k18_net_eth_write
    cbnz    x0, .Lnet_maintenance_dhcp_frame_done
    add     x0, x20, #K18_ETH_HEADER_BYTES
    mov     x1, #20
    add     x2, sp, #128
    bl      k18_net_ipv4_write
    cbnz    x0, .Lnet_maintenance_dhcp_frame_done
    add     x0, sp, #64
    mov     x1, #68
    mov     x2, #67
    add     x3, x19, #K18_NETRT_ST_DHCP_PAYLOAD
    mov     x4, x21
    add     x5, x20, #(K18_ETH_HEADER_BYTES + 20)
    add     x6, x21, #K18_UDP_HEADER_BYTES
    bl      k18_net_udp_build
.Lnet_maintenance_dhcp_frame_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret

// x0=runtime, x1=parsed ARP, x2=parsed Ethernet from the service RX borrow.
.global k18_net_runtime_arp_input
.type k18_net_runtime_arp_input,%function
k18_net_runtime_arp_input:
    ldr     w9, [x0, #K18_NETRT_ST_ARP_ATTEMPTS]
    cbz     w9, .Lnet_arp_input_done
    ldr     x9, [x0, #K18_NETRT_ST_ARP_MAC]
    cbnz    x9, .Lnet_arp_input_done
    ldrh    w9, [x1, #K18_ARP_OUT_OPCODE]
    cmp     w9, #2
    b.ne    .Lnet_arp_input_done
    ldr     w9, [x0, #K18_NETRT_ST_ARP_TARGET]
    ldr     w10, [x1, #K18_ARP_OUT_SPA]
    cmp     w9, w10
    b.ne    .Lnet_arp_input_done
    // The outstanding target was already checked as a unicast host address.
    ldr     w9, [x0, #K18_NETRT_ST_LEASE + K18_DHCP_OUT_YIADDR]
    ldrh    w10, [x1, #K18_ARP_OUT_TPA]
    ldrh    w11, [x1, #K18_ARP_OUT_TPA + 2]
    orr     w10, w10, w11, lsl #16
    cmp     w9, w10
    b.ne    .Lnet_arp_input_done
    ldr     w9, [x0, #K18_NETRT_ST_MAC]
    ldrh    w10, [x0, #K18_NETRT_ST_MAC + 4]
    ldr     w11, [x1, #K18_ARP_OUT_THA]
    ldrh    w12, [x1, #K18_ARP_OUT_THA + 4]
    cmp     w9, w11
    ccmp    w10, w12, #0, eq
    b.ne    .Lnet_arp_input_done
    ldr     w11, [x2, #K18_ETH_OUT_DST]
    ldrh    w12, [x2, #K18_ETH_OUT_DST + 4]
    cmp     w9, w11
    ccmp    w10, w12, #0, eq
    b.ne    .Lnet_arp_input_done
    ldrh    w11, [x1, #K18_ARP_OUT_SHA]
    ldrh    w12, [x1, #K18_ARP_OUT_SHA + 2]
    orr     w11, w11, w12, lsl #16
    ldrh    w12, [x1, #K18_ARP_OUT_SHA + 4]
    cmp     w9, w11
    ccmp    w10, w12, #0, eq
    b.eq    .Lnet_arp_input_done
    ldrh    w9, [x2, #K18_ETH_OUT_SRC]
    ldrh    w10, [x2, #K18_ETH_OUT_SRC + 2]
    orr     w9, w9, w10, lsl #16
    ldrh    w10, [x2, #K18_ETH_OUT_SRC + 4]
    cmp     w9, w11
    ccmp    w10, w12, #0, eq
    b.ne    .Lnet_arp_input_done
    // The service rejected zero and multicast Ethernet sources.
    orr     x11, x11, x12, lsl #32
    str     x11, [x0, #K18_NETRT_ST_ARP_MAC]
.Lnet_arp_input_done:
    ret
.size k18_net_runtime_arp_input, .-k18_net_runtime_arp_input

// Stop all future submissions on a terminal error. The RX descriptor remains
// device-owned even when TX is idle, so every terminal stop requires a bounded
// whole-device reset attempt. In either outcome it preserves DMA provenance.
// w0=runtime error -> w0=runtime error.
.global k18_net_runtime_quiesce
.hidden k18_net_runtime_quiesce
.type k18_net_runtime_quiesce,%function
k18_net_runtime_quiesce:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    adrp    x19, k18_net_runtime_state
    add     x19, x19, :lo12:k18_net_runtime_state
    ldr     w9, [x19, #K18_NETRT_ST_RECOVERY_LOCKED]
    cbnz    w9, .Lnet_quiesce_done
    ldr     w9, [x19, #K18_NETRT_ST_QUIESCE_RESET_ATTEMPTED]
    cbnz    w9, .Lnet_quiesce_done
    mov     w9, #K18_NETRT_DISABLED
    str     w9, [x19, #K18_NETRT_ST_STATUS]
    str     wzr, [x19, #K18_NETRT_ST_DRIVER_OK]
    str     w0, [x19, #K18_NETRT_ST_ERROR]
    stp     xzr, xzr, [x19, #K18_NETRT_ST_LEASE]
    stp     xzr, xzr, [x19, #K18_NETRT_ST_LEASE + 16]
    str     xzr, [x19, #K18_NETRT_ST_LEASE_CUTOFF]
    str     wzr, [x19, #K18_NETRT_ST_QUIESCE_RESET_RESULT]
    mov     w9, #1
    str     w9, [x19, #K18_NETRT_ST_QUIESCE_RESET_ATTEMPTED]
    ldr     w10, [x19, #K18_NETRT_ST_TICK_HZ]
    mov     x11, #10                 // Bounded reset deadline: 100 ms.
    udiv    x20, x10, x11
    cbnz    x20, 1f
    mov     x20, #1
1:
    adrp    x0, k18_vmio_hw_transport_state
    add     x0, x0, :lo12:k18_vmio_hw_transport_state
    mov     x1, x20
    bl      k18_virtio_mmio_reset
    str     w0, [x19, #K18_NETRT_ST_QUIESCE_RESET_RESULT]
.Lnet_quiesce_done:
    ldr     w0, [x19, #K18_NETRT_ST_ERROR]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.size k18_net_runtime_quiesce, .-k18_net_runtime_quiesce

#if defined(K18_SMP_PRODUCT_ROUTE_CANDIDATE) && defined(K18_SMP_WORKER_ASSIGNMENT)
// Product recovery is synchronous but bounded: admission closes, both workers
// and every queue/client owner quiesce, reset is confirmed, the dispatcher is
// rekeyed, a fresh DMA bank is attached, and DHCP is polled to a fresh ACK.
// Service/TLS state and worker resume remain with the HTTPS owner so it can
// rebuild them before opening either ingress gate.
.global k18_net_runtime_recover
.hidden k18_net_runtime_recover
.type k18_net_runtime_recover,%function
k18_net_runtime_recover:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    str     x25, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    adrp    x9, k18_net_runtime_state
    add     x9, x9, :lo12:k18_net_runtime_state
    cmp     x19, x9
    b.ne    .Lrecover_argument
    k18_require_cpu0 .Lrecover_state
    ldr     x9, [x19, #K18_NETRT_ST_MAGIC]
    ldr     x10, =K18_NETRT_MAGIC
    cmp     x9, x10
    b.ne    .Lrecover_state
    ldr     w9, [x19, #K18_NETRT_ST_VERSION]
    cmp     w9, #K18_NETRT_VERSION
    b.ne    .Lrecover_state
    ldr     w9, [x19, #K18_NETRT_ST_STATUS]
    cmp     w9, #K18_NETRT_RUNNING
    b.eq    .Lrecover_active
    cmp     w9, #K18_NETRT_LEASE_BOUND
    b.ne    .Lrecover_state
.Lrecover_active:
    ldr     w9, [x19, #K18_NETRT_ST_DMA_EPOCH]
    cmp     w9, #1
    b.ne    .Lrecover_state
    ldr     w9, [x19, #K18_NETRT_ST_QUIESCE_RESET_ATTEMPTED]
    cbnz    w9, .Lrecover_state
    ldr     w9, [x19, #K18_NETRT_ST_RECOVERY_LOCKED]
    cbnz    w9, .Lrecover_state
    ldr     w9, [x19, #K18_NETRT_ST_DRIVER_OK]
    cmp     w9, #1
    b.ne    .Lrecover_state
    adrp    x21, k18_net_smp_product_state
    add     x21, x21, :lo12:k18_net_smp_product_state
    ldr     x9, [x21, #K18_NET_SMP_PRODUCT_MAGIC_OFF]
    ldr     x10, =K18_NET_SMP_PRODUCT_MAGIC
    cmp     x9, x10
    b.ne    .Lrecover_state
    ldr     w9, [x21, #K18_NET_SMP_PRODUCT_VERSION_OFF]
    cmp     w9, #K18_NET_SMP_PRODUCT_VERSION
    b.ne    .Lrecover_state
    ldr     x22, [x21, #K18_NET_SMP_PRODUCT_QGEN_OFF]
    cbz     x22, .Lrecover_state
    cmn     x22, #1
    b.eq    .Lrecover_state

    // The coordinator closes both admission gates and proves all old owners
    // quiescent before this routine touches the virtio reset register.
    mov     x0, x22
    bl      k18_net_smp_product_pause
    cbnz    x0, .Lrecover_coordinator_fail
    mov     w9, #K18_NETRT_DISABLED
    str     w9, [x19, #K18_NETRT_ST_STATUS]
    str     wzr, [x19, #K18_NETRT_ST_DRIVER_OK]
    stp     xzr, xzr, [x19, #K18_NETRT_ST_LEASE]
    stp     xzr, xzr, [x19, #K18_NETRT_ST_LEASE + 16]
    str     xzr, [x19, #K18_NETRT_ST_LEASE_CUTOFF]
    add     x9, x19, #K18_NETRT_ST_ARP_TARGET
    stp     xzr, xzr, [x9]
    add     x9, x19, #K18_NETRT_ST_ARP_RETRY_AT
    stp     xzr, xzr, [x9]
    str     xzr, [x19, #K18_NETRT_ST_ARP_MAC]

    // Exactly one bounded reset attempt is allowed for this recovery epoch.
    mov     w9, #1
    str     w9, [x19, #K18_NETRT_ST_QUIESCE_RESET_ATTEMPTED]
    str     wzr, [x19, #K18_NETRT_ST_QUIESCE_RESET_RESULT]
    ldr     w9, [x19, #K18_NETRT_ST_TICK_HZ]
    mov     x10, #10
    udiv    x1, x9, x10
    cbnz    x1, 1f
    mov     x1, #1
1:  adrp    x0, k18_vmio_hw_transport_state
    add     x0, x0, :lo12:k18_vmio_hw_transport_state
    bl      k18_virtio_mmio_reset
    str     w0, [x19, #K18_NETRT_ST_QUIESCE_RESET_RESULT]
    cbnz    x0, .Lrecover_reset_fail

    // Batch-abort old client contexts and monotonically advance every queue
    // endpoint before publishing or activating a replacement DMA bank.
    mov     x0, x22
    bl      k18_net_smp_product_rekey
    cbnz    x0, .Lrecover_rekey_fail
    mov     x23, x1
    cbz     x23, .Lrecover_rekey_fail
    ldr     w9, [x19, #K18_NETRT_ST_DMA_EPOCH]
    cmp     w9, #1
    b.ne    .Lrecover_state_fail
    mov     x0, x19
    bl      k18_net_runtime_attach_epoch
    cbnz    x0, .Lrecover_attach_fail

    mov     w9, #K18_NETRT_RUNNING
    str     w9, [x19, #K18_NETRT_ST_STATUS]
    str     wzr, [x19, #K18_NETRT_ST_ERROR]
    // Use an absolute recovery deadline independent of later DHCP retransmit
    // scheduling, plus a separate fixed iteration ceiling.
    bl      k18_clock_read
    ldr     w9, [x19, #K18_NETRT_ST_TICK_HZ]
    mov     x10, #10
    umull   x11, w9, w10
    adds    x11, x0, x11
    b.cs    .Lrecover_deadline_fail
    str     x11, [sp, #72]
    ldr     x25, =K18_NETRT_RECOVERY_MAX_POLLS
.Lrecover_dhcp_poll:
    subs    x25, x25, #1
    b.eq    .Lrecover_deadline_fail
    bl      k18_clock_read
    mov     x24, x0
    ldr     x9, [sp, #72]
    sub     x10, x24, x9
    tbnz    x10, #63, 1f
    b       .Lrecover_deadline_fail
1:
    mov     x0, x19
    mov     x1, x24
    mov     x2, #64
    bl      k18_net_runtime_step
    cbnz    x0, .Lrecover_dhcp_fail
    cmp     x1, #K18_NETRT_LEASE_BOUND
    b.eq    .Lrecover_dhcp_success
    cmp     x1, #K18_NETRT_RUNNING
    b.ne    .Lrecover_dhcp_fail
    b       .Lrecover_dhcp_poll
.Lrecover_dhcp_success:
    str     wzr, [x19, #K18_NETRT_ST_QUIESCE_RESET_RESULT]
    str     wzr, [x19, #K18_NETRT_ST_QUIESCE_RESET_ATTEMPTED]
    mov     x0, #K18_NETRT_OK
    mov     x1, x23                 // new dispatcher/product generation
    b       .Lrecover_return

.Lrecover_deadline_fail:
    mov     x0, #K18_NETRT_ERR_TIMEOUT
    b       .Lrecover_dhcp_fail_code

.Lrecover_coordinator_fail:
    mov     w10, #1
    str     w10, [x19, #K18_NETRT_ST_RECOVERY_LOCKED]
    mov     w9, #K18_NETRT_ERR_RECOVERY
    str     w9, [x19, #K18_NETRT_ST_ERROR]
    mov     w10, #K18_NETRT_DISABLED
    str     w10, [x19, #K18_NETRT_ST_STATUS]
    str     wzr, [x19, #K18_NETRT_ST_DRIVER_OK]
    stp     xzr, xzr, [x19, #K18_NETRT_ST_LEASE]
    stp     xzr, xzr, [x19, #K18_NETRT_ST_LEASE + 16]
    str     xzr, [x19, #K18_NETRT_ST_LEASE_CUTOFF]
    mov     x0, #K18_NETRT_ERR_RECOVERY
    mov     x1, xzr
    b       .Lrecover_return
.Lrecover_reset_fail:
    mov     w9, #K18_NETRT_ERR_RECOVERY
    b       .Lrecover_failed
.Lrecover_rekey_fail:
    mov     w9, #K18_NETRT_ERR_RECOVERY
    b       .Lrecover_failed
.Lrecover_state_fail:
    mov     w9, #K18_NETRT_ERR_RECOVERY
    b       .Lrecover_failed
.Lrecover_attach_fail:
    mov     w9, #K18_NETRT_ERR_RECOVERY
    b       .Lrecover_failed
.Lrecover_dhcp_fail:
    mov     w9, w0
    cbnz    w9, .Lrecover_failed
    mov     w9, #K18_NETRT_ERR_RECOVERY
    b       .Lrecover_failed
.Lrecover_dhcp_fail_code:
    mov     w9, w0
.Lrecover_failed:
    // The original and replacement DMA banks stay pinned. If replacement
    // queues reached DRIVER_OK, make one bounded cleanup reset before leaving.
    str     w9, [sp, #72]
    mov     w10, #1
    str     w10, [x19, #K18_NETRT_ST_RECOVERY_LOCKED]
    ldr     w10, [x19, #K18_NETRT_ST_DRIVER_OK]
    cbz     w10, 2f
    ldr     w10, [x19, #K18_NETRT_ST_TICK_HZ]
    mov     x11, #10
    udiv    x1, x10, x11
    cbnz    x1, 3f
    mov     x1, #1
3:  adrp    x0, k18_vmio_hw_transport_state
    add     x0, x0, :lo12:k18_vmio_hw_transport_state
    bl      k18_virtio_mmio_reset
    str     w0, [x19, #K18_NETRT_ST_QUIESCE_RESET_RESULT]
2:  mov     w10, #K18_NETRT_DISABLED
    str     w10, [x19, #K18_NETRT_ST_STATUS]
    str     wzr, [x19, #K18_NETRT_ST_DRIVER_OK]
    stp     xzr, xzr, [x19, #K18_NETRT_ST_LEASE]
    stp     xzr, xzr, [x19, #K18_NETRT_ST_LEASE + 16]
    str     xzr, [x19, #K18_NETRT_ST_LEASE_CUTOFF]
    ldr     w9, [sp, #72]
    str     w9, [x19, #K18_NETRT_ST_ERROR]
    mov     x0, #K18_NETRT_ERR_RECOVERY
    mov     x1, xzr
    b       .Lrecover_return
.Lrecover_argument:
    mov     x0, #K18_NETRT_ERR_ARGUMENT
    mov     x1, xzr
    b       .Lrecover_return
.Lrecover_state:
    mov     x0, #K18_NETRT_ERR_STATE
    mov     x1, xzr
.Lrecover_return:
    ldr     x25, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.size k18_net_runtime_recover, .-k18_net_runtime_recover
#endif

// Acquisition may emit a retry only after the shared TX slot is available.
.Lnet_step_poll_tx:
    stp     x19, x20, [sp, #-32]!
    str     x30, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      .Lnet_reap_tx
    cbnz    x0, .Lnet_poll_return
    mov     x0, x19
    bl      .Lnet_tx_slot
    cbnz    x0, .Lnet_poll_success
    add     x0, x19, #K18_NETRT_ST_DHCP_CLIENT
    mov     x1, x20
    add     x2, x19, #K18_NETRT_ST_DHCP_PAYLOAD
    mov     x3, #K18_DHCP_REQUEST_BYTES
    bl      k18_dhcp_client_next_tx
    cmp     x0, #K18_DHCPC_EMPTY
    b.eq    .Lnet_poll_success
    cmp     x0, #K18_DHCPC_TIMEOUT
    b.eq    .Lnet_poll_timeout
    cbnz    x0, .Lnet_poll_dhcp_fail
    mov     x3, x2
    mov     x2, x1
    add     x1, x19, #K18_NETRT_ST_DHCP_PAYLOAD
    mov     x0, x19
    bl      .Lnet_build_dhcp_frame
    cbnz    x0, .Lnet_poll_return
    mov     x9, #10
    ldr     w10, [x19, #K18_NETRT_ST_TICK_HZ]
    umull   x11, w10, w9
    add     x11, x20, x11
    str     x11, [x19, #K18_NETRT_ST_IO_DEADLINE]
.Lnet_poll_success:
    mov     x0, #K18_NETRT_OK
    b       .Lnet_poll_return
.Lnet_poll_timeout:
    mov     x0, #K18_NETRT_ERR_TIMEOUT
    b       .Lnet_poll_return
.Lnet_poll_dhcp_fail:
    mov     x0, #K18_NETRT_ERR_DHCP
.Lnet_poll_return:
    ldr     x30, [sp, #16]
    ldp     x19, x20, [sp], #32
    ret

// Check descriptor zero and the packet page after a validated reap.
// x0=runtime -> w0=zero if available, nonzero if busy.
.Lnet_tx_slot:
    ldrh    w9, [x0, #K18_NETRT_ST_TX_QUEUE + K18_VMIO_Q_OUTSTANDING]
    ldr     x10, [x0, #K18_NETRT_ST_TX_QUEUE + K18_VMIO_Q_OWNERS]
    ldrb    w10, [x10]
    ldr     x11, [x0, #K18_NETRT_ST_DMA_RECORDS + 56]
    ldr     w11, [x11, #K18_DMA_REC_OWNER]
    orr     w9, w9, w10
    orr     w0, w9, w11
    ret

// Poll one used ring exactly once. Observe used.idx, then acquire after an
// advance before reading the device-written element. Invalid completions
// leave the DMA page unavailable. x0=runtime -> x0=K18_NETRT_*.
.Lnet_reap_tx:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    add     x20, x19, #K18_NETRT_ST_TX_QUEUE
    add     x21, x19, #K18_NETRT_ST_DMA_RECORDS
    ldr     x22, [x21, #40]
    ldr     x23, [x22, #K18_DMA_REC_BASE]
    ldrh    w24, [x23, #2]
    ldrh    w9, [x20, #K18_VMIO_Q_LAST_USED]
    cmp     w24, w9
    b.eq    .Lnet_reap_ok
    mov     x0, x22
    mov     x1, xzr
    mov     x2, #K18_DMA_PAGE_BYTES
    bl      k18_dma_shared_read_acquire
    cbnz    x0, .Lnet_reap_dma_fail
    ldrh    w9, [x20, #K18_VMIO_Q_LAST_USED]
    ldrh    w10, [x20, #K18_VMIO_Q_SIZE]
    sub     w11, w10, #1
    and     w11, w9, w11
    add     x12, x23, #4
    add     x12, x12, x11, lsl #3
    ldr     w13, [x12]
    ldr     w14, [x12, #4]
    cbnz    w14, .Lnet_reap_queue_fail // The device only reads TX buffers.
    mov     x0, x20
    mov     x1, x24
    mov     x2, x13
    mov     x3, x14
    bl      k18_virtio_queue_complete
    cbnz    x0, .Lnet_reap_queue_fail
    ldr     x0, [x21, #56]           // TX packet DMA record.
    bl      k18_dma_device_read_done
    cbnz    x0, .Lnet_reap_dma_fail
.Lnet_reap_ok:
    mov     x0, #K18_NETRT_OK
    b       .Lnet_reap_return
.Lnet_reap_queue_fail:
    mov     x0, #K18_NETRT_ERR_QUEUE
    b       .Lnet_reap_return
.Lnet_reap_dma_fail:
    mov     x0, #K18_NETRT_ERR_DMA
.Lnet_reap_return:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

// During DHCP acquisition the shared Ethernet link can carry unrelated or
// stale frames. Drop those only after the used-ring entry and DMA ownership
// have been validated, then rearm the sole RX descriptor exactly once.
.Lnet_step_poll_rx:
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0
    add     x20, x19, #K18_NETRT_ST_RX_QUEUE
    mov     x27, x20
    add     x21, x19, #K18_NETRT_ST_DMA_RECORDS
    ldr     x22, [x21, #16]
    ldr     x23, [x22, #K18_DMA_REC_BASE]
    ldrh    w24, [x23, #2]
    ldrh    w9, [x20, #K18_VMIO_Q_LAST_USED]
    cmp     w24, w9
    b.eq    .Lnet_poll_rx_success
    mov     x0, x22
    mov     x1, xzr
    mov     x2, #K18_DMA_PAGE_BYTES
    bl      k18_dma_shared_read_acquire
    cbnz    x0, .Lnet_poll_rx_dma_fail
    ldrh    w9, [x20, #K18_VMIO_Q_LAST_USED]
    ldrh    w10, [x20, #K18_VMIO_Q_SIZE]
    sub     w11, w10, #1
    and     w11, w9, w11
    add     x12, x23, #4
    add     x12, x12, x11, lsl #3
    ldr     w13, [x12]
    ldr     w25, [x12, #4]           // Preserve used length across both calls.
    mov     x0, x27
    mov     x1, x24
    mov     x2, x13
    mov     x3, x25
    bl      k18_virtio_queue_complete
    cbnz    x0, .Lnet_poll_rx_queue_fail
    ldr     x26, [x21, #48]          // RX packet DMA record.
    mov     x0, x26
    mov     x1, xzr
    mov     x2, #K18_DMA_PAGE_BYTES
    bl      k18_dma_for_cpu_read
    cbnz    x0, .Lnet_poll_rx_dma_fail
    cmp     x25, #12
    b.ls    .Lnet_poll_rx_packet_fail
    ldr     x9, [x26, #K18_DMA_REC_BASE]
    ldrh    w10, [x9, #10]           // Full little-endian num_buffers field.
    cmp     w10, #1
    b.ne    .Lnet_poll_rx_packet_fail
    ldrb    w10, [x9]
    cbnz    w10, .Lnet_poll_rx_packet_fail // no checksum/offload flags.
    ldrb    w10, [x9, #1]
    cbnz    w10, .Lnet_poll_rx_packet_fail // no GSO.
    add     x20, sp, #96             // Ethernet snapshot (14 bytes).
    add     x21, sp, #112            // IPv4 view (64 bytes).
    add     x22, sp, #176            // UDP view (24 bytes).
    add     x23, sp, #200            // Lease output (32 bytes).
    add     x0, x9, #12
    sub     x1, x25, #12
    mov     x2, x20
    bl      k18_net_eth_parse
    cbnz    x0, .Lnet_poll_rx_packet_fail
    ldrh    w10, [x20, #K18_ETH_OUT_TYPE]
    cmp     w10, #0x0800
    b.ne    .Lnet_poll_rx_packet_fail
    // The Ethernet parser may clobber x9; reload the packet base from the
    // already validated DMA record before passing the IPv4 view.
    ldr     x9, [x26, #K18_DMA_REC_BASE]
    add     x0, x9, #26             // Ethernet + fixed IPv4 header.
    sub     x1, x25, #26
    mov     x2, x21
    bl      k18_net_ipv4_parse
    cbnz    x0, .Lnet_poll_rx_packet_fail
    ldrb    w10, [x21, #K18_NET_IP_OUT_PROTOCOL]
    cmp     w10, #17
    b.ne    .Lnet_poll_rx_packet_fail
    add     x0, x21, #0
    ldr     x1, [x21, #K18_NET_IP_OUT_PAYLOAD]
    mov     x2, x22
    bl      k18_net_udp_parse
    cbnz    x0, .Lnet_poll_rx_packet_fail
    ldrh    w10, [x22, #K18_UDP_OUT_SOURCE_PORT]
    cmp     w10, #67
    b.ne    .Lnet_poll_rx_packet_fail
    ldrh    w10, [x22, #K18_UDP_OUT_DEST_PORT]
    cmp     w10, #68
    b.ne    .Lnet_poll_rx_packet_fail
    add     x0, x19, #K18_NETRT_ST_DHCP_CLIENT
    ldr     x1, [x22, #K18_UDP_OUT_PAYLOAD]
    ldr     x2, [x22, #K18_UDP_OUT_PAYLOAD_LEN]
    ldr     x3, [x19, #K18_NETRT_ST_NOW]
    bl      k18_dhcp_client_input
    cbz     x0, .Lnet_poll_rx_dhcp_ok
    cmp     x0, #K18_DHCPC_PACKET
    b.eq    .Lnet_poll_rx_rearm      // Stale/unmatched replies are ordinary drops.
    b       .Lnet_poll_rx_dhcp_fail
.Lnet_poll_rx_dhcp_ok:
    add     x0, x19, #K18_NETRT_ST_DHCP_CLIENT
    ldr     w10, [x0, #K18_DHCPC_ST_MODE]
    cmp     w10, #K18_DHCPC_BOUND
    b.ne    .Lnet_poll_rx_rearm
    ldr     x1, [x19, #K18_NETRT_ST_NOW]
    mov     x2, x23
    bl      k18_dhcp_client_lease
    cbnz    x0, .Lnet_poll_rx_dhcp_fail
    add     x10, x19, #K18_NETRT_ST_LEASE
    ldp     x11, x12, [x23]
    stp     x11, x12, [x10]
    ldp     x11, x12, [x23, #16]
    stp     x11, x12, [x10, #16]
    mov     w10, #K18_NETRT_LEASE_BOUND
    str     w10, [x19, #K18_NETRT_ST_STATUS]
    b       .Lnet_poll_rx_success
.Lnet_poll_rx_rearm:
    mov     x0, x26
    mov     x1, xzr
    mov     x2, #K18_DMA_PAGE_BYTES
    bl      k18_dma_for_device_write
    cbnz    x0, .Lnet_poll_rx_dma_fail
    ldr     x10, [x19, #K18_NETRT_ST_DMA_RECORDS]
    ldr     x10, [x10, #K18_DMA_REC_BASE]
    ldr     x11, [x26, #K18_DMA_REC_BASE]
    str     x11, [x10]
    mov     w11, #1526
    str     w11, [x10, #8]
    mov     w11, #2
    strh    w11, [x10, #12]
    strh    wzr, [x10, #14]
    ldr     x10, [x19, #K18_NETRT_ST_DMA_RECORDS + 8]
    // q-submit uses descriptor zero after its owner returns to CPU.
    mov     x0, x27
    mov     x1, xzr
    ldr     x2, [x10, #K18_DMA_REC_BASE]
    mov     x3, x10
    bl      k18_virtio_queue_submit
    cbnz    x0, .Lnet_poll_rx_queue_fail
    adrp    x0, k18_vmio_hw_transport_state
    add     x0, x0, :lo12:k18_vmio_hw_transport_state
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    bl      k18_virtio_queue_notify
    cbnz    x0, .Lnet_poll_rx_queue_fail
    b       .Lnet_poll_rx_success
.Lnet_poll_rx_success:
    mov     x0, xzr
    b       .Lnet_poll_rx_return
.Lnet_poll_rx_queue_fail:
    mov     x0, #K18_NETRT_ERR_QUEUE
    b       .Lnet_poll_rx_return
.Lnet_poll_rx_packet_fail:
    b       .Lnet_poll_rx_rearm
.Lnet_poll_rx_dhcp_fail:
    mov     x0, #K18_NETRT_ERR_DHCP
    b       .Lnet_poll_rx_return
.Lnet_poll_rx_dma_fail:
    mov     x0, #K18_NETRT_ERR_DMA
.Lnet_poll_rx_return:
    ldp     x25, x26, [sp, #64]
    ldp     x27, x28, [sp, #80]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret

// Public post-lease borrowed RX API. x0=runtime, x1=16-byte output.
.global k18_net_runtime_rx_borrow
.type k18_net_runtime_rx_borrow,%function
k18_net_runtime_rx_borrow:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    adrp    x9, k18_net_runtime_state
    add     x9, x9, :lo12:k18_net_runtime_state
    cmp     x19, x9
    b.ne    .Lrx_borrow_arg
    cbz     x20, .Lrx_borrow_arg
    tst     x20, #7
    b.ne    .Lrx_borrow_arg
    adds    x10, x20, #16
    b.cs    .Lrx_borrow_arg
    add     x11, x19, #K18_NETRT_STATE_BYTES
    cmp     x20, x11
    b.hs    .Lrx_borrow_output_disjoint
    cmp     x10, x19
    b.hi    .Lrx_borrow_arg
.Lrx_borrow_output_disjoint:
    ldr     x10, [x19, #K18_NETRT_ST_MAGIC]
    ldr     x11, =K18_NETRT_MAGIC
    cmp     x10, x11
    b.ne    .Lrx_borrow_state
    ldr     w10, [x19, #K18_NETRT_ST_VERSION]
    cmp     w10, #K18_NETRT_VERSION
    b.ne    .Lrx_borrow_state
    ldr     w10, [x19, #K18_NETRT_ST_STATUS]
    cmp     w10, #K18_NETRT_LEASE_BOUND
    b.ne    .Lrx_borrow_state
    ldr     x10, [x19, #K18_NETRT_ST_RX_BORROW_ACTIVE]
    cbnz    x10, .Lrx_borrow_busy
    stp     xzr, xzr, [x20]
    add     x21, x19, #K18_NETRT_ST_RX_QUEUE
    add     x22, x19, #K18_NETRT_ST_DMA_RECORDS
    ldr     x23, [x22, #16]
    ldr     x24, [x23, #K18_DMA_REC_BASE]
    ldrh    w10, [x24, #2]
    ldrh    w11, [x21, #K18_VMIO_Q_LAST_USED]
    cmp     w10, w11
    b.eq    .Lrx_borrow_empty
    mov     x0, x23
    mov     x1, xzr
    mov     x2, #K18_DMA_PAGE_BYTES
    bl      k18_dma_shared_read_acquire
    cbnz    x0, .Lrx_borrow_dma
    ldrh    w10, [x24, #2]           // Re-read published index after acquire.
    ldrh    w11, [x21, #K18_VMIO_Q_LAST_USED]
    ldrh    w10, [x21, #K18_VMIO_Q_SIZE]
    sub     w12, w10, #1
    and     w12, w11, w12
    add     x15, x24, #4
    add     x15, x15, w12, uxtw #3
    ldr     w13, [x15]
    ldr     w14, [x15, #4]
    strh    w10, [sp, #64]
    ldrh    w10, [x24, #2]
    strh    w10, [sp, #66]
    str     w14, [sp, #68]
    str     w13, [sp, #72]
    mov     x0, x21
    ldrh    w1, [sp, #66]
    ldr     w2, [sp, #72]
    ldr     w3, [sp, #68]
    bl      k18_virtio_queue_complete
    cbnz    x0, .Lrx_borrow_queue
    ldr     x23, [x22, #48]
    mov     x0, x23
    mov     x1, xzr
    mov     x2, #K18_DMA_PAGE_BYTES
    bl      k18_dma_for_cpu_read
    cbnz    x0, .Lrx_borrow_dma
    ldr     w14, [sp, #68]
    cmp     w14, #26                // 12-byte virtio header + Ethernet header.
    b.lo    .Lrx_borrow_packet
    cmp     w14, #1526
    b.hi    .Lrx_borrow_packet
    ldr     x9, [x23, #K18_DMA_REC_BASE]
    ldrb    w10, [x9]
    cbnz    w10, .Lrx_borrow_packet
    ldrb    w10, [x9, #1]
    cbnz    w10, .Lrx_borrow_packet
    ldrh    w10, [x9, #2]
    cbnz    w10, .Lrx_borrow_packet
    ldrh    w10, [x9, #4]
    cbnz    w10, .Lrx_borrow_packet
    ldrh    w10, [x9, #6]
    cbnz    w10, .Lrx_borrow_packet
    ldrh    w10, [x9, #8]
    cbnz    w10, .Lrx_borrow_packet
    ldrb    w10, [x9, #10]
    cmp     w10, #1
    b.ne    .Lrx_borrow_packet
    ldrb    w10, [x9, #11]
    cbnz    w10, .Lrx_borrow_packet
    add     x10, x9, #12
    sub     x11, x14, #12
    stp     x10, x11, [x20]
    mov     x9, #1
    str     x9, [x19, #K18_NETRT_ST_RX_BORROW_ACTIVE]
    str     x10, [x19, #K18_NETRT_ST_RX_BORROW_PTR]
    str     x11, [x19, #K18_NETRT_ST_RX_BORROW_LEN]
    mov     x0, #K18_NETRT_OK
    b       .Lrx_borrow_ret
.Lrx_borrow_empty:
    mov     x0, #K18_NETRT_RX_EMPTY
    b       .Lrx_borrow_ret
.Lrx_borrow_packet:
    mov     x0, #K18_NETRT_ERR_PACKET
    b       .Lrx_borrow_ret
.Lrx_borrow_queue:
    mov     x0, #K18_NETRT_ERR_QUEUE
#if !defined(K18_SMP_PRODUCT_ROUTE_CANDIDATE) || !defined(K18_SMP_WORKER_ASSIGNMENT)
    bl      k18_net_runtime_quiesce
#endif
    b       .Lrx_borrow_ret
.Lrx_borrow_dma:
    mov     x0, #K18_NETRT_ERR_DMA
#if !defined(K18_SMP_PRODUCT_ROUTE_CANDIDATE) || !defined(K18_SMP_WORKER_ASSIGNMENT)
    bl      k18_net_runtime_quiesce
#endif
    b       .Lrx_borrow_ret
.Lrx_borrow_busy:
    mov     x0, #K18_NETRT_ERR_BUSY
    b       .Lrx_borrow_ret
.Lrx_borrow_arg:
    mov     x0, #K18_NETRT_ERR_ARGUMENT
    b       .Lrx_borrow_ret
.Lrx_borrow_state:
    mov     x0, #K18_NETRT_ERR_STATE
.Lrx_borrow_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.size k18_net_runtime_rx_borrow, .-k18_net_runtime_rx_borrow

// Consume only the DHCP payload within the current Ethernet/IPv4/UDP borrow.
// The service validates transport and retains responsibility for rearming RX.
.equ .Ldhcp_input_client, 112
.equ .Ldhcp_input_stack, (.Ldhcp_input_client + K18_DHCPC_STATE_BYTES)
.global k18_net_runtime_dhcp_input
.type k18_net_runtime_dhcp_input,%function
k18_net_runtime_dhcp_input:
    adrp    x9, k18_net_runtime_state
    add     x9, x9, :lo12:k18_net_runtime_state
    cmp     x0, x9
    b.ne    .Lnet_dhcp_input_argument
    ldr     x9, [x0, #K18_NETRT_ST_MAGIC]
    ldr     x10, =K18_NETRT_MAGIC
    cmp     x9, x10
    b.ne    .Lnet_dhcp_input_state
    ldr     w9, [x0, #K18_NETRT_ST_VERSION]
    cmp     w9, #K18_NETRT_VERSION
    b.ne    .Lnet_dhcp_input_state
    ldr     w9, [x0, #K18_NETRT_ST_STATUS]
    cmp     w9, #K18_NETRT_LEASE_BOUND
    b.ne    .Lnet_dhcp_input_state
    ldr     x9, [x0, #K18_NETRT_ST_RX_BORROW_ACTIVE]
    cmp     x9, #1
    b.ne    .Lnet_dhcp_input_state
    ldr     x9, [x0, #K18_NETRT_ST_RX_BORROW_LEN]
    subs    x9, x9, #(K18_ETH_HEADER_BYTES + 20 + K18_UDP_HEADER_BYTES)
    b.lo    .Lnet_dhcp_input_packet
    cmp     x2, x9
    b.hi    .Lnet_dhcp_input_packet
    ldr     x9, [x0, #K18_NETRT_ST_RX_BORROW_PTR]
    adds    x9, x9, #(K18_ETH_HEADER_BYTES + 20 + K18_UDP_HEADER_BYTES)
    b.cs    .Lnet_dhcp_input_packet
    cmp     x1, x9
    b.ne    .Lnet_dhcp_input_packet

    stp     x29, x30, [sp, #-.Ldhcp_input_stack]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    add     x19, x0, #K18_NETRT_ST_DHCP_CLIENT
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    str     w4, [sp, #48]          // Preserve outer source through parsing.
    mov     x0, x20
    mov     x1, x21
    ldr     w2, [x19, #K18_DHCPC_ST_XID]
    add     x3, x19, #K18_DHCPC_ST_MAC
    add     x4, sp, #64
    bl      k18_net_dhcp4_parse_timed
    cbnz    x0, .Lnet_dhcp_input_reject
    ldr     w9, [sp, #64 + K18_DHCP_OUT_GIADDR]
    ldr     w10, [sp, #64 + K18_DHCP_OUT_SERVER]
    cmp     w9, #0
    csel    w9, w9, w10, ne
    ldr     w10, [sp, #48]
    cmp     w9, w10
    b.ne    .Lnet_dhcp_input_reject
    // Validate against a private copy. An ACK may replace the absolute
    // deadline; keep the old lease authoritative through the final sample.
    bl      k18_clock_read
    subs    x9, x0, x22
    csel    x22, x22, x0, mi
    ldr     x9, [x19, #K18_NETRT_ST_LEASE_CUTOFF - K18_NETRT_ST_DHCP_CLIENT]
    sub     x9, x22, x9
    tbz     x9, #63, .Lnet_dhcp_input_cutoff
    add     x0, sp, #.Ldhcp_input_client
    mov     x9, #K18_DHCPC_STATE_BYTES
1:  sub     x9, x9, #8
    ldr     x10, [x19, x9]
    str     x10, [x0, x9]
    cbnz    x9, 1b
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      k18_dhcp_client_input
    mov     x20, x0
    cbz     x0, .Lnet_dhcp_input_accepted
    cmp     x0, #K18_DHCPC_RESTART   // Accepted NAK invalidated the lease.
    b.ne    .Lnet_dhcp_input_reject
.Lnet_dhcp_input_accepted:
    bl      k18_clock_read
    ldr     x9, [x19, #K18_NETRT_ST_LEASE_CUTOFF - K18_NETRT_ST_DHCP_CLIENT]
    sub     x9, x0, x9
    tbz     x9, #63, .Lnet_dhcp_input_cutoff
    add     x10, sp, #.Ldhcp_input_client
    mov     x9, #K18_DHCPC_STATE_BYTES
2:  sub     x9, x9, #8
    ldr     x11, [x10, x9]
    str     x11, [x19, x9]
    cbnz    x9, 2b
    // Resolution belongs to the old lease's renewal interval.
    add     x9, x19, #K18_NETRT_ST_ARP_TARGET - K18_NETRT_ST_DHCP_CLIENT
    stp     xzr, xzr, [x9]
    str     xzr, [x9, #K18_NETRT_ST_ARP_MAC - K18_NETRT_ST_ARP_TARGET]
    cmp     x20, #K18_DHCPC_RESTART
    mov     w9, #K18_NETRT_ERR_DHCP
    csel    w0, w9, wzr, eq
    b       .Lnet_dhcp_input_return
.Lnet_dhcp_input_cutoff:
    mov     x0, #K18_NETRT_ERR_TIMEOUT
    b       .Lnet_dhcp_input_return
.Lnet_dhcp_input_reject:
    mov     x0, #K18_NETRT_ERR_PACKET
.Lnet_dhcp_input_return:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #.Ldhcp_input_stack
    ret
.Lnet_dhcp_input_argument:
    mov     x0, #K18_NETRT_ERR_ARGUMENT
    ret
.Lnet_dhcp_input_state:
    mov     x0, #K18_NETRT_ERR_STATE
    ret
.Lnet_dhcp_input_packet:
    mov     x0, #K18_NETRT_ERR_PACKET
    ret
.size k18_net_runtime_dhcp_input, .-k18_net_runtime_dhcp_input

// Re-arm the sole RX page. With no active borrow this permits the one initial
// rearm after DHCP consumed its ACK; queue ownership makes it one-shot.
.global k18_net_runtime_rx_rearm
.type k18_net_runtime_rx_rearm,%function
k18_net_runtime_rx_rearm:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    adrp    x9, k18_net_runtime_state
    add     x9, x9, :lo12:k18_net_runtime_state
    cmp     x19, x9
    b.ne    .Lrx_rearm_arg
    ldr     x9, [x19, #K18_NETRT_ST_MAGIC]
    ldr     x10, =K18_NETRT_MAGIC
    cmp     x9, x10
    b.ne    .Lrx_rearm_state
    ldr     w9, [x19, #K18_NETRT_ST_VERSION]
    cmp     w9, #K18_NETRT_VERSION
    b.ne    .Lrx_rearm_state
    ldr     w9, [x19, #K18_NETRT_ST_STATUS]
    cmp     w9, #K18_NETRT_LEASE_BOUND
    b.ne    .Lrx_rearm_state
    add     x20, x19, #K18_NETRT_ST_RX_QUEUE
    ldrh    w9, [x20, #K18_VMIO_Q_OUTSTANDING]
    cbnz    w9, .Lrx_rearm_busy
    add     x21, x19, #K18_NETRT_ST_DMA_RECORDS
    ldr     x22, [x21, #48]
    ldr     w9, [x22, #K18_DMA_REC_OWNER]
    cmp     w9, #K18_DMA_OWNER_CPU
    b.ne    .Lrx_rearm_dma
    ldr     x9, [x19, #K18_NETRT_ST_RX_BORROW_ACTIVE]
    cbz     x9, .Lrx_rearm_no_active_borrow
    cmp     x9, #1
    b.ne    .Lrx_rearm_state
    ldr     x9, [x19, #K18_NETRT_ST_RX_BORROW_PTR]
    ldr     x10, [x22, #K18_DMA_REC_BASE]
    add     x10, x10, #12
    cmp     x9, x10
    b.ne    .Lrx_rearm_state
    ldr     x9, [x19, #K18_NETRT_ST_RX_BORROW_LEN]
    cmp     x9, #14
    b.lo    .Lrx_rearm_state
    cmp     x9, #K18_NETRT_MAX_FRAME_BYTES
    b.hi    .Lrx_rearm_state
.Lrx_rearm_no_active_borrow:
    mov     x0, x22
    mov     x1, xzr
    mov     x2, #K18_DMA_PAGE_BYTES
    bl      k18_dma_for_device_write
    cbnz    x0, .Lrx_rearm_dma
    ldr     x9, [x21]
    ldr     x9, [x9, #K18_DMA_REC_BASE]
    ldr     x10, [x22, #K18_DMA_REC_BASE]
    str     x10, [x9]
    mov     w10, #1526
    str     w10, [x9, #8]
    mov     w10, #2
    strh    w10, [x9, #12]
    strh    wzr, [x9, #14]
    add     x10, x19, #K18_NETRT_ST_RX_CAPACITIES
    mov     w11, #1526
    str     w11, [x10]
    ldr     x10, [x21, #8]
    mov     x0, x20
    mov     x1, xzr
    ldr     x2, [x10, #K18_DMA_REC_BASE]
    mov     x3, x10
    bl      k18_virtio_queue_submit
    cbnz    x0, .Lrx_rearm_rollback
    // Publication returns ownership to the device even if notification fails.
    str     xzr, [x19, #K18_NETRT_ST_RX_BORROW_ACTIVE]
    str     xzr, [x19, #K18_NETRT_ST_RX_BORROW_PTR]
    str     xzr, [x19, #K18_NETRT_ST_RX_BORROW_LEN]
    adrp    x0, k18_vmio_hw_transport_state
    add     x0, x0, :lo12:k18_vmio_hw_transport_state
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    bl      k18_virtio_queue_notify
    cbnz    x0, .Lrx_rearm_fail_closed
    mov     x0, #K18_NETRT_OK
    b       .Lrx_rearm_ret
.Lrx_rearm_rollback:
    ldr     x0, [x21, #48]
    mov     x1, xzr
    mov     x2, #K18_DMA_PAGE_BYTES
    bl      k18_dma_for_cpu_read
    mov     x0, #K18_NETRT_ERR_QUEUE
#if !defined(K18_SMP_PRODUCT_ROUTE_CANDIDATE) || !defined(K18_SMP_WORKER_ASSIGNMENT)
    bl      k18_net_runtime_quiesce
#endif
    b       .Lrx_rearm_ret
.Lrx_rearm_fail_closed:
    mov     x0, #K18_NETRT_ERR_QUEUE
#if !defined(K18_SMP_PRODUCT_ROUTE_CANDIDATE) || !defined(K18_SMP_WORKER_ASSIGNMENT)
    bl      k18_net_runtime_quiesce
#endif
    b       .Lrx_rearm_ret
.Lrx_rearm_busy:
    mov     x0, #K18_NETRT_ERR_BUSY
    b       .Lrx_rearm_ret
.Lrx_rearm_dma:
    mov     x0, #K18_NETRT_ERR_DMA
    b       .Lrx_rearm_ret
.Lrx_rearm_arg:
    mov     x0, #K18_NETRT_ERR_ARGUMENT
    b       .Lrx_rearm_ret
.Lrx_rearm_state:
    mov     x0, #K18_NETRT_ERR_STATE
.Lrx_rearm_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.size k18_net_runtime_rx_rearm, .-k18_net_runtime_rx_rearm

// Copy a caller-owned Ethernet frame into the isolated TX DMA page.
#if K18_IPV6_SERVICE
.global k18_net_runtime_tx_ready
.type k18_net_runtime_tx_ready,%function
k18_net_runtime_tx_ready:
    stp     x19, x30, [sp, #-16]!
    mov     x19, x0
    bl      k18_net_runtime_lease_check
    cbnz    x0, 1f
    mov     x0, x19
    bl      .Lnet_reap_tx
    cbnz    x0, 1f
    mov     x0, x19
    bl      .Lnet_tx_slot
    cmp     x0, #0
    mov     x9, #K18_NETRT_ERR_BUSY
    csel    x0, xzr, x9, eq
1:
    ldp     x19, x30, [sp], #16
    ret
.size k18_net_runtime_tx_ready, .-k18_net_runtime_tx_ready

.global k18_net_runtime_tx_submit_before
.type k18_net_runtime_tx_submit_before,%function
k18_net_runtime_tx_submit_before:
    b       .Lnet_tx_submit_until
.size k18_net_runtime_tx_submit_before, .-k18_net_runtime_tx_submit_before
#endif
.global k18_net_runtime_tx_submit
.type k18_net_runtime_tx_submit,%function
k18_net_runtime_tx_submit:
    mov     x4, xzr
.Lnet_tx_submit_until:
    // x4 optionally points to the protocol deadline. Keep the lease cutoff
    // authoritative when it is earlier or equal.
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    str     x4, [sp, #64]
    str     x3, [sp, #72]             // caller's current monotonic tick
    adrp    x9, k18_net_runtime_state
    add     x9, x9, :lo12:k18_net_runtime_state
    cmp     x19, x9
    b.ne    .Ltx_submit_arg
    cbz     x20, .Ltx_submit_arg
    cmp     x21, #14
    b.lo    .Ltx_submit_arg
    cmp     x21, #K18_NETRT_MAX_FRAME_BYTES
    b.hi    .Ltx_submit_arg
    adds    x9, x20, x21
    b.cs    .Ltx_submit_arg
    ldr     x10, [x19, #K18_NETRT_ST_MAGIC]
    ldr     x11, =K18_NETRT_MAGIC
    cmp     x10, x11
    b.ne    .Ltx_submit_state
    ldr     w10, [x19, #K18_NETRT_ST_VERSION]
    cmp     w10, #K18_NETRT_VERSION
    b.ne    .Ltx_submit_state
    ldr     w9, [x19, #K18_NETRT_ST_STATUS]
    cmp     w9, #K18_NETRT_LEASE_BOUND
    b.ne    .Ltx_submit_state
    mov     x0, x19
    ldr     x1, [sp, #72]
    bl      k18_net_runtime_lease_check
    cbnz    x0, .Ltx_submit_lease_fail
    add     x22, x19, #K18_NETRT_ST_TX_QUEUE
    add     x23, x19, #K18_NETRT_ST_DMA_RECORDS
    ldr     x24, [x23, #56]
    ldr     x10, [x24, #K18_DMA_REC_BASE]
    adds    x11, x10, #K18_DMA_PAGE_BYTES
    b.cs    .Ltx_submit_arg
    adds    x9, x20, x21
    b.cs    .Ltx_submit_arg
    cmp     x20, x11
    b.hs    .Ltx_submit_input_disjoint
    cmp     x9, x10
    b.hi    .Ltx_submit_arg
.Ltx_submit_input_disjoint:
    mov     x0, x19
    bl      .Lnet_reap_tx
    cmp     x0, #K18_NETRT_ERR_DMA
    b.eq    .Ltx_submit_dma
    cbnz    x0, .Ltx_submit_queue
    mov     x0, x19
    bl      .Lnet_tx_slot
    cbnz    x0, .Ltx_submit_busy
    ldr     x24, [x23, #56]
    ldr     x10, [x24, #K18_DMA_REC_BASE]
    stp     xzr, xzr, [x10]
    str     xzr, [x10, #8]
    add     x11, x10, #12
    mov     x12, x20
    mov     x13, x21
.Ltx_copy_loop:
    cbz     x13, .Ltx_copy_done
    ldrb    w14, [x12], #1
    strb    w14, [x11], #1
    sub     x13, x13, #1
    b       .Ltx_copy_loop
.Ltx_copy_done:
    add     x14, x21, #12
    ldr     x9, [x23, #24]
    ldr     x9, [x9, #K18_DMA_REC_BASE]
    str     x10, [x9]
    str     w14, [x9, #8]
    strh    wzr, [x9, #12]
    strh    wzr, [x9, #14]
    add     x9, x19, #K18_NETRT_ST_TX_CAPACITIES
    str     w14, [x9]
    mov     x0, x24
    mov     x1, xzr
    mov     x2, #K18_DMA_PAGE_BYTES
    bl      k18_dma_for_device_read
    cbnz    x0, .Ltx_submit_dma
    ldr     x9, [x23, #32]
    mov     x0, x22
    mov     x1, xzr
    ldr     x2, [x9, #K18_DMA_REC_BASE]
    mov     x3, x9
    add     x4, x19, #K18_NETRT_ST_LEASE_CUTOFF
    ldr     x9, [sp, #64]
    cbz     x9, .Ltx_submit_guard
    ldr     x10, [x9]
    ldr     x11, [x4]
    subs    x10, x10, x11
    csel    x4, x9, x4, mi
    csel    x9, x9, xzr, mi
    str     x9, [sp, #64]
.Ltx_submit_guard:
    bl      k18_virtio_queue_submit_guarded
    cmp     x0, #K18_VMIO_ERR_TIMEOUT
    b.eq    .Ltx_submit_deadline
    cbnz    x0, .Ltx_submit_rollback
    adrp    x0, k18_vmio_hw_transport_state
    add     x0, x0, :lo12:k18_vmio_hw_transport_state
    mov     x1, #1
    mov     x2, xzr
    mov     x3, xzr
    bl      k18_virtio_queue_notify
    cbnz    x0, .Ltx_submit_fail_closed
    mov     x0, #K18_NETRT_OK
    b       .Ltx_submit_ret
.Ltx_submit_rollback:
    mov     x0, x24
    bl      k18_dma_device_read_done
    mov     x0, #K18_NETRT_ERR_QUEUE
    bl      k18_net_runtime_quiesce
    b       .Ltx_submit_ret
.Ltx_submit_deadline:
    // Guarded submit has restored the ring slot and software queue owner.
    // Return the unpublished packet page to CPU ownership. A T2 timeout
    // defers ARP only if the physical counter is still before lease cutoff.
    mov     x0, x24
    bl      k18_dma_device_read_done
    cbnz    x0, .Ltx_submit_dma
    ldr     x1, [sp, #72]           // lease_check resamples the physical clock.
    mov     x0, x19
    bl      k18_net_runtime_lease_check
    cbnz    x0, .Ltx_submit_ret
    ldr     x9, [sp, #64]
    cbnz    x9, .Ltx_submit_phase_elapsed
    mov     x0, #K18_NETRT_ERR_TIMEOUT
    bl      k18_net_runtime_quiesce
    b       .Ltx_submit_ret
.Ltx_submit_phase_elapsed:
    mov     x0, #K18_NETRT_TX_DEFERRED
    b       .Ltx_submit_ret
.Ltx_submit_fail_closed:
    mov     x0, #K18_NETRT_ERR_QUEUE
    bl      k18_net_runtime_quiesce
    b       .Ltx_submit_ret
.Ltx_submit_busy:
    mov     x0, #K18_NETRT_ERR_BUSY
    b       .Ltx_submit_ret
.Ltx_submit_queue:
    mov     x0, #K18_NETRT_ERR_QUEUE
    bl      k18_net_runtime_quiesce
    b       .Ltx_submit_ret
.Ltx_submit_dma:
    mov     x0, #K18_NETRT_ERR_DMA
    bl      k18_net_runtime_quiesce
    b       .Ltx_submit_ret
.Ltx_submit_arg:
    mov     x0, #K18_NETRT_ERR_ARGUMENT
    b       .Ltx_submit_ret
.Ltx_submit_lease_fail:
    b       .Ltx_submit_ret
.Ltx_submit_state:
    mov     x0, #K18_NETRT_ERR_STATE
.Ltx_submit_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.size k18_net_runtime_tx_submit, .-k18_net_runtime_tx_submit

.section .rodata,"a"
.balign 8
.Lnet_broadcast_mac:
    .byte 255, 255, 255, 255, 255, 255
.Lnet_zero_mac:
    .zero 6
.balign 8
.Lnet_dhcp_ip_tuple:
    .byte 4, 17
    .zero (K18_NET_IP_OUT_DEST - 2)
    .byte 255, 255, 255, 255
    .zero (K18_NET_IP_OUT_BYTES - K18_NET_IP_OUT_DEST - 4)

.global __k18_net_runtime_dma_reserved_bytes
.hidden __k18_net_runtime_dma_reserved_bytes
.equ __k18_net_runtime_dma_reserved_bytes, (K18_NETRT_DMA_MAX_EPOCHS * K18_NETRT_DMA_RECORDS_PER_EPOCH * K18_DMA_PAGE_BYTES)

.section .bss.k18_net_runtime,"aw",%nobits
.balign 16
.global k18_net_runtime_state
k18_net_runtime_state:
    .zero K18_NETRT_STATE_BYTES

.section .note.GNU-stack,"",%progbits
