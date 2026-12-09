// SPDX-License-Identifier: Apache-2.0
#include "virtio_mmio_abi.inc"
#include "virtio_mmio_hw_abi.inc"
#include "dma_abi.inc"
#include "net_l2_abi.inc"
#include "net_udp_abi.inc"
#include "net_dhcp_client_abi.inc"
#include "phase2_platform_abi.inc"
#include "phase2_mmu_abi.inc"

.equ K18_PROBE_QUEUE_SIZE,       8
.equ K18_PROBE_RX_QUEUE,         0
.equ K18_PROBE_TX_QUEUE,         1
.equ K18_PROBE_RX_DESC_REC,      0
.equ K18_PROBE_RX_AVAIL_REC,     1
.equ K18_PROBE_RX_USED_REC,      2
.equ K18_PROBE_TX_DESC_REC,      3
.equ K18_PROBE_TX_AVAIL_REC,     4
.equ K18_PROBE_TX_USED_REC,      5
.equ K18_PROBE_TX_PACKET_REC,    6
.equ K18_PROBE_RX_PACKET_REC,    7
.equ K18_PROBE_RING_IDX,         2
.equ K18_PROBE_RING_FIRST,       4
.equ K18_PROBE_IPV4_HEADER,      20
.equ K18_PROBE_POLL_LIMIT,       (1 << 22)
.equ K18_PROBE_DHCP_XID,         0x4b313801
.equ K18_PROBE_DESC_WRITE,       2
.equ K18_PROBE_FEATURE_MRG_RXBUF, (1 << 15)

// Test-only live probe. Bind a DHCP lease using one reusable RX and TX buffer.
.section .text.virtio_hw_probe,"ax"
.balign 4
#include "virtio_hw_probe_rx.inc"
.equ K18_PROBE_DMA_RECORDS, (K18_PROBE_RX_PACKET_REC + 1)
.equ K18_PROBE_TX_PREFIX, (K18_PROBE_VNET_HEADER + K18_ETH_HEADER_BYTES + K18_PROBE_IPV4_HEADER)
.global k18_virtio_hw_probe
.type k18_virtio_hw_probe,%function
k18_virtio_hw_probe:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    adrp    x19, k18_platform_output
    add     x19, x19, :lo12:k18_platform_output
    adrp    x20, k18_mmu_output
    add     x20, x20, :lo12:k18_mmu_output
    ldr     w21, [x19, #K18_PLATFORM_OUT_VIRTIO_COUNT]
    cmp     w21, #K18_PLATFORM_MAX_VIRTIO
    b.hi    .Lprobe_fail
    ldr     x22, [x19, #K18_PLATFORM_OUT_VIRTIO_COHERENT_MASK]
    mov     w23, wzr
.Lprobe_candidate:
    cmp     w23, w21
    b.hs    .Lprobe_fail
    mov     x9, #1
    lsl     x9, x9, x23
    tst     x22, x9
    b.eq    .Lprobe_next

    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    adrp    x3, k18_vmio_hw_transport_state
    add     x3, x3, :lo12:k18_vmio_hw_transport_state
    bl      k18_virtio_mmio_hw_bind
    cbnz    x0, .Lprobe_next
    // Preserve bind outputs across calls; x3 is intentionally passed as the
    // exact same authorization pointer used as the backend ops context.
    mov     x24, x1
    adrp    x9, .Lprobe_bound
    add     x9, x9, :lo12:.Lprobe_bound
    stp     x2, x3, [x9]
    bl      k18_clock_frequency
    cbz     x0, .Lprobe_fail
    mov     x9, #10
    udiv    x5, x0, x9
    cbz     x5, .Lprobe_fail

    adrp    x0, k18_vmio_hw_transport_state
    add     x0, x0, :lo12:k18_vmio_hw_transport_state
    mov     x1, x24
    adrp    x9, .Lprobe_bound
    add     x9, x9, :lo12:.Lprobe_bound
    ldp     x2, x6, [x9]
    // QEMU 10.2.1 leaves num_buffers unwritten without MRG_RXBUF.
    // Full-sized RX buffers let this probe require one descriptor per packet.
    // The transport adds VERSION_1 in feature bank 1 itself.
    mov     x3, #K18_PROBE_FEATURE_MRG_RXBUF
    mov     x4, xzr
    bl      k18_virtio_mmio_init
    cbnz    x0, .Lprobe_init_failed
    adrp    x24, k18_vmio_hw_transport_state
    add     x24, x24, :lo12:k18_vmio_hw_transport_state
    ldr     w10, [x24, #K18_VMIO_STATE_STATUS]
    cmp     w10, #(K18_VMIO_STATUS_ACK | K18_VMIO_STATUS_DRIVER | K18_VMIO_STATUS_FEATURES_OK)
    b.ne    .Lprobe_state_failed
    mov     x0, x24
    bl      .Lprobe_activate_queues
    cbnz    x0, .Lprobe_queue_failed
    adrp    x19, .Lprobe_dma_records
    add     x19, x19, :lo12:.Lprobe_dma_records
    mov     w23, wzr
.Lprobe_exchange:
    mov     x0, x24
    mov     x1, #K18_PROBE_RX_QUEUE
    mov     x2, xzr
    mov     x3, xzr
    bl      k18_virtio_queue_notify
    cbnz    x0, .Lprobe_rx_failed
    mov     x0, x24
    bl      .Lprobe_complete_tx
    cbnz    x0, .Lprobe_tx_failed
    cbnz    w23, .Lprobe_write_tx_reuse
    adr     x1, .Ltx_pass_marker
    mov     x2, #(.Ltx_pass_end-.Ltx_pass_marker)
    b       .Lprobe_write_tx
.Lprobe_write_tx_reuse:
    adr     x1, .Ltx_reuse_marker
    mov     x2, #(.Ltx_reuse_end-.Ltx_reuse_marker)
.Lprobe_write_tx:
    bl      write_qemu_line
    cbnz    x0, .Lprobe_return
    ldr     x0, [x19, #(8 * K18_PROBE_RX_USED_REC)]
    adrp    x1, .Lprobe_rx_queue
    add     x1, x1, :lo12:.Lprobe_rx_queue
    bl      .Lprobe_poll_used
    cbnz    x0, .Lprobe_rx_failed
    mov     x4, x3                   // Used length.
    mov     x3, x2                   // Used descriptor ID.
    mov     x2, x1                   // Used index.
    adrp    x0, .Lprobe_rx_queue
    add     x0, x0, :lo12:.Lprobe_rx_queue
    ldr     x1, [x19, #(8 * K18_PROBE_RX_PACKET_REC)]
    bl      k18_probe_complete_rx
    cbnz    x0, .Lprobe_rx_failed
    mov     x21, x1
    mov     x22, x2
    cbnz    w23, .Lprobe_write_rx_reuse
    adr     x1, .Lrx_pass_marker
    mov     x2, #(.Lrx_pass_end-.Lrx_pass_marker)
    b       .Lprobe_write_rx
.Lprobe_write_rx_reuse:
    adr     x1, .Lrx_reuse_marker
    mov     x2, #(.Lrx_reuse_end-.Lrx_reuse_marker)
.Lprobe_write_rx:
    bl      write_qemu_line
    cbnz    x0, .Lprobe_return
    mov     x0, x21
    mov     x1, x22
    mov     x2, #K18_DHCPC_REQUESTING
    mov     x9, #K18_DHCPC_BOUND
    cmp     w23, #0
    csel    x2, x2, x9, eq
    bl      .Lprobe_accept_dhcp
    cbnz    x0, .Lprobe_dhcp_failed
    cbnz    w23, .Lprobe_lease_pass
    adr     x1, .Loffer_pass_marker
    mov     x2, #(.Loffer_pass_end-.Loffer_pass_marker)
    bl      write_qemu_line
    cbnz    x0, .Lprobe_return

    // Both descriptor IDs and packet pages have returned to CPU ownership.
    mov     x0, x19
    bl      .Lprobe_prepare_rx
    cbnz    x0, .Lprobe_rx_failed
    mov     x0, x19
    mov     x1, #1
    bl      .Lprobe_prepare_tx
    cbnz    x0, .Lprobe_tx_failed
    mov     w23, #1
    b       .Lprobe_exchange
.Lprobe_lease_pass:
    adr     x1, .Llease_pass_marker
    mov     x2, #(.Llease_pass_end-.Llease_pass_marker)
    bl      write_qemu_line
    b       .Lprobe_return
.Lprobe_next:
    add     w23, w23, #1
    b       .Lprobe_candidate
.Lprobe_fail:
    adr     x1, .Lno_candidate_marker
    mov     x2, #(.Lno_candidate_end-.Lno_candidate_marker)
    bl      write_qemu_line
    mov     x0, #1
    b       .Lprobe_return
.Lprobe_init_failed:
    mov     w9, w0
    // QEMU exposes many coherent virtio-mmio slots; only the attached net
    // transport has a network-device identity. Keep scanning on mismatch.
    cmp     w9, #K18_VMIO_ERR_IDENTITY
    b.eq    .Lprobe_next
.Linit_not_identity:
    cmp     w9, #K18_VMIO_ERR_BACKEND
    b.eq    .Linit_backend
    cmp     w9, #K18_VMIO_ERR_TIMEOUT
    b.eq    .Linit_timeout
    cmp     w9, #K18_VMIO_ERR_FEATURES
    b.eq    .Linit_features
    cmp     w9, #K18_VMIO_ERR_STATUS
    b.eq    .Linit_status
    cmp     w9, #K18_VMIO_ERR_AUTH
    b.eq    .Linit_auth
    adr     x1, .Linit_other_marker
    mov     x2, #(.Linit_other_end-.Linit_other_marker)
    b       .Linit_write
.Linit_backend:
    adr     x1, .Linit_backend_marker
    mov     x2, #(.Linit_backend_end-.Linit_backend_marker)
    b       .Linit_write
.Linit_timeout:
    adr     x1, .Linit_timeout_marker
    mov     x2, #(.Linit_timeout_end-.Linit_timeout_marker)
    b       .Linit_write
.Linit_features:
    adr     x1, .Linit_features_marker
    mov     x2, #(.Linit_features_end-.Linit_features_marker)
    b       .Linit_write
.Linit_status:
    adr     x1, .Linit_status_marker
    mov     x2, #(.Linit_status_end-.Linit_status_marker)
    b       .Linit_write
.Linit_auth:
    adr     x1, .Linit_auth_marker
    mov     x2, #(.Linit_auth_end-.Linit_auth_marker)
.Linit_write:
    bl      write_qemu_line
    // Return a stable probe-level failure code; x9 is caller-saved here.
    mov     x0, #2
    b       .Lprobe_return
.Lprobe_state_failed:
    adr     x1, .Lstate_failed_marker
    mov     x2, #(.Lstate_failed_end-.Lstate_failed_marker)
    bl      write_qemu_line
    mov     x0, #3
    b       .Lprobe_return
.Lprobe_queue_failed:
    adr     x1, .Lqueue_failed_marker
    mov     x2, #(.Lqueue_failed_end-.Lqueue_failed_marker)
    bl      write_qemu_line
    mov     x0, #4
    b       .Lprobe_return
.Lprobe_tx_failed:
    adr     x1, .Ltx_failed_marker
    mov     x2, #(.Ltx_failed_end-.Ltx_failed_marker)
    bl      write_qemu_line
    mov     x0, #5
    b       .Lprobe_return
.Lprobe_rx_failed:
    adr     x1, .Lrx_failed_marker
    mov     x2, #(.Lrx_failed_end-.Lrx_failed_marker)
    bl      write_qemu_line
    mov     x0, #6
    b       .Lprobe_return
.Lprobe_dhcp_failed:
    cbnz    w23, .Lprobe_lease_failed
    adr     x1, .Loffer_failed_marker
    mov     x2, #(.Loffer_failed_end-.Loffer_failed_marker)
    b       .Lprobe_write_dhcp_failure
.Lprobe_lease_failed:
    adr     x1, .Llease_failed_marker
    mov     x2, #(.Llease_failed_end-.Llease_failed_marker)
.Lprobe_write_dhcp_failure:
    bl      write_qemu_line
    mov     x0, #7
.Lprobe_return:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.size k18_virtio_hw_probe, .-k18_virtio_hw_probe

// x0=FEATURES_OK transport state. Prove coherency for the bound candidate,
// allocate six ring pages plus the packet pages, and publish RX/TX entries
// before handing ownership to the device and activating both queues. The 39-bit max
// PA matches the active MMU's TTBR0 VA/PA aperture.
.type .Lprobe_activate_queues,%function
.Lprobe_activate_queues:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0

    // Accept coherent DMA only from the exact candidate captured in the
    // already validated transport state.
    ldr     x9, [x19, #K18_VMIO_STATE_PLATFORM_PROOF]
    adrp    x10, k18_platform_output
    add     x10, x10, :lo12:k18_platform_output
    cmp     x9, x10
    b.ne    .Lqueue_auth_fail
    ldr     w11, [x19, #K18_VMIO_STATE_CANDIDATE]
    cmp     w11, #K18_PLATFORM_MAX_VIRTIO
    b.hs    .Lqueue_auth_fail
    ldr     w12, [x9, #K18_PLATFORM_OUT_VIRTIO_COUNT]
    cmp     w11, w12
    b.hs    .Lqueue_auth_fail
    ldr     x12, [x9, #K18_PLATFORM_OUT_VIRTIO_COHERENT_MASK]
    mov     x13, #1
    lsl     x13, x13, x11
    tst     x12, x13
    b.eq    .Lqueue_auth_fail
    mov     x0, #K18_DMA_COHERENT
    bl      k18_dma_init
    cbnz    x0, .Lqueue_return

    // Each record is page aligned and zeroed by k18_page_alloc. The strict
    // qact path independently validates exact registry-slot provenance.
    ldr     x22, =0x0000008000000000
    adrp    x23, .Lprobe_dma_records
    add     x23, x23, :lo12:.Lprobe_dma_records
    mov     w20, wzr
.Lqueue_alloc_loop:
    cmp     w20, #K18_PROBE_DMA_RECORDS
    b.hs    .Lqueue_configure
    mov     x0, #1
    mov     x1, #1
    mov     x2, x22
    bl      k18_dma_alloc
    cbnz    x0, .Lqueue_return
    cbz     x1, .Lqueue_alloc_fail
    str     x1, [x23, x20, lsl #3]
    add     w20, w20, #1
    b       .Lqueue_alloc_loop

.Lqueue_alloc_fail:
    mov     x0, #K18_DMA_STATUS_ALLOCATOR
    b       .Lqueue_return
.Lqueue_configure:
    adrp    x24, .Lprobe_qcfg
    add     x24, x24, :lo12:.Lprobe_qcfg
    mov     w20, wzr
.Lqueue_cfg_loop:
    cmp     w20, #2
    b.hs    .Lqueue_handoff_start
    add     x9, x24, x20, lsl #5
    str     w20, [x9, #K18_VMIO_QCFG_INDEX]
    mov     w10, #K18_PROBE_QUEUE_SIZE
    str     w10, [x9, #K18_VMIO_QCFG_SIZE]
    mov     x11, #3
    mul     x12, x20, x11
    ldr     x13, [x23, x12, lsl #3]
    str     x13, [x9, #K18_VMIO_QCFG_DESC_REC]
    add     x12, x12, #1
    ldr     x13, [x23, x12, lsl #3]
    str     x13, [x9, #K18_VMIO_QCFG_AVAIL_REC]
    add     x12, x12, #1
    ldr     x13, [x23, x12, lsl #3]
    str     x13, [x9, #K18_VMIO_QCFG_USED_REC]
    add     w20, w20, #1
    b       .Lqueue_cfg_loop

.Lqueue_handoff_start:
    mov     w20, wzr
.Lqueue_handoff_loop:
    cmp     w20, #K18_PROBE_TX_PACKET_REC
    b.hs    .Lqueue_prepare_packets
    ldr     x0, [x23, x20, lsl #3]
    mov     x1, xzr
    mov     x2, #K18_DMA_PAGE_BYTES
    cmp     w20, #K18_PROBE_RX_USED_REC
    b.eq    .Lqueue_device_writes
    cmp     w20, #K18_PROBE_TX_USED_REC
    b.eq    .Lqueue_device_writes
    bl      k18_dma_for_device_read_shared_write
    cbnz    x0, .Lqueue_return
    b       .Lqueue_handoff_next
.Lqueue_device_writes:
    bl      k18_dma_for_device_write_shared_read
    cbnz    x0, .Lqueue_return
    b       .Lqueue_handoff_next
.Lqueue_handoff_next:
    add     w20, w20, #1
    b       .Lqueue_handoff_loop

.Lqueue_prepare_packets:
    mov     x0, x23
    bl      .Lprobe_prepare_rx
    cbnz    x0, .Lqueue_return
    mov     x0, x23
    mov     x1, xzr
    bl      .Lprobe_prepare_tx
    cbnz    x0, .Lqueue_return
    mov     x0, x19
    mov     x1, x24
    mov     x2, #2
    bl      k18_virtio_queue_activate
    cbnz    x0, .Lqueue_return
    ldr     w9, [x19, #K18_VMIO_STATE_STATUS]
    cmp     w9, #(K18_VMIO_STATUS_ACK | K18_VMIO_STATUS_DRIVER | K18_VMIO_STATUS_FEATURES_OK | K18_VMIO_STATUS_DRIVER_OK)
    b.ne    .Lqueue_state_fail
    mov     x0, xzr
.Lqueue_return:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lqueue_auth_fail:
    mov     x0, #K18_VMIO_ERR_AUTH
    b       .Lqueue_return
.Lqueue_state_fail:
    mov     x0, #K18_VMIO_ERR_STATE
    b       .Lqueue_return

// x0=DMA record pointer array. Repost the RX descriptor after reclamation.
.type .Lprobe_prepare_rx,%function
.Lprobe_prepare_rx:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    ldr     x20, [x19, #(8 * K18_PROBE_RX_PACKET_REC)]
    adrp    x21, .Lprobe_rx_queue
    add     x21, x21, :lo12:.Lprobe_rx_queue
    adrp    x9, .Lprobe_rx_owners
    add     x9, x9, :lo12:.Lprobe_rx_owners
    ldrb    w10, [x9]
    cbnz    w10, .Lprepare_rx_busy
    str     x9, [x21, #K18_VMIO_Q_OWNERS]
    mov     w9, #K18_PROBE_QUEUE_SIZE
    strh    w9, [x21, #K18_VMIO_Q_SIZE]
    adrp    x22, .Lprobe_rx_capacities
    add     x22, x22, :lo12:.Lprobe_rx_capacities
    str     x22, [x21, #K18_VMIO_Q_CAPACITIES]

    mov     x0, x20
    mov     x1, xzr
    mov     x2, #K18_DMA_PAGE_BYTES
    bl      k18_dma_for_device_write
    cbnz    x0, .Lprepare_rx_return
    ldr     x9, [x20, #K18_DMA_REC_BASE]
    ldr     x10, [x19, #(8 * K18_PROBE_RX_DESC_REC)]
    ldr     x10, [x10, #K18_DMA_REC_BASE]
    mov     w11, #K18_PROBE_RX_CAPACITY
    mov     w12, #K18_PROBE_DESC_WRITE
    str     x9, [x10]
    stp     w11, w12, [x10, #8]       // Device-writable, no chain.
    str     w11, [x22]
    mov     x0, x21
    mov     x1, xzr
    ldr     x3, [x19, #(8 * K18_PROBE_RX_AVAIL_REC)]
    ldr     x2, [x3, #K18_DMA_REC_BASE]
    bl      k18_virtio_queue_submit
    b       .Lprepare_rx_return
.Lprepare_rx_busy:
    mov     x0, #K18_VMIO_ERR_OWNER
.Lprepare_rx_return:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

// x0=DMA record pointer array, x1=0 for Discover or 1 for Request.
.type .Lprobe_prepare_tx,%function
.Lprobe_prepare_tx:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x24, x1
    adrp    x9, .Lprobe_tx_owners
    add     x9, x9, :lo12:.Lprobe_tx_owners
    ldrb    w9, [x9]
    cbnz    w9, .Lprepare_tx_busy
    ldr     x9, [x19, #(8 * K18_PROBE_TX_PACKET_REC)]
    ldr     w10, [x9, #K18_DMA_REC_OWNER]
    cbnz    w10, .Lprepare_tx_busy
    ldr     x20, [x9, #K18_DMA_REC_BASE]
    adrp    x21, .Lprobe_dhcp_state
    add     x21, x21, :lo12:.Lprobe_dhcp_state
    adrp    x22, .Lprobe_dhcp_config
    add     x22, x22, :lo12:.Lprobe_dhcp_config
    adrp    x23, .Lprobe_dhcp_payload
    add     x23, x23, :lo12:.Lprobe_dhcp_payload
    cbnz    x24, .Lprepare_tx_request
    bl      k18_clock_frequency
    lsr     x9, x0, #32
    cbnz    x9, .Lprepare_tx_invalid
    str     w0, [x22, #K18_DHCPC_CFG_TICK_HZ]
    mov     x0, x21
    mov     x1, x22
    bl      k18_dhcp_client_init
    cbnz    x0, .Lprepare_tx_return
    bl      k18_clock_read
    mov     x1, x0
    mov     x0, x21
    mov     x2, x23
    mov     x3, #K18_DHCP_DISCOVER_BYTES
    bl      k18_dhcp_client_start
    b       .Lprepare_tx_payload
.Lprepare_tx_request:
    bl      k18_clock_read
    mov     x1, x0
    mov     x0, x21
    mov     x2, x23
    mov     x3, #K18_DHCP_REQUEST_BYTES
    bl      k18_dhcp_client_next_tx
.Lprepare_tx_payload:
    cbnz    x0, .Lprepare_tx_return
    mov     x9, #K18_DHCP_DISCOVER_BYTES
    mov     x10, #K18_DHCP_REQUEST_BYTES
    cmp     x24, #0
    csel    x9, x9, x10, eq
    cmp     x1, x9
    b.ne    .Lprepare_tx_invalid
    cmn     w2, #1                   // IPv4 broadcast destination.
    b.ne    .Lprepare_tx_invalid

    mov     x22, x1                   // Exact DHCP payload length.
    add     x24, x20, #K18_PROBE_VNET_HEADER
    adr     x9, .Lprobe_tx_headers
    mov     x10, xzr
.Lprepare_tx_copy_headers:
    ldrb    w11, [x9, x10]
    strb    w11, [x24, x10]
    add     x10, x10, #1
    cmp     x10, #(K18_ETH_HEADER_BYTES + K18_PROBE_IPV4_HEADER)
    b.lo    .Lprepare_tx_copy_headers
    add     w9, w22, #(K18_PROBE_IPV4_HEADER + K18_UDP_HEADER_BYTES)
    rev16   w9, w9
    strh    w9, [x24, #(K18_ETH_HEADER_BYTES + 2)]
    add     x0, x24, #K18_ETH_HEADER_BYTES
    mov     x1, #K18_PROBE_IPV4_HEADER
    bl      k18_net_checksum
    cbnz    x1, .Lprepare_tx_invalid
    rev16   w9, w0
    strh    w9, [x24, #(K18_ETH_HEADER_BYTES + 10)]

    adr     x0, .Lprobe_ip_tuple
    mov     x1, #68
    mov     x2, #67
    mov     x3, x23
    mov     x4, x22
    add     x5, x24, #(K18_ETH_HEADER_BYTES + K18_PROBE_IPV4_HEADER)
    add     x6, x22, #K18_UDP_HEADER_BYTES
    bl      k18_net_udp_build
    cbnz    x0, .Lprepare_tx_return
    add     x22, x22, #K18_UDP_HEADER_BYTES
    cmp     x1, x22
    b.ne    .Lprepare_tx_invalid
    add     x22, x22, #K18_PROBE_TX_PREFIX

    ldr     x0, [x19, #(8 * K18_PROBE_TX_PACKET_REC)]
    mov     x1, xzr
    mov     x2, #K18_DMA_PAGE_BYTES
    bl      k18_dma_for_device_read
    cbnz    x0, .Lprepare_tx_return

    ldr     x9, [x19, #(8 * K18_PROBE_TX_DESC_REC)]
    ldr     x9, [x9, #K18_DMA_REC_BASE]
    str     x20, [x9]                 // Identity-mapped physical packet address.
    stp     w22, wzr, [x9, #8]        // Length, flags=0, next=0.

    adrp    x0, .Lprobe_tx_queue
    add     x0, x0, :lo12:.Lprobe_tx_queue
    mov     w9, #K18_PROBE_QUEUE_SIZE
    strh    w9, [x0, #K18_VMIO_Q_SIZE]
    adrp    x9, .Lprobe_tx_owners
    add     x9, x9, :lo12:.Lprobe_tx_owners
    adrp    x11, .Lprobe_tx_capacities
    add     x11, x11, :lo12:.Lprobe_tx_capacities
    str     w22, [x11]
    str     x9, [x0, #K18_VMIO_Q_OWNERS]
    str     x11, [x0, #K18_VMIO_Q_CAPACITIES]
    mov     x1, xzr                   // Descriptor 0.
    ldr     x3, [x19, #(8 * K18_PROBE_TX_AVAIL_REC)]
    ldr     x2, [x3, #K18_DMA_REC_BASE]
    bl      k18_virtio_queue_submit
    b       .Lprepare_tx_return
.Lprepare_tx_busy:
    mov     x0, #K18_VMIO_ERR_OWNER
    b       .Lprepare_tx_return
.Lprepare_tx_invalid:
    mov     x0, #K18_VMIO_ERR_QUEUE
.Lprepare_tx_return:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

// x0=DRIVER_OK transport state. Notify TX and wait for its next completion.
// Error paths retain device ownership of the packet page.
.type .Lprobe_complete_tx,%function
.Lprobe_complete_tx:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x1, #K18_PROBE_TX_QUEUE
    mov     x2, xzr
    mov     x3, xzr
    bl      k18_virtio_queue_notify
    cbnz    x0, .Lcomplete_tx_return

    adrp    x19, .Lprobe_dma_records
    add     x19, x19, :lo12:.Lprobe_dma_records
    ldr     x0, [x19, #(8 * K18_PROBE_TX_USED_REC)]
    adrp    x20, .Lprobe_tx_queue
    add     x20, x20, :lo12:.Lprobe_tx_queue
    mov     x1, x20
    bl      .Lprobe_poll_used
    cbnz    x0, .Lcomplete_tx_return
    orr     w9, w2, w3                // Only descriptor 0 with zero used length.
    cbnz    w9, .Lcomplete_tx_invalid
    mov     x0, x20
    bl      k18_virtio_queue_complete
    cbnz    x0, .Lcomplete_tx_return
    ldr     x0, [x19, #(8 * K18_PROBE_TX_PACKET_REC)]
    bl      k18_dma_device_read_done
    b       .Lcomplete_tx_return
.Lcomplete_tx_invalid:
    mov     x0, #K18_VMIO_ERR_QUEUE
.Lcomplete_tx_return:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

// x0=shared used-ring DMA record, x1=private queue ledger.
// Return status, used index, descriptor ID and length for the one pending entry.
.type .Lprobe_poll_used,%function
.Lprobe_poll_used:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x1
    mov     x20, x0
    ldrh    w9, [x19, #K18_VMIO_Q_SIZE]
    cmp     w9, #K18_PROBE_QUEUE_SIZE
    b.ne    .Lpoll_used_invalid
    ldrh    w9, [x19, #K18_VMIO_Q_OUTSTANDING]
    cmp     w9, #1
    b.ne    .Lpoll_used_invalid
    ldr     x21, [x20, #K18_DMA_REC_BASE]
    bl      k18_clock_frequency
    cbz     x0, .Lpoll_used_timeout
    mov     x22, x0                   // One second of counter ticks.
    bl      k18_clock_read
    mov     x23, x0
    mov     w24, #K18_PROBE_POLL_LIMIT
.Lpoll_used_next:
    bl      k18_clock_read
    sub     x9, x0, x23               // Elapsed ticks modulo 2^64.
    cmp     x9, x22
    b.hs    .Lpoll_used_timeout
    ldrh    w9, [x21, #K18_PROBE_RING_IDX]
    ldrh    w10, [x19, #K18_VMIO_Q_LAST_USED]
    cmp     w9, w10
    b.ne    .Lpoll_used_acquire
    subs    w24, w24, #1
    b.ne    .Lpoll_used_next
.Lpoll_used_timeout:
    mov     x0, #K18_VMIO_ERR_TIMEOUT
    b       .Lpoll_used_return

.Lpoll_used_acquire:
    add     w10, w10, #1
    uxth    w10, w10
    cmp     w9, w10
    b.ne    .Lpoll_used_invalid
    mov     w24, w9
    mov     x0, x20
    mov     x1, xzr
    mov     x2, #K18_DMA_PAGE_BYTES
    bl      k18_dma_shared_read_acquire
    cbnz    x0, .Lpoll_used_return
    ldrh    w9, [x19, #K18_VMIO_Q_LAST_USED]
    and     w9, w9, #(K18_PROBE_QUEUE_SIZE - 1)
    add     x9, x21, x9, lsl #3
    ldp     w2, w3, [x9, #K18_PROBE_RING_FIRST]
    mov     w1, w24
    b       .Lpoll_used_return
.Lpoll_used_invalid:
    mov     x0, #K18_VMIO_ERR_INDEX
.Lpoll_used_return:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

// x0=CPU-owned virtio packet, x1=validated byte count, x2=expected DHCP state.
.type .Lprobe_accept_dhcp,%function
.Lprobe_accept_dhcp:
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    str     x2, [sp, #168]
    mov     x19, x0
    mov     x20, x1
    bl      k18_probe_validate_rx_header
    cbnz    x0, .Loffer_invalid
    add     x19, x19, #K18_PROBE_VNET_HEADER
    sub     x20, x20, #K18_PROBE_VNET_HEADER
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #64
    bl      k18_net_eth_parse
    cbnz    x0, .Loffer_invalid
    ldrh    w9, [sp, #(64 + K18_ETH_OUT_TYPE)]
    cmp     w9, #0x800
    b.ne    .Loffer_invalid
    ldr     w9, [sp, #(64 + K18_ETH_OUT_DST)]
    cmn     w9, #1
    b.ne    .Loffer_invalid
    ldrh    w9, [sp, #(68 + K18_ETH_OUT_DST)]
    mov     w10, #0xffff
    cmp     w9, w10
    b.ne    .Loffer_invalid
    adr     x24, .Lprobe_offer_peer
    ldur    w9, [sp, #(64 + K18_ETH_OUT_SRC)]
    ldr     w10, [x24]
    cmp     w9, w10
    b.ne    .Loffer_invalid
    ldrh    w9, [sp, #(68 + K18_ETH_OUT_SRC)]
    ldrh    w10, [x24, #4]
    cmp     w9, w10
    b.ne    .Loffer_invalid

    add     x0, x19, #K18_ETH_HEADER_BYTES
    sub     x20, x20, #K18_ETH_HEADER_BYTES
    mov     x1, x20
    add     x21, sp, #80
    mov     x2, x21
    bl      k18_net_ipv4_parse
    cbnz    x0, .Loffer_invalid
    ldr     w9, [x21, #K18_NET_IP_OUT_TOTAL]
    cmp     x20, x9
    b.ne    .Loffer_invalid
    ldr     w9, [x21, #K18_NET_IP_OUT_SOURCE]
    ldr     w10, [x24, #8]
    cmp     w9, w10
    b.ne    .Loffer_invalid
    ldr     w9, [x21, #K18_NET_IP_OUT_DEST]
    cmn     w9, #1
    b.ne    .Loffer_invalid

    mov     x0, x21
    ldr     x1, [x21, #K18_NET_IP_OUT_PAYLOAD]
    add     x22, sp, #144
    mov     x2, x22
    bl      k18_net_udp_parse
    cbnz    x0, .Loffer_invalid
    ldrh    w9, [x22, #K18_UDP_OUT_SOURCE_PORT]
    cmp     w9, #67
    b.ne    .Loffer_invalid
    ldrh    w9, [x22, #K18_UDP_OUT_DEST_PORT]
    cmp     w9, #68
    b.ne    .Loffer_invalid
    adrp    x23, .Lprobe_dhcp_state
    add     x23, x23, :lo12:.Lprobe_dhcp_state
    bl      k18_clock_read
    mov     x3, x0
    mov     x0, x23
    ldp     x1, x2, [x22, #K18_UDP_OUT_PAYLOAD]
    bl      k18_dhcp_client_input
    cbnz    x0, .Loffer_invalid
    ldr     w9, [x23, #K18_DHCPC_ST_MODE]
    ldr     w10, [sp, #168]
    cmp     w9, w10
    b.ne    .Loffer_invalid
    ldr     w9, [x23, #K18_DHCPC_ST_OFFER_IP]
    ldr     w10, [x24, #12]
    cmp     w9, w10
    b.ne    .Loffer_invalid
    ldr     w9, [x23, #K18_DHCPC_ST_SERVER]
    ldr     w10, [x24, #8]
    cmp     w9, w10
    b.ne    .Loffer_invalid
    ldr     w9, [sp, #168]
    cmp     w9, #K18_DHCPC_BOUND
    b.ne    .Loffer_return

    // Reuse the IP view stack area after parsing to read the bound lease.
    bl      k18_clock_read
    mov     x1, x0
    mov     x0, x23
    mov     x2, x21
    bl      k18_dhcp_client_lease
    cbnz    x0, .Loffer_invalid
    ldrb    w9, [x21, #K18_DHCP_OUT_MESSAGE]
    cmp     w9, #K18_DHCP_MSG_ACK
    b.ne    .Loffer_invalid
    ldr     w9, [x21, #K18_DHCP_OUT_YIADDR]
    ldr     w10, [x24, #12]
    cmp     w9, w10
    b.ne    .Loffer_invalid
    ldr     w9, [x21, #K18_DHCP_OUT_SERVER]
    ldr     w10, [x24, #8]
    cmp     w9, w10
    b.ne    .Loffer_invalid
    ldr     w9, [x21, #K18_DHCP_OUT_ROUTER]
    cmp     w9, w10
    b.ne    .Loffer_invalid
    ldr     w9, [x21, #K18_DHCP_OUT_SUBNET]
    mov     w10, #0x00ffffff
    cmp     w9, w10
    b.ne    .Loffer_invalid
    ldr     w9, [x21, #K18_DHCP_OUT_LEASE]
    cmp     w9, #3600
    b.eq    .Loffer_return
.Loffer_invalid:
    mov     x0, #K18_DHCPC_PACKET
.Loffer_return:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    ret

.section .rodata.virtio_hw_probe,"a"
.macro K18_PROBE_CLIENT_MAC
    .byte 0x02, 0x00, 0x5e, 0x00, 0x53, 0x01
.endm
.Lprobe_tx_headers:
    .byte 255, 255, 255, 255, 255, 255
    K18_PROBE_CLIENT_MAC
    .byte 0x08, 0x00                  // IPv4 EtherType.
    .byte 0x45, 0
    .byte 0, 0                        // IPv4 total length set per payload.
    .byte 0, 0, 0, 0, 64, 17, 0, 0
    .byte 0, 0, 0, 0, 255, 255, 255, 255
.balign 8
.Lprobe_ip_tuple:
    .byte 4, 17
    .zero (K18_NET_IP_OUT_DEST - 2)
    .byte 255, 255, 255, 255
    .zero (K18_NET_IP_OUT_BYTES - K18_NET_IP_OUT_DEST - 4)
.balign 4
.Lprobe_offer_peer:
    .byte 0x02, 0x00, 0x5e, 0x00, 0x53, 0x02, 0, 0
    .byte 10, 0, 2, 2
    .byte 10, 0, 2, 15
.Lno_candidate_marker:
    .ascii "K18 ARM virtio probe no matching coherent net candidate\r\n"
.Lno_candidate_end:
.Linit_backend_marker:
    .ascii "K18 ARM virtio probe backend error\r\n"
.Linit_backend_end:
.Linit_timeout_marker:
    .ascii "K18 ARM virtio probe timeout\r\n"
.Linit_timeout_end:
.Linit_features_marker:
    .ascii "K18 ARM virtio probe feature negotiation failed\r\n"
.Linit_features_end:
.Linit_status_marker:
    .ascii "K18 ARM virtio probe device status rejected\r\n"
.Linit_status_end:
.Linit_auth_marker:
    .ascii "K18 ARM virtio probe authorization rejected\r\n"
.Linit_auth_end:
.Linit_other_marker:
    .ascii "K18 ARM virtio probe transport initialization failed\r\n"
.Linit_other_end:
.Lstate_failed_marker:
    .ascii "K18 ARM virtio probe unexpected FEATURES_OK state\r\n"
.Lstate_failed_end:
.Lqueue_failed_marker:
    .ascii "K18 ARM virtio probe queue activation failed\r\n"
.Lqueue_failed_end:
.Ltx_failed_marker:
    .ascii "K18 ARM virtio probe TX failed\r\n"
.Ltx_failed_end:
.Ltx_pass_marker:
    .ascii "K18 ARM virtio TX completion pass\r\n"
.Ltx_pass_end:
.Ltx_reuse_marker:
    .ascii "K18 ARM virtio TX reuse completion pass\r\n"
.Ltx_reuse_end:
.Lrx_failed_marker:
    .ascii "K18 ARM virtio probe RX failed\r\n"
.Lrx_failed_end:
.Lrx_pass_marker:
    .ascii "K18 ARM virtio RX completion pass\r\n"
.Lrx_pass_end:
.Lrx_reuse_marker:
    .ascii "K18 ARM virtio RX reuse completion pass\r\n"
.Lrx_reuse_end:
.Loffer_failed_marker:
    .ascii "K18 ARM virtio probe DHCP offer rejected\r\n"
.Loffer_failed_end:
.Loffer_pass_marker:
    .ascii "K18 ARM virtio DHCP offer pass\r\n"
.Loffer_pass_end:
.Llease_failed_marker:
    .ascii "K18 ARM virtio probe DHCP lease rejected\r\n"
.Llease_failed_end:
.Llease_pass_marker:
    .ascii "K18 ARM virtio DHCP lease pass\r\n"
.Llease_pass_end:

.section .data.virtio_hw_probe,"aw"
.balign 4
.Lprobe_dhcp_config:
    .word K18_PROBE_DHCP_XID
    K18_PROBE_CLIENT_MAC
    .hword 0
    .word 0                           // Initialized from the physical counter.

.section .bss,"aw",%nobits
.balign 8
.Lprobe_bound:
    .zero 16
.balign 8
.balign 8
.Lprobe_dma_records:
    .zero (8 * K18_PROBE_DMA_RECORDS)
.balign 8
.Lprobe_qcfg:
    .zero (2 * K18_VMIO_QCFG_BYTES)
.balign 8
.Lprobe_tx_queue:
    .zero K18_VMIO_Q_STATE_BYTES
.Lprobe_tx_owners:
    .zero K18_PROBE_QUEUE_SIZE
.balign 4
.Lprobe_tx_capacities:
    .zero (4 * K18_PROBE_QUEUE_SIZE)
.balign 8
.Lprobe_rx_queue:
    .zero K18_VMIO_Q_STATE_BYTES
.Lprobe_rx_owners:
    .zero K18_PROBE_QUEUE_SIZE
.balign 4
.Lprobe_rx_capacities:
    .zero (4 * K18_PROBE_QUEUE_SIZE)
.balign 8
.Lprobe_dhcp_state:
    .zero K18_DHCPC_STATE_BYTES
.Lprobe_dhcp_payload:
    .zero K18_DHCP_REQUEST_BYTES

.section .note.GNU-stack,"",%progbits
