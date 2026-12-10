# SPDX-License-Identifier: Apache-2.0
#include "net_runtime_abi.inc"
#include "virtio_mmio_abi.inc"
#include "virtio_mmio_hw_abi.inc"
#include "dma_abi.inc"
#include "net_dhcp_client_abi.inc"
#include "net_service_abi.inc"
#include "net_https_app_abi.inc"
#include "tls13_record_aead_abi.inc"
#include "phase2_memory_abi.inc"
#include "phase2_platform_abi.inc"
#include "phase2_mmu_abi.inc"

.section .text.boot,"ax"
.global _start
_start:
    msr     daifset, #15
    adrp    x9, test_stack_top
    add     x9, x9, :lo12:test_stack_top
    mov     sp, x9
    adrp    x9, test_clock_sample
    add     x9, x9, :lo12:test_clock_sample
    mov     x10, #1
    str     x10, [x9]
    bl      test_config_reads
    cbz     x0, 1f
    ldr     x0, =msg_fail_config
    b       test_fail
1:
    bl      test_runtime_selection
    cbz     x0, 2f
    ldr     x0, =msg_fail_runtime
    b       test_fail
2:
    bl      test_product_net_start
    cbz     x0, 3f
    ldr     x0, =msg_fail_product_start
    b       test_fail
3:
    bl      test_dhcp_used_ring_wrap
    cbz     x0, 4f
    ldr     x0, =msg_fail_used_ring_wrap
    b       test_fail
4:
    bl      test_dhcp_acquisition_drops
    cbz     x0, 41f
    ldr     x0, =msg_fail_dhcp_acquisition
    b       test_fail
41:
    mov     x0, #K18_NETRT_RUNNING
    bl      test_tx_rejects_written_bytes
    cbz     x0, 5f
    ldr     x0, =msg_fail_dhcp_tx_len
    b       test_fail
5:
    mov     x0, #K18_NETRT_LEASE_BOUND
    bl      test_tx_rejects_written_bytes
    cbz     x0, 6f
    ldr     x0, =msg_fail_bound_tx_len
    b       test_fail
6:
    bl      test_runtime_lease_guard
    cbz     x0, 7f
    ldr     x0, =msg_fail_lease_guard
    b       test_fail
7:
    bl      test_bound_maintenance
    cbnz    x0, test_fail
    bl      test_https_lease_loss
    cbnz    x0, test_fail
    bl      test_dma_epochs
    cbnz    x0, test_fail
    ldr     x0, =msg_pass
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_success
    hlt     #0xf000
1:  wfe
    b       1b
test_fail:
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_failure
    hlt     #0xf000
2:  wfe
    b       2b

test_config_reads:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    adrp    x19, k18_vmio_hw_context
    add     x19, x19, :lo12:k18_vmio_hw_context
    adrp    x20, fake_mmio
    add     x20, x20, :lo12:fake_mmio
    mov     w9, #0x1234
    str     w9, [x20, #0x0fc]
    ldr     w9, =0x33221102
    str     w9, [x20, #0x100]
    mov     w9, #0x00005544
    str     w9, [x20, #0x104]
    adrp    x9, k18_vmio_hw_model_read_count
    add     x9, x9, :lo12:k18_vmio_hw_model_read_count
    str     wzr, [x9]

    // Before bind, fail without a config load.
    adrp    x0, k18_platform_output
    add     x0, x0, :lo12:k18_platform_output
    adrp    x1, k18_mmu_output
    add     x1, x1, :lo12:k18_mmu_output
    mov     x2, xzr
    mov     x3, #0x100
    bl      k18_virtio_mmio_hw_read_config
    cbz     x0, .Lcfg_test_fail
    adrp    x9, k18_vmio_hw_model_read_count
    add     x9, x9, :lo12:k18_vmio_hw_model_read_count
    ldr     w10, [x9]
    cbnz    w10, .Lcfg_test_fail

    // Bind rejects a copied transport state even when its pointer is aligned.
    adrp    x0, k18_platform_output
    add     x0, x0, :lo12:k18_platform_output
    adrp    x1, k18_mmu_output
    add     x1, x1, :lo12:k18_mmu_output
    mov     x2, xzr
    adrp    x3, fake_transport_state
    add     x3, x3, :lo12:fake_transport_state
    bl      k18_virtio_mmio_hw_bind
    cmp     x0, #K18_VMIO_HW_BIND_AUTH
    b.ne    .Lcfg_test_fail
    b       .Lcfg_test_bound_setup

.Lcfg_test_bound_setup:
    ldr     x9, =K18_VMIO_HW_CTX_MAGIC
    str     x9, [x19, #K18_VMIO_HW_CTX_MAGIC_OFF]
    adrp    x9, k18_platform_output
    add     x9, x9, :lo12:k18_platform_output
    str     x9, [x19, #K18_VMIO_HW_CTX_PLATFORM]
    adrp    x9, k18_mmu_output
    add     x9, x9, :lo12:k18_mmu_output
    str     x9, [x19, #K18_VMIO_HW_CTX_MMU]
    str     x20, [x19, #K18_VMIO_HW_CTX_BASE]
    mov     w9, #K18_VMIO_HW_APERTURE
    str     w9, [x19, #K18_VMIO_HW_CTX_BYTES_OFF]
    str     wzr, [x19, #K18_VMIO_HW_CTX_CANDIDATE]
    adrp    x9, k18_vmio_hw_transport_state
    add     x9, x9, :lo12:k18_vmio_hw_transport_state
    str     x9, [x19, #K18_VMIO_HW_CTX_TRANSPORT]
    adrp    x10, k18_vmio_hw_transport_state
    add     x10, x10, :lo12:k18_vmio_hw_transport_state
    adrp    x11, k18_vmio_hw_ops
    add     x11, x11, :lo12:k18_vmio_hw_ops
    str     x11, [x10, #K18_VMIO_STATE_OPS]
    adrp    x11, k18_platform_output
    add     x11, x11, :lo12:k18_platform_output
    str     x11, [x10, #K18_VMIO_STATE_PLATFORM_PROOF]
    adrp    x11, k18_mmu_output
    add     x11, x11, :lo12:k18_mmu_output
    str     x11, [x10, #K18_VMIO_STATE_MMU_PROOF]
    str     wzr, [x10, #K18_VMIO_STATE_CANDIDATE]
    mov     x11, #K18_VMIO_HW_APERTURE
    str     x11, [x10, #K18_VMIO_STATE_APERTURE]
    mov     w9, #(K18_VMIO_STATUS_ACK | K18_VMIO_STATUS_DRIVER | K18_VMIO_STATUS_FEATURES_OK)
    str     w9, [x10, #K18_VMIO_STATE_STATUS]
    str     wzr, [x10, #K18_VMIO_STATE_FEATURES_LO]

    // Missing VIRTIO_NET_F_MAC must reject before touching config space.
    adrp    x0, k18_platform_output
    add     x0, x0, :lo12:k18_platform_output
    adrp    x1, k18_mmu_output
    add     x1, x1, :lo12:k18_mmu_output
    mov     x2, xzr
    mov     x3, #0x100
    bl      k18_virtio_mmio_hw_read_config
    cbz     x0, .Lcfg_test_fail
    adrp    x9, k18_vmio_hw_model_read_count
    add     x9, x9, :lo12:k18_vmio_hw_model_read_count
    ldr     w10, [x9]
    cbnz    w10, .Lcfg_test_fail

    // With the negotiated feature, only config generation and aligned
    // device-config words are readable.
    adrp    x9, k18_vmio_hw_transport_state
    add     x9, x9, :lo12:k18_vmio_hw_transport_state
    mov     w10, #K18_VMIO_NET_F_MAC
    str     w10, [x9, #K18_VMIO_STATE_FEATURES_LO]
    adrp    x0, k18_platform_output
    add     x0, x0, :lo12:k18_platform_output
    bl      .Lreset_read_count
    adrp    x0, k18_platform_output
    add     x0, x0, :lo12:k18_platform_output
    adrp    x1, k18_mmu_output
    add     x1, x1, :lo12:k18_mmu_output
    mov     x2, xzr
    mov     x3, #0x0fc
    bl      k18_virtio_mmio_hw_read_config
    cbnz    x0, .Lcfg_test_fail
    mov     w9, #0x1234
    cmp     w1, w9
    b.ne    .Lcfg_test_fail
    mov     x0, x19
    bl      .Lreset_read_count
    adrp    x0, k18_platform_output
    add     x0, x0, :lo12:k18_platform_output
    adrp    x1, k18_mmu_output
    add     x1, x1, :lo12:k18_mmu_output
    mov     x2, xzr
    mov     x3, #0x100
    bl      k18_virtio_mmio_hw_read_config
    cbnz    x0, .Lcfg_test_fail
    ldr     x9, =0x33221102
    cmp     w1, w9
    b.ne    .Lcfg_test_fail

    // Bad offsets and mismatched canonical inputs fail before config reads.
    adrp    x9, k18_vmio_hw_model_read_count
    add     x9, x9, :lo12:k18_vmio_hw_model_read_count
    str     wzr, [x9]
    mov     x10, #0x201
    bl      .Lconfig_case_bad_offset
    mov     x10, #0xf8
    bl      .Lconfig_case_bad_offset
    mov     x10, #0x200
    bl      .Lconfig_case_bad_offset
    mov     x10, #0x102
    bl      .Lconfig_case_bad_offset

    // Wrong platform/MMU/candidate and missing active status are rejected.
    adrp    x9, k18_vmio_hw_model_read_count
    add     x9, x9, :lo12:k18_vmio_hw_model_read_count
    str     wzr, [x9]
    adrp    x0, fake_platform
    add     x0, x0, :lo12:fake_platform
    adrp    x1, k18_mmu_output
    add     x1, x1, :lo12:k18_mmu_output
    mov     x2, xzr
    mov     x3, #0x100
    bl      k18_virtio_mmio_hw_read_config
    cbz     x0, .Lcfg_test_fail
    adrp    x0, k18_platform_output
    add     x0, x0, :lo12:k18_platform_output
    adrp    x1, fake_mmu
    add     x1, x1, :lo12:fake_mmu
    mov     x2, xzr
    mov     x3, #0x100
    bl      k18_virtio_mmio_hw_read_config
    cbz     x0, .Lcfg_test_fail
    adrp    x0, k18_platform_output
    add     x0, x0, :lo12:k18_platform_output
    adrp    x1, k18_mmu_output
    add     x1, x1, :lo12:k18_mmu_output
    mov     x2, #1
    mov     x3, #0x100
    bl      k18_virtio_mmio_hw_read_config
    cbz     x0, .Lcfg_test_fail
    // The active transport record must match the binding in every field.
    adrp    x9, k18_vmio_hw_transport_state
    add     x9, x9, :lo12:k18_vmio_hw_transport_state
    str     xzr, [x9, #K18_VMIO_STATE_OPS]
    bl      .Lread_config_expect_reject
    cbnz    x0, .Lcfg_test_fail
    adrp    x9, k18_vmio_hw_transport_state
    add     x9, x9, :lo12:k18_vmio_hw_transport_state
    adrp    x10, k18_vmio_hw_ops
    add     x10, x10, :lo12:k18_vmio_hw_ops
    str     x10, [x9, #K18_VMIO_STATE_OPS]
    str     xzr, [x9, #K18_VMIO_STATE_PLATFORM_PROOF]
    bl      .Lread_config_expect_reject
    cbnz    x0, .Lcfg_test_fail
    adrp    x9, k18_vmio_hw_transport_state
    add     x9, x9, :lo12:k18_vmio_hw_transport_state
    adrp    x10, k18_platform_output
    add     x10, x10, :lo12:k18_platform_output
    str     x10, [x9, #K18_VMIO_STATE_PLATFORM_PROOF]
    str     xzr, [x9, #K18_VMIO_STATE_MMU_PROOF]
    bl      .Lread_config_expect_reject
    cbnz    x0, .Lcfg_test_fail
    adrp    x9, k18_vmio_hw_transport_state
    add     x9, x9, :lo12:k18_vmio_hw_transport_state
    adrp    x10, k18_mmu_output
    add     x10, x10, :lo12:k18_mmu_output
    str     x10, [x9, #K18_VMIO_STATE_MMU_PROOF]
    mov     w10, #1
    str     w10, [x9, #K18_VMIO_STATE_CANDIDATE]
    bl      .Lread_config_expect_reject
    cbnz    x0, .Lcfg_test_fail
    adrp    x9, k18_vmio_hw_transport_state
    add     x9, x9, :lo12:k18_vmio_hw_transport_state
    str     wzr, [x9, #K18_VMIO_STATE_CANDIDATE]
    str     wzr, [x9, #K18_VMIO_STATE_APERTURE]
    bl      .Lread_config_expect_reject
    cbnz    x0, .Lcfg_test_fail
    adrp    x9, k18_vmio_hw_transport_state
    add     x9, x9, :lo12:k18_vmio_hw_transport_state
    mov     x10, #K18_VMIO_HW_APERTURE
    str     x10, [x9, #K18_VMIO_STATE_APERTURE]
    adrp    x9, k18_vmio_hw_context
    add     x9, x9, :lo12:k18_vmio_hw_context
    adrp    x10, fake_transport_state
    add     x10, x10, :lo12:fake_transport_state
    str     x10, [x9, #K18_VMIO_HW_CTX_TRANSPORT]
    bl      .Lread_config_expect_reject
    cbnz    x0, .Lcfg_test_fail
    adrp    x9, k18_vmio_hw_context
    add     x9, x9, :lo12:k18_vmio_hw_context
    adrp    x10, k18_vmio_hw_transport_state
    add     x10, x10, :lo12:k18_vmio_hw_transport_state
    str     x10, [x9, #K18_VMIO_HW_CTX_TRANSPORT]
    // FEATURES_OK without the required status bits must not touch config.
    adrp    x9, k18_vmio_hw_transport_state
    add     x9, x9, :lo12:k18_vmio_hw_transport_state
    str     wzr, [x9, #K18_VMIO_STATE_STATUS]
    adrp    x0, k18_platform_output
    add     x0, x0, :lo12:k18_platform_output
    adrp    x1, k18_mmu_output
    add     x1, x1, :lo12:k18_mmu_output
    mov     x2, xzr
    mov     x3, #0x100
    bl      k18_virtio_mmio_hw_read_config
    cbz     x0, .Lcfg_test_fail
    mov     w9, #(K18_VMIO_STATUS_ACK | K18_VMIO_STATUS_DRIVER | K18_VMIO_STATUS_FEATURES_OK)
    adrp    x10, k18_vmio_hw_transport_state
    add     x10, x10, :lo12:k18_vmio_hw_transport_state
    str     w9, [x10, #K18_VMIO_STATE_STATUS]
    adrp    x9, k18_vmio_hw_model_read_count
    add     x9, x9, :lo12:k18_vmio_hw_model_read_count
    ldr     w10, [x9]
    cbnz    w10, .Lcfg_test_fail

    // A config write is not in the hardware backend allowlist.
    mov     x0, x19
    mov     x1, #0x100
    ldr     x2, =0xdeadbeef
    bl      k18_virtio_mmio_hw_write32
    cbz     x0, .Lcfg_test_fail
    ldr     w9, [x20, #0x100]
    ldr     w10, =0x33221102
    cmp     w9, w10
    b.ne    .Lcfg_test_fail

    // The MAC helper reads generation before and after both words.
    adrp    x20, fake_mmio
    add     x20, x20, :lo12:fake_mmio
    mov     w9, #0x1234
    str     w9, [x20, #0x0fc]
    ldr     w9, =0x33221102
    str     w9, [x20, #0x100]
    mov     w9, #0x00005544
    str     w9, [x20, #0x104]
    adrp    x9, k18_vmio_hw_model_generation_reads
    add     x9, x9, :lo12:k18_vmio_hw_model_generation_reads
    str     wzr, [x9]
    adrp    x9, k18_vmio_hw_model_generation_after
    add     x9, x9, :lo12:k18_vmio_hw_model_generation_after
    mov     w10, #0x1234
    str     w10, [x9]
    adrp    x0, k18_platform_output
    add     x0, x0, :lo12:k18_platform_output
    adrp    x1, k18_mmu_output
    add     x1, x1, :lo12:k18_mmu_output
    mov     x2, xzr
    adrp    x3, mac_out
    add     x3, x3, :lo12:mac_out
    mov     x4, #6
    bl      k18_virtio_mmio_hw_read_mac
    cbnz    x0, .Lcfg_test_fail
    cmp     x1, #6
    b.ne    .Lcfg_test_fail
    adrp    x9, mac_out
    add     x9, x9, :lo12:mac_out
    ldr     w10, [x9]
    ldr     w11, =0x33221102
    cmp     w10, w11
    b.ne    .Lcfg_test_fail
    ldrh    w10, [x9, #4]
    mov     w11, #0x5544
    cmp     w10, w11
    b.ne    .Lcfg_test_fail

    // Reject generation changes, short output, zero MAC with unrelated upper
    // config bytes, multicast MAC and broadcast MAC.
    adrp    x9, k18_vmio_hw_model_generation_after
    add     x9, x9, :lo12:k18_vmio_hw_model_generation_after
    mov     w10, #0x1235
    str     w10, [x9]
    adrp    x9, k18_vmio_hw_model_generation_reads
    add     x9, x9, :lo12:k18_vmio_hw_model_generation_reads
    str     wzr, [x9]
    adrp    x0, k18_platform_output
    add     x0, x0, :lo12:k18_platform_output
    adrp    x1, k18_mmu_output
    add     x1, x1, :lo12:k18_mmu_output
    mov     x2, xzr
    adrp    x3, mac_out
    add     x3, x3, :lo12:mac_out
    mov     x4, #6
    bl      k18_virtio_mmio_hw_read_mac
    cbz     x0, .Lcfg_test_fail
    adrp    x9, k18_vmio_hw_model_generation_after
    add     x9, x9, :lo12:k18_vmio_hw_model_generation_after
    mov     w10, #0x1234
    str     w10, [x9]
    adrp    x9, k18_vmio_hw_model_generation_reads
    add     x9, x9, :lo12:k18_vmio_hw_model_generation_reads
    str     wzr, [x9]
    adrp    x0, k18_platform_output
    add     x0, x0, :lo12:k18_platform_output
    adrp    x1, k18_mmu_output
    add     x1, x1, :lo12:k18_mmu_output
    mov     x2, xzr
    adrp    x3, mac_out
    add     x3, x3, :lo12:mac_out
    mov     x4, #5
    bl      k18_virtio_mmio_hw_read_mac
    cbz     x0, .Lcfg_test_fail
    mov     w9, wzr
    str     w9, [x20, #0x100]
    str     w9, [x20, #0x104]
    mov     w9, #0xabcd0000
    str     w9, [x20, #0x104]
    adrp    x0, k18_platform_output
    add     x0, x0, :lo12:k18_platform_output
    adrp    x1, k18_mmu_output
    add     x1, x1, :lo12:k18_mmu_output
    mov     x2, xzr
    adrp    x3, mac_out
    add     x3, x3, :lo12:mac_out
    mov     x4, #6
    bl      k18_virtio_mmio_hw_read_mac
    cbz     x0, .Lcfg_test_fail
    ldr     w9, =0x33221101
    str     w9, [x20, #0x100]
    adrp    x0, k18_platform_output
    add     x0, x0, :lo12:k18_platform_output
    adrp    x1, k18_mmu_output
    add     x1, x1, :lo12:k18_mmu_output
    mov     x2, xzr
    adrp    x3, mac_out
    add     x3, x3, :lo12:mac_out
    mov     x4, #6
    bl      k18_virtio_mmio_hw_read_mac
    cbz     x0, .Lcfg_test_fail
    mov     w9, #-1
    str     w9, [x20, #0x100]
    str     w9, [x20, #0x104]
    adrp    x0, k18_platform_output
    add     x0, x0, :lo12:k18_platform_output
    adrp    x1, k18_mmu_output
    add     x1, x1, :lo12:k18_mmu_output
    mov     x2, xzr
    adrp    x3, mac_out
    add     x3, x3, :lo12:mac_out
    mov     x4, #6
    bl      k18_virtio_mmio_hw_read_mac
    cbz     x0, .Lcfg_test_fail

    mov     x0, xzr
    b       .Lcfg_test_return
.Lcfg_test_fail:
    mov     x0, #1
.Lcfg_test_return:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

.Lreset_read_count:
    adrp    x9, k18_vmio_hw_model_read_count
    add     x9, x9, :lo12:k18_vmio_hw_model_read_count
    str     wzr, [x9]
    ret

.Lread_config_expect_reject:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    adrp    x0, k18_platform_output
    add     x0, x0, :lo12:k18_platform_output
    adrp    x1, k18_mmu_output
    add     x1, x1, :lo12:k18_mmu_output
    mov     x2, xzr
    mov     x3, #0x100
    bl      k18_virtio_mmio_hw_read_config
    cbz     x0, .Lexpect_reject_bad
    adrp    x9, k18_vmio_hw_model_read_count
    add     x9, x9, :lo12:k18_vmio_hw_model_read_count
    ldr     w9, [x9]
    cbnz    w9, .Lexpect_reject_bad
    mov     x0, xzr
    ldp     x29, x30, [sp], #16
    ret
.Lexpect_reject_bad:
    mov     x0, #1
    ldp     x29, x30, [sp], #16
    ret

// x0 ignored, x10=invalid offset. Used offsets must fail before the fake MMIO
// backend's read counter changes.
.Lconfig_case_bad_offset:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    adrp    x0, k18_platform_output
    add     x0, x0, :lo12:k18_platform_output
    adrp    x1, k18_mmu_output
    add     x1, x1, :lo12:k18_mmu_output
    mov     x2, xzr
    mov     x3, x10
    bl      k18_virtio_mmio_hw_read_config
    cbz     x0, .Lconfig_offset_fail
    adrp    x9, k18_vmio_hw_model_read_count
    add     x9, x9, :lo12:k18_vmio_hw_model_read_count
    ldr     w9, [x9]
    cbnz    w9, .Lconfig_offset_fail
    mov     x0, xzr
    ldp     x29, x30, [sp], #16
    ret
.Lconfig_offset_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #16
    ret

test_runtime_selection:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    bl      .Lprepare_runtime
    // No candidates.
    mov     w20, #1
    adrp    x9, k18_platform_output
    add     x9, x9, :lo12:k18_platform_output
    str     wzr, [x9, #K18_PLATFORM_OUT_VIRTIO_COUNT]
    bl      .Lrun_runtime_init
    cmp     x0, #K18_NETRT_ERR_NO_CANDIDATE
    b.ne    .Lruntime_test_fail

    // A candidate without coherent proof is skipped.
    mov     w20, #2
    bl      .Lprepare_runtime
    adrp    x9, k18_platform_output
    add     x9, x9, :lo12:k18_platform_output
    str     wzr, [x9, #K18_PLATFORM_OUT_VIRTIO_COHERENT_MASK]
    adrp    x9, k18_platform_output
    add     x9, x9, :lo12:k18_platform_output
    mov     w10, #1
    str     w10, [x9, #K18_PLATFORM_OUT_VIRTIO_COUNT]
    adrp    x9, k18_mmu_output
    add     x9, x9, :lo12:k18_mmu_output
    str     w10, [x9, #K18_MMU_OUT_VIRTIO_COUNT]
    bl      .Lrun_runtime_init
    cmp     x0, #K18_NETRT_ERR_NO_COHERENT
    b.ne    .Lruntime_test_fail

    // A coherent candidate with a mismatched MMU authorization is rejected.
    mov     w20, #3
    bl      .Lprepare_runtime
    adrp    x9, k18_mmu_output
    add     x9, x9, :lo12:k18_mmu_output
    adrp    x10, k18_platform_output
    add     x10, x10, :lo12:k18_platform_output
    mov     w11, #1
    str     w11, [x10, #K18_PLATFORM_OUT_VIRTIO_COUNT]
    adrp    x10, k18_mmu_output
    add     x10, x10, :lo12:k18_mmu_output
    str     w11, [x10, #K18_MMU_OUT_VIRTIO_COUNT]
    mov     x10, #0x30000000
    str     x10, [x9, #K18_MMU_OUT_VIRTIO_OFFSET]
    bl      .Lrun_runtime_init
    cmp     x0, #K18_NETRT_ERR_AUTH
    b.ne    .Lruntime_test_fail
    mov     x0, xzr
    b       .Lruntime_test_return
.Lruntime_test_fail:
    cmp     w20, #1
    b.ne    1f
    ldr     x0, =msg_runtime_1
    b       .Lruntime_print_fail
1:  cmp     w20, #2
    b.ne    2f
    ldr     x0, =msg_runtime_2
    b       .Lruntime_print_fail
2:  cmp     w20, #3
    b.ne    3f
    ldr     x0, =msg_runtime_3
    b       .Lruntime_print_fail
3:  cmp     w20, #4
    b.ne    4f
    ldr     x0, =msg_runtime_4
    b       .Lruntime_print_fail
4:  cmp     w20, #5
    b.ne    5f
    ldr     x0, =msg_runtime_5
    b       .Lruntime_print_fail
5:  cmp     w20, #6
    b.ne    6f
    ldr     x0, =msg_runtime_6
    b       .Lruntime_print_fail
6:  ldr     x0, =msg_runtime_7
.Lruntime_print_fail:
    bl      semihost_write0
    mov     x0, #1
.Lruntime_test_return:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

.Lprepare_runtime:
    adrp    x9, k18_platform_output
    add     x9, x9, :lo12:k18_platform_output
    ldr     x10, =K18_PLATFORM_MAGIC
    str     x10, [x9, #K18_PLATFORM_OUT_MAGIC]
    mov     w10, #K18_PLATFORM_ABI_VERSION
    str     w10, [x9, #K18_PLATFORM_OUT_VERSION]
    str     wzr, [x9, #K18_PLATFORM_OUT_STATUS]
    mov     w10, #(K18_PLATFORM_FLAG_CANDIDATES_VALID | K18_PLATFORM_FLAG_VIRTIO_RECORDED)
    str     w10, [x9, #K18_PLATFORM_OUT_FLAGS]
    mov     w10, #2
    str     w10, [x9, #K18_PLATFORM_OUT_VIRTIO_COUNT]
    mov     x10, #3
    str     x10, [x9, #K18_PLATFORM_OUT_VIRTIO_COHERENT_MASK]
    add     x11, x9, #K18_PLATFORM_OUT_VIRTIO_OFFSET
    mov     x12, #0x10000000
    mov     x13, #K18_VMIO_HW_APERTURE
    stp     x12, x13, [x11]
    ldr     x12, =0x10001000
    stp     x12, x13, [x11, #K18_PLATFORM_RANGE_BYTES]

    adrp    x9, k18_mmu_output
    add     x9, x9, :lo12:k18_mmu_output
    ldr     x10, =K18_MMU_MAGIC
    str     x10, [x9, #K18_MMU_OUT_MAGIC]
    mov     w10, #K18_MMU_ABI_VERSION
    str     w10, [x9, #K18_MMU_OUT_VERSION]
    str     wzr, [x9, #K18_MMU_OUT_STATUS]
    mov     w10, #2
    str     w10, [x9, #K18_MMU_OUT_VIRTIO_COUNT]
    mov     w10, #K18_MMU_AUTH_RECORD_VERSION
    str     w10, [x9, #K18_MMU_OUT_AUTH_RECORD_VERSION]
    ldr     x10, =0x40000000
    str     x10, [x9, #K18_MMU_OUT_TTBR0]
    mov     w10, #1
    str     w10, [x9, #K18_MMU_OUT_TABLE_COUNT]
    str     w10, [x9, #K18_MMU_OUT_MAPPING_COUNT]
    add     x11, x9, #K18_MMU_OUT_VIRTIO_OFFSET
    mov     x12, #0x10000000
    mov     x13, #K18_VMIO_HW_APERTURE
    stp     x12, x13, [x11]
    ldr     x12, =0x10001000
    stp     x12, x13, [x11, #K18_MMU_OUT_VIRTIO_RECORD_BYTES]

    adrp    x9, k18_memory_state
    add     x9, x9, :lo12:k18_memory_state
    ldr     x10, =K18_MEMORY_MAGIC
    str     x10, [x9, #K18_MEMORY_MAGIC_OFFSET]
    mov     w10, #K18_MEMORY_VERSION
    str     w10, [x9, #K18_MEMORY_VERSION_OFFSET]
    str     wzr, [x9, #K18_MEMORY_STATUS_OFFSET]
    ret

test_product_net_start:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    bl      .Lprepare_runtime

    // One strict, coherent, MMU-authorized candidate points at the RAM MMIO
    // model. This test expects product runtime init to post RX and Discover.
    adrp    x19, fake_mmio
    add     x19, x19, :lo12:fake_mmio
    ldr     w9, =K18_VMIO_MAGIC
    str     w9, [x19, #K18_VMIO_REG_MAGIC]
    mov     w9, #K18_VMIO_VERSION_2
    str     w9, [x19, #K18_VMIO_REG_VERSION]
    mov     w9, #K18_VMIO_DEVICE_NET
    str     w9, [x19, #K18_VMIO_REG_DEVICE_ID]
    mov     w9, #0x1af4
    str     w9, [x19, #K18_VMIO_REG_VENDOR_ID]
    mov     w9, #(K18_VMIO_NET_F_MAC | (1 << 15) | K18_VMIO_FEATURE_VERSION_1)
    str     w9, [x19, #K18_VMIO_REG_DEVICE_FEATURES]
    mov     w9, #8
    str     w9, [x19, #K18_VMIO_REG_QUEUE_NUM_MAX]
    mov     w9, #1
    str     w9, [x19, #0x0fc]
    ldr     w9, =0x33221102
    str     w9, [x19, #0x100]
    mov     w9, #0x00005544
    str     w9, [x19, #0x104]

    adrp    x9, k18_platform_output
    add     x9, x9, :lo12:k18_platform_output
    mov     w10, #1
    str     w10, [x9, #K18_PLATFORM_OUT_VIRTIO_COUNT]
    mov     x10, #1
    str     x10, [x9, #K18_PLATFORM_OUT_VIRTIO_COHERENT_MASK]
    add     x10, x9, #K18_PLATFORM_OUT_VIRTIO_OFFSET
    mov     x11, x19
    mov     x12, #K18_VMIO_HW_APERTURE
    stp     x11, x12, [x10]
    adrp    x9, k18_mmu_output
    add     x9, x9, :lo12:k18_mmu_output
    mov     w10, #1
    str     w10, [x9, #K18_MMU_OUT_VIRTIO_COUNT]
    add     x10, x9, #K18_MMU_OUT_VIRTIO_OFFSET
    stp     x11, x12, [x10]

    // The page allocator owns this bounded free extent in QEMU RAM.
    adrp    x9, k18_memory_state
    add     x9, x9, :lo12:k18_memory_state
    mov     w10, #1
    str     w10, [x9, #K18_MEMORY_EXTENT_COUNT_OFFSET]
    ldr     x11, =0x41000000
    ldr     x12, =0x42000000
    stp     x11, x12, [x9, #K18_MEMORY_EXTENTS_OFFSET]
    str     x11, [x9, #K18_MEMORY_LAST_END_OFFSET]

    bl      .Lrun_runtime_init
    mov     w20, #1
    cbnz    x0, .Lproduct_start_fail
    adrp    x19, k18_net_runtime_state
    add     x19, x19, :lo12:k18_net_runtime_state
    ldr     w9, [x19, #K18_NETRT_ST_STATUS]
    cmp     w9, #K18_NETRT_RUNNING
    mov     w20, #2
    b.ne    .Lproduct_start_fail
    ldr     w9, [x19, #K18_NETRT_ST_DRIVER_OK]
    cmp     w9, #1
    mov     w20, #3
    b.ne    .Lproduct_start_fail
    // The first RX and DHCP Discover descriptors must remain device-owned.
    ldrh    w9, [x19, #K18_NETRT_ST_RX_QUEUE + K18_VMIO_Q_OUTSTANDING]
    cmp     w9, #1
    mov     w20, #4
    b.ne    .Lproduct_start_fail
    ldrh    w9, [x19, #K18_NETRT_ST_TX_QUEUE + K18_VMIO_Q_OUTSTANDING]
    cmp     w9, #1
    mov     w20, #5
    b.ne    .Lproduct_start_fail
    // The live TX buffer and the RX buffer must each have the expected DMA
    // owner. Descriptor/available rings remain shared CPU writers.
    add     x9, x19, #K18_NETRT_ST_DMA_RECORDS
    ldr     x10, [x9, #48]
    ldr     w11, [x10, #K18_DMA_REC_OWNER]
    cmp     w11, #K18_DMA_OWNER_DEVICE_WRITE
    mov     w20, #6
    b.ne    .Lproduct_start_fail
    ldr     x10, [x9, #56]
    ldr     w11, [x10, #K18_DMA_REC_OWNER]
    cmp     w11, #K18_DMA_OWNER_DEVICE_READ
    mov     w20, #7
    b.ne    .Lproduct_start_fail
    ldr     x10, [x9, #40]          // TX used ring DMA record.
    ldr     x10, [x10, #K18_DMA_REC_BASE]
    mov     w11, #1
    strh    w11, [x10, #2]          // Device publishes used.idx=1.
    str     wzr, [x10, #4]          // Descriptor ID 0.
    str     wzr, [x10, #8]          // TX completion length is zero.
    dmb     oshst
    adrp    x0, k18_net_runtime_state
    add     x0, x0, :lo12:k18_net_runtime_state
    mov     x1, #2
    mov     x2, #1
    bl      k18_net_runtime_step
    cmp     x0, #K18_NETRT_OK
    mov     w20, #8
    b.ne    .Lproduct_start_fail
    cmp     x1, #K18_NETRT_RUNNING
    mov     w20, #9
    b.ne    .Lproduct_start_fail
    adrp    x19, k18_net_runtime_state
    add     x19, x19, :lo12:k18_net_runtime_state
    ldrh    w9, [x19, #K18_NETRT_ST_TX_QUEUE + K18_VMIO_Q_OUTSTANDING]
    cbnz    w9, .Lproduct_start_fail
    add     x9, x19, #K18_NETRT_ST_DMA_RECORDS
    ldr     x10, [x9, #56]
    ldr     w11, [x10, #K18_DMA_REC_OWNER]
    cbnz    w11, .Lproduct_start_fail
    // Before the DHCP retry deadline, no second TX is published. At the exact
    // deadline, the CPU-owned packet and descriptor are safely reused once.
    add     x10, x19, #K18_NETRT_ST_DHCP_CLIENT
    ldr     x11, [x10, #K18_DHCPC_ST_DEADLINE]
    sub     x1, x11, #1
    mov     x0, x19
    mov     x2, #1
    bl      k18_net_runtime_step
    cbnz    x0, .Lproduct_start_fail
    ldr     x10, [x19, #K18_NETRT_ST_DMA_RECORDS + 32] // TX available ring.
    ldr     x10, [x10, #K18_DMA_REC_BASE]
    ldrh    w11, [x10, #2]
    cmp     w11, #1
    b.ne    .Lproduct_start_fail
    ldr     x10, [x19, #K18_NETRT_ST_DMA_RECORDS]
    ldr     x10, [x10, #56]
    ldr     w11, [x10, #K18_DMA_REC_OWNER]
    cbnz    w11, .Lproduct_start_fail
    add     x10, x19, #K18_NETRT_ST_DHCP_CLIENT
    ldr     x1, [x10, #K18_DHCPC_ST_DEADLINE]
    mov     x0, x19
    mov     x2, #1
    mov     x0, x19
    add     x10, x19, #K18_NETRT_ST_DHCP_CLIENT
    ldr     x1, [x10, #K18_DHCPC_ST_DEADLINE]
    mov     x2, #1
    bl      k18_net_runtime_step
    mov     w20, #10
    cbnz    x0, .Lproduct_start_fail
    ldrh    w11, [x19, #K18_NETRT_ST_TX_QUEUE + K18_VMIO_Q_OUTSTANDING]
    cmp     w11, #1
    mov     w20, #11
    b.ne    .Lproduct_start_fail
    ldr     x10, [x19, #K18_NETRT_ST_DMA_RECORDS + 56]
    ldr     w11, [x10, #K18_DMA_REC_OWNER]
    cmp     w11, #K18_DMA_OWNER_DEVICE_READ
    mov     w20, #12
    b.ne    .Lproduct_start_fail

    // Post-lease service APIs keep DHCP's startup path separate. An empty
    // borrow must report no data without touching queue ownership. Model the
    // DHCP ACK completion as already validated and consumed by the startup
    // path, which leaves its sole RX buffer CPU-owned and unposted.
    add     x10, x19, #K18_NETRT_ST_DMA_RECORDS
    ldr     x11, [x10, #16]
    ldr     x11, [x11, #K18_DMA_REC_BASE]
    mov     w12, #1
    strh    w12, [x11, #2]
    str     wzr, [x11, #4]
    mov     w12, #66
    str     w12, [x11, #8]
    add     x0, x19, #K18_NETRT_ST_RX_QUEUE
    mov     x1, #1
    mov     x2, xzr
    mov     x3, #66
    bl      k18_virtio_queue_complete
    cbnz    x0, .Lproduct_start_fail
    ldr     x0, [x19, #K18_NETRT_ST_DMA_RECORDS + 48]
    mov     x1, xzr
    mov     x2, #K18_DMA_PAGE_BYTES
    bl      k18_dma_for_cpu_read
    cbnz    x0, .Lproduct_start_fail
    mov     w9, #K18_NETRT_LEASE_BOUND
    str     w9, [x19, #K18_NETRT_ST_STATUS]
    bl      .Lset_test_lease
    // A 16-byte result that starts inside the runtime state is rejected
    // without disturbing the canonical state's magic or status.
    mov     x0, x19
    add     x1, x19, #(K18_NETRT_STATE_BYTES - 8)
    bl      k18_net_runtime_rx_borrow
    cmp     x0, #K18_NETRT_ERR_ARGUMENT
    b.ne    .Lproduct_start_fail
    ldr     x9, [x19, #K18_NETRT_ST_MAGIC]
    ldr     x10, =K18_NETRT_MAGIC
    cmp     x9, x10
    b.ne    .Lproduct_start_fail
    mov     x0, x19
    sub     x1, x19, #8
    bl      k18_net_runtime_rx_borrow
    cmp     x0, #K18_NETRT_ERR_ARGUMENT
    b.ne    .Lproduct_start_fail
    adrp    x1, net_rx_result
    add     x1, x1, :lo12:net_rx_result
    mov     x0, x19
    bl      k18_net_runtime_rx_borrow
    cmp     x0, #K18_NETRT_RX_EMPTY
    b.ne    .Lproduct_start_fail
    adrp    x1, net_rx_result
    add     x1, x1, :lo12:net_rx_result
    ldp     x9, x10, [x1]
    orr     x9, x9, x10
    cbnz    x9, .Lproduct_start_fail

    // Service init rearms the DHCP-retired page after lease binding.
    mov     x0, x19
    mov     x1, #2
    bl      k18_net_runtime_lease_check
    cbnz    x0, .Lproduct_start_fail
    mov     x0, #80
    ldr     w1, [x19, #K18_NETRT_ST_TICK_HZ]
    bl      k18_net_service_init
    cbnz    x0, .Lproduct_start_fail
    add     x10, x19, #K18_NETRT_ST_DMA_RECORDS
    ldr     x11, [x10, #16]          // RX used ring.
    ldr     x11, [x11, #K18_DMA_REC_BASE]
    mov     w12, #2                  // second RX completion after rearm.
    strh    w12, [x11, #2]
    str     wzr, [x11, #12]          // RX descriptor ID 0 (used slot 1).
    mov     w12, #66                 // 12-byte vnet header + 54-byte frame.
    str     w12, [x11, #16]
    ldr     x12, [x10, #48]          // RX packet buffer.
    ldr     x12, [x12, #K18_DMA_REC_BASE]
    stp     xzr, xzr, [x12]
    mov     w13, #1
    strb    w13, [x12, #10]          // one merged buffer.
    dmb     oshst
    adrp    x1, net_rx_result
    add     x1, x1, :lo12:net_rx_result
    mov     x0, x19
    bl      k18_net_runtime_rx_borrow
    cbnz    x0, .Lproduct_start_fail
    adrp    x1, net_rx_result
    add     x1, x1, :lo12:net_rx_result
    ldr     x9, [x1, #K18_NETRT_RX_OUT_PTR]
    ldr     x10, [x1, #K18_NETRT_RX_OUT_LEN]
    ldr     x11, [x19, #K18_NETRT_ST_DMA_RECORDS + 48]
    ldr     x11, [x11, #K18_DMA_REC_BASE]
    add     x11, x11, #12
    cmp     x9, x11
    b.ne    .Lproduct_start_fail
    cmp     x10, #54
    b.ne    .Lproduct_start_fail
    ldr     x11, [x19, #K18_NETRT_ST_RX_BORROW_PTR]
    cmp     x11, x9
    b.ne    .Lproduct_start_fail
    ldr     x11, [x19, #K18_NETRT_ST_RX_BORROW_ACTIVE]
    cmp     x11, #1
    b.ne    .Lproduct_start_fail
    // A single RX page cannot be borrowed twice before its matching rearm.
    mov     x0, x19
    bl      k18_net_runtime_rx_borrow
    cmp     x0, #K18_NETRT_ERR_BUSY
    b.ne    .Lproduct_start_fail
    // A wrong CPU/DMA ownership label must reject rearm without publishing.
    ldr     x10, [x19, #K18_NETRT_ST_DMA_RECORDS + 48]
    mov     w11, #K18_DMA_OWNER_DEVICE_READ
    str     w11, [x10, #K18_DMA_REC_OWNER]
    mov     x0, x19
    bl      k18_net_runtime_rx_rearm
    cmp     x0, #K18_NETRT_ERR_DMA
    b.ne    .Lproduct_start_fail
    mov     w11, #K18_DMA_OWNER_CPU
    ldr     x10, [x19, #K18_NETRT_ST_DMA_RECORDS + 48]
    str     w11, [x10, #K18_DMA_REC_OWNER]
    mov     x0, x19
    bl      k18_net_runtime_rx_rearm
    cbnz    x0, .Lproduct_start_fail
    ldrh    w9, [x19, #K18_NETRT_ST_RX_QUEUE + K18_VMIO_Q_OUTSTANDING]
    cmp     w9, #1
    b.ne    .Lproduct_start_fail
    ldr     x10, [x19, #K18_NETRT_ST_DMA_RECORDS + 48]
    ldr     w11, [x10, #K18_DMA_REC_OWNER]
    cmp     w11, #K18_DMA_OWNER_DEVICE_WRITE
    b.ne    .Lproduct_start_fail

    // A nonzero upper byte in the 16-bit virtio-net num_buffers field is
    // malformed. Return the packet page to CPU ownership and allow recovery.
    add     x10, x19, #K18_NETRT_ST_DMA_RECORDS
    ldr     x11, [x10, #16]
    ldr     x11, [x11, #K18_DMA_REC_BASE]
    mov     w12, #3
    strh    w12, [x11, #2]
    str     wzr, [x11, #20]          // used slot 2: descriptor ID 0
    mov     w12, #66
    str     w12, [x11, #24]
    ldr     x12, [x10, #48]
    ldr     x12, [x12, #K18_DMA_REC_BASE]
    mov     w13, #1
    strb    w13, [x12, #10]
    strb    w13, [x12, #11]          // invalid upper byte
    dmb     oshst
    adrp    x1, net_rx_result
    add     x1, x1, :lo12:net_rx_result
    mov     x0, x19
    bl      k18_net_runtime_rx_borrow
    cmp     x0, #K18_NETRT_ERR_PACKET
    b.ne    .Lproduct_start_fail
    ldr     x11, [x19, #K18_NETRT_ST_RX_BORROW_ACTIVE]
    cbnz    x11, .Lproduct_start_fail
    ldr     x10, [x19, #K18_NETRT_ST_DMA_RECORDS + 48]
    ldr     w11, [x10, #K18_DMA_REC_OWNER]
    cbnz    w11, .Lproduct_start_fail
    mov     x0, x19
    bl      k18_net_runtime_rx_rearm
    cbnz    x0, .Lproduct_start_fail

    // A TCP-facing TX call must copy its input into the separate DMA page,
    // reclaim the prior DHCP request, and refuse reuse while the new frame
    // remains outstanding.
    add     x10, x19, #K18_NETRT_ST_DMA_RECORDS
    ldr     x11, [x10, #40]
    ldr     x11, [x11, #K18_DMA_REC_BASE]
    mov     w12, #2
    strh    w12, [x11, #2]           // Complete prior TX request.
    str     wzr, [x11, #12]
    str     wzr, [x11, #16]
    dmb     oshst
    ldr     x1, [x19, #K18_NETRT_ST_DMA_RECORDS + 56]
    ldr     x1, [x1, #K18_DMA_REC_BASE]
    add     x1, x1, #12
    mov     x2, #54
    mov     x0, x19
    bl      k18_net_runtime_tx_submit
    cmp     x0, #K18_NETRT_ERR_ARGUMENT
    b.ne    .Lproduct_start_fail

    // The caller remains just before the one-second quiesce cutoff; the
    // physical counter reaches cutoff at the final pre-publication check.
    adrp    x9, test_clock_sample
    add     x9, x9, :lo12:test_clock_sample
    mov     x10, #2                  // Lease check and first queue sample precede cutoff.
    adrp    x11, test_clock_script
    add     x11, x11, :lo12:test_clock_script
    str     w10, [x11]
    str     wzr, [x11, #4]
    ldr     x10, =3598999            // One tick before cutoff 3,599,000.
    str     x10, [x11, #8]
    ldr     x10, =3599000            // Final read reaches cutoff before avail.idx.
    str     x10, [x11, #16]
    adrp    x12, k18_vmio_hw_model_notify_count
    add     x12, x12, :lo12:k18_vmio_hw_model_notify_count
    ldr     w13, [x12]
    adrp    x14, test_notify_snapshot
    add     x14, x14, :lo12:test_notify_snapshot
    str     w13, [x14]
    ldr     x10, =3599000
    str     x10, [x9]
    ldr     x10, [x19, #K18_NETRT_ST_DMA_RECORDS + 32]
    ldr     x10, [x10, #K18_DMA_REC_BASE]
    ldrh    w11, [x10, #2]
    adrp    x12, test_avail_snapshot
    add     x12, x12, :lo12:test_avail_snapshot
    strh    w11, [x12]
    adrp    x1, net_test_tx_frame
    add     x1, x1, :lo12:net_test_tx_frame
    mov     x2, #54
    ldr     x3, =3598999
    mov     x0, x19
    bl      k18_net_runtime_tx_submit
    cmp     x0, #K18_NETRT_ERR_TIMEOUT
    b.ne    .Ltx_deadline_return_fail
    adrp    x12, k18_vmio_hw_model_notify_count
    add     x12, x12, :lo12:k18_vmio_hw_model_notify_count
    adrp    x11, test_clock_script
    add     x11, x11, :lo12:test_clock_script
    ldr     w10, [x11, #4]
    cmp     w10, #5                  // Four lease samples plus the bounded reset start tick.
    b.ne    .Ltx_deadline_clock_fail
    str     wzr, [x11]
    ldr     w9, [x19, #K18_NETRT_ST_STATUS]
    cmp     w9, #K18_NETRT_DISABLED
    b.ne    .Ltx_deadline_state_fail
    ldrh    w9, [x19, #K18_NETRT_ST_TX_QUEUE + K18_VMIO_Q_OUTSTANDING]
    cbnz    w9, .Ltx_deadline_outstanding_fail
    ldr     x10, [x19, #K18_NETRT_ST_DMA_RECORDS + 32]
    ldr     x10, [x10, #K18_DMA_REC_BASE]
    ldrh    w11, [x10, #2]
    adrp    x12, test_avail_snapshot
    add     x12, x12, :lo12:test_avail_snapshot
    ldrh    w12, [x12]
    cmp     w11, w12
    b.ne    .Ltx_deadline_avail_fail
    ldr     x10, [x19, #K18_NETRT_ST_DMA_RECORDS + 56]
    ldr     w11, [x10, #K18_DMA_REC_OWNER]
    cbnz    w11, .Ltx_deadline_dma_owner_fail
    ldr     x10, [x19, #K18_NETRT_ST_TX_QUEUE + K18_VMIO_Q_OWNERS]
    ldrb    w11, [x10]
    cbnz    w11, .Ltx_deadline_queue_owner_fail
    adrp    x12, k18_vmio_hw_model_notify_count
    add     x12, x12, :lo12:k18_vmio_hw_model_notify_count
    ldr     w13, [x12]
    adrp    x14, test_notify_snapshot
    add     x14, x14, :lo12:test_notify_snapshot
    ldr     w14, [x14]
    cmp     w13, w14
    b.ne    .Ltx_deadline_notify_fail

    // Terminal quiesce resets the whole device even though TX was idle,
    // because RX still owned a posted descriptor. Rebuild queues before the
    // later synthetic RX vectors instead of only restoring software flags.
    bl      .Lreset_queues_and_init
    cbnz    x0, .Lproduct_start_fail
    adrp    x19, k18_net_runtime_state
    add     x19, x19, :lo12:k18_net_runtime_state
    mov     w9, #K18_NETRT_LEASE_BOUND
    str     w9, [x19, #K18_NETRT_ST_STATUS]
    str     wzr, [x19, #K18_NETRT_ST_ERROR]
    bl      .Lset_test_lease
    bl      .Ltest_service_dhcp
    cbnz    x0, .Lproduct_start_fail

    // Malformed RX used.idx advance and oversized completion must fail closed
    // before the packet DMA owner can return to CPU or be reposted.
    add     x9, x19, #K18_NETRT_ST_DMA_RECORDS
    ldr     x10, [x9, #16]          // RX used ring DMA record.
    ldr     x10, [x10, #K18_DMA_REC_BASE]
    ldrh    w11, [x19, #K18_NETRT_ST_RX_QUEUE + K18_VMIO_Q_LAST_USED]
    ldrh    w12, [x19, #K18_NETRT_ST_RX_QUEUE + K18_VMIO_Q_SIZE]
    sub     w12, w12, #1
    and     w12, w11, w12
    add     x12, x10, x12, lsl #3
    str     wzr, [x12, #4]
    mov     w13, #1527
    str     w13, [x12, #8]
    add     w11, w11, #2            // More completions than outstanding.
    strh    w11, [x10, #2]
    dmb     oshst
    adrp    x1, net_rx_result
    add     x1, x1, :lo12:net_rx_result
    mov     x0, x19
    bl      k18_net_runtime_rx_borrow
    cmp     x0, #K18_NETRT_ERR_QUEUE
    b.ne    .Lproduct_start_fail
    ldr     w9, [x19, #K18_NETRT_ST_STATUS]
    cmp     w9, #K18_NETRT_DISABLED
    b.ne    .Lproduct_start_fail
    ldrh    w9, [x19, #K18_NETRT_ST_RX_QUEUE + K18_VMIO_Q_OUTSTANDING]
    cmp     w9, #1
    b.ne    .Lproduct_start_fail
    add     x9, x19, #K18_NETRT_ST_DMA_RECORDS
    ldr     x10, [x9, #48]
    ldr     w11, [x10, #K18_DMA_REC_OWNER]
    cmp     w11, #K18_DMA_OWNER_DEVICE_WRITE
    b.ne    .Lproduct_start_fail
    mov     x0, x19
    bl      k18_net_runtime_rx_rearm
    cmp     x0, #K18_NETRT_ERR_STATE
    b.ne    .Lproduct_start_fail
    mov     x0, x19
    mov     x1, #4
    mov     x2, #1
    bl      k18_net_runtime_step
    cmp     x0, #K18_NETRT_ERR_QUEUE
    b.ne    .Lproduct_start_fail
    cmp     x1, #K18_NETRT_DISABLED
    b.ne    .Lproduct_start_fail
    mov     x0, xzr
    b       .Lproduct_start_return
.Lproduct_start_fail:
    ldr     x0, =msg_fail_product_start
    bl      semihost_write0
    mov     x0, #1
.Lproduct_start_return:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Ltx_deadline_test_fail:
    ldr     x0, =msg_fail_tx_deadline
    bl      semihost_write0
    mov     x0, #1
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Ltx_deadline_return_fail:     ldr x0, =msg_fail_tx_deadline_return; b .Ltx_deadline_test_fail_print
.Ltx_deadline_clock_fail:      ldr x0, =msg_fail_tx_deadline_clock; b .Ltx_deadline_test_fail_print
.Ltx_deadline_state_fail:      ldr x0, =msg_fail_tx_deadline_state; b .Ltx_deadline_test_fail_print
.Ltx_deadline_outstanding_fail: ldr x0, =msg_fail_tx_deadline_outstanding; b .Ltx_deadline_test_fail_print
.Ltx_deadline_avail_fail:      ldr x0, =msg_fail_tx_deadline_avail; b .Ltx_deadline_test_fail_print
.Ltx_deadline_dma_owner_fail:  ldr x0, =msg_fail_tx_deadline_dma_owner; b .Ltx_deadline_test_fail_print
.Ltx_deadline_queue_owner_fail: ldr x0, =msg_fail_tx_deadline_queue_owner; b .Ltx_deadline_test_fail_print
.Ltx_deadline_notify_fail:     ldr x0, =msg_fail_tx_deadline_notify; b .Ltx_deadline_test_fail_print
.Ltx_deadline_test_fail_print:
    bl      semihost_write0
    mov     x0, #1
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
// Exercise both DHCP pollers through the public step API. At the 16-bit
// wrap the newest completion is in slot seven of each eight-entry ring.
test_dhcp_used_ring_wrap:
    stp     x19, x30, [sp, #-48]!
    stp     x26, x27, [sp, #16]
    str     x28, [sp, #32]
    bl      .Lreset_queues_and_init
    cbnz    x0, .Lwrap_fail
    adrp    x19, k18_net_runtime_state
    add     x19, x19, :lo12:k18_net_runtime_state
    mov     w9, #0xffff
    strh    w9, [x19, #K18_NETRT_ST_TX_QUEUE + K18_VMIO_Q_LAST_USED]
    strh    w9, [x19, #K18_NETRT_ST_RX_QUEUE + K18_VMIO_Q_LAST_USED]
    // Arrange a valid one-entry outstanding relation across 16-bit wrap.
    strh    wzr, [x19, #K18_NETRT_ST_RX_QUEUE + K18_VMIO_Q_NEXT_AVAIL]
    ldr     x9, [x19, #K18_NETRT_ST_DMA_RECORDS + 8]
    ldr     x9, [x9, #K18_DMA_REC_BASE]
    strh    wzr, [x9, #2]
    ldr     x10, [x19, #K18_NETRT_ST_DMA_RECORDS + 40]
    ldr     x10, [x10, #K18_DMA_REC_BASE]
    ldr     x11, [x19, #K18_NETRT_ST_DMA_RECORDS + 16]
    ldr     x11, [x11, #K18_DMA_REC_BASE]
    mov     w9, #8                  // Stale slot zero has an invalid ID.
    str     w9, [x10, #4]
    str     w9, [x11, #4]
    stp     wzr, wzr, [x10, #60]    // TX slot seven: ID 0, length 0.
    mov     w9, #26                 // RX slot seven: virtio + Ethernet headers.
    stp     wzr, w9, [x11, #60]
    ldr     x12, [x19, #K18_NETRT_ST_DMA_RECORDS + 48]
    ldr     x12, [x12, #K18_DMA_REC_BASE]
    mov     w9, #1
    strh    w9, [x12, #10]          // One RX buffer; EtherType zero ends parsing.
    dmb     oshst
    strh    wzr, [x10, #2]
    strh    wzr, [x11, #2]
    mov     x0, x19
    mov     x1, #2
    mov     x2, #2                  // One TX poll and one RX poll.
    mov     x26, #0x2626
    mov     x27, #0x2727
    mov     x28, #0x2828
    bl      k18_net_runtime_step
    cmp     x0, #K18_NETRT_OK       // Unrelated Ethernet is dropped and RX rearmed.
    b.ne    .Lwrap_fail
    cmp     x1, #K18_NETRT_RUNNING
    b.ne    .Lwrap_fail
    ldrh    w9, [x19, #K18_NETRT_ST_TX_QUEUE + K18_VMIO_Q_LAST_USED]
    cbnz    w9, .Lwrap_fail
    ldrh    w9, [x19, #K18_NETRT_ST_RX_QUEUE + K18_VMIO_Q_LAST_USED]
    cbnz    w9, .Lwrap_fail
    ldrh    w9, [x19, #K18_NETRT_ST_TX_QUEUE + K18_VMIO_Q_OUTSTANDING]
    cbnz    w9, .Lwrap_fail
    ldrh    w9, [x19, #K18_NETRT_ST_RX_QUEUE + K18_VMIO_Q_OUTSTANDING]
    cmp     w9, #1                  // The completed RX descriptor was reposted.
    b.ne    .Lwrap_fail
    mov     x9, #0x2626
    cmp     x26, x9
    b.ne    .Lwrap_fail
    mov     x9, #0x2727
    cmp     x27, x9
    b.ne    .Lwrap_fail
    mov     x9, #0x2828
    cmp     x28, x9
    b.ne    .Lwrap_fail
    // The net header's num_buffers is a full LE16 field. An upper-byte bit
    // must reject this frame but still return the safely owned page to RX.
    ldr     x10, [x19, #K18_NETRT_ST_DMA_RECORDS + 48]
    ldr     x10, [x10, #K18_DMA_REC_BASE]
    mov     w9, #0x101
    strh    w9, [x10, #10]
    ldr     x11, [x19, #K18_NETRT_ST_DMA_RECORDS + 16]
    ldr     x11, [x11, #K18_DMA_REC_BASE]
    stp     wzr, wzr, [x11, #4]     // Used slot zero: descriptor ID 0.
    mov     w9, #66
    str     w9, [x11, #8]
    mov     w9, #1
    strh    w9, [x11, #2]
    dmb     oshst
    mov     x0, x19
    mov     x1, #3
    mov     x2, #2
    bl      k18_net_runtime_step
    cbnz    x0, .Lwrap_fail
    cmp     x1, #K18_NETRT_RUNNING
    b.ne    .Lwrap_fail
    ldrh    w9, [x19, #K18_NETRT_ST_RX_QUEUE + K18_VMIO_Q_OUTSTANDING]
    cmp     w9, #1
    b.ne    .Lwrap_fail
    ldr     x10, [x19, #K18_NETRT_ST_DMA_RECORDS + 48]
    ldr     w9, [x10, #K18_DMA_REC_OWNER]
    cmp     w9, #K18_DMA_OWNER_DEVICE_WRITE
    b.ne    .Lwrap_fail
    mov     x0, xzr
    b       .Lwrap_return
.Lwrap_fail:
    mov     x0, #1
.Lwrap_return:
    ldr     x28, [sp, #32]
    ldp     x26, x27, [sp, #16]
    ldp     x19, x30, [sp], #48
    ret

// Acquisition must ignore a valid but stale DHCP reply, accept the later
// matching Offer, and reject matching traffic with a nonzero upper num_buffers
// byte. Every dropped frame returns its validated RX page exactly once.
test_dhcp_acquisition_drops:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    bl      .Lreset_queues_and_init
    cbnz    x0, .Lacquire_drop_fail
    adrp    x19, k18_net_runtime_state
    add     x19, x19, :lo12:k18_net_runtime_state

    // A matching Offer with malformed upper num_buffers must not advance.
    mov     x0, x19
    ldr     x1, =acquire_matching_offer
    mov     x2, #acquire_matching_offer_bytes
    mov     x3, #2
    mov     x4, #0x101
    bl      .Linject_acquisition_frame
    cbnz    x0, .Lacquire_drop_fail
    cmp     x1, #K18_NETRT_RUNNING
    b.ne    .Lacquire_drop_fail
    ldr     w9, [x19, #K18_NETRT_ST_DHCP_CLIENT + K18_DHCPC_ST_MODE]
    cmp     w9, #K18_DHCPC_SELECTING
    b.ne    .Lacquire_drop_fail
    bl      .Lassert_acquisition_rx_reposted
    cbnz    x0, .Lacquire_drop_fail

    // A checksum-valid Offer with the wrong transaction ID is an ordinary
    // unmatched packet; it must not terminate DHCP acquisition.
    mov     x0, x19
    ldr     x1, =acquire_stale_offer
    mov     x2, #acquire_stale_offer_bytes
    mov     x3, #3
    mov     x4, #1
    bl      .Linject_acquisition_frame
    cbnz    x0, .Lacquire_drop_fail
    cmp     x1, #K18_NETRT_RUNNING
    b.ne    .Lacquire_drop_fail
    ldr     w9, [x19, #K18_NETRT_ST_DHCP_CLIENT + K18_DHCPC_ST_MODE]
    cmp     w9, #K18_DHCPC_SELECTING
    b.ne    .Lacquire_drop_fail
    bl      .Lassert_acquisition_rx_reposted
    cbnz    x0, .Lacquire_drop_fail

    // The subsequent matching Offer proves the two drops left acquisition
    // state usable and RX ownership correctly reposted.
    mov     x0, x19
    ldr     x1, =acquire_matching_offer
    mov     x2, #acquire_matching_offer_bytes
    mov     x3, #4
    mov     x4, #1
    bl      .Linject_acquisition_frame
    cbnz    x0, .Lacquire_drop_fail
    cmp     x1, #K18_NETRT_RUNNING
    b.ne    .Lacquire_drop_fail
    ldr     w9, [x19, #K18_NETRT_ST_DHCP_CLIENT + K18_DHCPC_ST_MODE]
    cmp     w9, #K18_DHCPC_REQUESTING
    b.ne    .Lacquire_drop_fail
    bl      .Lassert_acquisition_rx_reposted
    cbnz    x0, .Lacquire_drop_fail
    mov     x0, xzr
    b       .Lacquire_drop_return
.Lacquire_drop_fail:
    mov     x0, #1
.Lacquire_drop_return:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

// x0=runtime,x1=frame,x2=frame bytes,x3=now,x4=num_buffers -> step result.
.Linject_acquisition_frame:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    ldr     x9, [x19, #K18_NETRT_ST_DMA_RECORDS + 48]
    ldr     x24, [x9, #K18_DMA_REC_BASE]
    stp     xzr, xzr, [x24]
    str     xzr, [x24, #8]
    strh    w23, [x24, #10]
    add     x10, x24, #12
    mov     x11, xzr
1:  cmp     x11, x21
    b.hs    2f
    ldrb    w12, [x20, x11]
    strb    w12, [x10, x11]
    add     x11, x11, #1
    b       1b
2:  ldrh    w11, [x19, #K18_NETRT_ST_RX_QUEUE + K18_VMIO_Q_LAST_USED]
    ldrh    w12, [x19, #K18_NETRT_ST_RX_QUEUE + K18_VMIO_Q_SIZE]
    sub     w12, w12, #1
    and     w12, w11, w12
    ldr     x9, [x19, #K18_NETRT_ST_DMA_RECORDS + 16]
    ldr     x24, [x9, #K18_DMA_REC_BASE]
    add     x9, x24, x12, lsl #3
    str     wzr, [x9, #4]
    add     w13, w21, #12
    str     w13, [x9, #8]
    add     w11, w11, #1
    strh    w11, [x24, #2]
    dmb     oshst
    mov     x0, x19
    mov     x1, x22
    mov     x2, #2
    bl      k18_net_runtime_step
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

.Lassert_acquisition_rx_reposted:
    ldrh    w9, [x19, #K18_NETRT_ST_RX_QUEUE + K18_VMIO_Q_OUTSTANDING]
    cmp     w9, #1
    b.ne    1f
    ldr     x9, [x19, #K18_NETRT_ST_DMA_RECORDS + 48]
    ldr     w9, [x9, #K18_DMA_REC_OWNER]
    cmp     w9, #K18_DMA_OWNER_DEVICE_WRITE
    b.ne    1f
    mov     x0, xzr
    ret
1:  mov     x0, #1
    ret

// TX descriptor zero has no device-writable bytes in either runtime phase.
test_tx_rejects_written_bytes:
    stp     x19, x30, [sp, #-32]!
    str     x20, [sp, #16]
    mov     w20, w0
    bl      .Lreset_queues_and_init
    cbnz    x0, .Ltx_len_fail
    adrp    x19, k18_net_runtime_state
    add     x19, x19, :lo12:k18_net_runtime_state
    str     w20, [x19, #K18_NETRT_ST_STATUS]
    cmp     w20, #K18_NETRT_LEASE_BOUND
    b.ne    1f
    bl      .Lset_test_lease
1:
    ldr     x10, [x19, #K18_NETRT_ST_DMA_RECORDS + 40]
    ldr     x10, [x10, #K18_DMA_REC_BASE]
    mov     w9, #1
    stp     wzr, w9, [x10, #4]      // Right ID, one byte reportedly written.
    dmb     oshst
    strh    w9, [x10, #2]
    mov     x0, x19
    cmp     w20, #K18_NETRT_RUNNING
    b.ne    .Ltx_len_post_lease
    mov     x1, #2
    mov     x2, #1
    bl      k18_net_runtime_step
    b       .Ltx_len_check
.Ltx_len_post_lease:
    adrp    x1, net_test_tx_frame
    add     x1, x1, :lo12:net_test_tx_frame
    mov     x2, #54
    mov     x3, #2
    bl      k18_net_runtime_tx_submit
.Ltx_len_check:
    cmp     x0, #K18_NETRT_ERR_QUEUE
    b.ne    .Ltx_len_fail
    ldr     w9, [x19, #K18_NETRT_ST_STATUS]
    cmp     w9, #K18_NETRT_DISABLED
    b.ne    .Ltx_len_fail
    ldrh    w9, [x19, #K18_NETRT_ST_TX_QUEUE + K18_VMIO_Q_LAST_USED]
    cbnz    w9, .Ltx_len_fail
    ldrh    w9, [x19, #K18_NETRT_ST_TX_QUEUE + K18_VMIO_Q_OUTSTANDING]
    cmp     w9, #1
    b.ne    .Ltx_len_fail
    ldr     x10, [x19, #K18_NETRT_ST_DMA_RECORDS + 56]
    ldr     w9, [x10, #K18_DMA_REC_OWNER]
    cmp     w9, #K18_DMA_OWNER_DEVICE_READ
    b.ne    .Ltx_len_fail
    ldr     w9, [x19, #K18_NETRT_ST_QUIESCE_RESET_ATTEMPTED]
    cmp     w9, #1
    b.ne    .Ltx_len_fail
    ldrh    w9, [x19, #K18_NETRT_ST_RX_QUEUE + K18_VMIO_Q_OUTSTANDING]
    cmp     w9, #1
    b.ne    .Ltx_len_fail
    ldr     x10, [x19, #K18_NETRT_ST_DMA_RECORDS + 48]
    ldr     w9, [x10, #K18_DMA_REC_OWNER]
    cmp     w9, #K18_DMA_OWNER_DEVICE_WRITE
    b.ne    .Ltx_len_fail
    adrp    x10, k18_vmio_hw_transport_state
    add     x10, x10, :lo12:k18_vmio_hw_transport_state
    ldr     w9, [x10, #K18_VMIO_STATE_STATUS]
    cbnz    w9, .Ltx_len_fail
    mov     x0, xzr
    b       .Ltx_len_return
.Ltx_len_fail:
    mov     x0, #1
.Ltx_len_return:
    ldr     x20, [sp, #16]
    ldp     x19, x30, [sp], #32
    ret

test_runtime_lease_guard:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    bl      .Lreset_queues_and_init
    cbnz    x0, .Llease_guard_fail
    adrp    x19, k18_net_runtime_state
    add     x19, x19, :lo12:k18_net_runtime_state
    mov     w9, #K18_NETRT_LEASE_BOUND
    str     w9, [x19, #K18_NETRT_ST_STATUS]
    bl      .Lset_test_lease
    // The lease remains valid until 3,600,000; ordinary work stops at
    // expiry minus one second (3,599,000 for a 1 kHz test clock).
    mov     x0, x19
    ldr     x1, =3598999
    bl      k18_net_runtime_lease_check
    cbnz    x0, .Llease_guard_fail
    ldr     x9, [x19, #K18_NETRT_ST_LEASE_CUTOFF]
    ldr     x10, =3599000
    cmp     x9, x10
    b.ne    .Llease_guard_fail

    // Simulate a renewed ACK: moving the DHCP absolute deadline forward must
    // move the derived cutoff forward on the next lease refresh.
    add     x20, x19, #K18_NETRT_ST_DHCP_CLIENT
    mov     w9, #8200
    str     w9, [x20, #K18_DHCPC_ST_LEASE + K18_DHCP_OUT_LEASE]
    ldr     x9, =8200000
    str     x9, [x20, #K18_DHCPC_ST_DEADLINE]
    ldr     x9, =8000000
    str     x9, [x20, #K18_DHCPC_ST_T1_TICKS]
    ldr     x9, =8100000
    str     x9, [x20, #K18_DHCPC_ST_T2_TICKS]
    mov     x0, x19
    ldr     x1, =3599000            // Past old cutoff, before renewed cutoff.
    bl      k18_net_runtime_lease_check
    cbnz    x0, .Llease_guard_fail
    ldr     x9, [x19, #K18_NETRT_ST_LEASE_CUTOFF]
    ldr     x10, =8199000
    cmp     x9, x10
    b.ne    .Llease_guard_fail

    // A DHCP lease query at the new cutoff still succeeds, proving the
    // runtime quiesces before actual address expiry.
    mov     x0, x20
    ldr     x1, =8199000
    add     x2, x19, #K18_NETRT_ST_LEASE
    bl      k18_dhcp_client_lease
    cbnz    x0, .Llease_guard_fail

    // Retire the setup DHCP TX through the production poll path so this
    // cutoff submission covers quiesce with no TX in flight while the RX
    // descriptor remains device-owned.
    add     x9, x19, #K18_NETRT_ST_TX_QUEUE
    ldrh    w10, [x9, #K18_VMIO_Q_LAST_USED]
    and     w11, w10, #7
    add     x11, x11, x11, lsl #1
    lsl     x11, x11, #2
    ldr     x12, [x19, #K18_NETRT_ST_DMA_RECORDS + 40]
    ldr     x12, [x12, #K18_DMA_REC_BASE]
    add     x13, x12, #4
    add     x13, x13, x11
    str     wzr, [x13]
    str     wzr, [x13, #4]
    add     w10, w10, #1
    dmb     oshst
    strh    w10, [x12, #2]
    mov     w9, #K18_NETRT_RUNNING
    str     w9, [x19, #K18_NETRT_ST_STATUS]
    mov     x0, x19
    ldr     x1, =7999999            // Before T1, so completion schedules no renewal.
    mov     x2, #1                  // One TX poll, no RX parse.
    bl      k18_net_runtime_step
    cbnz    x0, .Llease_guard_fail
    ldrh    w9, [x19, #K18_NETRT_ST_TX_QUEUE + K18_VMIO_Q_OUTSTANDING]
    cbnz    w9, .Llease_guard_fail
    mov     w9, #K18_NETRT_LEASE_BOUND
    str     w9, [x19, #K18_NETRT_ST_STATUS]

    adrp    x21, k18_vmio_hw_model_notify_count
    add     x21, x21, :lo12:k18_vmio_hw_model_notify_count
    ldr     w9, [x21]
    adrp    x22, test_notify_snapshot
    add     x22, x22, :lo12:test_notify_snapshot
    str     w9, [x22]
    ldrh    w9, [x19, #K18_NETRT_ST_TX_QUEUE + K18_VMIO_Q_NEXT_AVAIL]
    strh    w9, [x22, #4]
    // The public TX API sees the cutoff before touching queue/DMA state.
    adrp    x1, net_test_tx_frame
    add     x1, x1, :lo12:net_test_tx_frame
    mov     x2, #54
    ldr     x3, =8199000
    ldr     w9, [x19, #K18_NETRT_ST_STATUS]
    cmp     w9, #K18_NETRT_LEASE_BOUND
    b.ne    .Llease_guard_fail
    ldr     x9, [x19, #K18_NETRT_ST_LEASE_CUTOFF]
    ldr     x10, =8199000
    cmp     x9, x10
    b.ne    .Llease_guard_fail
    mov     x0, x19
    bl      k18_net_runtime_tx_submit
    mov     w20, w0
    cmp     w20, #K18_NETRT_ERR_TIMEOUT
    b.ne    .Llease_guard_fail
    ldr     w9, [x19, #K18_NETRT_ST_STATUS]
    cmp     w9, #K18_NETRT_DISABLED
    b.ne    .Llease_guard_fail
    ldr     w9, [x19, #K18_NETRT_ST_QUIESCE_RESET_ATTEMPTED]
    cmp     w9, #1
    b.ne    .Llease_guard_fail
    ldr     w9, [x19, #K18_NETRT_ST_QUIESCE_RESET_RESULT]
    cbnz    w9, .Llease_guard_fail
    ldrh    w9, [x19, #K18_NETRT_ST_TX_QUEUE + K18_VMIO_Q_OUTSTANDING]
    cbnz    w9, .Llease_guard_fail
    ldrh    w9, [x19, #K18_NETRT_ST_RX_QUEUE + K18_VMIO_Q_OUTSTANDING]
    cmp     w9, #1
    b.ne    .Llease_guard_fail
    adrp    x9, k18_vmio_hw_transport_state
    add     x9, x9, :lo12:k18_vmio_hw_transport_state
    ldr     w10, [x9, #K18_VMIO_STATE_STATUS]
    cbnz    w10, .Llease_guard_fail
    ldr     x9, [x19, #K18_NETRT_ST_DMA_RECORDS + 48]
    ldr     w10, [x9, #K18_DMA_REC_OWNER]
    cmp     w10, #K18_DMA_OWNER_DEVICE_WRITE
    b.ne    .Llease_guard_fail
    ldr     w9, [x21]
    ldr     w10, [x22]
    cmp     w9, w10
    b.ne    .Llease_guard_fail
    ldrh    w9, [x19, #K18_NETRT_ST_TX_QUEUE + K18_VMIO_Q_NEXT_AVAIL]
    ldrh    w10, [x22, #4]
    cmp     w9, w10
    b.ne    .Llease_guard_fail

    // With one TX still owned by the device, cutoff quiesce resets the whole
    // transport but deliberately keeps all old DMA ownership unavailable.
    bl      .Lreset_queues_and_init
    cbnz    x0, .Llease_guard_fail
    adrp    x19, k18_net_runtime_state
    add     x19, x19, :lo12:k18_net_runtime_state
    mov     w9, #K18_NETRT_LEASE_BOUND
    str     w9, [x19, #K18_NETRT_ST_STATUS]
    bl      .Lset_test_lease
    bl      .Lmark_pending_tx
    ldr     w9, [x21]
    str     w9, [x22]
    mov     x0, x19
    ldr     x1, =3599000
    bl      k18_net_runtime_lease_check
    cmp     x0, #K18_NETRT_ERR_TIMEOUT
    b.ne    .Llease_guard_fail
    ldr     w9, [x19, #K18_NETRT_ST_QUIESCE_RESET_ATTEMPTED]
    cmp     w9, #1
    b.ne    .Llease_guard_fail
    ldr     w9, [x19, #K18_NETRT_ST_QUIESCE_RESET_RESULT]
    cbnz    w9, .Llease_guard_fail
    adrp    x9, k18_vmio_hw_transport_state
    add     x9, x9, :lo12:k18_vmio_hw_transport_state
    ldr     w10, [x9, #K18_VMIO_STATE_STATUS]
    cbnz    w10, .Llease_guard_fail
    bl      .Lassert_pending_tx_preserved
    cbnz    x0, .Llease_guard_fail
    ldr     w9, [x21]
    ldr     w10, [x22]
    cmp     w9, w10
    b.ne    .Llease_guard_fail

    // A failed reset remains terminal and preserves device-owned DMA. The
    // memory-backed test transport intentionally ignores status=0 here.
    bl      .Lreset_queues_and_init
    cbnz    x0, .Llease_guard_fail
    ldr     w9, [x21]
    str     w9, [x22]
    adrp    x19, k18_net_runtime_state
    add     x19, x19, :lo12:k18_net_runtime_state
    mov     w9, #K18_NETRT_LEASE_BOUND
    str     w9, [x19, #K18_NETRT_ST_STATUS]
    bl      .Lset_test_lease
    bl      .Lmark_pending_tx
    adrp    x9, k18_vmio_hw_model_reset_stuck
    add     x9, x9, :lo12:k18_vmio_hw_model_reset_stuck
    mov     w10, #1
    str     w10, [x9]
    mov     x0, x19
    ldr     x1, =3599000
    bl      k18_net_runtime_lease_check
    cmp     x0, #K18_NETRT_ERR_TIMEOUT
    b.ne    .Llease_guard_fail
    ldr     w9, [x19, #K18_NETRT_ST_QUIESCE_RESET_ATTEMPTED]
    cmp     w9, #1
    b.ne    .Llease_guard_fail
    ldr     w9, [x19, #K18_NETRT_ST_QUIESCE_RESET_RESULT]
    cmp     w9, #K18_VMIO_ERR_TIMEOUT
    b.ne    .Llease_guard_fail
    adrp    x9, k18_vmio_hw_transport_state
    add     x9, x9, :lo12:k18_vmio_hw_transport_state
    ldr     w10, [x9, #K18_VMIO_STATE_STATUS]
    cmp     w10, #(K18_VMIO_STATUS_ACK | K18_VMIO_STATUS_DRIVER | K18_VMIO_STATUS_FEATURES_OK | K18_VMIO_STATUS_DRIVER_OK)
    b.ne    .Llease_guard_fail
    bl      .Lassert_pending_tx_preserved
    cbnz    x0, .Llease_guard_fail
    ldr     w9, [x21]
    ldr     w10, [x22]
    cmp     w9, w10
    b.ne    .Llease_guard_fail
    adrp    x9, k18_vmio_hw_model_reset_stuck
    add     x9, x9, :lo12:k18_vmio_hw_model_reset_stuck
    str     wzr, [x9]
    mov     x0, xzr
    b       .Llease_guard_return
.Llease_guard_fail:
    mov     x0, #1
    b       .Llease_guard_return
.Llease_guard_return:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

.Lmark_pending_tx:
    add     x9, x19, #K18_NETRT_ST_TX_QUEUE
    mov     w10, #1
    strh    w10, [x9, #K18_VMIO_Q_OUTSTANDING]
    ldr     x11, [x9, #K18_VMIO_Q_OWNERS]
    strb    w10, [x11]
    ldr     x11, [x19, #K18_NETRT_ST_DMA_RECORDS + 56]
    mov     w10, #K18_DMA_OWNER_DEVICE_READ
    str     w10, [x11, #K18_DMA_REC_OWNER]
    ret

.Lassert_pending_tx_preserved:
    ldrh    w9, [x19, #K18_NETRT_ST_TX_QUEUE + K18_VMIO_Q_OUTSTANDING]
    cmp     w9, #1
    b.ne    1f
    ldr     x10, [x19, #K18_NETRT_ST_TX_QUEUE + K18_VMIO_Q_OWNERS]
    ldrb    w9, [x10]
    cmp     w9, #1
    b.ne    1f
    ldr     x10, [x19, #K18_NETRT_ST_DMA_RECORDS + 56]
    ldr     w9, [x10, #K18_DMA_REC_OWNER]
    cmp     w9, #K18_DMA_OWNER_DEVICE_READ
    b.ne    1f
    mov     x0, xzr
    ret
1:  mov     x0, #1
    ret

// Deliver independently checksummed Ethernet frames through the actual
// service, RX queue and DMA APIs. Seed an in-flight renewal per vector.
.Ltest_service_dhcp:
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    ldr     x21, =dhcp_vectors
    ldr     x22, =dhcp_vectors_end
    add     x23, x19, #K18_NETRT_ST_DHCP_CLIENT
    ldr     x24, =k18_net_service_state
    mov     x9, #7
    str     x9, [x24, #K18_NET_SERVICE_ST_GENERATION]
    mov     w9, #K18_NET_SERVICE_LIFE_ACTIVE
    str     w9, [x24, #K18_NET_SERVICE_ST_LIFECYCLE]
    mov     w9, #K18_TCP_CONN_ESTABLISHED
    str     w9, [x24, #K18_NET_SERVICE_ST_CONN + K18_TCP_CONN_ST_MODE]
    mov     w9, #4242
    strh    w9, [x24, #K18_NET_SERVICE_ST_REMOTE_PORT]
    strh    w9, [x24, #K18_NET_SERVICE_ST_EVENT_PORT]
    strh    w9, [x24, #K18_NET_SERVICE_ST_CONN + K18_TCP_CONN_ST_REMOTE_PORT]
    ldr     x9, =0x112233445502
    str     x9, [x24, #K18_NET_SERVICE_ST_REMOTE_MAC]
    ldr     w9, =0x160200c0
    str     w9, [x24, #K18_NET_SERVICE_ST_REMOTE_IP]
    str     w9, [x24, #K18_NET_SERVICE_ST_EVENT_IP]
    mov     w9, #312
    str     w9, [x24, #K18_NET_SERVICE_ST_CONN + K18_TCP_CONN_ST_RCV_NXT]
    str     w9, [x24, #K18_NET_SERVICE_ST_RX_DATA]
    mov     x9, #4
    str     x9, [x24, #K18_NET_SERVICE_ST_RX_LEN]
    add     x0, x24, #K18_NET_SERVICE_ST_CONN
    ldr     x1, =test_http_response
    mov     x2, #(test_http_response_end - test_http_response)
    mov     x3, #1
    bl      k18_tcp_conn_queue
    cbnz    x0, .Ldhcp_vector_fail
    add     x0, x24, #K18_NET_SERVICE_ST_CONN
    mov     x1, #1
    bl      k18_tcp_conn_poll         // Consume the initial SEND action.
    cbnz    x0, .Ldhcp_vector_fail
    bl      .Lseed_https_state
.Ldhcp_vector:
    bl      .Lset_test_lease
    ldr     w9, [x21, #32]
    str     w9, [x23, #K18_DHCPC_ST_LEASE + K18_DHCP_OUT_SUBNET]
    ldr     w9, =0x12345678
    str     w9, [x23, #K18_DHCPC_ST_XID]
    ldr     w9, [x19, #K18_NETRT_ST_MAC]
    ldrh    w10, [x19, #K18_NETRT_ST_MAC + 4]
    str     w9, [x23, #K18_DHCPC_ST_MAC]
    strh    w10, [x23, #K18_DHCPC_ST_MAC + 4]
    ldr     w9, [x21, #24]
    add     w9, w9, #K18_DHCPC_RENEWING
    str     w9, [x23, #K18_DHCPC_ST_MODE]
    ldr     w26, [x21, #36]
    str     x26, [x23, #K18_DHCPC_ST_REQUEST_AT]
    add     x9, x26, #1000
    str     x9, [x23, #K18_DHCPC_ST_RETRY_AT]
    mov     w9, #1
    str     w9, [x23, #K18_DHCPC_ST_REQUEST_SENT]
    mov     x9, #0
2:  ldr     x10, [x23, x9]
    add     x11, sp, #64
    str     x10, [x11, x9]
    add     x9, x9, #8
    cmp     x9, #K18_DHCPC_STATE_BYTES
    b.lo    2b

    add     x9, x19, #K18_NETRT_ST_DMA_RECORDS
    ldr     x10, [x9, #48]
    ldr     x10, [x10, #K18_DMA_REC_BASE]
    stp     xzr, xzr, [x10]
    mov     w11, #1
    strb    w11, [x10, #10]
    add     x10, x10, #12
    ldr     x11, [x21]
    ldr     w12, [x21, #16]
    mov     x13, #0
3:  ldrb    w14, [x11, x13]
    strb    w14, [x10, x13]
    add     x13, x13, #1
    cmp     x13, x12
    b.lo    3b
    ldr     x10, [x9, #16]
    ldr     x10, [x10, #K18_DMA_REC_BASE]
    ldrh    w11, [x19, #K18_NETRT_ST_RX_QUEUE + K18_VMIO_Q_LAST_USED]
    ldrh    w13, [x19, #K18_NETRT_ST_RX_QUEUE + K18_VMIO_Q_SIZE]
    sub     w13, w13, #1
    and     w13, w11, w13
    add     x13, x10, x13, lsl #3
    str     wzr, [x13, #4]
    add     w12, w12, #12
    str     w12, [x13, #8]
    add     w11, w11, #1
    strh    w11, [x10, #2]
    dmb     oshst
    ldr     x25, [x9, #8]
    ldr     x25, [x25, #K18_DMA_REC_BASE]
    ldrh    w25, [x25, #2]
    add     w25, w25, #1

    add     x0, x26, #1
    ldr     x9, =test_clock_sample
    str     x0, [x9]
    str     x0, [x24, #K18_NET_SERVICE_ST_NOW]
    ldr     x9, =test_service_snapshot
    mov     x12, #K18_NET_SERVICE_STATE_BYTES
    mov     x10, #0
5:  ldr     x11, [x24, x10]
    str     x11, [x9, x10]
    add     x10, x10, #8
    cmp     x10, x12
    b.lo    5b
    bl      k18_net_service_step
    cbnz    x0, .Ldhcp_vector_fail
    ldr     x9, [x24, #K18_NET_SERVICE_ST_GENERATION]
    cmp     x9, #7
    b.ne    .Ldhcp_vector_fail
    add     x9, x19, #K18_NETRT_ST_DMA_RECORDS
    ldr     x10, [x9, #8]
    ldr     x10, [x10, #K18_DMA_REC_BASE]
    ldrh    w10, [x10, #2]
    cmp     w10, w25
    b.ne    .Ldhcp_vector_fail
    ldr     x10, [x9, #48]
    ldr     w10, [x10, #K18_DMA_REC_OWNER]
    cmp     w10, #K18_DMA_OWNER_DEVICE_WRITE
    b.ne    .Ldhcp_vector_fail
    ldrh    w10, [x19, #K18_NETRT_ST_RX_QUEUE + K18_VMIO_Q_OUTSTANDING]
    cmp     w10, #1
    b.ne    .Ldhcp_vector_fail
    ldr     x10, [x19, #K18_NETRT_ST_RX_BORROW_ACTIVE]
    ldr     x11, [x19, #K18_NETRT_ST_RX_BORROW_PTR]
    orr     x10, x10, x11
    ldr     x11, [x19, #K18_NETRT_ST_RX_BORROW_LEN]
    orr     x10, x10, x11
    cbnz    x10, .Ldhcp_vector_fail

    ldr     w9, [x21, #20]
    cbnz    w9, .Ldhcp_vector_accepted
    mov     x9, #0
    add     x11, sp, #64
4:  ldr     x10, [x23, x9]
    ldr     x12, [x11, x9]
    cmp     x10, x12
    b.ne    .Ldhcp_vector_fail
    add     x9, x9, #8
    cmp     x9, #K18_DHCPC_STATE_BYTES
    b.lo    4b
    ldr     w9, [x19, #K18_NETRT_ST_LEASE + K18_DHCP_OUT_LEASE]
    cmp     w9, #3600
    b.ne    .Ldhcp_vector_fail
    ldr     x9, [x19, #K18_NETRT_ST_LEASE_CUTOFF]
    ldr     x10, =3599000
    cmp     x9, x10
    b.ne    .Ldhcp_vector_fail
    b       .Ldhcp_vector_next
.Ldhcp_vector_accepted:
    // The parsers and borrow result are transient; every other service
    // byte includes the TCP state, peer identity and pending application IO.
    ldr     x1, =test_service_snapshot
    mov     x0, x24
    mov     x2, #K18_NET_SERVICE_ST_ETH
    bl      .Lsame_bytes
    cbnz    x0, .Ldhcp_vector_fail
    add     x0, x24, #K18_NET_SERVICE_ST_TCP_ARGS
    ldr     x1, =test_service_snapshot + K18_NET_SERVICE_ST_TCP_ARGS
    mov     x2, #(K18_NET_SERVICE_STATE_BYTES - K18_NET_SERVICE_ST_TCP_ARGS)
    bl      .Lsame_bytes
    cbnz    x0, .Ldhcp_vector_fail
    ldr     x0, =k18_https_product_state
    ldr     x1, =test_https_snapshot
    ldr     x2, =K18_HTTPS_STATE_BYTES
    bl      .Lsame_bytes
    cbnz    x0, .Ldhcp_vector_fail
    // Compare the complete ACK record to the independently constructed
    // expected wire options, including subnet, router and both DNS servers.
    ldr     x1, =test_expected_lease
    ldr     w9, [x21, #28]
    str     w9, [x1, #K18_DHCP_OUT_SERVER]
    add     x0, x19, #K18_NETRT_ST_LEASE
    mov     x2, #K18_DHCP_OUT_BYTES
    bl      .Lsame_bytes
    cbnz    x0, .Ldhcp_vector_fail
    ldr     x9, [x23, #K18_DHCPC_ST_LEASE_START]
    cmp     x9, x26
    b.ne    .Ldhcp_vector_fail
    ldp     x9, x10, [x23, #K18_DHCPC_ST_T1_TICKS]
    ldr     x11, =2400000
    cmp     x9, x11
    ldr     x11, =6400000
    ccmp    x10, x11, #0, eq
    b.ne    .Ldhcp_vector_fail
    ldr     x10, =7200000
    add     x10, x26, x10
    ldr     x9, [x23, #K18_DHCPC_ST_DEADLINE]
    cmp     x9, x10
    b.ne    .Ldhcp_vector_fail
    ldr     w9, [x23, #K18_DHCPC_ST_MODE]
    cmp     w9, #K18_DHCPC_BOUND
    b.ne    .Ldhcp_vector_fail
    ldr     w9, [x19, #K18_NETRT_ST_LEASE + K18_DHCP_OUT_SERVER]
    ldr     w10, [x21, #28]
    cmp     w9, w10
    b.ne    .Ldhcp_vector_fail
    ldr     w9, [x19, #K18_NETRT_ST_LEASE + K18_DHCP_OUT_LEASE]
    mov     w10, #7200
    cmp     w9, w10
    b.ne    .Ldhcp_vector_fail
    ldr     x9, [x19, #K18_NETRT_ST_LEASE_CUTOFF]
    ldr     x10, =7199000
    add     x10, x26, x10
    cmp     x9, x10
    b.ne    .Ldhcp_vector_fail
.Ldhcp_vector_next:
    add     x21, x21, #40
    cmp     x21, x22
    b.lo    .Ldhcp_vector
    mov     x0, #0
    b       .Ldhcp_vector_return
.Ldhcp_vector_fail:
    ldr     x0, [x21, #8]
    bl      semihost_write0
    mov     x0, #1
.Ldhcp_vector_return:
    ldr     x9, =test_clock_sample
    mov     x10, #1
    str     x10, [x9]
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret

// Drive the production service with independently generated wire frames.
.type test_bound_maintenance,%function
test_bound_maintenance:
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    ldr     x19, =k18_net_runtime_state
    add     x20, x19, #K18_NETRT_ST_DHCP_CLIENT
    ldr     x21, =maintenance_scenarios
    ldr     x22, =k18_net_service_state
.Lmaintenance_scenario:
    ldr     x9, =test_clock_script
    str     wzr, [x9]
    ldr     x9, =test_clock_sample
    mov     x10, #1
    str     x10, [x9]
    bl      .Lreset_queues_and_init
    cbnz    x0, .Lmaintenance_setup_fail
    mov     w9, #K18_NETRT_LEASE_BOUND
    str     w9, [x19, #K18_NETRT_ST_STATUS]
    bl      .Lset_test_lease
    mov     w9, #1000
    str     w9, [x19, #K18_NETRT_ST_TICK_HZ]
    ldr     w9, =0x12345678
    str     w9, [x20, #K18_DHCPC_ST_XID]
    ldr     w9, [x19, #K18_NETRT_ST_MAC]
    ldrh    w10, [x19, #K18_NETRT_ST_MAC + 4]
    str     w9, [x20, #K18_DHCPC_ST_MAC]
    strh    w10, [x20, #K18_DHCPC_ST_MAC + 4]
    ldp     w9, w10, [x21]
    str     w9, [x20, #K18_DHCPC_ST_SERVER]
    str     w9, [x20, #K18_DHCPC_ST_LEASE + K18_DHCP_OUT_SERVER]
    str     w10, [x20, #K18_DHCPC_ST_LEASE + K18_DHCP_OUT_ROUTER]
    ldr     w9, [x21, #12]
    str     w9, [x20, #K18_DHCPC_ST_LEASE + K18_DHCP_OUT_SUBNET]
    ldr     w9, [x21, #8]
    str     x9, [x20, #K18_DHCPC_ST_T2_TICKS]
    mov     x0, x19
    mov     x1, #1
    bl      k18_net_runtime_lease_check
    cbnz    x0, .Lmaintenance_setup_fail
    // The service normally takes over after acquisition consumed its ACK.
    ldr     x0, =net_test_tx_frame
    mov     x1, #14
    bl      .Lmaintenance_post_rx
    mov     x0, x19
    ldr     x1, =net_rx_result
    bl      k18_net_runtime_rx_borrow
    cbnz    x0, .Lmaintenance_setup_fail
    mov     x0, #443
    mov     x1, #1000
    bl      k18_net_service_init
    cbnz    x0, .Lmaintenance_setup_fail
    mov     x9, #7
    str     x9, [x22, #K18_NET_SERVICE_ST_GENERATION]
    ldr     x23, [x21, #16]
    mov     w26, #1                 // Discover still belongs to the device.
.Lmaintenance_event:
    ldr     x24, [x23]
    cbz     x24, .Lmaintenance_next
    ldr     w25, [x23, #40]
    tbnz    w25, #1, .Lmaintenance_set_pending
    b       .Lmaintenance_after_pending
.Lmaintenance_set_pending:
    mov     w9, #54
    str     x9, [x22, #K18_NET_SERVICE_ST_TX_PENDING_LEN]
    add     x9, x24, #3000
    str     x9, [x22, #K18_NET_SERVICE_ST_TX_PENDING_DEADLINE]
    ldr     x9, =net_test_tx_frame
    add     x10, x22, #K18_NET_SERVICE_ST_FRAME
    mov     x11, #54
1:  ldrb    w12, [x9], #1
    strb    w12, [x10], #1
    subs    x11, x11, #1
    b.ne    1b
.Lmaintenance_after_pending:
    tbnz    w25, #0, .Lmaintenance_complete
    tbz     w25, #3, .Lmaintenance_after_complete
.Lmaintenance_complete:
    ldrh    w9, [x19, #K18_NETRT_ST_TX_QUEUE + K18_VMIO_Q_LAST_USED]
    ldr     x10, [x19, #K18_NETRT_ST_DMA_RECORDS + 40]
    ldr     x10, [x10, #K18_DMA_REC_BASE]
    add     x11, x10, #4
    and     w12, w9, #7
    add     x11, x11, x12, lsl #3
    ubfx    w12, w25, #3, #1        // Malformed case claims a DMA write.
    stp     wzr, w12, [x11]
    add     w9, w9, #1
    dmb     oshst
    strh    w9, [x10, #2]
    cbnz    w12, .Lmaintenance_after_complete
    mov     w26, #0
.Lmaintenance_after_complete:
    ldr     w1, [x23, #32]
    cbz     w1, .Lmaintenance_after_input
    ldr     x0, [x23, #8]
    bl      .Lmaintenance_post_rx
.Lmaintenance_after_input:
    ldr     x9, =test_clock_sample
    str     x24, [x9]
    ldr     x9, =test_clock_script
    str     wzr, [x9]
    mov     w10, #1                  // Maintenance preflight precedes ARP's fresh read.
    tbnz    w25, #5, .Lmaintenance_clock_script
    mov     w10, #4                  // Maintenance, ARP, submit and first queue read.
    tbnz    w25, #4, .Lmaintenance_clock_script
    mov     w10, #3                  // Maintenance, submit and first queue read.
    tbz     w25, #2, .Lmaintenance_sampled
.Lmaintenance_clock_script:
    stp     w10, wzr, [x9]
    add     x10, x24, #1
    stp     x24, x10, [x9, #8]
.Lmaintenance_sampled:
    ldrh    w27, [x19, #K18_NETRT_ST_TX_QUEUE + K18_VMIO_Q_NEXT_AVAIL]
    ldrh    w28, [x19, #K18_NETRT_ST_RX_QUEUE + K18_VMIO_Q_NEXT_AVAIL]
    ldr     x9, =k18_vmio_hw_model_notify_count
    ldr     w9, [x9]
    str     w9, [sp, #96]
    mov     x0, x24
    bl      k18_net_service_step
    ldr     w9, [x23, #48]
    cmp     w0, w9
    b.ne    .Lmaintenance_fail
    ldr     x9, [x22, #K18_NET_SERVICE_ST_GENERATION]
    cmp     x9, #7
    b.ne    .Lmaintenance_fail
    ldr     w9, [x23, #44]
    ldr     w10, [x20, #K18_DHCPC_ST_MODE]
    cmp     w9, w10
    b.ne    .Lmaintenance_fail
    ldr     w10, [x20, #K18_DHCPC_ST_ATTEMPTS]
    cbnz    w10, .Lmaintenance_fail
    cmp     w9, #K18_DHCPC_BOUND
    cset    w9, ne
    ldr     w10, [x20, #K18_DHCPC_ST_REQUEST_SENT]
    cmp     w9, w10
    b.ne    .Lmaintenance_fail
    ldr     x9, [x23, #56]
    ldr     x10, [x19, #K18_NETRT_ST_ARP_MAC]
    cmp     x9, x10
    b.ne    .Lmaintenance_fail
    ldr     w9, [x23, #52]
    cbz     w9, 2f
    ldr     w10, [x19, #K18_NETRT_ST_LEASE + K18_DHCP_OUT_SERVER]
    cmp     w9, w10
    b.ne    .Lmaintenance_fail
2:
    ldr     w9, [x23, #32]
    cmp     w9, #0
    cinc    w28, w28, ne
    ldrh    w10, [x19, #K18_NETRT_ST_RX_QUEUE + K18_VMIO_Q_NEXT_AVAIL]
    cmp     w28, w10
    b.ne    .Lmaintenance_fail
    ldr     x10, [x19, #K18_NETRT_ST_RX_BORROW_ACTIVE]
    cbnz    x10, .Lmaintenance_fail
    ldr     w9, [x23, #32]
    cmp     w9, #0
    ldr     w11, [sp, #96]
    cinc    w11, w11, ne
    ldr     w12, [x23, #36]
    cmp     w12, #0
    cinc    w11, w11, ne
    cinc    w27, w27, ne
    csinc   w26, w26, wzr, eq
    ldr     x10, =k18_vmio_hw_model_notify_count
    ldr     w10, [x10]
    cmp     w10, w11
    b.ne    .Lmaintenance_fail
    ldrh    w10, [x19, #K18_NETRT_ST_TX_QUEUE + K18_VMIO_Q_NEXT_AVAIL]
    cmp     w10, w27
    b.ne    .Lmaintenance_fail
    ldr     x10, [x19, #K18_NETRT_ST_DMA_RECORDS + 32]
    ldr     x10, [x10, #K18_DMA_REC_BASE]
    ldrh    w10, [x10, #2]
    cmp     w10, w27
    b.ne    .Lmaintenance_fail
    ldrh    w10, [x19, #K18_NETRT_ST_TX_QUEUE + K18_VMIO_Q_OUTSTANDING]
    cmp     w10, w26
    b.ne    .Lmaintenance_fail
    ldr     x10, [x19, #K18_NETRT_ST_TX_QUEUE + K18_VMIO_Q_OWNERS]
    ldrb    w10, [x10]
    cmp     w10, w26
    b.ne    .Lmaintenance_fail
    ldr     x10, [x19, #K18_NETRT_ST_DMA_RECORDS + 56]
    ldr     w11, [x10, #K18_DMA_REC_OWNER]
    cmp     w11, w26
    b.ne    .Lmaintenance_fail
    cbz     w12, .Lmaintenance_event_ok
    ldr     x10, [x10, #K18_DMA_REC_BASE]
    add     x10, x10, #12
    ldr     w11, [x19, #K18_NETRT_ST_TX_CAPACITIES]
    sub     w11, w11, #12
    cmp     w11, w12
    b.ne    .Lmaintenance_fail
    ldr     x11, [x23, #16]
3:  ldrb    w13, [x10], #1
    ldrb    w14, [x11], #1
    cmp     w13, w14
    b.ne    .Lmaintenance_fail
    subs    w12, w12, #1
    b.ne    3b
.Lmaintenance_event_ok:
    add     x23, x23, #64
    b       .Lmaintenance_event
.Lmaintenance_next:
    add     x21, x21, #24
    ldr     x9, =maintenance_scenarios_end
    cmp     x21, x9
    b.lo    .Lmaintenance_scenario
    mov     x0, #0
    b       .Lmaintenance_return
.Lmaintenance_setup_fail:
    ldr     x0, =msg_fail_maintenance_setup
    b       .Lmaintenance_return
.Lmaintenance_fail:
    ldr     x0, [x23, #24]
.Lmaintenance_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret

// Simulate one virtio RX completion without using the production frame builder.
.Lmaintenance_post_rx:
    ldr     x9, [x19, #K18_NETRT_ST_DMA_RECORDS + 48]
    ldr     x9, [x9, #K18_DMA_REC_BASE]
    stp     xzr, xzr, [x9]
    mov     w10, #1
    strb    w10, [x9, #10]
    add     x9, x9, #12
    mov     x10, x1
1:  ldrb    w11, [x0], #1
    strb    w11, [x9], #1
    subs    x10, x10, #1
    b.ne    1b
    ldr     x9, [x19, #K18_NETRT_ST_DMA_RECORDS + 16]
    ldr     x9, [x9, #K18_DMA_REC_BASE]
    ldrh    w10, [x19, #K18_NETRT_ST_RX_QUEUE + K18_VMIO_Q_LAST_USED]
    and     w11, w10, #7
    add     x11, x9, x11, lsl #3
    add     w1, w1, #12
    stp     wzr, w1, [x11, #4]
    add     w10, w10, #1
    dmb     oshst
    strh    w10, [x9, #2]
    ret

// A small valid lease record for runtime TX and expiry API tests.
.Lset_test_lease:
    add     x10, x19, #K18_NETRT_ST_DHCP_CLIENT
    mov     x12, x10
    mov     x11, #K18_DHCPC_STATE_BYTES
1:  stp     xzr, xzr, [x12], #16
    sub     x11, x11, #16
    cbnz    x11, 1b
    ldr     w9, =0x44484343
    str     w9, [x10, #K18_DHCPC_ST_MAGIC]
    mov     w9, #2
    str     w9, [x10, #K18_DHCPC_ST_VERSION]
    mov     w9, #K18_DHCPC_BOUND
    str     w9, [x10, #K18_DHCPC_ST_MODE]
    mov     w9, #1000
    str     w9, [x10, #K18_DHCPC_ST_TICK_HZ]
    mov     w9, #2
    strb    w9, [x10, #K18_DHCPC_ST_MAC]
    mov     w9, #1
    strb    w9, [x10, #K18_DHCPC_ST_MAC + 5]
    add     x11, x10, #K18_DHCPC_ST_LEASE
    mov     w9, #K18_DHCP_MSG_ACK
    strb    w9, [x11, #K18_DHCP_OUT_MESSAGE]
    mov     w9, #192
    strb    w9, [x11, #K18_DHCP_OUT_YIADDR]
    mov     w9, #2
    strb    w9, [x11, #K18_DHCP_OUT_YIADDR + 2]
    mov     w9, #1
    strb    w9, [x11, #K18_DHCP_OUT_YIADDR + 3]
    mov     w9, #192
    strb    w9, [x11, #K18_DHCP_OUT_SERVER]
    mov     w9, #2
    strb    w9, [x11, #K18_DHCP_OUT_SERVER + 2]
    mov     w9, #2
    strb    w9, [x11, #K18_DHCP_OUT_SERVER + 3]
    mov     w9, #3600
    str     w9, [x11, #K18_DHCP_OUT_LEASE]
    ldr     w9, =0x010200c0
    str     w9, [x10, #K18_DHCPC_ST_OFFER_IP]
    ldr     w9, =0x020200c0
    str     w9, [x10, #K18_DHCPC_ST_SERVER]
    ldr     x9, =3600000
    str     x9, [x10, #K18_DHCPC_ST_DEADLINE]
    ldr     x9, =1800000
    str     x9, [x10, #K18_DHCPC_ST_T1_TICKS]
    ldr     x9, =3150000
    str     x9, [x10, #K18_DHCPC_ST_T2_TICKS]
    ret

.Lreset_queues_and_init:
    // These independent scenarios start with fresh runtime BSS. Preserve the
    // model allocator state and let transport init handle the device reset.
    ldr     x9, =k18_net_runtime_state
    mov     x10, #K18_NETRT_STATE_BYTES
1:  stp     xzr, xzr, [x9], #16
    subs    x10, x10, #16
    b.ne    1b
.Lrun_runtime_init:
    adrp    x0, k18_net_runtime_state
    add     x0, x0, :lo12:k18_net_runtime_state
    adrp    x1, k18_platform_output
    add     x1, x1, :lo12:k18_platform_output
    adrp    x2, k18_mmu_output
    add     x2, x2, :lo12:k18_mmu_output
    adrp    x3, k18_memory_state
    add     x3, x3, :lo12:k18_memory_state
    ldr     x4, =62500000
    b       k18_net_runtime_init

    .section .text.model,"ax"
semihost_write0:
    mov     x1, x0
    mov     x0, #4
    hlt     #0xf000
    ret

.global k18_random_bytes
k18_random_bytes:
    cmp     x1, #4
    b.ne    1f
    ldr     w9, =0x11223344
    str     w9, [x0]
    mov     x0, #0
    ret
1:  mov     x0, #1
    ret

.global k18_clock_read
k18_clock_read:
    ldr     x12, =test_loss_case
    ldp     w13, w14, [x12]
    cmp     w14, #1
    b.ne    1f
    ldr     x12, =k18_net_service_state
    ldr     w12, [x12, #K18_NET_SERVICE_ST_STATUS]
    cmp     w12, #K18_NET_SERVICE_FAILED
    b.ne    1f
    ldr     x0, =loss_extra_turn_msg
    b       test_fail
1:
    adrp    x9, test_clock_script
    add     x9, x9, :lo12:test_clock_script
    ldr     w10, [x9]
    cbz     w10, .Lruntime_clock_default
    ldr     w11, [x9, #4]
    // A renewed lease from the late ACK would keep an otherwise idle callback
    // polling indefinitely. Fail the scenario with its name in that case.
    cmp     w13, #4                  // Both late ACK variants.
    ccmp    w14, #1, #0, hs
    b.ne    1f
    ldr     x12, =k18_net_runtime_state
    ldr     w12, [x12, #K18_NETRT_ST_DHCP_CLIENT + K18_DHCPC_ST_MODE]
    cmp     w12, #K18_DHCPC_BOUND
    b.ne    1f
    ldr     x0, =loss_late_ack_msg
    b       test_fail
1:
    add     w12, w11, #1
    str     w12, [x9, #4]
    // Return the early sample for the first N reads, then the late sample.
    cmp     w11, w10
    b.hs    .Lruntime_clock_second
    ldr     x0, [x9, #8]
    ret
.Lruntime_clock_second:
    ldr     x0, [x9, #16]
    ret
.Lruntime_clock_default:
    adrp    x9, test_clock_sample
    add     x9, x9, :lo12:test_clock_sample
    ldr     x0, [x9]
    ret

.section .rodata,"a"
#include "runtime_dhcp_vectors.inc"
#include "net_runtime_https_model.inc"
#include "net_runtime_dma_epoch_model.inc"
msg_pass: .asciz "NETRT_MODEL_PASS\n"
msg_fail_config: .asciz "NETRT_FAIL_CONFIG\n"
msg_fail_runtime: .asciz "NETRT_FAIL_RUNTIME\n"
msg_fail_product_start: .asciz "NETRT_FAIL_PRODUCT_START\n"
msg_fail_used_ring_wrap: .asciz "NETRT_FAIL_DHCP_USED_RING_WRAP\n"
msg_fail_dhcp_acquisition: .asciz "NETRT_FAIL_DHCP_ACQUISITION_DROP\n"
msg_fail_dhcp_tx_len: .asciz "NETRT_FAIL_DHCP_TX_LENGTH\n"
msg_fail_bound_tx_len: .asciz "NETRT_FAIL_BOUND_TX_LENGTH\n"
msg_fail_lease_guard: .asciz "NETRT_FAIL_LEASE_GUARD\n"
msg_fail_maintenance_setup: .asciz "NETRT_FAIL_MAINTENANCE_SETUP\n"
msg_fail_tx_deadline: .asciz "NETRT_FAIL_TX_DEADLINE\n"
msg_fail_tx_deadline_return: .asciz "NETRT_FAIL_TX_DEADLINE_RETURN\n"
msg_fail_tx_deadline_clock: .asciz "NETRT_FAIL_TX_DEADLINE_CLOCK\n"
msg_fail_tx_deadline_state: .asciz "NETRT_FAIL_TX_DEADLINE_STATE\n"
msg_fail_tx_deadline_outstanding: .asciz "NETRT_FAIL_TX_DEADLINE_OUTSTANDING\n"
msg_fail_tx_deadline_avail: .asciz "NETRT_FAIL_TX_DEADLINE_AVAIL\n"
msg_fail_tx_deadline_dma_owner: .asciz "NETRT_FAIL_TX_DEADLINE_DMA_OWNER\n"
msg_fail_tx_deadline_queue_owner: .asciz "NETRT_FAIL_TX_DEADLINE_QUEUE_OWNER\n"
msg_fail_tx_deadline_notify: .asciz "NETRT_FAIL_TX_DEADLINE_NOTIFY\n"
msg_runtime_1: .asciz "NETRT_RUNTIME_FAIL_1\n"
msg_runtime_2: .asciz "NETRT_RUNTIME_FAIL_2\n"
msg_runtime_3: .asciz "NETRT_RUNTIME_FAIL_3\n"
msg_runtime_4: .asciz "NETRT_RUNTIME_FAIL_4\n"
msg_runtime_5: .asciz "NETRT_RUNTIME_FAIL_5\n"
msg_runtime_6: .asciz "NETRT_RUNTIME_FAIL_6\n"
msg_runtime_7: .asciz "NETRT_RUNTIME_FAIL_7\n"

.section .data,"aw"
.balign 8
fake_platform: .xword 0
fake_mmu: .xword 0
fake_transport_state: .zero K18_VMIO_STATE_BYTES
.balign 16
net_rx_result: .zero K18_NETRT_RX_OUT_BYTES
net_test_tx_frame: .fill K18_NETRT_MAX_FRAME_BYTES, 1, 0x45
exit_success: .xword 0x20026, 0
exit_failure: .xword 0x20023, 1

.section .bss,"aw",%nobits
.balign 16
.global k18_platform_output
k18_platform_output: .zero K18_PLATFORM_OUT_BYTES
.global k18_mmu_output
k18_mmu_output: .zero K18_MMU_OUT_BYTES
.balign 4096
fake_mmio: .zero K18_VMIO_HW_APERTURE
mac_out: .zero 8
.global k18_vmio_hw_model_read_count
k18_vmio_hw_model_read_count: .zero 4
.global k18_vmio_hw_model_generation_reads
k18_vmio_hw_model_generation_reads: .zero 4
.global k18_vmio_hw_model_generation_after
k18_vmio_hw_model_generation_after: .zero 4
.balign 8
test_clock_sample: .zero 8
test_clock_script: .zero 24
test_notify_snapshot: .zero 4
test_avail_snapshot: .zero 2
.balign 16
test_stack: .zero 4096
test_stack_top:
