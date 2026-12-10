// SPDX-License-Identifier: Apache-2.0
#include "virtio_mmio_abi.inc"
#include "virtio_mmio_hw_abi.inc"
#include "dma_abi.inc"
#include "phase2_platform_abi.inc"
#include "phase2_mmu_abi.inc"

.equ MODEL_CTRL_RESET_STUCK,        512
.equ MODEL_CTRL_RESET_COUNT,        516
.equ MODEL_CTRL_FEATURES_REFUSE,    520
.equ MODEL_CTRL_INITIAL_STATUS,     524
.equ MODEL_CTRL_FEATURES_STATUS,    528
.equ MODEL_CTRL_QMAX,               532
.equ MODEL_CTRL_FAIL_READY_READ,    536
.equ MODEL_CTRL_READY0,              540
.equ MODEL_CTRL_READY1,              544
.equ MODEL_CTRL_FAIL_WRITE_REG,      548
.equ MODEL_CTRL_FAIL_WRITE_VALUE,    552
.equ MODEL_CTRL_Q0_REG_MASK,         556
.equ MODEL_CTRL_Q1_REG_MASK,         560
.equ MODEL_CTRL_READ_COUNT,          568
.equ MODEL_CTRL_WRITE_COUNT,         572
.equ MODEL_CTRL_RESET_STUCK_LATE,    576

// Bare-metal QEMU test entry. Every register transaction goes through the
// RAM-backed callbacks below; this image has no live virtio MMIO path.
.section .text.boot,"ax"
.global _start
_start:
    msr     daifset, #15
    adrp    x9, test_stack_top
    add     x9, x9, :lo12:test_stack_top
    mov     sp, x9
    bl      test_invalid_argument_clears_state
    cbz     x0, 8f
    ldr     x0, =msg_fail_argument
    b       test_fail
8:
    bl      test_init_authorization_required
    cbz     x0, 15f
    ldr     x0, =msg_fail_auth_gate
    b       test_fail
15:
    bl      test_transport_success
    cbz     x0, 1f
    ldr     x0, =msg_fail_transport
    b       test_fail
1:
    bl      test_layout_and_notify
    cbz     x0, 2f
    ldr     x0, =msg_fail_layout
    b       test_fail
2:
    bl      test_completion_validation
    cbz     x0, 3f
    ldr     x0, =msg_fail_completion
    b       test_fail
3:
    bl      test_probe_rx_completion
    cbz     x0, 17f
    ldr     x0, =msg_fail_probe_rx
    b       test_fail
17:
    bl      test_probe_rx_header
    cbz     x0, 18f
    ldr     x0, =msg_fail_probe_rx_header
    b       test_fail
18:
    bl      test_queue_submit
    cbz     x0, 19f
    ldr     x0, =msg_fail_queue_submit
    b       test_fail
19:
    bl      test_bad_identity_disables
    cbz     x0, 4f
    ldr     x0, =msg_fail_identity
    b       test_fail
4:
    bl      test_missing_version1_disables
    cbz     x0, 5f
    ldr     x0, =msg_fail_features
    b       test_fail
5:
    bl      test_features_status_refusal
    cbz     x0, 7f
    ldr     x0, =msg_fail_status
    b       test_fail
7:
    bl      test_early_driver_ok_rejected
    cbz     x0, 9f
    ldr     x0, =msg_fail_early_driver_ok
    b       test_fail
9:
    bl      test_unexpected_status_rejected
    cbz     x0, 10f
    ldr     x0, =msg_fail_unexpected_status
    b       test_fail
10:
    bl      test_reset_deadline_disables
    cbz     x0, 6f
    ldr     x0, =msg_fail_timeout
    b       test_fail
6:
    bl      test_queue_activation_success
    cbz     x0, 11f
    ldr     x0, =msg_fail_queue_activate
    b       test_fail
11:
    bl      test_queue_notify
    cbz     x0, 13f
    ldr     x0, =msg_fail_notify
    b       test_fail
13:
    bl      test_queue_activation_rejects_bad_inputs
    cbz     x0, 12f
    ldr     x0, =msg_fail_queue_reject
    b       test_fail
12:
    bl      test_queue_authorization_required
    cbz     x0, 14f
    ldr     x0, =msg_fail_auth_gate
    b       test_fail
14:
    bl      test_hw_model_reset
    cbz     x0, 20f
    ldr     x0, =msg_fail_hw_model_reset
    b       test_fail
20:
    bl      test_runtime_reset
    cbnz    x0, 21f
    bl      test_reset_proof_mismatch
    cbz     x0, 17f
21:
    ldr     x0, =msg_fail_reset_api
    b       test_fail
17:
    ldr     x0, =msg_pass
    bl      semihost_write0
    mov     x0, #0x20             // SYS_EXIT_EXTENDED
    ldr     x1, =exit_success
    hlt     #0xf000
1:  wfe
    b       1b

test_fail:
    bl      semihost_write0
    mov     x0, #0x20             // SYS_EXIT_EXTENDED
    ldr     x1, =exit_failure
    hlt     #0xf000
2:  wfe
    b       2b

semihost_write0:
    mov     x1, x0
    mov     x0, #4                  // SYS_WRITE0
    hlt     #0xf000
    ret

// The guarded-submit vectors use two scripted physical-counter samples.
.global k18_clock_read
k18_clock_read:
    adrp    x9, submit_clock_script
    add     x9, x9, :lo12:submit_clock_script
    ldr     w10, [x9]
    cbz     w10, .Lsubmit_clock_default
    ldr     w10, [x9, #4]
    add     w11, w10, #1
    str     w11, [x9, #4]
    cbnz    w10, .Lsubmit_clock_second
    ldr     x0, [x9, #8]
    ret
.Lsubmit_clock_second:
    ldr     x0, [x9, #16]
    ret
.Lsubmit_clock_default:
    mov     x0, #1
    ret

test_invalid_argument_clears_state:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    adrp    x9, transport_state
    add     x9, x9, :lo12:transport_state
    mov     w10, #K18_VMIO_STATUS_NEGOTIATING
    str     w10, [x9, #K18_VMIO_STATE_STATUS]
    str     wzr, [x9, #K18_VMIO_STATE_ERROR]
    mov     x0, x9
    adrp    x1, ops
    add     x1, x1, :lo12:ops
    mov     x2, #0x80                 // invalid aperture, no callback access
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, #32
    mov     x6, xzr
    bl      k18_virtio_mmio_init
    cmp     x0, #K18_VMIO_ERR_ARGUMENT
    b.ne    .Largument_fail
    adrp    x9, transport_state
    add     x9, x9, :lo12:transport_state
    ldr     w10, [x9, #K18_VMIO_STATE_STATUS]
    cbnz    w10, .Largument_fail
    ldr     w10, [x9, #K18_VMIO_STATE_ERROR]
    cmp     w10, #K18_VMIO_ERR_ARGUMENT
    b.ne    .Largument_fail
    mov     x0, xzr
    b       .Largument_done
.Largument_fail:
    mov     x0, #1
.Largument_done:
    ldp     x29, x30, [sp], #16
    ret

.section .text.tests,"ax"
.balign 4

.macro RESET_MODEL
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    mov     x10, #0
    mov     x11, #((MODEL_CTRL_RESET_STUCK_LATE + 8) / 8)
.Lreset_model_loop\@:
    str     xzr, [x9, x10, lsl #3]
    add     x10, x10, #1
    cmp     x10, x11
    b.lo    .Lreset_model_loop\@
    ldr     w10, =K18_VMIO_MAGIC
    str     w10, [x9, #0]
    mov     w10, #K18_VMIO_VERSION_2
    str     w10, [x9, #4]
    mov     w10, #K18_VMIO_DEVICE_NET
    str     w10, [x9, #8]
    ldr     w10, =0x1234
    str     w10, [x9, #12]
    mov     w10, #K18_VMIO_FEATURE_VERSION_1
    str     w10, [x9, #84]
    mov     w10, #8
    str     w10, [x9, #K18_VMIO_REG_QUEUE_NUM_MAX]
    str     w10, [x9, #MODEL_CTRL_QMAX]
    adrp    x10, ops
    add     x10, x10, :lo12:ops
    str     x9, [x10, #K18_VMIO_OPS_CTX]
    SET_VALID_AUTH
.endm

.macro SET_VALID_AUTH
    adrp    x9, platform_auth
    add     x9, x9, :lo12:platform_auth
    ldr     x10, =K18_PLATFORM_MAGIC
    str     x10, [x9, #K18_PLATFORM_OUT_MAGIC]
    mov     w10, #K18_PLATFORM_ABI_VERSION
    str     w10, [x9, #K18_PLATFORM_OUT_VERSION]
    str     wzr, [x9, #K18_PLATFORM_OUT_STATUS]
    mov     w10, #(K18_PLATFORM_FLAG_CANDIDATES_VALID|K18_PLATFORM_FLAG_VIRTIO_RECORDED)
    str     w10, [x9, #K18_PLATFORM_OUT_FLAGS]
    mov     w10, #1
    str     w10, [x9, #K18_PLATFORM_OUT_VIRTIO_COUNT]
    str     w10, [x9, #K18_PLATFORM_OUT_VIRTIO_COHERENT_MASK]
    add     x11, x9, #K18_PLATFORM_OUT_VIRTIO_OFFSET
    ldr     x12, =0x0a000000
    mov     x13, #0x200
    stp     x12, x13, [x11]

    adrp    x9, mmu_auth
    add     x9, x9, :lo12:mmu_auth
    ldr     x10, =K18_MMU_MAGIC
    str     x10, [x9, #K18_MMU_OUT_MAGIC]
    mov     w10, #K18_MMU_ABI_VERSION
    str     w10, [x9, #K18_MMU_OUT_VERSION]
    str     wzr, [x9, #K18_MMU_OUT_STATUS]
    ldr     x10, =0x00100000
    str     x10, [x9, #K18_MMU_OUT_TTBR0]
    mov     w10, #1
    str     w10, [x9, #K18_MMU_OUT_TABLE_COUNT]
    str     w10, [x9, #K18_MMU_OUT_MAPPING_COUNT]
    str     w10, [x9, #K18_MMU_OUT_VIRTIO_COUNT]
    str     w10, [x9, #K18_MMU_OUT_AUTH_RECORD_VERSION]
    add     x11, x9, #K18_MMU_OUT_VIRTIO_OFFSET
    ldr     x12, =0x0a000000
    mov     x13, #0x200
    stp     x12, x13, [x11]

    adrp    x9, auth_ctx
    add     x9, x9, :lo12:auth_ctx
    adrp    x10, platform_auth
    add     x10, x10, :lo12:platform_auth
    str     x10, [x9, #K18_VMIO_AUTH_PLATFORM]
    adrp    x10, mmu_auth
    add     x10, x10, :lo12:mmu_auth
    str     x10, [x9, #K18_VMIO_AUTH_MMU]
    str     wzr, [x9, #K18_VMIO_AUTH_CANDIDATE]
.endm

.macro LOAD_AUTH_CONTEXT
    adrp    x6, auth_ctx
    add     x6, x6, :lo12:auth_ctx
.endm

.macro ASSERT_EQ reg, value, fail
    cmp     \reg, #\value
    b.ne    \fail
.endm

.macro HW_MODEL_WRITE reg, value
    mov     x0, x19
    mov     w1, #\reg
    mov     w2, #\value
    bl      k18_virtio_mmio_hw_write32
    cbnz    x0, .Lhw_model_reset_done
.endm

.macro HW_MODEL_READ_EXPECT reg, value
    mov     x0, x19
    mov     w1, #\reg
    bl      k18_virtio_mmio_hw_read32
    cbnz    x1, .Lhw_model_reset_fail
    ASSERT_EQ w0, \value, .Lhw_model_reset_fail
.endm

.equ MODEL_LIVE_STATUS, K18_VMIO_STATUS_NEGOTIATING | K18_VMIO_STATUS_DRIVER_OK | K18_VMIO_STATUS_NEEDS_RESET

test_hw_model_reset:
    stp     x29, x30, [sp, #-32]!
    str     x19, [sp, #16]
    SET_VALID_AUTH
    ldr     x0, =k18_platform_output
    ldr     x1, =k18_mmu_output
    ldr     x9, =model_ctx
    str     x9, [x0, #K18_PLATFORM_OUT_VIRTIO_OFFSET]
    str     x9, [x1, #K18_MMU_OUT_VIRTIO_OFFSET]
    mov     x2, xzr
    ldr     x3, =k18_vmio_hw_transport_state
    bl      k18_virtio_mmio_hw_bind
    cbnz    x0, .Lhw_model_reset_done
    mov     x19, x3

    HW_MODEL_WRITE K18_VMIO_REG_QUEUE_SEL, 0
    HW_MODEL_WRITE K18_VMIO_REG_QUEUE_READY, 1
    HW_MODEL_WRITE K18_VMIO_REG_QUEUE_SEL, 1
    HW_MODEL_WRITE K18_VMIO_REG_QUEUE_READY, 1
    HW_MODEL_WRITE K18_VMIO_REG_STATUS, MODEL_LIVE_STATUS

    // A successful callback return can leave the device reset stuck.
    ldr     x9, =k18_vmio_hw_model_reset_stuck
    mov     w10, #1
    str     w10, [x9]
    HW_MODEL_WRITE K18_VMIO_REG_STATUS, 0
    HW_MODEL_READ_EXPECT K18_VMIO_REG_STATUS, MODEL_LIVE_STATUS
    HW_MODEL_READ_EXPECT K18_VMIO_REG_QUEUE_READY, 1
    HW_MODEL_WRITE K18_VMIO_REG_QUEUE_SEL, 0
    HW_MODEL_READ_EXPECT K18_VMIO_REG_QUEUE_READY, 1

    // A rejected reset write must leave status and both queues intact.
    ldr     x9, =k18_vmio_hw_model_reset_stuck
    str     wzr, [x9]
    mov     x0, xzr
    mov     w1, #K18_VMIO_REG_STATUS
    mov     w2, wzr
    bl      k18_virtio_mmio_hw_write32
    ASSERT_EQ x0, 1, .Lhw_model_reset_fail
    HW_MODEL_READ_EXPECT K18_VMIO_REG_STATUS, MODEL_LIVE_STATUS
    HW_MODEL_READ_EXPECT K18_VMIO_REG_QUEUE_READY, 1
    HW_MODEL_WRITE K18_VMIO_REG_QUEUE_SEL, 1
    HW_MODEL_READ_EXPECT K18_VMIO_REG_QUEUE_READY, 1

    HW_MODEL_WRITE K18_VMIO_REG_STATUS, 0
    HW_MODEL_READ_EXPECT K18_VMIO_REG_STATUS, 0
    HW_MODEL_READ_EXPECT K18_VMIO_REG_QUEUE_READY, 0
    HW_MODEL_WRITE K18_VMIO_REG_QUEUE_SEL, 0
    HW_MODEL_READ_EXPECT K18_VMIO_REG_QUEUE_READY, 0
    b       .Lhw_model_reset_done
.Lhw_model_reset_fail:
    mov     x0, #1
.Lhw_model_reset_done:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

test_transport_success:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    RESET_MODEL
    adrp    x0, transport_state
    add     x0, x0, :lo12:transport_state
    adrp    x1, ops
    add     x1, x1, :lo12:ops
    mov     x2, #K18_VMIO_APERTURE_MIN
    mov     x3, #0
    mov     x4, #0
    mov     x5, #32
    LOAD_AUTH_CONTEXT
    bl      k18_virtio_mmio_init
    cbnz    x0, .Lsuccess_fail
    adrp    x9, transport_state
    add     x9, x9, :lo12:transport_state
    ldr     w10, [x9, #K18_VMIO_STATE_STATUS]
    cmp     w10, #K18_VMIO_STATUS_NEGOTIATING
    b.ne    .Lsuccess_fail
    ldr     w10, [x9, #K18_VMIO_STATE_VENDOR]
    mov     w11, #0x1234
    cmp     w10, w11
    b.ne    .Lsuccess_fail
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    ldr     w10, [x9, #104]
    cbnz    w10, .Lsuccess_fail
    ldr     w10, [x9, #108]
    cbnz    w10, .Lsuccess_fail
    mov     x0, xzr
    b       .Lsuccess_done
.Lsuccess_fail:
    mov     x0, #1
.Lsuccess_done:
    ldp     x29, x30, [sp], #16
    ret

test_layout_and_notify:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    adrp    x0, layout_out
    add     x0, x0, :lo12:layout_out
    mov     x1, #8
    ldr     x2, =0x10000
    ldr     x3, =0x10100
    ldr     x4, =0x10120
    mov     x5, #8
    bl      k18_virtio_split_layout
    cbnz    x0, .Llayout_fail
    adrp    x9, layout_out
    add     x9, x9, :lo12:layout_out
    ldr     x10, [x9]
    cmp     x10, #128
    b.ne    .Llayout_fail
    ldr     x10, [x9, #8]
    cmp     x10, #22
    b.ne    .Llayout_fail
    ldr     x10, [x9, #16]
    cmp     x10, #70
    b.ne    .Llayout_fail
    // An overlapping pair and a non-power-of-two queue must be rejected.
    mov     x0, x9
    mov     x1, #8
    ldr     x2, =0x10000
    ldr     x3, =0x10040
    ldr     x4, =0x10200
    mov     x5, #8
    bl      k18_virtio_split_layout
    cmp     x0, #K18_VMIO_ERR_QUEUE
    b.ne    .Llayout_fail
    adrp    x0, layout_out
    add     x0, x0, :lo12:layout_out
    mov     x1, #3
    ldr     x2, =0x10000
    ldr     x3, =0x10100
    ldr     x4, =0x10120
    mov     x5, #8
    bl      k18_virtio_split_layout
    cmp     x0, #K18_VMIO_ERR_QUEUE
    b.ne    .Llayout_fail
    adrp    x0, layout_out
    add     x0, x0, :lo12:layout_out
    mov     x1, #8
    ldr     x2, =0x10000
    ldr     x3, =0x10100
    ldr     x4, =0x10120
    mov     x5, #4
    bl      k18_virtio_split_layout
    cmp     x0, #K18_VMIO_ERR_QUEUE
    b.ne    .Llayout_fail
    mov     x0, #0x100
    mov     x1, #5
    mov     x2, #4
    bl      k18_virtio_notify_offset
    cbnz    x1, .Llayout_fail
    cmp     x0, #0x64
    b.ne    .Llayout_fail
    mov     x0, #0x100
    mov     x1, #0xffff
    mov     x2, #0x10000
    bl      k18_virtio_notify_offset
    cmp     x1, #K18_VMIO_ERR_NOTIFY
    b.ne    .Llayout_fail
    mov     x0, xzr
    b       .Llayout_done
.Llayout_fail:
    mov     x0, #1
.Llayout_done:
    ldp     x29, x30, [sp], #16
    ret

test_completion_validation:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    adrp    x9, queue_state
    add     x9, x9, :lo12:queue_state
    mov     w10, #8
    strh    w10, [x9, #K18_VMIO_Q_SIZE]
    strh    wzr, [x9, #K18_VMIO_Q_LAST_USED]
    strh    wzr, [x9, #K18_VMIO_Q_OUTSTANDING]
    adrp    x10, owners
    add     x10, x10, :lo12:owners
    str     x10, [x9, #K18_VMIO_Q_OWNERS]
    adrp    x11, capacities
    add     x11, x11, :lo12:capacities
    str     x11, [x9, #K18_VMIO_Q_CAPACITIES]
    mov     w12, #1500
    str     w12, [x11, #12]
    mov     x0, x9
    mov     x1, #3
    bl      k18_virtio_queue_publish
    cbnz    x0, .Lcomplete_fail
    adrp    x9, queue_state
    add     x9, x9, :lo12:queue_state
    ldrh    w10, [x9, #K18_VMIO_Q_OUTSTANDING]
    cmp     w10, #1
    b.ne    .Lcomplete_fail
    mov     x0, x9
    mov     x1, #3
    bl      k18_virtio_queue_publish
    cmp     x0, #K18_VMIO_ERR_OWNER
    b.ne    .Lcomplete_fail
    adrp    x9, queue_state
    add     x9, x9, :lo12:queue_state
    mov     x0, x9
    mov     x1, #1
    mov     x2, #3
    mov     x3, #100
    bl      k18_virtio_queue_complete
    cbnz    x0, .Lcomplete_fail
    adrp    x9, queue_state
    add     x9, x9, :lo12:queue_state
    ldrh    w10, [x9, #K18_VMIO_Q_LAST_USED]
    cmp     w10, #1
    b.ne    .Lcomplete_fail
    ldrh    w10, [x9, #K18_VMIO_Q_OUTSTANDING]
    cbnz    w10, .Lcomplete_fail
    ldrb    w10, [x9, #K18_VMIO_Q_OWNERS]
    // owner array must now be CPU-owned
    adrp    x11, owners
    add     x11, x11, :lo12:owners
    ldrb    w10, [x11, #3]
    cbnz    w10, .Lcomplete_fail
    // Completion length beyond the descriptor capacity is rejected.
    strh    wzr, [x9, #K18_VMIO_Q_LAST_USED]
    mov     w10, #1
    strh    wzr, [x9, #K18_VMIO_Q_OUTSTANDING]
    mov     x0, x9
    mov     x1, #3
    bl      k18_virtio_queue_publish
    cbnz    x0, .Lcomplete_fail
    adrp    x9, queue_state
    add     x9, x9, :lo12:queue_state
    mov     x0, x9
    mov     x1, #1
    mov     x2, #3
    mov     x3, #1501
    bl      k18_virtio_queue_complete
    cmp     x0, #K18_VMIO_ERR_LENGTH
    b.ne    .Lcomplete_fail
    // No new used index is an invalid duplicate.
    adrp    x9, queue_state
    add     x9, x9, :lo12:queue_state
    mov     x0, x9
    mov     x1, #0
    mov     x2, #3
    mov     x3, #1
    bl      k18_virtio_queue_complete
    cmp     x0, #K18_VMIO_ERR_INDEX
    b.ne    .Lcomplete_fail
    // used.idx is u16 and must advance correctly across 0xffff -> 0.
    adrp    x9, queue_state
    add     x9, x9, :lo12:queue_state
    mov     w10, #0xffff
    strh    w10, [x9, #K18_VMIO_Q_LAST_USED]
    mov     w10, #1
    strh    w10, [x9, #K18_VMIO_Q_OUTSTANDING]
    adrp    x11, owners
    add     x11, x11, :lo12:owners
    mov     w10, #1
    strb    w10, [x11, #3]
    mov     x0, x9
    mov     x1, #0
    mov     x2, #3
    mov     x3, #100
    bl      k18_virtio_queue_complete
    cbnz    x0, .Lcomplete_fail
    adrp    x9, queue_state
    add     x9, x9, :lo12:queue_state
    ldrh    w10, [x9, #K18_VMIO_Q_LAST_USED]
    cbnz    w10, .Lcomplete_fail
    ldrh    w10, [x9, #K18_VMIO_Q_OUTSTANDING]
    cbnz    w10, .Lcomplete_fail
    // Corrupt software state cannot claim more outstanding work than slots.
    mov     w10, #9
    strh    w10, [x9, #K18_VMIO_Q_OUTSTANDING]
    adrp    x11, owners
    add     x11, x11, :lo12:owners
    mov     w10, #1
    strb    w10, [x11, #3]
    mov     x0, x9
    mov     x1, #1
    mov     x2, #3
    mov     x3, #100
    bl      k18_virtio_queue_complete
    cmp     x0, #K18_VMIO_ERR_QUEUE
    b.ne    .Lcomplete_fail
    mov     x0, xzr
    b       .Lcomplete_done
.Lcomplete_fail:
    mov     x0, #1
.Lcomplete_done:
    ldp     x29, x30, [sp], #16
    ret

// Verify that the release is on the expected full page. Deliberately fail a
// release when requested so the same model exercises submit failure atomicity.
.global k18_dma_shared_write_release
k18_dma_shared_write_release:
    cbnz    x1, .Lmodel_release_fail
    cmp     x2, #K18_DMA_PAGE_BYTES
    b.ne    .Lmodel_release_fail
    ldr     x9, [x0, #K18_DMA_REC_BASE]
    adrp    x10, submit_avail
    add     x10, x10, :lo12:submit_avail
    cmp     x9, x10
    b.ne    .Lmodel_release_fail
    ldr     w9, [x0, #K18_DMA_REC_LINE_BYTES]
    cmp     w9, #64
    b.ne    .Lmodel_release_fail
    dmb     oshst
    mov     x0, xzr
    ret
.Lmodel_release_fail:
    mov     x0, #K18_DMA_STATUS_RECORD
    ret

.macro SUBMIT_CASE id, status, base=x20, record=x21
    mov     x0, x19
    mov     x1, #\id
    mov     x2, \base
    mov     x3, \record
    bl      k18_virtio_queue_submit
    cmp     x0, #\status
    b.ne    .Lsubmit_test_fail
.endm

test_queue_submit:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    bl      queue_test_prepare
    cbnz    x0, .Lsubmit_test_fail
    adr     x19, submit_queue
    adrp    x20, submit_avail
    add     x20, x20, :lo12:submit_avail
    adr     x21, k18_dma_state
    add     x21, x21, #(K18_DMA_RECORDS_OFFSET + K18_DMA_RECORD_BYTES)
    str     x20, [x21, #K18_DMA_REC_BASE]
    mov     w9, #4                 // CPU writer, device reader.
    str     w9, [x21, #K18_DMA_REC_OWNER]
    adr     x22, submit_owners
    adr     x23, submit_capacities
    stp     x22, x23, [x19, #K18_VMIO_Q_OWNERS]
    mov     w9, #4
    strh    w9, [x19, #K18_VMIO_Q_SIZE]
    mov     w9, #128
    str     w9, [x23, #4]          // ID 1 is configured, ID 0 has zero capacity.
    mov     w24, #0xbeef
    strh    w24, [x20, #4]

    // Invalid ID/capacity, foreign ring base, forged record and late release
    // failure must leave both indices, the ring slot and ledger intact.
    SUBMIT_CASE 4, K18_VMIO_ERR_QUEUE
    SUBMIT_CASE 0, K18_VMIO_ERR_LENGTH
    add     x9, x20, #4
    SUBMIT_CASE 1, K18_VMIO_ERR_OWNER, x9
    add     x9, x21, #8
    SUBMIT_CASE 1, K18_VMIO_ERR_OWNER, x20, x9
    str     wzr, [x21, #K18_DMA_REC_LINE_BYTES]
    SUBMIT_CASE 1, K18_VMIO_ERR_OWNER
    mov     w9, #64
    str     w9, [x21, #K18_DMA_REC_LINE_BYTES]
    ldr     w9, [x20]
    cbnz    w9, .Lsubmit_test_fail
    ldr     w9, [x19, #K18_VMIO_Q_OUTSTANDING]
    cbnz    w9, .Lsubmit_test_fail
    ldrb    w9, [x22, #1]
    cbnz    w9, .Lsubmit_test_fail
    ldrh    w9, [x20, #4]
    cmp     w9, w24
    b.ne    .Lsubmit_test_fail

    SUBMIT_CASE 1, K18_VMIO_OK
    ldrh    w9, [x20, #2]
    cmp     w9, #1
    b.ne    .Lsubmit_test_fail
    ldrh    w9, [x20, #4]
    cmp     w9, #1
    b.ne    .Lsubmit_test_fail
    ldrb    w9, [x22, #1]
    cmp     w9, #1
    b.ne    .Lsubmit_test_fail
    SUBMIT_CASE 1, K18_VMIO_ERR_OWNER
    mov     x0, x19
    mov     x1, #1
    mov     x2, #1
    mov     x3, #129
    bl      k18_virtio_queue_complete
    cmp     x0, #K18_VMIO_ERR_LENGTH
    b.ne    .Lsubmit_test_fail
    SUBMIT_CASE 1, K18_VMIO_ERR_OWNER
    mov     x0, x19
    mov     x1, #1
    mov     x2, #1
    mov     x3, #128
    bl      k18_virtio_queue_complete
    cbnz    x0, .Lsubmit_test_fail
    SUBMIT_CASE 1, K18_VMIO_OK
    ldrh    w9, [x20, #2]
    cmp     w9, #2
    b.ne    .Lsubmit_test_fail
    ldrh    w9, [x20, #6]
    cmp     w9, #1
    b.ne    .Lsubmit_test_fail

    // Emulate a full ring with next_avail=2, last_used=65534 and no free slots.
    mov     w9, #0xfffe
    strh    w9, [x19, #K18_VMIO_Q_LAST_USED]
    mov     w9, #4
    strh    w9, [x19, #K18_VMIO_Q_OUTSTANDING]
    str     w9, [x23]
    SUBMIT_CASE 0, K18_VMIO_ERR_OWNER
    ldrh    w9, [x20, #2]
    cmp     w9, #2
    b.ne    .Lsubmit_test_fail

    // Reset the model to an empty queue at 65535. Its next slot is 3.
    mov     w9, #0xffff
    strh    w9, [x19, #K18_VMIO_Q_LAST_USED]
    strh    w9, [x19, #6]
    strh    w9, [x20, #2]
    strh    wzr, [x19, #K18_VMIO_Q_OUTSTANDING]
    strb    wzr, [x22, #1]
    SUBMIT_CASE 1, K18_VMIO_OK
    ldrh    w9, [x20, #2]
    cbnz    w9, .Lsubmit_test_fail
    ldrh    w9, [x19, #6]
    cbnz    w9, .Lsubmit_test_fail
    ldrh    w9, [x20, #10]
    cmp     w9, #1
    b.ne    .Lsubmit_test_fail

    // A successful guarded submit samples a nonzero physical counter twice
    // and must return VMIO_OK rather than leaking CNTVCT in x0.
    strh    wzr, [x19, #K18_VMIO_Q_LAST_USED]
    strh    wzr, [x19, #K18_VMIO_Q_NEXT_AVAIL]
    strh    wzr, [x19, #K18_VMIO_Q_OUTSTANDING]
    strh    wzr, [x20, #2]
    strb    wzr, [x22, #1]
    adrp    x9, guarded_deadline
    add     x9, x9, :lo12:guarded_deadline
    mov     x10, #2
    str     x10, [x9]
    adrp    x12, submit_clock_script
    add     x12, x12, :lo12:submit_clock_script
    mov     w13, #1
    str     w13, [x12]
    str     wzr, [x12, #4]
    mov     x13, #1
    stp     x13, x13, [x12, #8]
    mov     x0, x19
    mov     x1, #1
    mov     x2, x20
    mov     x3, x21
    mov     x4, x9
    bl      k18_virtio_queue_submit_guarded
    cmp     x0, #K18_VMIO_OK
    b.ne    .Lsubmit_test_fail
    ldrh    w9, [x20, #2]
    cmp     w9, #1
    b.ne    .Lsubmit_test_fail
    adrp    x12, submit_clock_script
    add     x12, x12, :lo12:submit_clock_script
    ldr     w9, [x12, #4]
    cmp     w9, #2
    b.ne    .Lsubmit_test_fail

    // Reset, then cross expiry only after software owner/count/NEXT_AVAIL
    // updates: early sample is deadline-1, final pre-avail.idx sample is deadline.
    strh    wzr, [x19, #K18_VMIO_Q_LAST_USED]
    strh    wzr, [x19, #K18_VMIO_Q_NEXT_AVAIL]
    strh    wzr, [x19, #K18_VMIO_Q_OUTSTANDING]
    strh    wzr, [x20, #2]
    mov     w13, #0xbeef
    strh    w13, [x20, #4]
    strb    wzr, [x22, #1]
    str     wzr, [x12, #4]
    ldr     x13, =1
    str     x13, [x12, #8]
    mov     x13, #2
    str     x13, [x12, #16]
    adrp    x9, guarded_deadline
    add     x9, x9, :lo12:guarded_deadline
    adrp    x12, submit_clock_script
    add     x12, x12, :lo12:submit_clock_script
    mov     x0, x19
    mov     x1, #1
    mov     x2, x20
    mov     x3, x21
    mov     x4, x9
    bl      k18_virtio_queue_submit_guarded
    cmp     x0, #K18_VMIO_ERR_TIMEOUT
    b.ne    .Lsubmit_test_fail
    adrp    x12, submit_clock_script
    add     x12, x12, :lo12:submit_clock_script
    ldr     w9, [x12, #4]
    cmp     w9, #2
    b.ne    .Lsubmit_test_fail
    ldrh    w9, [x20, #2]
    cbnz    w9, .Lsubmit_test_fail
    ldrh    w9, [x19, #K18_VMIO_Q_NEXT_AVAIL]
    cbnz    w9, .Lsubmit_test_fail
    ldrh    w9, [x19, #K18_VMIO_Q_OUTSTANDING]
    cbnz    w9, .Lsubmit_test_fail
    ldrb    w9, [x22, #1]
    cbnz    w9, .Lsubmit_test_fail
    ldrh    w9, [x20, #4]
    mov     w13, #0xbeef
    cmp     w9, w13
    b.ne    .Lsubmit_test_fail
    str     wzr, [x12]
    mov     x0, xzr
    b       .Lsubmit_test_return
.Lsubmit_test_fail:
    mov     x0, #1
.Lsubmit_test_return:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

#include "virtio_hw_probe_rx.inc"

.macro RX_HEADER_CASE buffers, bytes, expected
    mov     w9, #\buffers
    strh    w9, [sp, #(16 + K18_PROBE_VNET_NUM_BUFFERS)]
    add     x0, sp, #16
    mov     x1, #\bytes
    bl      k18_probe_validate_rx_header
    cmp     x0, #\expected
    b.ne    .Lrx_header_model_fail
.endm

test_probe_rx_header:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     xzr, xzr, [sp, #16]
    RX_HEADER_CASE 1, K18_PROBE_VNET_HEADER, K18_VMIO_OK
    RX_HEADER_CASE 0, K18_PROBE_VNET_HEADER, K18_VMIO_ERR_QUEUE
    RX_HEADER_CASE 2, K18_PROBE_VNET_HEADER, K18_VMIO_ERR_QUEUE
    RX_HEADER_CASE 256, K18_PROBE_VNET_HEADER, K18_VMIO_ERR_QUEUE
    RX_HEADER_CASE 1, (K18_PROBE_VNET_HEADER-1), K18_VMIO_ERR_LENGTH
    mov     w9, #1
    strb    w9, [sp, #16]            // Unnegotiated checksum flag.
    RX_HEADER_CASE 1, K18_PROBE_VNET_HEADER, K18_VMIO_ERR_QUEUE
    mov     x0, xzr
    b       .Lrx_header_model_return
.Lrx_header_model_fail:
    mov     x0, #1
.Lrx_header_model_return:
    ldp     x29, x30, [sp], #32
    ret

// The helper under test calls the real queue ledger. This DMA test double
// verifies that only a successful completion selects the right full page.
k18_dma_for_cpu_read:
    cbnz    x1, .Lrx_model_bad_dma
    cmp     x2, #K18_DMA_PAGE_BYTES
    b.ne    .Lrx_model_bad_dma
    ldr     w9, [x0, #K18_DMA_REC_OWNER]
    cmp     w9, #K18_DMA_OWNER_DEVICE_WRITE
    b.ne    .Lrx_model_bad_dma
    str     wzr, [x0, #K18_DMA_REC_OWNER]
    mov     x0, xzr
    ret
.Lrx_model_bad_dma:
    mov     x0, #K18_DMA_STATUS_OWNERSHIP
    ret

.macro RX_MODEL_CASE index, id, length, expected
    mov     x0, x19
    mov     x1, x20
    mov     w2, #\index
    mov     w3, #\id
    mov     w4, #\length
    bl      k18_probe_complete_rx
    cmp     x0, #\expected
    b.ne    .Lrx_model_fail
.endm

test_probe_rx_completion:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    adrp    x19, probe_rx_queue
    add     x19, x19, :lo12:probe_rx_queue
    adrp    x20, probe_rx_record
    add     x20, x20, :lo12:probe_rx_record
    mov     w9, #K18_DMA_OWNER_DEVICE_WRITE
    str     w9, [x20, #K18_DMA_REC_OWNER]
    ldr     x9, =0x40200000
    str     x9, [x20, #K18_DMA_REC_BASE]

    mov     w9, #8
    strh    w9, [x19, #K18_VMIO_Q_SIZE]
    adrp    x9, probe_rx_owners
    add     x9, x9, :lo12:probe_rx_owners
    str     x9, [x19, #K18_VMIO_Q_OWNERS]
    adrp    x9, probe_rx_capacities
    add     x9, x9, :lo12:probe_rx_capacities
    mov     w10, #K18_PROBE_RX_CAPACITY
    str     w10, [x9]
    str     x9, [x19, #K18_VMIO_Q_CAPACITIES]
    mov     x0, x19
    mov     x1, xzr
    bl      k18_virtio_queue_publish
    cbnz    x0, .Lrx_model_fail
    RX_MODEL_CASE 0, 0, 322, K18_VMIO_ERR_INDEX
    RX_MODEL_CASE 2, 0, 322, K18_VMIO_ERR_INDEX
    RX_MODEL_CASE 1, 1, 322, K18_VMIO_ERR_INDEX
    RX_MODEL_CASE 1, 8, 322, K18_VMIO_ERR_INDEX
    RX_MODEL_CASE 1, 0, (K18_PROBE_RX_CAPACITY+1), K18_VMIO_ERR_LENGTH
    RX_MODEL_CASE 1, 0, (K18_PROBE_RX_MIN-1), K18_VMIO_ERR_LENGTH
    ldr     w9, [x20, #K18_DMA_REC_OWNER]
    cmp     w9, #K18_DMA_OWNER_DEVICE_WRITE
    b.ne    .Lrx_model_fail
    ldrh    w9, [x19, #K18_VMIO_Q_LAST_USED]
    cbnz    w9, .Lrx_model_fail
    ldrh    w9, [x19, #K18_VMIO_Q_OUTSTANDING]
    cmp     w9, #1
    b.ne    .Lrx_model_fail

    RX_MODEL_CASE 1, 0, 322, K18_VMIO_OK
    ldr     x9, [x20, #K18_DMA_REC_BASE]
    cmp     x1, x9
    b.ne    .Lrx_model_fail
    cmp     x2, #322
    b.ne    .Lrx_model_fail
    ldr     w9, [x20, #K18_DMA_REC_OWNER]
    cbnz    w9, .Lrx_model_fail
    RX_MODEL_CASE 1, 0, 322, K18_VMIO_ERR_INDEX

    // Repost the same descriptor and ensure a stale completion cannot return
    // the freshly device-owned buffer to the CPU.
    mov     w9, #K18_DMA_OWNER_DEVICE_WRITE
    str     w9, [x20, #K18_DMA_REC_OWNER]
    mov     x0, x19
    mov     x1, xzr
    bl      k18_virtio_queue_publish
    cbnz    x0, .Lrx_model_fail
    RX_MODEL_CASE 1, 0, 322, K18_VMIO_ERR_INDEX
    RX_MODEL_CASE 3, 0, 322, K18_VMIO_ERR_INDEX
    ldr     w9, [x20, #K18_DMA_REC_OWNER]
    cmp     w9, #K18_DMA_OWNER_DEVICE_WRITE
    b.ne    .Lrx_model_fail
    RX_MODEL_CASE 2, 0, 322, K18_VMIO_OK
    ldr     x9, [x20, #K18_DMA_REC_BASE]
    cmp     x1, x9
    b.ne    .Lrx_model_fail
    ldr     w9, [x20, #K18_DMA_REC_OWNER]
    cbnz    w9, .Lrx_model_fail
    ldrh    w9, [x19, #K18_VMIO_Q_LAST_USED]
    cmp     w9, #2
    b.ne    .Lrx_model_fail
    ldrh    w9, [x19, #K18_VMIO_Q_OUTSTANDING]
    cbnz    w9, .Lrx_model_fail
    mov     x0, xzr
    b       .Lrx_model_return
.Lrx_model_fail:
    mov     x0, #1
.Lrx_model_return:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

test_bad_identity_disables:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    RESET_MODEL
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    str     wzr, [x9]
    adrp    x0, transport_state
    add     x0, x0, :lo12:transport_state
    adrp    x1, ops
    add     x1, x1, :lo12:ops
    mov     x2, #K18_VMIO_APERTURE_MIN
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, #32
    LOAD_AUTH_CONTEXT
    bl      k18_virtio_mmio_init
    cmp     x0, #K18_VMIO_ERR_IDENTITY
    b.ne    .Lbadid_fail
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    ldr     w10, [x9, #MODEL_CTRL_RESET_COUNT]
    cmp     w10, #2
    b.ne    .Lbadid_fail
    mov     x0, xzr
    b       .Lbadid_done
.Lbadid_fail:
    mov     x0, #1
.Lbadid_done:
    ldp     x29, x30, [sp], #16
    ret

test_missing_version1_disables:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    RESET_MODEL
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    str     wzr, [x9, #84]
    adrp    x0, transport_state
    add     x0, x0, :lo12:transport_state
    adrp    x1, ops
    add     x1, x1, :lo12:ops
    mov     x2, #K18_VMIO_APERTURE_MIN
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, #32
    LOAD_AUTH_CONTEXT
    bl      k18_virtio_mmio_init
    cmp     x0, #K18_VMIO_ERR_FEATURES
    b.ne    .Lversion_fail
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    ldr     w10, [x9, #MODEL_CTRL_RESET_COUNT]
    cmp     w10, #2
    b.ne    .Lversion_fail
    mov     x0, xzr
    b       .Lversion_done
.Lversion_fail:
    mov     x0, #1
.Lversion_done:
    ldp     x29, x30, [sp], #16
    ret

test_early_driver_ok_rejected:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    RESET_MODEL
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    mov     w10, #K18_VMIO_STATUS_DRIVER_OK
    str     w10, [x9, #MODEL_CTRL_INITIAL_STATUS] // device illegally sets DRIVER_OK early
    adrp    x0, transport_state
    add     x0, x0, :lo12:transport_state
    adrp    x1, ops
    add     x1, x1, :lo12:ops
    mov     x2, #K18_VMIO_APERTURE_MIN
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, #32
    LOAD_AUTH_CONTEXT
    bl      k18_virtio_mmio_init
    cmp     x0, #K18_VMIO_ERR_STATUS
    b.ne    .Learly_driver_ok_fail
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    ldr     w10, [x9, #MODEL_CTRL_RESET_COUNT]
    cmp     w10, #2
    b.ne    .Learly_driver_ok_fail
    mov     x0, xzr
    b       .Learly_driver_ok_done
.Learly_driver_ok_fail:
    mov     x0, #1
.Learly_driver_ok_done:
    ldp     x29, x30, [sp], #16
    ret

test_unexpected_status_rejected:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    RESET_MODEL
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    mov     w10, #(1 << 5)
    str     w10, [x9, #MODEL_CTRL_FEATURES_STATUS] // reserved/unrelated bit at FEATURES_OK
    adrp    x0, transport_state
    add     x0, x0, :lo12:transport_state
    adrp    x1, ops
    add     x1, x1, :lo12:ops
    mov     x2, #K18_VMIO_APERTURE_MIN
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, #32
    LOAD_AUTH_CONTEXT
    bl      k18_virtio_mmio_init
    cmp     x0, #K18_VMIO_ERR_STATUS
    b.ne    .Lunexpected_status_fail
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    ldr     w10, [x9, #MODEL_CTRL_RESET_COUNT]
    cmp     w10, #2
    b.ne    .Lunexpected_status_fail
    mov     x0, xzr
    b       .Lunexpected_status_done
.Lunexpected_status_fail:
    mov     x0, #1
.Lunexpected_status_done:
    ldp     x29, x30, [sp], #16
    ret

test_reset_deadline_disables:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    RESET_MODEL
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    mov     w10, #1
    str     w10, [x9, #MODEL_CTRL_RESET_STUCK] // reset-stuck model flag
    adrp    x0, transport_state
    add     x0, x0, :lo12:transport_state
    adrp    x1, ops
    add     x1, x1, :lo12:ops
    mov     x2, #K18_VMIO_APERTURE_MIN
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, #3
    LOAD_AUTH_CONTEXT
    bl      k18_virtio_mmio_init
    cmp     x0, #K18_VMIO_ERR_TIMEOUT
    b.ne    .Ldeadline_fail
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    ldr     w10, [x9, #MODEL_CTRL_RESET_COUNT]
    cmp     w10, #2
    b.ne    .Ldeadline_fail
    mov     x0, xzr
    b       .Ldeadline_done
.Ldeadline_fail:
    mov     x0, #1
.Ldeadline_done:
    ldp     x29, x30, [sp], #16
    ret

test_runtime_reset:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x20, x21, [sp, #16]
    bl      queue_test_prepare
    cbnz    x0, .Lruntime_reset_fail
    adrp    x0, transport_state
    add     x0, x0, :lo12:transport_state
    adrp    x1, queue_cfg
    add     x1, x1, :lo12:queue_cfg
    mov     x2, #2
    bl      k18_virtio_queue_activate
    cbnz    x0, .Lruntime_reset_fail
    // A successful explicit reset carries a one-shot, read-verified STATUS=0
    // proof into init. Replacement negotiation must not issue another reset.
    adrp    x0, transport_state
    add     x0, x0, :lo12:transport_state
    mov     x1, #32
    bl      k18_virtio_mmio_reset
    cbnz    x0, .Lruntime_reset_fail
    adrp    x9, transport_state
    add     x9, x9, :lo12:transport_state
    ldr     w10, [x9, #K18_VMIO_STATE_STATUS]
    cbnz    w10, .Lruntime_reset_fail
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    ldr     w10, [x9, #K18_VMIO_REG_STATUS]
    cbnz    w10, .Lruntime_reset_fail
    ldr     w10, [x9, #MODEL_CTRL_READY0]
    cbnz    w10, .Lruntime_reset_fail
    ldr     w10, [x9, #MODEL_CTRL_READY1]
    cbnz    w10, .Lruntime_reset_fail
    ldr     w10, [x9, #MODEL_CTRL_RESET_COUNT]
    cmp     w10, #2
    b.ne    .Lruntime_reset_fail
    ldr     w20, [x9, #MODEL_CTRL_WRITE_COUNT]
    adrp    x0, transport_state
    add     x0, x0, :lo12:transport_state
    mov     x1, #0
    mov     x2, #5
    mov     x3, #4
    bl      k18_virtio_queue_notify
    cmp     x0, #K18_VMIO_ERR_STATE
    b.ne    .Lruntime_reset_fail
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    ldr     w10, [x9, #MODEL_CTRL_WRITE_COUNT]
    cmp     w10, w20
    b.ne    .Lruntime_reset_fail

    // Reinitialize this same fake device with new DMA records. The old ring
    // allocations remain pinned because reset deliberately does not reclaim
    // their ownership. Do not reset MODEL_CTX here: that would hide whether
    // device reset really returned the original device to an init-able state.
    bl      queue_test_prepare_new_dma
    cbnz    x0, .Lruntime_reset_fail
    adrp    x0, transport_state
    add     x0, x0, :lo12:transport_state
    adrp    x1, ops
    add     x1, x1, :lo12:ops
    mov     x2, #K18_VMIO_APERTURE_MIN
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, #32
    LOAD_AUTH_CONTEXT
    bl      k18_virtio_mmio_init
    cbnz    x0, .Lruntime_reset_fail
    adrp    x0, transport_state
    add     x0, x0, :lo12:transport_state
    adrp    x1, queue_cfg
    add     x1, x1, :lo12:queue_cfg
    mov     x2, #2
    bl      k18_virtio_queue_activate
    cbnz    x0, .Lruntime_reset_fail
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    ldr     w10, [x9, #K18_VMIO_REG_STATUS]
    cmp     w10, #(K18_VMIO_STATUS_ACK | K18_VMIO_STATUS_DRIVER | K18_VMIO_STATUS_FEATURES_OK | K18_VMIO_STATUS_DRIVER_OK)
    b.ne    .Lruntime_reset_fail
    ldr     w10, [x9, #MODEL_CTRL_READY0]
    cmp     w10, #1
    b.ne    .Lruntime_reset_fail
    ldr     w10, [x9, #MODEL_CTRL_READY1]
    cmp     w10, #1
    b.ne    .Lruntime_reset_fail
    ldr     w10, [x9, #MODEL_CTRL_RESET_COUNT]
    cmp     w10, #2
    b.ne    .Lruntime_reset_fail

    mov     w21, #K18_VMIO_ERR_TIMEOUT
.Lruntime_reset_failure_case:
    bl      queue_test_prepare
    cbnz    x0, .Lruntime_reset_fail
    adrp    x0, transport_state
    add     x0, x0, :lo12:transport_state
    adrp    x1, queue_cfg
    add     x1, x1, :lo12:queue_cfg
    mov     x2, #2
    bl      k18_virtio_queue_activate
    cbnz    x0, .Lruntime_reset_fail
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    cmp     w21, #K18_VMIO_ERR_BACKEND
    b.eq    .Lruntime_reset_reject_write
    // Allow the initial status read, then hold status nonzero during polling.
    mov     w10, #1
    str     w10, [x9, #MODEL_CTRL_RESET_STUCK_LATE]
    b       .Lruntime_reset_try_failure
.Lruntime_reset_reject_write:
    mov     w10, #K18_VMIO_REG_STATUS
    str     w10, [x9, #MODEL_CTRL_FAIL_WRITE_REG]
    str     wzr, [x9, #MODEL_CTRL_FAIL_WRITE_VALUE]
.Lruntime_reset_try_failure:
    adrp    x0, transport_state
    add     x0, x0, :lo12:transport_state
    mov     x1, #3
    bl      k18_virtio_mmio_reset
    cmp     w0, w21
    b.ne    .Lruntime_reset_fail
    adrp    x9, transport_state
    add     x9, x9, :lo12:transport_state
    ldr     w10, [x9, #K18_VMIO_STATE_ERROR]
    cmp     w10, w21
    b.ne    .Lruntime_reset_fail
    ldr     w10, [x9, #K18_VMIO_STATE_STATUS]
    cmp     w10, #(K18_VMIO_STATUS_ACK | K18_VMIO_STATUS_DRIVER | K18_VMIO_STATUS_FEATURES_OK | K18_VMIO_STATUS_DRIVER_OK)
    b.ne    .Lruntime_reset_fail
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    ldr     w10, [x9, #K18_VMIO_REG_STATUS]
    ASSERT_EQ w10, (K18_VMIO_STATUS_NEGOTIATING | K18_VMIO_STATUS_DRIVER_OK), .Lruntime_reset_fail
    ldr     w10, [x9, #MODEL_CTRL_READY0]
    ASSERT_EQ w10, 1, .Lruntime_reset_fail
    ldr     w10, [x9, #MODEL_CTRL_READY1]
    ASSERT_EQ w10, 1, .Lruntime_reset_fail
    ldr     w20, [x9, #MODEL_CTRL_WRITE_COUNT]
    adrp    x0, transport_state
    add     x0, x0, :lo12:transport_state
    mov     x1, #0
    mov     x2, #5
    mov     x3, #4
    bl      k18_virtio_queue_notify
    cmp     x0, #K18_VMIO_ERR_STATE
    b.ne    .Lruntime_reset_fail
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    ldr     w10, [x9, #MODEL_CTRL_WRITE_COUNT]
    cmp     w10, w20
    b.ne    .Lruntime_reset_fail
    cmp     w21, #K18_VMIO_ERR_BACKEND
    mov     w21, #K18_VMIO_ERR_BACKEND
    b.ne    .Lruntime_reset_failure_case
    mov     x0, xzr
    b       .Lruntime_reset_done
.Lruntime_reset_fail:
    mov     x0, #1
.Lruntime_reset_done:
    ldp     x20, x21, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

// A reset proof is only valid while the backend still reads STATUS=0. Mutate
// the fake device after reset and prove init rejects it without another write.
test_reset_proof_mismatch:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    bl      queue_test_prepare
    cbnz    x0, .Lproof_mismatch_fail
    adrp    x0, transport_state
    add     x0, x0, :lo12:transport_state
    mov     x1, #32
    bl      k18_virtio_mmio_reset
    cbnz    x0, .Lproof_mismatch_fail
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    mov     w10, #1
    str     w10, [x9, #K18_VMIO_REG_STATUS]
    ldr     w19, [x9, #MODEL_CTRL_WRITE_COUNT]
    adrp    x0, transport_state
    add     x0, x0, :lo12:transport_state
    adrp    x1, ops
    add     x1, x1, :lo12:ops
    mov     x2, #K18_VMIO_APERTURE_MIN
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, #32
    LOAD_AUTH_CONTEXT
    bl      k18_virtio_mmio_init
    cmp     x0, #K18_VMIO_ERR_STATUS
    b.ne    .Lproof_mismatch_fail
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    ldr     w10, [x9, #MODEL_CTRL_WRITE_COUNT]
    cmp     w10, w19
    b.ne    .Lproof_mismatch_fail
    ldr     w10, [x9, #MODEL_CTRL_RESET_COUNT]
    cmp     w10, #2
    b.ne    .Lproof_mismatch_fail
    mov     x0, xzr
    b       .Lproof_mismatch_done
.Lproof_mismatch_fail:
    mov     x0, #1
.Lproof_mismatch_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

// After a successful device reset, create fresh test-only DMA records and
// queue configs without touching the device model or the old records.
queue_test_prepare_new_dma:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    adrp    x19, k18_dma_state
    add     x19, x19, :lo12:k18_dma_state
    add     x20, x19, #K18_DMA_RECORDS_OFFSET
    mov     w12, #6
.Lqprep_new_dma_record:
    add     x13, x20, x12, lsl #6
    ldr     x14, =K18_DMA_MAGIC
    str     x14, [x13, #K18_DMA_REC_MAGIC]
    mov     w14, #K18_DMA_VERSION
    str     w14, [x13, #K18_DMA_REC_VERSION]
    str     wzr, [x13, #K18_DMA_REC_STATUS]
    lsl     x14, x12, #12
    add     x14, x14, #0x100000
    str     x14, [x13, #K18_DMA_REC_BASE]
    mov     x14, #0x1000
    str     x14, [x13, #K18_DMA_REC_BYTES]
    mov     w14, #1
    str     w14, [x13, #K18_DMA_REC_PAGES]
    str     w14, [x13, #K18_DMA_REC_ALIGN_PAGES]
    mov     w14, #K18_DMA_OWNER_DEVICE_READ_SHARED_WRITE
    mov     w15, #K18_DMA_OWNER_DEVICE_WRITE_SHARED_READ
    cmp     w12, #8
    csel    w14, w15, w14, eq
    cmp     w12, #11
    csel    w14, w15, w14, eq
    str     w14, [x13, #K18_DMA_REC_OWNER]
    mov     w14, #64
    str     w14, [x13, #K18_DMA_REC_LINE_BYTES]
    mov     w14, #K18_DMA_REC_ACTIVE
    str     w14, [x13, #K18_DMA_REC_FLAGS]
    ldr     x14, =0x0000008000000000
    str     x14, [x13, #K18_DMA_REC_MAX_PA]
    add     w12, w12, #1
    cmp     w12, #12
    b.lo    .Lqprep_new_dma_record
    mov     w9, #12
    str     w9, [x19, #K18_DMA_STATE_COUNT]
    adrp    x10, queue_cfg
    add     x10, x10, :lo12:queue_cfg
    add     x11, x19, #K18_DMA_RECORDS_OFFSET + (6 * K18_DMA_RECORD_BYTES)
    mov     w12, #0
    str     w12, [x10, #K18_VMIO_QCFG_INDEX]
    mov     w12, #8
    str     w12, [x10, #K18_VMIO_QCFG_SIZE]
    str     x11, [x10, #K18_VMIO_QCFG_DESC_REC]
    add     x12, x11, #K18_DMA_RECORD_BYTES
    str     x12, [x10, #K18_VMIO_QCFG_AVAIL_REC]
    add     x12, x12, #K18_DMA_RECORD_BYTES
    str     x12, [x10, #K18_VMIO_QCFG_USED_REC]
    add     x10, x10, #K18_VMIO_QCFG_BYTES
    mov     w12, #1
    str     w12, [x10, #K18_VMIO_QCFG_INDEX]
    mov     w12, #8
    str     w12, [x10, #K18_VMIO_QCFG_SIZE]
    add     x12, x11, #(3 * K18_DMA_RECORD_BYTES)
    str     x12, [x10, #K18_VMIO_QCFG_DESC_REC]
    add     x12, x12, #K18_DMA_RECORD_BYTES
    str     x12, [x10, #K18_VMIO_QCFG_AVAIL_REC]
    add     x12, x12, #K18_DMA_RECORD_BYTES
    str     x12, [x10, #K18_VMIO_QCFG_USED_REC]
    mov     x0, xzr
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

test_features_status_refusal:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    RESET_MODEL
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    mov     w10, #1
    str     w10, [x9, #MODEL_CTRL_FEATURES_REFUSE] // reject FEATURES_OK
    adrp    x0, transport_state
    add     x0, x0, :lo12:transport_state
    adrp    x1, ops
    add     x1, x1, :lo12:ops
    mov     x2, #K18_VMIO_APERTURE_MIN
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, #32
    LOAD_AUTH_CONTEXT
    bl      k18_virtio_mmio_init
    cmp     x0, #K18_VMIO_ERR_FEATURES
    b.ne    .Lstatus_refuse_fail
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    ldr     w10, [x9, #MODEL_CTRL_RESET_COUNT]
    cmp     w10, #2
    b.ne    .Lstatus_refuse_fail
    mov     x0, xzr
    b       .Lstatus_refuse_done
.Lstatus_refuse_fail:
    mov     x0, #1
.Lstatus_refuse_done:
    ldp     x29, x30, [sp], #16
    ret

test_queue_activation_success:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    bl      queue_test_prepare
    cbnz    x0, .Lqsuccess_prepare_fail
    adrp    x0, transport_state
    add     x0, x0, :lo12:transport_state
    adrp    x1, queue_cfg
    add     x1, x1, :lo12:queue_cfg
    mov     x2, #2
    bl      k18_virtio_queue_activate
    cbz     x0, .Lqsuccess_check
    cmp     x0, #K18_VMIO_ERR_ARGUMENT
    b.ne    1f
    ldr     x0, =msg_debug_qarg
    b       2f
1:  cmp     x0, #K18_VMIO_ERR_INDEX
    b.ne    3f
    ldr     x0, =msg_debug_qindex
    b       2f
3:  cmp     x0, #K18_VMIO_ERR_STATE
    b.ne    4f
    ldr     x0, =msg_debug_qstate
    b       2f
4:  cmp     x0, #K18_VMIO_ERR_QUEUE
    b.ne    5f
    ldr     x0, =msg_debug_qqueue
    b       2f
5:  cmp     x0, #K18_VMIO_ERR_OWNER
    b.ne    6f
    ldr     x0, =msg_debug_qowner
    b       2f
6:  ldr     x0, =msg_debug_qbackend
2:  bl      semihost_write0
    b       .Lqsuccess_fail
.Lqsuccess_check:
    adrp    x9, transport_state
    add     x9, x9, :lo12:transport_state
    ldr     w10, [x9, #K18_VMIO_STATE_STATUS]
    cmp     w10, #(K18_VMIO_STATUS_ACK | K18_VMIO_STATUS_DRIVER | K18_VMIO_STATUS_FEATURES_OK | K18_VMIO_STATUS_DRIVER_OK)
    b.ne    .Lqsuccess_status_fail
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    ldr     w10, [x9, #MODEL_CTRL_READY0]
    cmp     w10, #1
    b.ne    .Lqsuccess_ready0_fail
    ldr     w10, [x9, #MODEL_CTRL_READY1]
    cmp     w10, #1
    b.ne    .Lqsuccess_ready1_fail
    ldr     w10, [x9, #K18_VMIO_REG_QUEUE_NUM]
    cmp     w10, #8
    b.ne    .Lqsuccess_num_fail
    ldr     w10, [x9, #K18_VMIO_REG_QUEUE_DESC_LOW]
    ldr     w11, =0x00103000
    cmp     w10, w11
    b.ne    .Lqsuccess_desc_fail
    ldr     w10, [x9, #K18_VMIO_REG_QUEUE_AVAIL_LOW]
    ldr     w11, =0x00104000
    cmp     w10, w11
    b.ne    .Lqsuccess_avail_fail
    ldr     w10, [x9, #K18_VMIO_REG_QUEUE_USED_LOW]
    ldr     w11, =0x00105000
    cmp     w10, w11
    b.ne    .Lqsuccess_used_fail
    ldr     w10, [x9, #K18_VMIO_REG_QUEUE_DESC_HIGH]
    cbnz    w10, .Lqsuccess_desc_fail
    ldr     w10, [x9, #K18_VMIO_REG_QUEUE_AVAIL_HIGH]
    cbnz    w10, .Lqsuccess_avail_fail
    ldr     w10, [x9, #K18_VMIO_REG_QUEUE_USED_HIGH]
    cbnz    w10, .Lqsuccess_used_fail
    ldr     w10, [x9, #K18_VMIO_REG_QUEUE_SEL]
    cmp     w10, #1
    b.ne    .Lqsuccess_num_fail
    mov     x0, xzr
    b       .Lqsuccess_done
.Lqsuccess_prepare_fail:
    ldr     x0, =msg_debug_qprepare
    bl      semihost_write0
    b       .Lqsuccess_fail
.Lqsuccess_status_fail:
    ldr     x0, =msg_debug_qstatuscheck
    b       .Lqsuccess_debug_fail
.Lqsuccess_ready0_fail:
    ldr     x0, =msg_debug_qready0
    b       .Lqsuccess_debug_fail
.Lqsuccess_ready1_fail:
    ldr     x0, =msg_debug_qready1
    b       .Lqsuccess_debug_fail
.Lqsuccess_num_fail:
    ldr     x0, =msg_debug_qnum
    b       .Lqsuccess_debug_fail
.Lqsuccess_desc_fail:
    ldr     x0, =msg_debug_qdesc
    b       .Lqsuccess_debug_fail
.Lqsuccess_avail_fail:
    ldr     x0, =msg_debug_qavail
    b       .Lqsuccess_debug_fail
.Lqsuccess_used_fail:
    ldr     x0, =msg_debug_qused
.Lqsuccess_debug_fail:
    bl      semihost_write0
    b       .Lqsuccess_fail
.Lqsuccess_fail:
    mov     x0, #1
.Lqsuccess_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

test_queue_notify:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    bl      queue_test_prepare
    cbnz    x0, .Lqnotify_test_fail
    adrp    x0, transport_state
    add     x0, x0, :lo12:transport_state
    adrp    x1, queue_cfg
    add     x1, x1, :lo12:queue_cfg
    mov     x2, #2
    bl      k18_virtio_queue_activate
    cbnz    x0, .Lqnotify_test_fail

    // Queue 1, notify_off 5 * multiplier 4 => register 0x64, value 1.
    adrp    x0, transport_state
    add     x0, x0, :lo12:transport_state
    mov     x1, #1
    mov     x2, #5
    mov     x3, #4
    bl      k18_virtio_queue_notify
    cbnz    x0, .Lqnotify_test_fail
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    ldr     w10, [x9, #0x64]
    cmp     w10, #1
    b.ne    .Lqnotify_test_fail

    // A live device status change must suppress notification even when the
    // transport's cached state remains DRIVER_OK.
    mov     x19, #1
.Lqnotify_live_status_loop:
    cmp     x19, #4
    b.hs    .Lqnotify_live_status_done
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    cmp     x19, #1
    b.ne    1f
    mov     w10, #0x4f               // NEEDS_RESET plus all success bits
    b       3f
1:  cmp     x19, #2
    b.ne    2f
    mov     w10, #0x8f               // FAILED plus all success bits
    b       3f
2:  mov     w10, #0x0b               // FEATURES_OK but missing DRIVER_OK
3:  str     w10, [x9, #K18_VMIO_REG_STATUS]
    ldr     w20, [x9, #MODEL_CTRL_WRITE_COUNT]
    adrp    x0, transport_state
    add     x0, x0, :lo12:transport_state
    mov     x1, #0
    mov     x2, #5
    mov     x3, #4
    bl      k18_virtio_queue_notify
    cmp     x0, #K18_VMIO_ERR_STATE
    b.ne    .Lqnotify_test_fail
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    ldr     w10, [x9, #MODEL_CTRL_WRITE_COUNT]
    cmp     w10, w20
    b.ne    .Lqnotify_test_fail
    ldr     w10, [x9, #0x64]
    cmp     w10, #1
    b.ne    .Lqnotify_test_fail
    add     x19, x19, #1
    b       .Lqnotify_live_status_loop
.Lqnotify_live_status_done:
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    mov     w10, #(K18_VMIO_STATUS_ACK | K18_VMIO_STATUS_DRIVER | K18_VMIO_STATUS_FEATURES_OK | K18_VMIO_STATUS_DRIVER_OK)
    str     w10, [x9, #K18_VMIO_REG_STATUS]

    // Revalidate proof records on each notify; a withdrawn coherent bit
    // cannot use cached transport state to reach the backend.
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    ldr     w10, [x9, #MODEL_CTRL_READ_COUNT]
    adrp    x11, auth_gate_read_snapshot
    add     x11, x11, :lo12:auth_gate_read_snapshot
    str     w10, [x11]
    ldr     w10, [x9, #MODEL_CTRL_WRITE_COUNT]
    adrp    x11, auth_gate_write_snapshot
    add     x11, x11, :lo12:auth_gate_write_snapshot
    str     w10, [x11]
    adrp    x9, platform_auth
    add     x9, x9, :lo12:platform_auth
    str     wzr, [x9, #K18_PLATFORM_OUT_VIRTIO_COHERENT_MASK]
    adrp    x0, transport_state
    add     x0, x0, :lo12:transport_state
    mov     x1, #0
    mov     x2, #5
    mov     x3, #4
    bl      k18_virtio_queue_notify
    cmp     x0, #K18_VMIO_ERR_AUTH
    b.ne    .Lqnotify_test_fail
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    ldr     w10, [x9, #MODEL_CTRL_READ_COUNT]
    adrp    x11, auth_gate_read_snapshot
    add     x11, x11, :lo12:auth_gate_read_snapshot
    ldr     w12, [x11]
    cmp     w10, w12
    b.ne    .Lqnotify_test_fail
    ldr     w10, [x9, #MODEL_CTRL_WRITE_COUNT]
    adrp    x11, auth_gate_write_snapshot
    add     x11, x11, :lo12:auth_gate_write_snapshot
    ldr     w12, [x11]
    cmp     w10, w12
    b.ne    .Lqnotify_test_fail
    adrp    x9, platform_auth
    add     x9, x9, :lo12:platform_auth
    mov     w10, #1
    str     w10, [x9, #K18_PLATFORM_OUT_VIRTIO_COHERENT_MASK]

    // The computed register must stay inside the reported aperture.
    adrp    x0, transport_state
    add     x0, x0, :lo12:transport_state
    mov     x1, #0
    mov     x2, #0x100
    mov     x3, #4
    bl      k18_virtio_queue_notify
    cmp     x0, #K18_VMIO_ERR_NOTIFY
    b.ne    .Lqnotify_test_fail

    // Notifications are invalid until DRIVER_OK is established.
    adrp    x9, transport_state
    add     x9, x9, :lo12:transport_state
    mov     w10, #K18_VMIO_STATUS_NEGOTIATING
    str     w10, [x9, #K18_VMIO_STATE_STATUS]
    mov     x0, x9
    mov     x1, #0
    mov     x2, #5
    mov     x3, #4
    bl      k18_virtio_queue_notify
    cmp     x0, #K18_VMIO_ERR_STATE
    b.ne    .Lqnotify_test_fail

    // A backend write error is returned to the caller.
    adrp    x9, transport_state
    add     x9, x9, :lo12:transport_state
    mov     w10, #(K18_VMIO_STATUS_ACK | K18_VMIO_STATUS_DRIVER | K18_VMIO_STATUS_FEATURES_OK | K18_VMIO_STATUS_DRIVER_OK)
    str     w10, [x9, #K18_VMIO_STATE_STATUS]
    adrp    x11, model_ctx
    add     x11, x11, :lo12:model_ctx
    mov     w10, #0x64
    str     w10, [x11, #MODEL_CTRL_FAIL_WRITE_REG]
    mov     w10, #1
    str     w10, [x11, #MODEL_CTRL_FAIL_WRITE_VALUE]
    mov     x0, x9
    mov     x1, #1
    mov     x2, #5
    mov     x3, #4
    bl      k18_virtio_queue_notify
    cmp     x0, #K18_VMIO_ERR_BACKEND
    b.ne    .Lqnotify_test_fail
    adrp    x11, model_ctx
    add     x11, x11, :lo12:model_ctx
    mov     w10, wzr
    str     w10, [x11, #MODEL_CTRL_FAIL_WRITE_REG]
    str     w10, [x11, #MODEL_CTRL_FAIL_WRITE_VALUE]
    mov     x0, xzr
    b       .Lqnotify_test_done
.Lqnotify_test_fail:
    mov     x0, #1
.Lqnotify_test_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

test_queue_authorization_required:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      queue_test_prepare
    cbnz    x0, .Lauth_gate_fail
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    ldr     w10, [x9, #MODEL_CTRL_READ_COUNT]
    adrp    x11, auth_gate_read_snapshot
    add     x11, x11, :lo12:auth_gate_read_snapshot
    str     w10, [x11]
    ldr     w10, [x9, #MODEL_CTRL_WRITE_COUNT]
    adrp    x11, auth_gate_write_snapshot
    add     x11, x11, :lo12:auth_gate_write_snapshot
    str     w10, [x11]
    adrp    x9, transport_state
    add     x9, x9, :lo12:transport_state
    str     xzr, [x9, #K18_VMIO_STATE_PLATFORM_PROOF]
    str     xzr, [x9, #K18_VMIO_STATE_MMU_PROOF]
    adrp    x0, transport_state
    add     x0, x0, :lo12:transport_state
    adrp    x1, queue_cfg
    add     x1, x1, :lo12:queue_cfg
    mov     x2, #2
    bl      k18_virtio_queue_activate
    cmp     x0, #K18_VMIO_ERR_AUTH
    b.ne    .Lauth_gate_fail
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    ldr     w10, [x9, #MODEL_CTRL_READ_COUNT]
    adrp    x11, auth_gate_read_snapshot
    add     x11, x11, :lo12:auth_gate_read_snapshot
    ldr     w12, [x11]
    cmp     w10, w12
    b.ne    .Lauth_gate_fail
    ldr     w10, [x9, #MODEL_CTRL_WRITE_COUNT]
    adrp    x11, auth_gate_write_snapshot
    add     x11, x11, :lo12:auth_gate_write_snapshot
    ldr     w12, [x11]
    cmp     w10, w12
    b.ne    .Lauth_gate_fail
    mov     x0, xzr
    b       .Lauth_gate_done
.Lauth_gate_fail:
    mov     x0, #1
.Lauth_gate_done:
    ldp     x29, x30, [sp], #16
    ret

test_init_authorization_required:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, #1
.Linit_auth_case_loop:
    cmp     x19, #8
    b.hs    .Linit_auth_success
    RESET_MODEL
    adrp    x9, platform_auth
    add     x9, x9, :lo12:platform_auth
    adrp    x10, mmu_auth
    add     x10, x10, :lo12:mmu_auth
    cmp     x19, #1
    b.ne    1f
    mov     x20, xzr                    // missing proof context
    b       7f
1:  adrp    x20, auth_ctx
    add     x20, x20, :lo12:auth_ctx
    cmp     x19, #2
    b.ne    2f
    mov     w11, #K18_PLATFORM_STATUS_MAP_INVALID
    str     w11, [x9, #K18_PLATFORM_OUT_STATUS]
    b       7f
2:  cmp     x19, #3
    b.ne    3f
    str     wzr, [x9, #K18_PLATFORM_OUT_VIRTIO_COHERENT_MASK]
    b       7f
3:  cmp     x19, #4
    b.ne    4f
    mov     w11, #K18_MMU_STATUS_PLATFORM
    str     w11, [x10, #K18_MMU_OUT_STATUS]
    b       7f
4:  cmp     x19, #5
    b.ne    5f
    mov     w11, #0
    str     w11, [x10, #K18_MMU_OUT_AUTH_RECORD_VERSION]
    b       7f
5:  cmp     x19, #6
    b.ne    6f
    add     x11, x10, #K18_MMU_OUT_VIRTIO_OFFSET
    ldr     x12, [x11]
    add     x12, x12, #0x1000
    str     x12, [x11]
    b       7f
6:  mov     w11, #1
    str     w11, [x20, #K18_VMIO_AUTH_CANDIDATE]
7:
    adrp    x0, transport_state
    add     x0, x0, :lo12:transport_state
    adrp    x1, ops
    add     x1, x1, :lo12:ops
    mov     x2, #K18_VMIO_APERTURE_MIN
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, #32
    mov     x6, x20
    bl      k18_virtio_mmio_init
    cmp     x0, #K18_VMIO_ERR_AUTH
    b.ne    .Linit_auth_fail
    adrp    x9, model_ctx
    add     x9, x9, :lo12:model_ctx
    ldr     w10, [x9, #MODEL_CTRL_READ_COUNT]
    cbnz    w10, .Linit_auth_fail
    ldr     w10, [x9, #MODEL_CTRL_WRITE_COUNT]
    cbnz    w10, .Linit_auth_fail
    adrp    x9, transport_state
    add     x9, x9, :lo12:transport_state
    ldr     w10, [x9, #K18_VMIO_STATE_ERROR]
    cmp     w10, #K18_VMIO_ERR_AUTH
    b.ne    .Linit_auth_fail
    add     x19, x19, #1
    b       .Linit_auth_case_loop
.Linit_auth_success:
    mov     x0, xzr
    b       .Linit_auth_done
.Linit_auth_fail:
    mov     x0, #1
.Linit_auth_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

// Cases: 1 bad index, 2 max too small, 3 bad alignment, 4 cross-queue
// overlap, 5 forged record pointer, 6 PA overflow, 7 ready readback failure,
// 8 ready write failure, 9 early DRIVER_OK state, 10 DRIVER_OK write failure,
// 11 initially ready queue, 12 CPU-owned used ring, 13 noncoherent DMA,
// 14 device-writer descriptor, 15 device-writer available ring,
// 16 CPU-writer used ring, 17 exclusive descriptor, 18 exclusive
// available ring, 19 exclusive used ring.
test_queue_activation_rejects_bad_inputs:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, #1
.Lqreject_loop:
    mov     x0, x19
    bl      run_queue_reject_case
    cbnz    x0, .Lqreject_fail
    add     x19, x19, #1
    cmp     x19, #20
    b.lo    .Lqreject_loop
    mov     x0, xzr
    b       .Lqreject_done
.Lqreject_fail:
    mov     x0, #1
.Lqreject_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

run_queue_reject_case:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    bl      queue_test_prepare
    cbnz    x0, .Lqcase_fail
    adrp    x9, queue_cfg
    add     x9, x9, :lo12:queue_cfg
    adrp    x10, model_ctx
    add     x10, x10, :lo12:model_ctx
    adrp    x11, k18_dma_state
    add     x11, x11, :lo12:k18_dma_state
    add     x12, x11, #K18_DMA_RECORDS_OFFSET
    mov     w20, #K18_VMIO_ERR_QUEUE
    cmp     x19, #1
    b.ne    1f
    mov     w13, #2
    str     w13, [x9, #K18_VMIO_QCFG_INDEX]
    mov     w20, #K18_VMIO_ERR_INDEX
    b       9f
1:  cmp     x19, #2
    b.ne    2f
    mov     w13, #1
    str     w13, [x10, #MODEL_CTRL_QMAX]
    b       9f
2:  cmp     x19, #3
    b.ne    3f
    ldr     x13, [x12, #K18_DMA_REC_BASE]
    add     x13, x13, #1
    str     x13, [x12, #K18_DMA_REC_BASE]
    mov     w20, #K18_VMIO_ERR_OWNER
    b       9f
3:  cmp     x19, #4
    b.ne    4f
    add     x13, x12, #(3 * K18_DMA_RECORD_BYTES)
    ldr     x14, [x12, #K18_DMA_REC_BASE]
    str     x14, [x13, #K18_DMA_REC_BASE]
    b       9f
4:  cmp     x19, #5
    b.ne    5f
    add     x13, x12, #1
    str     x13, [x9, #K18_VMIO_QCFG_DESC_REC]
    mov     w20, #K18_VMIO_ERR_OWNER
    b       9f
5:  cmp     x19, #6
    b.ne    6f
    ldr     x13, =0xfffffffffffff000
    str     x13, [x12, #K18_DMA_REC_BASE]
    mov     w20, #K18_VMIO_ERR_OWNER
    b       9f
6:  cmp     x19, #7
    b.ne    7f
    mov     w13, #1
    str     w13, [x10, #MODEL_CTRL_FAIL_READY_READ]
    b       9f
7:  cmp     x19, #8
    b.ne    8f
    mov     w13, #K18_VMIO_REG_QUEUE_READY
    str     w13, [x10, #MODEL_CTRL_FAIL_WRITE_REG]
    mov     w13, #1
    str     w13, [x10, #MODEL_CTRL_FAIL_WRITE_VALUE]
    mov     w20, #K18_VMIO_ERR_BACKEND
    b       9f
8:  cmp     x19, #9
    b.ne    10f
    mov     w13, #(K18_VMIO_STATUS_ACK | K18_VMIO_STATUS_DRIVER | K18_VMIO_STATUS_FEATURES_OK | K18_VMIO_STATUS_DRIVER_OK)
    adrp    x14, transport_state
    add     x14, x14, :lo12:transport_state
    str     w13, [x14, #K18_VMIO_STATE_STATUS]
    mov     w20, #K18_VMIO_ERR_STATE
    b       9f
10: cmp     x19, #10
    b.ne    11f
    mov     w13, #K18_VMIO_REG_STATUS
    str     w13, [x10, #MODEL_CTRL_FAIL_WRITE_REG]
    mov     w13, #(K18_VMIO_STATUS_ACK | K18_VMIO_STATUS_DRIVER | K18_VMIO_STATUS_FEATURES_OK | K18_VMIO_STATUS_DRIVER_OK)
    str     w13, [x10, #MODEL_CTRL_FAIL_WRITE_VALUE]
    mov     w20, #K18_VMIO_ERR_BACKEND
    b       9f
11: cmp     x19, #11
    b.ne    12f
    mov     w13, #1
    str     w13, [x10, #MODEL_CTRL_READY0] // queue already enabled before setup
    b       9f
12: cmp     x19, #12
    b.ne    13f
    mov     w13, #K18_DMA_OWNER_CPU
    add     x14, x12, #(2 * K18_DMA_RECORD_BYTES)
    str     w13, [x14, #K18_DMA_REC_OWNER]
    mov     w20, #K18_VMIO_ERR_OWNER
    b       9f
13: cmp     x19, #13
    b.eq    .Lqcase_noncoherent
    // Cases 14..19 mutate desc/avail/used in that order, first with
    // the inverse sharing direction and then with exclusive ownership.
    sub     w14, w19, #14
    cmp     w14, #3
    b.hs    .Lqcase_exclusive
    mov     w13, #K18_DMA_OWNER_DEVICE_WRITE_SHARED_READ
    mov     w15, #K18_DMA_OWNER_DEVICE_READ_SHARED_WRITE
    b       .Lqcase_role
.Lqcase_exclusive:
    sub     w14, w14, #3
    mov     w13, #K18_DMA_OWNER_DEVICE_READ
    mov     w15, #K18_DMA_OWNER_DEVICE_WRITE
.Lqcase_role:
    cmp     w14, #2
    csel    w13, w15, w13, eq
    add     x14, x12, x14, lsl #6
    str     w13, [x14, #K18_DMA_REC_OWNER]
    mov     w20, #K18_VMIO_ERR_OWNER
    b       9f
.Lqcase_noncoherent:
    mov     w13, #K18_DMA_NONCOHERENT
    str     w13, [x11, #K18_DMA_STATE_COHERENCY]
    mov     w20, #K18_VMIO_ERR_AUTH
9:
    adrp    x0, transport_state
    add     x0, x0, :lo12:transport_state
    adrp    x1, queue_cfg
    add     x1, x1, :lo12:queue_cfg
    mov     x2, #2
    bl      k18_virtio_queue_activate
    cmp     x0, x20
    b.ne    .Lqcase_fail
    adrp    x13, transport_state
    add     x13, x13, :lo12:transport_state
    ldr     w14, [x13, #K18_VMIO_STATE_STATUS]
    cbnz    w14, .Lqcase_fail
    ldr     w14, [x13, #K18_VMIO_STATE_ERROR]
    cmp     w14, w20
    b.ne    .Lqcase_fail
    adrp    x13, model_ctx
    add     x13, x13, :lo12:model_ctx
    ldr     w14, [x13, #MODEL_CTRL_RESET_COUNT]
    cmp     w20, #K18_VMIO_ERR_AUTH
    b.eq    13f
    cmp     w14, #2
    b.ne    .Lqcase_fail
    b       14f
13: cmp     w14, #1
    b.ne    .Lqcase_fail
14:
    mov     x0, xzr
    b       .Lqcase_done
.Lqcase_fail:
    mov     x0, #1
.Lqcase_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

queue_test_prepare:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    RESET_MODEL
    adrp    x9, k18_dma_state
    add     x9, x9, :lo12:k18_dma_state
    ldr     x10, =K18_DMA_MAGIC
    str     x10, [x9, #K18_DMA_STATE_MAGIC]
    mov     w10, #K18_DMA_VERSION
    str     w10, [x9, #K18_DMA_STATE_VERSION]
    str     wzr, [x9, #K18_DMA_STATE_STATUS]
    mov     w10, #K18_DMA_COHERENT
    str     w10, [x9, #K18_DMA_STATE_COHERENCY]
    mov     w10, #64
    str     w10, [x9, #K18_DMA_STATE_LINE_BYTES]
    mov     w10, #6
    str     w10, [x9, #K18_DMA_STATE_COUNT]
    add     x11, x9, #K18_DMA_RECORDS_OFFSET
    mov     x12, #0
.Lqprep_record_loop:
    add     x13, x11, x12, lsl #6
    ldr     x14, =K18_DMA_MAGIC
    str     x14, [x13, #K18_DMA_REC_MAGIC]
    mov     w14, #K18_DMA_VERSION
    str     w14, [x13, #K18_DMA_REC_VERSION]
    str     wzr, [x13, #K18_DMA_REC_STATUS]
    lsl     x14, x12, #12
    add     x14, x14, #0x100000
    str     x14, [x13, #K18_DMA_REC_BASE]
    mov     x14, #0x1000
    str     x14, [x13, #K18_DMA_REC_BYTES]
    mov     w14, #1
    str     w14, [x13, #K18_DMA_REC_PAGES]
    str     w14, [x13, #K18_DMA_REC_ALIGN_PAGES]
    mov     w14, #K18_DMA_OWNER_DEVICE_READ_SHARED_WRITE
    mov     w15, #3
    udiv    w16, w12, w15
    msub    w16, w16, w15, w12
    cmp     w16, #2
    mov     w15, #K18_DMA_OWNER_DEVICE_WRITE_SHARED_READ
    csel    w14, w15, w14, eq
    str     w14, [x13, #K18_DMA_REC_OWNER]
    mov     w14, #64
    str     w14, [x13, #K18_DMA_REC_LINE_BYTES]
    mov     w14, #K18_DMA_REC_ACTIVE
    str     w14, [x13, #K18_DMA_REC_FLAGS]
    ldr     x14, =0x0000008000000000
    str     x14, [x13, #K18_DMA_REC_MAX_PA]
    add     x12, x12, #1
    cmp     x12, #6
    b.lo    .Lqprep_record_loop
    adrp    x9, k18_dma_state
    add     x9, x9, :lo12:k18_dma_state
    add     x11, x9, #K18_DMA_RECORDS_OFFSET
    adrp    x10, queue_cfg
    add     x10, x10, :lo12:queue_cfg
    mov     w12, #0
    str     w12, [x10, #K18_VMIO_QCFG_INDEX]
    mov     w12, #8
    str     w12, [x10, #K18_VMIO_QCFG_SIZE]
    str     x11, [x10, #K18_VMIO_QCFG_DESC_REC]
    add     x12, x11, #K18_DMA_RECORD_BYTES
    str     x12, [x10, #K18_VMIO_QCFG_AVAIL_REC]
    add     x12, x12, #K18_DMA_RECORD_BYTES
    str     x12, [x10, #K18_VMIO_QCFG_USED_REC]
    add     x10, x10, #K18_VMIO_QCFG_BYTES
    mov     w12, #1
    str     w12, [x10, #K18_VMIO_QCFG_INDEX]
    mov     w12, #8
    str     w12, [x10, #K18_VMIO_QCFG_SIZE]
    add     x12, x11, #(3 * K18_DMA_RECORD_BYTES)
    str     x12, [x10, #K18_VMIO_QCFG_DESC_REC]
    add     x12, x12, #K18_DMA_RECORD_BYTES
    str     x12, [x10, #K18_VMIO_QCFG_AVAIL_REC]
    add     x12, x12, #K18_DMA_RECORD_BYTES
    str     x12, [x10, #K18_VMIO_QCFG_USED_REC]
    adrp    x0, transport_state
    add     x0, x0, :lo12:transport_state
    adrp    x1, ops
    add     x1, x1, :lo12:ops
    mov     x2, #K18_VMIO_APERTURE_MIN
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, #32
    LOAD_AUTH_CONTEXT
    bl      k18_virtio_mmio_init
    ldp     x29, x30, [sp], #16
    ret

fake_read32:
    mov     x9, x0
    ldr     w10, [x9, #MODEL_CTRL_READ_COUNT]
    add     w10, w10, #1
    str     w10, [x9, #MODEL_CTRL_READ_COUNT]
    cmp     w1, #K18_VMIO_REG_QUEUE_READY
    b.ne    15f
    ldr     w10, [x9, #K18_VMIO_REG_QUEUE_SEL]
    cmp     w10, #1
    b.eq    16f
    ldr     w0, [x9, #MODEL_CTRL_READY0]
    b       17f
16: ldr     w0, [x9, #MODEL_CTRL_READY1]
17: ldr     w10, [x9, #MODEL_CTRL_FAIL_READY_READ]
    cbz     w10, 4f
    mov     w0, wzr
    b       4f
15:
    cmp     w1, #K18_VMIO_REG_QUEUE_NUM_MAX
    b.ne    18f
    ldr     w0, [x9, #MODEL_CTRL_QMAX]
    b       4f
18:
    cmp     w1, #K18_VMIO_REG_DEVICE_FEATURES
    b.ne    1f
    ldr     w10, [x9, #K18_VMIO_REG_STATUS]
    and     w10, w10, #3
    cmp     w10, #3
    b.ne    12f
    ldr     w10, [x9, #64]             // selected device bank
    cbnz    w10, 2f
    ldr     w0, [x9, #80]
    b       4f
2:  ldr     w0, [x9, #84]
    b       4f
1:  cmp     w1, #K18_VMIO_REG_STATUS
    b.ne    3f
    ldr     w10, [x9, #MODEL_CTRL_RESET_STUCK]
    cbnz    w10, 5f
3:  ldr     w0, [x9, x1]
    cmp     w1, #K18_VMIO_REG_STATUS
    b.ne    14f
    ldr     w11, [x9, #K18_VMIO_REG_STATUS]
    cmp     w11, #(K18_VMIO_STATUS_ACK | K18_VMIO_STATUS_DRIVER)
    b.ne    13f
    ldr     w12, [x9, #MODEL_CTRL_INITIAL_STATUS]
    orr     w0, w11, w12
    b       14f
13: cmp     w11, #K18_VMIO_STATUS_NEGOTIATING
    b.ne    14f
    ldr     w12, [x9, #MODEL_CTRL_FEATURES_STATUS]
    orr     w0, w11, w12
14: b       4f
5:  mov     w0, #1
    b       4f
12: mov     x0, xzr
    mov     x1, #1
    ret
4:  mov     x1, xzr
    ret

fake_write32:
    mov     x9, x0
    ldr     w10, [x9, #MODEL_CTRL_WRITE_COUNT]
    add     w10, w10, #1
    str     w10, [x9, #MODEL_CTRL_WRITE_COUNT]
    ldr     w10, [x9, #MODEL_CTRL_FAIL_WRITE_REG]
    cmp     w10, w1
    b.ne    19f
    ldr     w10, [x9, #MODEL_CTRL_FAIL_WRITE_VALUE]
    cmp     w10, w2
    b.ne    19f
    mov     x0, #1
    ret
19:
    cmp     w1, #K18_VMIO_REG_DEVICE_FEATURES_SEL
    b.ne    1f
    str     w2, [x9, #64]
    b       9f
1:  cmp     w1, #K18_VMIO_REG_DRIVER_FEATURES_SEL
    b.ne    2f
    str     w2, [x9, #68]
    b       9f
2:  cmp     w1, #K18_VMIO_REG_DRIVER_FEATURES
    b.ne    3f
    ldr     w10, [x9, #68]
    cbnz    w10, 4f
    str     w2, [x9, #88]
    b       9f
4:  str     w2, [x9, #92]
    b       9f
3:  cmp     w1, #K18_VMIO_REG_STATUS
    b.ne    5f
    cmp     w2, #K18_VMIO_STATUS_NEGOTIATING
    b.ne    10f
    ldr     w10, [x9, #MODEL_CTRL_FEATURES_REFUSE]
    cbnz    w10, 11f
10:
    cbnz    w2, 6f
    ldr     w10, [x9, #MODEL_CTRL_RESET_COUNT]
    add     w10, w10, #1
    str     w10, [x9, #MODEL_CTRL_RESET_COUNT]
    ldr     w10, [x9, #MODEL_CTRL_RESET_STUCK]
    cbnz    w10, 9f
    ldr     w10, [x9, #MODEL_CTRL_RESET_STUCK_LATE]
    cbnz    w10, 9f
    str     wzr, [x9, #MODEL_CTRL_READY0]
    str     wzr, [x9, #MODEL_CTRL_READY1]
    str     wzr, [x9, #MODEL_CTRL_Q0_REG_MASK]
    str     wzr, [x9, #MODEL_CTRL_Q1_REG_MASK]
    str     wzr, [x9, #K18_VMIO_REG_STATUS]
    b       9f
6:  cmp     w2, #(K18_VMIO_STATUS_ACK | K18_VMIO_STATUS_DRIVER | K18_VMIO_STATUS_FEATURES_OK | K18_VMIO_STATUS_DRIVER_OK)
    b.ne    21f
    ldr     w10, [x9, #MODEL_CTRL_READY0]
    cmp     w10, #1
    b.ne    22f
    ldr     w10, [x9, #MODEL_CTRL_READY1]
    cmp     w10, #1
    b.ne    22f
21: str     w2, [x9, #K18_VMIO_REG_STATUS]
    b       9f
22: mov     x0, #1
    ret
11: mov     w10, #(K18_VMIO_STATUS_ACK | K18_VMIO_STATUS_DRIVER)
    str     w10, [x9, #K18_VMIO_REG_STATUS]
    b       9f
5:  cmp     w1, #0x044
    b.ne    8f
    cbz     w2, 8f
    ldr     w11, [x9, #K18_VMIO_REG_QUEUE_SEL]
    cmp     w11, #1
    b.hi    22f
    lsl     w12, w11, #2
    add     w12, w12, #MODEL_CTRL_Q0_REG_MASK
    ldr     w13, [x9, w12, uxtw]
    cmp     w13, #0x7f
    b.ne    22f                         // QueueReady requires size + six address writes
    cmp     w11, #1
    b.eq    20f
    str     w2, [x9, #MODEL_CTRL_READY0]
    b       30f
20: str     w2, [x9, #MODEL_CTRL_READY1]
    b       30f
22: mov     x0, #1
    ret
8:
    // Track mandatory queue setup writes for the currently selected queue.
    // QueueNum and DESC/AVAIL/USED low/high map to bits 0..6.
    ldr     w11, [x9, #K18_VMIO_REG_QUEUE_SEL]
    cmp     w11, #1
    b.hi    30f
    mov     w12, wzr
    cmp     w1, #K18_VMIO_REG_QUEUE_NUM
    b.eq    23f
    cmp     w1, #K18_VMIO_REG_QUEUE_DESC_LOW
    b.eq    24f
    cmp     w1, #K18_VMIO_REG_QUEUE_DESC_HIGH
    b.eq    25f
    cmp     w1, #K18_VMIO_REG_QUEUE_AVAIL_LOW
    b.eq    26f
    cmp     w1, #K18_VMIO_REG_QUEUE_AVAIL_HIGH
    b.eq    27f
    cmp     w1, #K18_VMIO_REG_QUEUE_USED_LOW
    b.eq    28f
    cmp     w1, #K18_VMIO_REG_QUEUE_USED_HIGH
    b.ne    30f
    mov     w12, #64
    b       29f
23: mov     w12, #1
    b       29f
24: mov     w12, #2
    b       29f
25: mov     w12, #4
    b       29f
26: mov     w12, #8
    b       29f
27: mov     w12, #16
    b       29f
28: mov     w12, #32
29: lsl     w13, w11, #2
    add     w13, w13, #MODEL_CTRL_Q0_REG_MASK
    ldr     w14, [x9, w13, uxtw]
    orr     w14, w14, w12
    str     w14, [x9, w13, uxtw]
30:
    str     w2, [x9, x1]
9:  mov     x0, xzr
    ret

fake_counter:
    ldr     x9, [x0, #96]
    add     x9, x9, #1
    str     x9, [x0, #96]
    mov     x0, x9
    mov     x1, xzr
    ret

.section .rodata,"a"
msg_pass: .asciz "VNET_MODEL_PASS\n"
msg_fail_transport: .asciz "VNET_FAIL_TRANSPORT\n"
msg_fail_layout: .asciz "VNET_FAIL_LAYOUT\n"
msg_fail_completion: .asciz "VNET_FAIL_COMPLETION\n"
msg_fail_probe_rx: .asciz "VNET_FAIL_PROBE_RX_COMPLETION\n"
msg_fail_queue_submit: .asciz "VNET_FAIL_QUEUE_SUBMIT\n"
msg_fail_probe_rx_header: .asciz "VNET_FAIL_PROBE_RX_HEADER\n"
msg_fail_identity: .asciz "VNET_FAIL_IDENTITY\n"
msg_fail_features: .asciz "VNET_FAIL_FEATURES\n"
msg_fail_status: .asciz "VNET_FAIL_STATUS\n"
msg_fail_early_driver_ok: .asciz "VNET_FAIL_EARLY_DRIVER_OK\n"
msg_fail_unexpected_status: .asciz "VNET_FAIL_UNEXPECTED_STATUS\n"
msg_fail_timeout: .asciz "VNET_FAIL_TIMEOUT\n"
msg_fail_argument: .asciz "VNET_FAIL_ARGUMENT\n"
msg_fail_queue_activate: .asciz "VNET_FAIL_QUEUE_ACTIVATE\n"
msg_fail_queue_reject: .asciz "VNET_FAIL_QUEUE_REJECT\n"
msg_fail_notify: .asciz "VNET_FAIL_NOTIFY\n"
msg_fail_auth_gate: .asciz "VNET_FAIL_AUTH_GATE\n"
msg_fail_reset_api: .asciz "VNET_FAIL_RESET_API\n"
msg_fail_hw_model_reset: .asciz "VNET_FAIL_HW_MODEL_RESET\n"
msg_debug_qprepare: .asciz "QPREP_FAIL\n"
msg_debug_qarg: .asciz "QSETUP_ARGUMENT\n"
msg_debug_qindex: .asciz "QSETUP_INDEX\n"
msg_debug_qstate: .asciz "QSETUP_STATE\n"
msg_debug_qqueue: .asciz "QSETUP_QUEUE\n"
msg_debug_qowner: .asciz "QSETUP_OWNER\n"
msg_debug_qbackend: .asciz "QSETUP_BACKEND\n"
msg_debug_qstatuscheck: .asciz "QCHECK_STATUS\n"
msg_debug_qready0: .asciz "QCHECK_READY0\n"
msg_debug_qready1: .asciz "QCHECK_READY1\n"
msg_debug_qnum: .asciz "QCHECK_NUM\n"
msg_debug_qdesc: .asciz "QCHECK_DESC\n"
msg_debug_qavail: .asciz "QCHECK_AVAIL\n"
msg_debug_qused: .asciz "QCHECK_USED\n"
    .balign 8
exit_success: .xword 0x20026, 0
exit_failure: .xword 0x20023, 1

.section .data,"aw"
.balign 8
ops:
    .xword model_ctx
    .xword fake_read32
    .xword fake_write32
    .xword fake_counter

.section .bss,"aw",%nobits
.balign 16
transport_state: .zero K18_VMIO_STATE_BYTES
.global k18_platform_output
k18_platform_output:
platform_auth: .zero K18_PLATFORM_OUT_BYTES
.global k18_mmu_output
k18_mmu_output:
mmu_auth: .zero K18_MMU_OUT_BYTES
auth_ctx: .zero K18_VMIO_AUTH_BYTES
queue_cfg: .zero (2 * K18_VMIO_QCFG_BYTES)
layout_out: .zero K18_VMIO_LAYOUT_BYTES
queue_state: .zero K18_VMIO_Q_STATE_BYTES
owners: .zero K18_VMIO_MAX_QUEUE_SIZE
capacities: .zero (K18_VMIO_MAX_QUEUE_SIZE * 4)
probe_rx_queue: .zero K18_VMIO_Q_STATE_BYTES
probe_rx_record: .zero K18_DMA_RECORD_BYTES
probe_rx_owners: .zero 8
probe_rx_capacities: .zero (8 * 4)
.balign 8
submit_queue: .zero K18_VMIO_Q_STATE_BYTES
submit_owners: .zero 4
submit_capacities: .zero (4 * 4)
.balign 8
guarded_deadline: .zero 8
.balign 8
submit_clock_script: .zero 24
.balign 8
model_ctx: .zero 640
.balign 4
auth_gate_read_snapshot: .zero 4
auth_gate_write_snapshot: .zero 4
.global k18_vmio_hw_model_read_count
k18_vmio_hw_model_read_count: .zero 4
.global k18_vmio_hw_model_generation_reads
k18_vmio_hw_model_generation_reads: .zero 4
.global k18_vmio_hw_model_generation_after
k18_vmio_hw_model_generation_after: .zero 4
.balign 64
.global k18_dma_state
k18_dma_state: .zero K18_DMA_STATE_BYTES
test_stack: .zero 4096
test_stack_top:
.balign K18_DMA_PAGE_BYTES
submit_avail: .zero K18_DMA_PAGE_BYTES
