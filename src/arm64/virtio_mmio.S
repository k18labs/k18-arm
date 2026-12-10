// SPDX-License-Identifier: Apache-2.0
#include "virtio_mmio_abi.inc"
#include "dma_abi.inc"
#include "phase2_platform_abi.inc"
#include "phase2_mmu_abi.inc"

// Staged transport only. Register access is injected through K18_VMIO_OPS;
// no direct MMIO backend is linked into the current product.
.section .text.virtio_mmio,"ax"
.balign 4

// x0=state, x1=ops, x2=aperture bytes, x3/x4=required feature banks,
// x5=timeout ticks, x6=platform/MMU authorization context. VERSION_1 is required.
// Return x0=K18_VMIO_*; successful status is FEATURES_OK, never DRIVER_OK.
.global k18_virtio_mmio_init
.type k18_virtio_mmio_init,%function
k18_virtio_mmio_init:
    cbz     x0, .Lvmio_arg_no_state
    tst     x0, #7
    b.ne    .Lvmio_arg_no_state
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                    // output
    mov     x20, x1                    // operations
    mov     x21, x2                    // aperture
    mov     x22, x3                    // required low
    mov     x23, x4                    // required high
    orr     x23, x23, #K18_VMIO_FEATURE_VERSION_1
    mov     x24, x5                    // timeout delta
    mov     x25, x6                    // authorization context
    // Preserve the one-shot proof that k18_virtio_mmio_reset observed STATUS=0.
    // Fresh BSS and ordinary reinitialization both take the normal reset path.
    str     wzr, [sp, #96]
    ldr     w9, [x19, #K18_VMIO_STATE_RESET_PROOF]
    ldr     w10, =K18_VMIO_RESET_CONFIRMED
    cmp     w9, w10
    b.ne    .Lvmio_no_reset_proof
    ldr     w9, [x19, #K18_VMIO_STATE_STATUS]
    cbnz    w9, .Lvmio_no_reset_proof
    ldr     w9, [x19, #K18_VMIO_STATE_ERROR]
    cbnz    w9, .Lvmio_no_reset_proof
    mov     w9, #1
    str     w9, [sp, #96]
.Lvmio_no_reset_proof:
    mov     x0, x19
    mov     x1, #K18_VMIO_STATE_BYTES
    bl      .Lzero_bytes

    // From this point every argument error leaves a cleared output record.
    cbz     x20, .Lvmio_argument_fail
    tst     x20, #7
    b.ne    .Lvmio_argument_fail
    cmp     x21, #K18_VMIO_APERTURE_MIN
    b.lo    .Lvmio_argument_fail
    cbz     x24, .Lvmio_argument_fail
    tbnz    x24, #63, .Lvmio_argument_fail
    ldr     x9, [x20, #K18_VMIO_OPS_READ32]
    cbz     x9, .Lvmio_argument_fail
    ldr     x9, [x20, #K18_VMIO_OPS_WRITE32]
    cbz     x9, .Lvmio_argument_fail
    ldr     x9, [x20, #K18_VMIO_OPS_COUNTER]
    cbz     x9, .Lvmio_argument_fail
    cbz     x25, .Lvmio_authorization_fail
    tst     x25, #7
    b.ne    .Lvmio_authorization_fail
    ldr     x26, [x25, #K18_VMIO_AUTH_PLATFORM]
    ldr     x27, [x25, #K18_VMIO_AUTH_MMU]
    ldr     w28, [x25, #K18_VMIO_AUTH_CANDIDATE]
    mov     x0, x26
    mov     x1, x27
    mov     x2, x28
    bl      .Lvalidate_platform_mmu
    cbnz    x0, .Lvmio_authorization_fail
    str     x26, [x19, #K18_VMIO_STATE_PLATFORM_PROOF]
    str     x27, [x19, #K18_VMIO_STATE_MMU_PROOF]
    str     w28, [x19, #K18_VMIO_STATE_CANDIDATE]
    str     x20, [x19, #K18_VMIO_STATE_OPS]
    str     x21, [x19, #K18_VMIO_STATE_APERTURE]

    // A caller may carry the exact successful reset proof from the explicit
    // reset API. Re-read STATUS through the newly validated backend before
    // skipping a second reset; otherwise do the ordinary bounded reset.
    ldr     w9, [sp, #96]
    cbz     w9, .Lvmio_init_reset
    mov     x0, x20
    mov     w1, #K18_VMIO_REG_STATUS
    bl      .Lread32
    cbnz    x1, .Lvmio_reset_proof_backend
    cbnz    w0, .Lvmio_reset_proof_invalid
    b       .Lreset_done
.Lvmio_init_reset:
    // Device reset: a bounded timer deadline and an independent poll cap.
    mov     x0, x20
    ldr     x9, [x20, #K18_VMIO_OPS_CTX]
    mov     x0, x9
    bl      .Lcounter_read
    cbnz    x1, .Lvmio_backend
    mov     x25, x0                    // start tick
    mov     x0, x20
    mov     w1, #K18_VMIO_REG_STATUS
    mov     w2, wzr
    bl      .Lwrite32
    cbnz    x0, .Lvmio_backend
    mov     w26, #K18_VMIO_MAX_POLL_READS
.Lreset_poll:
    mov     x0, x20
    mov     w1, #K18_VMIO_REG_STATUS
    bl      .Lread32
    cbnz    x1, .Lvmio_backend
    cbz     w0, .Lreset_done
    ldr     x0, [x20, #K18_VMIO_OPS_CTX]
    bl      .Lcounter_read
    cbnz    x1, .Lvmio_backend
    sub     x9, x0, x25               // modulo elapsed, reject half-range ambiguity
    tbnz    x9, #63, .Lvmio_timeout
    cmp     x9, x24
    b.hs    .Lvmio_timeout
    subs    w26, w26, #1
    b.ne    .Lreset_poll
    b       .Lvmio_timeout
.Lreset_done:

    // Fixed identity fields. The backend owns the address decode.
    mov     x0, x20
    mov     w1, #K18_VMIO_REG_MAGIC
    bl      .Lread32
    cbnz    x1, .Lvmio_backend
    ldr     w9, =K18_VMIO_MAGIC
    cmp     w0, w9
    b.ne    .Lvmio_identity
    mov     x0, x20
    mov     w1, #K18_VMIO_REG_VERSION
    bl      .Lread32
    cbnz    x1, .Lvmio_backend
    cmp     w0, #K18_VMIO_VERSION_2
    b.ne    .Lvmio_identity
    mov     x0, x20
    mov     w1, #K18_VMIO_REG_DEVICE_ID
    bl      .Lread32
    cbnz    x1, .Lvmio_backend
    cmp     w0, #K18_VMIO_DEVICE_NET
    b.ne    .Lvmio_identity
    mov     x0, x20
    mov     w1, #K18_VMIO_REG_VENDOR_ID
    bl      .Lread32
    cbnz    x1, .Lvmio_backend
    cmp     w0, #-1
    b.eq    .Lvmio_identity
    str     w0, [x19, #K18_VMIO_STATE_VENDOR]

    // Virtio requires ACK then DRIVER before the driver reads device features.
    mov     x0, x20
    mov     w1, #K18_VMIO_REG_STATUS
    mov     w2, #K18_VMIO_STATUS_ACK
    bl      .Lwrite32
    cbnz    x0, .Lvmio_backend
    mov     x0, x20
    mov     w1, #K18_VMIO_REG_STATUS
    mov     w2, #(K18_VMIO_STATUS_ACK | K18_VMIO_STATUS_DRIVER)
    bl      .Lwrite32
    cbnz    x0, .Lvmio_backend
    mov     x0, x20
    mov     w1, #K18_VMIO_REG_STATUS
    bl      .Lread32
    cbnz    x1, .Lvmio_backend
    // Before feature negotiation, only the two driver-written bits may be set.
    // Reject device-written/unexpected bits, especially an early DRIVER_OK.
    cmp     w0, #(K18_VMIO_STATUS_ACK | K18_VMIO_STATUS_DRIVER)
    b.ne    .Lvmio_status

    // Read both 32-bit feature banks and require every configured feature.
    mov     x0, x20
    mov     w1, #K18_VMIO_REG_DEVICE_FEATURES_SEL
    mov     w2, wzr
    bl      .Lwrite32
    cbnz    x0, .Lvmio_backend
    mov     x0, x20
    mov     w1, #K18_VMIO_REG_DEVICE_FEATURES
    bl      .Lread32
    cbnz    x1, .Lvmio_backend
    mov     w27, w0
    mov     x0, x20
    mov     w1, #K18_VMIO_REG_DEVICE_FEATURES_SEL
    mov     w2, #1
    bl      .Lwrite32
    cbnz    x0, .Lvmio_backend
    mov     x0, x20
    mov     w1, #K18_VMIO_REG_DEVICE_FEATURES
    bl      .Lread32
    cbnz    x1, .Lvmio_backend
    mov     w28, w0
    and     w9, w27, w22
    cmp     w9, w22
    b.ne    .Lvmio_features
    and     w9, w28, w23
    cmp     w9, w23
    b.ne    .Lvmio_features
    str     w22, [x19, #K18_VMIO_STATE_FEATURES_LO]
    str     w23, [x19, #K18_VMIO_STATE_FEATURES_HI]

    // Offer exactly the required subset; VERSION_1 is mandatory.
    mov     x0, x20
    mov     w1, #K18_VMIO_REG_DRIVER_FEATURES_SEL
    mov     w2, wzr
    bl      .Lwrite32
    cbnz    x0, .Lvmio_backend
    mov     x0, x20
    mov     w1, #K18_VMIO_REG_DRIVER_FEATURES
    mov     w2, w22
    bl      .Lwrite32
    cbnz    x0, .Lvmio_backend
    mov     x0, x20
    mov     w1, #K18_VMIO_REG_DRIVER_FEATURES_SEL
    mov     w2, #1
    bl      .Lwrite32
    cbnz    x0, .Lvmio_backend
    mov     x0, x20
    mov     w1, #K18_VMIO_REG_DRIVER_FEATURES
    mov     w2, w23
    bl      .Lwrite32
    cbnz    x0, .Lvmio_backend

    // FEATURES_OK is the last permitted activation state in this subsystem.
    mov     x0, x20
    mov     w1, #K18_VMIO_REG_STATUS
    mov     w2, #K18_VMIO_STATUS_NEGOTIATING
    bl      .Lwrite32
    cbnz    x0, .Lvmio_backend
    mov     x0, x20
    mov     w1, #K18_VMIO_REG_STATUS
    bl      .Lread32
    cbnz    x1, .Lvmio_backend
    // Success is exactly ACK|DRIVER|FEATURES_OK. This rejects FAILED,
    // NEEDS_RESET, early DRIVER_OK, and every unrelated status bit.
    cmp     w0, #(K18_VMIO_STATUS_ACK | K18_VMIO_STATUS_DRIVER | K18_VMIO_STATUS_FEATURES_OK)
    b.eq    .Lvmio_features_accepted
    cmp     w0, #(K18_VMIO_STATUS_ACK | K18_VMIO_STATUS_DRIVER)
    b.eq    .Lvmio_features
    b       .Lvmio_status
.Lvmio_features_accepted:
    str     w0, [x19, #K18_VMIO_STATE_STATUS]
    str     wzr, [x19, #K18_VMIO_STATE_RESET_PROOF]
    mov     x0, #K18_VMIO_OK
    b       .Lvmio_done

.Lvmio_backend:   mov x0, #K18_VMIO_ERR_BACKEND; b .Lvmio_fail
.Lvmio_timeout:   mov x0, #K18_VMIO_ERR_TIMEOUT; b .Lvmio_fail
.Lvmio_identity:  mov x0, #K18_VMIO_ERR_IDENTITY; b .Lvmio_fail
.Lvmio_features:  mov x0, #K18_VMIO_ERR_FEATURES; b .Lvmio_fail
.Lvmio_status:    mov x0, #K18_VMIO_ERR_STATUS
.Lvmio_fail:
    mov     w28, w0
    mov     x0, x20
    mov     w1, #K18_VMIO_REG_STATUS
    mov     w2, wzr                 // best-effort disable/reset on every failure
    bl      .Lwrite32
    mov     x0, x19
    mov     x1, #K18_VMIO_STATE_BYTES
    bl      .Lzero_bytes
    str     w28, [x19, #K18_VMIO_STATE_ERROR]
    mov     x0, x28
    b       .Lvmio_done
.Lvmio_argument_fail:
    // No device callback is safe until the backend/aperture input is valid.
    mov     x0, #K18_VMIO_ERR_ARGUMENT
    str     w0, [x19, #K18_VMIO_STATE_ERROR]
    b       .Lvmio_done
.Lvmio_authorization_fail:
    // No backend register read, write, or reset is allowed without proof.
    mov     w27, #K18_VMIO_ERR_AUTH
    mov     x0, x19
    mov     x1, #K18_VMIO_STATE_BYTES
    bl      .Lzero_bytes
    str     w27, [x19, #K18_VMIO_STATE_ERROR]
    mov     x0, x27
    b       .Lvmio_done
.Lvmio_reset_proof_invalid:
    // The explicit reset result no longer matches hardware STATUS. Fail the
    // init attempt without issuing an additional reset write.
    mov     w28, #K18_VMIO_ERR_STATUS
    b       .Lvmio_reset_proof_no_write
.Lvmio_reset_proof_backend:
    mov     w28, #K18_VMIO_ERR_BACKEND
.Lvmio_reset_proof_no_write:
    mov     x0, x19
    mov     x1, #K18_VMIO_STATE_BYTES
    bl      .Lzero_bytes
    str     w28, [x19, #K18_VMIO_STATE_ERROR]
    mov     x0, x28
.Lvmio_done:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Lvmio_arg_no_state:
    mov     x0, #K18_VMIO_ERR_ARGUMENT
    ret

// Reset the entire device after init or activation. This deliberately does not
// reclaim queue/DMA ownership: callers must not reuse outstanding buffers just
// because reset was requested. A confirmed reset makes the transport inert;
// callers may then renegotiate and activate queues with safe DMA records.
// x0=transport state, x1=timeout ticks -> x0=K18_VMIO_*.
.global k18_virtio_mmio_reset
.type k18_virtio_mmio_reset,%function
k18_virtio_mmio_reset:
    cbz     x0, .Lreset_api_bad_arg
    tst     x0, #7
    b.ne    .Lreset_api_bad_arg
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x24, x1                    // timeout ticks
    cbz     x24, .Lreset_api_arg_error
    tbnz    x24, #63, .Lreset_api_arg_error
    ldr     w9, [x19, #K18_VMIO_STATE_ERROR]
    cbnz    w9, .Lreset_api_state_error
    ldr     w9, [x19, #K18_VMIO_STATE_STATUS]
    cmp     w9, #(K18_VMIO_STATUS_ACK | K18_VMIO_STATUS_DRIVER | K18_VMIO_STATUS_FEATURES_OK)
    b.eq    .Lreset_api_state_ready
    cmp     w9, #(K18_VMIO_STATUS_ACK | K18_VMIO_STATUS_DRIVER | K18_VMIO_STATUS_FEATURES_OK | K18_VMIO_STATUS_DRIVER_OK)
    b.ne    .Lreset_api_state_error
.Lreset_api_state_ready:
    str     wzr, [x19, #K18_VMIO_STATE_RESET_PROOF]
    ldr     x9, [x19, #K18_VMIO_STATE_APERTURE]
    cmp     x9, #(K18_VMIO_REG_STATUS+4)
    b.lo    .Lreset_api_arg_error
    ldr     x21, [x19, #K18_VMIO_STATE_OPS]
    cbz     x21, .Lreset_api_arg_error
    tst     x21, #7
    b.ne    .Lreset_api_arg_error
    ldr     x9, [x21, #K18_VMIO_OPS_READ32]
    cbz     x9, .Lreset_api_arg_error
    ldr     x9, [x21, #K18_VMIO_OPS_WRITE32]
    cbz     x9, .Lreset_api_arg_error
    ldr     x9, [x21, #K18_VMIO_OPS_COUNTER]
    cbz     x9, .Lreset_api_arg_error
    mov     x20, x21                   // counter wrapper expects ops here
    ldr     x0, [x19, #K18_VMIO_STATE_PLATFORM_PROOF]
    ldr     x1, [x19, #K18_VMIO_STATE_MMU_PROOF]
    ldr     w2, [x19, #K18_VMIO_STATE_CANDIDATE]
    bl      .Lvalidate_authorization
    cbnz    x0, .Lreset_api_auth_error

    // Accept either the cached status or a valid device failure indication.
    // NEEDS_RESET and FAILED are recoverable only through this explicit path.
    mov     x0, x21
    mov     w1, #K18_VMIO_REG_STATUS
    bl      .Lread32
    cbnz    x1, .Lreset_api_backend_error
    ldr     w9, [x19, #K18_VMIO_STATE_STATUS]
    cmp     w0, w9
    b.eq    .Lreset_api_begin
    bic     w10, w0, #(K18_VMIO_STATUS_NEEDS_RESET | K18_VMIO_STATUS_FAILED)
    cmp     w10, w9
    b.ne    .Lreset_api_state_error
    and     w10, w0, #(K18_VMIO_STATUS_NEEDS_RESET | K18_VMIO_STATUS_FAILED)
    cbz     w10, .Lreset_api_state_error

.Lreset_api_begin:
    ldr     x0, [x21, #K18_VMIO_OPS_CTX]
    bl      .Lcounter_read
    cbnz    x1, .Lreset_api_backend_error
    mov     x22, x0                    // start tick
    mov     x0, x21
    mov     w1, #K18_VMIO_REG_STATUS
    mov     w2, wzr
    bl      .Lwrite32
    cbnz    x0, .Lreset_api_backend_error
    mov     w23, #K18_VMIO_MAX_POLL_READS
.Lreset_api_poll:
    mov     x0, x21
    mov     w1, #K18_VMIO_REG_STATUS
    bl      .Lread32
    cbnz    x1, .Lreset_api_backend_error
    cbz     w0, .Lreset_api_done
    ldr     x0, [x21, #K18_VMIO_OPS_CTX]
    bl      .Lcounter_read
    cbnz    x1, .Lreset_api_backend_error
    sub     x9, x0, x22
    tbnz    x9, #63, .Lreset_api_timeout
    cmp     x9, x24
    b.hs    .Lreset_api_timeout
    subs    w23, w23, #1
    b.ne    .Lreset_api_poll
    b       .Lreset_api_timeout
.Lreset_api_done:
    str     wzr, [x19, #K18_VMIO_STATE_STATUS]
    str     wzr, [x19, #K18_VMIO_STATE_ERROR]
    ldr     w9, =K18_VMIO_RESET_CONFIRMED
    str     w9, [x19, #K18_VMIO_STATE_RESET_PROOF]
    mov     x0, #K18_VMIO_OK
    b       .Lreset_api_return
.Lreset_api_arg_error:
    mov     x0, #K18_VMIO_ERR_ARGUMENT
    b       .Lreset_api_latch
.Lreset_api_state_error:
    mov     x0, #K18_VMIO_ERR_STATE
    b       .Lreset_api_latch
.Lreset_api_auth_error:
    mov     x0, #K18_VMIO_ERR_AUTH
    b       .Lreset_api_latch
.Lreset_api_backend_error:
    mov     x0, #K18_VMIO_ERR_BACKEND
    b       .Lreset_api_latch
.Lreset_api_timeout:
    mov     x0, #K18_VMIO_ERR_TIMEOUT
.Lreset_api_latch:
    str     w0, [x19, #K18_VMIO_STATE_ERROR]
.Lreset_api_return:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lreset_api_bad_arg:
    mov     x0, #K18_VMIO_ERR_ARGUMENT
    ret

// Validate the exact platform/MMU candidate pair. x0=platform, x1=MMU output,
// x2=candidate index; x0=0 or ERR_AUTH. No callbacks or side effects.
.Lvalidate_platform_mmu:
    cbz     x0, .Lauth_invalid
    tst     x0, #7
    b.ne    .Lauth_invalid
    cbz     x1, .Lauth_invalid
    tst     x1, #7
    b.ne    .Lauth_invalid
    cmp     x2, #K18_PLATFORM_MAX_VIRTIO
    b.hs    .Lauth_invalid
    ldr     x9, [x0, #K18_PLATFORM_OUT_MAGIC]
    ldr     x10, =K18_PLATFORM_MAGIC
    cmp     x9, x10
    b.ne    .Lauth_invalid
    ldr     w9, [x0, #K18_PLATFORM_OUT_VERSION]
    cmp     w9, #K18_PLATFORM_ABI_VERSION
    b.ne    .Lauth_invalid
    ldr     w9, [x0, #K18_PLATFORM_OUT_STATUS]
    cbnz    w9, .Lauth_invalid
    ldr     w9, [x0, #K18_PLATFORM_OUT_FLAGS]
    mov     w10, #(K18_PLATFORM_FLAG_CANDIDATES_VALID|K18_PLATFORM_FLAG_VIRTIO_RECORDED)
    and     w10, w9, w10
    cmp     w10, #(K18_PLATFORM_FLAG_CANDIDATES_VALID|K18_PLATFORM_FLAG_VIRTIO_RECORDED)
    b.ne    .Lauth_invalid
    ldr     w11, [x0, #K18_PLATFORM_OUT_VIRTIO_COUNT]
    cmp     w11, #K18_PLATFORM_MAX_VIRTIO
    b.hi    .Lauth_invalid
    cmp     w2, w11
    b.hs    .Lauth_invalid
    ldr     w12, [x0, #K18_PLATFORM_OUT_VIRTIO_COHERENT_MASK]
    mov     x13, #1
    lsl     x13, x13, x2
    and     x12, x12, x13
    cmp     x12, x13
    b.ne    .Lauth_invalid

    ldr     x9, [x1, #K18_MMU_OUT_MAGIC]
    ldr     x10, =K18_MMU_MAGIC
    cmp     x9, x10
    b.ne    .Lauth_invalid
    ldr     w9, [x1, #K18_MMU_OUT_VERSION]
    cmp     w9, #K18_MMU_ABI_VERSION
    b.ne    .Lauth_invalid
    ldr     w9, [x1, #K18_MMU_OUT_STATUS]
    cbnz    w9, .Lauth_invalid
    ldr     x9, [x1, #K18_MMU_OUT_TTBR0]
    cbz     x9, .Lauth_invalid
    tst     x9, #(K18_MMU_PAGE_BYTES-1)
    b.ne    .Lauth_invalid
    ldr     w9, [x1, #K18_MMU_OUT_TABLE_COUNT]
    cbz     w9, .Lauth_invalid
    cmp     w9, #K18_MMU_MAX_TABLE_PAGES
    b.hi    .Lauth_invalid
    ldr     w9, [x1, #K18_MMU_OUT_MAPPING_COUNT]
    cbz     w9, .Lauth_invalid
    ldr     w9, [x1, #K18_MMU_OUT_AUTH_RECORD_VERSION]
    cmp     w9, #K18_MMU_AUTH_RECORD_VERSION
    b.ne    .Lauth_invalid
    ldr     w9, [x1, #K18_MMU_OUT_VIRTIO_COUNT]
    cmp     w9, #K18_MMU_OUT_MAX_VIRTIO
    b.hi    .Lauth_invalid
    cmp     w9, w11
    b.ne    .Lauth_invalid
    cmp     w2, w9
    b.hs    .Lauth_invalid

    // The exact FDT range must be among the Device/XN pages mapped by MMU.
    add     x10, x0, #K18_PLATFORM_OUT_VIRTIO_OFFSET
    add     x10, x10, x2, lsl #4
    ldp     x11, x12, [x10]
    add     x10, x1, #K18_MMU_OUT_VIRTIO_OFFSET
    add     x10, x10, x2, lsl #4
    ldp     x13, x14, [x10]
    cmp     x11, x13
    b.ne    .Lauth_invalid
    cmp     x12, x14
    b.ne    .Lauth_invalid
    mov     x0, xzr
    ret
.Lauth_invalid:
    mov     x0, #K18_VMIO_ERR_AUTH
    ret

// Queue setup additionally requires a live coherent DMA registry. This
// wrapper is used before queue activation and notify, before any callback.
.Lvalidate_authorization:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      .Lvalidate_platform_mmu
    cbnz    x0, .Lauth_combined_done
    bl      .Lvalidate_dma_coherency
.Lauth_combined_done:
    ldp     x29, x30, [sp], #16
    ret

.Lvalidate_dma_coherency:
    // No cache ownership operations are integrated: reject non-coherent DMA.
    adrp    x9, k18_dma_state
    add     x9, x9, :lo12:k18_dma_state
    ldr     x10, [x9, #K18_DMA_STATE_MAGIC]
    ldr     x11, =K18_DMA_MAGIC
    cmp     x10, x11
    b.ne    .Ldma_auth_invalid
    ldr     w10, [x9, #K18_DMA_STATE_VERSION]
    cmp     w10, #K18_DMA_VERSION
    b.ne    .Ldma_auth_invalid
    ldr     w10, [x9, #K18_DMA_STATE_STATUS]
    cbnz    w10, .Ldma_auth_invalid
    ldr     w10, [x9, #K18_DMA_STATE_COHERENCY]
    cmp     w10, #K18_DMA_COHERENT
    b.ne    .Ldma_auth_invalid
    ldr     w10, [x9, #K18_DMA_STATE_COUNT]
    cmp     w10, #6
    b.lo    .Ldma_auth_invalid
    cmp     w10, #K18_DMA_MAX_ALLOCS
    b.hi    .Ldma_auth_invalid
    mov     x0, xzr
    ret
.Ldma_auth_invalid:
    mov     x0, #K18_VMIO_ERR_AUTH
    ret

// x0=negotiated state (including proof captured during gated init),
// x1=two queue configs, x2=count=2.
// Each ring pointer is an exact DMA registry record. Descriptor and available
// rings require device-read ownership. Used rings allow exclusive device-write
// or shared CPU-read ownership. The platform/MMU and coherent-DMA proof is
// checked before any backend register access.
.global k18_virtio_queue_activate
.type k18_virtio_queue_activate,%function
k18_virtio_queue_activate:
    cbz     x0, .Lqact_argument_nostate
    tst     x0, #7
    b.ne    .Lqact_argument_nostate
    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                    // negotiated transport state
    mov     x20, x1                    // two queue configs
    mov     x21, x2                    // config count
    ldr     x26, [x19, #K18_VMIO_STATE_PLATFORM_PROOF]
    ldr     x27, [x19, #K18_VMIO_STATE_MMU_PROOF]
    ldr     w28, [x19, #K18_VMIO_STATE_CANDIDATE]
    ldr     w9, [x19, #K18_VMIO_STATE_ERROR]
    cbnz    w9, .Lqact_latched_state
    mov     x0, x26
    mov     x1, x27
    mov     x2, x28
    bl      .Lvalidate_authorization
    cbnz    x0, .Lqact_authorization_fail
    str     x26, [x19, #K18_VMIO_STATE_PLATFORM_PROOF]
    str     x27, [x19, #K18_VMIO_STATE_MMU_PROOF]
    str     w28, [x19, #K18_VMIO_STATE_CANDIDATE]
    ldr     x22, [x19, #K18_VMIO_STATE_OPS]
    ldr     x23, [x19, #K18_VMIO_STATE_APERTURE]
    cbz     x22, .Lqact_argument_no_backend
    tst     x22, #7
    b.ne    .Lqact_argument_no_backend
    cmp     x23, #(K18_VMIO_REG_STATUS+4)
    b.lo    .Lqact_argument_no_backend
    cbz     x20, .Lqact_argument
    tst     x20, #7
    b.ne    .Lqact_argument
    adds    x9, x20, #(2 * K18_VMIO_QCFG_BYTES)
    b.cs    .Lqact_argument
    cmp     x21, #2
    b.ne    .Lqact_index
    cmp     x23, #(K18_VMIO_REG_QUEUE_USED_HIGH+4)
    b.lo    .Lqact_argument
    ldr     w9, [x19, #K18_VMIO_STATE_STATUS]
    cmp     w9, #(K18_VMIO_STATUS_ACK | K18_VMIO_STATUS_DRIVER | K18_VMIO_STATUS_FEATURES_OK)
    b.ne    .Lqact_state
    ldr     x9, [x22, #K18_VMIO_OPS_READ32]
    cbz     x9, .Lqact_argument_no_backend
    ldr     x9, [x22, #K18_VMIO_OPS_WRITE32]
    cbz     x9, .Lqact_argument_no_backend
    mov     x0, x22
    mov     w1, #K18_VMIO_REG_STATUS
    bl      .Lread32
    cbnz    x1, .Lqact_backend
    cmp     w0, #(K18_VMIO_STATUS_ACK | K18_VMIO_STATUS_DRIVER | K18_VMIO_STATUS_FEATURES_OK)
    b.ne    .Lqact_state

    // Preflight both queue geometries and all six DMA allocations before any
    // queue-ready write. Local arrays hold base, allocation bytes, and end.
    mov     x24, #0
.Lqact_preflight:
    cmp     x24, #2
    b.hs    .Lqact_ranges_check
    add     x25, x20, x24, lsl #5
    ldr     w9, [x25, #K18_VMIO_QCFG_INDEX]
    cmp     w9, w24
    b.ne    .Lqact_index
    ldr     w26, [x25, #K18_VMIO_QCFG_SIZE]
    cmp     w26, #K18_VMIO_MIN_QUEUE_SIZE
    b.lo    .Lqact_queue
    cmp     w26, #K18_VMIO_MAX_QUEUE_SIZE
    b.hi    .Lqact_queue
    sub     w9, w26, #1
    tst     w26, w9
    b.ne    .Lqact_queue
    mov     x0, x22
    mov     w1, #K18_VMIO_REG_QUEUE_SEL
    mov     w2, w24
    bl      .Lwrite32
    cbnz    x0, .Lqact_backend
    mov     x0, x22
    mov     w1, #K18_VMIO_REG_QUEUE_NUM_MAX
    bl      .Lread32
    cbnz    x1, .Lqact_backend
    cbz     w0, .Lqact_queue
    cmp     w26, w0
    b.hi    .Lqact_queue
    mov     x27, #0
.Lqact_validate_ring:
    cmp     x27, #3
    b.hs    .Lqact_layout
    add     x9, x25, #K18_VMIO_QCFG_DESC_REC
    ldr     x0, [x9, x27, lsl #3]
    cbz     x0, .Lqact_owner
    mov     w1, #K18_DMA_OWNER_DEVICE_READ_SHARED_WRITE
    cmp     x27, #2
    b.ne    .Lqact_owner_ready
    mov     w1, #K18_DMA_OWNER_DEVICE_WRITE_SHARED_READ
.Lqact_owner_ready:
    bl      .Lqact_validate_record
    cbnz    x0, .Lqact_owner
    // Ring number maps to global slot queue*3 + ring.
    mov     x9, #3
    madd    x10, x24, x9, x27
    add     x11, sp, #112
    str     x1, [x11, x10, lsl #3]
    add     x11, sp, #160
    str     x2, [x11, x10, lsl #3]
    adds    x12, x1, x2
    b.cs    .Lqact_owner
    add     x11, sp, #208
    str     x12, [x11, x10, lsl #3]
    add     x27, x27, #1
    b       .Lqact_validate_ring
.Lqact_layout:
    // Read ring bases from the local records and re-run exact split sizing.
    mov     x9, #3
    mul     x10, x24, x9
    add     x11, sp, #112
    ldr     x2, [x11, x10, lsl #3]
    add     x10, x10, #1
    ldr     x3, [x11, x10, lsl #3]
    add     x10, x10, #1
    ldr     x4, [x11, x10, lsl #3]
    add     x0, sp, #256
    mov     x1, x26
    mov     x5, x26                  // already bounded by QueueNumMax
    bl      k18_virtio_split_layout
    cbnz    x0, .Lqact_queue
    add     x11, sp, #160
    mov     x9, #3
    mul     x10, x24, x9
    ldr     x12, [x11, x10, lsl #3]
    add     x13, sp, #256
    ldr     x14, [x13]
    cmp     x12, x14
    b.lo    .Lqact_owner
    add     x10, x10, #1
    ldr     x12, [x11, x10, lsl #3]
    ldr     x14, [x13, #8]
    cmp     x12, x14
    b.lo    .Lqact_owner
    add     x10, x10, #1
    ldr     x12, [x11, x10, lsl #3]
    ldr     x14, [x13, #16]
    cmp     x12, x14
    b.lo    .Lqact_owner
    add     x24, x24, #1
    b       .Lqact_preflight

.Lqact_ranges_check:
    // Distinct DMA handles must not alias any byte of each other’s pages.
    mov     x24, #0
.Lqact_range_outer:
    cmp     x24, #6
    b.hs    .Lqact_config_start
    add     x9, sp, #112
    ldr     x10, [x9, x24, lsl #3]
    add     x11, sp, #208
    ldr     x12, [x11, x24, lsl #3]
    add     x25, x24, #1
.Lqact_range_inner:
    cmp     x25, #6
    b.hs    .Lqact_range_next_outer
    ldr     x13, [x9, x25, lsl #3]
    ldr     x14, [x11, x25, lsl #3]
    cmp     x12, x13
    b.ls    .Lqact_range_inner_next
    cmp     x14, x10
    b.ls    .Lqact_range_inner_next
    b       .Lqact_queue
.Lqact_range_inner_next:
    add     x25, x25, #1
    b       .Lqact_range_inner
.Lqact_range_next_outer:
    add     x24, x24, #1
    b       .Lqact_range_outer

.Lqact_config_start:
    mov     x24, #0
.Lqact_config_queue:
    cmp     x24, #2
    b.hs    .Lqact_set_driver_ok
    add     x25, x20, x24, lsl #5
    mov     x0, x22
    mov     w1, #K18_VMIO_REG_QUEUE_SEL
    mov     w2, w24
    bl      .Lwrite32
    cbnz    x0, .Lqact_backend
    mov     x0, x22
    mov     w1, #K18_VMIO_REG_QUEUE_READY
    bl      .Lread32
    cbnz    x1, .Lqact_backend
    cbnz    w0, .Lqact_queue
    ldr     w26, [x25, #K18_VMIO_QCFG_SIZE]
    mov     x0, x22
    mov     w1, #K18_VMIO_REG_QUEUE_NUM
    mov     w2, w26
    bl      .Lwrite32
    cbnz    x0, .Lqact_backend
    mov     x9, #3
    mul     x28, x24, x9
    add     x11, sp, #112
    ldr     x12, [x11, x28, lsl #3]
    mov     x0, x22
    mov     w1, #K18_VMIO_REG_QUEUE_DESC_LOW
    mov     w2, w12
    bl      .Lwrite32
    cbnz    x0, .Lqact_backend
    mov     x0, x22
    mov     w1, #K18_VMIO_REG_QUEUE_DESC_HIGH
    lsr     x2, x12, #32
    bl      .Lwrite32
    cbnz    x0, .Lqact_backend
    add     x28, x28, #1
    add     x11, sp, #112
    ldr     x12, [x11, x28, lsl #3]
    mov     x0, x22
    mov     w1, #K18_VMIO_REG_QUEUE_AVAIL_LOW
    mov     w2, w12
    bl      .Lwrite32
    cbnz    x0, .Lqact_backend
    mov     x0, x22
    mov     w1, #K18_VMIO_REG_QUEUE_AVAIL_HIGH
    lsr     x2, x12, #32
    bl      .Lwrite32
    cbnz    x0, .Lqact_backend
    add     x28, x28, #1
    add     x11, sp, #112
    ldr     x12, [x11, x28, lsl #3]
    mov     x0, x22
    mov     w1, #K18_VMIO_REG_QUEUE_USED_LOW
    mov     w2, w12
    bl      .Lwrite32
    cbnz    x0, .Lqact_backend
    mov     x0, x22
    mov     w1, #K18_VMIO_REG_QUEUE_USED_HIGH
    lsr     x2, x12, #32
    bl      .Lwrite32
    cbnz    x0, .Lqact_backend
    dmb     oshst
    mov     x0, x22
    mov     w1, #K18_VMIO_REG_QUEUE_READY
    mov     w2, #1
    bl      .Lwrite32
    cbnz    x0, .Lqact_backend
    mov     x0, x22
    mov     w1, #K18_VMIO_REG_QUEUE_READY
    bl      .Lread32
    cbnz    x1, .Lqact_backend
    cmp     w0, #1
    b.ne    .Lqact_queue
    add     x24, x24, #1
    b       .Lqact_config_queue
.Lqact_set_driver_ok:
    mov     x0, x22
    mov     w1, #K18_VMIO_REG_STATUS
    bl      .Lread32
    cbnz    x1, .Lqact_backend
    cmp     w0, #(K18_VMIO_STATUS_ACK | K18_VMIO_STATUS_DRIVER | K18_VMIO_STATUS_FEATURES_OK)
    b.ne    .Lqact_state
    mov     x0, x22
    mov     w1, #K18_VMIO_REG_STATUS
    mov     w2, #(K18_VMIO_STATUS_ACK | K18_VMIO_STATUS_DRIVER | K18_VMIO_STATUS_FEATURES_OK | K18_VMIO_STATUS_DRIVER_OK)
    bl      .Lwrite32
    cbnz    x0, .Lqact_backend
    mov     x0, x22
    mov     w1, #K18_VMIO_REG_STATUS
    bl      .Lread32
    cbnz    x1, .Lqact_backend
    cmp     w0, #(K18_VMIO_STATUS_ACK | K18_VMIO_STATUS_DRIVER | K18_VMIO_STATUS_FEATURES_OK | K18_VMIO_STATUS_DRIVER_OK)
    b.ne    .Lqact_state
    str     w0, [x19, #K18_VMIO_STATE_STATUS]
    mov     x0, #K18_VMIO_OK
    b       .Lqact_done
.Lqact_argument:  mov x0, #K18_VMIO_ERR_ARGUMENT; b .Lqact_fail
.Lqact_argument_no_backend:
    mov     x0, #K18_VMIO_ERR_ARGUMENT
    mov     w27, w0
    mov     x0, x19
    mov     x1, #K18_VMIO_STATE_BYTES
    bl      .Lzero_bytes
    str     w27, [x19, #K18_VMIO_STATE_ERROR]
    mov     x0, x27
    b       .Lqact_done
.Lqact_authorization_fail:
    // No device read, write, or reset is permitted without the live proof.
    mov     w27, #K18_VMIO_ERR_AUTH
    mov     x0, x19
    mov     x1, #K18_VMIO_STATE_BYTES
    bl      .Lzero_bytes
    str     w27, [x19, #K18_VMIO_STATE_ERROR]
    mov     x0, x27
    b       .Lqact_done
.Lqact_index:     mov x0, #K18_VMIO_ERR_INDEX; b .Lqact_fail
.Lqact_state:     mov x0, #K18_VMIO_ERR_STATE; b .Lqact_fail
.Lqact_latched_state:
    mov     x0, #K18_VMIO_ERR_STATE
    b       .Lqact_done
.Lqact_queue:     mov x0, #K18_VMIO_ERR_QUEUE; b .Lqact_fail
.Lqact_owner:     mov x0, #K18_VMIO_ERR_OWNER; b .Lqact_fail
.Lqact_backend:   mov x0, #K18_VMIO_ERR_BACKEND
.Lqact_fail:
    mov     w27, w0
    mov     x0, x22
    mov     w1, #K18_VMIO_REG_STATUS
    mov     w2, wzr
    bl      .Lwrite32                  // best-effort reset; never retry live
    mov     x0, x19
    mov     x1, #K18_VMIO_STATE_BYTES
    bl      .Lzero_bytes
    str     w27, [x19, #K18_VMIO_STATE_ERROR]
    mov     x0, x27
.Lqact_done:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret
.Lqact_argument_nostate:
    mov     x0, #K18_VMIO_ERR_ARGUMENT
    ret

// x0=record pointer, x1=required coherent sharing direction.
// Validates the exact registry slot and geometry, returns x1=PA, x2=bytes.
.Lqact_validate_record:
    cbz     x0, .Lqrecord_bad
    mov     x9, x0
    mov     x10, x1
    adrp    x11, k18_dma_state
    add     x11, x11, :lo12:k18_dma_state
    ldr     x12, [x11, #K18_DMA_STATE_MAGIC]
    ldr     x13, =K18_DMA_MAGIC
    cmp     x12, x13
    b.ne    .Lqrecord_bad
    ldr     w12, [x11, #K18_DMA_STATE_VERSION]
    cmp     w12, #K18_DMA_VERSION
    b.ne    .Lqrecord_bad
    ldr     w12, [x11, #K18_DMA_STATE_STATUS]
    cbnz    w12, .Lqrecord_bad
    ldr     w12, [x11, #K18_DMA_STATE_COHERENCY]
    cmp     w12, #K18_DMA_COHERENT
    b.ne    .Lqrecord_bad           // no cache maintenance is integrated yet
.Lqrecord_mode_ok:
    ldr     w12, [x11, #K18_DMA_STATE_COUNT]
    cbz     w12, .Lqrecord_bad
    cmp     w12, #K18_DMA_MAX_ALLOCS
    b.hi    .Lqrecord_bad
    add     x13, x11, #K18_DMA_RECORDS_OFFSET
    add     x14, x13, x12, lsl #6
    cmp     x9, x13
    b.lo    .Lqrecord_bad
    cmp     x9, x14
    b.hs    .Lqrecord_bad
    sub     x14, x9, x13
    tst     x14, #(K18_DMA_RECORD_BYTES-1)
    b.ne    .Lqrecord_bad
    ldr     x12, =K18_DMA_MAGIC
    ldr     x14, [x9, #K18_DMA_REC_MAGIC]
    cmp     x14, x12
    b.ne    .Lqrecord_bad
    ldr     w12, [x9, #K18_DMA_REC_VERSION]
    cmp     w12, #K18_DMA_VERSION
    b.ne    .Lqrecord_bad
    ldr     w12, [x9, #K18_DMA_REC_STATUS]
    cbnz    w12, .Lqrecord_bad
    ldr     w12, [x9, #K18_DMA_REC_FLAGS]
    cmp     w12, #K18_DMA_REC_ACTIVE
    b.ne    .Lqrecord_bad
    ldr     w12, [x9, #K18_DMA_REC_OWNER]
    cmp     w12, w10
    b.ne    .Lqrecord_bad
    ldr     w12, [x9, #K18_DMA_REC_PAGES]
    cbz     w12, .Lqrecord_bad
    cmp     w12, #K18_DMA_MAX_PAGES
    b.hi    .Lqrecord_bad
    lsl     x13, x12, #K18_DMA_PAGE_SHIFT
    ldr     x14, [x9, #K18_DMA_REC_BYTES]
    cmp     x13, x14
    b.ne    .Lqrecord_bad
    ldr     x15, [x9, #K18_DMA_REC_BASE]
    cbz     x15, .Lqrecord_bad
    tst     x15, #(K18_DMA_PAGE_BYTES-1)
    b.ne    .Lqrecord_bad
    adds    x16, x15, x14
    b.cs    .Lqrecord_bad
    ldr     x17, [x9, #K18_DMA_REC_MAX_PA]
    cbz     x17, .Lqrecord_bad
    ldr     x18, =0x0010000000000000
    cmp     x17, x18
    b.hi    .Lqrecord_bad
    tst     x17, #(K18_DMA_PAGE_BYTES-1)
    b.ne    .Lqrecord_bad
    cmp     x16, x17
    b.hi    .Lqrecord_bad
    ldr     x18, =0x0000008000000000
    cmp     x16, x18
    b.hi    .Lqrecord_bad
    ldr     w12, [x9, #K18_DMA_REC_ALIGN_PAGES]
    cbz     w12, .Lqrecord_bad
    cmp     w12, #K18_DMA_MAX_PAGES
    b.hi    .Lqrecord_bad
    sub     w13, w12, #1
    tst     w12, w13
    b.ne    .Lqrecord_bad
    lsl     x12, x12, #K18_DMA_PAGE_SHIFT
    sub     x12, x12, #1
    tst     x15, x12
    b.ne    .Lqrecord_bad
    mov     x0, xzr
    mov     x1, x15
    mov     x2, x14
    ret
.Lqrecord_bad:
    mov     x0, #K18_VMIO_ERR_OWNER
    ret

.Lzero_bytes:
    cbz     x1, 2f
1:  strb    wzr, [x0], #1
    subs    x1, x1, #1
    b.ne    1b
2:  ret

// Private callback wrappers. x0=ops, x1=offset, x2=value.
.Lread32:
    ldr     x9, [x0, #K18_VMIO_OPS_CTX]
    ldr     x10, [x0, #K18_VMIO_OPS_READ32]
    mov     x0, x9
    br      x10
.Lwrite32:
    ldr     x9, [x0, #K18_VMIO_OPS_CTX]
    ldr     x10, [x0, #K18_VMIO_OPS_WRITE32]
    mov     x0, x9
    br      x10
.Lcounter_read:
    // x0=context, state has ops pointer only in caller; call through saved x20.
    ldr     x10, [x20, #K18_VMIO_OPS_COUNTER]
    br      x10

// x0=layout output, x1=size, x2=descriptor PA, x3=avail PA, x4=used PA,
// x5=maximum reported by the device. Geometry is checked without DMA access.
// Returns x0=error (0 means valid). This checks only geometry, not DMA policy.
.global k18_virtio_split_layout
.type k18_virtio_split_layout,%function
k18_virtio_split_layout:
    cbz     x0, .Lqueue_err
    tst     x0, #7
    b.ne    .Lqueue_err
    cmp     x1, #K18_VMIO_MIN_QUEUE_SIZE
    b.lo    .Lqueue_err
    cmp     x1, #K18_VMIO_MAX_QUEUE_SIZE
    b.hi    .Lqueue_err
    cmp     x1, x5
    b.hi    .Lqueue_err
    sub     x9, x1, #1
    tst     x1, x9
    b.ne    .Lqueue_err
    tst     x2, #15
    b.ne    .Lqueue_err
    tst     x3, #1
    b.ne    .Lqueue_err
    tst     x4, #3
    b.ne    .Lqueue_err
    cbz     x2, .Lqueue_err
    cbz     x3, .Lqueue_err
    cbz     x4, .Lqueue_err
    lsl     x5, x1, #4                // descriptor bytes = 16*n
    lsl     x6, x1, #1
    add     x6, x6, #6                // avail: flags, idx, ring, used_event
    lsl     x7, x1, #3
    add     x7, x7, #6                // used: flags, idx, elements, avail_event
    adds    x10, x2, x5
    b.cs    .Lqueue_err
    adds    x11, x3, x6
    b.cs    .Lqueue_err
    adds    x12, x4, x7
    b.cs    .Lqueue_err
    cmp     x10, x3                 // desc_end <= avail_start
    b.ls    .Lqueue_check_du
    cmp     x11, x2                 // avail_end <= desc_start
    b.ls    .Lqueue_check_du
    b       .Lqueue_overlap
.Lqueue_check_du:
    cmp     x10, x4                 // desc_end <= used_start
    b.ls    .Lqueue_check_au
    cmp     x12, x2                 // used_end <= desc_start
    b.ls    .Lqueue_check_au
    b       .Lqueue_overlap
.Lqueue_check_au:
    cmp     x11, x4                 // avail_end <= used_start
    b.ls    .Lqueue_no_overlap
    cmp     x12, x3                 // used_end <= avail_start
    b.ls    .Lqueue_no_overlap
    b       .Lqueue_overlap
.Lqueue_no_overlap:
    stp     x5, x6, [x0]
    str     x7, [x0, #16]
    mov     x0, #K18_VMIO_OK
    ret
.Lqueue_overlap:
.Lqueue_err:
    mov     x0, #K18_VMIO_ERR_QUEUE
    ret

// x0=aperture bytes, x1=queue_notify_off, x2=notify_off_multiplier.
// Return x0=offset and x1=0, or x1=K18_VMIO_ERR_NOTIFY.
.global k18_virtio_notify_offset
.type k18_virtio_notify_offset,%function
k18_virtio_notify_offset:
    lsr     x9, x1, #16
    cbnz    x9, .Lnotify_error
    lsr     x9, x2, #32
    cbnz    x9, .Lnotify_error
    umull   x3, w1, w2
    adds    x3, x3, #K18_VMIO_REG_QUEUE_NOTIFY
    b.cs    .Lnotify_error
    tst     x3, #3
    b.ne    .Lnotify_error
    adds    x4, x3, #4
    b.cs    .Lnotify_error
    cmp     x4, x0
    b.hi    .Lnotify_error
    mov     x0, x3
    mov     x1, #K18_VMIO_OK
    ret
.Lnotify_error:
    mov     x0, xzr
    mov     x1, #K18_VMIO_ERR_NOTIFY
    ret

// x0=transport state, x1=queue index, x2=queue_notify_off, x3=multiplier.
// The checked notification is issued only through the injected backend.
.global k18_virtio_queue_notify
.type k18_virtio_queue_notify,%function
k18_virtio_queue_notify:
    cbz     x0, .Lqnotify_argument_nostate
    tst     x0, #7
    b.ne    .Lqnotify_argument_nostate
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                    // transport state
    mov     x20, x1                    // queue index
    mov     x21, x2                    // queue_notify_off
    mov     x22, x3                    // notify_off_multiplier
    cmp     x20, #1
    b.hi    .Lqnotify_index
    ldr     w9, [x19, #K18_VMIO_STATE_ERROR]
    cbnz    w9, .Lqnotify_state
    ldr     w9, [x19, #K18_VMIO_STATE_STATUS]
    cmp     w9, #(K18_VMIO_STATUS_ACK | K18_VMIO_STATUS_DRIVER | K18_VMIO_STATUS_FEATURES_OK | K18_VMIO_STATUS_DRIVER_OK)
    b.ne    .Lqnotify_state
    ldr     x0, [x19, #K18_VMIO_STATE_PLATFORM_PROOF]
    ldr     x1, [x19, #K18_VMIO_STATE_MMU_PROOF]
    ldr     w2, [x19, #K18_VMIO_STATE_CANDIDATE]
    bl      .Lvalidate_authorization
    cbnz    x0, .Lqnotify_authorization
    ldr     x23, [x19, #K18_VMIO_STATE_OPS]
    cbz     x23, .Lqnotify_argument
    tst     x23, #7
    b.ne    .Lqnotify_argument
    ldr     x9, [x23, #K18_VMIO_OPS_READ32]
    cbz     x9, .Lqnotify_argument
    ldr     x9, [x23, #K18_VMIO_OPS_WRITE32]
    cbz     x9, .Lqnotify_argument
    // Do not trust the cached success state after device-side failure/reset.
    mov     x0, x23
    mov     w1, #K18_VMIO_REG_STATUS
    bl      .Lread32
    cbnz    x1, .Lqnotify_backend
    cmp     w0, #(K18_VMIO_STATUS_ACK | K18_VMIO_STATUS_DRIVER | K18_VMIO_STATUS_FEATURES_OK | K18_VMIO_STATUS_DRIVER_OK)
    b.ne    .Lqnotify_state
    ldr     x0, [x19, #K18_VMIO_STATE_APERTURE]
    cbz     x0, .Lqnotify_argument
    mov     x1, x21
    mov     x2, x22
    bl      k18_virtio_notify_offset
    cbnz    x1, .Lqnotify_return_error
    mov     x1, x0                      // checked register offset
    mov     x0, x23
    mov     x2, x20                      // queue index payload
    bl      .Lwrite32
    cbnz    x0, .Lqnotify_backend
    mov     x0, #K18_VMIO_OK
    b       .Lqnotify_done
.Lqnotify_index:
    mov     x0, #K18_VMIO_ERR_INDEX
    b       .Lqnotify_done
.Lqnotify_state:
    mov     x0, #K18_VMIO_ERR_STATE
    b       .Lqnotify_done
.Lqnotify_authorization:
    mov     x0, #K18_VMIO_ERR_AUTH
    b       .Lqnotify_done
.Lqnotify_argument:
    mov     x0, #K18_VMIO_ERR_ARGUMENT
    b       .Lqnotify_done
.Lqnotify_backend:
    mov     x0, #K18_VMIO_ERR_BACKEND
    b       .Lqnotify_done
.Lqnotify_return_error:
    mov     x0, x1
.Lqnotify_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lqnotify_argument_nostate:
    mov     x0, #K18_VMIO_ERR_ARGUMENT
    ret

// x0=queue state, x1=descriptor id. Transfer a CPU-owned descriptor to the
// device in the software ownership ledger. Caller still owns DMA barriers/cache.
.global k18_virtio_queue_publish
.type k18_virtio_queue_publish,%function
k18_virtio_queue_publish:
    stp     x0, x30, [sp, #-16]!
    bl      .Lpublish_check
    ldp     x10, x30, [sp], #16
    cbnz    x0, .Lpublish_return
    b       .Lpublish_commit

// On success return queue size, outstanding count and owners in x2, x3, x4.
.Lpublish_check:
    cbz     x0, .Lpublish_queue
    tst     x0, #7
    b.ne    .Lpublish_queue
    ldrh    w2, [x0, #K18_VMIO_Q_SIZE]
    cmp     w2, #K18_VMIO_MIN_QUEUE_SIZE
    b.lo    .Lpublish_queue
    cmp     w2, #K18_VMIO_MAX_QUEUE_SIZE
    b.hi    .Lpublish_queue
    sub     w3, w2, #1
    tst     w2, w3
    b.ne    .Lpublish_queue
    cmp     x1, x2
    b.hs    .Lpublish_queue
    ldrh    w3, [x0, #K18_VMIO_Q_OUTSTANDING]
    cmp     w3, w2
    b.hs    .Lpublish_owner
    ldr     x4, [x0, #K18_VMIO_Q_OWNERS]
    cbz     x4, .Lpublish_queue
    adds    x9, x4, x2
    b.cs    .Lpublish_queue
    ldr     x5, [x0, #K18_VMIO_Q_CAPACITIES]
    cbz     x5, .Lpublish_queue
    tst     x5, #3
    b.ne    .Lpublish_queue
    lsl     x9, x2, #2
    adds    x9, x5, x9
    b.cs    .Lpublish_queue
    ldrb    w6, [x4, x1]
    cbnz    w6, .Lpublish_owner
    ldr     w7, [x5, x1, lsl #2]
    cbz     w7, .Lpublish_length
    mov     x0, #K18_VMIO_OK
    ret
.Lpublish_commit:
    mov     w6, #1
    strb    w6, [x4, x1]
    add     w3, w3, #1
    strh    w3, [x10, #K18_VMIO_Q_OUTSTANDING]
.Lpublish_return:
    ret
.Lpublish_queue:  mov x0, #K18_VMIO_ERR_QUEUE; ret
.Lpublish_owner:  mov x0, #K18_VMIO_ERR_OWNER; ret
.Lpublish_length: mov x0, #K18_VMIO_ERR_LENGTH; ret

// x0=private queue state, x1=CPU-owned descriptor ID, x2=avail ring base,
// x3=avail DMA record. The single CPU writer prepares the descriptor and
// packet ownership first. Queue metadata and DMA allocations are disjoint.
.global k18_virtio_queue_submit
.type k18_virtio_queue_submit,%function
k18_virtio_queue_submit:
    mov     x4, xzr
    b       .Lqueue_submit_common
.size k18_virtio_queue_submit, .Lqueue_submit_common-k18_virtio_queue_submit

// Variant used by leased product traffic. x4 points to the absolute monotonic
// deadline. The physical counter is sampled at the final publication boundary.
.global k18_virtio_queue_submit_guarded
.type k18_virtio_queue_submit_guarded,%function
k18_virtio_queue_submit_guarded:
    cbz     x4, .Lsubmit_guard_argument
    tst     x4, #7
    b.ne    .Lsubmit_guard_argument
    adds    x9, x4, #8
    b.cs    .Lsubmit_guard_argument
.Lqueue_submit_common:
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
    mov     x27, x4
    bl      .Lpublish_check
    cbnz    x0, .Lsubmit_return
    mov     w23, w2                  // Ring size.
    ldrh    w24, [x19, #K18_VMIO_Q_NEXT_AVAIL]
    ldrh    w9, [x19, #K18_VMIO_Q_LAST_USED]
    sub     w9, w24, w9
    uxth    w9, w9
    cmp     w9, w3                   // Avoid writing a still-visible slot.
    b.ne    .Lsubmit_bad_index

    mov     x0, x22
    mov     x1, #K18_DMA_OWNER_DEVICE_READ_SHARED_WRITE
    bl      .Lqact_validate_record
    cbnz    x0, .Lsubmit_return
    cmp     x1, x21                  // Bind the ring to the exact allocation.
    b.ne    .Lsubmit_bad_owner
    mov     w9, #4                   // Flags and index, followed by ring slots.
    add     w9, w9, w23, lsl #1
    cmp     x2, x9
    b.lo    .Lsubmit_bad_owner
    ldrh    w9, [x21, #2]
    cmp     w9, w24
    b.ne    .Lsubmit_bad_index
    sub     w9, w23, #1
    and     w9, w24, w9
    add     x25, x21, x9, lsl #1
    ldrh    w26, [x25, #4]
    strh    w20, [x25, #4]

    mov     x0, x22
    mov     x1, xzr
    bl      k18_dma_shared_write_release  // x2 is the full allocation size.
    cbnz    x0, .Lsubmit_restore_slot
    cbz     x27, .Lsubmit_commit
    ldr     x28, [x27]
    bl      k18_clock_read
    sub     x9, x0, x28
    tbnz    x9, #63, .Lsubmit_commit
    // Restore the private staged slot while software ownership is untouched.
    // avail.idx remains unchanged, so the device cannot observe this entry.
    strh    w26, [x25, #4]
    mov     x0, x22
    mov     x1, xzr
    ldr     x2, [x22, #K18_DMA_REC_BYTES]
    bl      k18_dma_shared_write_release
    cbnz    x0, .Lsubmit_return
    mov     x0, #K18_VMIO_ERR_TIMEOUT
    b       .Lsubmit_return
.Lsubmit_commit:
    mov     x10, x19
    mov     x1, x20
    ldrh    w3, [x19, #K18_VMIO_Q_OUTSTANDING]
    ldr     x4, [x19, #K18_VMIO_Q_OWNERS]
    bl      .Lpublish_commit
    add     w24, w24, #1
    strh    w24, [x19, #K18_VMIO_Q_NEXT_AVAIL]
    cbz     x27, .Lsubmit_publish
    // Check again after software ownership/index updates and immediately
    // before the device-visible avail.idx store.
    ldr     x28, [x27]
    bl      k18_clock_read
    sub     x9, x0, x28
    tbnz    x9, #63, .Lsubmit_publish
    sub     w9, w24, #1
    strh    w9, [x19, #K18_VMIO_Q_NEXT_AVAIL]
    ldr     x4, [x19, #K18_VMIO_Q_OWNERS]
    strb    wzr, [x4, x20]
    ldrh    w3, [x19, #K18_VMIO_Q_OUTSTANDING]
    sub     w3, w3, #1
    strh    w3, [x19, #K18_VMIO_Q_OUTSTANDING]
    strh    w26, [x25, #4]
    mov     x0, x22
    mov     x1, xzr
    ldr     x2, [x22, #K18_DMA_REC_BYTES]
    bl      k18_dma_shared_write_release
    cbnz    x0, .Lsubmit_return
    mov     x0, #K18_VMIO_ERR_TIMEOUT
    b       .Lsubmit_return
.Lsubmit_publish:
    strh    w24, [x21, #2]           // Publish the entry only after release.
    mov     x0, #K18_VMIO_OK          // k18_clock_read leaves CNTVCT in x0.
    b       .Lsubmit_return
.Lsubmit_restore_slot:
    strh    w26, [x25, #4]
.Lsubmit_bad_owner:
    mov     x0, #K18_VMIO_ERR_OWNER
    b       .Lsubmit_return
.Lsubmit_bad_index:
    mov     x0, #K18_VMIO_ERR_INDEX
.Lsubmit_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lsubmit_guard_argument:
    mov     x0, #K18_VMIO_ERR_ARGUMENT
    ret
.size k18_virtio_queue_submit_guarded, .-k18_virtio_queue_submit_guarded

// x0=queue state, x1=device used.idx snapshot, x2=used descriptor id,
// x3=completion length. Advances one completion only after all checks pass.
.global k18_virtio_queue_complete
.type k18_virtio_queue_complete,%function
k18_virtio_queue_complete:
    cbz     x0, .Lcomplete_queue
    lsr     x9, x1, #16
    cbnz    x9, .Lcomplete_index
    ldrh    w4, [x0, #K18_VMIO_Q_SIZE]
    cmp     w4, #K18_VMIO_MIN_QUEUE_SIZE
    b.lo    .Lcomplete_queue
    cmp     w4, #K18_VMIO_MAX_QUEUE_SIZE
    b.hi    .Lcomplete_queue
    sub     w5, w4, #1
    tst     w4, w5
    b.ne    .Lcomplete_queue
    cmp     x2, x4
    b.hs    .Lcomplete_queue
    ldrh    w5, [x0, #K18_VMIO_Q_LAST_USED]
    ldrh    w6, [x0, #K18_VMIO_Q_OUTSTANDING]
    cmp     w6, w4
    b.hi    .Lcomplete_queue
    sub     w7, w1, w5               // modulo-65536 used index movement
    and     w7, w7, #0xffff
    cbz     w7, .Lcomplete_index
    cmp     w7, w4
    b.hi    .Lcomplete_index
    cmp     w7, w6
    b.hi    .Lcomplete_index
    cbz     w6, .Lcomplete_owner
    ldr     x8, [x0, #K18_VMIO_Q_OWNERS]
    cbz     x8, .Lcomplete_queue
    adds    x9, x8, x4
    b.cs    .Lcomplete_queue
    ldrb    w9, [x8, x2]
    cmp     w9, #1
    b.ne    .Lcomplete_owner
    ldr     x10, [x0, #K18_VMIO_Q_CAPACITIES]
    cbz     x10, .Lcomplete_queue
    tst     x10, #3
    b.ne    .Lcomplete_queue
    lsl     x9, x4, #2
    adds    x9, x10, x9
    b.cs    .Lcomplete_queue
    lsr     x9, x3, #32
    cbnz    x9, .Lcomplete_length
    ldr     w11, [x10, x2, lsl #2]
    cmp     w3, w11
    b.hi    .Lcomplete_length
    strb    wzr, [x8, x2]             // ownership returns to CPU
    sub     w6, w6, #1
    strh    w6, [x0, #K18_VMIO_Q_OUTSTANDING]
    add     w5, w5, #1
    strh    w5, [x0, #K18_VMIO_Q_LAST_USED]
    mov     x0, #K18_VMIO_OK
    ret
.Lcomplete_queue:  mov x0, #K18_VMIO_ERR_QUEUE; ret
.Lcomplete_index:  mov x0, #K18_VMIO_ERR_INDEX; ret
.Lcomplete_owner:  mov x0, #K18_VMIO_ERR_OWNER; ret
.Lcomplete_length: mov x0, #K18_VMIO_ERR_LENGTH; ret

.section .note.GNU-stack,"",%progbits
