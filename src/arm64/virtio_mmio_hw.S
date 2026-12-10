// SPDX-License-Identifier: Apache-2.0
#include "virtio_mmio_abi.inc"
#include "virtio_mmio_hw_abi.inc"
#include "phase2_platform_abi.inc"
#include "phase2_mmu_abi.inc"

// Direct AArch64 virtio-mmio callbacks. The sole bind operation only accepts
// K18's canonical platform and MMU outputs; callbacks revalidate that proof
// before every register access. This object is linked only by gated targets.
.section .text.virtio_mmio_hw,"ax"
.balign 4

// x0=canonical platform output, x1=canonical MMU output, x2=candidate index.
// -> x0=status, x1=ops pointer, x2=exact aperture, x3=transport auth context.
.global k18_virtio_mmio_hw_bind
.type k18_virtio_mmio_hw_bind,%function
k18_virtio_mmio_hw_bind:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x23, x3
    bl      .Lclear_binding
    cbz     x19, .Lbind_argument
    cbz     x20, .Lbind_argument
    cbz     x23, .Lbind_argument
    tst     x19, #7
    b.ne    .Lbind_argument
    tst     x20, #7
    b.ne    .Lbind_argument
    tst     x23, #7
    b.ne    .Lbind_argument
    adrp    x9, k18_vmio_hw_transport_state
    add     x9, x9, :lo12:k18_vmio_hw_transport_state
    cmp     x23, x9
    b.ne    .Lbind_auth
    cmp     x21, #K18_PLATFORM_MAX_VIRTIO
    b.hs    .Lbind_argument

    // Do not let a caller bind a valid record copied from an unrelated source.
    adrp    x9, k18_platform_output
    add     x9, x9, :lo12:k18_platform_output
    cmp     x19, x9
    b.ne    .Lbind_auth
    adrp    x9, k18_mmu_output
    add     x9, x9, :lo12:k18_mmu_output
    cmp     x20, x9
    b.ne    .Lbind_auth
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      .Lvalidate_proof
    cbz     x1, .Lbind_auth

    // The callback context begins with the transport's exact authorization
    // ABI. The same pointer goes to both APIs, so proof and MMIO base cannot
    // be selected independently by a caller.
    adrp    x22, k18_vmio_hw_context
    add     x22, x22, :lo12:k18_vmio_hw_context
    stp     x19, x20, [x22, #K18_VMIO_HW_CTX_PLATFORM]
    str     w21, [x22, #K18_VMIO_HW_CTX_CANDIDATE]
    str     x0, [x22, #K18_VMIO_HW_CTX_BASE]
    str     w1, [x22, #K18_VMIO_HW_CTX_BYTES_OFF]
    str     x23, [x22, #K18_VMIO_HW_CTX_TRANSPORT]
    ldr     x9, =K18_VMIO_HW_CTX_MAGIC
    str     x9, [x22, #K18_VMIO_HW_CTX_MAGIC_OFF]

    adrp    x9, k18_vmio_hw_ops
    add     x9, x9, :lo12:k18_vmio_hw_ops
    str     x22, [x9, #K18_VMIO_OPS_CTX]
    adrp    x10, k18_virtio_mmio_hw_read32
    add     x10, x10, :lo12:k18_virtio_mmio_hw_read32
    str     x10, [x9, #K18_VMIO_OPS_READ32]
    adrp    x10, k18_virtio_mmio_hw_write32
    add     x10, x10, :lo12:k18_virtio_mmio_hw_write32
    str     x10, [x9, #K18_VMIO_OPS_WRITE32]
    adrp    x10, k18_virtio_mmio_hw_counter
    add     x10, x10, :lo12:k18_virtio_mmio_hw_counter
    str     x10, [x9, #K18_VMIO_OPS_COUNTER]
    dmb     ishst
    mov     x0, #K18_VMIO_HW_BIND_OK
    mov     x1, x9
    mov     x2, #K18_VMIO_HW_APERTURE
    mov     x3, x22
    b       .Lbind_return
.Lbind_argument:
    mov     x0, #K18_VMIO_HW_BIND_ARGUMENT
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    b       .Lbind_return
.Lbind_auth:
    mov     x0, #K18_VMIO_HW_BIND_AUTH
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
.Lbind_return:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret

// Revalidate the live singleton binding after a confirmed device reset without
// clearing transport state. That state carries the exact one-shot STATUS=0
// proof consumed by virtio_mmio_init; no MMIO write occurs in this function.
.global k18_virtio_mmio_hw_rebind_after_reset
.type k18_virtio_mmio_hw_rebind_after_reset,%function
k18_virtio_mmio_hw_rebind_after_reset:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    adrp    x9, k18_platform_output
    add     x9, x9, :lo12:k18_platform_output
    cmp     x19, x9
    b.ne    .Lrebind_auth
    adrp    x9, k18_mmu_output
    add     x9, x9, :lo12:k18_mmu_output
    cmp     x20, x9
    b.ne    .Lrebind_auth
    adrp    x9, k18_vmio_hw_transport_state
    add     x9, x9, :lo12:k18_vmio_hw_transport_state
    cmp     x22, x9
    b.ne    .Lrebind_auth
    cmp     x21, #K18_PLATFORM_MAX_VIRTIO
    b.hs    .Lrebind_auth
    ldr     w10, [x22, #K18_VMIO_STATE_STATUS]
    cbnz    w10, .Lrebind_auth
    ldr     w10, [x22, #K18_VMIO_STATE_ERROR]
    cbnz    w10, .Lrebind_auth
    ldr     w10, [x22, #K18_VMIO_STATE_RESET_PROOF]
    ldr     w11, =K18_VMIO_RESET_CONFIRMED
    cmp     w10, w11
    b.ne    .Lrebind_auth
    ldr     x10, [x22, #K18_VMIO_STATE_PLATFORM_PROOF]
    cmp     x10, x19
    b.ne    .Lrebind_auth
    ldr     x10, [x22, #K18_VMIO_STATE_MMU_PROOF]
    cmp     x10, x20
    b.ne    .Lrebind_auth
    ldr     w10, [x22, #K18_VMIO_STATE_CANDIDATE]
    cmp     w10, w21
    b.ne    .Lrebind_auth
    ldr     x10, [x22, #K18_VMIO_STATE_APERTURE]
    cmp     x10, #K18_VMIO_HW_APERTURE
    b.ne    .Lrebind_auth
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      .Lvalidate_proof
    cbz     x1, .Lrebind_auth
    mov     x23, x0
    mov     x24, x1

    adrp    x9, k18_vmio_hw_context
    add     x9, x9, :lo12:k18_vmio_hw_context
    ldr     x10, [x9, #K18_VMIO_HW_CTX_MAGIC_OFF]
    ldr     x11, =K18_VMIO_HW_CTX_MAGIC
    cmp     x10, x11
    b.ne    .Lrebind_auth
    ldp     x10, x11, [x9, #K18_VMIO_HW_CTX_PLATFORM]
    cmp     x10, x19
    b.ne    .Lrebind_auth
    cmp     x11, x20
    b.ne    .Lrebind_auth
    ldr     w10, [x9, #K18_VMIO_HW_CTX_CANDIDATE]
    cmp     w10, w21
    b.ne    .Lrebind_auth
    ldr     x10, [x9, #K18_VMIO_HW_CTX_BASE]
    cmp     x10, x23
    b.ne    .Lrebind_auth
    ldr     w10, [x9, #K18_VMIO_HW_CTX_BYTES_OFF]
    cmp     w10, w24
    b.ne    .Lrebind_auth
    ldr     x10, [x9, #K18_VMIO_HW_CTX_TRANSPORT]
    cmp     x10, x22
    b.ne    .Lrebind_auth

    // Rebuild the canonical callbacks after validating the complete old
    // identity. The transport bytes, especially RESET_PROOF, remain intact.
    adrp    x10, k18_vmio_hw_ops
    add     x10, x10, :lo12:k18_vmio_hw_ops
    str     x9, [x10, #K18_VMIO_OPS_CTX]
    adrp    x11, k18_virtio_mmio_hw_read32
    add     x11, x11, :lo12:k18_virtio_mmio_hw_read32
    str     x11, [x10, #K18_VMIO_OPS_READ32]
    adrp    x11, k18_virtio_mmio_hw_write32
    add     x11, x11, :lo12:k18_virtio_mmio_hw_write32
    str     x11, [x10, #K18_VMIO_OPS_WRITE32]
    adrp    x11, k18_virtio_mmio_hw_counter
    add     x11, x11, :lo12:k18_virtio_mmio_hw_counter
    str     x11, [x10, #K18_VMIO_OPS_COUNTER]
    dmb     ishst
    mov     x0, #K18_VMIO_HW_BIND_OK
    mov     x1, x10
    mov     x2, #K18_VMIO_HW_APERTURE
    mov     x3, x9
    b       .Lrebind_return
.Lrebind_auth:
    mov     x0, #K18_VMIO_HW_BIND_AUTH
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
.Lrebind_return:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.size k18_virtio_mmio_hw_rebind_after_reset, .-k18_virtio_mmio_hw_rebind_after_reset

.type .Lclear_binding,%function
.Lclear_binding:
    adrp    x9, k18_vmio_hw_transport_state
    add     x9, x9, :lo12:k18_vmio_hw_transport_state
    stp     xzr, xzr, [x9]
    stp     xzr, xzr, [x9, #16]
    stp     xzr, xzr, [x9, #32]
    stp     xzr, xzr, [x9, #48]
    adrp    x9, k18_vmio_hw_context
    add     x9, x9, :lo12:k18_vmio_hw_context
    stp     xzr, xzr, [x9]
    stp     xzr, xzr, [x9, #16]
    stp     xzr, xzr, [x9, #32]
    stp     xzr, xzr, [x9, #48]
    adrp    x9, k18_vmio_hw_ops
    add     x9, x9, :lo12:k18_vmio_hw_ops
    stp     xzr, xzr, [x9]
    stp     xzr, xzr, [x9, #16]
    dmb     ishst
    ret

// Validate canonical outputs and an exact coherent MMU-authorized candidate.
// x0=platform, x1=MMU, x2=index -> x0=base, x1=0x200; else x1=0.
.type .Lvalidate_proof,%function
.Lvalidate_proof:
    mov     x14, x0
    mov     x15, x1
    mov     x16, x2
    cbz     x14, .Lproof_bad
    cbz     x15, .Lproof_bad
    cmp     x16, #K18_PLATFORM_MAX_VIRTIO
    b.hs    .Lproof_bad

    ldr     x9, [x14, #K18_PLATFORM_OUT_MAGIC]
    ldr     x10, =K18_PLATFORM_MAGIC
    cmp     x9, x10
    b.ne    .Lproof_bad
    ldr     w9, [x14, #K18_PLATFORM_OUT_VERSION]
    cmp     w9, #K18_PLATFORM_ABI_VERSION
    b.ne    .Lproof_bad
    ldr     w9, [x14, #K18_PLATFORM_OUT_STATUS]
    cbnz    w9, .Lproof_bad
    ldr     w9, [x14, #K18_PLATFORM_OUT_FLAGS]
    mov     w10, #(K18_PLATFORM_FLAG_CANDIDATES_VALID|K18_PLATFORM_FLAG_VIRTIO_RECORDED)
    and     w9, w9, w10
    cmp     w9, w10
    b.ne    .Lproof_bad
    ldr     w11, [x14, #K18_PLATFORM_OUT_VIRTIO_COUNT]
    cmp     w11, #K18_PLATFORM_MAX_VIRTIO
    b.hi    .Lproof_bad
    cmp     w16, w11
    b.hs    .Lproof_bad
    ldr     w12, [x14, #K18_PLATFORM_OUT_VIRTIO_COHERENT_MASK]
    mov     x13, #1
    lsl     x13, x13, x16
    tst     x12, x13
    b.eq    .Lproof_bad

    ldr     x9, [x15, #K18_MMU_OUT_MAGIC]
    ldr     x10, =K18_MMU_MAGIC
    cmp     x9, x10
    b.ne    .Lproof_bad
    ldr     w9, [x15, #K18_MMU_OUT_VERSION]
    cmp     w9, #K18_MMU_ABI_VERSION
    b.ne    .Lproof_bad
    ldr     w9, [x15, #K18_MMU_OUT_STATUS]
    cbnz    w9, .Lproof_bad
#ifdef K18_VMIO_HW_TEST_MODEL
    // RAM-only model hook: validate canonical records and the exact
    // coherent platform/MMU candidate pair without privileged MRS reads.
    ldr     w9, [x15, #K18_MMU_OUT_VIRTIO_COUNT]
    cmp     w9, w11
    b.ne    .Lproof_bad
    cmp     w16, w9
    b.hs    .Lproof_bad
    add     x9, x14, #K18_PLATFORM_OUT_VIRTIO_OFFSET
    add     x9, x9, x16, lsl #4
    ldp     x17, x13, [x9]
    add     x10, x15, #K18_MMU_OUT_VIRTIO_OFFSET
    add     x10, x10, x16, lsl #4
    ldp     x11, x12, [x10]
    cmp     x11, x17
    b.ne    .Lproof_bad
    cmp     x12, x13
    b.ne    .Lproof_bad
    cmp     x13, #K18_VMIO_HW_APERTURE
    b.ne    .Lproof_bad
    mov     x0, x17
    mov     x1, x13
    ret
#endif
    ldr     x9, [x15, #K18_MMU_OUT_TTBR0]
    cbz     x9, .Lproof_bad
    tst     x9, #(K18_MMU_PAGE_BYTES-1)
    b.ne    .Lproof_bad
    // Direct MMIO is valid only after the exact audited translation regime
    // has been installed. Mask TTBR0 ASID/CnP fields before comparing BADDR.
    mrs     x9, SCTLR_EL1
    tbz     x9, #0, .Lproof_bad
    mrs     x9, TCR_EL1
    ldr     x10, [x15, #K18_MMU_OUT_TCR]
    cmp     x9, x10
    b.ne    .Lproof_bad
    mrs     x9, MAIR_EL1
    ldr     x10, [x15, #K18_MMU_OUT_MAIR]
    cmp     x9, x10
    b.ne    .Lproof_bad
    mrs     x9, TTBR0_EL1
    lsl     x9, x9, #16
    lsr     x9, x9, #16
    lsr     x9, x9, #K18_MMU_PAGE_SHIFT
    lsl     x9, x9, #K18_MMU_PAGE_SHIFT
    ldr     x10, [x15, #K18_MMU_OUT_TTBR0]
    cmp     x9, x10
    b.ne    .Lproof_bad
    ldr     w9, [x15, #K18_MMU_OUT_TABLE_COUNT]
    cbz     w9, .Lproof_bad
    cmp     w9, #K18_MMU_MAX_TABLE_PAGES
    b.hi    .Lproof_bad
    ldr     w9, [x15, #K18_MMU_OUT_MAPPING_COUNT]
    cbz     w9, .Lproof_bad
    ldr     w9, [x15, #K18_MMU_OUT_AUTH_RECORD_VERSION]
    cmp     w9, #K18_MMU_AUTH_RECORD_VERSION
    b.ne    .Lproof_bad
    ldr     w9, [x15, #K18_MMU_OUT_VIRTIO_COUNT]
    cmp     w9, #K18_MMU_OUT_MAX_VIRTIO
    b.hi    .Lproof_bad
    cmp     w9, w11
    b.ne    .Lproof_bad
    cmp     w16, w9
    b.hs    .Lproof_bad

    add     x9, x14, #K18_PLATFORM_OUT_VIRTIO_OFFSET
    add     x9, x9, x16, lsl #4
    ldp     x17, x13, [x9]
    cmp     x13, #K18_VMIO_HW_APERTURE
    b.ne    .Lproof_bad
    tst     x17, #3
    b.ne    .Lproof_bad
    adds    x9, x17, x13
    b.cs    .Lproof_bad
    mov     x10, #1
    lsl     x10, x10, #K18_MMU_VA_BITS
    cmp     x9, x10
    b.hi    .Lproof_bad
    add     x10, x15, #K18_MMU_OUT_VIRTIO_OFFSET
    add     x10, x10, x16, lsl #4
    ldp     x11, x12, [x10]
    cmp     x11, x17
    b.ne    .Lproof_bad
    cmp     x12, x13
    b.ne    .Lproof_bad
    mov     x0, x17
    mov     x1, x13
    ret
.Lproof_bad:
    mov     x0, xzr
    mov     x1, xzr
    ret

// x0=backend context. Return x0=base, x1=1 only if the bound proof still holds.
.type .Lvalidate_context,%function
.Lvalidate_context:
#ifdef K18_VMIO_HW_TEST_MODEL
    adrp    x9, k18_vmio_hw_context
    add     x9, x9, :lo12:k18_vmio_hw_context
    cmp     x0, x9
    b.ne    .Lmodel_context_bad
    ldr     x10, [x9, #K18_VMIO_HW_CTX_MAGIC_OFF]
    ldr     x11, =K18_VMIO_HW_CTX_MAGIC
    cmp     x10, x11
    b.ne    .Lmodel_context_bad
    ldr     x0, [x9, #K18_VMIO_HW_CTX_BASE]
    ldr     w1, [x9, #K18_VMIO_HW_CTX_BYTES_OFF]
    ldr     x10, [x9, #K18_VMIO_HW_CTX_TRANSPORT]
    adrp    x11, k18_vmio_hw_transport_state
    add     x11, x11, :lo12:k18_vmio_hw_transport_state
    cmp     x10, x11
    b.ne    .Lmodel_context_bad
    ret
.Lmodel_context_bad:
    mov     x0, xzr
    mov     x1, xzr
    ret
#else
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x9, x0
    adrp    x10, k18_vmio_hw_context
    add     x10, x10, :lo12:k18_vmio_hw_context
    cmp     x9, x10
    b.ne    .Lcontext_bad
    ldr     x11, [x9, #K18_VMIO_HW_CTX_MAGIC_OFF]
    ldr     x12, =K18_VMIO_HW_CTX_MAGIC
    cmp     x11, x12
    b.ne    .Lcontext_bad
    ldr     x0, [x9, #K18_VMIO_HW_CTX_PLATFORM]
    adrp    x10, k18_platform_output
    add     x10, x10, :lo12:k18_platform_output
    cmp     x0, x10
    b.ne    .Lcontext_bad
    ldr     x1, [x9, #K18_VMIO_HW_CTX_MMU]
    adrp    x10, k18_mmu_output
    add     x10, x10, :lo12:k18_mmu_output
    cmp     x1, x10
    b.ne    .Lcontext_bad
    ldr     w2, [x9, #K18_VMIO_HW_CTX_CANDIDATE]
    bl      .Lvalidate_proof
    cbz     x1, .Lcontext_bad
    adrp    x9, k18_vmio_hw_context
    add     x9, x9, :lo12:k18_vmio_hw_context
    ldr     x10, [x9, #K18_VMIO_HW_CTX_TRANSPORT]
    adrp    x11, k18_vmio_hw_transport_state
    add     x11, x11, :lo12:k18_vmio_hw_transport_state
    cmp     x10, x11
    b.ne    .Lcontext_bad
    ldr     x10, [x9, #K18_VMIO_HW_CTX_BASE]
    cmp     x0, x10
    b.ne    .Lcontext_bad
    ldr     w10, [x9, #K18_VMIO_HW_CTX_BYTES_OFF]
    cmp     x1, x10
    b.ne    .Lcontext_bad
    mov     x1, #1
    ldp     x29, x30, [sp], #16
    ret
.Lcontext_bad:
    mov     x0, xzr
    mov     x1, xzr
    ldp     x29, x30, [sp], #16
    ret
#endif

.type .Lconfig_load,%function
.Lconfig_load:
#ifdef K18_VMIO_HW_TEST_MODEL
    stp     x19, x20, [sp, #-32]!
    str     x30, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    adrp    x9, k18_vmio_hw_model_read_count
    add     x9, x9, :lo12:k18_vmio_hw_model_read_count
    ldr     w10, [x9]
    add     w10, w10, #1
    str     w10, [x9]
    cmp     x20, #0x0fc
    b.ne    .Lmodel_config_static
    adrp    x9, k18_vmio_hw_model_generation_reads
    add     x9, x9, :lo12:k18_vmio_hw_model_generation_reads
    ldr     w10, [x9]
    add     w10, w10, #1
    str     w10, [x9]
    cmp     w10, #2
    b.ne    .Lmodel_config_static
    adrp    x9, k18_vmio_hw_model_generation_after
    add     x9, x9, :lo12:k18_vmio_hw_model_generation_after
    ldr     w0, [x9]
    b       .Lmodel_config_return
.Lmodel_config_static:
    ldr     w0, [x19, x20]
.Lmodel_config_return:
    mov     x1, xzr
    ldr     x30, [sp, #16]
    ldp     x19, x20, [sp], #32
    ret
#else
    dmb     oshld
    ldr     w0, [x0, x1]
    dmb     oshld
    mov     x1, xzr
    ret
#endif

// Read one aligned config-space word after the active proof and negotiated
// MAC feature have been revalidated. x0=platform, x1=MMU, x2=candidate,
// x3=0x0fc (generation) or aligned 0x100..0x1fc (device config).
// Return x0=status, x1=value. Device config is strictly read-only.
.global k18_virtio_mmio_hw_read_config
.type k18_virtio_mmio_hw_read_config,%function
k18_virtio_mmio_hw_read_config:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    cbz     x19, .Lconfig_bad
    cbz     x20, .Lconfig_bad
    cmp     x22, #0x0fc
    b.eq    .Lconfig_offset_ok
    tst     x22, #3
    b.ne    .Lconfig_bad
    cmp     x22, #0x100
    b.lo    .Lconfig_bad
    cmp     x22, #0x1fc
    b.hi    .Lconfig_bad
.Lconfig_offset_ok:
    adrp    x9, k18_platform_output
    add     x9, x9, :lo12:k18_platform_output
    cmp     x19, x9
    b.ne    .Lconfig_bad
    adrp    x9, k18_mmu_output
    add     x9, x9, :lo12:k18_mmu_output
    cmp     x20, x9
    b.ne    .Lconfig_bad
    adrp    x23, k18_vmio_hw_context
    add     x23, x23, :lo12:k18_vmio_hw_context
    ldr     x9, [x23, #K18_VMIO_HW_CTX_PLATFORM]
    cmp     x9, x19
    b.ne    .Lconfig_bad
    ldr     x9, [x23, #K18_VMIO_HW_CTX_MMU]
    cmp     x9, x20
    b.ne    .Lconfig_bad
    ldr     w9, [x23, #K18_VMIO_HW_CTX_CANDIDATE]
    cmp     w9, w21
    b.ne    .Lconfig_bad

    mov     x0, x23
    bl      .Lvalidate_context
    cbz     x1, .Lconfig_bad
    ldr     w9, [x23, #K18_VMIO_HW_CTX_BYTES_OFF]
    cmp     w9, #K18_VMIO_HW_APERTURE
    b.ne    .Lconfig_bad
    ldr     x9, [x23, #K18_VMIO_HW_CTX_TRANSPORT]
    cbz     x9, .Lconfig_bad
    adrp    x10, k18_vmio_hw_transport_state
    add     x10, x10, :lo12:k18_vmio_hw_transport_state
    cmp     x9, x10
    b.ne    .Lconfig_bad
    ldr     x10, [x9, #K18_VMIO_STATE_OPS]
    adrp    x11, k18_vmio_hw_ops
    add     x11, x11, :lo12:k18_vmio_hw_ops
    cmp     x10, x11
    b.ne    .Lconfig_bad
    ldr     x10, [x9, #K18_VMIO_STATE_PLATFORM_PROOF]
    cmp     x10, x19
    b.ne    .Lconfig_bad
    ldr     x10, [x9, #K18_VMIO_STATE_MMU_PROOF]
    cmp     x10, x20
    b.ne    .Lconfig_bad
    ldr     w10, [x9, #K18_VMIO_STATE_CANDIDATE]
    cmp     w10, w21
    b.ne    .Lconfig_bad
    ldr     x10, [x9, #K18_VMIO_STATE_APERTURE]
    cmp     x10, #K18_VMIO_HW_APERTURE
    b.ne    .Lconfig_bad
    ldr     w10, [x9, #K18_VMIO_STATE_STATUS]
    cmp     w10, #(K18_VMIO_STATUS_ACK | K18_VMIO_STATUS_DRIVER | K18_VMIO_STATUS_FEATURES_OK)
    b.eq    .Lconfig_status_ok
    cmp     w10, #(K18_VMIO_STATUS_ACK | K18_VMIO_STATUS_DRIVER | K18_VMIO_STATUS_FEATURES_OK | K18_VMIO_STATUS_DRIVER_OK)
    b.ne    .Lconfig_bad
.Lconfig_status_ok:
    ldr     w10, [x9, #K18_VMIO_STATE_FEATURES_LO]
    tst     w10, #K18_VMIO_NET_F_MAC
    b.eq    .Lconfig_bad
    // Revalidate the active proof immediately before the only device load.
    mov     x0, x23
    bl      .Lvalidate_context
    cbz     x1, .Lconfig_bad
    mov     x1, x22
    bl      .Lconfig_load
    cbnz    x1, .Lconfig_bad
    mov     x1, x0
    mov     x0, xzr
    b       .Lconfig_return
.Lconfig_bad:
    mov     x0, #K18_VMIO_HW_BIND_AUTH
    mov     x1, xzr
.Lconfig_return:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.size k18_virtio_mmio_hw_read_config, .-k18_virtio_mmio_hw_read_config

// Read and validate the six-byte virtio-net MAC under a stable config
// generation. x0=canonical platform, x1=canonical MMU, x2=candidate,
// x3=destination, x4=capacity. Return x0=status, x1=6 on success.
.global k18_virtio_mmio_hw_read_mac
.type k18_virtio_mmio_hw_read_mac,%function
k18_virtio_mmio_hw_read_mac:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    cbz     x22, .Lmac_bad
    cmp     x23, #6
    b.lo    .Lmac_bad
    tst     x22, #1
    b.ne    .Lmac_bad
    adds    x9, x22, #6
    b.cs    .Lmac_bad
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, #0x0fc
    bl      k18_virtio_mmio_hw_read_config
    cbnz    x0, .Lmac_bad
    mov     x24, x1
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, #0x100
    bl      k18_virtio_mmio_hw_read_config
    cbnz    x0, .Lmac_bad
    mov     x25, x1
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, #0x104
    bl      k18_virtio_mmio_hw_read_config
    cbnz    x0, .Lmac_bad
    mov     x26, x1
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, #0x0fc
    bl      k18_virtio_mmio_hw_read_config
    cbnz    x0, .Lmac_bad
    cmp     x1, x24
    b.ne    .Lmac_bad
    // Reject zero, multicast, and broadcast addresses. Locally administered
    // unicast addresses are allowed.
    and     w26, w26, #0xffff
    orr     w9, w25, w26
    cbz     w9, .Lmac_bad
    tst     w25, #1
    b.ne    .Lmac_bad
    mov     w9, #-1
    cmp     w25, w9
    b.ne    .Lmac_copy
    mov     w10, #0xffff
    cmp     w26, w10
    b.eq    .Lmac_bad
.Lmac_copy:
    str     w25, [x22]
    strh    w26, [x22, #4]
    mov     x0, xzr
    mov     x1, #6
    b       .Lmac_return
.Lmac_bad:
    mov     x0, #K18_VMIO_HW_BIND_AUTH
    mov     x1, xzr
.Lmac_return:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.size k18_virtio_mmio_hw_read_mac, .-k18_virtio_mmio_hw_read_mac

// MMIO read callback: x0=context, x1=offset -> x0=value,x1=0; error x1=1.
.global k18_virtio_mmio_hw_read32
.type k18_virtio_mmio_hw_read32,%function
k18_virtio_mmio_hw_read32:
    stp     x19, x20, [sp, #-32]!
    str     x30, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    tst     x20, #3
    b.ne    .Lread_bad
    cmp     x20, #(K18_VMIO_HW_APERTURE-4)
    b.hi    .Lread_bad
    cmp     w20, #K18_VMIO_REG_MAGIC
    b.eq    .Lread_allowed
    cmp     w20, #K18_VMIO_REG_VERSION
    b.eq    .Lread_allowed
    cmp     w20, #K18_VMIO_REG_DEVICE_ID
    b.eq    .Lread_allowed
    cmp     w20, #K18_VMIO_REG_VENDOR_ID
    b.eq    .Lread_allowed
    cmp     w20, #K18_VMIO_REG_DEVICE_FEATURES
    b.eq    .Lread_allowed
    cmp     w20, #K18_VMIO_REG_QUEUE_NUM_MAX
    b.eq    .Lread_allowed
    cmp     w20, #K18_VMIO_REG_QUEUE_READY
    b.eq    .Lread_allowed
    cmp     w20, #K18_VMIO_REG_STATUS
    b.ne    .Lread_bad
.Lread_allowed:
    mov     x0, x19
    bl      .Lvalidate_context
    cbz     x1, .Lread_bad
#ifdef K18_VMIO_HW_TEST_MODEL
    cmp     w20, #K18_VMIO_REG_QUEUE_READY
    b.ne    .Lread_model_normal
    adrp    x9, k18_vmio_hw_model_queue_selected
    add     x9, x9, :lo12:k18_vmio_hw_model_queue_selected
    ldr     w10, [x9]
    cmp     w10, #1
    b.hi    .Lread_bad
    adrp    x9, k18_vmio_hw_model_queue_ready
    add     x9, x9, :lo12:k18_vmio_hw_model_queue_ready
    ldr     w0, [x9, x10, lsl #2]
    mov     x1, xzr
    b       .Lread_return
.Lread_model_normal:
#endif
    mov     x9, x0
    dmb     osh
    ldr     w0, [x9, x20]
    dmb     osh
    mov     x1, xzr
    b       .Lread_return
.Lread_bad:
    mov     x0, xzr
    mov     x1, #1
.Lread_return:
    ldr     x30, [sp, #16]
    ldp     x19, x20, [sp], #32
    ret

// MMIO write callback: x0=context,x1=offset,x2=value -> x0=0; error x0=1.
.global k18_virtio_mmio_hw_write32
.type k18_virtio_mmio_hw_write32,%function
k18_virtio_mmio_hw_write32:
    stp     x19, x20, [sp, #-48]!
    stp     x21, x30, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    tst     x20, #3
    b.ne    .Lwrite_bad
    cmp     x20, #(K18_VMIO_HW_APERTURE-4)
    b.hi    .Lwrite_bad
    cmp     w20, #K18_VMIO_REG_DRIVER_FEATURES_SEL
    b.eq    .Lwrite_allowed
    cmp     w20, #K18_VMIO_REG_DRIVER_FEATURES
    b.eq    .Lwrite_allowed
    cmp     w20, #K18_VMIO_REG_DEVICE_FEATURES_SEL
    b.eq    .Lwrite_allowed
    cmp     w20, #K18_VMIO_REG_QUEUE_SEL
    b.eq    .Lwrite_allowed
    cmp     w20, #K18_VMIO_REG_QUEUE_NUM
    b.eq    .Lwrite_allowed
    cmp     w20, #K18_VMIO_REG_QUEUE_DESC_LOW
    b.eq    .Lwrite_allowed
    cmp     w20, #K18_VMIO_REG_QUEUE_DESC_HIGH
    b.eq    .Lwrite_allowed
    cmp     w20, #K18_VMIO_REG_QUEUE_AVAIL_LOW
    b.eq    .Lwrite_allowed
    cmp     w20, #K18_VMIO_REG_QUEUE_AVAIL_HIGH
    b.eq    .Lwrite_allowed
    cmp     w20, #K18_VMIO_REG_QUEUE_USED_LOW
    b.eq    .Lwrite_allowed
    cmp     w20, #K18_VMIO_REG_QUEUE_USED_HIGH
    b.eq    .Lwrite_allowed
    cmp     w20, #K18_VMIO_REG_QUEUE_READY
    b.eq    .Lwrite_allowed
    cmp     w20, #K18_VMIO_REG_QUEUE_NOTIFY
    b.eq    .Lwrite_allowed
    cmp     w20, #K18_VMIO_REG_STATUS
    b.ne    .Lwrite_bad
.Lwrite_allowed:
    mov     x0, x19
    bl      .Lvalidate_context
    cbz     x1, .Lwrite_bad
#ifdef K18_VMIO_HW_TEST_MODEL
    cmp     w20, #K18_VMIO_REG_STATUS
    b.ne    .Lwrite_model_check_notify
    cbnz    w21, .Lwrite_model_check_notify
    adrp    x9, k18_vmio_hw_model_reset_stuck
    add     x9, x9, :lo12:k18_vmio_hw_model_reset_stuck
    ldr     w10, [x9]
    cbnz    w10, .Lwrite_model_ignore_reset
    // Complete the modeled device reset before publishing STATUS=0.
    adrp    x9, k18_vmio_hw_model_queue_ready
    add     x9, x9, :lo12:k18_vmio_hw_model_queue_ready
    stp     wzr, wzr, [x9]
    b       .Lwrite_model_done
.Lwrite_model_check_notify:
    cmp     w20, #K18_VMIO_REG_QUEUE_NOTIFY
    b.ne    .Lwrite_model_not_notify
    adrp    x9, k18_vmio_hw_model_notify_count
    add     x9, x9, :lo12:k18_vmio_hw_model_notify_count
    ldr     w10, [x9]
    add     w10, w10, #1
    str     w10, [x9]
    b       .Lwrite_model_done
.Lwrite_model_not_notify:
    cmp     w20, #K18_VMIO_REG_QUEUE_SEL
    b.ne    .Lwrite_model_ready
    adrp    x9, k18_vmio_hw_model_queue_selected
    add     x9, x9, :lo12:k18_vmio_hw_model_queue_selected
    str     w21, [x9]
    b       .Lwrite_model_done
.Lwrite_model_ready:
    cmp     w20, #K18_VMIO_REG_QUEUE_READY
    b.ne    .Lwrite_model_done
    adrp    x9, k18_vmio_hw_model_queue_selected
    add     x9, x9, :lo12:k18_vmio_hw_model_queue_selected
    ldr     w10, [x9]
    cmp     w10, #1
    b.hi    .Lwrite_bad
    adrp    x9, k18_vmio_hw_model_queue_ready
    add     x9, x9, :lo12:k18_vmio_hw_model_queue_ready
    str     w21, [x9, x10, lsl #2]
    b       .Lwrite_model_done
.Lwrite_model_done:
#endif
    dmb     osh
    str     w21, [x0, x20]
    dmb     osh
    mov     x0, xzr
    b       .Lwrite_return
#ifdef K18_VMIO_HW_TEST_MODEL
.Lwrite_model_ignore_reset:
    mov     x0, xzr
    b       .Lwrite_return
#endif
.Lwrite_bad:
    mov     x0, #1
.Lwrite_return:
    ldp     x21, x30, [sp, #16]
    ldp     x19, x20, [sp], #48
    ret

// Counter callback: the timer is architected and read-only.
.global k18_virtio_mmio_hw_counter
.type k18_virtio_mmio_hw_counter,%function
k18_virtio_mmio_hw_counter:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      .Lvalidate_context
    cbz     x1, .Lcounter_bad
    bl      k18_clock_read
    mov     x1, xzr
    ldp     x29, x30, [sp], #16
    ret
.Lcounter_bad:
    mov     x0, xzr
    mov     x1, #1
    ldp     x29, x30, [sp], #16
    ret

.section .bss,"aw",%nobits
.balign 16
.global k18_vmio_hw_transport_state
k18_vmio_hw_transport_state:
    .zero K18_VMIO_STATE_BYTES
.balign 16
.global k18_vmio_hw_context
k18_vmio_hw_context:
    .zero K18_VMIO_HW_CTX_BYTES
.balign 8
.global k18_vmio_hw_ops
k18_vmio_hw_ops:
    .zero K18_VMIO_OPS_BYTES
#ifdef K18_VMIO_HW_TEST_MODEL
.balign 4
.global k18_vmio_hw_model_queue_selected
k18_vmio_hw_model_queue_selected: .zero 4
.global k18_vmio_hw_model_queue_ready
k18_vmio_hw_model_queue_ready: .zero 8
.global k18_vmio_hw_model_notify_count
k18_vmio_hw_model_notify_count: .zero 4
.global k18_vmio_hw_model_reset_stuck
k18_vmio_hw_model_reset_stuck: .zero 4
#endif

.section .note.GNU-stack,"",%progbits
