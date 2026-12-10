// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
#include "boot_abi.inc"
#include "phase2_fdt_abi.inc"
#include "phase2_platform_abi.inc"

// Bounded Phase 2 platform discovery.
// x0 = validated FDT workspace, x1 = boot_info v1, x2 = output record.
// It emits a partial record only after PL011 candidate and map validation.
// This routine never touches a device and never treats unclassified addresses
// as MMIO. Full platform activation remains unsupported until remaining
// virtio, memory, and reservation checks are integrated.
    .text
    .p2align 2
    .globl k18_platform_discover
    .type k18_platform_discover,%function
k18_platform_discover:
    cbz     x2, .Largument
    tst     x2, #7
    b.ne    .Largument
    adds    x9, x2, #K18_PLATFORM_OUT_BYTES
    b.cs    .Largument
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x2, [sp, #16]
    // Clear output first so all error returns have no usable device data.
    mov     x9, x2
    mov     x10, #(K18_PLATFORM_OUT_BYTES/16)
.Lclear_output:
    stp     xzr, xzr, [x9], #16
    subs    x10, x10, #1
    b.ne    .Lclear_output
    ldr     x9, =K18_PLATFORM_MAGIC
    str     x9, [x2, #K18_PLATFORM_OUT_MAGIC]
    mov     w9, #K18_PLATFORM_ABI_VERSION
    str     w9, [x2, #K18_PLATFORM_OUT_VERSION]
    cbz     x1, .Lboot_info
    tst     x1, #(BOOT_INFO_ALIGN-1)
    b.ne    .Lboot_info
    ldr     x9, [x1, #MAGIC_OFFSET]
    ldr     x10, =BOOT_INFO_MAGIC
    cmp     x9, x10
    b.ne    .Lboot_info
    ldr     w9, [x1, #VERSION_OFFSET]
    cmp     w9, #BOOT_INFO_VERSION
    b.ne    .Lboot_info
    ldr     w9, [x1, #SIZE_OFFSET]
    cmp     w9, #BOOT_INFO_SIZE
    b.ne    .Lboot_info

    // Missing FDT is a normal AAVMF profile observation, but a hard Phase 2
    // activation failure. Do not fall back to a guessed physical address.
    ldr     x9, [x1, #FDT_OFFSET]
    ldr     x10, [x1, #FDT_BYTES_OFFSET]
    cbz     x9, .Lfdt_missing
    cbz     x10, .Lfdt_missing
    cmp     x10, #40
    b.lo    .Lfdt_invalid
    cmp     x10, #K18_FDT_MAX_BYTES
    b.hi    .Lfdt_limit
    tst     x9, #7
    b.ne    .Lfdt_invalid
    adds    x11, x9, x10
    b.cs    .Lfdt_invalid
    cbz     x0, .Lfdt_invalid
    tst     x0, #7
    b.ne    .Lfdt_invalid
    ldr     w11, [x0, #K18_FDT_WS_MAGIC]
    ldr     w12, =K18_FDT_MAGIC
    cmp     w11, w12
    b.ne    .Lfdt_invalid
    ldr     w11, [x0, #K18_FDT_WS_VERSION]
    cmp     w11, #K18_FDT_ABI_VERSION
    b.ne    .Lfdt_invalid

    // Validate final-map envelope before candidate lookups. Even a valid FDT
    // cannot authorize a device until the full map can be safely scanned.
    ldr     x9, [x1, #MEMORY_MAP_OFFSET]
    ldr     x10, [x1, #MEMORY_MAP_BYTES_OFFSET]
    ldr     x11, [x1, #DESCRIPTOR_BYTES_OFFSET]
    ldr     w12, [x1, #DESCRIPTOR_VERSION_OFFSET]
    cbz     x9, .Lmap_invalid
    tst     x9, #7
    b.ne    .Lmap_invalid
    cmp     x10, #40
    b.lo    .Lmap_invalid
    cmp     x10, #1048576
    b.hi    .Lmap_invalid
    adds    x13, x9, x10
    b.cs    .Lmap_invalid
    cmp     x11, #40
    b.lo    .Lmap_invalid
    tst     x11, #7
    b.ne    .Lmap_invalid
    cmp     x11, x10
    b.hi    .Lmap_invalid
    udiv    x13, x10, x11
    msub    x14, x13, x11, x10
    cbnz    x14, .Lmap_invalid
    cbz     x13, .Lmap_invalid
    cmp     w12, #1
    b.ne    .Lmap_invalid
    bl      .Ldiscover_candidates
    mov     w9, w0
    b       .Lreturn
.Largument:
    mov     x0, #K18_PLATFORM_STATUS_ARGUMENT
    ret
.Lboot_info:
    mov     w9, #K18_PLATFORM_STATUS_BOOT_INFO
    b       .Lreturn
.Lfdt_missing:
    mov     w9, #K18_PLATFORM_STATUS_FDT_MISSING
    b       .Lreturn
.Lfdt_limit:
    mov     w9, #K18_PLATFORM_STATUS_FDT_LIMIT
    b       .Lreturn
.Lfdt_invalid:
    mov     w9, #K18_PLATFORM_STATUS_FDT_INVALID
    b       .Lreturn
.Lmap_invalid:
    mov     w9, #K18_PLATFORM_STATUS_MAP_INVALID
.Lreturn:
    cbz     w9, .Lreturn_store_status
    // Candidate outputs are only consumable after complete successful discovery.
    // Erase any tentative virtio/reservation rows after a later validation fails.
    ldr     x2, [sp, #16]
    add     x2, x2, #16
    mov     x10, #((K18_PLATFORM_OUT_BYTES-16)/16)
.Lclear_failed_output:
    stp     xzr, xzr, [x2], #16
    subs    x10, x10, #1
    b.ne    .Lclear_failed_output
.Lreturn_store_status:
    ldr     x2, [sp, #16]
    str     w9, [x2, #K18_PLATFORM_OUT_STATUS]
    mov     x0, x9
    ldp     x29, x30, [sp], #32
    ret

// Resolve the enabled PL011 candidate and prove its rounded page against the
// full descriptor array. Work on the parsed table; never read device MMIO.
.Ldiscover_candidates:
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                      // FDT workspace
    mov     x20, x1                      // boot_info
    mov     x21, x2                      // output
    ldr     x22, [x20, #FDT_OFFSET]      // validated read-only FDT base
    ldr     w23, [x19, #K18_FDT_WS_NODE_COUNT]
    cbz     w23, .Ldiscover_bad_fdt
    // Require the measured singleton QEMU virt compatible value.
    mov     x0, x19
    mov     w1, #0
    mov     x2, x22
    adr     x3, .Lcompatible_name
    mov     w4, #10
    bl      .Lfind_property
    cmp     w1, #1
    b.ne    .Ldiscover_unsupported
    ldr     w9, [x0, #K18_FDT_PROPERTY_LENGTH]
    cmp     w9, #17
    b.ne    .Ldiscover_unsupported
    mov     x0, x19
    mov     w1, #0
    mov     x2, x22
    adr     x3, .Llinux_dummy_virt
    mov     w4, #16
    bl      .Lhas_compatible
    cmp     w0, #2
    b.eq    .Ldiscover_bad_fdt
    cbz     w0, .Ldiscover_unsupported
    // The bounded QEMU profile accepts one- or two-cell root values.
    mov     x0, x19
    mov     w1, #0
    mov     x2, x22
    adr     x3, .Laddress_cells_name
    mov     w4, #14
    bl      .Lfind_property
    cmp     w1, #1
    b.ne    .Ldiscover_unsupported
    ldr     w9, [x0, #K18_FDT_PROPERTY_LENGTH]
    cmp     w9, #4
    b.ne    .Ldiscover_bad_fdt
    ldr     w9, [x0, #K18_FDT_PROPERTY_VALUE_OFFSET]
    add     x9, x22, x9
    ldr     w10, [x9]
    rev     w10, w10
    cmp     w10, #1
    b.eq    .Laddress_cells_valid
    cmp     w10, #2
    b.ne    .Ldiscover_unsupported
.Laddress_cells_valid:
    str     w10, [sp, #96]
    mov     x0, x19
    mov     w1, #0
    mov     x2, x22
    adr     x3, .Lsize_cells_name
    mov     w4, #11
    bl      .Lfind_property
    cmp     w1, #1
    b.ne    .Ldiscover_unsupported
    ldr     w9, [x0, #K18_FDT_PROPERTY_LENGTH]
    cmp     w9, #4
    b.ne    .Ldiscover_bad_fdt
    ldr     w9, [x0, #K18_FDT_PROPERTY_VALUE_OFFSET]
    add     x9, x22, x9
    ldr     w10, [x9]
    rev     w10, w10
    cmp     w10, #1
    b.eq    .Lsize_cells_valid
    cmp     w10, #2
    b.ne    .Ldiscover_unsupported
.Lsize_cells_valid:
    str     w10, [sp, #100]
    mov     w24, #0                      // enabled PL011 matches
    mov     w25, #0                      // selected node index
    mov     w26, #0                      // current node index
.Lnode_loop:
    cmp     w26, w23
    b.hs    .Lnode_done
    mov     x0, x19
    mov     w1, w26
    mov     x2, x22
    adr     x3, .Lpl011_compatible
    mov     w4, #9
    bl      .Lhas_compatible
    cmp     w0, #2
    b.eq    .Ldiscover_bad_fdt
    cmp     w0, #1
    b.eq    .Lpl011_candidate
    mov     x0, x19
    mov     w1, w26
    mov     x2, x22
    adr     x3, .Lvirtio_compatible
    mov     w4, #11
    bl      .Lhas_compatible
    cmp     w0, #2
    b.eq    .Ldiscover_bad_fdt
    cmp     w0, #1
    b.eq    .Lvirtio_candidate
    mov     x0, x19
    mov     w1, w26
    mov     x2, x22
    adr     x3, .Ltimer_compatible
    mov     w4, #15
    bl      .Lhas_compatible
    cmp     w0, #2
    b.eq    .Ldiscover_bad_fdt
    cmp     w0, #1
    b.eq    .Ltimer_candidate
    b       .Lnode_next
.Lpl011_candidate:
    mov     x0, x19
    mov     w1, w26
    mov     x2, x22
    bl      .Lnode_enabled
    cmp     w0, #2
    b.eq    .Ldiscover_bad_fdt
    cbz     w0, .Lnode_next
    add     w24, w24, #1
    mov     w25, w26
    b       .Lnode_next
.Lvirtio_candidate:
    mov     x0, x19
    mov     w1, w26
    mov     x2, x22
    bl      .Lnode_enabled
    cmp     w0, #2
    b.eq    .Ldiscover_bad_fdt
    cbz     w0, .Lnode_next
    // DMA coherency is a separate bounded proof over this candidate's own
    // parent chain. An absent/noncoherent declaration leaves its mask bit
    // clear; it never blocks read-only platform discovery by itself.
    mov     x0, x19
    mov     w1, w26
    mov     x2, x22
    bl      .Lnode_dma_coherent
    cmp     w0, #2
    b.eq    .Ldiscover_bad_fdt
    str     w0, [sp, #124]
    mov     x0, x19
    mov     w1, w26
    mov     x2, x22
    ldr     w3, [sp, #96]
    ldr     w4, [sp, #100]
    bl      .Lvalidate_device_bus
    cmp     w0, #2
    b.eq    .Ldiscover_bad_fdt
    cbnz    w0, .Ldiscover_unsupported
    str     w1, [sp, #116]
    str     w2, [sp, #120]
    ldr     w9, [x21, #K18_PLATFORM_OUT_VIRTIO_COUNT]
    cmp     w9, #K18_PLATFORM_MAX_VIRTIO
    b.hs    .Ldiscover_unsupported
    ldr     w10, [sp, #124]
    cbz     w10, .Lvirtio_coherent_bit_done
    ldr     x11, [x21, #K18_PLATFORM_OUT_VIRTIO_COHERENT_MASK]
    mov     x12, #1
    lsl     x12, x12, x9
    orr     x11, x11, x12
    str     x11, [x21, #K18_PLATFORM_OUT_VIRTIO_COHERENT_MASK]
.Lvirtio_coherent_bit_done:
    add     x3, x21, #K18_PLATFORM_OUT_VIRTIO_OFFSET
    add     x3, x3, x9, lsl #4
    mov     x27, x3
    mov     x0, x19
    mov     w1, w26
    mov     x2, x22
    ldr     w4, [sp, #116]
    ldr     w5, [sp, #120]
    bl      .Lread_reg_tuple
    cbnz    w0, .Ldiscover_bad_fdt
    mov     x3, x27
    ldr     x10, [x3]
    ldr     x11, [x3, #8]
    adds    x12, x10, x11
    b.cs    .Ldiscover_bad_fdt
    // Keep candidate addresses inside the supported 39-bit physical/VA
    // aperture before retaining them for later EFI-map authorization.
    lsr     x13, x12, #39
    cbnz    x13, .Ldiscover_unsupported
    cmp     x11, #0x200
    b.ne    .Ldiscover_unsupported
    mov     x0, x19
    mov     w1, w26
    mov     x2, x22
    bl      .Lvalid_interrupts
    cbnz    w0, .Ldiscover_bad_fdt
    // The interrupt helper may clobber caller-saved registers; reload the
    // candidate interval before comparing it against prior virtio windows.
    mov     x3, x27
    ldr     x10, [x3]
    ldr     x11, [x3, #8]
    adds    x12, x10, x11
    b.cs    .Ldiscover_bad_fdt
    // Reject duplicate or overlapping virtio windows.
    ldr     w14, [x21, #K18_PLATFORM_OUT_VIRTIO_COUNT]
    add     x15, x21, #K18_PLATFORM_OUT_VIRTIO_OFFSET
    mov     x16, #0
.Lvirtio_overlap_loop:
    cmp     x16, x14
    b.hs    .Lvirtio_overlap_done
    add     x17, x15, x16, lsl #4
    ldr     x0, [x17]
    ldr     x1, [x17, #8]
    adds    x2, x0, x1
    b.cs    .Ldiscover_bad_fdt
    cmp     x10, x2
    b.hs    .Lvirtio_overlap_next
    cmp     x0, x12
    b.lo    .Ldiscover_unsupported
.Lvirtio_overlap_next:
    add     x16, x16, #1
    b       .Lvirtio_overlap_loop
.Lvirtio_overlap_done:
    add     w9, w14, #1
    str     w9, [x21, #K18_PLATFORM_OUT_VIRTIO_COUNT]
    b       .Lnode_next
.Ltimer_candidate:
    mov     x0, x19
    mov     w1, w26
    mov     x2, x22
    bl      .Lnode_enabled
    cmp     w0, #2
    b.eq    .Ldiscover_bad_fdt
    cbz     w0, .Lnode_next
    ldr     w9, [x21, #K18_PLATFORM_OUT_TIMER_NODE]
    cbnz    w9, .Ldiscover_unsupported
    add     w9, w26, #1
    str     w9, [x21, #K18_PLATFORM_OUT_TIMER_NODE]
    b       .Lnode_next
.Lnode_next:
    add     w26, w26, #1
    b       .Lnode_loop
.Lnode_done:
    // /memory is cross-check data only. Require one bounded tuple fully
    // represented by EFI RAM descriptors; it never authorizes allocation.
    mov     x0, x19
    mov     x1, x22
    mov     x2, x20
    mov     x3, x21
    ldr     w4, [sp, #96]
    ldr     w5, [sp, #100]
    bl      .Lvalidate_memory
    cbnz    w0, .Ldiscover_return
    mov     x0, x19
    mov     x1, x22
    mov     x2, x21
    ldr     w3, [sp, #96]
    ldr     w4, [sp, #100]
    bl      .Lvalidate_reservations
    cbnz    w0, .Ldiscover_return
    cmp     w24, #1
    b.ne    .Ldiscover_unsupported
    mov     x0, x19
    mov     w1, w25
    mov     x2, x22
    ldr     w3, [sp, #96]
    ldr     w4, [sp, #100]
    bl      .Lvalidate_device_bus
    cmp     w0, #2
    b.eq    .Ldiscover_bad_fdt
    cbnz    w0, .Ldiscover_unsupported
    str     w1, [sp, #116]
    str     w2, [sp, #120]
    mov     x0, x19
    mov     w1, w25
    mov     x2, x22
    add     x3, sp, #104
    ldr     w4, [sp, #116]
    ldr     w5, [sp, #120]
    bl      .Lread_reg_tuple
    cbnz    w0, .Ldiscover_bad_fdt
    ldr     x25, [sp, #104]
    ldr     x26, [sp, #112]
    cmp     x26, #0x1000
    b.lo    .Ldiscover_bad_fdt
    add     x14, x25, x26
    and     x27, x25, #0xfffffffffffff000
    adds    x28, x14, #4095
    b.cs    .Ldiscover_bad_fdt
    and     x28, x28, #0xfffffffffffff000
    // The UART and virtio record-only windows must not overlap.
    ldr     w15, [x21, #K18_PLATFORM_OUT_VIRTIO_COUNT]
    add     x16, x21, #K18_PLATFORM_OUT_VIRTIO_OFFSET
    mov     x17, #0
.Luart_virtio_overlap:
    cmp     x17, x15
    b.hs    .Luart_virtio_overlap_done
    add     x9, x16, x17, lsl #4
    ldr     x10, [x9]
    ldr     x11, [x9, #8]
    adds    x12, x10, x11
    b.cs    .Ldiscover_bad_fdt
    cmp     x27, x12
    b.hs    .Luart_virtio_next
    cmp     x10, x28
    b.lo    .Ldiscover_unsupported
.Luart_virtio_next:
    add     x17, x17, #1
    b       .Luart_virtio_overlap
.Luart_virtio_overlap_done:
    mov     x0, x25
    mov     x1, x26
    mov     x2, x20
    bl      .Lprove_uart_range
    cbnz    w0, .Ldiscover_mmio_blocked
    str     x25, [x21, #K18_PLATFORM_OUT_UART_BASE]
    str     x26, [x21, #K18_PLATFORM_OUT_UART_BYTES]
    // Parse the enabled affinity table before validating the GIC PPI mask.
    // QEMU encodes its active CPU set in the PPI flags' upper byte.
    mov     x0, x19
    mov     x1, x22
    mov     x2, x21
    bl      .Ldiscover_smp
    cmp     w0, #2
    b.eq    .Ldiscover_bad_fdt
    cbnz    w0, .Ldiscover_unsupported
    mov     x0, x19
    mov     x1, x22
    mov     x2, x20
    mov     x3, x21
    bl      .Ldiscover_gic_timer
    cbz     w0, .Lgic_timer_discovery_ok
    b       .Ldiscover_return
.Lgic_timer_discovery_ok:
    mov     w9, #K18_PLATFORM_FLAG_CANDIDATES_VALID
    orr     w9, w9, #K18_PLATFORM_FLAG_UART_AUTHORIZED
    ldr     w10, [x21, #K18_PLATFORM_OUT_VIRTIO_COUNT]
    cbz     w10, .Lplatform_gic_flag
    orr     w9, w9, #K18_PLATFORM_FLAG_VIRTIO_RECORDED
.Lplatform_gic_flag:
    add     x10, x21, #K18_PLATFORM_OUT_GIC_OFFSET
    ldr     w11, [x10, #K18_PLATFORM_GIC_VERSION]
    cmp     w11, #2
    b.ne    .Lplatform_flags_ready
    orr     w9, w9, #K18_PLATFORM_FLAG_GIC_AUTHORIZED
.Lplatform_flags_ready:
    str     w9, [x21, #K18_PLATFORM_OUT_FLAGS]
    mov     w0, #K18_PLATFORM_STATUS_OK
    b       .Ldiscover_return
.Ldiscover_bad_fdt:
    mov     w0, #K18_PLATFORM_STATUS_FDT_INVALID
    b       .Ldiscover_return
.Ldiscover_unsupported:
    mov     w0, #K18_PLATFORM_STATUS_UNSUPPORTED
    b       .Ldiscover_return
.Ldiscover_mmio_blocked:
    mov     w0, #K18_PLATFORM_STATUS_MMIO_UNPROVEN
.Ldiscover_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret

// Authorize the strict QEMU GICv2/timer relationship. x0=workspace,x1=FDT,
// x2=boot_info,x3=platform output. A missing timer keeps the legacy
// CPU0-only profile; when a timer exists, every GIC/timer check is required.
// Returns a K18_PLATFORM_STATUS_* value and publishes the GIC record only
// after both windows have passed the full EFI type-11 page coverage proof.
.Ldiscover_gic_timer:
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                    // validated FDT workspace
    mov     x20, x1                    // read-only FDT blob
    mov     x21, x2                    // EFI map boot_info
    mov     x22, x3                    // platform output
    ldr     w25, [x22, #K18_PLATFORM_OUT_TIMER_NODE]
    cbz     w25, .Lgictimer_ok
    sub     w25, w25, #1               // timer node index
    ldr     w23, [x19, #K18_FDT_WS_NODE_COUNT]
    cmp     w25, w23
    b.hs    .Lgictimer_bad_fdt
    add     x9, x19, #K18_FDT_WS_NODES_OFFSET_VALUE
    add     x9, x9, x25, lsl #5
    ldr     w10, [x9, #K18_FDT_NODE_PARENT]
    cbnz    w10, .Lgictimer_unsupported

    // The pinned runtime supports exactly one enabled interrupt controller,
    // and it must be the QEMU GICv2 root device.
    mov     w24, #-1                   // selected GIC node
    mov     w26, wzr                   // enabled controller count
    mov     w27, #1
.Lgictimer_controller_scan:
    cmp     w27, w23
    b.hs    .Lgictimer_controller_done
    mov     x0, x19
    mov     w1, w27
    mov     x2, x20
    adr     x3, .Linterrupt_controller_name
    mov     w4, #20
    bl      .Lfind_property
    cmp     w1, #2
    b.eq    .Lgictimer_bad_fdt
    cbz     w1, .Lgictimer_controller_next
    ldr     w9, [x0, #K18_FDT_PROPERTY_LENGTH]
    cbnz    w9, .Lgictimer_bad_fdt
    mov     x0, x19
    mov     w1, w27
    mov     x2, x20
    bl      .Lnode_enabled
    cmp     w0, #2
    b.eq    .Lgictimer_bad_fdt
    cbz     w0, .Lgictimer_controller_next
    add     w26, w26, #1
    cmp     w26, #1
    b.ne    .Lgictimer_unsupported
    add     x9, x19, #K18_FDT_WS_NODES_OFFSET_VALUE
    add     x9, x9, x27, lsl #5
    ldr     w10, [x9, #K18_FDT_NODE_PARENT]
    cbnz    w10, .Lgictimer_unsupported
    mov     x0, x19
    mov     w1, w27
    mov     x2, x20
    adr     x3, .Lgicv2_compatible
    mov     w4, #18
    bl      .Lhas_compatible
    cmp     w0, #2
    b.eq    .Lgictimer_bad_fdt
    cbz     w0, .Lgictimer_unsupported
    mov     w24, w27
.Lgictimer_controller_next:
    add     w27, w27, #1
    b       .Lgictimer_controller_scan
.Lgictimer_controller_done:
    cmp     w26, #1
    b.ne    .Lgictimer_unsupported

    // Validate the GIC's 3-cell interrupt binding and nonzero unique phandle.
    mov     x0, x19
    mov     w1, w24
    mov     x2, x20
    adr     x3, .Linterrupt_cells_name
    mov     w4, #16
    bl      .Lfind_property
    cmp     w1, #1
    b.ne    .Lgictimer_bad_fdt
    ldr     w9, [x0, #K18_FDT_PROPERTY_LENGTH]
    cmp     w9, #4
    b.ne    .Lgictimer_bad_fdt
    ldr     w9, [x0, #K18_FDT_PROPERTY_VALUE_OFFSET]
    add     x9, x20, x9
    ldr     w10, [x9]
    rev     w10, w10
    cmp     w10, #3
    b.ne    .Lgictimer_unsupported
    mov     x0, x19
    mov     w1, w24
    mov     x2, x20
    adr     x3, .Lphandle_name
    mov     w4, #7
    bl      .Lfind_property
    cmp     w1, #1
    b.ne    .Lgictimer_bad_fdt
    ldr     w9, [x0, #K18_FDT_PROPERTY_LENGTH]
    cmp     w9, #4
    b.ne    .Lgictimer_bad_fdt
    ldr     w9, [x0, #K18_FDT_PROPERTY_VALUE_OFFSET]
    add     x9, x20, x9
    ldr     w28, [x9]
    rev     w28, w28
    cbz     w28, .Lgictimer_bad_fdt
    str     w28, [sp, #96]

    // If linux,phandle is present it must agree with phandle.
    mov     x0, x19
    mov     w1, w24
    mov     x2, x20
    adr     x3, .Llinux_phandle_name
    mov     w4, #13
    bl      .Lfind_property
    cmp     w1, #2
    b.eq    .Lgictimer_bad_fdt
    cbz     w1, .Lgictimer_phandle_unique
    ldr     w9, [x0, #K18_FDT_PROPERTY_LENGTH]
    cmp     w9, #4
    b.ne    .Lgictimer_bad_fdt
    ldr     w9, [x0, #K18_FDT_PROPERTY_VALUE_OFFSET]
    add     x9, x20, x9
    ldr     w10, [x9]
    rev     w10, w10
    ldr     w11, [sp, #96]
    cmp     w10, w11
    b.ne    .Lgictimer_bad_fdt
.Lgictimer_phandle_unique:
    mov     w27, wzr
.Lgictimer_phandle_scan:
    cmp     w27, w23
    b.hs    .Lgictimer_gic_ranges
    mov     x0, x19
    mov     w1, w27
    mov     x2, x20
    adr     x3, .Lphandle_name
    mov     w4, #7
    bl      .Lfind_property
    cmp     w1, #2
    b.eq    .Lgictimer_bad_fdt
    cbz     w1, .Lgictimer_linux_phandle_scan
    ldr     w9, [x0, #K18_FDT_PROPERTY_LENGTH]
    cmp     w9, #4
    b.ne    .Lgictimer_bad_fdt
    ldr     w9, [x0, #K18_FDT_PROPERTY_VALUE_OFFSET]
    add     x9, x20, x9
    ldr     w10, [x9]
    rev     w10, w10
    cmp     w10, #0
    b.eq    .Lgictimer_linux_phandle_scan
    ldr     w11, [sp, #96]
    cmp     w10, w11
    b.ne    .Lgictimer_linux_phandle_scan
    cmp     w27, w24
    b.ne    .Lgictimer_bad_fdt
.Lgictimer_linux_phandle_scan:
    mov     x0, x19
    mov     w1, w27
    mov     x2, x20
    adr     x3, .Llinux_phandle_name
    mov     w4, #13
    bl      .Lfind_property
    cmp     w1, #2
    b.eq    .Lgictimer_bad_fdt
    cbz     w1, .Lgictimer_phandle_next
    ldr     w9, [x0, #K18_FDT_PROPERTY_LENGTH]
    cmp     w9, #4
    b.ne    .Lgictimer_bad_fdt
    ldr     w9, [x0, #K18_FDT_PROPERTY_VALUE_OFFSET]
    add     x9, x20, x9
    ldr     w10, [x9]
    rev     w10, w10
    ldr     w11, [sp, #96]
    cmp     w10, w11
    b.ne    .Lgictimer_phandle_next
    cmp     w27, w24
    b.ne    .Lgictimer_bad_fdt
.Lgictimer_phandle_next:
    add     w27, w27, #1
    b       .Lgictimer_phandle_scan

.Lgictimer_gic_ranges:
    // No transparent bus hierarchy is accepted for the interrupt controller.
    mov     x0, x19
    mov     w1, w24
    mov     x2, x20
    mov     w3, #2
    mov     w4, #2
    bl      .Lvalidate_device_bus
    cmp     w0, #2
    b.eq    .Lgictimer_bad_fdt
    cbnz    w0, .Lgictimer_unsupported
    cmp     w1, #2
    b.ne    .Lgictimer_unsupported
    cmp     w2, #2
    b.ne    .Lgictimer_unsupported
    mov     x0, x19
    mov     w1, w24
    mov     x2, x20
    add     x3, sp, #112
    mov     w4, #2
    mov     w5, #2
    bl      .Lread_two_reg_tuples
    cbnz    w0, .Lgictimer_bad_fdt
    // GICD and GICC are page-aligned, bounded, non-overlapping windows in the
    // supported VA/PA aperture. The product only uses standard low registers.
    ldp     x9, x10, [sp, #112]
    ldp     x11, x12, [sp, #128]
    cbz     x10, .Lgictimer_bad_fdt
    cbz     x12, .Lgictimer_bad_fdt
    tst     x9, #0xfff
    b.ne    .Lgictimer_unsupported
    tst     x10, #0xfff
    b.ne    .Lgictimer_unsupported
    tst     x11, #0xfff
    b.ne    .Lgictimer_unsupported
    tst     x12, #0xfff
    b.ne    .Lgictimer_unsupported
    cmp     x10, #0x1000
    b.lo    .Lgictimer_unsupported
    cmp     x10, #0x100000
    b.hi    .Lgictimer_unsupported
    cmp     x12, #0x1000
    b.lo    .Lgictimer_unsupported
    cmp     x12, #0x100000
    b.hi    .Lgictimer_unsupported
    adds    x13, x9, x10
    b.cs    .Lgictimer_bad_fdt
    adds    x14, x11, x12
    b.cs    .Lgictimer_bad_fdt
    lsr     x15, x13, #39
    cbnz    x15, .Lgictimer_unsupported
    lsr     x15, x14, #39
    cbnz    x15, .Lgictimer_unsupported
    cmp     x13, x11
    b.ls    .Lgictimer_gic_exact_disjoint
    cmp     x14, x9
    b.ls    .Lgictimer_gic_exact_disjoint
    b       .Lgictimer_unsupported
.Lgictimer_gic_exact_disjoint:
    // Rounded GIC pages may not alias another authorized device aperture.
    and     x15, x9, #0xfffffffffffff000
    and     x16, x11, #0xfffffffffffff000
    adds    x17, x13, #4095
    b.cs    .Lgictimer_bad_fdt
    and     x17, x17, #0xfffffffffffff000
    adds    x18, x14, #4095
    b.cs    .Lgictimer_bad_fdt
    and     x18, x18, #0xfffffffffffff000
    cmp     x17, x16
    b.ls    .Lgictimer_gic_pages_disjoint
    cmp     x18, x15
    b.ls    .Lgictimer_gic_pages_disjoint
    b       .Lgictimer_unsupported
.Lgictimer_gic_pages_disjoint:
    ldr     x0, [x22, #K18_PLATFORM_OUT_UART_BASE]
    ldr     x1, [x22, #K18_PLATFORM_OUT_UART_BYTES]
    adds    x2, x0, x1
    b.cs    .Lgictimer_bad_fdt
    and     x0, x0, #0xfffffffffffff000
    adds    x1, x2, #4095
    b.cs    .Lgictimer_bad_fdt
    and     x1, x1, #0xfffffffffffff000
    // Compare both GIC intervals with the rounded UART interval.
    cmp     x17, x0
    b.ls    .Lgictimer_uart_disjoint_dist
    cmp     x1, x15
    b.ls    .Lgictimer_uart_disjoint_dist
    b       .Lgictimer_unsupported
.Lgictimer_uart_disjoint_dist:
    cmp     x18, x0
    b.ls    .Lgictimer_virtio_overlap_begin
    cmp     x1, x16
    b.ls    .Lgictimer_virtio_overlap_begin
    b       .Lgictimer_unsupported
.Lgictimer_virtio_overlap_begin:
    ldr     w27, [x22, #K18_PLATFORM_OUT_VIRTIO_COUNT]
    add     x26, x22, #K18_PLATFORM_OUT_VIRTIO_OFFSET
    mov     w28, wzr
.Lgictimer_virtio_overlap:
    cmp     w28, w27
    b.hs    .Lgictimer_timer_relation
    add     x9, x26, x28, lsl #4
    ldp     x10, x11, [x9]
    adds    x12, x10, x11
    b.cs    .Lgictimer_bad_fdt
    and     x10, x10, #0xfffffffffffff000
    adds    x11, x12, #4095
    b.cs    .Lgictimer_bad_fdt
    and     x11, x11, #0xfffffffffffff000
    cmp     x17, x10
    b.ls    8f
    cmp     x11, x15
    b.hi    .Lgictimer_unsupported
8:  cmp     x18, x10
    b.ls    9f
    cmp     x11, x16
    b.hi    .Lgictimer_unsupported
9:  add     w28, w28, #1
    b       .Lgictimer_virtio_overlap

.Lgictimer_timer_relation:
    // Resolve the timer's inherited interrupt-parent from itself or root.
    mov     x0, x19
    mov     w1, w25
    mov     x2, x20
    adr     x3, .Linterrupt_parent_name
    mov     w4, #16
    bl      .Lfind_property
    cmp     w1, #2
    b.eq    .Lgictimer_bad_fdt
    cbz     w1, .Lgictimer_timer_parent_root
    ldr     w9, [x0, #K18_FDT_PROPERTY_LENGTH]
    cmp     w9, #4
    b.ne    .Lgictimer_bad_fdt
    ldr     w9, [x0, #K18_FDT_PROPERTY_VALUE_OFFSET]
    add     x9, x20, x9
    ldr     w10, [x9]
    rev     w10, w10
    ldr     w11, [sp, #96]
    cmp     w10, w11
    b.ne    .Lgictimer_unsupported
    b       .Lgictimer_interrupts
.Lgictimer_timer_parent_root:
    mov     x0, x19
    mov     w1, #0
    mov     x2, x20
    adr     x3, .Linterrupt_parent_name
    mov     w4, #16
    bl      .Lfind_property
    cmp     w1, #1
    b.ne    .Lgictimer_unsupported
    ldr     w9, [x0, #K18_FDT_PROPERTY_LENGTH]
    cmp     w9, #4
    b.ne    .Lgictimer_bad_fdt
    ldr     w9, [x0, #K18_FDT_PROPERTY_VALUE_OFFSET]
    add     x9, x20, x9
    ldr     w10, [x9]
    rev     w10, w10
    ldr     w11, [sp, #96]
    cmp     w10, w11
    b.ne    .Lgictimer_unsupported
.Lgictimer_interrupts:
    mov     x0, x19
    mov     w1, w25
    mov     x2, x20
    adr     x3, .Linterrupts_extended_name
    mov     w4, #19
    bl      .Lfind_property
    cmp     w1, #2
    b.eq    .Lgictimer_bad_fdt
    cbnz    w1, .Lgictimer_unsupported
    mov     x0, x19
    mov     w1, w25
    mov     x2, x20
    adr     x3, .Linterrupts_name
    mov     w4, #10
    bl      .Lfind_property
    cmp     w1, #1
    b.ne    .Lgictimer_bad_fdt
    ldr     w9, [x0, #K18_FDT_PROPERTY_LENGTH]
    cmp     w9, #48
    b.ne    .Lgictimer_bad_fdt
    ldr     w9, [x0, #K18_FDT_PROPERTY_VALUE_OFFSET]
    add     x27, x20, x9
    mov     w28, #0
.Lgictimer_irq_tuple_loop:
    cmp     w28, #4
    b.hs    .Lgictimer_irq_valid
    ldr     w9, [x27]
    rev     w9, w9
    cmp     w9, #1
    b.ne    .Lgictimer_unsupported
    ldr     w10, [x27, #4]
    rev     w10, w10
    adr     x11, .Lgictimer_irq_ids
    ldr     w11, [x11, x28, lsl #2]
    cmp     w10, w11
    b.ne    .Lgictimer_unsupported
    ldr     w10, [x27, #8]
    rev     w10, w10
    ldr     w11, [x22, #K18_PLATFORM_OUT_SMP_OFFSET + K18_PLATFORM_SMP_CPU_COUNT]
    cbz     w11, .Lgictimer_single_cpu_mask
    cmp     w11, #K18_PLATFORM_SMP_MAX_CPUS
    b.hi    .Lgictimer_unsupported
    mov     w12, #1
    lsl     w12, w12, w11
    sub     w12, w12, #1
    b       .Lgictimer_cpu_mask_ready
.Lgictimer_single_cpu_mask:
    mov     w12, #1
.Lgictimer_cpu_mask_ready:
    lsl     w12, w12, #8
    orr     w12, w12, #4
    cmp     w10, w12
    b.ne    .Lgictimer_unsupported
    str     w12, [sp, #104]
    add     x27, x27, #12
    add     w28, w28, #1
    b       .Lgictimer_irq_tuple_loop
.Lgictimer_irq_valid:
    // The EL1 non-secure physical timer is tuple 1: PPI number 14 => INTID 30.
    // Authorize both complete rounded pages before publishing any interval.
    ldr     x0, [sp, #112]
    ldr     x1, [sp, #120]
    mov     x2, x21
    bl      .Lprove_uart_range
    cbnz    w0, .Lgictimer_mmio_unproven
    ldr     x0, [sp, #128]
    ldr     x1, [sp, #136]
    mov     x2, x21
    bl      .Lprove_uart_range
    cbnz    w0, .Lgictimer_mmio_unproven
    // Property lookup leaves x0/x9 pointing into the FDT. Recompute the
    // authorized output base before publishing so discovery never mutates firmware data.
    add     x9, x22, #K18_PLATFORM_OUT_GIC_OFFSET
    str     w24, [x9, #K18_PLATFORM_GIC_NODE]
    mov     w10, #2
    str     w10, [x9, #K18_PLATFORM_GIC_VERSION]
    ldr     w10, [sp, #96]
    str     w10, [x9, #K18_PLATFORM_GIC_PHANDLE]
    mov     w10, #30
    str     w10, [x9, #K18_PLATFORM_GIC_TIMER_INTID]
    ldr     w10, [sp, #104]
    str     w10, [x9, #K18_PLATFORM_GIC_TIMER_FLAGS]
    ldp     x10, x11, [sp, #112]
    stp     x10, x11, [x9, #K18_PLATFORM_GICD_BASE]
    ldp     x10, x11, [sp, #128]
    stp     x10, x11, [x9, #K18_PLATFORM_GICC_BASE]
    b       .Lgictimer_ok
.Lgictimer_bad_fdt:
    mov     w0, #K18_PLATFORM_STATUS_FDT_INVALID
    b       .Lgictimer_return
.Lgictimer_unsupported:
    mov     w0, #K18_PLATFORM_STATUS_UNSUPPORTED
    b       .Lgictimer_return
.Lgictimer_mmio_unproven:
    mov     w0, #K18_PLATFORM_STATUS_MMIO_UNPROVEN
    b       .Lgictimer_return
.Lgictimer_ok:
    mov     w0, #K18_PLATFORM_STATUS_OK
.Lgictimer_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    ret

// Strictly parse exactly two big-endian 64-bit address/size tuples.
// x0=workspace,w1=node,x2=FDT,x3=32-byte output pair -> status.
.Lread_two_reg_tuples:
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0
    mov     w20, w1
    mov     x21, x2
    mov     x22, x3
    mov     w23, w4
    mov     w24, w5
    cmp     w23, #2
    b.ne    .Lread_two_reg_bad
    cmp     w24, #2
    b.ne    .Lread_two_reg_bad
    mov     x0, x19
    mov     w1, w20
    mov     x2, x21
    adr     x3, .Lreg_name
    mov     w4, #3
    bl      .Lfind_property
    cmp     w1, #1
    b.ne    .Lread_two_reg_bad
    ldr     w9, [x0, #K18_FDT_PROPERTY_LENGTH]
    cmp     w9, #32
    b.ne    .Lread_two_reg_bad
    ldr     w9, [x0, #K18_FDT_PROPERTY_VALUE_OFFSET]
    add     x25, x21, x9
    mov     w26, #0
.Lread_two_reg_loop:
    cmp     w26, #2
    b.hs    .Lread_two_reg_ok
    ldr     w9, [x25]
    rev     w9, w9
    uxtw    x27, w9
    lsl     x27, x27, #32
    ldr     w9, [x25, #4]
    rev     w9, w9
    orr     x27, x27, x9
    ldr     w10, [x25, #8]
    rev     w10, w10
    uxtw    x28, w10
    lsl     x28, x28, #32
    ldr     w10, [x25, #12]
    rev     w10, w10
    orr     x28, x28, x10
    cbz     x28, .Lread_two_reg_bad
    adds    x9, x27, x28
    b.cs    .Lread_two_reg_bad
    add     x10, x22, x26, lsl #4
    stp     x27, x28, [x10]
    add     x25, x25, #16
    add     w26, w26, #1
    b       .Lread_two_reg_loop
.Lread_two_reg_ok:
    mov     w0, #0
    b       .Lread_two_reg_return
.Lread_two_reg_bad:
    mov     w0, #1
.Lread_two_reg_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret

// Bounded, read-only PSCI and CPU discovery. No PSCI calls or secondary
// startup occur here; CPU0 remains the only product CPU until later gates.
// x0=validated FDT workspace, x1=FDT base, x2=platform output.
// Returns w0=0 success, 1 unsupported, 2 malformed.
.Ldiscover_smp:
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                    // workspace
    mov     x20, x1                    // FDT blob
    mov     x21, x2                    // output
    add     x22, x21, #K18_PLATFORM_OUT_SMP_OFFSET
    mov     w9, #-1
    str     w9, [x22, #K18_PLATFORM_SMP_BOOT_INDEX]
    str     w9, [x22, #K18_PLATFORM_SMP_CPUS_NODE]
    ldr     w23, [x19, #K18_FDT_WS_NODE_COUNT]
    cbz     w23, .Lsmp_bad
    cmp     w23, #K18_FDT_MAX_NODES
    b.hi    .Lsmp_bad

    // Find one direct-root /cpus node by its bounded node-name record.
    mov     w24, #1
    mov     w25, #-1
.Lsmp_find_cpus:
    cmp     w24, w23
    b.hs    .Lsmp_cpus_found
    mov     x9, #K18_FDT_WS_NODES_OFFSET_VALUE
    add     x9, x19, x9
    add     x10, x9, x24, lsl #5
    ldr     w11, [x10, #K18_FDT_NODE_PARENT]
    cbnz    w11, .Lsmp_find_cpus_next
    ldr     w11, [x10, #K18_FDT_NODE_NAME_LENGTH]
    cmp     w11, #4
    b.ne    .Lsmp_find_cpus_next
    ldr     w11, [x10, #K18_FDT_NODE_NAME_OFFSET]
    add     x11, x20, x11
    ldr     w12, [x11]
    ldr     w13, =0x73757063          // "cpus" little-endian
    cmp     w12, w13
    b.ne    .Lsmp_find_cpus_next
    ldrb    w12, [x11, #4]
    cbnz    w12, .Lsmp_find_cpus_next
    cmn     w25, #1
    b.ne    .Lsmp_bad
    mov     w25, w24
.Lsmp_find_cpus_next:
    add     w24, w24, #1
    b       .Lsmp_find_cpus
.Lsmp_cpus_found:
    cmn     w25, #1
    b.eq    .Lsmp_no_cpus
    mov     x0, x19
    mov     w1, w25
    mov     x2, x20
    bl      .Lnode_enabled
    cmp     w0, #2
    b.eq    .Lsmp_bad
    cbz     w0, .Lsmp_no_cpus
    str     w25, [x22, #K18_PLATFORM_SMP_CPUS_NODE]

    // /cpus requires explicit, supported widths: 1 or 2 address cells and
    // zero size cells. CPU reg contains only the affinity value.
    mov     x0, x19
    mov     w1, w25
    mov     x2, x20
    adr     x3, .Lsmp_address_cells_name
    mov     w4, #14
    bl      .Lfind_property
    cmp     w1, #1
    b.ne    .Lsmp_bad
    ldr     w9, [x0, #K18_FDT_PROPERTY_LENGTH]
    cmp     w9, #4
    b.ne    .Lsmp_bad
    ldr     w9, [x0, #K18_FDT_PROPERTY_VALUE_OFFSET]
    add     x9, x20, x9
    ldrb    w10, [x9]
    ldrb    w11, [x9, #1]
    ldrb    w12, [x9, #2]
    ldrb    w13, [x9, #3]
    lsl     w10, w10, #24
    lsl     w11, w11, #16
    lsl     w12, w12, #8
    orr     w26, w10, w11
    orr     w26, w26, w12
    orr     w26, w26, w13
    cmp     w26, #1
    b.eq    .Lsmp_addr_cells_ok
    cmp     w26, #2
    b.ne    .Lsmp_bad
.Lsmp_addr_cells_ok:
    mov     x0, x19
    mov     w1, w25
    mov     x2, x20
    adr     x3, .Lsmp_size_cells_name
    mov     w4, #11
    bl      .Lfind_property
    cmp     w1, #1
    b.ne    .Lsmp_bad
    ldr     w9, [x0, #K18_FDT_PROPERTY_LENGTH]
    cmp     w9, #4
    b.ne    .Lsmp_bad
    ldr     w9, [x0, #K18_FDT_PROPERTY_VALUE_OFFSET]
    add     x9, x20, x9
    ldr     w10, [x9]
    rev     w10, w10
    cbnz    w10, .Lsmp_bad

    // PSCI compatible and conduit must be unique and internally consistent.
    mov     w27, #-1
    str     wzr, [sp, #104]         // candidate PSCI version
    mov     w24, #1
.Lsmp_psci_loop:
    cmp     w24, w23
    b.hs    .Lsmp_psci_done
    mov     x9, #K18_FDT_WS_NODES_OFFSET_VALUE
    add     x9, x19, x9
    add     x10, x9, x24, lsl #5
    ldr     w11, [x10, #K18_FDT_NODE_PARENT]
    cbnz    w11, .Lsmp_psci_next
    mov     x0, x19
    mov     w1, w24
    mov     x2, x20
    adr     x3, .Lsmp_psci_10
    mov     w4, #12
    bl      .Lhas_compatible
    cmp     w0, #2
    b.eq    .Lsmp_bad
    cbnz    w0, .Lsmp_psci_v10
    mov     x0, x19
    mov     w1, w24
    mov     x2, x20
    adr     x3, .Lsmp_psci_02
    mov     w4, #12
    bl      .Lhas_compatible
    cmp     w0, #2
    b.eq    .Lsmp_bad
    cbz     w0, .Lsmp_psci_next
    mov     w9, #2
    str     w9, [sp, #104]
    b       .Lsmp_psci_match
.Lsmp_psci_v10:
    mov     w9, #10
    str     w9, [sp, #104]
.Lsmp_psci_match:
    // Only inspect status after a root child is proven to be a PSCI node;
    // unrelated devices may legitimately use other status values.
    mov     x0, x19
    mov     w1, w24
    mov     x2, x20
    bl      .Lnode_enabled
    cmp     w0, #2
    b.eq    .Lsmp_bad
    cbz     w0, .Lsmp_psci_next
    // Retain a version only after the candidate PSCI node is enabled.
    // Disabled compatible nodes must not override the active controller.
    ldr     w28, [sp, #104]
    cmn     w27, #1
    b.ne    .Lsmp_bad
    mov     w27, w24
    mov     x0, x19
    mov     w1, w24
    mov     x2, x20
    adr     x3, .Lsmp_method_name
    mov     w4, #6
    bl      .Lfind_property
    cmp     w1, #1
    b.ne    .Lsmp_bad
    ldr     w9, [x0, #K18_FDT_PROPERTY_LENGTH]
    cmp     w9, #4
    b.ne    .Lsmp_bad
    ldr     w9, [x0, #K18_FDT_PROPERTY_VALUE_OFFSET]
    add     x9, x20, x9
    ldr     w10, [x9]
    ldr     w11, =0x00636d73
    cmp     w10, w11               // "smc\0"
    b.eq    .Lsmp_method_smc
    ldr     w11, =0x00637668
    cmp     w10, w11               // "hvc\0"
    b.eq    .Lsmp_method_hvc
    b       .Lsmp_unsupported
.Lsmp_method_smc:
    mov     w10, #1
    b       .Lsmp_method_store
.Lsmp_method_hvc:
    mov     w10, #2
.Lsmp_method_store:
    str     w10, [sp, #96]         // method retained across loop
.Lsmp_psci_next:
    add     w24, w24, #1
    b       .Lsmp_psci_loop
.Lsmp_psci_done:
    cmn     w27, #1
    b.eq    .Lsmp_cpus_iter
    mov     w9, #1
    ldr     w10, [sp, #96]
    cmp     w10, #1
    b.eq    .Lsmp_store_psci
    orr     w9, w9, #4
    b       .Lsmp_store_psci_common
.Lsmp_store_psci:
    orr     w9, w9, #2
.Lsmp_store_psci_common:
    str     w9, [x22, #K18_PLATFORM_SMP_FLAGS]
    str     w28, [x22, #K18_PLATFORM_SMP_PSCI_VERSION]

    // Enumerate only enabled direct children with device_type="cpu". Store
    // exact validated affinities; capacity is fixed and every write bounded.
.Lsmp_cpus_iter:
    mov     w24, #1
.Lsmp_cpu_loop:
    cmp     w24, w23
    b.hs    .Lsmp_cpu_done
    mov     x9, #K18_FDT_WS_NODES_OFFSET_VALUE
    add     x9, x19, x9
    add     x10, x9, x24, lsl #5
    ldr     w11, [x10, #K18_FDT_NODE_PARENT]
    cmp     w11, w25
    b.ne    .Lsmp_cpu_next
    mov     x0, x19
    mov     w1, w24
    mov     x2, x20
    adr     x3, .Lsmp_device_type_name
    mov     w4, #11
    bl      .Lfind_property
    cmp     w1, #2
    b.eq    .Lsmp_bad
    cbz     w1, .Lsmp_cpu_next
    ldr     w9, [x0, #K18_FDT_PROPERTY_LENGTH]
    cmp     w9, #4
    b.ne    .Lsmp_bad
    ldr     w9, [x0, #K18_FDT_PROPERTY_VALUE_OFFSET]
    add     x9, x20, x9
    ldr     w10, [x9]
    ldr     w11, =0x00757063
    cmp     w10, w11               // "cpu\0"
    b.ne    .Lsmp_cpu_next
    mov     x0, x19
    mov     w1, w24
    mov     x2, x20
    bl      .Lnode_enabled
    cmp     w0, #2
    b.eq    .Lsmp_bad
    cbz     w0, .Lsmp_cpu_next
    mov     x0, x19
    mov     w1, w24
    mov     x2, x20
    adr     x3, .Lsmp_reg_name
    mov     w4, #3
    bl      .Lfind_property
    cmp     w1, #1
    b.ne    .Lsmp_bad
    ldr     w9, [x0, #K18_FDT_PROPERTY_LENGTH]
    lsl     w10, w26, #2
    cmp     w9, w10
    b.ne    .Lsmp_bad
    ldr     w9, [x0, #K18_FDT_PROPERTY_VALUE_OFFSET]
    add     x9, x20, x9
    ldrb    w10, [x9]
    ldrb    w11, [x9, #1]
    ldrb    w12, [x9, #2]
    ldrb    w13, [x9, #3]
    lsl     x10, x10, #24
    lsl     x11, x11, #16
    lsl     x12, x12, #8
    orr     x10, x10, x11
    orr     x10, x10, x12
    orr     x10, x10, x13
    cmp     w26, #1
    b.eq    .Lsmp_affinity_valid
    ldrb    w11, [x9, #4]
    ldrb    w12, [x9, #5]
    ldrb    w13, [x9, #6]
    ldrb    w14, [x9, #7]
    lsl     x11, x11, #24
    lsl     x12, x12, #16
    lsl     x13, x13, #8
    orr     x11, x11, x12
    orr     x11, x11, x13
    orr     x11, x11, x14
    lsl     x10, x10, #32
    orr     x10, x10, x11
.Lsmp_affinity_valid:
    // Architectural MPIDR affinity fields only: Aff0..2 and Aff3.
    ldr     x11, =0x000000ff00ffffff
    // Reject any bits outside the affinity mask.
    bic     x12, x10, x11
    cbnz    x12, .Lsmp_bad
    ldr     w12, [x22, #K18_PLATFORM_SMP_CPU_COUNT]
    cmp     w12, #K18_PLATFORM_SMP_MAX_CPUS
    b.hs    .Lsmp_unsupported
    // x22 already points at the SMP subrecord; the ABI's CPUS_OFFSET is
    // relative to the complete platform record.
    add     x13, x22, #K18_PLATFORM_SMP_HEADER_BYTES
    mov     w14, #0
.Lsmp_dup_scan:
    cmp     w14, w12
    b.hs    .Lsmp_cpu_store
    add     x15, x13, x14, lsl #4
    ldr     x16, [x15, #K18_PLATFORM_SMP_CPU_MPIDR]
    cmp     x16, x10
    b.eq    .Lsmp_bad
    add     w14, w14, #1
    b       .Lsmp_dup_scan
.Lsmp_cpu_store:
    add     x15, x13, x12, lsl #4
    str     x10, [x15, #K18_PLATFORM_SMP_CPU_MPIDR]
    mov     w16, #1
    mrs     x17, mpidr_el1
    and     x17, x17, x11
    cmp     x17, x10
    b.ne    .Lsmp_nonboot
    ldr     w17, [x22, #K18_PLATFORM_SMP_BOOT_INDEX]
    cmn     w17, #1
    b.ne    .Lsmp_bad
    str     w12, [x22, #K18_PLATFORM_SMP_BOOT_INDEX]
    orr     w16, w16, #4
.Lsmp_nonboot:
    str     w16, [x15, #K18_PLATFORM_SMP_CPU_FLAGS]
    // Secondary CPUs must explicitly declare PSCI as their enable method.
    ldr     w17, [x22, #K18_PLATFORM_SMP_BOOT_INDEX]
    cmp     w17, w12
    b.eq    .Lsmp_cpu_flags_store
    mov     x0, x19
    mov     w1, w24
    mov     x2, x20
    adr     x3, .Lsmp_enable_method_name
    mov     w4, #13
    bl      .Lfind_property
    cmp     w1, #1
    b.ne    .Lsmp_unsupported
    ldr     w17, [x0, #K18_FDT_PROPERTY_LENGTH]
    cmp     w17, #5
    b.ne    .Lsmp_unsupported
    ldr     w17, [x0, #K18_FDT_PROPERTY_VALUE_OFFSET]
    add     x17, x20, x17
    ldr     w18, [x17]
    ldr     w9, =0x69637370       // "psci" in little-endian word order
    cmp     w18, w9
    b.ne    .Lsmp_unsupported
    ldrb    w18, [x17, #4]
    cbnz    w18, .Lsmp_unsupported
    ldr     w17, [x22, #K18_PLATFORM_SMP_FLAGS]
    tbz     w17, #0, .Lsmp_unsupported
    ldr     w17, [x22, #K18_PLATFORM_SMP_CPU_COUNT]
    // x22 already points at the SMP subrecord; the ABI's CPUS_OFFSET is
    // relative to the complete platform record.
    add     x13, x22, #K18_PLATFORM_SMP_HEADER_BYTES
    add     x15, x13, x17, lsl #4
    ldr     w16, [x15, #K18_PLATFORM_SMP_CPU_FLAGS]
    orr     w16, w16, #2
    str     w16, [x15, #K18_PLATFORM_SMP_CPU_FLAGS]
.Lsmp_cpu_flags_store:
    ldr     w12, [x22, #K18_PLATFORM_SMP_CPU_COUNT]
    add     w12, w12, #1
    str     w12, [x22, #K18_PLATFORM_SMP_CPU_COUNT]
.Lsmp_cpu_next:
    add     w24, w24, #1
    b       .Lsmp_cpu_loop
.Lsmp_cpu_done:
    ldr     w9, [x22, #K18_PLATFORM_SMP_CPU_COUNT]
    cbz     w9, .Lsmp_bad
    ldr     w10, [x22, #K18_PLATFORM_SMP_BOOT_INDEX]
    cmn     w10, #1
    b.eq    .Lsmp_bad
    ldr     w9, [x22, #K18_PLATFORM_SMP_FLAGS]
    orr     w9, w9, #8
    str     w9, [x22, #K18_PLATFORM_SMP_FLAGS]
    b       .Lsmp_return_success
.Lsmp_no_cpus:
    // Without an enabled CPU container there is no usable topology. Clear
    // any PSCI metadata discovered earlier so callers retain CPU0 fallback.
    str     wzr, [x22, #K18_PLATFORM_SMP_FLAGS]
    str     wzr, [x22, #K18_PLATFORM_SMP_PSCI_VERSION]
    str     wzr, [x22, #K18_PLATFORM_SMP_CPU_COUNT]
    mov     w9, #-1
    str     w9, [x22, #K18_PLATFORM_SMP_BOOT_INDEX]
    str     w9, [x22, #K18_PLATFORM_SMP_CPUS_NODE]
.Lsmp_return_success:
    mov     w0, #0
    b       .Lsmp_return
.Lsmp_bad:
    mov     w0, #2
    b       .Lsmp_return
.Lsmp_unsupported:
    mov     w0, #1
.Lsmp_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret

.Lsmp_address_cells_name: .asciz "#address-cells"
.Lsmp_size_cells_name:   .asciz "#size-cells"
.Lsmp_psci_10:            .asciz "arm,psci-1.0"
.Lsmp_psci_02:            .asciz "arm,psci-0.2"
.Lsmp_method_name:        .asciz "method"
.Lsmp_device_type_name:   .asciz "device_type"
.Lsmp_enable_method_name: .asciz "enable-method"
.Lsmp_reg_name:           .asciz "reg"

// Accept a direct root child, or one child bus only when the bus explicitly
// proves identity translation. Child widths may be smaller than root widths.
// Returns w0=0 valid, w1/w2=reg address/size widths, 1 unsupported, 2 malformed.
.p2align 2
.Lvalidate_device_bus:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     w20, w1
    mov     x21, x2
    mov     w22, w3
    mov     w23, w4
    mov     x0, x19
    mov     w1, #0
    mov     x2, x21
    bl      .Lnode_enabled
    cmp     w0, #2
    b.eq    .Lbus_bad
    cbz     w0, .Lbus_unsupported
    add     x9, x19, #K18_FDT_WS_NODES_OFFSET_VALUE
    add     x9, x9, x20, lsl #5
    ldr     w24, [x9, #K18_FDT_NODE_PARENT]
    cbz     w24, .Lbus_direct
    ldr     w10, [x19, #K18_FDT_WS_NODE_COUNT]
    cmp     w24, w10
    b.hs    .Lbus_bad
    add     x9, x19, #K18_FDT_WS_NODES_OFFSET_VALUE
    add     x9, x9, x24, lsl #5
    ldr     w10, [x9, #K18_FDT_NODE_PARENT]
    cbnz    w10, .Lbus_unsupported
    mov     x0, x19
    mov     w1, w24
    mov     x2, x21
    bl      .Lnode_enabled
    cmp     w0, #2
    b.eq    .Lbus_bad
    cbz     w0, .Lbus_unsupported
    mov     x0, x19
    mov     w1, w24
    mov     x2, x21
    adr     x3, .Laddress_cells_name
    mov     w4, #14
    bl      .Lfind_property
    cmp     w1, #1
    b.ne    .Lbus_unsupported
    ldr     w9, [x0, #K18_FDT_PROPERTY_LENGTH]
    cmp     w9, #4
    b.ne    .Lbus_bad
    ldr     w9, [x0, #K18_FDT_PROPERTY_VALUE_OFFSET]
    add     x9, x21, x9
    ldr     w10, [x9]
    rev     w10, w10
    cmp     w10, #1
    b.lo    .Lbus_unsupported
    cmp     w10, #2
    b.hi    .Lbus_unsupported
    cmp     w10, w22
    b.hi    .Lbus_unsupported
    mov     w22, w10
    mov     x0, x19
    mov     w1, w24
    mov     x2, x21
    adr     x3, .Lsize_cells_name
    mov     w4, #11
    bl      .Lfind_property
    cmp     w1, #1
    b.ne    .Lbus_unsupported
    ldr     w9, [x0, #K18_FDT_PROPERTY_LENGTH]
    cmp     w9, #4
    b.ne    .Lbus_bad
    ldr     w9, [x0, #K18_FDT_PROPERTY_VALUE_OFFSET]
    add     x9, x21, x9
    ldr     w10, [x9]
    rev     w10, w10
    cmp     w10, #1
    b.lo    .Lbus_unsupported
    cmp     w10, #2
    b.hi    .Lbus_unsupported
    cmp     w10, w23
    b.hi    .Lbus_unsupported
    mov     w23, w10
    mov     x0, x19
    mov     w1, w24
    mov     x2, x21
    adr     x3, .Lranges_name
    mov     w4, #6
    bl      .Lfind_property
    cmp     w1, #2
    b.eq    .Lbus_bad
    cbz     w1, .Lbus_unsupported
    ldr     w9, [x0, #K18_FDT_PROPERTY_LENGTH]
    cbnz    w9, .Lbus_unsupported
    b       .Lbus_valid
.Lbus_direct:
    // Direct root children use the root cell widths.
.Lbus_valid:
    mov     w1, w22
    mov     w2, w23
    mov     w0, #0
    b       .Lbus_return
.Lbus_unsupported:
    mov     w0, #1
    b       .Lbus_return
.Lbus_bad:
    mov     w0, #2
.Lbus_return:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret

// x0=workspace, w1=node index, x2=FDT base, x3=property-name bytes, w4=len.
// Returns x0=property record, w1=0 missing/1 found/2 duplicate.
.Lfind_property:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     w20, w1
    mov     x21, x2
    mov     x22, x3
    mov     w23, w4
    ldr     w9, [x19, #K18_FDT_WS_NODE_COUNT]
    cmp     w20, w9
    b.hs    .Lfind_missing
    add     x10, x19, #K18_FDT_WS_NODES_OFFSET_VALUE
    add     x10, x10, x20, lsl #5
    ldr     w11, [x10, #K18_FDT_NODE_FIRST_PROPERTY]
    ldr     w12, [x10, #K18_FDT_NODE_PROPERTY_COUNT]
    mov     x13, #K18_FDT_WS_PROPERTIES_OFFSET_VALUE
    add     x13, x19, x13
    mov     x14, #0
    mov     x15, #0
.Lfind_prop_loop:
    cmp     x14, x12
    b.hs    .Lfind_prop_done
    add     x17, x13, x11, lsl #4
    add     x17, x17, x11, lsl #3
    ldr     w9, [x17, #K18_FDT_PROPERTY_NAME_LENGTH]
    cmp     w9, w23
    b.ne    .Lfind_prop_next
    ldr     w10, [x17, #K18_FDT_PROPERTY_NAME_OFFSET]
    // Task 2 records this offset from the blob base, not the strings block.
    add     x9, x21, x10
    mov     x10, #0
.Lfind_name_bytes:
    cmp     x10, x23
    b.hs    .Lfind_name_end
    ldrb    w24, [x9, x10]
    ldrb    w8, [x22, x10]
    cmp     w24, w8
    b.ne    .Lfind_prop_next
    add     x10, x10, #1
    b       .Lfind_name_bytes
.Lfind_name_end:
    ldrb    w24, [x9, x23]
    cbnz    w24, .Lfind_prop_next
    cbnz    x15, .Lfind_duplicate
    mov     x15, x17
.Lfind_prop_next:
    add     w11, w11, #1
    add     x14, x14, #1
    b       .Lfind_prop_loop
.Lfind_prop_done:
    cbz     x15, .Lfind_missing
    mov     x0, x15
    mov     w1, #1
    b       .Lfind_return
.Lfind_duplicate:
    mov     x0, #0
    mov     w1, #2
    b       .Lfind_return
.Lfind_missing:
    mov     x0, #0
    mov     w1, #0
.Lfind_return:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

// Resolve DMA coherency only along the candidate's validated node-to-root
// chain. Repeated zero-length markers of the same kind on different ancestor
// nodes are accepted; duplicate properties on one node and contradictions
// fail closed. Returns w0=1 coherent, 0 unknown/noncoherent, 2 malformed.
.Lnode_dma_coherent:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    mov     w20, w1
    mov     x21, x2
    ldr     w22, [x19, #K18_FDT_WS_NODE_COUNT]
    cbz     w22, .Ldma_bad
    cmp     w20, w22
    b.hs    .Ldma_bad
    mov     w23, wzr                    // coherent marker observed
    mov     w24, wzr                    // noncoherent marker observed
    mov     w25, wzr                    // bounded ancestry steps
    mov     w26, wzr                    // unsupported DMA-interconnect override
.Ldma_ancestry:
    cmp     w25, w22
    b.hs    .Ldma_bad
    // Linux may select an interconnect phandle as the DMA parent. Until K18
    // validates that phandle chain, structural-parent coherence is unknown.
    mov     x0, x19
    mov     w1, w20
    mov     x2, x21
    adr     x3, .Linterconnects_name
    mov     w4, #13
    bl      .Lfind_property
    cmp     w1, #2
    b.eq    .Ldma_bad
    cbz     w1, .Ldma_check_interconnect_names
    mov     w26, #1
.Ldma_check_interconnect_names:
    mov     x0, x19
    mov     w1, w20
    mov     x2, x21
    adr     x3, .Linterconnect_names_name
    mov     w4, #18
    bl      .Lfind_property
    cmp     w1, #2
    b.eq    .Ldma_bad
    cbz     w1, .Ldma_check_markers
    mov     w26, #1
.Ldma_check_markers:
    // A marker must be a zero-length boolean property. .Lfind_property
    // rejects duplicate names within one node.
    mov     x0, x19
    mov     w1, w20
    mov     x2, x21
    adr     x3, .Ldma_coherent_name
    mov     w4, #12
    bl      .Lfind_property
    cmp     w1, #2
    b.eq    .Ldma_bad
    cbz     w1, .Ldma_check_noncoherent
    ldr     w9, [x0, #K18_FDT_PROPERTY_LENGTH]
    cbnz    w9, .Ldma_bad
    mov     w23, #1
.Ldma_check_noncoherent:
    mov     x0, x19
    mov     w1, w20
    mov     x2, x21
    adr     x3, .Ldma_noncoherent_name
    mov     w4, #15
    bl      .Lfind_property
    cmp     w1, #2
    b.eq    .Ldma_bad
    cbz     w1, .Ldma_check_conflict
    ldr     w9, [x0, #K18_FDT_PROPERTY_LENGTH]
    cbnz    w9, .Ldma_bad
    mov     w24, #1
.Ldma_check_conflict:
    and     w9, w23, w24
    cbnz    w9, .Ldma_bad              // coherent and noncoherent conflict
    // Follow only the parser-generated parent field. Validate bounds at
    // every step and require root termination at the sentinel.
    add     x9, x19, #K18_FDT_WS_NODES_OFFSET_VALUE
    mov     w10, w20
    lsl     x10, x10, #5
    add     x9, x9, x10
    ldr     w10, [x9, #K18_FDT_NODE_PARENT]
    cbnz    w20, .Ldma_nonroot
    cmn     w10, #1
    b.ne    .Ldma_bad
    cbnz    w26, .Ldma_unknown
    cbnz    w23, .Ldma_coherent
    mov     w0, wzr
    b       .Ldma_return
.Ldma_nonroot:
    cmp     w10, w22
    b.hs    .Ldma_bad
    cmp     w10, w20
    b.eq    .Ldma_bad                  // reject self-parent cycles directly
    mov     w20, w10
    add     w25, w25, #1
    b       .Ldma_ancestry
.Ldma_coherent:
    mov     w0, #1
    b       .Ldma_return
.Ldma_unknown:
    mov     w0, wzr
    b       .Ldma_return
.Ldma_bad:
    mov     w0, #2
.Ldma_return:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret

// x0=workspace, w1=node, x2=blob, x3=compatible bytes, w4=length.
// Returns w0=0 no match, 1 match, 2 malformed/duplicate property.
.Lhas_compatible:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     w20, w1
    mov     x21, x2
    mov     x22, x3
    mov     w23, w4
    mov     x0, x19
    mov     w1, w20
    mov     x2, x21
    adr     x3, .Lcompatible_name
    mov     w4, #10
    bl      .Lfind_property
    cmp     w1, #2
    b.eq    .Lcompat_error
    cbz     w1, .Lcompat_not_found
    mov     x24, x0
    ldr     w9, [x24, #K18_FDT_PROPERTY_LENGTH]
    ldr     w10, [x24, #K18_FDT_PROPERTY_VALUE_OFFSET]
    add     x10, x21, x10
    mov     x11, #0
.Lcompat_search:
    cmp     x11, x9
    b.hs    .Lcompat_not_found
    mov     x12, x11
.Lcompat_scan_string:
    cmp     x12, x9
    b.hs    .Lcompat_error
    ldrb    w13, [x10, x12]
    cbz     w13, .Lcompat_compare
    add     x12, x12, #1
    b       .Lcompat_scan_string
.Lcompat_compare:
    sub     x14, x12, x11
    cmp     w14, w23
    b.ne    .Lcompat_next_string
    mov     x15, #0
.Lcompat_compare_bytes:
    cmp     w15, w23
    b.hs    .Lcompat_found
    add     x16, x10, x11
    ldrb    w17, [x16, x15]
    ldrb    w18, [x22, x15]
    cmp     w17, w18
    b.ne    .Lcompat_next_string
    add     x15, x15, #1
    b       .Lcompat_compare_bytes
.Lcompat_next_string:
    add     x11, x12, #1
    b       .Lcompat_search
.Lcompat_found:
    mov     w0, #1
    b       .Lcompat_return
.Lcompat_not_found:
    mov     w0, #0
    b       .Lcompat_return
.Lcompat_error:
    mov     w0, #2
.Lcompat_return:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

// x0=workspace,w1=node,x2=blob. Return 1 enabled, 0 disabled, 2 invalid.
.Lnode_enabled:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     w20, w1
    mov     x21, x2
    mov     x0, x19
    mov     w1, w20
    mov     x2, x21
    adr     x3, .Lstatus_name
    mov     w4, #6
    bl      .Lfind_property
    cmp     w1, #2
    b.eq    .Lenabled_invalid
    cbz     w1, .Lenabled_yes
    mov     x24, x0
    ldr     w9, [x24, #K18_FDT_PROPERTY_LENGTH]
    ldr     w10, [x24, #K18_FDT_PROPERTY_VALUE_OFFSET]
    add     x10, x21, x10
    cmp     w9, #5
    b.eq    .Lenabled_check_okay
    cmp     w9, #3
    b.eq    .Lenabled_check_ok
    cmp     w9, #9
    b.ne    .Lenabled_invalid
    adr     x11, .Ldisabled_string
    mov     x12, #9
    b       .Lenabled_compare
.Lenabled_check_okay:
    adr     x11, .Lokay_string
    mov     x12, #5
    b       .Lenabled_compare
.Lenabled_check_ok:
    adr     x11, .Lok_string
    mov     x12, #3
.Lenabled_compare:
    mov     x13, #0
.Lenabled_bytes:
    cmp     x13, x12
    b.hs    .Lenabled_invalid
    ldrb    w14, [x10, x13]
    ldrb    w15, [x11, x13]
    cmp     w14, w15
    b.ne    .Lenabled_invalid
    add     x13, x13, #1
    cbnz    w15, .Lenabled_bytes
    cmp     x12, #9
    b.eq    .Lenabled_no
.Lenabled_yes:
    mov     w0, #1
    b       .Lenabled_return
.Lenabled_no:
    mov     w0, #0
    b       .Lenabled_return
.Lenabled_invalid:
    mov     w0, #2
.Lenabled_return:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

// x0=workspace,w1=node,x2=blob,x3=out pair,x4=address cells,w5=size cells.
// Parses one big-endian reg tuple into x3={base,size}; return w0=0 on success.
.Lread_reg_tuple:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     w20, w1
    mov     x21, x2
    mov     x22, x3
    mov     w23, w4
    mov     w24, w5
    mov     x0, x19
    mov     w1, w20
    mov     x2, x21
    adr     x3, .Lreg_name
    mov     w4, #3
    bl      .Lfind_property
    cmp     w1, #1
    b.ne    .Lreg_tuple_fail
    add     w9, w23, w24
    lsl     w9, w9, #2
    ldr     w10, [x0, #K18_FDT_PROPERTY_LENGTH]
    cmp     w9, w10
    b.ne    .Lreg_tuple_fail
    ldr     w10, [x0, #K18_FDT_PROPERTY_VALUE_OFFSET]
    add     x10, x21, x10
    cmp     w23, #1
    b.eq    .Lreg_addr_32
    // FDT property values are only 4-byte aligned. SCTLR.A may be set, so
    // assemble each 64-bit cell from two aligned-safe 32-bit big-endian reads.
    ldr     w11, [x10]
    rev     w11, w11
    uxtw    x11, w11
    lsl     x11, x11, #32
    ldr     w13, [x10, #4]
    rev     w13, w13
    orr     x11, x11, x13
    add     x10, x10, #8
    b       .Lreg_size_start
.Lreg_addr_32:
    ldr     w11, [x10]
    rev     w11, w11
    uxtw    x11, w11
    add     x10, x10, #4
.Lreg_size_start:
    cmp     w24, #1
    b.eq    .Lreg_size_32
    ldr     w12, [x10]
    rev     w12, w12
    uxtw    x12, w12
    lsl     x12, x12, #32
    ldr     w13, [x10, #4]
    rev     w13, w13
    orr     x12, x12, x13
    b       .Lreg_values_ready
.Lreg_size_32:
    ldr     w12, [x10]
    rev     w12, w12
    uxtw    x12, w12
.Lreg_values_ready:
    cbz     x12, .Lreg_tuple_fail
    adds    x13, x11, x12
    b.cs    .Lreg_tuple_fail
    stp     x11, x12, [x22]
    mov     w0, #0
    b       .Lreg_tuple_return
.Lreg_tuple_fail:
    mov     w0, #1
.Lreg_tuple_return:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

// x0=workspace,w1=node,x2=blob. Validate the QEMU three-cell interrupt tuple.
// Returns w0=0 valid, 1 invalid.
.Lvalid_interrupts:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     w20, w1
    mov     x21, x2
    mov     x0, x19
    mov     w1, w20
    mov     x2, x21
    adr     x3, .Linterrupts_name
    mov     w4, #10
    bl      .Lfind_property
    cmp     w1, #1
    b.ne    .Lint_invalid
    ldr     w9, [x0, #K18_FDT_PROPERTY_LENGTH]
    cmp     w9, #12
    b.ne    .Lint_invalid
    ldr     w9, [x0, #K18_FDT_PROPERTY_VALUE_OFFSET]
    add     x9, x21, x9
    ldr     w10, [x9]
    rev     w10, w10
    cbnz    w10, .Lint_invalid
    ldr     w10, [x9, #4]
    rev     w10, w10
    cmp     w10, #987
    bhi     .Lint_invalid
    ldr     w11, [x9, #8]
    rev     w11, w11
    cmp     w11, #1
    b.eq    .Lint_valid_flags
    cmp     w11, #4
    b.ne    .Lint_invalid
.Lint_valid_flags:
    mov     w0, #0
    b       .Lint_return
.Lint_invalid:
    mov     w0, #1
.Lint_return:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

// Validate the single QEMU /memory node against the final EFI RAM map.
// x0=workspace,x1=blob,x2=boot_info,x3=platform_out,w4/w5=root cells.
// Return 0 on success, FDT_INVALID on malformed required properties, or
// UNSUPPORTED on an unsupported hierarchy/map disagreement.
.Lvalidate_memory:
    stp     x29, x30, [sp, #-112]!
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
    mov     w27, w4
    mov     w28, w5
    ldr     w23, [x19, #K18_FDT_WS_NODE_COUNT]
    mov     w24, #0
    mov     w25, #0
.Lmemory_node_loop:
    cmp     w24, w23
    b.hs    .Lmemory_nodes_done
    mov     x0, x19
    mov     w1, w24
    mov     x2, x20
    adr     x3, .Ldevice_type_name
    mov     w4, #11
    bl      .Lfind_property
    cmp     w1, #2
    b.eq    .Lmemory_bad
    cbz     w1, .Lmemory_node_next
    ldr     w9, [x0, #K18_FDT_PROPERTY_LENGTH]
    cmp     w9, #7
    b.ne    .Lmemory_node_next
    ldr     w10, [x0, #K18_FDT_PROPERTY_VALUE_OFFSET]
    add     x10, x20, x10
    adr     x11, .Lmemory_type_string
    mov     x12, #7
.Lmemory_type_compare:
    cbz     x12, .Lmemory_type_match
    ldrb    w13, [x10], #1
    ldrb    w14, [x11], #1
    cmp     w13, w14
    b.ne    .Lmemory_node_next
    sub     x12, x12, #1
    b       .Lmemory_type_compare
.Lmemory_type_match:
    add     x9, x19, #K18_FDT_WS_NODES_OFFSET_VALUE
    add     x9, x9, x24, lsl #5
    ldr     w10, [x9, #K18_FDT_NODE_PARENT]
    cbnz    w10, .Lmemory_unsupported
    add     w25, w25, #1
    cmp     w25, #1
    b.hi    .Lmemory_unsupported
    add     x3, sp, #96
    mov     x0, x19
    mov     w1, w24
    mov     x2, x20
    mov     w4, w27
    mov     w5, w28
    bl      .Lread_reg_tuple
    cbnz    w0, .Lmemory_bad
    ldr     x0, [sp, #96]
    ldr     x1, [sp, #104]
    mov     x2, x21
    bl      .Lprove_ram_range
    cbnz    w0, .Lmemory_unsupported
.Lmemory_node_next:
    add     w24, w24, #1
    b       .Lmemory_node_loop
.Lmemory_nodes_done:
    cbz     w25, .Lmemory_unsupported
    str     w25, [x22, #K18_PLATFORM_OUT_RAM_CHECKS]
    mov     w0, #0
    b       .Lmemory_return
.Lmemory_bad:
    mov     w0, #K18_PLATFORM_STATUS_FDT_INVALID
    b       .Lmemory_return
.Lmemory_unsupported:
    mov     w0, #K18_PLATFORM_STATUS_UNSUPPORTED
.Lmemory_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret

// Require every byte of an FDT memory tuple to be covered by RAM map rows.
// Non-RAM overlaps fail; contiguous adjacent RAM descriptors may cover it.
.Lprove_ram_range:
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    cbz     x20, .Lram_proof_fail
    adds    x22, x19, x20
    b.cs    .Lram_proof_fail
    mov     x23, x19
.Lram_coverage_loop:
    cmp     x23, x22
    b.hs    .Lram_proof_ok
    ldr     x25, [x21, #MEMORY_MAP_OFFSET]
    ldr     x26, [x21, #MEMORY_MAP_BYTES_OFFSET]
    ldr     x27, [x21, #DESCRIPTOR_BYTES_OFFSET]
    udiv    x24, x26, x27
    mov     x28, x23
    mov     x9, x25
.Lram_descriptor_loop:
    cbz     x24, .Lram_descriptor_done
    ldr     w10, [x9]
    ldr     x11, [x9, #8]
    ldr     x12, [x9, #24]
    cbz     x12, .Lram_descriptor_next
    lsr     x13, x12, #52
    cbnz    x13, .Lram_proof_fail
    lsl     x12, x12, #12
    adds    x14, x11, x12
    b.cs    .Lram_proof_fail
    // Ignore rows disjoint from the FDT range.
    cmp     x11, x22
    b.hs    .Lram_descriptor_next
    cmp     x14, x19
    b.ls    .Lram_descriptor_next
    cmp     w10, #1
    b.lo    .Lram_proof_fail
    cmp     w10, #7
    b.ls    .Lram_covering_row
    // EfiACPIReclaimMemory may contain the firmware DTB. It participates
    // only in this read-only /memory consistency proof.
    cmp     w10, #9
    b.ne    .Lram_proof_fail
.Lram_covering_row:
    cmp     x11, x23
    b.hi    .Lram_descriptor_next
    cmp     x14, x28
    csel    x28, x14, x28, hi
    b       .Lram_descriptor_next
.Lram_descriptor_next:
    add     x9, x9, x27
    subs    x24, x24, #1
    b.ne    .Lram_descriptor_loop
.Lram_descriptor_done:
    cmp     x28, x23
    b.ls    .Lram_proof_fail
    cmp     x28, x22
    csel    x23, x28, x22, lo
    b       .Lram_coverage_loop
.Lram_proof_ok:
    mov     w0, #0
    b       .Lram_proof_return
.Lram_proof_fail:
    mov     w0, #1
.Lram_proof_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret

// Copy checked memreserve entries and static /reserved-memory child reg ranges
// into the output exclusions list. Dynamic size allocation is unsupported.
.Lvalidate_reservations:
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     w22, w3
    mov     w23, w4
    ldr     w24, [x19, #K18_FDT_WS_RESERVATION_COUNT]
    cmp     w24, #K18_PLATFORM_MAX_RESERVATIONS
    b.hi    .Lreservation_unsupported
    mov     w25, #0
    ldr     x26, =K18_FDT_WS_RESERVATIONS_OFFSET_VALUE
    add     x26, x19, x26
.Lmemreserve_loop:
    cmp     w25, w24
    b.hs    .Lfind_reserved_memory_node
    ldr     x0, [x26]
    ldr     x1, [x26, #8]
    mov     x2, x21
    bl      .Lappend_reservation
    cbnz    w0, .Lreservation_unsupported
    add     x26, x26, #K18_FDT_RESERVATION_BYTES
    add     w25, w25, #1
    b       .Lmemreserve_loop
.Lfind_reserved_memory_node:
    ldr     w24, [x19, #K18_FDT_WS_NODE_COUNT]
    mov     w25, #0
    mov     w26, #-1
.Lreserved_parent_scan:
    cmp     w25, w24
    b.hs    .Lreserved_parent_done
    add     x9, x19, #K18_FDT_WS_NODES_OFFSET_VALUE
    add     x9, x9, x25, lsl #5
    ldr     w10, [x9, #K18_FDT_NODE_PARENT]
    cbnz    w10, .Lreserved_parent_next
    ldr     w10, [x9, #K18_FDT_NODE_NAME_LENGTH]
    cmp     w10, #15
    b.ne    .Lreserved_parent_next
    ldr     w11, [x9, #K18_FDT_NODE_NAME_OFFSET]
    add     x11, x20, x11
    adr     x12, .Lreserved_memory_name
    mov     x13, #15
.Lreserved_parent_name_loop:
    cbz     x13, .Lreserved_parent_name_match
    ldrb    w14, [x11], #1
    ldrb    w15, [x12], #1
    cmp     w14, w15
    b.ne    .Lreserved_parent_next
    sub     x13, x13, #1
    b       .Lreserved_parent_name_loop
.Lreserved_parent_name_match:
    cmn     w26, #1
    b.ne    .Lreservation_unsupported
    mov     w26, w25
.Lreserved_parent_next:
    add     w25, w25, #1
    b       .Lreserved_parent_scan
.Lreserved_parent_done:
    cmn     w26, #1
    b.eq    .Lreservation_success
    // This bounded profile requires reserved-memory cell widths to match root.
    mov     x0, x19
    mov     w1, w26
    mov     x2, x20
    adr     x3, .Laddress_cells_name
    mov     w4, #14
    bl      .Lfind_property
    cmp     w1, #1
    b.ne    .Lreservation_bad
    ldr     w9, [x0, #K18_FDT_PROPERTY_LENGTH]
    cmp     w9, #4
    b.ne    .Lreservation_bad
    ldr     w9, [x0, #K18_FDT_PROPERTY_VALUE_OFFSET]
    add     x9, x20, x9
    ldr     w10, [x9]
    rev     w10, w10
    cmp     w10, w22
    b.ne    .Lreservation_unsupported
    mov     x0, x19
    mov     w1, w26
    mov     x2, x20
    adr     x3, .Lsize_cells_name
    mov     w4, #11
    bl      .Lfind_property
    cmp     w1, #1
    b.ne    .Lreservation_bad
    ldr     w9, [x0, #K18_FDT_PROPERTY_LENGTH]
    cmp     w9, #4
    b.ne    .Lreservation_bad
    ldr     w9, [x0, #K18_FDT_PROPERTY_VALUE_OFFSET]
    add     x9, x20, x9
    ldr     w10, [x9]
    rev     w10, w10
    cmp     w10, w23
    b.ne    .Lreservation_unsupported
    mov     x0, x19
    mov     w1, w26
    mov     x2, x20
    adr     x3, .Lranges_name
    mov     w4, #6
    bl      .Lfind_property
    cmp     w1, #2
    b.eq    .Lreservation_bad
    cbz     w1, .Lreservation_unsupported
    ldr     w9, [x0, #K18_FDT_PROPERTY_LENGTH]
    cbnz    w9, .Lreservation_unsupported
.Lreserved_children_start:
    mov     w25, #0
.Lreserved_children_loop:
    cmp     w25, w24
    b.hs    .Lreservation_success
    add     x9, x19, #K18_FDT_WS_NODES_OFFSET_VALUE
    add     x9, x9, x25, lsl #5
    ldr     w10, [x9, #K18_FDT_NODE_PARENT]
    cmp     w10, w26
    b.ne    .Lreserved_child_next
    // Dynamic size requests cannot be silently ignored.
    mov     x0, x19
    mov     w1, w25
    mov     x2, x20
    adr     x3, .Lsize_property_name
    mov     w4, #4
    bl      .Lfind_property
    cmp     w1, #2
    b.eq    .Lreservation_bad
    cbnz    w1, .Lreservation_unsupported
    mov     x0, x19
    mov     w1, w25
    mov     x2, x20
    adr     x3, .Lreg_name
    mov     w4, #3
    bl      .Lfind_property
    cmp     w1, #2
    b.eq    .Lreservation_bad
    cbz     w1, .Lreserved_child_next
    add     x3, sp, #96
    mov     x0, x19
    mov     w1, w25
    mov     x2, x20
    mov     w4, w22
    mov     w5, w23
    bl      .Lread_reg_tuple
    cbnz    w0, .Lreservation_bad
    ldr     x0, [sp, #96]
    ldr     x1, [sp, #104]
    mov     x2, x21
    bl      .Lappend_reservation
    cbnz    w0, .Lreservation_unsupported
.Lreserved_child_next:
    add     w25, w25, #1
    b       .Lreserved_children_loop
.Lreservation_bad:
    mov     w0, #K18_PLATFORM_STATUS_FDT_INVALID
    b       .Lreservation_return
.Lreservation_unsupported:
    mov     w0, #K18_PLATFORM_STATUS_UNSUPPORTED
    b       .Lreservation_return
.Lreservation_success:
    mov     w0, #0
.Lreservation_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret

// Append one nonempty nonwrapping exclusion, rejecting overlap/overflow/capacity.
.Lappend_reservation:
    cbz     x1, .Lappend_reservation_fail
    adds    x9, x0, x1
    b.cs    .Lappend_reservation_fail
    ldr     w10, [x2, #K18_PLATFORM_OUT_RESERVATIONS]
    cmp     w10, #K18_PLATFORM_MAX_RESERVATIONS
    b.hs    .Lappend_reservation_fail
    add     x11, x2, #K18_PLATFORM_OUT_RESERVED_OFFSET
    mov     x12, #0
.Lappend_reservation_scan:
    cmp     x12, x10
    b.hs    .Lappend_reservation_store
    add     x13, x11, x12, lsl #4
    ldr     x14, [x13]
    ldr     x15, [x13, #8]
    adds    x16, x14, x15
    b.cs    .Lappend_reservation_fail
    cmp     x0, x16
    b.hs    .Lappend_reservation_next
    cmp     x14, x9
    b.lo    .Lappend_reservation_fail
.Lappend_reservation_next:
    add     x12, x12, #1
    b       .Lappend_reservation_scan
.Lappend_reservation_store:
    add     x13, x11, x10, lsl #4
    stp     x0, x1, [x13]
    add     w10, w10, #1
    str     w10, [x2, #K18_PLATFORM_OUT_RESERVATIONS]
    mov     w0, #0
    ret
.Lappend_reservation_fail:
    mov     w0, #1
    ret

// x0=base,x1=size. Require full page-rounded EFI type-11 coverage and no RAM.
// Returns 0 only for an authorized interval; it makes no device accesses.
.Lprove_uart_range:
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0
    mov     x20, x1
    mov     x25, x2                       // boot_info for descriptor lookup
    add     x21, x19, x20
    cmp     x21, x19
    b.lo    .Lproof_fail
    and     x22, x19, #0xfffffffffffff000
    adds    x23, x21, #4095
    b.cs    .Lproof_fail
    and     x23, x23, #0xfffffffffffff000
    mov     x24, x22
.Lproof_loop:
    cmp     x24, x23
    b.hs    .Lproof_ok
    mov     x9, x24
    ldr     x10, [x25, #MEMORY_MAP_OFFSET]
    ldr     x11, [x25, #MEMORY_MAP_BYTES_OFFSET]
    ldr     x12, [x25, #DESCRIPTOR_BYTES_OFFSET]
    udiv    x13, x11, x12
    mov     x14, x10
    mov     x15, #0                       // furthest covering MMIO end
.Lproof_desc:
    cbz     x13, .Lproof_desc_done
    ldr     w16, [x14]
    ldr     x17, [x14, #8]
    ldr     x0, [x14, #24]
    cbz     x0, .Lproof_desc_next
    lsr     x1, x0, #52
    cbnz    x1, .Lproof_fail
    lsl     x0, x0, #12
    adds    x1, x17, x0
    b.cs    .Lproof_fail
    // Any descriptor overlapping the rounded mapping must be type 11.
    cmp     x22, x1
    b.hs    .Lproof_type_check
    cmp     x17, x23
    b.hs    .Lproof_type_check
    cmp     w16, #11
    b.ne    .Lproof_fail
.Lproof_type_check:
    cmp     w16, #11
    b.ne    .Lproof_desc_next
    cmp     x17, x9
    b.hi    .Lproof_desc_next
    cmp     x1, x9
    b.ls    .Lproof_desc_next
    cmp     x1, x15
    csel    x15, x1, x15, hi
.Lproof_desc_next:
    add     x14, x14, x12
    subs    x13, x13, #1
    b.ne    .Lproof_desc
.Lproof_desc_done:
    cmp     x15, x9
    b.ls    .Lproof_fail
    cmp     x15, x23
    csel    x24, x15, x23, lo
    b       .Lproof_loop
.Lproof_ok:
    mov     w0, #0
    b       .Lproof_return
.Lproof_fail:
    mov     w0, #1
.Lproof_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret

    .section .rodata,"a"
.Lcompatible_name: .asciz "compatible"
.Llinux_dummy_virt: .ascii "linux,dummy-virt"
.Lstatus_name: .asciz "status"
.Lreg_name: .asciz "reg"
.Lpl011_compatible: .asciz "arm,pl011"
.Lvirtio_compatible: .asciz "virtio,mmio"
.Ltimer_compatible: .asciz "arm,armv8-timer"
.Laddress_cells_name: .asciz "#address-cells"
.Lsize_cells_name: .asciz "#size-cells"
.Linterrupts_name: .asciz "interrupts"
.Linterrupts_extended_name: .asciz "interrupts-extended"
.Linterrupt_parent_name: .asciz "interrupt-parent"
.Linterrupt_controller_name: .asciz "interrupt-controller"
.Linterrupt_cells_name: .asciz "#interrupt-cells"
.Lphandle_name: .asciz "phandle"
.Llinux_phandle_name: .asciz "linux,phandle"
.Lgicv2_compatible: .asciz "arm,cortex-a15-gic"
.balign 4
.Lgictimer_irq_ids: .word 13, 14, 11, 10
.Ldevice_type_name: .asciz "device_type"
.Lmemory_type_string: .asciz "memory"
.Lreserved_memory_name: .ascii "reserved-memory"
.Lranges_name: .asciz "ranges"
.Lsize_property_name: .asciz "size"
.Ldma_coherent_name: .asciz "dma-coherent"
.Ldma_noncoherent_name: .asciz "dma-noncoherent"
.Linterconnects_name: .asciz "interconnects"
.Linterconnect_names_name: .asciz "interconnect-names"
.Ldisabled_string: .asciz "disabled"
.Lokay_string: .asciz "okay"
.Lok_string: .asciz "ok"
