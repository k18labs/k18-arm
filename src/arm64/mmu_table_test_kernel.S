// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
#include "boot_abi.inc"
#include "phase2_fdt_abi.inc"
#include "phase2_platform_abi.inc"
#include "phase2_memory_abi.inc"
#include "phase2_mmu_abi.inc"

#ifndef K18_MMU_EXPECT_LIVE_STATUS
#define K18_MMU_EXPECT_LIVE_STATUS 3
#endif
#if K18_MMU_EXPECT_LIVE_STATUS != 0 && K18_MMU_EXPECT_LIVE_STATUS != 3
#error "K18_MMU_EXPECT_LIVE_STATUS must be 0 (validated DTB) or 3 (FDT_MISSING)"
#endif

// Task 5 guest test. The copied boot record points at a bounded independent
// map/FDT pair; the live AAVMF handoff remains available in the original record.
    .section .text.entry,"ax"
    .balign 4
    .global kernel_entry
    .type kernel_entry,%function
kernel_entry:
    cbz     x0, .Lpark_fail
    mov     x19, x0
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    adrp    x20, k18_mmu_test_result
    add     x20, x20, :lo12:k18_mmu_test_result
    ldr     x9, =K18_MMU_TEST_MAGIC
    str     x9, [x20]
    mov     w9, #1
    str     w9, [x20, #8]
    str     wzr, [x20, #12]
    str     wzr, [x20, #16]
    str     wzr, [x20, #20]
    ldr     x9, [x19, #FDT_OFFSET]
    str     x9, [x20, #168]
    ldr     x9, [x19, #FDT_BYTES_OFFSET]
    str     x9, [x20, #176]

    // Validate the actual firmware handoff before replacing it with synthetic
    // inputs. The EFI loader already proved the configuration-table source is
    // ACPI Reclaim; this copied FDT is EFI_LOADER_DATA.
#if K18_MMU_EXPECT_LIVE_STATUS == 0
    ldr     x0, [x19, #FDT_OFFSET]
    ldr     x1, [x19, #FDT_BYTES_OFFSET]
    cbz     x0, .Lfail_live_profile
    cmp     x1, #40
    b.lo    .Lfail_live_profile
    cmp     x1, #262144
    b.hi    .Lfail_live_profile
    adds    x9, x0, x1
    b.cs    .Lfail_live_profile
    adrp    x2, k18_fdt_test_workspace
    add     x2, x2, :lo12:k18_fdt_test_workspace
    bl      k18_fdt_validate
    cbnz    x0, .Lfail_live_profile
    adrp    x0, k18_fdt_test_workspace
    add     x0, x0, :lo12:k18_fdt_test_workspace
#else
    mov     x0, #0
#endif
    mov     x1, x19
    adrp    x2, k18_platform_test_output
    add     x2, x2, :lo12:k18_platform_test_output
    bl      k18_platform_discover
    cmp     x0, #K18_MMU_EXPECT_LIVE_STATUS
    b.ne    .Lfail_live_profile
    str     w0, [x20, #20]                 // Success record carries live status.

    // Copy the validated real loader fields, then replace only map and FDT
    // pointers with the deterministic fixture inputs used by this test.
    adrp    x21, .Lsynthetic_boot_info
    add     x21, x21, :lo12:.Lsynthetic_boot_info
    str     x21, [x20, #48]
    mov     x22, x19
    mov     x23, #BOOT_INFO_SIZE
    mov     x24, #0
.Lcopy_boot_info:
    add     x0, x22, x24
    add     x1, x21, x24
    ldp     x9, x10, [x0]
    stp     x9, x10, [x1]
    add     x24, x24, #16
    cmp     x24, x23
    b.lo    .Lcopy_boot_info
    ldr     x9, [x21, #KERNEL_BASE_OFFSET]
    str     x9, [x20, #152]
    ldr     x9, [x21, #KERNEL_BYTES_OFFSET]
    str     x9, [x20, #160]

    adrp    x9, .Lsynthetic_map
    add     x9, x9, :lo12:.Lsynthetic_map
    str     x9, [x21, #MEMORY_MAP_OFFSET]
    mov     x10, #120
    str     x10, [x21, #MEMORY_MAP_BYTES_OFFSET]
    mov     x10, #40
    str     x10, [x21, #DESCRIPTOR_BYTES_OFFSET]
    mov     w10, #1
    str     w10, [x21, #DESCRIPTOR_VERSION_OFFSET]
    adrp    x9, k18_platform_fixture_alternate_virtio_entry
    add     x9, x9, :lo12:k18_platform_fixture_alternate_virtio_entry
    ldrsw   x10, [x9]
    adrp    x11, k18_platform_fixture_table
    add     x11, x11, :lo12:k18_platform_fixture_table
    add     x10, x11, x10
    ldr     w11, [x9, #4]
    str     x10, [x21, #FDT_OFFSET]
    str     x11, [x21, #FDT_BYTES_OFFSET]
    mov     w11, #(FDT_VALID|QEMU_VIRT_PL011)
    str     w11, [x21, #FLAGS_OFFSET]
    mov     w11, #PLATFORM_QEMU_VIRT
    str     w11, [x21, #PLATFORM_ID_OFFSET]
    mov     x11, #QEMU_VIRT_UART_BASE
    str     x11, [x21, #UART_BASE_OFFSET]

    // Validate the generated fixture using the actual assembly parser and
    // platform-discovery routines before handing their record to the builder.
    adrp    x22, k18_fdt_test_workspace
    add     x22, x22, :lo12:k18_fdt_test_workspace
    mov     x0, x10
    mov     x1, x11
    // x11 now contains the UART constant; load the FDT size from boot-info.
    ldr     x1, [x21, #FDT_BYTES_OFFSET]
    mov     x2, x22
    bl      k18_fdt_validate
    cbnz    x0, .Lfail_fdt
    adrp    x23, k18_platform_test_output
    add     x23, x23, :lo12:k18_platform_test_output
    mov     x0, x22
    mov     x1, x21
    mov     x2, x23
    bl      k18_platform_discover
    cbnz    x0, .Lfail_platform
    mov     x0, x21
    mov     x1, x23
    adrp    x2, k18_memory_state
    add     x2, x2, :lo12:k18_memory_state
    bl      k18_memory_init
    cbnz    x0, .Lfail_memory

    // Builder argument and ABI failures must reject before allocating tables.
    add     x0, x21, #1
    mov     x1, x23
    adrp    x2, k18_memory_state
    add     x2, x2, :lo12:k18_memory_state
    mov     x3, xzr
    bl      k18_mmu_build
    cmp     x0, #K18_MMU_STATUS_ARGUMENT
    b.ne    .Lfail_bad_argument
    bl      .Lcount_fixture
    mov     x0, x21
    mov     x1, x23
    adrp    x2, k18_memory_state
    add     x2, x2, :lo12:k18_memory_state
    add     x2, x2, #1
    mov     x3, xzr
    bl      k18_mmu_build
    cmp     x0, #K18_MMU_STATUS_ARGUMENT
    b.ne    .Lfail_bad_state
    bl      .Lcount_fixture

    // A failed Task 3 record and malformed final-map stride are rejected.
    ldr     x25, [x23, #K18_PLATFORM_OUT_MAGIC]
    str     xzr, [x23, #K18_PLATFORM_OUT_MAGIC]
    bl      .Lcall_mmu
    cmp     x0, #K18_MMU_STATUS_PLATFORM
    b.ne    .Lfail_bad_platform
    str     x25, [x23, #K18_PLATFORM_OUT_MAGIC]
    bl      .Lcount_fixture
    ldr     x25, [x21, #DESCRIPTOR_BYTES_OFFSET]
    mov     x9, #32
    str     x9, [x21, #DESCRIPTOR_BYTES_OFFSET]
    bl      .Lcall_mmu
    cmp     x0, #K18_MMU_STATUS_BOOT_INFO
    b.ne    .Lfail_bad_stride
    str     x25, [x21, #DESCRIPTOR_BYTES_OFFSET]
    bl      .Lcount_fixture
    ldr     x25, [x21, #MEMORY_MAP_OFFSET]
    ldr     x9, =0xfffffffffffffff8
    str     x9, [x21, #MEMORY_MAP_OFFSET]
    bl      .Lcall_mmu
    cmp     x0, #K18_MMU_STATUS_BOOT_INFO
    b.ne    .Lfail_map_wrap
    str     x25, [x21, #MEMORY_MAP_OFFSET]
    bl      .Lcount_fixture

    // Descriptor rows above PARange and above the 39-bit identity VA limit
    // fail before any table allocation. Keep the normalized record and raw
    // EFI row synchronized so this tests the corresponding range guard.
    adrp    x26, .Lsynthetic_map
    add     x26, x26, :lo12:.Lsynthetic_map
    ldr     x25, [x26, #8]
    ldr     x24, [x26, #24]
    adrp    x27, k18_memory_state
    add     x27, x27, :lo12:k18_memory_state
    mov     x9, #K18_MEMORY_DESCRIPTOR_OFFSET
    add     x27, x27, x9
    ldr     x28, [x27, #K18_MEMORY_DESC_END]
    ldr     x9, =0x0001000000000000
    str     x9, [x26, #8]
    mov     x10, #1
    str     x10, [x26, #24]
    str     x9, [x27, #K18_MEMORY_DESC_START]
    add     x10, x9, #K18_MMU_PAGE_BYTES
    str     x10, [x27, #K18_MEMORY_DESC_END]
    bl      .Lcall_mmu
    cmp     x0, #K18_MMU_STATUS_PA_WIDTH
    b.ne    .Lfail_pa_width
    bl      .Lcount_fixture
    ldr     x9, =0x0000008000000000
    str     x9, [x26, #8]
    str     x9, [x27, #K18_MEMORY_DESC_START]
    add     x10, x9, #K18_MMU_PAGE_BYTES
    str     x10, [x27, #K18_MEMORY_DESC_END]
    bl      .Lcall_mmu
    cmp     x0, #K18_MMU_STATUS_RANGE
    b.ne    .Lfail_va_width
    bl      .Lcount_fixture
    str     x25, [x26, #8]
    str     x24, [x26, #24]
    str     x25, [x27, #K18_MEMORY_DESC_START]
    str     x28, [x27, #K18_MEMORY_DESC_END]

    // Even a successful-looking platform record cannot authorize a rounded
    // UART page without complete EFI type-11 coverage. This late failure may
    // consume table pages, so reinitialize the allocator afterward.
    ldr     x25, [x23, #K18_PLATFORM_OUT_UART_BASE]
    ldr     x9, =0x09001000
    str     x9, [x23, #K18_PLATFORM_OUT_UART_BASE]
    bl      .Lcall_mmu
    cmp     x0, #K18_MMU_STATUS_PLATFORM
    b.ne    .Lfail_uart_coverage
    str     x25, [x23, #K18_PLATFORM_OUT_UART_BASE]
    bl      .Lcount_fixture

    // A candidate crossing the last type-11 page must fail closed: the
    // rounded aperture is not fully covered by the synthetic EFI map.
    ldr     x25, [x23, #K18_PLATFORM_OUT_VIRTIO_OFFSET]
    ldr     x9, =0x0b000f00
    str     x9, [x23, #K18_PLATFORM_OUT_VIRTIO_OFFSET]
    bl      .Lcall_mmu
    cmp     x0, #K18_MMU_STATUS_PLATFORM
    b.ne    .Lfail_virtio_coverage
    str     x25, [x23, #K18_PLATFORM_OUT_VIRTIO_OFFSET]
    mov     x0, x21
    mov     x1, x23
    adrp    x2, k18_memory_state
    add     x2, x2, :lo12:k18_memory_state
    bl      k18_memory_init
    cbnz    x0, .Lfail_memory_reset
    bl      .Lcount_fixture

    // Even if the platform record is altered after discovery, page-overlap
    // between two virtio candidates cannot produce two authorizations.
    ldr     w25, [x23, #K18_PLATFORM_OUT_VIRTIO_COUNT]
    ldr     x9, [x23, #K18_PLATFORM_OUT_VIRTIO_OFFSET]
    ldr     x10, [x23, #(K18_PLATFORM_OUT_VIRTIO_OFFSET+8)]
    add     x11, x23, #K18_PLATFORM_OUT_VIRTIO_OFFSET
    add     x11, x11, #K18_PLATFORM_RANGE_BYTES
    stp     x9, x10, [x11]
    mov     w9, #2
    str     w9, [x23, #K18_PLATFORM_OUT_VIRTIO_COUNT]
    bl      .Lcall_mmu
    cmp     x0, #K18_MMU_STATUS_PLATFORM
    b.ne    .Lfail_virtio_overlap
    str     w25, [x23, #K18_PLATFORM_OUT_VIRTIO_COUNT]
    mov     x0, x21
    mov     x1, x23
    adrp    x2, k18_memory_state
    add     x2, x2, :lo12:k18_memory_state
    bl      k18_memory_init
    cbnz    x0, .Lfail_memory_reset
    bl      .Lcount_fixture

    // Make the current stack range alias the boot-info page. Task 4 subtracts
    // the overlapping reservation safely, but the builder must reject the
    // later RW stack overlay after the page has become RO/XN metadata.
    ldr     x24, [x21, #KERNEL_STACK_BASE_OFFSET]
    ldr     x25, [x21, #KERNEL_STACK_BYTES_OFFSET]
    lsr     x9, x21, #K18_MMU_PAGE_SHIFT
    lsl     x9, x9, #K18_MMU_PAGE_SHIFT
    str     x9, [x21, #KERNEL_STACK_BASE_OFFSET]
    mov     x9, #K18_MMU_PAGE_BYTES
    str     x9, [x21, #KERNEL_STACK_BYTES_OFFSET]
    mov     x0, x21
    mov     x1, x23
    adrp    x2, k18_memory_state
    add     x2, x2, :lo12:k18_memory_state
    bl      k18_memory_init
    cbnz    x0, .Lfail_memory_reset
.Lfixture_metadata_stack_alias:
    bl      .Lcall_mmu
    cmp     x0, #K18_MMU_STATUS_CONFLICT
    b.ne    .Lfail_alias_conflict
    bl      .Lverify_metadata_remains_ro
    str     w0, [x20, #232]
    cbnz    x0, .Lfail_alias_leaf
    bl      .Lcount_fixture
    str     x24, [x21, #KERNEL_STACK_BASE_OFFSET]
    str     x25, [x21, #KERNEL_STACK_BYTES_OFFSET]

    mov     x0, x21
    mov     x1, x23
    adrp    x2, k18_memory_state
    add     x2, x2, :lo12:k18_memory_state
    bl      k18_memory_init
    cbnz    x0, .Lfail_memory_reset

    mov     x0, x21
    mov     x1, x23
    adrp    x2, k18_memory_state
    add     x2, x2, :lo12:k18_memory_state
    mov     x3, xzr
    bl      k18_mmu_build
    cbnz    x0, .Lfail_mmu

    adrp    x9, k18_mmu_output
    add     x9, x9, :lo12:k18_mmu_output
    ldr     x10, [x9, #K18_MMU_OUT_MAGIC]
    ldr     x11, =K18_MMU_MAGIC
    cmp     x10, x11
    b.ne    .Lfail_output
    ldr     w10, [x9, #K18_MMU_OUT_STATUS]
    cbnz    w10, .Lfail_output
    ldr     x10, [x9, #K18_MMU_OUT_TTBR0]
    str     x10, [x20, #24]
    ldr     x10, [x9, #K18_MMU_OUT_TCR]
    str     x10, [x20, #32]
    ldr     x10, [x9, #K18_MMU_OUT_MAIR]
    str     x10, [x20, #40]
    ldr     w10, [x9, #K18_MMU_OUT_PA_BITS]
    str     w10, [x20, #184]
    ldr     w10, [x9, #K18_MMU_OUT_PARANGE]
    str     w10, [x20, #188]
    ldr     w10, [x9, #K18_MMU_OUT_TABLE_COUNT]
    str     w10, [x20, #192]
    ldr     w10, [x9, #K18_MMU_OUT_MAPPING_COUNT]
    str     w10, [x20, #196]
    adrp    x10, k18_mmu_output
    add     x10, x10, :lo12:k18_mmu_output
    str     x10, [x20, #208]
    adrp    x10, k18_mmu_allowed_extents
    add     x10, x10, :lo12:k18_mmu_allowed_extents
    str     x10, [x20, #216]
    ldr     w10, [x9, #K18_MMU_OUT_ALLOWED_COUNT]
    str     w10, [x20, #224]
    mrs     x10, SCTLR_EL1
    str     x10, [x20, #200]
    ldr     x10, [x21, #MEMORY_MAP_OFFSET]
    str     x10, [x20, #56]
    ldr     x10, [x21, #MEMORY_MAP_BYTES_OFFSET]
    str     x10, [x20, #64]
    str     x23, [x20, #72]
    adrp    x10, k18_memory_state
    add     x10, x10, :lo12:k18_memory_state
    str     x10, [x20, #80]
    ldr     x10, [x23, #K18_PLATFORM_OUT_UART_BASE]
    str     x10, [x20, #88]
    ldr     x10, [x23, #K18_PLATFORM_OUT_UART_BYTES]
    str     x10, [x20, #96]
    mov     x10, #0x40000000
    str     x10, [x20, #104]
    mov     x10, #0x50000000
    str     x10, [x20, #112]
    ldr     x10, [x21, #KERNEL_STACK_BASE_OFFSET]
    str     x10, [x20, #120]
    ldr     x10, [x21, #KERNEL_STACK_BYTES_OFFSET]
    str     x10, [x20, #128]
    ldr     x10, [x21, #EXCEPTION_STACK_BASE_OFFSET]
    str     x10, [x20, #136]
    mov     x10, #EXCEPTION_STACK_SIZE
    str     x10, [x20, #144]
    mov     w10, #1
    str     w10, [x20, #12]
    bl      .Lcount_fixture
.Lpark:
    mov     x29, x20
    msr     DAIFSet, #15
.Lwait:
    wfe
    b       .Lwait
.Lfail_fdt:
    mov     w9, #1
    b       .Lfail
.Lfail_platform:
    mov     w9, #2
    b       .Lfail
.Lfail_memory:
    mov     w9, #3
    b       .Lfail
.Lfail_mmu:
    mov     w9, #4
    b       .Lfail
.Lfail_output:
    mov     w9, #5
    b       .Lfail
.Lfail_bad_argument:
    mov     w9, #6
    b       .Lfail
.Lfail_bad_state:
    mov     w9, #7
    b       .Lfail
.Lfail_bad_platform:
    mov     w9, #8
    b       .Lfail
.Lfail_bad_stride:
    mov     w9, #9
    b       .Lfail
.Lfail_map_wrap:
    mov     w9, #10
    b       .Lfail
.Lfail_pa_width:
    mov     w9, #11
    b       .Lfail
.Lfail_va_width:
    mov     w9, #12
    b       .Lfail
.Lfail_uart_coverage:
    mov     w9, #13
    b       .Lfail
.Lfail_virtio_coverage:
    mov     w9, #17
    b       .Lfail
.Lfail_virtio_overlap:
    mov     w9, #18
    b       .Lfail
.Lfail_memory_reset:
    mov     w9, #14
    b       .Lfail
.Lfail_alias_conflict:
    mov     w9, #15
    b       .Lfail
.Lfail_alias_leaf:
    mov     w9, #16
    b       .Lfail
.Lfail_live_profile:
    mov     w9, #19
.Lfail:
    str     w9, [x20, #20]
    mov     w10, #2
    str     w10, [x20, #12]
    b       .Lpark
.Lpark_fail:
    msr     DAIFSet, #15
    wfe
    b       .Lpark_fail

// Call the builder with the shared validated fixture and preserve caller LR.
.Lcall_mmu:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, x21
    mov     x1, x23
    adrp    x2, k18_memory_state
    add     x2, x2, :lo12:k18_memory_state
    mov     x3, xzr
    bl      k18_mmu_build
    ldp     x29, x30, [sp], #16
    ret

// Confirm a rejected stack overlay leaves the existing boot-info mapping
// exactly RO/XN, Normal WBWA/inner-shareable, EL0-denied, and identity mapped.
.Lverify_metadata_remains_ro:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    adrp    x9, k18_mmu_root_work
    add     x9, x9, :lo12:k18_mmu_root_work
    ldr     x9, [x9]
    ubfx    x10, x21, #30, #9
    ldr     x9, [x9, x10, lsl #3]
    lsr     x9, x9, #K18_MMU_PAGE_SHIFT
    lsl     x9, x9, #K18_MMU_PAGE_SHIFT
    ubfx    x10, x21, #21, #9
    ldr     x9, [x9, x10, lsl #3]
    lsr     x9, x9, #K18_MMU_PAGE_SHIFT
    lsl     x9, x9, #K18_MMU_PAGE_SHIFT
    ubfx    x10, x21, #12, #9
    ldr     x12, [x9, x10, lsl #3]
    ubfx    x13, x12, #K18_MMU_PAGE_SHIFT, #36
    lsl     x13, x13, #K18_MMU_PAGE_SHIFT
    lsr     x14, x21, #K18_MMU_PAGE_SHIFT
    lsl     x14, x14, #K18_MMU_PAGE_SHIFT
    cmp     x13, x14
    b.eq    .Lverify_ro_pa_ok
    str     x13, [x20, #240]
    str     x14, [x20, #248]
    b       .Lverify_ro_bad_pa
.Lverify_ro_pa_ok:
    and     x13, x12, #0x0fff
    cmp     x13, #0x0f83             // Valid page, AF/nG, inner-shareable, AP=RO.
    b.ne    .Lverify_ro_bad_attrs
    ubfx    x13, x12, #53, #2
    cmp     x13, #3                  // PXN and UXN both set.
    b.ne    .Lverify_ro_bad_xn
    mov     x0, #0
    b       .Lverify_ro_done
.Lverify_ro_bad_pa:
    mov     x0, #1
    b       .Lverify_ro_done
.Lverify_ro_bad_attrs:
    mov     x0, #2
    b       .Lverify_ro_done
.Lverify_ro_bad_xn:
    mov     x0, #3
.Lverify_ro_done:
    ldp     x29, x30, [sp], #16
    ret
.Lcount_fixture:
    ldr     w9, [x20, #16]
    add     w9, w9, #1
    str     w9, [x20, #16]
    ret

    .section .bss,"aw",%nobits
    .balign 8
.Lsynthetic_boot_info:
    .zero BOOT_INFO_SIZE

    .section .data,"aw"
    .balign 8
.Lsynthetic_map:
    // EFI descriptor v1: type, pad, physical start, virtual start, pages, attributes.
    .word 7
    .word 0
    .quad 0x40000000
    .quad 0
    .quad 65536
    .quad 0
    .word 11
    .word 0
    .quad 0x09000000
    .quad 0
    .quad 1
    .quad 0
    .word 11
    .word 0
    .quad 0x0b000000
    .quad 0
    .quad 1
    .quad 0

    .section .bss,"aw",%nobits
    .balign 8
    .global k18_mmu_test_result
k18_mmu_test_result:
    .zero 256
    .balign 8
k18_platform_test_output:
    .zero K18_PLATFORM_OUT_BYTES
    .balign 8
k18_fdt_test_workspace:
    .zero K18_FDT_WORKSPACE_BYTES

    .include "platform_fixture.inc"

    .section .note.GNU-stack,"",%progbits
