// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
#include "boot_abi.inc"
#include "phase2_fdt_abi.inc"
#include "phase2_platform_abi.inc"
#include "phase2_memory_abi.inc"
#include "phase2_mmu_abi.inc"
#include "smp_abi.inc"

// Build three architectural levels for 39-bit TTBR0 with 4 KiB granules:
// L1 root [38:30], L2 [29:21], and L3 page leaves [20:12].  There is no L0.
// The routine never writes TCR_EL1, TTBR0_EL1, MAIR_EL1, or SCTLR_EL1.
    .text
    .p2align 2
    .global k18_mmu_build
    .type k18_mmu_build,%function
k18_mmu_build:
    cbz     x0, .Lmmu_argument
    cbz     x1, .Lmmu_argument
    cbz     x2, .Lmmu_argument
    tst     x0, #7
    b.ne    .Lmmu_argument
    tst     x1, #7
    b.ne    .Lmmu_argument
    tst     x2, #7
    b.ne    .Lmmu_argument
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    str     x3, [sp, #96]                 // optional validated per-core state
    mov     x19, x0                         // boot_info
    mov     x20, x1                         // validated Task 3 record
    mov     x21, x2                         // Task 4 state
    adrp    x9, k18_mmu_stage
    add     x9, x9, :lo12:k18_mmu_stage
    str     wzr, [x9]
    adrp    x9, k18_mmu_output
    add     x9, x9, :lo12:k18_mmu_output
    mov     x10, #(K18_MMU_OUT_BYTES/16)
.Lmmu_clear_output:
    stp     xzr, xzr, [x9], #16
    subs    x10, x10, #1
    b.ne    .Lmmu_clear_output
    // A rejected build may have mapped several RAM pages before discovering
    // an invalid late platform range. Do not carry its private leaf count into
    // the next invocation (the guest deliberately retries after such a case).
    adrp    x9, k18_mmu_mapping_count_work
    add     x9, x9, :lo12:k18_mmu_mapping_count_work
    str     wzr, [x9]
    adrp    x9, k18_mmu_work
    add     x9, x9, :lo12:k18_mmu_work
    mov     x10, #(K18_MMU_WORK_BYTES/16)
.Lmmu_clear_work:
    stp     xzr, xzr, [x9], #16
    subs    x10, x10, #1
    b.ne    .Lmmu_clear_work

    // Require translation and data/instruction caches to remain disabled.
    mrs     x9, SCTLR_EL1
    mov     x10, #0x1005
    and     x10, x9, x10
    cbnz    x10, .Lmmu_enabled
    adrp    x10, k18_mmu_sctlr_before
    add     x10, x10, :lo12:k18_mmu_sctlr_before
    str     x9, [x10]

    // Validate the immutable boot-info and selected platform contract.
    adds    x9, x19, #BOOT_INFO_SIZE
    b.cs    .Lmmu_boot_bad
    ldr     x9, [x19, #MAGIC_OFFSET]
    ldr     x10, =BOOT_INFO_MAGIC
    cmp     x9, x10
    b.ne    .Lmmu_boot_bad
    ldr     w9, [x19, #VERSION_OFFSET]
    cmp     w9, #BOOT_INFO_VERSION
    b.ne    .Lmmu_boot_bad
    ldr     w9, [x19, #SIZE_OFFSET]
    cmp     w9, #BOOT_INFO_SIZE
    b.ne    .Lmmu_boot_bad
    ldr     x9, [x20, #K18_PLATFORM_OUT_MAGIC]
    ldr     x10, =K18_PLATFORM_MAGIC
    cmp     x9, x10
    b.ne    .Lmmu_platform_bad
    ldr     w9, [x20, #K18_PLATFORM_OUT_VERSION]
    cmp     w9, #K18_PLATFORM_ABI_VERSION
    b.ne    .Lmmu_platform_bad
    ldr     w9, [x20, #K18_PLATFORM_OUT_STATUS]
    cbnz    w9, .Lmmu_platform_bad
    ldr     w9, [x20, #K18_PLATFORM_OUT_FLAGS]
    tst     w9, #(K18_PLATFORM_FLAG_CANDIDATES_VALID|K18_PLATFORM_FLAG_UART_AUTHORIZED)
    b.ne    .Lmmu_platform_flags_ok
    b       .Lmmu_platform_bad
.Lmmu_platform_flags_ok:
    and     w10, w9, #(K18_PLATFORM_FLAG_CANDIDATES_VALID|K18_PLATFORM_FLAG_UART_AUTHORIZED)
    cmp     w10, #(K18_PLATFORM_FLAG_CANDIDATES_VALID|K18_PLATFORM_FLAG_UART_AUTHORIZED)
    b.ne    .Lmmu_platform_bad

    // The fixed Task 4 record must be the exact allocator state used by alloc.
    adrp    x9, k18_memory_state
    add     x9, x9, :lo12:k18_memory_state
    cmp     x21, x9
    b.ne    .Lmmu_memory_bad
    ldr     x9, [x21, #K18_MEMORY_MAGIC_OFFSET]
    ldr     x10, =K18_MEMORY_MAGIC
    cmp     x9, x10
    b.ne    .Lmmu_memory_bad
    ldr     w9, [x21, #K18_MEMORY_VERSION_OFFSET]
    cmp     w9, #K18_MEMORY_VERSION
    b.ne    .Lmmu_memory_bad
    ldr     w9, [x21, #K18_MEMORY_STATUS_OFFSET]
    cbnz    w9, .Lmmu_memory_bad
    ldr     w22, [x21, #K18_MEMORY_EXTENT_COUNT_OFFSET]
    cmp     w22, #K18_MEMORY_MAX_ROWS
    b.hi    .Lmmu_memory_bad
    ldr     w23, [x21, #K18_MEMORY_DESCRIPTOR_COUNT]
    cmp     w23, #K18_MEMORY_MAX_ROWS
    b.hi    .Lmmu_memory_bad
    cbz     w23, .Lmmu_memory_bad

    // Product builds pass the fixed, kernel-owned per-core state. Test-only
    // callers may pass zero and keep the legacy single-stack contract.
    ldr     x27, [sp, #96]
    cbz     x27, .Lmmu_smp_optional_done
    adrp    x9, k18_smp_state
    add     x9, x9, :lo12:k18_smp_state
    cmp     x27, x9
    b.ne    .Lmmu_memory_bad
    ldr     x9, [x27, #K18_SMP_MAGIC_OFFSET]
    ldr     x10, =K18_SMP_MAGIC
    cmp     x9, x10
    b.ne    .Lmmu_memory_bad
    ldr     w9, [x27, #K18_SMP_VERSION_OFFSET]
    cmp     w9, #K18_SMP_VERSION
    b.ne    .Lmmu_memory_bad
    ldr     w9, [x27, #K18_SMP_STATUS_OFFSET]
    cbnz    w9, .Lmmu_memory_bad
    ldr     w9, [x27, #K18_SMP_CPU_COUNT_OFFSET]
    cbz     w9, .Lmmu_memory_bad
    cmp     w9, #K18_SMP_MAX_CPUS
    b.hi    .Lmmu_memory_bad
.Lmmu_smp_optional_done:

    // Check the final map envelope and require its descriptor count to match
    // the normalized snapshot before using any ranges.
    ldr     x24, [x19, #MEMORY_MAP_OFFSET]
    ldr     x25, [x19, #MEMORY_MAP_BYTES_OFFSET]
    ldr     x26, [x19, #DESCRIPTOR_BYTES_OFFSET]
    ldr     w9, [x19, #DESCRIPTOR_VERSION_OFFSET]
    cbz     x24, .Lmmu_boot_bad
    tst     x24, #7
    b.ne    .Lmmu_boot_bad
    cmp     x25, #40
    b.lo    .Lmmu_boot_bad
    cmp     x25, #1048576
    b.hi    .Lmmu_boot_bad
    adds    x10, x24, x25
    b.cs    .Lmmu_boot_bad
    cmp     x26, #40
    b.lo    .Lmmu_boot_bad
    tst     x26, #7
    b.ne    .Lmmu_boot_bad
    cmp     x26, x25
    b.hi    .Lmmu_boot_bad
    udiv    x10, x25, x26
    msub    x11, x10, x26, x25
    cbnz    x11, .Lmmu_boot_bad
    cmp     x10, x23
    b.ne    .Lmmu_boot_bad
    cmp     w9, #1
    b.ne    .Lmmu_boot_bad

    // FDT is mandatory for Task 5, even though the pinned AAVMF live profile
    // is separately expected to be rejected by Task 3.
    ldr     x9, [x19, #FDT_OFFSET]
    ldr     x10, [x19, #FDT_BYTES_OFFSET]
    cbz     x9, .Lmmu_boot_bad
    cmp     x10, #40
    b.lo    .Lmmu_boot_bad
    cmp     x10, #K18_FDT_MAX_BYTES
    b.hi    .Lmmu_boot_bad
    adds    x11, x9, x10
    b.cs    .Lmmu_boot_bad
    and     x11, x11, #0xfffffffffffff000
    add     x11, x11, #0x1000
    and     x12, x9, #0xfffffffffffff000
    cmp     x11, x12
    b.ls    .Lmmu_boot_bad

    // Select the supported physical-address width from PARange. Values 0–6
    // correspond to 32, 36, 40, 42, 44, 48, and 52 address bits.
    mrs     x9, ID_AA64MMFR0_EL1
    and     x27, x9, #15
    cmp     x27, #6
    b.hi    .Lmmu_pa_bad
    adrp    x10, .Lparange_bits
    add     x10, x10, :lo12:.Lparange_bits
    ldr     w28, [x10, x27, lsl #2]
    cmp     w28, #32
    b.lo    .Lmmu_pa_bad
    // This 4 KiB descriptor format selects at most 48 output bits. A CPU
    // reporting 52-bit PARange is conservatively configured with IPS=48;
    // TCR.DS/LPA2 is intentionally outside this phase.
    mov     w10, w27
    cmp     w27, #6
    b.ne    .Lmmu_selected_ips
    mov     w10, #5
.Lmmu_selected_ips:
    adrp    x11, k18_mmu_ips
    add     x11, x11, :lo12:k18_mmu_ips
    str     w10, [x11]
    mov     x10, #1
    lsl     x10, x10, x28
    adrp    x11, k18_mmu_pa_limit
    add     x11, x11, :lo12:k18_mmu_pa_limit
    str     x10, [x11]
    adrp    x11, k18_mmu_pa_bits
    add     x11, x11, :lo12:k18_mmu_pa_bits
    str     w28, [x11]
    adrp    x11, k18_mmu_parange
    add     x11, x11, :lo12:k18_mmu_parange
    str     w27, [x11]

    // Every normalized EFI descriptor must fit both selected PA geometry and
    // the identity-mapped TTBR0 VA arena. Unknown types are retained as proof
    // records but are never mapped.
    mov     x24, #0
.Lmmu_validate_rows:
    cmp     x24, x23
    b.hs    .Lmmu_rows_valid
    mov     x9, #K18_MEMORY_DESCRIPTOR_OFFSET
    add     x9, x21, x9
    add     x9, x9, x24, lsl #4
    add     x9, x9, x24, lsl #3
    // Cross-check the normalized state against the unchanged final EFI map.
    // A stale map pointer or post-initialization map edit cannot authorize a
    // different table layout.
    mov     x12, x9
    ldr     w14, [x12, #K18_MEMORY_DESC_TYPE]
    ldr     x15, [x12, #K18_MEMORY_DESC_START]
    ldr     x16, [x12, #K18_MEMORY_DESC_END]
    ldr     x12, [x19, #MEMORY_MAP_OFFSET]
    madd    x13, x24, x26, x12
    ldr     w17, [x13]
    cmp     w17, w14
    b.ne    .Lmmu_memory_bad
    ldr     x0, [x13, #8]
    cmp     x0, x15
    b.ne    .Lmmu_memory_bad
    ldr     x0, [x13, #24]
    cbz     x0, .Lmmu_memory_bad
    lsr     x1, x0, #52
    cbnz    x1, .Lmmu_memory_bad
    lsl     x0, x0, #K18_MMU_PAGE_SHIFT
    adds    x0, x15, x0
    b.cs    .Lmmu_memory_bad
    cmp     x0, x16
    b.ne    .Lmmu_memory_bad
    ldr     x10, [x9, #K18_MEMORY_DESC_START]
    ldr     x11, [x9, #K18_MEMORY_DESC_END]
    cmp     x10, x11
    b.hs    .Lmmu_range_bad
    tst     x10, #(K18_MMU_PAGE_BYTES-1)
    b.ne    .Lmmu_range_bad
    tst     x11, #(K18_MMU_PAGE_BYTES-1)
    b.ne    .Lmmu_range_bad
    adrp    x12, k18_mmu_pa_limit
    add     x12, x12, :lo12:k18_mmu_pa_limit
    ldr     x12, [x12]
    cmp     x10, x12
    b.hs    .Lmmu_pa_bad
    cmp     x11, x12
    b.hi    .Lmmu_pa_bad
    lsr     x12, x10, #K18_MMU_VA_BITS
    cbnz    x12, .Lmmu_range_bad
    lsr     x12, x11, #K18_MMU_VA_BITS
    cbnz    x12, .Lmmu_range_bad
    add     x24, x24, #1
    b       .Lmmu_validate_rows
.Lmmu_rows_valid:

    // Snapshot the initial usable extents before table-page allocations
    // consume them. These are the only normal RAM pages mapped RW/XN.
    adrp    x9, k18_mmu_allowed_extent_count
    add     x9, x9, :lo12:k18_mmu_allowed_extent_count
    str     w22, [x9]
    mov     x24, #0
.Lmmu_copy_extents:
    cmp     x24, x22
    b.hs    .Lmmu_extents_copied
    add     x9, x21, #K18_MEMORY_EXTENTS_OFFSET
    add     x9, x9, x24, lsl #4
    ldp     x10, x11, [x9]
    cmp     x10, x11
    b.hs    .Lmmu_range_bad
    tst     x10, #(K18_MMU_PAGE_BYTES-1)
    b.ne    .Lmmu_range_bad
    tst     x11, #(K18_MMU_PAGE_BYTES-1)
    b.ne    .Lmmu_range_bad
    lsr     x12, x10, #K18_MMU_VA_BITS
    cbnz    x12, .Lmmu_range_bad
    lsr     x12, x11, #K18_MMU_VA_BITS
    cbnz    x12, .Lmmu_range_bad
    adrp    x12, k18_mmu_allowed_extents
    add     x12, x12, :lo12:k18_mmu_allowed_extents
    add     x12, x12, x24, lsl #4
    stp     x10, x11, [x12]
    add     x24, x24, #1
    b       .Lmmu_copy_extents
.Lmmu_extents_copied:
    cbz     w22, .Lmmu_memory_bad

    // Publish runtime work fields privately and allocate the L1 root.
    adrp    x9, k18_mmu_memory_state_work
    add     x9, x9, :lo12:k18_mmu_memory_state_work
    str     x21, [x9]
    mov     x0, #1
    mov     x1, #1
    mov     x2, #0
    bl      k18_page_alloc
    cbz     x0, .Lmmu_tables_bad
    tst     x0, #(K18_MMU_PAGE_BYTES-1)
    b.ne    .Lmmu_tables_bad
    adrp    x9, k18_mmu_root_work
    add     x9, x9, :lo12:k18_mmu_root_work
    str     x0, [x9]
    mov     w10, #1
    adrp    x9, k18_mmu_table_count_work
    add     x9, x9, :lo12:k18_mmu_table_count_work
    str     w10, [x9]

    // Map only Task 4's reservation-subtracted extents as Normal RW/XN.
    adrp    x24, k18_mmu_allowed_extent_count
    add     x24, x24, :lo12:k18_mmu_allowed_extent_count
    ldr     w24, [x24]
    mov     x25, #0
.Lmmu_map_extents:
    cmp     x25, x24
    b.hs    .Lmmu_map_kernel
    adrp    x9, k18_mmu_allowed_extents
    add     x9, x9, :lo12:k18_mmu_allowed_extents
    add     x9, x9, x25, lsl #4
    ldp     x0, x1, [x9]
    mov     x2, #K18_MMU_NORMAL_RW_XN
    bl      .Lmmu_map_range
    cbnz    x0, .Lmmu_return
    add     x25, x25, #1
    b       .Lmmu_map_extents

    // The current linker script creates exact page-separated RX, R, and RW
    // PT_LOAD segments. Exported linker symbols are relocation-safe addresses.
.Lmmu_map_kernel:
    adrp    x0, __k18_text_map_start
    add     x0, x0, :lo12:__k18_text_map_start
    adrp    x1, __k18_text_map_end
    add     x1, x1, :lo12:__k18_text_map_end
    mov     x2, #K18_MMU_NORMAL_RX
    bl      .Lmmu_map_range
    cbnz    x0, .Lmmu_return
    adrp    x0, __k18_rodata_map_start
    add     x0, x0, :lo12:__k18_rodata_map_start
    adrp    x1, __k18_rodata_map_end
    add     x1, x1, :lo12:__k18_rodata_map_end
    mov     x2, #K18_MMU_NORMAL_RO_XN
    bl      .Lmmu_map_range
    cbnz    x0, .Lmmu_return
    adrp    x0, __k18_data_map_start
    add     x0, x0, :lo12:__k18_data_map_start
    adrp    x1, __k18_data_map_end
    add     x1, x1, :lo12:__k18_data_map_end
    mov     x2, #K18_MMU_NORMAL_RW_XN
    bl      .Lmmu_map_range
    cbnz    x0, .Lmmu_return

    // Retained objects are explicitly mapped RO/XN after Task 4 excluded them
    // from allocator extents. Stack identity mappings remain RW/XN for Task 6.
    mov     x0, x19
    mov     x1, #BOOT_INFO_SIZE
    mov     x2, #K18_MMU_NORMAL_RO_XN
    bl      .Lmmu_map_object
    cbnz    x0, .Lmmu_return
    mov     x0, x24                       // x24 is count, reload map pointer below.
    ldr     x0, [x19, #MEMORY_MAP_OFFSET]
    ldr     x1, [x19, #MEMORY_MAP_BYTES_OFFSET]
    mov     x2, #K18_MMU_NORMAL_RO_XN
    bl      .Lmmu_map_object
    cbnz    x0, .Lmmu_return
    ldr     x0, [x19, #FDT_OFFSET]
    ldr     x1, [x19, #FDT_BYTES_OFFSET]
    mov     x2, #K18_MMU_NORMAL_RO_XN
    bl      .Lmmu_map_object
    cbnz    x0, .Lmmu_return
    ldr     x0, [x19, #KERNEL_STACK_BASE_OFFSET]
    ldr     x1, [x19, #KERNEL_STACK_BYTES_OFFSET]
    mov     x2, #K18_MMU_NORMAL_RW_XN
    bl      .Lmmu_map_object
    cbnz    x0, .Lmmu_return
    ldr     x0, [x19, #EXCEPTION_STACK_BASE_OFFSET]
    mov     x1, #EXCEPTION_STACK_SIZE
    mov     x2, #K18_MMU_NORMAL_RW_XN
    bl      .Lmmu_map_object
    cbnz    x0, .Lmmu_return

    // Allocated secondary stacks were removed from conventional extents by
    // page_alloc; add their physical identity mappings back explicitly.
    ldr     x27, [sp, #96]
    cbz     x27, .Lmmu_secondary_stacks_done
    ldr     w28, [x27, #K18_SMP_CPU_COUNT_OFFSET]
    mov     w25, #1
.Lmmu_map_secondary_stacks:
    cmp     w25, w28
    b.hs    .Lmmu_secondary_stacks_done
    add     x9, x27, #K18_SMP_CPUS_OFFSET
    add     x9, x9, x25, lsl #7
    ldr     x0, [x9, #K18_SMP_CPU_KERNEL_PA]
    ldr     x1, [x9, #K18_SMP_CPU_KERNEL_BYTES]
    mov     x2, #K18_MMU_NORMAL_RW_XN
    bl      .Lmmu_map_object
    cbnz    x0, .Lmmu_return
    add     x9, x27, #K18_SMP_CPUS_OFFSET
    add     x9, x9, x25, lsl #7
    ldr     x0, [x9, #K18_SMP_CPU_EXCEPTION_PA]
    ldr     x1, [x9, #K18_SMP_CPU_EXCEPTION_BYTES]
    mov     x2, #K18_MMU_NORMAL_RW_XN
    bl      .Lmmu_map_object
    cbnz    x0, .Lmmu_return
    add     w25, w25, #1
    b       .Lmmu_map_secondary_stacks
.Lmmu_secondary_stacks_done:

    // Only a fully page-rounded and type-11-covered UART aperture is mapped.
    adrp    x9, k18_mmu_stage
    add     x9, x9, :lo12:k18_mmu_stage
    mov     w10, #2
    str     w10, [x9]
    bl      .Lmmu_authorize_uart
    cbnz    x0, .Lmmu_return

    // Convert recorded FDT candidates into a versioned authorization list
    // only after independent final-map proof and Device/XN mapping succeed.
    adrp    x9, k18_mmu_stage
    add     x9, x9, :lo12:k18_mmu_stage
    mov     w10, #3
    str     w10, [x9]
    bl      .Lmmu_authorize_virtio
    cbnz    x0, .Lmmu_return
    mov     w10, #4
    str     w10, [x9]

    // Publish the completed table root, attributes, and bounded audit counts.
    adrp    x9, k18_mmu_output
    add     x9, x9, :lo12:k18_mmu_output
    ldr     x10, =K18_MMU_MAGIC
    str     x10, [x9, #K18_MMU_OUT_MAGIC]
    mov     w10, #K18_MMU_ABI_VERSION
    str     w10, [x9, #K18_MMU_OUT_VERSION]
    mov     w10, #K18_MMU_STATUS_OK
    str     w10, [x9, #K18_MMU_OUT_STATUS]
    adrp    x11, k18_mmu_root_work
    add     x11, x11, :lo12:k18_mmu_root_work
    ldr     x11, [x11]
    str     x11, [x9, #K18_MMU_OUT_TTBR0]
    movz    x11, #0x3519
    movk    x11, #0x80, lsl #16         // EPD1=1, TTBR1 walks disabled.
    adrp    x12, k18_mmu_ips
    add     x12, x12, :lo12:k18_mmu_ips
    ldr     w12, [x12]
    lsl     x12, x12, #32               // IPS reports the selected PARange.
    orr     x11, x11, x12
    str     x11, [x9, #K18_MMU_OUT_TCR]
    mov     x11, #0x00ff                 // MAIR[7:0]=Normal WBWA; [15:8]=Device nGnRnE.
    str     x11, [x9, #K18_MMU_OUT_MAIR]
    adrp    x11, k18_mmu_parange
    add     x11, x11, :lo12:k18_mmu_parange
    ldr     w12, [x11]
    str     w12, [x9, #K18_MMU_OUT_PARANGE]
    adrp    x11, k18_mmu_pa_bits
    add     x11, x11, :lo12:k18_mmu_pa_bits
    ldr     w12, [x11]
    str     w12, [x9, #K18_MMU_OUT_PA_BITS]
    adrp    x11, k18_mmu_table_count_work
    add     x11, x11, :lo12:k18_mmu_table_count_work
    ldr     w12, [x11]
    str     w12, [x9, #K18_MMU_OUT_TABLE_COUNT]
    adrp    x11, k18_mmu_mapping_count_work
    add     x11, x11, :lo12:k18_mmu_mapping_count_work
    ldr     w12, [x11]
    str     w12, [x9, #K18_MMU_OUT_MAPPING_COUNT]
    ldr     x11, =K18_MMU_KERNEL_GUARD_VA
    str     x11, [x9, #K18_MMU_OUT_STACK_GUARD_BASE]
    ldr     x11, =K18_MMU_EXCEPTION_GUARD_VA
    str     x11, [x9, #K18_MMU_OUT_EXCEPTION_GUARD_BASE]
    mov     x11, #K18_MMU_GUARD_BYTES
    stp     x11, x11, [x9, #K18_MMU_OUT_STACK_GUARD_BYTES]
    adrp    x11, k18_mmu_allowed_extents
    add     x11, x11, :lo12:k18_mmu_allowed_extents
    str     x11, [x9, #K18_MMU_OUT_ALLOWED_EXTENTS]
    adrp    x11, k18_mmu_allowed_extent_count
    add     x11, x11, :lo12:k18_mmu_allowed_extent_count
    ldr     w11, [x11]
    str     w11, [x9, #K18_MMU_OUT_ALLOWED_COUNT]
    mov     x0, #K18_MMU_STATUS_OK
    b       .Lmmu_epilogue

.Lmmu_argument:
    mov     x0, #K18_MMU_STATUS_ARGUMENT
    ret
.Lmmu_boot_bad:
    mov     x0, #K18_MMU_STATUS_BOOT_INFO
    b       .Lmmu_fail
.Lmmu_platform_bad:
    adrp    x9, k18_mmu_stage
    add     x9, x9, :lo12:k18_mmu_stage
    mov     w10, #1
    str     w10, [x9]
    mov     x0, #K18_MMU_STATUS_PLATFORM
    b       .Lmmu_fail
.Lmmu_memory_bad:
    mov     x0, #K18_MMU_STATUS_MEMORY
    b       .Lmmu_fail
.Lmmu_pa_bad:
    mov     x0, #K18_MMU_STATUS_PA_WIDTH
    b       .Lmmu_fail
.Lmmu_range_bad:
    mov     x0, #K18_MMU_STATUS_RANGE
    b       .Lmmu_fail
.Lmmu_tables_bad:
    mov     x0, #K18_MMU_STATUS_TABLES
    b       .Lmmu_fail
.Lmmu_conflict:
    mov     x0, #K18_MMU_STATUS_CONFLICT
    b       .Lmmu_fail
.Lmmu_wx_bad:
    mov     x0, #K18_MMU_STATUS_WX
    b       .Lmmu_fail
.Lmmu_enabled:
    mov     x0, #K18_MMU_STATUS_MMU_ENABLED
.Lmmu_fail:
    adrp    x9, k18_mmu_output
    add     x9, x9, :lo12:k18_mmu_output
    str     w0, [x9, #K18_MMU_OUT_STATUS]
.Lmmu_return:
.Lmmu_epilogue:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret

// x0=start PA/VA, x1=end PA/VA exclusive, x2=semantic attribute class.
// The initial design maps identity pages only; Task 6 adds guarded aliases.
.Lmmu_map_range:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    cmp     x19, x20
    b.hs    .Lmap_range_error
    tst     x19, #(K18_MMU_PAGE_BYTES-1)
    b.ne    .Lmap_range_error
    tst     x20, #(K18_MMU_PAGE_BYTES-1)
    b.ne    .Lmap_range_error
.Lmap_range_loop:
    cmp     x19, x20
    b.hs    .Lmap_range_done
    mov     x0, x19
    mov     x1, x19
    mov     x2, x21
    bl      .Lmmu_map_page
    cbnz    x0, .Lmap_range_done
    adds    x19, x19, #K18_MMU_PAGE_BYTES
    b.cs    .Lmap_range_error
    b       .Lmap_range_loop
.Lmap_range_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lmap_range_error:
    mov     x0, #K18_MMU_STATUS_RANGE
    b       .Lmap_range_done

// x0=object base, x1=bytes, x2=semantic class; page-round outward safely.
.Lmmu_map_object:
    cbz     x1, .Lobject_range_error
    adds    x3, x0, x1
    b.cs    .Lobject_range_error
    and     x0, x0, #0xfffffffffffff000
    adds    x3, x3, #(K18_MMU_PAGE_BYTES-1)
    b.cs    .Lobject_range_error
    and     x1, x3, #0xfffffffffffff000
    b       .Lmmu_map_range
.Lobject_range_error:
    mov     x0, #K18_MMU_STATUS_RANGE
    ret

// x0=VA, x1=PA, x2=semantic class. Only identity mappings are accepted here.
.Lmmu_map_page:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    cmp     x19, x20
    b.ne    .Lmap_page_conflict
    tst     x19, #(K18_MMU_PAGE_BYTES-1)
    b.ne    .Lmap_page_range
    lsr     x9, x19, #K18_MMU_VA_BITS
    cbnz    x9, .Lmap_page_range
    adrp    x9, k18_mmu_pa_limit
    add     x9, x9, :lo12:k18_mmu_pa_limit
    ldr     x9, [x9]
    cmp     x20, x9
    b.hs    .Lmap_page_pa
    // L1 root lookup uses VA[38:30].
    adrp    x9, k18_mmu_root_work
    add     x9, x9, :lo12:k18_mmu_root_work
    ldr     x10, [x9]
    ubfx    x11, x19, #30, #9
    add     x22, x10, x11, lsl #3
    mov     x0, x22
    bl      .Lmmu_ensure_table
    cbz     x0, .Lmap_page_tables
    mov     x23, x0
    // L2 lookup uses VA[29:21].
    ubfx    x11, x19, #21, #9
    add     x22, x23, x11, lsl #3
    mov     x0, x22
    bl      .Lmmu_ensure_table
    cbz     x0, .Lmap_page_tables
    mov     x24, x0
    // L3 leaf lookup uses VA[20:12].
    ubfx    x11, x19, #12, #9
    add     x22, x24, x11, lsl #3
    mov     x0, #0b11
    orr     x0, x0, #(1 << 10)           // Access flag set on every leaf.
    orr     x0, x0, #(1 << 11)           // nG; no ASID-global aliases.
    cmp     x21, #K18_MMU_NORMAL_RW_XN
    b.eq    .Lmap_attr_normal_rw
    cmp     x21, #K18_MMU_NORMAL_RO_XN
    b.eq    .Lmap_attr_normal_ro
    cmp     x21, #K18_MMU_NORMAL_RX
    b.eq    .Lmap_attr_normal_rx
    cmp     x21, #K18_MMU_DEVICE_RW_XN
    b.ne    .Lmap_page_range
    orr     x0, x0, #(1 << 2)            // MAIR AttrIndx 1 is Device-nGnRnE.
    orr     x0, x0, #(1 << 53)           // PXN.
    orr     x0, x0, #(1 << 54)           // UXN.
    b       .Lmap_attr_ready
.Lmap_attr_normal_rw:
    orr     x0, x0, #(3 << 8)            // Normal RAM is inner-shareable.
    orr     x0, x0, #(1 << 53)
    orr     x0, x0, #(1 << 54)
    b       .Lmap_attr_ready
.Lmap_attr_normal_ro:
    orr     x0, x0, #(3 << 8)
    orr     x0, x0, #(2 << 6)            // AP=10: EL1 RO, EL0 denied.
    orr     x0, x0, #(1 << 53)
    orr     x0, x0, #(1 << 54)
    b       .Lmap_attr_ready
.Lmap_attr_normal_rx:
    orr     x0, x0, #(3 << 8)
    orr     x0, x0, #(2 << 6)
    orr     x0, x0, #(1 << 54)           // EL1 executable, EL0 XN.
.Lmap_attr_ready:
    orr     x25, x20, x0
    ldr     x26, [x22]
    cbz     x26, .Lmap_leaf_new
    adrp    x9, k18_mmu_pa_limit
    add     x9, x9, :lo12:k18_mmu_pa_limit
    ldr     x9, [x9]
    sub     x9, x9, #K18_MMU_PAGE_BYTES
    and     x9, x26, x9
    cmp     x9, x20
    b.ne    .Lmap_page_conflict
    movz    x11, #0x3dc
    movk    x11, #0x60, lsl #48
    and     x9, x26, x11
    and     x10, x25, x11
    cmp     x9, x10
    b.eq    .Lmap_leaf_idempotent
    // Only the exact default Normal RW/XN leaf may be refined. Compare the
    // entire low descriptor field (including AttrIndx/AP/SH/AF/nG/type), plus
    // PXN/UXN. A retained RO metadata mapping must never become a writable
    // stack page through an overlapping input range.
    movz    x10, #0x0fff
    movk    x10, #0x60, lsl #48
    and     x10, x26, x10
    movz    x11, #0x0f03
    movk    x11, #0x60, lsl #48
    cmp     x10, x11
    b.ne    .Lmap_page_conflict
    str     x25, [x22]                    // Same VA/PA: refine default RAM permissions.
    b       .Lmap_page_ok
.Lmap_leaf_idempotent:
    b       .Lmap_page_ok
.Lmap_leaf_new:
    str     x25, [x22]
    adrp    x9, k18_mmu_mapping_count_work
    add     x9, x9, :lo12:k18_mmu_mapping_count_work
    ldr     w10, [x9]
    add     w10, w10, #1
    str     w10, [x9]
.Lmap_page_ok:
    mov     x0, #0
    b       .Lmap_page_done
.Lmap_page_range:
    mov     x0, #K18_MMU_STATUS_RANGE
    b       .Lmap_page_done
.Lmap_page_pa:
    mov     x0, #K18_MMU_STATUS_PA_WIDTH
    b       .Lmap_page_done
.Lmap_page_tables:
    mov     x0, #K18_MMU_STATUS_TABLES
    b       .Lmap_page_done
.Lmap_page_conflict:
    mov     x0, #K18_MMU_STATUS_CONFLICT
.Lmap_page_done:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret

// x0=descriptor slot. Existing table descriptors must be valid L1/L2 table refs.
.Lmmu_ensure_table:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0
    ldr     x1, [x19]
    cbz     x1, .Lensure_allocate
    and     x2, x1, #3
    cmp     x2, #3
    b.ne    .Lensure_bad
    and     x0, x1, #0x0000fffffffff000
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lensure_allocate:
    mov     x0, #1
    mov     x1, #1
    mov     x2, #0
    bl      k18_page_alloc
    cbz     x0, .Lensure_bad
    tst     x0, #(K18_MMU_PAGE_BYTES-1)
    b.ne    .Lensure_bad
    mov     x2, x0
    orr     x2, x2, #3
    str     x2, [x19]
    adrp    x3, k18_mmu_table_count_work
    add     x3, x3, :lo12:k18_mmu_table_count_work
    ldr     w4, [x3]
    add     w4, w4, #1
    cmp     w4, #K18_MMU_MAX_TABLE_PAGES
    b.hi    .Lensure_bad
    str     w4, [x3]
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lensure_bad:
    mov     x0, #0
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

// Validate the rounded UART against every normalized EFI descriptor, then map
// the whole aperture Device/XN. The MMIO descriptor must cover it contiguously.
.Lmmu_authorize_uart:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    ldr     x19, [x20, #K18_PLATFORM_OUT_UART_BASE]
    ldr     x20, [x20, #K18_PLATFORM_OUT_UART_BYTES]
    adrp    x25, k18_mmu_memory_state_work
    add     x25, x25, :lo12:k18_mmu_memory_state_work
    ldr     x25, [x25]
    cbz     x19, .Luart_bad
    cbz     x20, .Luart_bad
    adds    x21, x19, x20
    b.cs    .Luart_bad
    and     x19, x19, #0xfffffffffffff000
    adds    x21, x21, #(K18_MMU_PAGE_BYTES-1)
    b.cs    .Luart_bad
    and     x21, x21, #0xfffffffffffff000
    lsr     x9, x19, #K18_MMU_VA_BITS
    cbnz    x9, .Luart_bad
    lsr     x9, x21, #K18_MMU_VA_BITS
    cbnz    x9, .Luart_bad
    adrp    x9, k18_mmu_pa_limit
    add     x9, x9, :lo12:k18_mmu_pa_limit
    ldr     x9, [x9]
    cmp     x21, x9
    b.hi    .Luart_bad
    adrp    x9, k18_mmu_uart_rounded_start
    add     x9, x9, :lo12:k18_mmu_uart_rounded_start
    stp     x19, x21, [x9]
    ldr     w22, [x25, #K18_MEMORY_DESCRIPTOR_COUNT]
    mov     x23, #0
.Luart_conflict_scan:
    cmp     x23, x22
    b.hs    .Luart_coverage_begin
    mov     x9, #K18_MEMORY_DESCRIPTOR_OFFSET
    add     x9, x25, x9
    add     x9, x9, x23, lsl #4
    add     x9, x9, x23, lsl #3
    ldr     x10, [x9, #K18_MEMORY_DESC_START]
    ldr     x11, [x9, #K18_MEMORY_DESC_END]
    cmp     x10, x21
    b.hs    .Luart_conflict_next
    cmp     x11, x19
    b.ls    .Luart_conflict_next
    ldr     w12, [x9, #K18_MEMORY_DESC_TYPE]
    cmp     w12, #11
    b.ne    .Luart_bad
.Luart_conflict_next:
    add     x23, x23, #1
    b       .Luart_conflict_scan
.Luart_coverage_begin:
    mov     x23, x19
.Luart_coverage:
    cmp     x23, x21
    b.hs    .Luart_covered
    mov     x24, #0
.Luart_find_row:
    cmp     x24, x22
    b.hs    .Luart_bad
    mov     x9, #K18_MEMORY_DESCRIPTOR_OFFSET
    add     x9, x25, x9
    add     x9, x9, x24, lsl #4
    add     x9, x9, x24, lsl #3
    ldr     w10, [x9, #K18_MEMORY_DESC_TYPE]
    cmp     w10, #11
    b.ne    .Luart_find_next
    ldr     x10, [x9, #K18_MEMORY_DESC_START]
    cmp     x10, x23
    b.hi    .Luart_find_next
    ldr     x11, [x9, #K18_MEMORY_DESC_END]
    cmp     x11, x23
    b.ls    .Luart_find_next
    cmp     x11, x21
    csel    x23, x11, x21, lo
    b       .Luart_coverage
.Luart_find_next:
    add     x24, x24, #1
    b       .Luart_find_row
.Luart_covered:
    mov     x0, x19
    mov     x1, x21
    mov     x2, #K18_MMU_DEVICE_RW_XN
    bl      .Lmmu_map_range
    b       .Luart_return
.Luart_bad:
    mov     x0, #K18_MMU_STATUS_PLATFORM
.Luart_return:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret

// Validate and map every FDT-recorded virtio candidate. This routine only
// constructs page tables; it performs no device register access. Each range
// needs complete page-rounded EFI type-11 coverage and may not alias the UART,
// another candidate, RAM, or a retained object already mapped Normal.
.Lmmu_authorize_virtio:
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x20                         // platform candidate record
    ldr     w20, [x19, #K18_PLATFORM_OUT_VIRTIO_COUNT]
    cmp     w20, #K18_MMU_OUT_MAX_VIRTIO
    b.hi    .Lvirtio_bad
    ldr     w9, [x19, #K18_PLATFORM_OUT_FLAGS]
    cbz     w20, .Lvirtio_require_unrecorded
    tbz     w9, #2, .Lvirtio_bad
    b       .Lvirtio_flags_ok
.Lvirtio_require_unrecorded:
    tbnz    w9, #2, .Lvirtio_bad
.Lvirtio_flags_ok:
    adrp    x9, k18_mmu_output
    add     x9, x9, :lo12:k18_mmu_output
    str     wzr, [x9, #K18_MMU_OUT_VIRTIO_COUNT]
    mov     w10, #K18_MMU_AUTH_RECORD_VERSION
    str     w10, [x9, #K18_MMU_OUT_AUTH_RECORD_VERSION]
    adrp    x27, k18_mmu_memory_state_work
    add     x27, x27, :lo12:k18_mmu_memory_state_work
    ldr     x27, [x27]
    ldr     w26, [x27, #K18_MEMORY_DESCRIPTOR_COUNT]
    mov     x21, #0                           // candidate index
.Lvirtio_candidate_loop:
    cmp     w21, w20
    b.hs    .Lvirtio_done
    add     x9, x19, #K18_PLATFORM_OUT_VIRTIO_OFFSET
    add     x9, x9, x21, lsl #4
    ldp     x22, x23, [x9]                    // physical base, candidate bytes
    cmp     x23, #0x200                       // supported MMIO-v2 window only
    b.ne    .Lvirtio_bad
    adds    x11, x22, x23
    b.cs    .Lvirtio_bad
    and     x24, x22, #0xfffffffffffff000
    adds    x25, x11, #(K18_MMU_PAGE_BYTES-1)
    b.cs    .Lvirtio_bad
    and     x25, x25, #0xfffffffffffff000
    cmp     x24, x25
    b.hs    .Lvirtio_bad
    lsr     x10, x24, #K18_MMU_VA_BITS
    cbnz    x10, .Lvirtio_bad
    lsr     x10, x25, #K18_MMU_VA_BITS
    cbnz    x10, .Lvirtio_bad
    adrp    x10, k18_mmu_pa_limit
    add     x10, x10, :lo12:k18_mmu_pa_limit
    ldr     x10, [x10]
    cmp     x25, x10
    b.hi    .Lvirtio_bad

    // Reject page aliasing against the already-authorized UART.
    adrp    x10, k18_mmu_uart_rounded_start
    add     x10, x10, :lo12:k18_mmu_uart_rounded_start
    ldp     x11, x12, [x10]
    cmp     x24, x12
    b.hs    .Lvirtio_uart_disjoint
    cmp     x11, x25
    b.lo    .Lvirtio_bad
.Lvirtio_uart_disjoint:
    // Reject exact interval overlap. Distinct windows may share a page; the
    // identical Device/XN leaf mapping below is idempotent for that page.
    // The UART alias check above uses x11 for the UART start, so restore the
    // already-validated exact candidate end before comparing prior intervals.
    adds    x11, x22, x23
    b.cs    .Lvirtio_bad
    adrp    x10, k18_mmu_output
    add     x10, x10, :lo12:k18_mmu_output
    ldr     w13, [x10, #K18_MMU_OUT_VIRTIO_COUNT]
    add     x14, x10, #K18_MMU_OUT_VIRTIO_OFFSET
    mov     x15, #0
.Lvirtio_overlap_loop:
    cmp     w15, w13
    b.hs    .Lvirtio_overlap_done
    add     x16, x14, x15, lsl #4
    ldp     x17, x18, [x16]
    adds    x9, x17, x18
    b.cs    .Lvirtio_bad
    cmp     x22, x9
    b.hs    .Lvirtio_overlap_next
    cmp     x17, x11
    b.lo    .Lvirtio_exact_overlap_bad
.Lvirtio_overlap_next:
    add     x15, x15, #1
    b       .Lvirtio_overlap_loop
.Lvirtio_overlap_done:

    // Any descriptor intersecting the rounded range must be type 11.
    mov     x28, #0
.Lvirtio_conflict_scan:
    cmp     w28, w26
    b.hs    .Lvirtio_coverage_begin
    mov     x9, #K18_MEMORY_DESCRIPTOR_OFFSET
    add     x9, x27, x9
    add     x9, x9, x28, lsl #4
    add     x9, x9, x28, lsl #3
    ldr     x10, [x9, #K18_MEMORY_DESC_START]
    ldr     x11, [x9, #K18_MEMORY_DESC_END]
    cmp     x10, x25
    b.hs    .Lvirtio_conflict_next
    cmp     x11, x24
    b.ls    .Lvirtio_conflict_next
    ldr     w12, [x9, #K18_MEMORY_DESC_TYPE]
    cmp     w12, #11
    b.ne    .Lvirtio_bad
.Lvirtio_conflict_next:
    add     x28, x28, #1
    b       .Lvirtio_conflict_scan

    // Walk contiguous type-11 rows to prove every rounded page is covered.
.Lvirtio_coverage_begin:
    mov     x28, x24
.Lvirtio_coverage:
    cmp     x28, x25
    b.hs    .Lvirtio_covered
    mov     x18, x28                       // furthest end covering progress
    mov     x17, #0
.Lvirtio_coverage_find:
    cmp     w17, w26
    b.hs    .Lvirtio_coverage_found
    mov     x9, #K18_MEMORY_DESCRIPTOR_OFFSET
    add     x9, x27, x9
    add     x9, x9, x17, lsl #4
    add     x9, x9, x17, lsl #3
    ldr     w10, [x9, #K18_MEMORY_DESC_TYPE]
    cmp     w10, #11
    b.ne    .Lvirtio_coverage_next
    ldr     x10, [x9, #K18_MEMORY_DESC_START]
    cmp     x10, x28
    b.hi    .Lvirtio_coverage_next
    ldr     x11, [x9, #K18_MEMORY_DESC_END]
    cmp     x11, x28
    b.ls    .Lvirtio_coverage_next
    cmp     x11, x18
    csel    x18, x11, x18, hi
.Lvirtio_coverage_next:
    add     x17, x17, #1
    b       .Lvirtio_coverage_find
.Lvirtio_coverage_found:
    cmp     x18, x28
    b.ls    .Lvirtio_bad
    cmp     x18, x25
    csel    x28, x18, x25, lo
    b       .Lvirtio_coverage
.Lvirtio_covered:
    mov     x0, x24
    mov     x1, x25
    mov     x2, #K18_MMU_DEVICE_RW_XN
    bl      .Lmmu_map_range
    cbnz    x0, .Lvirtio_return
    adrp    x9, k18_mmu_output
    add     x9, x9, :lo12:k18_mmu_output
    ldr     w10, [x9, #K18_MMU_OUT_VIRTIO_COUNT]
    cmp     w10, #K18_MMU_OUT_MAX_VIRTIO
    b.hs    .Lvirtio_bad
    add     x11, x9, #K18_MMU_OUT_VIRTIO_OFFSET
    add     x11, x11, x10, lsl #4
    stp     x22, x23, [x11]
    add     w10, w10, #1
    str     w10, [x9, #K18_MMU_OUT_VIRTIO_COUNT]
    add     x21, x21, #1
    b       .Lvirtio_candidate_loop
.Lvirtio_exact_overlap_bad:
    b       .Lvirtio_bad
.Lvirtio_done:
    mov     x0, xzr
    b       .Lvirtio_return
.Lvirtio_bad:
    mov     x0, #K18_MMU_STATUS_PLATFORM
.Lvirtio_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret

    .section .rodata,"a"
    .balign 4
.Lparange_bits:
    .word 32, 36, 40, 42, 44, 48, 48

    .section .bss,"aw",%nobits
    .balign 16
    .global k18_mmu_output
k18_mmu_output:
    .zero K18_MMU_OUT_BYTES
    .balign 8
    // MMU progress: 1=platform record, 2=UART coverage, 3=virtio coverage,
    // 4=all authorizations complete. Failure leaves the rejecting stage here.
    .global k18_mmu_stage
k18_mmu_stage:
    .zero 4
    .balign 16
k18_mmu_work:
    .zero K18_MMU_WORK_BYTES
    .balign 16
.global k18_mmu_root_work
k18_mmu_root_work:
    .zero 8
k18_mmu_memory_state_work:
    .zero 8
k18_mmu_pa_limit:
    .zero 8
k18_mmu_pa_bits:
    .zero 4
k18_mmu_parange:
    .zero 4
k18_mmu_ips:
    .zero 4
k18_mmu_table_count_work:
    .zero 4
k18_mmu_mapping_count_work:
    .zero 4
k18_mmu_allowed_extent_count:
    .zero 4
k18_mmu_uart_rounded_start:
    .zero 16
k18_mmu_sctlr_before:
    .zero 8
.equ K18_MMU_WORK_BYTES, 64
    .balign 16
    .global k18_mmu_allowed_extents
k18_mmu_allowed_extents:
    .zero (K18_MEMORY_MAX_ROWS*K18_MEMORY_EXTENT_BYTES)

    .section .note.GNU-stack,"",%progbits
