// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
#include "boot_abi.inc"
#include "phase2_memory_abi.inc"
#include "phase2_mmu_abi.inc"
#include "smp_abi.inc"

// Task 6 adds the guarded stack aliases without changing the reviewed Task 5
// output record. Tables are still addressed by their physical identity while
// the MMU is off; the allocator returns zeroed pages from validated RAM.
// x0=boot_info, x1=k18_mmu_output, x2=k18_memory_state -> x0=status.
    .section .text.mmu_enable,"ax"
    .balign 4
    .global k18_mmu_map_stack_aliases
    .type k18_mmu_map_stack_aliases,%function
k18_mmu_map_stack_aliases:
    cbnz    x3, .Lsmp_alias
    cbz     x0, .Lalias_argument
    cbz     x1, .Lalias_argument
    cbz     x2, .Lalias_argument
    tst     x0, #(BOOT_INFO_ALIGN-1)
    b.ne    .Lalias_argument
    tst     x1, #7
    b.ne    .Lalias_argument
    tst     x2, #7
    b.ne    .Lalias_argument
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

    ldr     x9, [x19, #MAGIC_OFFSET]
    ldr     x10, =BOOT_INFO_MAGIC
    cmp     x9, x10
    b.ne    .Lalias_boot_info
    ldr     w9, [x19, #VERSION_OFFSET]
    cmp     w9, #BOOT_INFO_VERSION
    b.ne    .Lalias_boot_info
    ldr     w9, [x19, #SIZE_OFFSET]
    cmp     w9, #BOOT_INFO_SIZE
    b.ne    .Lalias_boot_info
    ldr     x9, [x20, #K18_MMU_OUT_MAGIC]
    ldr     x10, =K18_MMU_MAGIC
    cmp     x9, x10
    b.ne    .Lalias_argument
    ldr     w9, [x20, #K18_MMU_OUT_STATUS]
    cbnz    w9, .Lalias_argument
    ldr     w23, [x20, #K18_MMU_OUT_PA_BITS]
    cmp     w23, #32
    b.lo    .Lalias_pa_width
    cmp     w23, #48
    b.hi    .Lalias_pa_width
    ldr     x22, [x20, #K18_MMU_OUT_TTBR0]
    tst     x22, #(K18_MMU_PAGE_BYTES-1)
    b.ne    .Lalias_argument
    ldr     w9, [x20, #K18_MMU_OUT_TABLE_COUNT]
    cmp     w9, #(K18_MMU_MAX_TABLE_PAGES-3)
    b.hi    .Lalias_tables

    // Allocation always uses Task 4's one published state; reject stale or
    // caller-owned state before consuming any pages.
    adrp    x9, k18_memory_state
    add     x9, x9, :lo12:k18_memory_state
    cmp     x21, x9
    b.ne    .Lalias_memory
    ldr     x9, [x21, #K18_MEMORY_MAGIC_OFFSET]
    ldr     x10, =K18_MEMORY_MAGIC
    cmp     x9, x10
    b.ne    .Lalias_memory
    ldr     w9, [x21, #K18_MEMORY_VERSION_OFFSET]
    cmp     w9, #K18_MEMORY_VERSION
    b.ne    .Lalias_memory
    ldr     w9, [x21, #K18_MEMORY_STATUS_OFFSET]
    cbnz    w9, .Lalias_memory

    ldr     x24, [x19, #KERNEL_STACK_BASE_OFFSET]
    ldr     x25, [x19, #KERNEL_STACK_BYTES_OFFSET]
    ldr     x26, [x19, #EXCEPTION_STACK_BASE_OFFSET]
    mov     x27, #EXCEPTION_STACK_SIZE
    cbz     x24, .Lalias_range
    cbz     x26, .Lalias_range
    cmp     x25, #KERNEL_STACK_SIZE
    b.ne    .Lalias_range
    cmp     x27, #K18_MMU_PAGE_BYTES
    b.ne    .Lalias_range
    orr     x9, x24, x26
    tst     x9, #(K18_MMU_PAGE_BYTES-1)
    b.ne    .Lalias_range
    adds    x28, x24, x25
    b.cs    .Lalias_range
    adds    x9, x26, x27
    b.cs    .Lalias_range
    cmp     x28, x26
    b.ls    .Lalias_stack_ranges_ok
    cmp     x9, x24
    b.ls    .Lalias_stack_ranges_ok
    b       .Lalias_range
.Lalias_stack_ranges_ok:
    // Prove both physical ranges fit the selected output-address width.
    mov     x10, #1
    lslv    x10, x10, x23
    cmp     x28, x10
    b.hi    .Lalias_pa_width
    cmp     x9, x10
    b.hi    .Lalias_pa_width

    // Task 5 reserved these exact windows as unmapped. Keep one page at each
    // boundary as a guard and map the physical stacks between those pages.
    ldr     x9, [x20, #K18_MMU_OUT_STACK_GUARD_BASE]
    ldr     x10, =K18_MMU_KERNEL_GUARD_VA
    cmp     x9, x10
    b.ne    .Lalias_range
    ldr     x9, [x20, #K18_MMU_OUT_EXCEPTION_GUARD_BASE]
    ldr     x10, =K18_MMU_EXCEPTION_GUARD_VA
    cmp     x9, x10
    b.ne    .Lalias_range
    ldr     x9, [x20, #K18_MMU_OUT_STACK_GUARD_BYTES]
    cmp     x9, #K18_MMU_GUARD_BYTES
    b.ne    .Lalias_range
    ldr     x9, [x20, #K18_MMU_OUT_EXCEPTION_GUARD_BYTES]
    cmp     x9, #K18_MMU_GUARD_BYTES
    b.ne    .Lalias_range
    ldr     x24, =K18_MMU_KERNEL_GUARD_VA
    add     x24, x24, #K18_MMU_PAGE_BYTES // alias start; low guard stays empty.
    add     x25, x24, #KERNEL_STACK_SIZE // exclusive kernel alias top.
    ldr     x26, =K18_MMU_EXCEPTION_GUARD_VA
    add     x26, x26, #K18_MMU_PAGE_BYTES // exception alias start.
    add     x27, x26, #EXCEPTION_STACK_SIZE // exclusive exception alias top.
    str     x24, [sp, #96]
    str     x26, [sp, #104]
    cmp     x25, x26
    b.hs    .Lalias_range
    // All aliases and adjacent upper guards must fit in 39-bit TTBR0.
    add     x9, x27, #K18_MMU_PAGE_BYTES
    ldr     x10, =0x8000000000
    cmp     x9, x10
    b.hi    .Lalias_range
    mov     x9, #1
    lslv    x9, x9, x23
    mov     x27, x9                         // Preserve selected PA ceiling.

    // The two aliases share L1 root 511 but occupy distinct L2 slots. Refuse
    // any pre-existing root mapping instead of changing its attributes.
    ubfx    x9, x24, #30, #9
    ubfx    x10, x26, #30, #9
    cmp     x9, x10
    b.ne    .Lalias_range
    add     x28, x22, x9, lsl #3
    ldr     x10, [x28]
    cbnz    x10, .Lalias_conflict

    // Reserve all three table pages before publishing any parent entry.
    mov     x0, #1
    mov     x1, #1
    mov     x2, #0
    bl      k18_page_alloc
    cbz     x0, .Lalias_tables
    tst     x0, #(K18_MMU_PAGE_BYTES-1)
    b.ne    .Lalias_tables
    cmp     x0, x27
    b.hs    .Lalias_pa_width
    mov     x23, x0                         // New L2 table.
    mov     x0, #1
    mov     x1, #1
    mov     x2, #0
    bl      k18_page_alloc
    cbz     x0, .Lalias_tables
    tst     x0, #(K18_MMU_PAGE_BYTES-1)
    b.ne    .Lalias_tables
    cmp     x0, x27
    b.hs    .Lalias_pa_width
    mov     x24, x0                         // Kernel alias L3 table.
    mov     x0, #1
    mov     x1, #1
    mov     x2, #0
    bl      k18_page_alloc
    cbz     x0, .Lalias_tables
    tst     x0, #(K18_MMU_PAGE_BYTES-1)
    b.ne    .Lalias_tables
    cmp     x0, x27
    b.hs    .Lalias_pa_width
    mov     x25, x0                         // Exception alias L3 table.

    // Build the two independent L3 leaves under the single new L2 table.
    ldr     x9, [sp, #96]
    ubfx    x9, x9, #21, #9
    ldr     x10, [sp, #104]
    ubfx    x10, x10, #21, #9
    cmp     x9, x10
    b.eq    .Lalias_conflict
    add     x11, x23, x9, lsl #3
    orr     x12, x24, #3
    str     x12, [x11]                      // Valid level-3 table descriptor.
    add     x11, x23, x10, lsl #3
    orr     x12, x25, #3
    str     x12, [x11]
    mov     x9, #3
    orr     x9, x9, x23
    str     x9, [x28]

    // Leaf attributes exactly match Task 5's Normal WBWA, inner-shareable,
    // EL0-denied RW/XN default. Identity stack mappings remain in place.
    movz    x14, #0x0f03
    movk    x14, #0x60, lsl #48            // PXN|UXN.
    ldr     x9, [x19, #KERNEL_STACK_BASE_OFFSET]
    mov     x10, x24
    mov     x11, #KERNEL_STACK_SIZE
.Lalias_kernel_leaves:
    ldr     x16, [sp, #96]
    ubfx    x12, x16, #12, #9
    add     x13, x10, x12, lsl #3
    ldr     x15, [x13]
    cbnz    x15, .Lalias_conflict
    orr     x15, x9, x14
    str     x15, [x13]
    add     x9, x9, #K18_MMU_PAGE_BYTES
    add     x16, x16, #K18_MMU_PAGE_BYTES
    str     x16, [sp, #96]
    subs    x11, x11, #K18_MMU_PAGE_BYTES
    b.ne    .Lalias_kernel_leaves
    ldr     x16, [sp, #104]
    ubfx    x12, x16, #12, #9
    add     x13, x25, x12, lsl #3
    ldr     x15, [x13]
    cbnz    x15, .Lalias_conflict
    ldr     x9, [x19, #EXCEPTION_STACK_BASE_OFFSET]
    orr     x9, x9, x14
    str     x9, [x13]
    dsb     sy

    adrp    x9, k18_mmu_kernel_stack_alias_top
    add     x9, x9, :lo12:k18_mmu_kernel_stack_alias_top
    ldr     x10, =K18_MMU_KERNEL_GUARD_VA
    add     x10, x10, #K18_MMU_PAGE_BYTES
    add     x10, x10, #KERNEL_STACK_SIZE
    str     x10, [x9]                      // Keep published top for QMP.
    adrp    x9, k18_mmu_exception_stack_alias_top
    add     x9, x9, :lo12:k18_mmu_exception_stack_alias_top
    ldr     x10, =K18_MMU_EXCEPTION_GUARD_VA
    add     x10, x10, #K18_MMU_PAGE_BYTES
    add     x10, x10, #EXCEPTION_STACK_SIZE
    str     x10, [x9]
    adrp    x9, k18_mmu_kernel_stack_alias_base
    add     x9, x9, :lo12:k18_mmu_kernel_stack_alias_base
    ldr     x10, =K18_MMU_KERNEL_GUARD_VA
    add     x10, x10, #K18_MMU_PAGE_BYTES
    str     x10, [x9]
    adrp    x9, k18_mmu_exception_stack_alias_base
    add     x9, x9, :lo12:k18_mmu_exception_stack_alias_base
    ldr     x10, =K18_MMU_EXCEPTION_GUARD_VA
    add     x10, x10, #K18_MMU_PAGE_BYTES
    str     x10, [x9]
    mov     x0, #0
    b       .Lalias_return

.Lalias_argument:
    mov     x0, #K18_MMU_STATUS_ARGUMENT
    ret
.Lalias_boot_info:
    mov     x0, #K18_MMU_STATUS_BOOT_INFO
    b       .Lalias_return
.Lalias_memory:
    mov     x0, #K18_MMU_STATUS_MEMORY
    b       .Lalias_return
.Lalias_pa_width:
    mov     x0, #K18_MMU_STATUS_PA_WIDTH
    b       .Lalias_return
.Lalias_range:
    mov     x0, #K18_MMU_STATUS_RANGE
    b       .Lalias_return
.Lalias_tables:
    mov     x0, #K18_MMU_STATUS_TABLES
    b       .Lalias_return
.Lalias_conflict:
    mov     x0, #K18_MMU_STATUS_CONFLICT
.Lalias_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret

// SMP product mapping. The caller supplies the private per-core record in x3.
// Each CPU gets one 2 MiB VA slot in each reserved window, with a mapped stack
// surrounded by unmapped guard space. All table pages are reserved before any
// live page-table entry is published.
.Lsmp_alias:
    cbz     x0, .Lsmp_alias_argument
    cbz     x1, .Lsmp_alias_argument
    cbz     x2, .Lsmp_alias_argument
    tst     x0, #(BOOT_INFO_ALIGN-1)
    b.ne    .Lsmp_alias_argument
    tst     x1, #7
    b.ne    .Lsmp_alias_argument
    tst     x2, #7
    b.ne    .Lsmp_alias_argument
    tst     x3, #63
    b.ne    .Lsmp_alias_argument
    stp     x29, x30, [sp, #-288]!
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
    ldr     x9, [x19, #MAGIC_OFFSET]
    ldr     x10, =BOOT_INFO_MAGIC
    cmp     x9, x10
    b.ne    .Lsmp_alias_boot_info
    ldr     w9, [x19, #VERSION_OFFSET]
    cmp     w9, #BOOT_INFO_VERSION
    b.ne    .Lsmp_alias_boot_info
    ldr     w9, [x19, #SIZE_OFFSET]
    cmp     w9, #BOOT_INFO_SIZE
    b.ne    .Lsmp_alias_boot_info
    ldr     x9, [x20, #K18_MMU_OUT_MAGIC]
    ldr     x10, =K18_MMU_MAGIC
    cmp     x9, x10
    b.ne    .Lsmp_alias_argument_frame
    ldr     w9, [x20, #K18_MMU_OUT_STATUS]
    cbnz    w9, .Lsmp_alias_argument_frame
    ldr     w23, [x20, #K18_MMU_OUT_PA_BITS]
    cmp     w23, #32
    b.lo    .Lsmp_alias_pa_width
    cmp     w23, #48
    b.hi    .Lsmp_alias_pa_width
    mov     x9, #1
    lslv    x23, x9, x23                  // Selected PA ceiling.
    ldr     x24, [x20, #K18_MMU_OUT_TTBR0]
    tst     x24, #(K18_MMU_PAGE_BYTES-1)
    b.ne    .Lsmp_alias_argument_frame
    adrp    x9, k18_smp_state
    add     x9, x9, :lo12:k18_smp_state
    cmp     x22, x9
    b.ne    .Lsmp_alias_memory
    ldr     x9, [x22, #K18_SMP_MAGIC_OFFSET]
    ldr     x10, =K18_SMP_MAGIC
    cmp     x9, x10
    b.ne    .Lsmp_alias_memory
    ldr     w9, [x22, #K18_SMP_VERSION_OFFSET]
    cmp     w9, #K18_SMP_VERSION
    b.ne    .Lsmp_alias_memory
    ldr     w9, [x22, #K18_SMP_STATUS_OFFSET]
    cbnz    w9, .Lsmp_alias_memory
    ldr     w25, [x22, #K18_SMP_CPU_COUNT_OFFSET]
    cbz     w25, .Lsmp_alias_range
    cmp     w25, #K18_SMP_MAX_CPUS
    b.hi    .Lsmp_alias_range
    adrp    x9, k18_memory_state
    add     x9, x9, :lo12:k18_memory_state
    cmp     x21, x9
    b.ne    .Lsmp_alias_memory
    ldr     x9, [x21, #K18_MEMORY_MAGIC_OFFSET]
    ldr     x10, =K18_MEMORY_MAGIC
    cmp     x9, x10
    b.ne    .Lsmp_alias_memory
    ldr     w9, [x21, #K18_MEMORY_VERSION_OFFSET]
    cmp     w9, #K18_MEMORY_VERSION
    b.ne    .Lsmp_alias_memory
    ldr     w9, [x21, #K18_MEMORY_STATUS_OFFSET]
    cbnz    w9, .Lsmp_alias_memory

    // Keep the reviewed guard-window ABI, and reserve one 2 MiB slot per CPU.
    ldr     x9, [x20, #K18_MMU_OUT_STACK_GUARD_BASE]
    ldr     x10, =K18_MMU_KERNEL_GUARD_VA
    cmp     x9, x10
    b.ne    .Lsmp_alias_range
    ldr     x9, [x20, #K18_MMU_OUT_EXCEPTION_GUARD_BASE]
    ldr     x10, =K18_MMU_EXCEPTION_GUARD_VA
    cmp     x9, x10
    b.ne    .Lsmp_alias_range
    ldr     x9, [x20, #K18_MMU_OUT_STACK_GUARD_BYTES]
    cmp     x9, #K18_MMU_GUARD_BYTES
    b.ne    .Lsmp_alias_range
    ldr     x9, [x20, #K18_MMU_OUT_EXCEPTION_GUARD_BYTES]
    cmp     x9, #K18_MMU_GUARD_BYTES
    b.ne    .Lsmp_alias_range
    ldr     x9, =K18_MMU_KERNEL_GUARD_VA
    ldr     x10, =0x01000000
    adds    x11, x9, x10
    b.cs    .Lsmp_alias_range
    ldr     x12, =0x8000000000
    cmp     x11, x12
    b.hi    .Lsmp_alias_range
    ldr     x9, =K18_MMU_EXCEPTION_GUARD_VA
    adds    x11, x9, x10
    b.cs    .Lsmp_alias_range
    cmp     x11, x12
    b.hi    .Lsmp_alias_range
    ldr     x9, =K18_MMU_KERNEL_GUARD_VA
    ldr     x10, =K18_MMU_EXCEPTION_GUARD_VA
    ubfx    x11, x9, #30, #9
    ubfx    x12, x10, #30, #9
    cmp     x11, x12
    b.ne    .Lsmp_alias_range
    add     x26, x24, x11, lsl #3
    ldr     x13, [x26]
    cbnz    x13, .Lsmp_alias_conflict

    // Check every stack extent, including physical width and in-row overlap.
    mov     w27, wzr
.Lsmp_alias_validate:
    cmp     w27, w25
    b.hs    .Lsmp_alias_validate_done
    add     x9, x22, #K18_SMP_CPUS_OFFSET
    add     x9, x9, x27, lsl #7
    ldr     x10, [x9, #K18_SMP_CPU_KERNEL_PA]
    ldr     x11, [x9, #K18_SMP_CPU_KERNEL_BYTES]
    ldr     x12, [x9, #K18_SMP_CPU_EXCEPTION_PA]
    ldr     x13, [x9, #K18_SMP_CPU_EXCEPTION_BYTES]
    cbz     x10, .Lsmp_alias_range
    cmp     x11, #KERNEL_STACK_SIZE
    b.ne    .Lsmp_alias_range
    cbz     x12, .Lsmp_alias_range
    cmp     x13, #EXCEPTION_STACK_SIZE
    b.ne    .Lsmp_alias_range
    orr     x14, x10, x12
    tst     x14, #(K18_MMU_PAGE_BYTES-1)
    b.ne    .Lsmp_alias_range
    adds    x14, x10, x11
    b.cs    .Lsmp_alias_range
    cmp     x14, x23
    b.hi    .Lsmp_alias_pa_width
    adds    x15, x12, x13
    b.cs    .Lsmp_alias_range
    cmp     x15, x23
    b.hi    .Lsmp_alias_pa_width
    cmp     x10, x15
    b.hs    .Lsmp_alias_validate_next
    cmp     x12, x14
    b.lo    .Lsmp_alias_range
.Lsmp_alias_validate_next:
    add     w27, w27, #1
    b       .Lsmp_alias_validate
.Lsmp_alias_validate_done:
    // Refuse a pre-existing table slot instead of changing its attributes.
    ldr     w9, [x20, #K18_MMU_OUT_TABLE_COUNT]
    lsl     w28, w25, #1
    add     w28, w28, #1                // One L2 plus two L3 tables per CPU.
    add     w10, w9, w28
    cmp     w10, #K18_MMU_MAX_TABLE_PAGES
    b.hi    .Lsmp_alias_tables

    // Reserve the L2 and both L3 tables per CPU before publishing the root link.
    mov     x0, #1
    mov     x1, #1
    mov     x2, #0
    bl      k18_page_alloc
    cbz     x0, .Lsmp_alias_tables
    cmp     x0, x23
    b.hs    .Lsmp_alias_pa_width
    str     x0, [sp, #128]
    mov     w27, wzr
.Lsmp_alias_alloc_kernel_tables:
    cmp     w27, w25
    b.hs    .Lsmp_alias_alloc_exception_start
    mov     x0, #1
    mov     x1, #1
    mov     x2, #0
    bl      k18_page_alloc
    cbz     x0, .Lsmp_alias_tables
    cmp     x0, x23
    b.hs    .Lsmp_alias_pa_width
    add     x9, sp, #136
    add     x9, x9, x27, lsl #3
    str     x0, [x9]
    add     w27, w27, #1
    b       .Lsmp_alias_alloc_kernel_tables
.Lsmp_alias_alloc_exception_start:
    mov     w27, wzr
.Lsmp_alias_alloc_exception_tables:
    cmp     w27, w25
    b.hs    .Lsmp_alias_alloc_done
    mov     x0, #1
    mov     x1, #1
    mov     x2, #0
    bl      k18_page_alloc
    cbz     x0, .Lsmp_alias_tables
    cmp     x0, x23
    b.hs    .Lsmp_alias_pa_width
    add     x9, sp, #200
    add     x9, x9, x27, lsl #3
    str     x0, [x9]
    add     w27, w27, #1
    b       .Lsmp_alias_alloc_exception_tables
.Lsmp_alias_alloc_done:
    // Every table is zeroed by the trusted allocator; populate private L3s.
    mov     w27, wzr
    movz    x14, #0x0f03
    movk    x14, #0x60, lsl #48            // Normal WBWA, inner-shareable, RW/XN.
.Lsmp_alias_map_cpu:
    cmp     w27, w25
    b.hs    .Lsmp_alias_map_done
    add     x9, x22, #K18_SMP_CPUS_OFFSET
    add     x9, x9, x27, lsl #7
    ldr     x10, [x9, #K18_SMP_CPU_KERNEL_PA]
    ldr     x11, [x9, #K18_SMP_CPU_KERNEL_BYTES]
    ldr     x12, =K18_MMU_KERNEL_GUARD_VA
    add     x12, x12, #K18_MMU_PAGE_BYTES
    add     x12, x12, x27, lsl #21
    ubfx    x13, x12, #12, #9
    add     x15, sp, #136
    add     x15, x15, x27, lsl #3
    ldr     x15, [x15]
.Lsmp_alias_kernel_leaves:
    cbz     x11, .Lsmp_alias_exception_begin
    orr     x16, x10, x14
    str     x16, [x15, x13, lsl #3]
    add     x10, x10, #K18_MMU_PAGE_BYTES
    sub     x11, x11, #K18_MMU_PAGE_BYTES
    add     x13, x13, #1
    b       .Lsmp_alias_kernel_leaves
.Lsmp_alias_exception_begin:
    ldr     x10, [x9, #K18_SMP_CPU_EXCEPTION_PA]
    ldr     x12, =K18_MMU_EXCEPTION_GUARD_VA
    add     x12, x12, #K18_MMU_PAGE_BYTES
    add     x12, x12, x27, lsl #21
    ubfx    x13, x12, #12, #9
    add     x15, sp, #200
    add     x15, x15, x27, lsl #3
    ldr     x15, [x15]
    add     x16, x10, x14
    str     x16, [x15, x13, lsl #3]
    // Publish alias metadata for later per-core startup and exception code.
    str     x12, [x9, #K18_SMP_CPU_EXCEPTION_ALIAS]
    ldr     x16, [x9, #K18_SMP_CPU_EXCEPTION_BYTES]
    add     x16, x12, x16
    str     x16, [x9, #K18_SMP_CPU_EXCEPTION_TOP]
    ldr     x12, =K18_MMU_KERNEL_GUARD_VA
    add     x12, x12, #K18_MMU_PAGE_BYTES
    add     x12, x12, x27, lsl #21
    str     x12, [x9, #K18_SMP_CPU_KERNEL_ALIAS]
    ldr     x16, [x9, #K18_SMP_CPU_KERNEL_BYTES]
    add     x16, x12, x16
    str     x16, [x9, #K18_SMP_CPU_KERNEL_TOP]
    add     w27, w27, #1
    b       .Lsmp_alias_map_cpu
.Lsmp_alias_map_done:
    // Attach the new L3 tables under one private L2 and publish its root link.
    ldr     x9, [sp, #128]
    mov     w27, wzr
.Lsmp_alias_l2_links:
    cmp     w27, w25
    b.hs    .Lsmp_alias_exception_l2_begin
    ldr     x10, =K18_MMU_KERNEL_GUARD_VA
    add     x10, x10, #K18_MMU_PAGE_BYTES
    add     x10, x10, x27, lsl #21
    ubfx    x11, x10, #21, #9
    add     x12, sp, #136
    add     x12, x12, x27, lsl #3
    ldr     x12, [x12]
    orr     x12, x12, #3
    str     x12, [x9, x11, lsl #3]
    add     w27, w27, #1
    b       .Lsmp_alias_l2_links
.Lsmp_alias_exception_l2_begin:
    mov     w27, wzr
.Lsmp_alias_exception_l2:
    cmp     w27, w25
    b.hs    .Lsmp_alias_publish
    ldr     x10, =K18_MMU_EXCEPTION_GUARD_VA
    add     x10, x10, #K18_MMU_PAGE_BYTES
    add     x10, x10, x27, lsl #21
    ubfx    x11, x10, #21, #9
    add     x12, sp, #200
    add     x12, x12, x27, lsl #3
    ldr     x12, [x12]
    orr     x12, x12, #3
    str     x12, [x9, x11, lsl #3]
    add     w27, w27, #1
    b       .Lsmp_alias_exception_l2
.Lsmp_alias_publish:
    dsb     sy
    orr     x9, x9, #3
    str     x9, [x26]
    dsb     sy
    // Publish complete table/leaf counters only after the per-core mappings
    // and root link are fully installed.
    ldr     w10, [x20, #K18_MMU_OUT_TABLE_COUNT]
    add     w10, w10, w28
    str     w10, [x20, #K18_MMU_OUT_TABLE_COUNT]
    ldr     w10, [x20, #K18_MMU_OUT_MAPPING_COUNT]
    add     w11, w25, w25, lsl #4  // 17 leaves per configured CPU.
    add     w10, w10, w11
    str     w10, [x20, #K18_MMU_OUT_MAPPING_COUNT]
    dsb     sy
    // Preserve legacy scalar symbols for CPU0's MMU handoff and QMP checks.
    add     x9, x22, #K18_SMP_CPUS_OFFSET
    ldr     x10, [x9, #K18_SMP_CPU_KERNEL_ALIAS]
    adrp    x11, k18_mmu_kernel_stack_alias_base
    add     x11, x11, :lo12:k18_mmu_kernel_stack_alias_base
    str     x10, [x11]
    ldr     x10, [x9, #K18_SMP_CPU_KERNEL_TOP]
    adrp    x11, k18_mmu_kernel_stack_alias_top
    add     x11, x11, :lo12:k18_mmu_kernel_stack_alias_top
    str     x10, [x11]
    ldr     x10, [x9, #K18_SMP_CPU_EXCEPTION_ALIAS]
    adrp    x11, k18_mmu_exception_stack_alias_base
    add     x11, x11, :lo12:k18_mmu_exception_stack_alias_base
    str     x10, [x11]
    ldr     x10, [x9, #K18_SMP_CPU_EXCEPTION_TOP]
    adrp    x11, k18_mmu_exception_stack_alias_top
    add     x11, x11, :lo12:k18_mmu_exception_stack_alias_top
    str     x10, [x11]
    mov     x0, #0
    b       .Lsmp_alias_return
.Lsmp_alias_argument:
    mov     x0, #K18_MMU_STATUS_ARGUMENT
    ret
.Lsmp_alias_argument_frame:
    mov     x0, #K18_MMU_STATUS_ARGUMENT
    b       .Lsmp_alias_return
.Lsmp_alias_boot_info:
    mov     x0, #K18_MMU_STATUS_BOOT_INFO
    b       .Lsmp_alias_return
.Lsmp_alias_memory:
    mov     x0, #K18_MMU_STATUS_MEMORY
    b       .Lsmp_alias_return
.Lsmp_alias_pa_width:
    mov     x0, #K18_MMU_STATUS_PA_WIDTH
    b       .Lsmp_alias_return
.Lsmp_alias_range:
    mov     x0, #K18_MMU_STATUS_RANGE
    b       .Lsmp_alias_return
.Lsmp_alias_tables:
    mov     x0, #K18_MMU_STATUS_TABLES
    b       .Lsmp_alias_return
.Lsmp_alias_conflict:
    mov     x0, #K18_MMU_STATUS_CONFLICT
.Lsmp_alias_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret

// noreturn tail transition. The caller has already built/audited the tables,
// stored the exception-stack alias, installed VBAR_EL1, and masked interrupts.
// Arm's MMU guide documents TLB invalidation ordering (DSB, TLBI, DSB, ISB);
// this single-core handoff uses the full-system barrier domain.
// x0=TTBR0_PA, x1=TCR_EL1, x2=MAIR_EL1, x3=kernel_stack_alias_top.
    .balign 4
    .global k18_mmu_enable
    .type k18_mmu_enable,%function
k18_mmu_enable:
#ifdef K18_SMP_STARTUP
    mov     w12, wzr
    b       .Linstall_local_translation
    .global k18_smp_mmu_enable
k18_smp_mmu_enable:
    mov     w12, #1                      // Preserve local SCTLR feature bits.
    ic      iallu
.Linstall_local_translation:
#endif
    msr     DAIFSet, #15
    dsb     sy
    msr     MAIR_EL1, x2
    msr     TCR_EL1, x1
    msr     TTBR0_EL1, x0
    dsb     sy
    isb
    tlbi    VMALLE1
    dsb     sy
    isb
    mrs     x9, SCTLR_EL1
    mov     x10, #1
    orr     x9, x9, x10                   // SCTLR_EL1.M.
    mov     x10, #4
    orr     x9, x9, x10                   // SCTLR_EL1.C.
    mov     x10, #0x1000
    orr     x9, x9, x10                   // SCTLR_EL1.I.
    movz    x10, #8, lsl #16
    orr     x9, x9, x10                   // SCTLR_EL1.WXN.
    msr     SCTLR_EL1, x9
    isb
#ifdef K18_SMP_STARTUP
    cbnz    w12, .Lsecondary_stack_switch
#endif
    // The vector uses the physical exception stack until this flag is visible.
    adrp    x9, k18_mmu_active
    add     x9, x9, :lo12:k18_mmu_active
    mov     w10, #1
    str     w10, [x9]
    mov     sp, x3
    b       k18_mmu_enabled_continue

    .global k18_mmu_enabled_continue
    .type k18_mmu_enabled_continue,%function
k18_mmu_enabled_continue:
    b       k18_kernel_after_mmu
#ifdef K18_SMP_STARTUP
.Lsecondary_stack_switch:
    mov     sp, x3
    b       k18_smp_after_mmu
#endif

    .section .bss,"aw",%nobits
    .balign 8
    .global k18_mmu_active
k18_mmu_active:
    .zero 4
    .balign 8
    .global k18_mmu_kernel_stack_alias_base
k18_mmu_kernel_stack_alias_base:
    .zero 8
    .global k18_mmu_kernel_stack_alias_top
k18_mmu_kernel_stack_alias_top:
    .zero 8
    .global k18_mmu_exception_stack_alias_base
k18_mmu_exception_stack_alias_base:
    .zero 8
    .global k18_mmu_exception_stack_alias_top
k18_mmu_exception_stack_alias_top:
    .zero 8

    .section .note.GNU-stack,"",%progbits
// SPDX-License-Identifier: Apache-2.0
