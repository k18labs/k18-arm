#include "boot_abi.inc"
#include "phase2_memory_abi.inc"
#include "phase2_mmu_abi.inc"

// Task 6 adds the guarded stack aliases without changing the reviewed Task 5
// output record. Tables are still addressed by their physical identity while
// the MMU is off; the allocator returns zeroed pages from validated RAM.
// x0=boot_info, x1=k18_mmu_output, x2=k18_memory_state -> x0=status.
    .section .text.mmu_enable,"ax"
    .balign 4
    .global k18_mmu_map_stack_aliases
    .type k18_mmu_map_stack_aliases,%function
k18_mmu_map_stack_aliases:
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

// noreturn tail transition. The caller has already built/audited the tables,
// stored the exception-stack alias, installed VBAR_EL1, and masked interrupts.
// Arm's MMU guide documents TLB invalidation ordering (DSB, TLBI, DSB, ISB);
// this single-core handoff uses the full-system barrier domain.
// x0=TTBR0_PA, x1=TCR_EL1, x2=MAIR_EL1, x3=kernel_stack_alias_top.
    .balign 4
    .global k18_mmu_enable
    .type k18_mmu_enable,%function
k18_mmu_enable:
    msr     DAIFSet, #15
    dsb     sy
    msr     MAIR_EL1, x2
    msr     TCR_EL1, x1
    msr     TTBR0_EL1, x0
    dsb     sy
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
