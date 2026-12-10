// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
#include "boot_abi.inc"
#include "phase2_platform_abi.inc"
#include "phase2_memory_abi.inc"

// x0=boot_info, x1=validated Task 3 output, x2=fixed-capacity state.
// Only EFI_CONVENTIONAL_MEMORY becomes allocatable. No free/reclaim path exists.
    .text
    .p2align 2
    .globl k18_memory_init
    .type k18_memory_init,%function
k18_memory_init:
    cbz     x2, .Lmem_argument
    tst     x2, #7
    b.ne    .Lmem_argument
    adrp    x9, k18_memory_state
    add     x9, x9, :lo12:k18_memory_state
    cmp     x2, x9
    b.ne    .Lmem_argument
    mov     x10, #K18_MEMORY_STATE_BYTES
    adds    x9, x2, x10
    b.cs    .Lmem_argument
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
    mov     x9, x21
    mov     x10, #(K18_MEMORY_STATE_BYTES/16)
.Lmem_clear:
    stp     xzr, xzr, [x9], #16
    subs    x10, x10, #1
    b.ne    .Lmem_clear
    mov     w9, #K18_MEMORY_STATUS_INITIALIZING
    str     w9, [x21, #K18_MEMORY_STATUS_OFFSET]
    ldr     x9, =K18_MEMORY_MAGIC
    str     x9, [x21, #K18_MEMORY_MAGIC_OFFSET]
    mov     w9, #K18_MEMORY_VERSION
    str     w9, [x21, #K18_MEMORY_VERSION_OFFSET]

    cbz     x19, .Lmem_boot_bad
    tst     x19, #(BOOT_INFO_ALIGN-1)
    b.ne    .Lmem_boot_bad
    adds    x9, x19, #BOOT_INFO_SIZE
    b.cs    .Lmem_boot_bad
    ldr     x9, [x19, #MAGIC_OFFSET]
    ldr     x10, =BOOT_INFO_MAGIC
    cmp     x9, x10
    b.ne    .Lmem_boot_bad
    ldr     w9, [x19, #VERSION_OFFSET]
    cmp     w9, #BOOT_INFO_VERSION
    b.ne    .Lmem_boot_bad
    ldr     w9, [x19, #SIZE_OFFSET]
    cmp     w9, #BOOT_INFO_SIZE
    b.ne    .Lmem_boot_bad
    cbz     x20, .Lmem_platform_bad
    tst     x20, #7
    b.ne    .Lmem_platform_bad
    mov     x9, #K18_PLATFORM_OUT_BYTES
    adds    x9, x20, x9
    b.cs    .Lmem_platform_bad
    ldr     x9, [x20, #K18_PLATFORM_OUT_MAGIC]
    ldr     x10, =K18_PLATFORM_MAGIC
    cmp     x9, x10
    b.ne    .Lmem_platform_bad
    ldr     w9, [x20, #K18_PLATFORM_OUT_VERSION]
    cmp     w9, #K18_PLATFORM_ABI_VERSION
    b.ne    .Lmem_platform_bad
    ldr     w9, [x20, #K18_PLATFORM_OUT_STATUS]
    cbnz    w9, .Lmem_platform_bad
    ldr     w22, [x20, #K18_PLATFORM_OUT_RESERVATIONS]
    cmp     w22, #K18_PLATFORM_MAX_RESERVATIONS
    b.hi    .Lmem_platform_bad

    // Validate the complete bounded map envelope before reading a descriptor.
    ldr     x23, [x19, #MEMORY_MAP_OFFSET]
    ldr     x24, [x19, #MEMORY_MAP_BYTES_OFFSET]
    ldr     x25, [x19, #DESCRIPTOR_BYTES_OFFSET]
    ldr     w9, [x19, #DESCRIPTOR_VERSION_OFFSET]
    cbz     x23, .Lmem_map_bad
    tst     x23, #7
    b.ne    .Lmem_map_bad
    cmp     x24, #40
    b.lo    .Lmem_map_bad
    cmp     x24, #1048576
    b.hi    .Lmem_map_bad
    adds    x10, x23, x24
    b.cs    .Lmem_map_bad
    cmp     x25, #40
    b.lo    .Lmem_map_bad
    tst     x25, #7
    b.ne    .Lmem_map_bad
    cmp     x25, x24
    b.hi    .Lmem_map_bad
    udiv    x26, x24, x25
    msub    x10, x26, x25, x24
    cbnz    x10, .Lmem_map_bad
    cmp     x26, #K18_MEMORY_MAX_ROWS
    b.hi    .Lmem_capacity
    cbz     x26, .Lmem_map_bad
    cmp     w9, #1
    b.ne    .Lmem_map_bad
    str     w26, [x21, #K18_MEMORY_DESCRIPTOR_COUNT]

    // Snapshot normalized descriptors in a bounded table. Reject every pair
    // of overlapping rows, including rows whose EFI type is not conventional.
    mov     x27, #0
.Lmem_desc_read:
    cmp     x27, x26
    b.hs    .Lmem_desc_done
    madd    x9, x27, x25, x23
    ldr     w10, [x9]
    ldr     x11, [x9, #8]
    ldr     x12, [x9, #24]
    cbz     x12, .Lmem_range_bad
    tst     x11, #(K18_MEMORY_PAGE_BYTES-1)
    b.ne    .Lmem_range_bad
    lsl     x13, x12, #K18_MEMORY_PAGE_SHIFT
    lsr     x14, x13, #K18_MEMORY_PAGE_SHIFT
    cmp     x14, x12
    b.ne    .Lmem_range_bad
    adds    x14, x11, x13
    b.cs    .Lmem_range_bad
    mov     x15, #K18_MEMORY_DESCRIPTOR_OFFSET
    add     x15, x21, x15
    add     x16, x15, x27, lsl #4
    add     x16, x16, x27, lsl #3
    str     w10, [x16, #K18_MEMORY_DESC_TYPE]
    str     x11, [x16, #K18_MEMORY_DESC_START]
    str     x14, [x16, #K18_MEMORY_DESC_END]
    add     x27, x27, #1
    b       .Lmem_desc_read
.Lmem_desc_done:
    mov     x27, #0
.Lmem_overlap_outer:
    cmp     x27, x26
    b.hs    .Lmem_build_extents
    mov     x28, #0
.Lmem_overlap_inner:
    cmp     x28, x27
    b.hs    .Lmem_overlap_next
    mov     x9, #K18_MEMORY_DESCRIPTOR_OFFSET
    add     x9, x21, x9
    add     x10, x9, x27, lsl #4
    add     x10, x10, x27, lsl #3
    add     x11, x9, x28, lsl #4
    add     x11, x11, x28, lsl #3
    ldr     x12, [x10, #K18_MEMORY_DESC_START]
    ldr     x13, [x10, #K18_MEMORY_DESC_END]
    ldr     x14, [x11, #K18_MEMORY_DESC_START]
    ldr     x15, [x11, #K18_MEMORY_DESC_END]
    cmp     x12, x15
    b.hs    .Lmem_overlap_next_inner
    cmp     x14, x13
    b.lo    .Lmem_overlap_bad
.Lmem_overlap_next_inner:
    add     x28, x28, #1
    b       .Lmem_overlap_inner
.Lmem_overlap_next:
    add     x27, x27, #1
    b       .Lmem_overlap_outer

    // Sorted conventional extents are formed from the validated snapshot.
.Lmem_build_extents:
    mov     x27, #0
    mov     x28, #0
.Lmem_conventional_loop:
    cmp     x27, x26
    b.hs    .Lmem_exclusions
    mov     x9, #K18_MEMORY_DESCRIPTOR_OFFSET
    add     x9, x21, x9
    add     x10, x9, x27, lsl #4
    add     x10, x10, x27, lsl #3
    ldr     w11, [x10, #K18_MEMORY_DESC_TYPE]
    cmp     w11, #7
    b.ne    .Lmem_conventional_next
    cmp     x28, #K18_MEMORY_MAX_ROWS
    b.hs    .Lmem_capacity
    ldr     x12, [x10, #K18_MEMORY_DESC_START]
    ldr     x13, [x10, #K18_MEMORY_DESC_END]
    mov     x14, #0
.Lmem_insert_find:
    cmp     x14, x28
    b.hs    .Lmem_insert_place
    add     x15, x21, #K18_MEMORY_EXTENTS_OFFSET
    add     x16, x15, x14, lsl #4
    ldr     x17, [x16, #K18_MEMORY_EXTENT_START]
    cmp     x17, x12
    b.hs    .Lmem_insert_place
    add     x14, x14, #1
    b       .Lmem_insert_find
.Lmem_insert_place:
    mov     x15, x28
.Lmem_insert_shift:
    cmp     x15, x14
    b.ls    .Lmem_insert_store
    add     x16, x21, #K18_MEMORY_EXTENTS_OFFSET
    add     x17, x16, x15, lsl #4
    sub     x18, x15, #1
    add     x18, x16, x18, lsl #4
    ldp     x0, x1, [x18]
    stp     x0, x1, [x17]
    sub     x15, x15, #1
    b       .Lmem_insert_shift
.Lmem_insert_store:
    add     x15, x21, #K18_MEMORY_EXTENTS_OFFSET
    add     x15, x15, x14, lsl #4
    stp     x12, x13, [x15]
    add     x28, x28, #1
.Lmem_conventional_next:
    add     x27, x27, #1
    b       .Lmem_conventional_loop
.Lmem_exclusions:
    // Coalesce adjacent conventional rows so a page run may cross EFI row
    // boundaries. The descriptors themselves remain separately validated.
    str     w28, [x21, #K18_MEMORY_EXTENT_COUNT_OFFSET]
    mov     x27, #0
    mov     x28, #0
.Lmem_merge_loop:
    ldr     w9, [x21, #K18_MEMORY_EXTENT_COUNT_OFFSET]
    cmp     x27, x9
    b.hs    .Lmem_merge_done
    add     x10, x21, #K18_MEMORY_EXTENTS_OFFSET
    add     x10, x10, x27, lsl #4
    ldp     x11, x12, [x10]
    cbz     x28, .Lmem_merge_store
    sub     x13, x28, #1
    add     x14, x21, #K18_MEMORY_EXTENTS_OFFSET
    add     x14, x14, x13, lsl #4
    ldr     x15, [x14, #K18_MEMORY_EXTENT_END]
    cmp     x15, x11
    b.ne    .Lmem_merge_store
    str     x12, [x14, #K18_MEMORY_EXTENT_END]
    add     x27, x27, #1
    b       .Lmem_merge_loop
.Lmem_merge_store:
    add     x13, x21, #K18_MEMORY_EXTENTS_OFFSET
    add     x13, x13, x28, lsl #4
    stp     x11, x12, [x13]
    add     x28, x28, #1
    add     x27, x27, #1
    b       .Lmem_merge_loop
.Lmem_merge_done:
    str     w28, [x21, #K18_MEMORY_EXTENT_COUNT_OFFSET]
    // Keep PA zero unavailable because zero is the allocation failure sentinel.
    mov     x0, #0
    mov     x1, #K18_MEMORY_PAGE_BYTES
    bl      .Lexclude_object
    cbnz    w0, .Lmem_return
    // EFI handoff objects remain owned by firmware/kernel and are never reclaimed.
    mov     x0, x19
    mov     x1, #BOOT_INFO_SIZE
    bl      .Lexclude_object
    cbnz    w0, .Lmem_return
    ldr     x0, [x19, #MEMORY_MAP_OFFSET]
    ldr     x1, [x19, #MEMORY_MAP_BYTES_OFFSET]
    bl      .Lexclude_object
    cbnz    w0, .Lmem_return
    ldr     x0, [x19, #FDT_OFFSET]
    ldr     x1, [x19, #FDT_BYTES_OFFSET]
    bl      .Lexclude_object
    cbnz    w0, .Lmem_return
    ldr     x0, [x19, #KERNEL_BASE_OFFSET]
    ldr     x1, [x19, #KERNEL_BYTES_OFFSET]
    bl      .Lexclude_object
    cbnz    w0, .Lmem_return
    ldr     x0, [x19, #KERNEL_STACK_BASE_OFFSET]
    ldr     x1, [x19, #KERNEL_STACK_BYTES_OFFSET]
    bl      .Lexclude_object
    cbnz    w0, .Lmem_return
    ldr     x0, [x19, #EXCEPTION_STACK_BASE_OFFSET]
    mov     x1, #EXCEPTION_STACK_SIZE
    bl      .Lexclude_object
    cbnz    w0, .Lmem_return
    mov     x0, x20
    mov     x1, #K18_PLATFORM_OUT_BYTES
    bl      .Lexclude_object
    cbnz    w0, .Lmem_return
    mov     x0, x21
    mov     x1, #K18_MEMORY_STATE_BYTES
    bl      .Lexclude_object
    cbnz    w0, .Lmem_return
    mov     x27, #0
.Lmem_reservation_loop:
    cmp     x27, x22
    b.hs    .Lmem_ready
    add     x9, x20, #K18_PLATFORM_OUT_RESERVED_OFFSET
    add     x9, x9, x27, lsl #4
    ldp     x0, x1, [x9]
    bl      .Lexclude_object
    cbnz    w0, .Lmem_return
    add     x27, x27, #1
    b       .Lmem_reservation_loop
.Lmem_ready:
    mov     w9, #K18_MEMORY_STATUS_OK
    str     w9, [x21, #K18_MEMORY_STATUS_OFFSET]
    mov     x0, #K18_MEMORY_STATUS_OK
    b       .Lmem_epilogue
.Lmem_boot_bad:
    mov     w9, #K18_MEMORY_STATUS_BOOT_INFO
    b       .Lmem_fail
.Lmem_platform_bad:
    mov     w9, #K18_MEMORY_STATUS_PLATFORM
    b       .Lmem_fail
.Lmem_map_bad:
    mov     w9, #K18_MEMORY_STATUS_MAP
    b       .Lmem_fail
.Lmem_range_bad:
    mov     w9, #K18_MEMORY_STATUS_RANGE
    b       .Lmem_fail
.Lmem_overlap_bad:
    mov     w9, #K18_MEMORY_STATUS_OVERLAP
    b       .Lmem_fail
.Lmem_capacity:
    mov     w9, #K18_MEMORY_STATUS_CAPACITY
.Lmem_fail:
    str     w9, [x21, #K18_MEMORY_STATUS_OFFSET]
    mov     x0, x9
    b       .Lmem_epilogue
.Lmem_return:
    str     w0, [x21, #K18_MEMORY_STATUS_OFFSET]
.Lmem_epilogue:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Lmem_argument:
    mov     x0, #K18_MEMORY_STATUS_ARGUMENT
    ret

// x0=object base, x1=byte length; round out to EFI pages and subtract.
.Lexclude_object:
    cbz     x1, .Lexclude_ok
    adds    x2, x0, x1
    b.cs    .Lexclude_range
    and     x0, x0, #0xfffffffffffff000
    adds    x2, x2, #4095
    b.cs    .Lexclude_range
    and     x2, x2, #0xfffffffffffff000
    mov     x1, x0
    mov     x0, x21
    b       .Lsubtract_extent
.Lexclude_ok:
    mov     w0, #K18_MEMORY_STATUS_OK
    ret
.Lexclude_range:
    mov     w0, #K18_MEMORY_STATUS_RANGE
    ret

// x0=state, x1=cut start, x2=cut end. In-place checked sorted-range subtraction.
.Lsubtract_extent:
    stp     x19, x20, [sp, #-48]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    ldr     w22, [x19, #K18_MEMORY_EXTENT_COUNT_OFFSET]
    mov     x23, #0
.Lsub_loop:
    cmp     x23, x22
    b.hs    .Lsub_ok
    add     x9, x19, #K18_MEMORY_EXTENTS_OFFSET
    add     x10, x9, x23, lsl #4
    ldp     x11, x12, [x10]
    cmp     x21, x11
    b.ls    .Lsub_next
    cmp     x20, x12
    b.hs    .Lsub_next
    cmp     x20, x11
    csel    x13, x20, x11, hi
    cmp     x21, x12
    csel    x14, x21, x12, lo
    cmp     x13, x11
    cset    w15, hi
    cmp     x14, x12
    cset    w16, lo
    cbz     w15, .Lsub_trim_start
    cbz     w16, .Lsub_trim_end
    cmp     x22, #K18_MEMORY_MAX_ROWS
    b.hs    .Lsub_capacity
    // Split into [old_start,cut_start) and [cut_end,old_end).
    mov     x24, x22
.Lsub_shift_right:
    cmp     x24, x23
    b.ls    .Lsub_split_store
    sub     x17, x24, #1
    add     x17, x9, x17, lsl #4
    add     x18, x9, x24, lsl #4
    ldp     x0, x1, [x17]
    stp     x0, x1, [x18]
    sub     x24, x24, #1
    b       .Lsub_shift_right
.Lsub_split_store:
    str     x13, [x10, #K18_MEMORY_EXTENT_END]
    add     x17, x10, #K18_MEMORY_EXTENT_BYTES
    stp     x21, x12, [x17]
    add     x22, x22, #1
    add     x23, x23, #2
    b       .Lsub_loop
.Lsub_trim_start:
    cbz     w16, .Lsub_remove
    str     x14, [x10, #K18_MEMORY_EXTENT_START]
    b       .Lsub_next
.Lsub_trim_end:
    str     x13, [x10, #K18_MEMORY_EXTENT_END]
    b       .Lsub_next
.Lsub_remove:
    add     x24, x23, #1
.Lsub_shift_left:
    cmp     x24, x22
    b.hs    .Lsub_removed
    add     x17, x9, x24, lsl #4
    sub     x18, x24, #1
    add     x18, x9, x18, lsl #4
    ldp     x0, x1, [x17]
    stp     x0, x1, [x18]
    add     x24, x24, #1
    b       .Lsub_shift_left
.Lsub_removed:
    sub     x22, x22, #1
    b       .Lsub_loop
.Lsub_next:
    add     x23, x23, #1
    b       .Lsub_loop
.Lsub_capacity:
    mov     w0, #K18_MEMORY_STATUS_CAPACITY
    b       .Lsub_return
.Lsub_ok:
    mov     w0, #K18_MEMORY_STATUS_OK
.Lsub_return:
    str     w22, [x19, #K18_MEMORY_EXTENT_COUNT_OFFSET]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #48
    ret
