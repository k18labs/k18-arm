// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
#include "phase2_memory_abi.inc"

// x0=page count, x1=alignment in pages, x2=max physical address (0=unbounded).
// Allocations consume an extent prefix and are zeroed before the base is returned.
    .text
    .p2align 2
    .globl k18_page_alloc
    .type k18_page_alloc,%function
k18_page_alloc:
    cbz     x0, .Lalloc_fail
    cbz     x1, .Lalloc_fail
    lsl     x3, x0, #K18_MEMORY_PAGE_SHIFT
    lsr     x4, x3, #K18_MEMORY_PAGE_SHIFT
    cmp     x4, x0
    b.ne    .Lalloc_fail
    lsl     x4, x1, #K18_MEMORY_PAGE_SHIFT
    lsr     x5, x4, #K18_MEMORY_PAGE_SHIFT
    cmp     x5, x1
    b.ne    .Lalloc_fail
    sub     x5, x4, #1
    tst     x4, x5
    b.ne    .Lalloc_fail
    adrp    x6, k18_memory_state
    add     x6, x6, :lo12:k18_memory_state
    ldr     x7, [x6, #K18_MEMORY_MAGIC_OFFSET]
    ldr     x8, =K18_MEMORY_MAGIC
    cmp     x7, x8
    b.ne    .Lalloc_fail
    ldr     w7, [x6, #K18_MEMORY_VERSION_OFFSET]
    cmp     w7, #K18_MEMORY_VERSION
    b.ne    .Lalloc_fail
    ldr     w7, [x6, #K18_MEMORY_STATUS_OFFSET]
    cbnz    w7, .Lalloc_fail
    ldr     w7, [x6, #K18_MEMORY_EXTENT_COUNT_OFFSET]
    cmp     x7, #K18_MEMORY_MAX_ROWS
    b.hi    .Lalloc_fail
    mov     x8, #0
.Lalloc_find:
    cmp     x8, x7
    b.hs    .Lalloc_fail
    add     x9, x6, #K18_MEMORY_EXTENTS_OFFSET
    add     x9, x9, x8, lsl #4
    ldp     x10, x11, [x9]
    adds    x12, x10, x5
    b.cs    .Lalloc_next
    bic     x12, x12, x5
    ldr     x16, [x6, #K18_MEMORY_LAST_END_OFFSET]
    cmp     x12, x16
    b.lo    .Lalloc_next
    adds    x13, x12, x3
    b.cs    .Lalloc_next
    cbz     x2, .Lalloc_no_cap
    cmp     x13, x2
    b.hi    .Lalloc_next
.Lalloc_no_cap:
    cmp     x13, x11
    b.hi    .Lalloc_next
    cbz     x12, .Lalloc_next
    // Zero the full allocation before making it visible to the caller.
    mov     x14, x12
    mov     x15, x3
.Lalloc_zero:
    cbz     x15, .Lalloc_consume
    stp     xzr, xzr, [x14], #16
    sub     x15, x15, #16
    b       .Lalloc_zero
.Lalloc_consume:
    str     x13, [x9, #K18_MEMORY_EXTENT_START]
    cmp     x13, x11
    b.ne    .Lalloc_keep_current
    add     x14, x8, #1
    b       .Lalloc_compact_start
.Lalloc_keep_current:
    mov     x14, x8
.Lalloc_compact_start:
    mov     x17, x14
    mov     x15, #0
.Lalloc_compact:
    cmp     x14, x7
    b.hs    .Lalloc_compacted
    add     x16, x6, #K18_MEMORY_EXTENTS_OFFSET
    add     x18, x16, x14, lsl #4
    add     x9, x16, x15, lsl #4
    ldp     x0, x1, [x18]
    stp     x0, x1, [x9]
    add     x14, x14, #1
    add     x15, x15, #1
    b       .Lalloc_compact
.Lalloc_compacted:
    sub     x7, x7, x17
    str     w7, [x6, #K18_MEMORY_EXTENT_COUNT_OFFSET]
    str     x13, [x6, #K18_MEMORY_LAST_END_OFFSET]
    mov     x0, x12
    ret
.Lalloc_next:
    add     x8, x8, #1
    b       .Lalloc_find
.Lalloc_fail:
    mov     x0, #0
    ret

    .section .bss,"aw",%nobits
    .balign 16
    .global k18_memory_state
k18_memory_state:
    .zero K18_MEMORY_STATE_BYTES
