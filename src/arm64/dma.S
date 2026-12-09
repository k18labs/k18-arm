// SPDX-License-Identifier: Apache-2.0
#include "dma_abi.inc"
#include "phase2_memory_abi.inc"
#include "phase2_mmu_abi.inc"

// Task 3 DMA memory service. This subsystem allocates only from the existing
// zeroing EFI-conventional-page allocator and never accesses a device. The
// caller must supply a coherency mode already proven from the platform data.
// Cache operations use the identity VA == PA contract and whole allocations.
    .text
    .p2align 2

// x0=validated platform coherency mode; return K18_DMA_STATUS_* in x0.
// Repeated initialization is allowed only when the existing mode is identical.
    .global k18_dma_init
    .type k18_dma_init,%function
k18_dma_init:
    cmp     w0, #K18_DMA_COHERENT
    b.eq    .Ldma_init_mode_valid
    cmp     w0, #K18_DMA_NONCOHERENT
    b.ne    .Ldma_init_config
.Ldma_init_mode_valid:
    mov     w12, w0
    mrs     x9, CTR_EL0
    ubfx    x10, x9, #16, #4           // CTR_EL0.DminLine, log2(words)
    mov     x11, #4
    lsl     x11, x11, x10              // bytes per data-cache line
    cmp     x11, #16
    b.lo    .Ldma_init_config
    cmp     x11, #256                  // Keep every cache walk tightly bounded.
    b.hi    .Ldma_init_config
    sub     x13, x11, #1
    tst     x11, x13
    b.ne    .Ldma_init_config
    adrp    x14, k18_dma_state
    add     x14, x14, :lo12:k18_dma_state
    ldr     x15, [x14, #K18_DMA_STATE_MAGIC]
    ldr     x16, =K18_DMA_MAGIC
    cmp     x15, x16
    b.eq    .Ldma_init_existing
    cbnz    x15, .Ldma_init_state
    // A fresh BSS state must be wholly unused before we publish its magic.
    ldr     x15, [x14, #K18_DMA_STATE_VERSION]
    cbnz    x15, .Ldma_init_state
    ldr     x15, [x14, #K18_DMA_STATE_COHERENCY]
    cbnz    x15, .Ldma_init_state
    ldr     x15, [x14, #K18_DMA_STATE_COUNT]
    cbnz    x15, .Ldma_init_state
    mov     w15, #K18_DMA_VERSION
    str     w15, [x14, #K18_DMA_STATE_VERSION]
    str     wzr, [x14, #K18_DMA_STATE_STATUS]
    str     w12, [x14, #K18_DMA_STATE_COHERENCY]
    str     w11, [x14, #K18_DMA_STATE_LINE_BYTES]
    str     wzr, [x14, #K18_DMA_STATE_COUNT]
    dmb     ishst
    ldr     x15, =K18_DMA_MAGIC
    str     x15, [x14, #K18_DMA_STATE_MAGIC]
    mov     x0, #K18_DMA_STATUS_OK
    ret
.Ldma_init_existing:
    ldr     w15, [x14, #K18_DMA_STATE_VERSION]
    cmp     w15, #K18_DMA_VERSION
    b.ne    .Ldma_init_state
    ldr     w15, [x14, #K18_DMA_STATE_STATUS]
    cbnz    w15, .Ldma_init_state
    ldr     w15, [x14, #K18_DMA_STATE_COHERENCY]
    cmp     w15, w12
    b.ne    .Ldma_init_config
    ldr     w15, [x14, #K18_DMA_STATE_LINE_BYTES]
    cmp     w15, w11
    b.ne    .Ldma_init_config
    ldr     w15, [x14, #K18_DMA_STATE_COUNT]
    cmp     w15, #K18_DMA_MAX_ALLOCS
    b.hi    .Ldma_init_state
    mov     x0, #K18_DMA_STATUS_OK
    ret
.Ldma_init_config:
    mov     x0, #K18_DMA_STATUS_CONFIG
    ret
.Ldma_init_state:
    mov     x0, #K18_DMA_STATUS_STATE
    ret

// x0=pages, x1=alignment in pages, x2=max exclusive physical address (required).
// Return x0=status, x1=opaque pointer to a kernel-owned provenance record.
    .global k18_dma_alloc
    .type k18_dma_alloc,%function
k18_dma_alloc:
    cbz     x0, .Ldma_alloc_argument
    cmp     x0, #K18_DMA_MAX_PAGES
    b.hi    .Ldma_alloc_argument
    cbz     x1, .Ldma_alloc_argument
    cmp     x1, #K18_DMA_MAX_PAGES
    b.hi    .Ldma_alloc_argument
    sub     x9, x1, #1
    tst     x1, x9
    b.ne    .Ldma_alloc_argument
    cbz     x2, .Ldma_alloc_argument
    tst     x2, #(K18_DMA_PAGE_BYTES-1)
    b.ne    .Ldma_alloc_argument
    ldr     x9, =0x0010000000000000 // 52-bit exclusive physical ceiling
    cmp     x2, x9
    b.hi    .Ldma_alloc_argument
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
    adrp    x26, k18_dma_state
    add     x26, x26, :lo12:k18_dma_state
    ldr     x9, [x26, #K18_DMA_STATE_MAGIC]
    ldr     x10, =K18_DMA_MAGIC
    cmp     x9, x10
    b.ne    .Ldma_alloc_uninitialized
    ldr     w9, [x26, #K18_DMA_STATE_VERSION]
    cmp     w9, #K18_DMA_VERSION
    b.ne    .Ldma_alloc_state
    ldr     w9, [x26, #K18_DMA_STATE_STATUS]
    cbnz    w9, .Ldma_alloc_state
    ldr     w9, [x26, #K18_DMA_STATE_COHERENCY]
    cmp     w9, #K18_DMA_COHERENT
    b.eq    .Ldma_alloc_mode_ok
    cmp     w9, #K18_DMA_NONCOHERENT
    b.ne    .Ldma_alloc_state
.Ldma_alloc_mode_ok:
    ldr     w9, [x26, #K18_DMA_STATE_LINE_BYTES]
    cmp     w9, #16
    b.lo    .Ldma_alloc_state
    cmp     w9, #256
    b.hi    .Ldma_alloc_state
    ldr     w25, [x26, #K18_DMA_STATE_COUNT]
    cmp     w25, #K18_DMA_MAX_ALLOCS
    b.hs    .Ldma_alloc_capacity
    lsl     x23, x19, #K18_DMA_PAGE_SHIFT
    lsr     x9, x23, #K18_DMA_PAGE_SHIFT
    cmp     x9, x19
    b.ne    .Ldma_alloc_argument_return
    lsl     x24, x20, #K18_DMA_PAGE_SHIFT
    lsr     x9, x24, #K18_DMA_PAGE_SHIFT
    cmp     x9, x20
    b.ne    .Ldma_alloc_argument_return
    // k18_page_alloc zeroes only at or above its monotonic watermark. Check
    // that lower bound against every issued record before it can write.
    cbz     w25, .Ldma_alloc_pages
    adrp    x9, k18_memory_state
    add     x9, x9, :lo12:k18_memory_state
    ldr     x9, [x9, #K18_MEMORY_LAST_END_OFFSET]
    add     x10, x26, #K18_DMA_RECORDS_OFFSET
    mov     w11, w25
.Ldma_alloc_check_watermark:
    ldp     x12, x13, [x10, #K18_DMA_REC_BASE]
    adds    x12, x12, x13
    b.cs    .Ldma_alloc_overlap
    cmp     x12, x9
    b.hi    .Ldma_alloc_overlap
    add     x10, x10, #K18_DMA_RECORD_BYTES
    subs    w11, w11, #1
    b.ne    .Ldma_alloc_check_watermark
.Ldma_alloc_pages:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      k18_page_alloc
    mov     x22, x0
    cbz     x22, .Ldma_alloc_failed
    tst     x22, #(K18_DMA_PAGE_BYTES-1)
    b.ne    .Ldma_alloc_range
    sub     x9, x24, #1
    tst     x22, x9
    b.ne    .Ldma_alloc_range
    adds    x27, x22, x23
    b.cs    .Ldma_alloc_range
    cmp     x27, x21
    b.hi    .Ldma_alloc_range
    lsr     x9, x27, #52
    cbnz    x9, .Ldma_alloc_range
    // Check allocator provenance ranges again before recording this allocation.
    mov     x28, #0
.Ldma_alloc_overlap_scan:
    cmp     w28, w25
    b.hs    .Ldma_alloc_register
    add     x9, x26, #K18_DMA_RECORDS_OFFSET
    add     x9, x9, x28, lsl #6
    ldr     x10, [x9, #K18_DMA_REC_BASE]
    ldr     x11, [x9, #K18_DMA_REC_BYTES]
    adds    x12, x10, x11
    b.cs    .Ldma_alloc_overlap
    cmp     x22, x12
    b.hs    .Ldma_alloc_overlap_next
    cmp     x10, x27
    b.lo    .Ldma_alloc_overlap
.Ldma_alloc_overlap_next:
    add     x28, x28, #1
    b       .Ldma_alloc_overlap_scan
.Ldma_alloc_register:
    add     x28, x26, #K18_DMA_RECORDS_OFFSET
    add     x28, x28, x25, lsl #6
    mov     w9, #K18_DMA_VERSION
    str     w9, [x28, #K18_DMA_REC_VERSION]
    str     wzr, [x28, #K18_DMA_REC_STATUS]
    stp     x22, x23, [x28, #K18_DMA_REC_BASE]
    stp     w19, w20, [x28, #K18_DMA_REC_PAGES]
    mov     w9, #K18_DMA_OWNER_CPU
    str     w9, [x28, #K18_DMA_REC_OWNER]
    ldr     w9, [x26, #K18_DMA_STATE_LINE_BYTES]
    str     w9, [x28, #K18_DMA_REC_LINE_BYTES]
    mov     w9, #K18_DMA_REC_ACTIVE
    str     w9, [x28, #K18_DMA_REC_FLAGS]
    str     x21, [x28, #K18_DMA_REC_MAX_PA]
    dmb     ishst
    ldr     x9, =K18_DMA_MAGIC
    str     x9, [x28, #K18_DMA_REC_MAGIC]
    dmb     ishst
    add     w25, w25, #1
    str     w25, [x26, #K18_DMA_STATE_COUNT]
    mov     x0, #K18_DMA_STATUS_OK
    mov     x1, x28
    b       .Ldma_alloc_return
.Ldma_alloc_argument:
    mov     x0, #K18_DMA_STATUS_ARGUMENT
    mov     x1, xzr
    ret
.Ldma_alloc_argument_return:
    mov     x0, #K18_DMA_STATUS_ARGUMENT
    mov     x1, xzr
    b       .Ldma_alloc_return
.Ldma_alloc_uninitialized:
    mov     x0, #K18_DMA_STATUS_NOT_INITIALIZED
    mov     x1, xzr
    b       .Ldma_alloc_return
.Ldma_alloc_state:
    mov     x0, #K18_DMA_STATUS_STATE
    mov     x1, xzr
    b       .Ldma_alloc_return
.Ldma_alloc_capacity:
    mov     x0, #K18_DMA_STATUS_CAPACITY
    mov     x1, xzr
    b       .Ldma_alloc_return
.Ldma_alloc_failed:
    mov     x0, #K18_DMA_STATUS_ALLOCATOR
    mov     x1, xzr
    b       .Ldma_alloc_return
.Ldma_alloc_range:
    mov     x0, #K18_DMA_STATUS_RANGE
    mov     x1, xzr
    b       .Ldma_alloc_return
.Ldma_alloc_overlap:
    mov     x0, #K18_DMA_STATUS_OVERLAP
    mov     x1, xzr
.Ldma_alloc_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret

// Validate pointer provenance before dereferencing a record. Return x0=status.
// On success x1=exact registry slot, w2=coherency, x3=exclusive end address.
.Ldma_validate_record:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    adrp    x20, k18_dma_state
    add     x20, x20, :lo12:k18_dma_state
    ldr     x9, [x20, #K18_DMA_STATE_MAGIC]
    ldr     x10, =K18_DMA_MAGIC
    cmp     x9, x10
    b.ne    .Ldma_record_uninitialized
    ldr     w9, [x20, #K18_DMA_STATE_VERSION]
    cmp     w9, #K18_DMA_VERSION
    b.ne    .Ldma_record_bad_state
    ldr     w9, [x20, #K18_DMA_STATE_STATUS]
    cbnz    w9, .Ldma_record_bad_state
    ldr     w21, [x20, #K18_DMA_STATE_COUNT]
    cbz     w21, .Ldma_record_bad
    cmp     w21, #K18_DMA_MAX_ALLOCS
    b.hi    .Ldma_record_bad_state
    add     x22, x20, #K18_DMA_RECORDS_OFFSET
    add     x10, x22, x21, lsl #6
    cmp     x19, x22
    b.lo    .Ldma_record_bad
    cmp     x19, x10
    b.hs    .Ldma_record_bad
    sub     x9, x19, x22
    tst     x9, #(K18_DMA_RECORD_BYTES-1)
    b.ne    .Ldma_record_bad
    ldr     x9, [x19, #K18_DMA_REC_MAGIC]
    ldr     x10, =K18_DMA_MAGIC
    cmp     x9, x10
    b.ne    .Ldma_record_bad
    ldr     w9, [x19, #K18_DMA_REC_VERSION]
    cmp     w9, #K18_DMA_VERSION
    b.ne    .Ldma_record_bad
    ldr     w9, [x19, #K18_DMA_REC_STATUS]
    cbnz    w9, .Ldma_record_bad
    ldr     w9, [x19, #K18_DMA_REC_FLAGS]
    cmp     w9, #K18_DMA_REC_ACTIVE
    b.ne    .Ldma_record_bad
    ldr     w2, [x20, #K18_DMA_STATE_COHERENCY]
    cmp     w2, #K18_DMA_COHERENT
    b.eq    .Ldma_record_mode_ok
    cmp     w2, #K18_DMA_NONCOHERENT
    b.ne    .Ldma_record_bad_state
.Ldma_record_mode_ok:
    ldr     w9, [x20, #K18_DMA_STATE_LINE_BYTES]
    cmp     w9, #16
    b.lo    .Ldma_record_bad_state
    cmp     w9, #256
    b.hi    .Ldma_record_bad_state
    sub     w10, w9, #1
    tst     w9, w10
    b.ne    .Ldma_record_bad_state
    ldr     w10, [x19, #K18_DMA_REC_LINE_BYTES]
    cmp     w10, w9
    b.ne    .Ldma_record_bad
    ldr     w10, [x19, #K18_DMA_REC_PAGES]
    cbz     w10, .Ldma_record_bad
    cmp     w10, #K18_DMA_MAX_PAGES
    b.hi    .Ldma_record_bad
    lsl     x11, x10, #K18_DMA_PAGE_SHIFT
    ldr     x12, [x19, #K18_DMA_REC_BYTES]
    cmp     x11, x12
    b.ne    .Ldma_record_bad
    ldr     x13, [x19, #K18_DMA_REC_BASE]
    cbz     x13, .Ldma_record_bad
    tst     x13, #(K18_DMA_PAGE_BYTES-1)
    b.ne    .Ldma_record_bad
    adds    x14, x13, x12
    b.cs    .Ldma_record_bad
    ldr     x15, [x19, #K18_DMA_REC_MAX_PA]
    cbz     x15, .Ldma_record_bad
    ldr     x16, =0x0010000000000000
    cmp     x15, x16
    b.hi    .Ldma_record_bad
    tst     x15, #(K18_DMA_PAGE_BYTES-1)
    b.ne    .Ldma_record_bad
    cmp     x14, x15
    b.hi    .Ldma_record_bad
    ldr     w10, [x19, #K18_DMA_REC_ALIGN_PAGES]
    cbz     w10, .Ldma_record_bad
    cmp     w10, #K18_DMA_MAX_PAGES
    b.hi    .Ldma_record_bad
    sub     w11, w10, #1
    tst     w10, w11
    b.ne    .Ldma_record_bad
    lsl     x10, x10, #K18_DMA_PAGE_SHIFT
    sub     x10, x10, #1
    tst     x13, x10
    b.ne    .Ldma_record_bad
    ldr     w10, [x19, #K18_DMA_REC_OWNER]
    cmp     w10, #K18_DMA_OWNER_DEVICE_READ_SHARED_WRITE
    b.hi    .Ldma_record_bad
    mov     x0, xzr
    mov     x1, x19
    mov     x3, x14
    b       .Ldma_record_return
.Ldma_record_uninitialized:
    mov     x0, #K18_DMA_STATUS_NOT_INITIALIZED
    b       .Ldma_record_null
.Ldma_record_bad_state:
    mov     x0, #K18_DMA_STATUS_STATE
    b       .Ldma_record_null
.Ldma_record_bad:
    mov     x0, #K18_DMA_STATUS_RECORD
.Ldma_record_null:
    mov     x1, xzr
.Ldma_record_return:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

// x0=record, x1=offset, x2=byte count. The only accepted range is the complete
// page-aligned allocation. x3 is the private operation: 1 publish-to-device
// read, 2 publish-to-device write, 3 reclaim device-written data, 4 complete
// device-read ownership, 5 publish shared device-write ownership, 6 acquire a
// shared CPU read, 7 publish shared CPU-write ownership, 8 release CPU writes.
.Ldma_sync:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     w23, w3
    mov     x0, x19
    bl      .Ldma_validate_record
    cbnz    x0, .Ldma_sync_return
    mov     x22, x1
    cmp     w23, #4
    b.eq    .Ldma_sync_range_ok
    cbnz    x20, .Ldma_sync_range
    ldr     x9, [x22, #K18_DMA_REC_BYTES]
    cmp     x21, x9
    b.ne    .Ldma_sync_range
.Ldma_sync_range_ok:
    ldr     x9, [x22, #K18_DMA_REC_BASE]
    ldr     w10, [x22, #K18_DMA_REC_LINE_BYTES]
    sub     x11, x10, #1
    tst     x9, x11
    b.ne    .Ldma_sync_range
    ldr     x12, [x22, #K18_DMA_REC_BYTES]
    tst     x12, x11
    b.ne    .Ldma_sync_range
    ldr     w13, [x22, #K18_DMA_REC_OWNER]
    cmp     w23, #5
    b.hs    .Ldma_sync_shared
    cmp     w23, #1
    b.eq    .Ldma_sync_expect_cpu
    cmp     w23, #2
    b.eq    .Ldma_sync_expect_cpu
    cmp     w23, #3
    b.eq    .Ldma_sync_expect_device_write
    cmp     w13, #K18_DMA_OWNER_DEVICE_READ
    b.ne    .Ldma_sync_ownership
    b       .Ldma_sync_barrier
.Ldma_sync_expect_cpu:
    cmp     w13, #K18_DMA_OWNER_CPU
    b.ne    .Ldma_sync_ownership
    b       .Ldma_sync_cache
.Ldma_sync_expect_device_write:
    cmp     w13, #K18_DMA_OWNER_DEVICE_WRITE
    b.ne    .Ldma_sync_ownership
.Ldma_sync_cache:
    cmp     w2, #K18_DMA_NONCOHERENT
    b.ne    .Ldma_sync_barrier
    mov     x15, x9
    mov     x16, x12
.Ldma_sync_line_loop:
    cbz     x16, .Ldma_sync_barrier
    cmp     w23, #1
    b.eq    .Ldma_sync_clean
    cmp     w23, #2
    b.eq    .Ldma_sync_clean_invalidate
    dc      ivac, x15
    b       .Ldma_sync_next_line
.Ldma_sync_clean:
    dc      cvac, x15
    b       .Ldma_sync_next_line
.Ldma_sync_clean_invalidate:
    dc      civac, x15
.Ldma_sync_next_line:
    add     x15, x15, x10
    sub     x16, x16, x10
    b       .Ldma_sync_line_loop
.Ldma_sync_barrier:
    dsb     osh
    cmp     w23, #3
    b.eq    .Ldma_sync_load_barrier
    cmp     w23, #4
    b.eq    .Ldma_sync_load_barrier
    dmb     oshst
    b       .Ldma_sync_set_owner
.Ldma_sync_load_barrier:
    dmb     oshld
.Ldma_sync_set_owner:
    mov     w9, #K18_DMA_OWNER_CPU
    cmp     w23, #1
    mov     w10, #K18_DMA_OWNER_DEVICE_READ
    csel    w9, w10, w9, eq
    cmp     w23, #2
    mov     w10, #K18_DMA_OWNER_DEVICE_WRITE
    csel    w9, w10, w9, eq
    str     w9, [x22, #K18_DMA_REC_OWNER]
.Ldma_sync_ok:
    mov     x0, #K18_DMA_STATUS_OK
    b       .Ldma_sync_return
.Ldma_sync_shared:
    cmp     w2, #K18_DMA_COHERENT
    b.ne    .Ldma_sync_config
    mov     x9, #(1 << K18_MMU_VA_BITS)
    cmp     x3, x9
    b.hi    .Ldma_sync_range
    cmp     w23, #5
    b.eq    .Ldma_sync_publish_shared
    cmp     w23, #6
    b.eq    .Ldma_sync_acquire_shared
    cmp     w23, #7
    b.eq    .Ldma_sync_publish_writer
    b       .Ldma_sync_release_writer
.Ldma_sync_publish_shared:
    cmp     w13, #K18_DMA_OWNER_CPU
    b.ne    .Ldma_sync_ownership
    mov     w9, #K18_DMA_OWNER_DEVICE_WRITE_SHARED_READ
    dmb     oshst
    str     w9, [x22, #K18_DMA_REC_OWNER]
    b       .Ldma_sync_ok
.Ldma_sync_acquire_shared:
    cmp     w13, #K18_DMA_OWNER_DEVICE_WRITE_SHARED_READ
    b.ne    .Ldma_sync_ownership
    dmb     oshld
    b       .Ldma_sync_ok
.Ldma_sync_publish_writer:
    cmp     w13, #K18_DMA_OWNER_CPU
    b.ne    .Ldma_sync_ownership
    mov     w9, #K18_DMA_OWNER_DEVICE_READ_SHARED_WRITE
    dmb     oshst
    str     w9, [x22, #K18_DMA_REC_OWNER]
    b       .Ldma_sync_ok
.Ldma_sync_release_writer:
    cmp     w13, #K18_DMA_OWNER_DEVICE_READ_SHARED_WRITE
    b.ne    .Ldma_sync_ownership
    dmb     oshst
    b       .Ldma_sync_ok
.Ldma_sync_config:
    mov     x0, #K18_DMA_STATUS_CONFIG
    b       .Ldma_sync_return
.Ldma_sync_range:
    mov     x0, #K18_DMA_STATUS_RANGE
    b       .Ldma_sync_return
.Ldma_sync_ownership:
    mov     x0, #K18_DMA_STATUS_OWNERSHIP
.Ldma_sync_return:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

// Public ownership operations. The full-allocation interval is mandatory.
    .global k18_dma_for_device_read
    .type k18_dma_for_device_read,%function
k18_dma_for_device_read:
    mov     w3, #1
    b       .Ldma_sync

    .global k18_dma_for_device_write
    .type k18_dma_for_device_write,%function
k18_dma_for_device_write:
    mov     w3, #2
    b       .Ldma_sync

// x0=record, x1=offset, x2=full allocation bytes.
    .global k18_dma_for_cpu_read
    .type k18_dma_for_cpu_read,%function
k18_dma_for_cpu_read:
    mov     w3, #3
    b       .Ldma_sync

// x0=record; complete a device-read operation without invalidating CPU data.
    .global k18_dma_device_read_done
    .type k18_dma_device_read_done,%function
k18_dma_device_read_done:
    mov     x1, xzr
    mov     x2, xzr
    mov     w3, #4
    b       .Ldma_sync

// x0=record, x1=0, x2=full allocation bytes. Publish after initializing the
// ring. The device becomes the sole writer and the CPU may only read it.
    .global k18_dma_for_device_write_shared_read
    .type k18_dma_for_device_write_shared_read,%function
k18_dma_for_device_write_shared_read:
    mov     w3, #5
    b       .Ldma_sync

// x0=record, x1=0, x2=full allocation bytes. Call after observing an advanced
// used index and before reading the corresponding device-written element.
    .global k18_dma_shared_read_acquire
    .type k18_dma_shared_read_acquire,%function
k18_dma_shared_read_acquire:
    mov     w3, #6
    b       .Ldma_sync

// x0=record, x1=0, x2=full allocation bytes. The CPU remains the sole
// writer and the device may read after queue publication.
    .global k18_dma_for_device_read_shared_write
    .type k18_dma_for_device_read_shared_write,%function
k18_dma_for_device_read_shared_write:
    mov     w3, #7
    b       .Ldma_sync

// x0=record, x1=0, x2=full allocation bytes. Order descriptor and ring
// entries before publishing the available index. Ownership does not change.
    .global k18_dma_shared_write_release
    .type k18_dma_shared_write_release,%function
k18_dma_shared_write_release:
    mov     w3, #8
    b       .Ldma_sync

    .section .bss,"aw",%nobits
    .balign 64
    .global k18_dma_state
k18_dma_state:
    .zero K18_DMA_STATE_BYTES
    .section .note.GNU-stack,"",%progbits
