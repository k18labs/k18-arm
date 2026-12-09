// SPDX-License-Identifier: Apache-2.0
#include "dma_abi.inc"
#include "phase2_memory_abi.inc"

#ifndef K18_DMA_TEST_MODE
#define K18_DMA_TEST_MODE 2
#endif

// Verify both the returned status and the real allocation's unchanged owner.
.macro check_dma_call operation, status, owner, failure, record=x19, offset=xzr, bytes=x22
    mov     x0, \record
    mov     x1, \offset
    mov     x2, \bytes
    bl      \operation
    cmp     x0, #\status
    b.ne    \failure
    ldr     w9, [x19, #K18_DMA_REC_OWNER]
    cmp     w9, #\owner
    b.ne    \failure
.endm

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    adrp    x9, test_stack_top
    add     x9, x9, :lo12:test_stack_top
    mov     sp, x9
    bl      setup_allocator

    // Unknown coherency and use before initialization are rejected.
    mov     x0, xzr
    bl      k18_dma_init
    cmp     x0, #K18_DMA_STATUS_CONFIG
    b.ne    .Lfail_unknown_mode
    mov     x0, #1
    mov     x1, #1
    ldr     x2, =test_dma_pool_end
    bl      k18_dma_alloc
    cmp     x0, #K18_DMA_STATUS_NOT_INITIALIZED
    b.ne    .Lfail_not_initialized
    cbnz    x1, .Lfail_not_initialized

    mov     x0, #K18_DMA_TEST_MODE
    bl      k18_dma_init
    cbnz    x0, .Lfail_init
    mov     x0, #K18_DMA_TEST_MODE
    bl      k18_dma_init
    cbnz    x0, .Lfail_init_repeat
#if K18_DMA_TEST_MODE == 1
    mov     x0, #K18_DMA_NONCOHERENT
#else
    mov     x0, #K18_DMA_COHERENT
#endif
    bl      k18_dma_init
    cmp     x0, #K18_DMA_STATUS_CONFIG
    b.ne    .Lfail_mode_switch

    // Allocation arguments and physical ceiling are strict and bounded.
    mov     x0, xzr
    mov     x1, #1
    ldr     x2, =test_dma_pool_end
    bl      k18_dma_alloc
    cmp     x0, #K18_DMA_STATUS_ARGUMENT
    b.ne    .Lfail_bad_pages
    mov     x0, #1
    mov     x1, #3
    ldr     x2, =test_dma_pool_end
    bl      k18_dma_alloc
    cmp     x0, #K18_DMA_STATUS_ARGUMENT
    b.ne    .Lfail_bad_alignment
    mov     x0, #1
    mov     x1, #1
    mov     x2, xzr
    bl      k18_dma_alloc
    cmp     x0, #K18_DMA_STATUS_ARGUMENT
    b.ne    .Lfail_missing_pa_limit

    mov     x0, #2
    mov     x1, #2
    mov     x2, #0x0010000000000000
    bl      k18_dma_alloc
    cbnz    x0, .Lfail_alloc
    mov     x19, x1
    cbz     x19, .Lfail_alloc
    ldr     x20, [x19, #K18_DMA_REC_BASE]
    ldr     x21, =test_dma_pool_start
    cmp     x20, x21
    b.ne    .Lfail_alloc_base
    ldr     x22, [x19, #K18_DMA_REC_BYTES]
    cmp     x22, #(2 * K18_DMA_PAGE_BYTES)
    b.ne    .Lfail_alloc_size
    ldr     x9, [x19, #K18_DMA_REC_MAX_PA]
    mov     x10, #0x8000000000
    cmp     x9, x10
    b.ne    .Lfail_pa_limit
    ldr     w9, [x19, #K18_DMA_REC_OWNER]
    cmp     w9, #K18_DMA_OWNER_CPU
    b.ne    .Lfail_alloc_owner
    ldr     w9, [x19, #K18_DMA_REC_LINE_BYTES]
    cmp     w9, #16
    b.lo    .Lfail_line_size
    cmp     w9, #256
    b.hi    .Lfail_line_size
    sub     w10, w9, #1
    tst     w9, w10
    b.ne    .Lfail_line_size
    // Check the first and last words after the allocator zeroes the pages.
    ldr     x9, [x20]
    cbnz    x9, .Lfail_zeroing
    sub     x9, x22, #8
    ldr     x9, [x20, x9]
    cbnz    x9, .Lfail_zeroing

    // A one-page-lower ceiling cannot fit the next two-page request.
    mov     x0, #2
    mov     x1, #2
    add     x2, x20, #K18_DMA_PAGE_BYTES
    bl      k18_dma_alloc
    cmp     x0, #K18_DMA_STATUS_ALLOCATOR
    b.ne    .Lfail_pa_limit
    cbnz    x1, .Lfail_pa_limit

    // Keep nonzero contents throughout the issued allocation. A rewound
    // extent and watermark would let the page allocator clear its first page.
    mov     x25, #-1
    mov     x9, xzr
.Lfill_overlap_guard:
    str     x25, [x20, x9]
    add     x9, x9, #8
    cmp     x9, x22
    b.lo    .Lfill_overlap_guard
    adrp    x9, k18_memory_state
    add     x9, x9, :lo12:k18_memory_state
    add     x10, x9, #K18_MEMORY_EXTENTS_OFFSET
    ldr     x23, [x10, #K18_MEMORY_EXTENT_START]
    ldr     x24, [x9, #K18_MEMORY_LAST_END_OFFSET]
    str     x20, [x10, #K18_MEMORY_EXTENT_START]
    str     xzr, [x9, #K18_MEMORY_LAST_END_OFFSET]
    mov     x0, #1
    mov     x1, #1
    ldr     x2, =test_dma_pool_end
    bl      k18_dma_alloc
    cmp     x0, #K18_DMA_STATUS_OVERLAP
    b.ne    .Lfail_alloc_overlap
    cbnz    x1, .Lfail_alloc_overlap
    mov     x9, xzr
.Lcheck_overlap_guard:
    ldr     x10, [x20, x9]
    cmp     x10, x25
    b.ne    .Lfail_alloc_overlap
    add     x9, x9, #8
    cmp     x9, x22
    b.lo    .Lcheck_overlap_guard
    adrp    x9, k18_memory_state
    add     x9, x9, :lo12:k18_memory_state
    add     x10, x9, #K18_MEMORY_EXTENTS_OFFSET
    ldr     x11, [x10, #K18_MEMORY_EXTENT_START]
    cmp     x11, x20
    b.ne    .Lfail_alloc_overlap
    ldr     x11, [x9, #K18_MEMORY_LAST_END_OFFSET]
    cbnz    x11, .Lfail_alloc_overlap
    str     x23, [x10, #K18_MEMORY_EXTENT_START]
    str     x24, [x9, #K18_MEMORY_LAST_END_OFFSET]
    adrp    x9, k18_dma_state
    add     x9, x9, :lo12:k18_dma_state
    ldr     w11, [x9, #K18_DMA_STATE_COUNT]
    cmp     w11, #1
    b.ne    .Lfail_alloc_overlap

    // Exact registry slots are the only valid handles; partial ranges fail.
    add     x0, x19, #8
    mov     x1, xzr
    mov     x2, x22
    bl      k18_dma_for_device_read
    cmp     x0, #K18_DMA_STATUS_RECORD
    b.ne    .Lfail_forged_handle
    mov     x0, x19
    mov     x1, xzr
    mov     x2, #K18_DMA_PAGE_BYTES
    bl      k18_dma_for_device_read
    cmp     x0, #K18_DMA_STATUS_RANGE
    b.ne    .Lfail_partial_range
    mov     x0, x19
    mov     x1, #64
    mov     x2, x22
    bl      k18_dma_for_device_write
    cmp     x0, #K18_DMA_STATUS_RANGE
    b.ne    .Lfail_unaligned_range
    mov     x0, x19
    mov     x1, xzr
    add     x2, x22, #K18_DMA_PAGE_BYTES
    bl      k18_dma_for_device_write
    cmp     x0, #K18_DMA_STATUS_RANGE
    b.ne    .Lfail_outside_range
    mov     x0, #0x40000000
    mov     x1, xzr
    mov     x2, x22
    bl      k18_dma_for_device_read
    cmp     x0, #K18_DMA_STATUS_RECORD
    b.ne    .Lfail_foreign_handle

    // An exclusive operation must reject any record beyond the aperture.
    // Use completion because it does not touch the record's data pages.
    mov     w9, #K18_DMA_OWNER_DEVICE_READ
    str     w9, [x19, #K18_DMA_REC_OWNER]
    mov     x9, #0x8000000000
    add     x10, x9, x22
    str     x9, [x19, #K18_DMA_REC_BASE]
    str     x10, [x19, #K18_DMA_REC_MAX_PA]
    check_dma_call k18_dma_device_read_done, K18_DMA_STATUS_RECORD, K18_DMA_OWNER_DEVICE_READ, .Lfail_pa_limit
    str     wzr, [x19, #K18_DMA_REC_OWNER]
    str     x20, [x19, #K18_DMA_REC_BASE]
    ldr     x9, =test_dma_pool_end
    str     x9, [x19, #K18_DMA_REC_MAX_PA]

    // CPU->device-read cleans to PoC when noncoherent and transfers ownership.
    mov     x0, x19
    mov     x1, xzr
    mov     x2, x22
    bl      k18_dma_for_device_read
    cbnz    x0, .Lfail_device_read
    ldr     w9, [x19, #K18_DMA_REC_OWNER]
    cmp     w9, #K18_DMA_OWNER_DEVICE_READ
    b.ne    .Lfail_device_read
#if K18_DMA_TEST_MODE == 1
    check_dma_call k18_dma_for_device_write_shared_read, K18_DMA_STATUS_OWNERSHIP, K18_DMA_OWNER_DEVICE_READ, .Lfail_shared_wrong_owner
    check_dma_call k18_dma_shared_read_acquire, K18_DMA_STATUS_OWNERSHIP, K18_DMA_OWNER_DEVICE_READ, .Lfail_shared_wrong_owner
#endif
    mov     x0, x19
    mov     x1, xzr
    mov     x2, x22
    bl      k18_dma_for_device_read
    cmp     x0, #K18_DMA_STATUS_OWNERSHIP
    b.ne    .Lfail_duplicate_publish
    mov     x0, x19
    mov     x1, xzr
    mov     x2, x22
    bl      k18_dma_for_cpu_read
    cmp     x0, #K18_DMA_STATUS_OWNERSHIP
    b.ne    .Lfail_wrong_reclaim
    mov     x0, x19
    bl      k18_dma_device_read_done
    cbnz    x0, .Lfail_read_done
    ldr     w9, [x19, #K18_DMA_REC_OWNER]
    cbnz    w9, .Lfail_read_done
    mov     x0, x19
    bl      k18_dma_device_read_done
    cmp     x0, #K18_DMA_STATUS_OWNERSHIP
    b.ne    .Lfail_duplicate_complete

    // Device-write uses clean+invalidate before DMA, then invalidate on reclaim.
    mov     x0, x19
    mov     x1, xzr
    mov     x2, x22
    bl      k18_dma_for_device_write
    cbnz    x0, .Lfail_device_write
    ldr     w9, [x19, #K18_DMA_REC_OWNER]
    cmp     w9, #K18_DMA_OWNER_DEVICE_WRITE
    b.ne    .Lfail_device_write
#if K18_DMA_TEST_MODE == 1
    check_dma_call k18_dma_for_device_write_shared_read, K18_DMA_STATUS_OWNERSHIP, K18_DMA_OWNER_DEVICE_WRITE, .Lfail_shared_wrong_owner
    check_dma_call k18_dma_shared_read_acquire, K18_DMA_STATUS_OWNERSHIP, K18_DMA_OWNER_DEVICE_WRITE, .Lfail_shared_wrong_owner
#endif
    mov     x0, x19
    mov     x1, xzr
    mov     x2, x22
    bl      k18_dma_for_cpu_read
    cbnz    x0, .Lfail_cpu_read
    ldr     w9, [x19, #K18_DMA_REC_OWNER]
    cbnz    w9, .Lfail_cpu_read
    mov     x0, x19
    mov     x1, xzr
    mov     x2, x22
    bl      k18_dma_for_cpu_read
    cmp     x0, #K18_DMA_STATUS_OWNERSHIP
    b.ne    .Lfail_duplicate_reclaim

#if K18_DMA_TEST_MODE == 1
    check_dma_call k18_dma_shared_read_acquire, K18_DMA_STATUS_OWNERSHIP, K18_DMA_OWNER_CPU, .Lfail_shared_wrong_owner

    // Present an interior pointer and byte-identical copies outside the
    // registry and in the first slot beyond its published count.
    add     x23, x19, #8
    add     x24, x19, #K18_DMA_RECORD_BYTES
    ldr     x25, =test_forged_dma_record
    mov     x26, xzr
.Lcopy_dma_record:
    ldr     x9, [x19, x26]
    str     x9, [x24, x26]
    str     x9, [x25, x26]
    add     x26, x26, #8
    cmp     x26, #K18_DMA_RECORD_BYTES
    b.lo    .Lcopy_dma_record
    check_dma_call k18_dma_for_device_write_shared_read, K18_DMA_STATUS_RECORD, K18_DMA_OWNER_CPU, .Lfail_shared_record, x23
    check_dma_call k18_dma_for_device_write_shared_read, K18_DMA_STATUS_RECORD, K18_DMA_OWNER_CPU, .Lfail_shared_record, x24
    check_dma_call k18_dma_for_device_write_shared_read, K18_DMA_STATUS_RECORD, K18_DMA_OWNER_CPU, .Lfail_shared_record, x25
    ldr     w9, [x24, #K18_DMA_REC_OWNER]
    cbnz    w9, .Lfail_shared_record
    ldr     w9, [x25, #K18_DMA_REC_OWNER]
    cbnz    w9, .Lfail_shared_record
    str     wzr, [x19, #K18_DMA_REC_FLAGS]
    check_dma_call k18_dma_for_device_write_shared_read, K18_DMA_STATUS_RECORD, K18_DMA_OWNER_CPU, .Lfail_shared_record
    mov     w9, #K18_DMA_REC_ACTIVE
    str     w9, [x19, #K18_DMA_REC_FLAGS]

    // The range must be exact. In particular, offset + bytes must not wrap.
    mov     x26, #K18_DMA_PAGE_BYTES
    mov     x27, #-1
    check_dma_call k18_dma_for_device_write_shared_read, K18_DMA_STATUS_RANGE, K18_DMA_OWNER_CPU, .Lfail_shared_range, x19, xzr, x26
    check_dma_call k18_dma_for_device_write_shared_read, K18_DMA_STATUS_RANGE, K18_DMA_OWNER_CPU, .Lfail_shared_range, x19, x26
    check_dma_call k18_dma_for_device_write_shared_read, K18_DMA_STATUS_RANGE, K18_DMA_OWNER_CPU, .Lfail_shared_range, x19, x27
    check_dma_call k18_dma_for_device_write_shared_read, K18_DMA_STATUS_RANGE, K18_DMA_OWNER_CPU, .Lfail_shared_range, x19, xzr, x27
    check_dma_call k18_dma_for_device_write_shared_read, K18_DMA_STATUS_RANGE, K18_DMA_OWNER_CPU, .Lfail_shared_range, x19, xzr, xzr

    // Use valid record geometry at and above the 39-bit exclusive ceiling.
    // The coherent paths only access the record, so no high RAM is needed.
    mov     x28, #0x8000000000
    add     x9, x28, x22
    str     x28, [x19, #K18_DMA_REC_BASE]
    str     x9, [x19, #K18_DMA_REC_MAX_PA]
    check_dma_call k18_dma_for_device_write_shared_read, K18_DMA_STATUS_RECORD, K18_DMA_OWNER_CPU, .Lfail_shared_aperture
    str     x20, [x19, #K18_DMA_REC_BASE]
    ldr     x9, =test_dma_pool_end
    str     x9, [x19, #K18_DMA_REC_MAX_PA]
    check_dma_call k18_dma_for_device_write_shared_read, K18_DMA_STATUS_OK, 3, .Lfail_shared_publish
    add     x9, x28, x22
    str     x28, [x19, #K18_DMA_REC_BASE]
    str     x9, [x19, #K18_DMA_REC_MAX_PA]
    check_dma_call k18_dma_shared_read_acquire, K18_DMA_STATUS_RECORD, K18_DMA_OWNER_DEVICE_WRITE_SHARED_READ, .Lfail_shared_aperture
    sub     x9, x28, x22
    str     x9, [x19, #K18_DMA_REC_BASE]
    str     x28, [x19, #K18_DMA_REC_MAX_PA]
    check_dma_call k18_dma_shared_read_acquire, K18_DMA_STATUS_OK, K18_DMA_OWNER_DEVICE_WRITE_SHARED_READ, .Lfail_shared_acquire
    str     x20, [x19, #K18_DMA_REC_BASE]
    ldr     x9, =test_dma_pool_end
    str     x9, [x19, #K18_DMA_REC_MAX_PA]

    // Make the forged and unpublished records otherwise valid for acquire.
    mov     w9, #K18_DMA_OWNER_DEVICE_WRITE_SHARED_READ
    str     w9, [x24, #K18_DMA_REC_OWNER]
    str     w9, [x25, #K18_DMA_REC_OWNER]
    check_dma_call k18_dma_shared_read_acquire, K18_DMA_STATUS_RECORD, K18_DMA_OWNER_DEVICE_WRITE_SHARED_READ, .Lfail_shared_record, x23
    check_dma_call k18_dma_shared_read_acquire, K18_DMA_STATUS_RECORD, K18_DMA_OWNER_DEVICE_WRITE_SHARED_READ, .Lfail_shared_record, x24
    check_dma_call k18_dma_shared_read_acquire, K18_DMA_STATUS_RECORD, K18_DMA_OWNER_DEVICE_WRITE_SHARED_READ, .Lfail_shared_record, x25
    str     wzr, [x19, #K18_DMA_REC_FLAGS]
    check_dma_call k18_dma_shared_read_acquire, K18_DMA_STATUS_RECORD, K18_DMA_OWNER_DEVICE_WRITE_SHARED_READ, .Lfail_shared_record
    mov     w9, #K18_DMA_REC_ACTIVE
    str     w9, [x19, #K18_DMA_REC_FLAGS]
    check_dma_call k18_dma_shared_read_acquire, K18_DMA_STATUS_RANGE, K18_DMA_OWNER_DEVICE_WRITE_SHARED_READ, .Lfail_shared_range, x19, xzr, x26
    check_dma_call k18_dma_shared_read_acquire, K18_DMA_STATUS_RANGE, K18_DMA_OWNER_DEVICE_WRITE_SHARED_READ, .Lfail_shared_range, x19, x26
    check_dma_call k18_dma_shared_read_acquire, K18_DMA_STATUS_RANGE, K18_DMA_OWNER_DEVICE_WRITE_SHARED_READ, .Lfail_shared_range, x19, x27
    check_dma_call k18_dma_shared_read_acquire, K18_DMA_STATUS_RANGE, K18_DMA_OWNER_DEVICE_WRITE_SHARED_READ, .Lfail_shared_range, x19, xzr, x27
    check_dma_call k18_dma_shared_read_acquire, K18_DMA_STATUS_RANGE, K18_DMA_OWNER_DEVICE_WRITE_SHARED_READ, .Lfail_shared_range, x19, xzr, xzr

    check_dma_call k18_dma_for_device_write_shared_read, K18_DMA_STATUS_OWNERSHIP, K18_DMA_OWNER_DEVICE_WRITE_SHARED_READ, .Lfail_shared_exclusive
    check_dma_call k18_dma_for_cpu_read, K18_DMA_STATUS_OWNERSHIP, K18_DMA_OWNER_DEVICE_WRITE_SHARED_READ, .Lfail_shared_exclusive
    check_dma_call k18_dma_for_device_read, K18_DMA_STATUS_OWNERSHIP, K18_DMA_OWNER_DEVICE_WRITE_SHARED_READ, .Lfail_shared_exclusive
    check_dma_call k18_dma_for_device_write, K18_DMA_STATUS_OWNERSHIP, K18_DMA_OWNER_DEVICE_WRITE_SHARED_READ, .Lfail_shared_exclusive
    check_dma_call k18_dma_device_read_done, K18_DMA_STATUS_OWNERSHIP, K18_DMA_OWNER_DEVICE_WRITE_SHARED_READ, .Lfail_shared_exclusive
    check_dma_call k18_dma_shared_read_acquire, K18_DMA_STATUS_OK, K18_DMA_OWNER_DEVICE_WRITE_SHARED_READ, .Lfail_shared_acquire
    check_dma_call k18_dma_shared_read_acquire, K18_DMA_STATUS_OK, K18_DMA_OWNER_DEVICE_WRITE_SHARED_READ, .Lfail_shared_acquire
    check_dma_call k18_dma_for_device_read_shared_write, K18_DMA_STATUS_OWNERSHIP, 3, .Lfail_shared_wrong_owner
    check_dma_call k18_dma_shared_write_release, K18_DMA_STATUS_OWNERSHIP, 3, .Lfail_shared_wrong_owner

    // Use a new CPU-owned record for the CPU writer role.
    mov     x0, #2
    mov     x1, #1
    ldr     x2, =test_dma_pool_end
    bl      k18_dma_alloc
    cbnz    x0, .Lfail_alloc
    mov     x19, x1
    add     x23, x19, #8
    add     x24, x19, #K18_DMA_RECORD_BYTES
    mov     x26, xzr
.Lcopy_dma_writer_record:
    ldr     x9, [x19, x26]
    str     x9, [x24, x26]
    str     x9, [x25, x26]
    add     x26, x26, #8
    cmp     x26, #K18_DMA_RECORD_BYTES
    b.lo    .Lcopy_dma_writer_record
    mov     x26, #K18_DMA_PAGE_BYTES
    check_dma_call k18_dma_shared_write_release, K18_DMA_STATUS_OWNERSHIP, 0, .Lfail_shared_wrong_owner
    check_dma_call k18_dma_for_device_read_shared_write, K18_DMA_STATUS_RECORD, 0, .Lfail_shared_record, x23
    check_dma_call k18_dma_for_device_read_shared_write, K18_DMA_STATUS_RECORD, 0, .Lfail_shared_record, x24
    check_dma_call k18_dma_for_device_read_shared_write, K18_DMA_STATUS_RECORD, 0, .Lfail_shared_record, x25
    check_dma_call k18_dma_for_device_read_shared_write, K18_DMA_STATUS_RANGE, 0, .Lfail_shared_range, x19, xzr, x26
    check_dma_call k18_dma_for_device_read_shared_write, K18_DMA_STATUS_OK, 4, .Lfail_shared_publish
    mov     w9, #4
    str     w9, [x24, #K18_DMA_REC_OWNER]
    str     w9, [x25, #K18_DMA_REC_OWNER]
    check_dma_call k18_dma_shared_write_release, K18_DMA_STATUS_RECORD, 4, .Lfail_shared_record, x23
    check_dma_call k18_dma_shared_write_release, K18_DMA_STATUS_RECORD, 4, .Lfail_shared_record, x24
    check_dma_call k18_dma_shared_write_release, K18_DMA_STATUS_RECORD, 4, .Lfail_shared_record, x25
    str     wzr, [x19, #K18_DMA_REC_FLAGS]
    check_dma_call k18_dma_shared_write_release, K18_DMA_STATUS_RECORD, 4, .Lfail_shared_record
    mov     w9, #K18_DMA_REC_ACTIVE
    str     w9, [x19, #K18_DMA_REC_FLAGS]
    check_dma_call k18_dma_shared_write_release, K18_DMA_STATUS_RANGE, 4, .Lfail_shared_range, x19, x26
    check_dma_call k18_dma_shared_write_release, K18_DMA_STATUS_RANGE, 4, .Lfail_shared_range, x19, xzr, x26
    check_dma_call k18_dma_shared_write_release, K18_DMA_STATUS_OK, 4, .Lfail_shared_publish
    check_dma_call k18_dma_shared_write_release, K18_DMA_STATUS_OK, 4, .Lfail_shared_publish
    check_dma_call k18_dma_for_device_read_shared_write, K18_DMA_STATUS_OWNERSHIP, 4, .Lfail_shared_exclusive
    check_dma_call k18_dma_shared_read_acquire, K18_DMA_STATUS_OWNERSHIP, 4, .Lfail_shared_exclusive
    check_dma_call k18_dma_for_device_write_shared_read, K18_DMA_STATUS_OWNERSHIP, 4, .Lfail_shared_exclusive
    check_dma_call k18_dma_for_cpu_read, K18_DMA_STATUS_OWNERSHIP, 4, .Lfail_shared_exclusive
    check_dma_call k18_dma_for_device_read, K18_DMA_STATUS_OWNERSHIP, 4, .Lfail_shared_exclusive
    check_dma_call k18_dma_for_device_write, K18_DMA_STATUS_OWNERSHIP, 4, .Lfail_shared_exclusive
    check_dma_call k18_dma_device_read_done, K18_DMA_STATUS_OWNERSHIP, 4, .Lfail_shared_exclusive
#else
    check_dma_call k18_dma_for_device_write_shared_read, K18_DMA_STATUS_CONFIG, K18_DMA_OWNER_CPU, .Lfail_shared_noncoherent
    check_dma_call k18_dma_shared_read_acquire, K18_DMA_STATUS_CONFIG, K18_DMA_OWNER_CPU, .Lfail_shared_noncoherent
    // Exercise the coherency guard in acquire independently of the owner guard.
    mov     w9, #K18_DMA_OWNER_DEVICE_WRITE_SHARED_READ
    str     w9, [x19, #K18_DMA_REC_OWNER]
    check_dma_call k18_dma_shared_read_acquire, K18_DMA_STATUS_CONFIG, K18_DMA_OWNER_DEVICE_WRITE_SHARED_READ, .Lfail_shared_noncoherent
    str     wzr, [x19, #K18_DMA_REC_OWNER]
    check_dma_call k18_dma_for_device_read_shared_write, K18_DMA_STATUS_CONFIG, 0, .Lfail_shared_noncoherent
    mov     w9, #4
    str     w9, [x19, #K18_DMA_REC_OWNER]
    check_dma_call k18_dma_shared_write_release, K18_DMA_STATUS_CONFIG, 4, .Lfail_shared_noncoherent
    str     wzr, [x19, #K18_DMA_REC_OWNER]
#endif

    // Capacity is checked before the page allocator is called.
    adrp    x9, k18_dma_state
    add     x9, x9, :lo12:k18_dma_state
    ldr     w28, [x9, #K18_DMA_STATE_COUNT]
    mov     w11, #K18_DMA_MAX_ALLOCS
    str     w11, [x9, #K18_DMA_STATE_COUNT]
    mov     x0, #1
    mov     x1, #1
    ldr     x2, =test_dma_pool_end
    bl      k18_dma_alloc
    cmp     x0, #K18_DMA_STATUS_CAPACITY
    b.ne    .Lfail_capacity
    cbnz    x1, .Lfail_capacity
    adrp    x9, k18_dma_state
    add     x9, x9, :lo12:k18_dma_state
    str     w28, [x9, #K18_DMA_STATE_COUNT]

    ldr     x0, =msg_pass
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_success
    hlt     #0xf000
1:  wfe
    b       1b

setup_allocator:
    adrp    x9, k18_memory_state
    add     x9, x9, :lo12:k18_memory_state
    ldr     x10, =K18_MEMORY_MAGIC
    str     x10, [x9, #K18_MEMORY_MAGIC_OFFSET]
    mov     w10, #K18_MEMORY_VERSION
    str     w10, [x9, #K18_MEMORY_VERSION_OFFSET]
    str     wzr, [x9, #K18_MEMORY_STATUS_OFFSET]
    mov     w10, #1
    str     w10, [x9, #K18_MEMORY_EXTENT_COUNT_OFFSET]
    add     x11, x9, #K18_MEMORY_EXTENTS_OFFSET
    ldr     x12, =test_dma_pool_start
    ldr     x13, =test_dma_pool_end
    stp     x12, x13, [x11]
    str     xzr, [x9, #K18_MEMORY_LAST_END_OFFSET]
    ret

semihost_write0:
    mov     x1, x0
    mov     x0, #4
    hlt     #0xf000
    ret

.Lfail_unknown_mode:       ldr x0, =fail_unknown_mode;       b test_fail
.Lfail_not_initialized:     ldr x0, =fail_not_initialized;     b test_fail
.Lfail_init:                ldr x0, =fail_init;                b test_fail
.Lfail_init_repeat:         ldr x0, =fail_init_repeat;         b test_fail
.Lfail_mode_switch:         ldr x0, =fail_mode_switch;         b test_fail
.Lfail_bad_pages:           ldr x0, =fail_bad_pages;           b test_fail
.Lfail_bad_alignment:       ldr x0, =fail_bad_alignment;       b test_fail
.Lfail_missing_pa_limit:    ldr x0, =fail_missing_pa_limit;    b test_fail
.Lfail_alloc:               ldr x0, =fail_alloc;               b test_fail
.Lfail_alloc_base:          ldr x0, =fail_alloc_base;          b test_fail
.Lfail_alloc_size:          ldr x0, =fail_alloc_size;          b test_fail
.Lfail_alloc_owner:         ldr x0, =fail_alloc_owner;         b test_fail
.Lfail_line_size:           ldr x0, =fail_line_size;           b test_fail
.Lfail_zeroing:             ldr x0, =fail_zeroing;             b test_fail
.Lfail_pa_limit:            ldr x0, =fail_pa_limit;            b test_fail
.Lfail_alloc_overlap:       ldr x0, =fail_alloc_overlap;       b test_fail
.Lfail_forged_handle:       ldr x0, =fail_forged_handle;       b test_fail
.Lfail_partial_range:       ldr x0, =fail_partial_range;       b test_fail
.Lfail_unaligned_range:     ldr x0, =fail_unaligned_range;     b test_fail
.Lfail_outside_range:       ldr x0, =fail_outside_range;       b test_fail
.Lfail_foreign_handle:      ldr x0, =fail_foreign_handle;      b test_fail
.Lfail_device_read:         ldr x0, =fail_device_read;         b test_fail
.Lfail_duplicate_publish:   ldr x0, =fail_duplicate_publish;   b test_fail
.Lfail_wrong_reclaim:       ldr x0, =fail_wrong_reclaim;       b test_fail
.Lfail_read_done:           ldr x0, =fail_read_done;           b test_fail
.Lfail_duplicate_complete:  ldr x0, =fail_duplicate_complete;  b test_fail
.Lfail_device_write:        ldr x0, =fail_device_write;        b test_fail
.Lfail_cpu_read:            ldr x0, =fail_cpu_read;             b test_fail
.Lfail_duplicate_reclaim:   ldr x0, =fail_duplicate_reclaim;    b test_fail
.Lfail_shared_wrong_owner:  ldr x0, =fail_shared_wrong_owner;   b test_fail
.Lfail_shared_record:       ldr x0, =fail_shared_record;        b test_fail
.Lfail_shared_range:        ldr x0, =fail_shared_range;         b test_fail
.Lfail_shared_aperture:     ldr x0, =fail_shared_aperture;      b test_fail
.Lfail_shared_publish:      ldr x0, =fail_shared_publish;       b test_fail
.Lfail_shared_acquire:      ldr x0, =fail_shared_acquire;       b test_fail
.Lfail_shared_exclusive:    ldr x0, =fail_shared_exclusive;     b test_fail
.Lfail_shared_noncoherent:  ldr x0, =fail_shared_noncoherent;   b test_fail
.Lfail_capacity:            ldr x0, =fail_capacity;             b test_fail

test_fail:
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_failure
    hlt     #0xf000
2:  wfe
    b       2b

.section .rodata,"a"
msg_pass:                 .asciz "DMA_MODEL_PASS\n"
fail_unknown_mode:        .asciz "DMA_FAIL_UNKNOWN_MODE\n"
fail_not_initialized:     .asciz "DMA_FAIL_NOT_INITIALIZED\n"
fail_init:                .asciz "DMA_FAIL_INIT\n"
fail_init_repeat:         .asciz "DMA_FAIL_INIT_REPEAT\n"
fail_mode_switch:         .asciz "DMA_FAIL_MODE_SWITCH\n"
fail_bad_pages:           .asciz "DMA_FAIL_BAD_PAGES\n"
fail_bad_alignment:       .asciz "DMA_FAIL_BAD_ALIGNMENT\n"
fail_missing_pa_limit:    .asciz "DMA_FAIL_MISSING_PA_LIMIT\n"
fail_alloc:               .asciz "DMA_FAIL_ALLOC\n"
fail_alloc_base:          .asciz "DMA_FAIL_ALLOC_BASE\n"
fail_alloc_size:          .asciz "DMA_FAIL_ALLOC_SIZE\n"
fail_alloc_owner:         .asciz "DMA_FAIL_ALLOC_OWNER\n"
fail_line_size:           .asciz "DMA_FAIL_LINE_SIZE\n"
fail_zeroing:             .asciz "DMA_FAIL_ZEROING\n"
fail_pa_limit:            .asciz "DMA_FAIL_PA_LIMIT\n"
fail_alloc_overlap:       .asciz "DMA_FAIL_ALLOC_OVERLAP\n"
fail_forged_handle:       .asciz "DMA_FAIL_FORGED_HANDLE\n"
fail_partial_range:       .asciz "DMA_FAIL_PARTIAL_RANGE\n"
fail_unaligned_range:     .asciz "DMA_FAIL_UNALIGNED_RANGE\n"
fail_outside_range:       .asciz "DMA_FAIL_OUTSIDE_RANGE\n"
fail_foreign_handle:      .asciz "DMA_FAIL_FOREIGN_HANDLE\n"
fail_device_read:         .asciz "DMA_FAIL_DEVICE_READ\n"
fail_duplicate_publish:   .asciz "DMA_FAIL_DUPLICATE_PUBLISH\n"
fail_wrong_reclaim:       .asciz "DMA_FAIL_WRONG_RECLAIM\n"
fail_read_done:           .asciz "DMA_FAIL_READ_DONE\n"
fail_duplicate_complete:  .asciz "DMA_FAIL_DUPLICATE_COMPLETE\n"
fail_device_write:        .asciz "DMA_FAIL_DEVICE_WRITE\n"
fail_cpu_read:            .asciz "DMA_FAIL_CPU_READ\n"
fail_duplicate_reclaim:   .asciz "DMA_FAIL_DUPLICATE_RECLAIM\n"
fail_shared_wrong_owner:  .asciz "DMA_FAIL_SHARED_WRONG_OWNER\n"
fail_shared_record:       .asciz "DMA_FAIL_SHARED_RECORD\n"
fail_shared_range:        .asciz "DMA_FAIL_SHARED_RANGE\n"
fail_shared_aperture:     .asciz "DMA_FAIL_SHARED_APERTURE\n"
fail_shared_publish:      .asciz "DMA_FAIL_SHARED_PUBLISH\n"
fail_shared_acquire:      .asciz "DMA_FAIL_SHARED_ACQUIRE\n"
fail_shared_exclusive:    .asciz "DMA_FAIL_SHARED_EXCLUSIVE\n"
fail_shared_noncoherent:  .asciz "DMA_FAIL_SHARED_NONCOHERENT\n"
fail_capacity:            .asciz "DMA_FAIL_CAPACITY\n"
.balign 8
exit_success: .xword 0x20026, 0
exit_failure: .xword 0x20023, 1

.section .bss,"aw",%nobits
.balign 16
test_stack: .zero 4096
test_stack_top:
.balign K18_DMA_RECORD_BYTES
test_forged_dma_record: .zero K18_DMA_RECORD_BYTES
