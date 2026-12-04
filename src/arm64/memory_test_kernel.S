#include "boot_abi.inc"
#include "phase2_platform_abi.inc"
#include "phase2_memory_abi.inc"

// Test-only synthetic EFI profiles. All results are read through QMP RAM.
    .section .text.entry,"ax"
    .balign 4
    .global kernel_entry
    .type kernel_entry,%function
kernel_entry:
    cbz     x0, .Lpark
    mov     x19, x0
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    adrp    x20, k18_memory_test_result
    add     x20, x20, :lo12:k18_memory_test_result
    ldr     x9, =K18_MEMORY_TEST_MAGIC
    str     x9, [x20, #K18_MEMORY_TEST_MAGIC_OFFSET]
    mov     w9, #1
    str     w9, [x20, #K18_MEMORY_TEST_VERSION]
    str     wzr, [x20, #K18_MEMORY_TEST_STATUS]
    str     wzr, [x20, #K18_MEMORY_TEST_FIXTURES]
    str     wzr, [x20, #K18_MEMORY_TEST_FAILURE_STAGE]
    ldr     x9, [x19, #FDT_OFFSET]
    str     x9, [x20, #96]
    ldr     x9, [x19, #FDT_BYTES_OFFSET]
    str     x9, [x20, #104]

    adrp    x22, .Ltest_boot_info
    add     x22, x22, :lo12:.Ltest_boot_info
    adrp    x23, .Ltest_platform
    add     x23, x23, :lo12:.Ltest_platform
    bl      .Lwrite_main_profile

    // A caller-owned buffer is rejected without being cleared or published.
    adrp    x24, .Lcaller_state
    add     x24, x24, :lo12:.Lcaller_state
    ldr     x9, =0x1122334455667788
    str     x9, [x24]
    mov     x0, x22
    mov     x1, x23
    mov     x2, x24
    bl      k18_memory_init
    cmp     x0, #K18_MEMORY_STATUS_ARGUMENT
    b.ne    .Lfail_caller_state
    ldr     x9, [x24]
    ldr     x10, =0x1122334455667788
    cmp     x9, x10
    b.ne    .Lfail_caller_state
    bl      .Lcount_fixture

    // Invalid version, stride, byte count, and descriptor count fail closed.
    mov     w9, #2
    str     w9, [x22, #DESCRIPTOR_VERSION_OFFSET]
    bl      .Lrun_memory_init
    cmp     x0, #K18_MEMORY_STATUS_MAP
    b.ne    .Lfail_invalid_map
    bl      .Lcount_fixture
    mov     w9, #1
    str     w9, [x22, #DESCRIPTOR_VERSION_OFFSET]
    mov     x9, #32
    str     x9, [x22, #DESCRIPTOR_BYTES_OFFSET]
    bl      .Lrun_memory_init
    cmp     x0, #K18_MEMORY_STATUS_MAP
    b.ne    .Lfail_invalid_stride
    bl      .Lcount_fixture
    mov     x9, #40
    str     x9, [x22, #DESCRIPTOR_BYTES_OFFSET]
    mov     x9, #121
    str     x9, [x22, #MEMORY_MAP_BYTES_OFFSET]
    bl      .Lrun_memory_init
    cmp     x0, #K18_MEMORY_STATUS_MAP
    b.ne    .Lfail_invalid_bytes
    bl      .Lcount_fixture
    mov     x9, #120
    str     x9, [x22, #MEMORY_MAP_BYTES_OFFSET]
    mov     x9, #513
    mov     x10, #40
    mul     x9, x9, x10
    str     x9, [x22, #MEMORY_MAP_BYTES_OFFSET]
    bl      .Lrun_memory_init
    cmp     x0, #K18_MEMORY_STATUS_CAPACITY
    b.ne    .Lfail_descriptor_capacity
    bl      .Lcount_fixture
    mov     x9, #120
    str     x9, [x22, #MEMORY_MAP_BYTES_OFFSET]

    // Zero-page, page-shift, physical-end overflow, and overlapping ranges.
    adrp    x21, .Lmemory_map
    add     x21, x21, :lo12:.Lmemory_map
    str     xzr, [x21, #24]
    bl      .Lrun_memory_init
    cmp     x0, #K18_MEMORY_STATUS_RANGE
    b.ne    .Lfail_zero_pages
    bl      .Lcount_fixture
    mov     x9, #8
    str     x9, [x21, #24]
    ldr     x9, =0x0010000000000000
    str     x9, [x21, #24]
    bl      .Lrun_memory_init
    cmp     x0, #K18_MEMORY_STATUS_RANGE
    b.ne    .Lfail_shift_overflow
    bl      .Lcount_fixture
    mov     x9, #8
    str     x9, [x21, #24]
    ldr     x9, =0xfffffffffffff000
    str     x9, [x21, #8]
    mov     x9, #2
    str     x9, [x21, #24]
    bl      .Lrun_memory_init
    cmp     x0, #K18_MEMORY_STATUS_RANGE
    b.ne    .Lfail_end_overflow
    bl      .Lcount_fixture
    ldr     x9, =0x41008000
    str     x9, [x21, #8]
    mov     x9, #8
    str     x9, [x21, #24]
    ldr     x9, =0x41007000
    str     x9, [x21, #88]
    bl      .Lrun_memory_init
    cmp     x0, #K18_MEMORY_STATUS_OVERLAP
    b.ne    .Lfail_overlap
    bl      .Lcount_fixture
    bl      .Lwrite_main_profile

    // A conventional page colliding with the retained boot-info object is
    // removed completely; allocation fails without touching it.
    adrp    x21, .Lmemory_map
    add     x21, x21, :lo12:.Lmemory_map
    mov     w9, #7
    str     w9, [x21]
    and     x10, x22, #0xfffffffffffff000
    str     x10, [x21, #8]
    mov     x10, #1
    str     x10, [x21, #24]
    mov     x10, #40
    str     x10, [x22, #MEMORY_MAP_BYTES_OFFSET]
    mov     x10, #40
    str     x10, [x22, #DESCRIPTOR_BYTES_OFFSET]
    str     wzr, [x23, #K18_PLATFORM_OUT_RESERVATIONS]
    bl      .Lrun_memory_init
    cbnz    x0, .Lfail_retained
    adrp    x9, k18_memory_state
    add     x9, x9, :lo12:k18_memory_state
    ldr     w10, [x9, #K18_MEMORY_EXTENT_COUNT_OFFSET]
    cbnz    w10, .Lfail_retained
    mov     x0, #1
    mov     x1, #1
    mov     x2, #0
    bl      k18_page_alloc
    cbnz    x0, .Lfail_retained
    bl      .Lcount_fixture

    // Page-zero descriptor is discarded; the only allocation comes from the
    // following conventional row at 0x41000000.
    adrp    x21, .Lmemory_map
    add     x21, x21, :lo12:.Lmemory_map
    mov     w9, #7
    str     w9, [x21]
    str     xzr, [x21, #8]
    mov     x9, #1
    str     x9, [x21, #24]
    add     x10, x21, #40
    mov     w9, #7
    str     w9, [x10]
    ldr     x9, =0x41000000
    str     x9, [x10, #8]
    mov     x9, #1
    str     x9, [x10, #24]
    mov     x9, #80
    str     x9, [x22, #MEMORY_MAP_BYTES_OFFSET]
    bl      .Lrun_memory_init
    cbnz    x0, .Lfail_page_zero
    mov     x0, #1
    mov     x1, #1
    mov     x2, #0
    bl      k18_page_alloc
    ldr     x9, =0x41000000
    cmp     x0, x9
    b.ne    .Lfail_page_zero
    str     x0, [x20, #K18_MEMORY_TEST_PAGE_ZERO_BASE]
    bl      .Lcount_fixture

    // Extent-table exhaustion: 511 isolated pages plus a three-page range;
    // reserving its middle page would split the 512th extent into number 513.
    adrp    x21, .Lmemory_map
    add     x21, x21, :lo12:.Lmemory_map
    mov     x27, #0
.Lcapacity_fill:
    cmp     x27, #511
    b.hs    .Lcapacity_final_row
    add     x28, x21, x27, lsl #5
    add     x28, x28, x27, lsl #3
    mov     w9, #7
    str     w9, [x28]
    mov     x10, #0x42000000
    add     x10, x10, x27, lsl #13
    str     x10, [x28, #8]
    mov     x10, #1
    str     x10, [x28, #24]
    add     x27, x27, #1
    b       .Lcapacity_fill
.Lcapacity_final_row:
    add     x28, x21, x27, lsl #5
    add     x28, x28, x27, lsl #3
    mov     w9, #7
    str     w9, [x28]
    ldr     x10, =0x43000000
    str     x10, [x28, #8]
    mov     x10, #3
    str     x10, [x28, #24]
    mov     x10, #512
    mov     x11, #40
    mul     x10, x10, x11
    str     x10, [x22, #MEMORY_MAP_BYTES_OFFSET]
    mov     w10, #1
    str     w10, [x23, #K18_PLATFORM_OUT_RESERVATIONS]
    ldr     x10, =0x43001000
    str     x10, [x23, #K18_PLATFORM_OUT_RESERVED_OFFSET]
    mov     x10, #4096
    str     x10, [x23, #K18_PLATFORM_OUT_RESERVED_OFFSET+8]
    bl      .Lrun_memory_init
    cmp     x0, #K18_MEMORY_STATUS_CAPACITY
    b.ne    .Lfail_extent_capacity
    bl      .Lcount_fixture

    // Restore the independent three-row map and its reservation for the
    // allocation sequence and host/QMP byte comparison.
    bl      .Lwrite_main_profile
    adrp    x21, .Lmemory_map
    add     x21, x21, :lo12:.Lmemory_map
    adrp    x22, .Ltest_boot_info
    add     x22, x22, :lo12:.Ltest_boot_info
    adrp    x23, .Ltest_platform
    add     x23, x23, :lo12:.Ltest_platform
    ldr     x9, =0x41004000
    mov     x24, x9
    mov     x25, #0xA5
    mov     x26, #0x4000
.Lprefill:
    strb    w25, [x24], #1
    subs    x26, x26, #1
    b.ne    .Lprefill
    bl      .Lrun_memory_init
    cbnz    x0, .Lfail_init
    adrp    x9, k18_memory_state
    add     x9, x9, :lo12:k18_memory_state
    ldr     w10, [x9, #K18_MEMORY_EXTENT_COUNT_OFFSET]
    str     x10, [x20, #K18_MEMORY_TEST_INITIAL_EXTENTS]
    cmp     w10, #2
    b.ne    .Lfail_initial_extents
    ldr     w10, [x9, #K18_MEMORY_DESCRIPTOR_COUNT]
    str     x10, [x20, #K18_MEMORY_TEST_DESCRIPTOR_COUNT]
    cmp     w10, #3
    b.ne    .Lfail_initial_extents
    ldr     x10, [x9, #K18_MEMORY_EXTENTS_OFFSET]
    str     x10, [x20, #K18_MEMORY_TEST_INITIAL_START0]
    ldr     x10, [x9, #K18_MEMORY_EXTENTS_OFFSET+8]
    str     x10, [x20, #K18_MEMORY_TEST_INITIAL_END0]
    ldr     x10, [x9, #K18_MEMORY_EXTENTS_OFFSET+16]
    str     x10, [x20, #K18_MEMORY_TEST_INITIAL_START1]
    ldr     x10, [x9, #K18_MEMORY_EXTENTS_OFFSET+24]
    str     x10, [x20, #K18_MEMORY_TEST_INITIAL_END1]

    mov     x0, #4
    mov     x1, #4
    ldr     x2, =0x41008000
    bl      k18_page_alloc
    ldr     x9, =0x41004000
    cmp     x0, x9
    b.ne    .Lfail_alloc
    str     x0, [x20, #K18_MEMORY_TEST_ALLOC_BASE]
    mov     x9, #0x4000
    str     x9, [x20, #K18_MEMORY_TEST_ALLOC_BYTES]
    mov     x24, x0
    mov     x25, #0x4000
.Lzero_check:
    ldrb    w9, [x24], #1
    cbnz    w9, .Lfail_zero
    subs    x25, x25, #1
    b.ne    .Lzero_check
    mov     w9, #1
    str     w9, [x20, #K18_MEMORY_TEST_ZERO_CHECK]
    bl      .Lcount_fixture

    // The ceiling rejects the next monotonic page before 0x41008000.
    mov     x0, #1
    mov     x1, #1
    ldr     x2, =0x41008000
    bl      k18_page_alloc
    cbnz    x0, .Lfail_max_pa
    bl      .Lcount_fixture
    mov     x0, #1
    mov     x1, #1
    mov     x2, #0
    bl      k18_page_alloc
    ldr     x9, =0x41008000
    cmp     x0, x9
    b.ne    .Lfail_alloc2
    str     x0, [x20, #K18_MEMORY_TEST_ALLOC2_BASE]
    bl      .Lcount_fixture
    mov     x0, #7
    mov     x1, #1
    mov     x2, #0
    bl      k18_page_alloc
    ldr     x9, =0x41009000
    cmp     x0, x9
    b.ne    .Lfail_alloc3
    str     x0, [x20, #K18_MEMORY_TEST_ALLOC3_BASE]
    mov     x9, #0x7000
    str     x9, [x20, #K18_MEMORY_TEST_ALLOC3_BYTES]
    bl      .Lcount_fixture
    mov     x0, #1
    mov     x1, #1
    mov     x2, #0
    bl      k18_page_alloc
    cbnz    x0, .Lfail_exhaustion
    mov     w9, #1
    str     w9, [x20, #K18_MEMORY_TEST_EXHAUSTED]
    bl      .Lcount_fixture

    adrp    x9, .Lmemory_map
    add     x9, x9, :lo12:.Lmemory_map
    str     x9, [x20, #K18_MEMORY_TEST_MAP_ADDRESS]
    mov     x10, #120
    str     x10, [x20, #K18_MEMORY_TEST_MAP_BYTES]
    mov     x10, #40
    str     x10, [x20, #K18_MEMORY_TEST_STRIDE]
    adrp    x9, k18_memory_state
    add     x9, x9, :lo12:k18_memory_state
    str     x9, [x20, #K18_MEMORY_TEST_STATE_ADDRESS]
    ldr     w10, [x9, #K18_MEMORY_EXTENT_COUNT_OFFSET]
    str     w10, [x20, #K18_MEMORY_TEST_EXTENT_COUNT]
    mov     w9, #1
    str     w9, [x20, #K18_MEMORY_TEST_STATUS]
.Lpark:
    mov     x29, x20
    msr     DAIFSet, #15
1:  wfe
    b       1b

// Reset only the synthetic boot-info/map and platform fixture, not the global
// allocator state. k18_memory_init is responsible for publishing it.
.Lwrite_main_profile:
    adrp    x21, .Lmemory_map
    add     x21, x21, :lo12:.Lmemory_map
    mov     w9, #7
    str     w9, [x21]
    ldr     x10, =0x41008000
    str     x10, [x21, #8]
    mov     x10, #8
    str     x10, [x21, #24]
    add     x10, x21, #40
    mov     w9, #11
    str     w9, [x10]
    ldr     x11, =0x09000000
    str     x11, [x10, #8]
    mov     x11, #1
    str     x11, [x10, #24]
    add     x10, x21, #80
    mov     w9, #7
    str     w9, [x10]
    ldr     x11, =0x41000000
    str     x11, [x10, #8]
    mov     x11, #8
    str     x11, [x10, #24]
    adrp    x24, .Lmain_map_copy
    add     x24, x24, :lo12:.Lmain_map_copy
    mov     x25, #0
.Lsave_main_map:
    ldr     x9, [x21, x25]
    str     x9, [x24, x25]
    add     x25, x25, #8
    cmp     x25, #120
    b.lo    .Lsave_main_map
    adrp    x22, .Ltest_boot_info
    add     x22, x22, :lo12:.Ltest_boot_info
    ldr     x9, =BOOT_INFO_MAGIC
    str     x9, [x22, #MAGIC_OFFSET]
    mov     w9, #BOOT_INFO_VERSION
    str     w9, [x22, #VERSION_OFFSET]
    mov     w9, #BOOT_INFO_SIZE
    str     w9, [x22, #SIZE_OFFSET]
    str     x21, [x22, #MEMORY_MAP_OFFSET]
    mov     x9, #120
    str     x9, [x22, #MEMORY_MAP_BYTES_OFFSET]
    mov     x9, #40
    str     x9, [x22, #DESCRIPTOR_BYTES_OFFSET]
    mov     w9, #1
    str     w9, [x22, #DESCRIPTOR_VERSION_OFFSET]
    adrp    x23, .Ltest_platform
    add     x23, x23, :lo12:.Ltest_platform
    ldr     x9, =K18_PLATFORM_MAGIC
    str     x9, [x23, #K18_PLATFORM_OUT_MAGIC]
    mov     w9, #K18_PLATFORM_ABI_VERSION
    str     w9, [x23, #K18_PLATFORM_OUT_VERSION]
    str     wzr, [x23, #K18_PLATFORM_OUT_STATUS]
    mov     w9, #1
    str     w9, [x23, #K18_PLATFORM_OUT_RESERVATIONS]
    ldr     x9, =0x41002000
    str     x9, [x23, #K18_PLATFORM_OUT_RESERVED_OFFSET]
    mov     x9, #0x2000
    str     x9, [x23, #K18_PLATFORM_OUT_RESERVED_OFFSET+8]
    ret

.Lrun_memory_init:
    mov     x0, x22
    mov     x1, x23
    adrp    x2, k18_memory_state
    add     x2, x2, :lo12:k18_memory_state
    b       k18_memory_init
.Lcount_fixture:
    ldr     w9, [x20, #K18_MEMORY_TEST_FIXTURES]
    add     w9, w9, #1
    str     w9, [x20, #K18_MEMORY_TEST_FIXTURES]
    ret

.Lfail_caller_state:
    mov     w9, #1
    b       .Lfailure
.Lfail_invalid_map:
    mov     w9, #2
    b       .Lfailure
.Lfail_invalid_stride:
    mov     w9, #3
    b       .Lfailure
.Lfail_invalid_bytes:
    mov     w9, #4
    b       .Lfailure
.Lfail_descriptor_capacity:
    mov     w9, #5
    b       .Lfailure
.Lfail_zero_pages:
    mov     w9, #6
    b       .Lfailure
.Lfail_shift_overflow:
    mov     w9, #7
    b       .Lfailure
.Lfail_end_overflow:
    mov     w9, #8
    b       .Lfailure
.Lfail_overlap:
    mov     w9, #9
    b       .Lfailure
.Lfail_retained:
    mov     w9, #10
    b       .Lfailure
.Lfail_page_zero:
    mov     w9, #11
    b       .Lfailure
.Lfail_extent_capacity:
    mov     w9, #12
    b       .Lfailure
.Lfail_initial_extents:
    mov     w9, #13
    b       .Lfailure
.Lfail_init:
    mov     w9, #14
    b       .Lfailure
.Lfail_alloc:
    mov     w9, #15
    b       .Lfailure
.Lfail_zero:
    mov     w9, #16
    b       .Lfailure
.Lfail_max_pa:
    mov     w9, #17
    b       .Lfailure
.Lfail_alloc2:
    mov     w9, #18
    b       .Lfailure
.Lfail_alloc3:
    mov     w9, #19
    b       .Lfailure
.Lfail_exhaustion:
    mov     w9, #20
.Lfailure:
    str     w9, [x20, #K18_MEMORY_TEST_FAILURE_STAGE]
    mov     w10, #2
    str     w10, [x20, #K18_MEMORY_TEST_STATUS]
    b       .Lpark

    .section .bss,"aw",%nobits
    .balign 16
.Lmemory_map:
    .zero 20520
    .balign 8
.Lmain_map_copy:
    .zero 120
    .balign 8
.Ltest_boot_info:
    .zero BOOT_INFO_SIZE
    .balign 16
.Ltest_platform:
    .zero K18_PLATFORM_OUT_BYTES
    .balign 16
    .global k18_memory_test_result
k18_memory_test_result:
    .zero K18_MEMORY_TEST_BYTES
    .balign 16
.Lcaller_state:
    .zero K18_MEMORY_STATE_BYTES
