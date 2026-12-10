// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
#include "boot_abi.inc"
#include "phase2_fdt_abi.inc"
#include "phase2_platform_abi.inc"

// QEMU-only contract test. All results are written to ordinary guest RAM and
// read by the host over QMP. This kernel never writes diagnostic UART MMIO.
    .section .text.entry,"ax"
    .balign 4
    .global kernel_entry
    .type kernel_entry,%function
kernel_entry:
    cbnz    x1, .Lpark
    cbnz    x2, .Lpark
    cbnz    x3, .Lpark
    cbz     x0, .Lpark
    mov     x19, x0
    adrp    x29, k18_platform_test_result
    add     x29, x29, :lo12:k18_platform_test_result
    ldr     x9, =K18_PLATFORM_TEST_MAGIC
    str     x9, [x29, #K18_PLATFORM_TEST_MAGIC_OFFSET]
    mov     w9, #K18_PLATFORM_TEST_VERSION
    str     w9, [x29, #K18_PLATFORM_TEST_VERSION_OFFSET]
    str     wzr, [x29, #K18_PLATFORM_TEST_STATUS_OFFSET]
    str     wzr, [x29, #K18_PLATFORM_TEST_FIXTURES]
    str     wzr, [x29, #K18_PLATFORM_TEST_FAILURE_STAGE]
    tst     x19, #(BOOT_INFO_ALIGN-1)
    b.ne    .Llive_bad_boot_info
    ldr     x9, =0x40000000
    cmp     x19, x9
    b.lo    .Llive_bad_boot_info
    adds    x10, x19, #BOOT_INFO_SIZE
    b.cs    .Llive_bad_boot_info
    ldr     x9, =0x50000000
    cmp     x10, x9
    b.hi    .Llive_bad_boot_info
    ldr     x9, [x19, #MAGIC_OFFSET]
    ldr     x10, =BOOT_INFO_MAGIC
    cmp     x9, x10
    b.ne    .Llive_bad_boot_info
    ldr     w9, [x19, #VERSION_OFFSET]
    cmp     w9, #BOOT_INFO_VERSION
    b.ne    .Llive_bad_boot_info
    ldr     w9, [x19, #SIZE_OFFSET]
    cmp     w9, #BOOT_INFO_SIZE
    b.ne    .Llive_bad_boot_info

    // Parse and dispatch the live handoff only when the pointer and size are
    // within Task 2's unchanged 256 KiB contract. Oversized/missing inputs are
    // passed to discovery so it records FDT_LIMIT/FDT_MISSING fail-closed.
    ldr     x20, [x19, #FDT_OFFSET]
    ldr     x21, [x19, #FDT_BYTES_OFFSET]
    cbz     x20, .Llive_dispatch
    cbz     x21, .Llive_dispatch
    cmp     x21, #K18_FDT_MAX_BYTES
    b.hi    .Llive_dispatch
    mov     x0, x20
    mov     x1, x21
    adrp    x2, .Lworkspace
    add     x2, x2, :lo12:.Lworkspace
    bl      k18_fdt_validate
    cbnz    w0, .Llive_parser_rejected
.Llive_dispatch:
    adrp    x0, .Lworkspace
    add     x0, x0, :lo12:.Lworkspace
    mov     x1, x19
    adrp    x2, .Llive_platform_out
    add     x2, x2, :lo12:.Llive_platform_out
    bl      k18_platform_discover
    str     w0, [x29, #K18_PLATFORM_TEST_LIVE_STATUS]
    cbnz    w0, .Llive_done
    adrp    x10, .Llive_platform_out
    add     x10, x10, :lo12:.Llive_platform_out
    ldr     x9, [x10, #K18_PLATFORM_OUT_UART_BASE]
    str     x9, [x29, #K18_PLATFORM_TEST_LIVE_UART_BASE]
    ldr     x9, [x10, #K18_PLATFORM_OUT_UART_BYTES]
    str     x9, [x29, #K18_PLATFORM_TEST_LIVE_UART_BYTES]
    ldr     w9, [x10, #K18_PLATFORM_OUT_VIRTIO_COUNT]
    str     w9, [x29, #K18_PLATFORM_TEST_LIVE_VIRTIO_COUNT]
    ldr     w9, [x10, #K18_PLATFORM_OUT_FLAGS]
    str     w9, [x29, #K18_PLATFORM_TEST_LIVE_FLAGS]
    ldr     w9, [x10, #K18_PLATFORM_OUT_RESERVATIONS]
    str     w9, [x29, #K18_PLATFORM_TEST_LIVE_RESERVATIONS]
    ldr     w9, [x10, #K18_PLATFORM_OUT_TIMER_NODE]
    str     w9, [x29, #K18_PLATFORM_TEST_LIVE_TIMER_NODE]
    str     x10, [x29, #K18_PLATFORM_TEST_LIVE_OUTPUT_PTR]
    ldr     x9, [x19, #FDT_OFFSET]
    str     x9, [x29, #K18_PLATFORM_TEST_LIVE_FDT_PTR]
    ldr     x9, [x19, #FDT_BYTES_OFFSET]
    str     x9, [x29, #K18_PLATFORM_TEST_LIVE_FDT_BYTES]
    ldr     x9, [x19, #MEMORY_MAP_OFFSET]
    str     x9, [x29, #K18_PLATFORM_TEST_LIVE_MAP_PTR]
    ldr     x9, [x19, #MEMORY_MAP_BYTES_OFFSET]
    str     x9, [x29, #K18_PLATFORM_TEST_LIVE_MAP_BYTES]
    ldr     x9, [x19, #DESCRIPTOR_BYTES_OFFSET]
    str     x9, [x29, #K18_PLATFORM_TEST_LIVE_DESC_BYTES]
    b       .Llive_done
.Llive_parser_rejected:
    mov     w9, #K18_PLATFORM_STATUS_FDT_INVALID
    str     w9, [x29, #K18_PLATFORM_TEST_LIVE_STATUS]
    b       .Llive_done
.Llive_bad_boot_info:
    mov     w9, #K18_PLATFORM_STATUS_BOOT_INFO
    str     w9, [x29, #K18_PLATFORM_TEST_LIVE_STATUS]
    mov     w9, #11
    str     w9, [x29, #K18_PLATFORM_TEST_STATUS_OFFSET]
    str     wzr, [x29, #K18_PLATFORM_TEST_FAILURE_STAGE]
    b       .Lpark
.Llive_done:
    b       .Lafter_setup_fixture_map

.Lsetup_fixture_map:
    adrp    x9, .Lsynthetic_map
    add     x9, x9, :lo12:.Lsynthetic_map
    str     x9, [x24, #MEMORY_MAP_OFFSET]
    mov     x10, #40
    str     x10, [x24, #DESCRIPTOR_BYTES_OFFSET]
    mov     w10, #1
    str     w10, [x24, #DESCRIPTOR_VERSION_OFFSET]
    cmp     w0, #1
    b.eq    .Lmap_adjacent
    cmp     w0, #2
    b.eq    .Lmap_conflict
    cmp     w0, #3
    b.eq    .Lmap_uart_overlap
    cmp     w0, #4
    b.eq    .Lmap_gic_timer
    cmp     w0, #5
    b.eq    .Lmap_gic_missing
    cmp     w0, #8
    b.hs    .Lmap_fdt_in_ram
    mov     x10, #80
    str     x10, [x24, #MEMORY_MAP_BYTES_OFFSET]
    mov     w10, #11
    str     w10, [x9]
    ldr     x10, =0x09000000
    str     x10, [x9, #8]
    mov     x10, #1
    str     x10, [x9, #24]
    add     x9, x9, #40
    mov     w10, #7
    str     w10, [x9]
    ldr     x10, =0x40000000
    str     x10, [x9, #8]
    mov     x10, #0x10000
    str     x10, [x9, #24]
    ret
.Lmap_adjacent:
    mov     x10, #120
    str     x10, [x24, #MEMORY_MAP_BYTES_OFFSET]
    mov     w10, #11
    str     w10, [x9]
    ldr     x10, =0x09000000
    str     x10, [x9, #8]
    mov     x10, #1
    str     x10, [x9, #24]
    add     x9, x9, #40
    mov     w10, #11
    str     w10, [x9]
    ldr     x10, =0x09001000
    str     x10, [x9, #8]
    mov     x10, #1
    str     x10, [x9, #24]
    add     x9, x9, #40
    b       .Lmap_ram_row
.Lmap_conflict:
    mov     x10, #160
    str     x10, [x24, #MEMORY_MAP_BYTES_OFFSET]
    mov     w10, #11
    str     w10, [x9]
    ldr     x10, =0x09000000
    str     x10, [x9, #8]
    mov     x10, #1
    str     x10, [x9, #24]
    add     x9, x9, #40
    mov     w10, #11
    str     w10, [x9]
    ldr     x10, =0x09001000
    str     x10, [x9, #8]
    mov     x10, #1
    str     x10, [x9, #24]
    add     x9, x9, #40
    mov     w10, #7
    str     w10, [x9]
    ldr     x10, =0x09001000
    str     x10, [x9, #8]
    mov     x10, #1
    str     x10, [x9, #24]
    add     x9, x9, #40
    b       .Lmap_ram_row
.Lmap_uart_overlap:
    mov     x10, #80
    str     x10, [x24, #MEMORY_MAP_BYTES_OFFSET]
    mov     w10, #11
    str     w10, [x9]
    ldr     x10, =0x09fff000
    str     x10, [x9, #8]
    mov     x10, #2
    str     x10, [x9, #24]
    add     x9, x9, #40
    b       .Lmap_ram_row
.Lmap_gic_timer:
    mov     x10, #160
    str     x10, [x24, #MEMORY_MAP_BYTES_OFFSET]
    mov     w10, #11
    str     w10, [x9]
    ldr     x10, =0x08000000
    str     x10, [x9, #8]
    mov     x10, #16
    str     x10, [x9, #24]
    add     x9, x9, #40
    mov     w10, #11
    str     w10, [x9]
    ldr     x10, =0x08010000
    str     x10, [x9, #8]
    mov     x10, #16
    str     x10, [x9, #24]
    add     x9, x9, #40
    mov     w10, #11
    str     w10, [x9]
    ldr     x10, =0x09000000
    str     x10, [x9, #8]
    mov     x10, #1
    str     x10, [x9, #24]
    add     x9, x9, #40
    b       .Lmap_ram_row
.Lmap_gic_missing:
    mov     x10, #80
    str     x10, [x24, #MEMORY_MAP_BYTES_OFFSET]
    mov     w10, #11
    str     w10, [x9]
    ldr     x10, =0x09000000
    str     x10, [x9, #8]
    mov     x10, #1
    str     x10, [x9, #24]
    add     x9, x9, #40
.Lmap_ram_row:
    mov     w10, #7
    str     w10, [x9]
    ldr     x10, =0x40000000
    str     x10, [x9, #8]
    mov     x10, #0x10000
    str     x10, [x9, #24]
    ret
.Lmap_fdt_in_ram:
    // The synthetic map describes the actual fixture FDT pages inside the
    // /memory tuple. Its map selector is the EFI type for those pages.
    mov     x10, #160
    str     x10, [x24, #MEMORY_MAP_BYTES_OFFSET]
    mov     w10, #11
    str     w10, [x9]
    ldr     x10, =0x09000000
    str     x10, [x9, #8]
    mov     x10, #1
    str     x10, [x9, #24]
    ldr     x10, [x24, #FDT_OFFSET]
    ldr     x11, [x24, #FDT_BYTES_OFFSET]
    add     x11, x10, x11
    add     x11, x11, #4095
    and     x11, x11, #0xfffffffffffff000
    and     x10, x10, #0xfffffffffffff000
    ldr     x12, =0x40000000
    ldr     x13, =0x50000000
    cmp     x10, x12
    b.ls    .Lunexpected
    cmp     x11, x13
    b.hs    .Lunexpected
    add     x9, x9, #40
    mov     w14, #7
    str     w14, [x9]
    str     x12, [x9, #8]
    sub     x15, x10, x12
    lsr     x15, x15, #12
    str     x15, [x9, #24]
    add     x9, x9, #40
    str     w0, [x9]
    str     x10, [x9, #8]
    sub     x15, x11, x10
    lsr     x15, x15, #12
    str     x15, [x9, #24]
    add     x9, x9, #40
    str     w14, [x9]
    str     x11, [x9, #8]
    sub     x15, x13, x11
    lsr     x15, x15, #12
    str     x15, [x9, #24]
    ret
.Lafter_setup_fixture_map:

    // Oversized input must reject before property parsing or device data.
    adrp    x21, .Lsynthetic_info
    add     x21, x21, :lo12:.Lsynthetic_info
    mov     x20, #0
.Lcopy_info:
    ldr     x9, [x19, x20]
    str     x9, [x21, x20]
    add     x20, x20, #8
    cmp     x20, #BOOT_INFO_SIZE
    b.lo    .Lcopy_info
    adrp    x9, .Lsynthetic_fdt
    add     x9, x9, :lo12:.Lsynthetic_fdt
    str     x9, [x21, #FDT_OFFSET]
    mov     x9, #K18_FDT_MAX_BYTES
    add     x9, x9, #1
    str     x9, [x21, #FDT_BYTES_OFFSET]
    mov     w23, #K18_PLATFORM_STATUS_FDT_LIMIT
    mov     w26, #0x100
    adrp    x0, .Lworkspace
    add     x0, x0, :lo12:.Lworkspace
    mov     x1, x21
    adrp    x2, .Lplatform_out
    add     x2, x2, :lo12:.Lplatform_out
    bl      k18_platform_discover
    cmp     x0, #K18_PLATFORM_STATUS_FDT_LIMIT
    b.ne    .Lunexpected

    // Missing map pointer rejects without using candidate data.
    mov     x9, #40
    str     x9, [x21, #FDT_BYTES_OFFSET]
    adrp    x9, .Lworkspace
    add     x9, x9, :lo12:.Lworkspace
    ldr     x10, =K18_FDT_MAGIC
    str     w10, [x9, #K18_FDT_WS_MAGIC]
    mov     w10, #K18_FDT_ABI_VERSION
    str     w10, [x9, #K18_FDT_WS_VERSION]
    str     xzr, [x21, #MEMORY_MAP_OFFSET]
    mov     w23, #K18_PLATFORM_STATUS_MAP_INVALID
    mov     w26, #0x101
    adrp    x0, .Lworkspace
    add     x0, x0, :lo12:.Lworkspace
    mov     x1, x21
    adrp    x2, .Lplatform_out
    add     x2, x2, :lo12:.Lplatform_out
    bl      k18_platform_discover
    cmp     x0, #K18_PLATFORM_STATUS_MAP_INVALID
    b.ne    .Lunexpected

    // Synthetic map: one full-page MMIO descriptor and one RAM extent.
    adrp    x24, .Lsynthetic_info
    add     x24, x24, :lo12:.Lsynthetic_info
    adrp    x9, .Lsynthetic_map
    add     x9, x9, :lo12:.Lsynthetic_map
    str     x9, [x24, #MEMORY_MAP_OFFSET]
    mov     x10, #80
    str     x10, [x24, #MEMORY_MAP_BYTES_OFFSET]
    mov     x10, #40
    str     x10, [x24, #DESCRIPTOR_BYTES_OFFSET]
    mov     w10, #1
    str     w10, [x24, #DESCRIPTOR_VERSION_OFFSET]
    mov     w10, #11
    str     w10, [x9]
    ldr     x10, =0x9000000
    str     x10, [x9, #8]
    mov     x10, #1
    str     x10, [x9, #24]
    add     x9, x9, #40
    mov     w10, #7
    str     w10, [x9]
    ldr     x10, =0x40000000
    str     x10, [x9, #8]
    mov     x10, #0x10000
    str     x10, [x9, #24]

.Lfixture_loop:
    adrp    x27, k18_platform_fixture_table
    add     x27, x27, :lo12:k18_platform_fixture_table
    mov     x20, x27
    mov     x26, #0
.Lfixture_next:
    ldr     w9, [x20]
    cbz     w9, .Lfixture_matrix_done
    add     x21, x27, x9
    ldr     w22, [x20, #4]
    ldr     w23, [x20, #8]
    ldr     w28, [x20, #12]
    ldr     w25, [x20, #16]
    ldr     w9, [x20, #20]
    str     w9, [x29, #K18_PLATFORM_TEST_TIMER_EXPECTED]
    ldr     w9, [x20, #24]
    str     w9, [x29, #K18_PLATFORM_TEST_MAP_CASE]
    ldr     w9, [x20, #28]
    str     w9, [x29, #K18_PLATFORM_TEST_EXPECTED]
    ldr     w9, [x20, #32]
    str     w9, [x29, #K18_PLATFORM_TEST_ACTUAL]
    ldr     w9, [x20, #36]
    str     w9, [x29, #K18_PLATFORM_TEST_SMP_EXPECTED]
    add     x20, x20, #40
    mov     x0, x21
    mov     x1, x22
    adrp    x2, .Lworkspace
    add     x2, x2, :lo12:.Lworkspace
    bl      k18_fdt_validate
    cbnz    w0, .Lfixture_fdt_rejected
    cmn     w28, #1
    b.eq    .Lfixture_fdt_failed
    str     x21, [x24, #FDT_OFFSET]
    str     x22, [x24, #FDT_BYTES_OFFSET]
    ldr     w0, [x29, #K18_PLATFORM_TEST_MAP_CASE]
    bl      .Lsetup_fixture_map
    // Corrupt only the parsed workspace parent field for adversarial cases;
    // the original fixture DTB remains read-only and parser-validated.
    ldr     w9, [x29, #K18_PLATFORM_TEST_ACTUAL]
    cbz     w9, .Lfixture_parent_ready
    adrp    x10, .Lworkspace
    add     x10, x10, :lo12:.Lworkspace
    add     x10, x10, #K18_FDT_WS_NODES_OFFSET_VALUE
    add     x10, x10, #96              // virtio-mmio node index 3
    cmp     w9, #1
    b.ne    .Lfixture_parent_cycle
    adrp    x13, .Lworkspace
    add     x13, x13, :lo12:.Lworkspace
    ldr     w12, [x13, #K18_FDT_WS_NODE_COUNT]
    str     w12, [x10, #K18_FDT_NODE_PARENT]
    b       .Lfixture_parent_ready
.Lfixture_parent_cycle:
    mov     w12, #3
    str     w12, [x10, #K18_FDT_NODE_PARENT]
.Lfixture_parent_ready:
    adrp    x0, .Lworkspace
    add     x0, x0, :lo12:.Lworkspace
    mov     x1, x24
    adrp    x2, .Lplatform_out
    add     x2, x2, :lo12:.Lplatform_out
    bl      k18_platform_discover
    cmp     w0, w23
    b.ne    .Lfixture_discovery_failed
    cmp     w23, #K18_PLATFORM_STATUS_OK
    b.ne    .Lfixture_rejected
    adrp    x9, .Lplatform_out
    add     x9, x9, :lo12:.Lplatform_out
    ldr     w10, [x29, #K18_PLATFORM_TEST_SMP_EXPECTED]
    cbz     w10, .Lsmp_fixture_checked
    add     x11, x9, #K18_PLATFORM_OUT_SMP_OFFSET
    cmp     w10, #2
    b.ne    .Lsmp_fixture_psci
    ldr     w12, [x11, #K18_PLATFORM_SMP_CPU_COUNT]
    cbz     w12, 1f
    mov     w0, w12
    mov     w23, #0
    b       .Lfixture_discovery_failed
1:
    ldr     w12, [x11, #K18_PLATFORM_SMP_FLAGS]
    cbz     w12, .Lsmp_fixture_checked
    mov     w0, w12
    mov     w23, #0
    b       .Lfixture_discovery_failed
.Lsmp_fixture_psci:
    mov     w13, #2
    mov     w14, #13
    cmp     w10, #6
    b.ne    7f
    mov     w13, #1
    mov     w14, #8               // CPU0 matched; disabled PSCI was ignored.
    b       2f
7:
    cmp     w10, #3
    b.ne    1f
    mov     w14, #11              // PSCI + SMC + boot CPU matched
    b       2f
1:
    cmp     w10, #4
    b.ne    2f
    mov     w13, #1
2:
    ldr     w12, [x11, #K18_PLATFORM_SMP_CPU_COUNT]
    cmp     w12, w13
    b.eq    3f
    mov     w0, w12
    mov     w23, w13
    b       .Lfixture_discovery_failed
3:
    ldr     w12, [x11, #K18_PLATFORM_SMP_FLAGS]
    and     w12, w12, #15
    cmp     w12, w14
    b.eq    4f
    mov     w0, w12
    mov     w23, w14
    b       .Lfixture_discovery_failed
4:
    ldr     w12, [x11, #K18_PLATFORM_SMP_PSCI_VERSION]
    cmp     w10, #6
    b.ne    8f
    cbz     w12, 5f
    mov     w0, w12
    mov     w23, wzr
    b       .Lfixture_discovery_failed
8:
    cmp     w12, #10
    b.eq    5f
    mov     w0, w12
    mov     w23, #10
    b       .Lfixture_discovery_failed
5:
    ldr     w12, [x11, #K18_PLATFORM_SMP_BOOT_INDEX]
    cmp     w10, #5
    b.ne    6f
    cmp     w12, #1
    b.ne    .Lsmp_fixture_failed_boot
    b       .Lsmp_fixture_check_rows
.Lsmp_fixture_failed_boot:
    mov     w0, w12
    mov     w23, #1
    b       .Lfixture_discovery_failed
6:
    cbz     w12, .Lsmp_fixture_check_rows
    mov     w0, w12
    mov     w23, #0
    b       .Lfixture_discovery_failed
.Lsmp_fixture_check_rows:
    // Verify row payloads and flags, not only the SMP header. This catches
    // accidental use of a full-record offset from the subrecord base.
    add     x15, x11, #K18_PLATFORM_SMP_HEADER_BYTES
    ldr     x16, [x15, #K18_PLATFORM_SMP_CPU_MPIDR]
    ldr     w17, [x15, #K18_PLATFORM_SMP_CPU_FLAGS]
    cmp     w10, #5
    b.eq    .Lsmp_fixture_boot_last_rows
    cmp     x16, #0
    b.ne    .Lsmp_fixture_rows_failed
    cmp     w17, #5
    b.ne    .Lsmp_fixture_rows_failed
    cmp     w10, #4
    b.eq    .Lsmp_fixture_checked
    cmp     w10, #6
    b.eq    .Lsmp_fixture_checked
    ldr     x16, [x15, #K18_PLATFORM_SMP_CPU_BYTES+K18_PLATFORM_SMP_CPU_MPIDR]
    ldr     w17, [x15, #K18_PLATFORM_SMP_CPU_BYTES+K18_PLATFORM_SMP_CPU_FLAGS]
    cmp     x16, #1
    b.ne    .Lsmp_fixture_rows_failed
    cmp     w17, #3
    b.ne    .Lsmp_fixture_rows_failed
    b       .Lsmp_fixture_checked
.Lsmp_fixture_boot_last_rows:
    cmp     x16, #1
    b.ne    .Lsmp_fixture_rows_failed
    cmp     w17, #3
    b.ne    .Lsmp_fixture_rows_failed
    ldr     x16, [x15, #K18_PLATFORM_SMP_CPU_BYTES+K18_PLATFORM_SMP_CPU_MPIDR]
    ldr     w17, [x15, #K18_PLATFORM_SMP_CPU_BYTES+K18_PLATFORM_SMP_CPU_FLAGS]
    cmp     x16, #0
    b.ne    .Lsmp_fixture_rows_failed
    cmp     w17, #5
    b.eq    .Lsmp_fixture_checked
.Lsmp_fixture_rows_failed:
    mov     w0, w17
    mov     w23, #0xfeed
    b       .Lfixture_discovery_failed
.Lsmp_fixture_checked:
    ldr     w10, [x9, #K18_PLATFORM_OUT_FLAGS]
    tst     w10, #K18_PLATFORM_FLAG_UART_AUTHORIZED
    b.eq    .Lauthorization_failed
    ldr     w10, [x9, #K18_PLATFORM_OUT_RAM_CHECKS]
    cmp     w10, #1
    b.ne    .Lunexpected
    ldr     w10, [x9, #K18_PLATFORM_OUT_VIRTIO_COUNT]
    cmp     w10, w28
    b.ne    .Lvirtio_count_failed
    ldr     x10, [x9, #K18_PLATFORM_OUT_VIRTIO_COHERENT_MASK]
    ldr     w11, [x29, #K18_PLATFORM_TEST_EXPECTED]
    cmp     x10, x11
    b.ne    .Lcoherency_failed
    ldr     w10, [x9, #K18_PLATFORM_OUT_RESERVATIONS]
    cmp     w10, w25
    b.ne    .Lreservation_count_failed
    ldr     w10, [x9, #K18_PLATFORM_OUT_TIMER_NODE]
    ldr     w11, [x29, #K18_PLATFORM_TEST_TIMER_EXPECTED]
    cmp     w10, w11
    b.ne    .Ltimer_node_failed
    ldr     x10, [x9, #K18_PLATFORM_OUT_UART_BASE]
    ldr     x11, =0x9000000
    cmp     x10, x11
    b.ne    .Lu_base_failed
    ldr     x10, [x9, #K18_PLATFORM_OUT_UART_BYTES]
    ldr     w11, [x29, #K18_PLATFORM_TEST_MAP_CASE]
    cmp     w11, #1
    b.eq    .Lcheck_two_page_uart
    mov     x11, #0x1000
    cmp     x10, x11
    b.ne    .Lu_size_failed
    b       .Lcheck_gic_record
.Lcheck_two_page_uart:
    mov     x11, #0x2000
    cmp     x10, x11
    b.ne    .Lu_size_failed
    b       .Lcheck_gic_record
.Lcheck_gic_record:
    ldr     w10, [x29, #K18_PLATFORM_TEST_TIMER_EXPECTED]
    cbz     w10, .Lfixture_advance
    add     x11, x9, #K18_PLATFORM_OUT_GIC_OFFSET
    ldr     w12, [x11, #K18_PLATFORM_GIC_VERSION]
    cmp     w12, #2
    b.ne    .Lauthorization_failed
    ldr     w12, [x11, #K18_PLATFORM_GIC_TIMER_INTID]
    cmp     w12, #30
    b.ne    .Lauthorization_failed
    ldr     w12, [x11, #K18_PLATFORM_GIC_TIMER_FLAGS]
    ldr     w13, [x9, #K18_PLATFORM_OUT_SMP_OFFSET + K18_PLATFORM_SMP_CPU_COUNT]
    cbz     w13, .Ltimer_flags_single_cpu
    cmp     w13, #K18_PLATFORM_SMP_MAX_CPUS
    b.hi    .Lauthorization_failed
    mov     w14, #1
    lsl     w14, w14, w13
    sub     w14, w14, #1
    b       .Ltimer_flags_cpu_mask_ready
.Ltimer_flags_single_cpu:
    mov     w14, #1
.Ltimer_flags_cpu_mask_ready:
    lsl     w14, w14, #8
    orr     w14, w14, #4
    cmp     w12, w14
    b.ne    .Lauthorization_failed
    ldp     x12, x13, [x11, #K18_PLATFORM_GICD_BASE]
    ldr     x14, =0x08000000
    cmp     x12, x14
    b.ne    .Lauthorization_failed
    mov     x14, #0x10000
    cmp     x13, x14
    b.ne    .Lauthorization_failed
    ldp     x12, x13, [x11, #K18_PLATFORM_GICC_BASE]
    ldr     x14, =0x08010000
    cmp     x12, x14
    b.ne    .Lauthorization_failed
    mov     x14, #0x10000
    cmp     x13, x14
    b.ne    .Lauthorization_failed
    ldr     w12, [x9, #K18_PLATFORM_OUT_FLAGS]
    tst     w12, #K18_PLATFORM_FLAG_GIC_AUTHORIZED
    b.eq    .Lauthorization_failed
    b       .Lfixture_advance
.Lfixture_fdt_rejected:
    cmn     w28, #1
    b.ne    .Lfixture_fdt_failed
    b       .Lfixture_advance
.Lfixture_rejected:
    adrp    x9, .Lplatform_out
    add     x9, x9, :lo12:.Lplatform_out
    ldr     w10, [x9, #K18_PLATFORM_OUT_FLAGS]
    cbnz    w10, .Lunexpected
    ldr     x10, [x9, #K18_PLATFORM_OUT_UART_BASE]
    cbnz    x10, .Lunexpected
    ldr     w10, [x9, #K18_PLATFORM_OUT_VIRTIO_COUNT]
    cbnz    w10, .Lunexpected
    ldr     w10, [x9, #K18_PLATFORM_OUT_RESERVATIONS]
    cbnz    w10, .Lunexpected
    ldr     w10, [x9, #K18_PLATFORM_OUT_TIMER_NODE]
    cbnz    w10, .Lunexpected
    b       .Lfixture_advance
.Lfixture_advance:
    add     x26, x26, #1
    str     w26, [x29, #K18_PLATFORM_TEST_FIXTURES]
    b       .Lfixture_next
.Lfixture_matrix_done:
    adrp    x9, k18_platform_fixture_count
    add     x9, x9, :lo12:k18_platform_fixture_count
    ldr     w9, [x9]
    cmp     w26, w9
    b.ne    .Lunexpected
    mov     w9, #1
    str     w9, [x29, #K18_PLATFORM_TEST_STATUS_OFFSET]
    b       .Lpark

.Lfixture_fdt_failed:
    mov     w9, #2
    b       .Lrecord_failure
.Lfixture_discovery_failed:
    mov     w9, #3
    b       .Lrecord_failure
.Lauthorization_failed:
    mov     w9, #4
    b       .Lrecord_failure
.Lvirtio_count_failed:
    mov     w9, #5
    b       .Lrecord_failure
.Lreservation_count_failed:
    mov     w9, #6
    b       .Lrecord_failure
.Ltimer_node_failed:
    mov     w9, #7
    b       .Lrecord_failure
.Lu_base_failed:
    mov     w9, #8
    b       .Lrecord_failure
.Lu_size_failed:
    mov     w9, #9
    b       .Lrecord_failure
.Lcoherency_failed:
    mov     w9, #10
    b       .Lrecord_failure
.Lunexpected:
    mov     w9, #10
.Lrecord_failure:
    str     w9, [x29, #K18_PLATFORM_TEST_STATUS_OFFSET]
    str     w26, [x29, #K18_PLATFORM_TEST_FAILURE_STAGE]
    str     w23, [x29, #K18_PLATFORM_TEST_EXPECTED]
    str     w0, [x29, #K18_PLATFORM_TEST_ACTUAL]
.Lpark:
    msr     DAIFSet, #15
1:  wfe
    b       1b

    .section .bss,"aw",%nobits
    .balign 16
.Lworkspace:
    .zero K18_FDT_WORKSPACE_BYTES
    .balign 8
.Lplatform_out:
    .zero K18_PLATFORM_OUT_BYTES
    .balign 8
.Llive_platform_out:
    .zero K18_PLATFORM_OUT_BYTES
    .balign 8
.Lsynthetic_info:
    .zero BOOT_INFO_SIZE
    .balign 8
.Lsynthetic_fdt:
    .zero 40
    .balign 8
.Lsynthetic_map:
    .zero 160
    .balign 16
    .global k18_platform_test_result
k18_platform_test_result:
    .zero K18_PLATFORM_TEST_RESULT_BYTES
