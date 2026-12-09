// SPDX-License-Identifier: Apache-2.0
#include "boot_abi.inc"
#include "phase2_fdt_abi.inc"
#include "phase2_platform_abi.inc"
#include "phase2_memory_abi.inc"
#include "phase2_mmu_abi.inc"

#ifndef K18_MMU_TEST_CASE
#define K18_MMU_TEST_CASE 0
#endif
#if K18_MMU_TEST_CASE < 0 || K18_MMU_TEST_CASE > 7
#error "K18_MMU_TEST_CASE must be 0 (normal) or 1 through 7 (fault probe)"
#endif

.equ MMU_RUN_MAGIC,             0x0031554d4d38314b // "K18MMU1\0".
.equ MMU_RUN_BYTES,             320
.equ MMU_RUN_MAGIC_OFFSET,      0
.equ MMU_RUN_VERSION_OFFSET,    8
.equ MMU_RUN_STATUS_OFFSET,     12
.equ MMU_RUN_CASE_OFFSET,       16
.equ MMU_RUN_STAGE_OFFSET,      20
.equ MMU_RUN_ROOT_PA_OFFSET,    24
.equ MMU_RUN_TCR_OFFSET,        32
.equ MMU_RUN_MAIR_OFFSET,       40
.equ MMU_RUN_BOOT_INFO_OFFSET,  48
.equ MMU_RUN_MAP_ADDRESS_OFFSET,56
.equ MMU_RUN_MAP_BYTES_OFFSET, 64
.equ MMU_RUN_PLATFORM_OFFSET,   72
.equ MMU_RUN_MEMORY_OFFSET,     80
.equ MMU_RUN_UART_BASE_OFFSET,  88
.equ MMU_RUN_UART_BYTES_OFFSET, 96
.equ MMU_RUN_KERNEL_BASE_OFFSET,104
.equ MMU_RUN_KERNEL_BYTES_OFFSET,112
.equ MMU_RUN_STACK_BASE_OFFSET, 120
.equ MMU_RUN_STACK_BYTES_OFFSET,128
.equ MMU_RUN_EXCEPTION_BASE_OFFSET,136
.equ MMU_RUN_EXCEPTION_BYTES_OFFSET,144
.equ MMU_RUN_KERNEL_ALIAS_BASE_OFFSET,152
.equ MMU_RUN_KERNEL_ALIAS_TOP_OFFSET,160
.equ MMU_RUN_EXCEPTION_ALIAS_BASE_OFFSET,168
.equ MMU_RUN_EXCEPTION_ALIAS_TOP_OFFSET,176
.equ MMU_RUN_PA_BITS_OFFSET,    184
.equ MMU_RUN_PARANGE_OFFSET,    188
.equ MMU_RUN_TABLES_BASELINE_OFFSET,192
.equ MMU_RUN_LEAVES_BASELINE_OFFSET,196
.equ MMU_RUN_SCTLR_OFFSET,      200
.equ MMU_RUN_TTBR0_OFFSET,      208
.equ MMU_RUN_TCR_ACTIVE_OFFSET, 216
.equ MMU_RUN_MAIR_ACTIVE_OFFSET,224
.equ MMU_RUN_CURRENT_EL_OFFSET, 232
.equ MMU_RUN_SP_OFFSET,          240
.equ MMU_RUN_FAULT_RECORD_OFFSET,248
.equ MMU_RUN_EXPECTED_ELR_OFFSET,256
.equ MMU_RUN_EXPECTED_FAR_OFFSET,264
.equ MMU_RUN_DAIF_OFFSET,        272
.equ MMU_RUN_LIVE_STATUS_OFFSET, 280
.equ MMU_RUN_LIVE_FDT_OFFSET,   288
.equ MMU_RUN_LIVE_FDT_BYTES_OFFSET,296

#ifndef K18_MMU_EXPECT_LIVE_STATUS
#define K18_MMU_EXPECT_LIVE_STATUS 3
#endif
#if K18_MMU_EXPECT_LIVE_STATUS != 0 && K18_MMU_EXPECT_LIVE_STATUS != 3
#error "K18_MMU_EXPECT_LIVE_STATUS must be 0 (validated DTB) or 3 (FDT_MISSING)"
#endif

    .section .text.mmu_test_entry,"ax"
    .balign 4
    .global k18_mmu_test_entry
    .type k18_mmu_test_entry,%function
k18_mmu_test_entry:
    msr     DAIFSet, #15
    cbz     x0, .Ltest_early_halt
    tst     x0, #(BOOT_INFO_ALIGN-1)
    b.ne    .Ltest_early_halt
    mov     x19, x0
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    // Validate the actual firmware record before copying it to test storage.
    ldr     x9, [x19, #MAGIC_OFFSET]
    ldr     x10, =BOOT_INFO_MAGIC
    cmp     x9, x10
    b.ne    .Ltest_early_halt
    ldr     w9, [x19, #VERSION_OFFSET]
    cmp     w9, #BOOT_INFO_VERSION
    b.ne    .Ltest_early_halt
    ldr     w9, [x19, #SIZE_OFFSET]
    cmp     w9, #BOOT_INFO_SIZE
    b.ne    .Ltest_early_halt

    adrp    x20, k18_mmu_test_result
    add     x20, x20, :lo12:k18_mmu_test_result
    mov     x9, #(MMU_RUN_BYTES/16)
    mov     x10, x20
.Lclear_result:
    stp     xzr, xzr, [x10], #16
    subs    x9, x9, #1
    b.ne    .Lclear_result
    ldr     x9, =MMU_RUN_MAGIC
    str     x9, [x20, #MMU_RUN_MAGIC_OFFSET]
    mov     w9, #1
    str     w9, [x20, #MMU_RUN_VERSION_OFFSET]
    mov     w9, #K18_MMU_TEST_CASE
    str     w9, [x20, #MMU_RUN_CASE_OFFSET]

    adrp    x9, k18_boot_info_ptr
    add     x9, x9, :lo12:k18_boot_info_ptr
    str     x19, [x9]                     // Safe physical exception stack before alias setup.
    adrp    x9, k18_mmu_active
    add     x9, x9, :lo12:k18_mmu_active
    str     wzr, [x9]
    adrp    x9, k18_uart_authorized
    add     x9, x9, :lo12:k18_uart_authorized
    str     wzr, [x9]
    adrp    x9, k18_fault_record
    add     x9, x9, :lo12:k18_fault_record
    str     xzr, [x9, #FAULT_MAGIC_OFFSET]

    adrp    x9, k18_vectors
    add     x9, x9, :lo12:k18_vectors
    msr     VBAR_EL1, x9
    isb

    // Observe the selected live firmware profile before replacing the inputs
    // with the bounded synthetic fixture used by the MMU contract tests.
#if K18_MMU_EXPECT_LIVE_STATUS == 0
    ldr     x0, [x19, #FDT_OFFSET]
    ldr     x1, [x19, #FDT_BYTES_OFFSET]
    cbz     x0, .Ltest_fail_live
    cbz     x1, .Ltest_fail_live
    adrp    x2, k18_fdt_workspace
    add     x2, x2, :lo12:k18_fdt_workspace
    bl      k18_fdt_validate
    cbnz    x0, .Ltest_fail_live
    adrp    x0, k18_fdt_workspace
    add     x0, x0, :lo12:k18_fdt_workspace
#else
    mov     x0, #0
#endif
    mov     x1, x19
    adrp    x2, k18_platform_output
    add     x2, x2, :lo12:k18_platform_output
    bl      k18_platform_discover
    cmp     x0, #K18_MMU_EXPECT_LIVE_STATUS
    b.ne    .Ltest_fail_live
    str     w0, [x20, #MMU_RUN_LIVE_STATUS_OFFSET]
    ldr     x9, [x19, #FDT_OFFSET]
    ldr     x9, [x19, #FDT_BYTES_OFFSET]
#if K18_MMU_EXPECT_LIVE_STATUS == 0
    ldr     x10, [x19, #FDT_OFFSET]
    cbz     x10, .Ltest_fail_live
    cmp     x9, #40
    b.lo    .Ltest_fail_live
    cmp     x9, #262144
    b.hi    .Ltest_fail_live
    adds    x11, x10, x9
    b.cs    .Ltest_fail_live
#else
    cbnz    x9, .Ltest_fail_live
    ldr     x10, [x19, #FDT_OFFSET]
    cbnz    x10, .Ltest_fail_live
#endif
    str     x10, [x20, #MMU_RUN_LIVE_FDT_OFFSET]
    str     x9, [x20, #MMU_RUN_LIVE_FDT_BYTES_OFFSET]

    // The test guest substitutes only its map/FDT fixture. The original live
    // firmware handoff remains in the EFI QMP result and still must reject.
    adrp    x21, k18_mmu_test_boot_info
    add     x21, x21, :lo12:k18_mmu_test_boot_info
    mov     x22, #0
.Lcopy_boot_info:
    ldr     x9, [x19, x22]
    str     x9, [x21, x22]
    add     x22, x22, #8
    cmp     x22, #BOOT_INFO_SIZE
    b.lo    .Lcopy_boot_info
    adrp    x9, k18_boot_info_ptr
    add     x9, x9, :lo12:k18_boot_info_ptr
    str     x21, [x9]
    str     x21, [x20, #MMU_RUN_BOOT_INFO_OFFSET]
    adrp    x9, k18_mmu_test_map
    add     x9, x9, :lo12:k18_mmu_test_map
    str     x9, [x21, #MEMORY_MAP_OFFSET]
    mov     x10, #120
    str     x10, [x21, #MEMORY_MAP_BYTES_OFFSET]
    mov     x10, #40
    str     x10, [x21, #DESCRIPTOR_BYTES_OFFSET]
    mov     w10, #1
    str     w10, [x21, #DESCRIPTOR_VERSION_OFFSET]
    adrp    x9, k18_platform_fixture_table
    add     x9, x9, :lo12:k18_platform_fixture_table
    ldrsw   x10, [x9]
    add     x10, x9, x10
    ldr     w11, [x9, #4]
    str     x10, [x21, #FDT_OFFSET]
    str     x11, [x21, #FDT_BYTES_OFFSET]
    mov     w11, #(FDT_VALID|QEMU_VIRT_PL011)
    str     w11, [x21, #FLAGS_OFFSET]
    mov     w11, #PLATFORM_QEMU_VIRT
    str     w11, [x21, #PLATFORM_ID_OFFSET]
    mov     x11, #QEMU_VIRT_UART_BASE
    str     x11, [x21, #UART_BASE_OFFSET]

    ldr     x0, [x21, #FDT_OFFSET]
    ldr     x1, [x21, #FDT_BYTES_OFFSET]
    adrp    x2, k18_fdt_workspace
    add     x2, x2, :lo12:k18_fdt_workspace
    bl      k18_fdt_validate
    cbnz    x0, .Ltest_fail_fdt
    adrp    x0, k18_fdt_workspace
    add     x0, x0, :lo12:k18_fdt_workspace
    mov     x1, x21
    adrp    x2, k18_platform_output
    add     x2, x2, :lo12:k18_platform_output
    bl      k18_platform_discover
    cbnz    x0, .Ltest_fail_platform
    adrp    x9, k18_uart_authorized
    add     x9, x9, :lo12:k18_uart_authorized
    mov     w10, #1
    str     w10, [x9]
    mov     x0, x21
    adrp    x1, k18_platform_output
    add     x1, x1, :lo12:k18_platform_output
    adrp    x2, k18_memory_state
    add     x2, x2, :lo12:k18_memory_state
    bl      k18_memory_init
    cbnz    x0, .Ltest_fail_memory
    mov     x0, x21
    adrp    x1, k18_platform_output
    add     x1, x1, :lo12:k18_platform_output
    adrp    x2, k18_memory_state
    add     x2, x2, :lo12:k18_memory_state
    bl      k18_mmu_build
    cbnz    x0, .Ltest_fail_mmu
    mov     x0, x21
    adrp    x1, k18_mmu_output
    add     x1, x1, :lo12:k18_mmu_output
    adrp    x2, k18_memory_state
    add     x2, x2, :lo12:k18_memory_state
    bl      k18_mmu_map_stack_aliases
    cbnz    x0, .Ltest_fail_alias

    // Preserve immutable test facts in the Task6-only record before the
    // no-return tail transition. The Task5 output record is never extended.
    adrp    x9, k18_mmu_output
    add     x9, x9, :lo12:k18_mmu_output
    ldp     x10, x11, [x9, #K18_MMU_OUT_TTBR0]
    stp     x10, x11, [x20, #MMU_RUN_ROOT_PA_OFFSET]
    ldr     x10, [x9, #K18_MMU_OUT_MAIR]
    str     x10, [x20, #MMU_RUN_MAIR_OFFSET]
    adrp    x10, k18_platform_output
    add     x10, x10, :lo12:k18_platform_output
    str     x10, [x20, #MMU_RUN_PLATFORM_OFFSET]
    ldr     x11, [x10, #K18_PLATFORM_OUT_UART_BASE]
    str     x11, [x20, #MMU_RUN_UART_BASE_OFFSET]
    ldr     x11, [x10, #K18_PLATFORM_OUT_UART_BYTES]
    str     x11, [x20, #MMU_RUN_UART_BYTES_OFFSET]
    adrp    x10, k18_memory_state
    add     x10, x10, :lo12:k18_memory_state
    str     x10, [x20, #MMU_RUN_MEMORY_OFFSET]
    ldr     x10, [x21, #MEMORY_MAP_OFFSET]
    str     x10, [x20, #MMU_RUN_MAP_ADDRESS_OFFSET]
    ldr     x10, [x21, #MEMORY_MAP_BYTES_OFFSET]
    str     x10, [x20, #MMU_RUN_MAP_BYTES_OFFSET]
    ldp     x10, x11, [x21, #KERNEL_BASE_OFFSET]
    stp     x10, x11, [x20, #MMU_RUN_KERNEL_BASE_OFFSET]
    ldp     x10, x11, [x21, #KERNEL_STACK_BASE_OFFSET]
    stp     x10, x11, [x20, #MMU_RUN_STACK_BASE_OFFSET]
    ldr     x10, [x21, #EXCEPTION_STACK_BASE_OFFSET]
    str     x10, [x20, #MMU_RUN_EXCEPTION_BASE_OFFSET]
    mov     x11, #EXCEPTION_STACK_SIZE
    str     x11, [x20, #MMU_RUN_EXCEPTION_BYTES_OFFSET]
    adrp    x9, k18_mmu_kernel_stack_alias_base
    add     x9, x9, :lo12:k18_mmu_kernel_stack_alias_base
    ldp     x10, x11, [x9]
    stp     x10, x11, [x20, #MMU_RUN_KERNEL_ALIAS_BASE_OFFSET]
    adrp    x9, k18_mmu_exception_stack_alias_base
    add     x9, x9, :lo12:k18_mmu_exception_stack_alias_base
    ldp     x10, x11, [x9]
    stp     x10, x11, [x20, #MMU_RUN_EXCEPTION_ALIAS_BASE_OFFSET]
    ldr     w10, [x9, #0] // Alias base; use the Task5 output PA fields below.
    adrp    x9, k18_mmu_output
    add     x9, x9, :lo12:k18_mmu_output
    ldr     w10, [x9, #K18_MMU_OUT_PA_BITS]
    str     w10, [x20, #MMU_RUN_PA_BITS_OFFSET]
    ldr     w10, [x9, #K18_MMU_OUT_PARANGE]
    str     w10, [x20, #MMU_RUN_PARANGE_OFFSET]
    ldr     w10, [x9, #K18_MMU_OUT_TABLE_COUNT]
    str     w10, [x20, #MMU_RUN_TABLES_BASELINE_OFFSET]
    ldr     w10, [x9, #K18_MMU_OUT_MAPPING_COUNT]
    str     w10, [x20, #MMU_RUN_LEAVES_BASELINE_OFFSET]
    adrp    x9, k18_fault_record
    add     x9, x9, :lo12:k18_fault_record
    str     x9, [x20, #MMU_RUN_FAULT_RECORD_OFFSET]
    str     wzr, [x20, #MMU_RUN_STAGE_OFFSET]
    mov     w10, #1
    str     w10, [x20, #MMU_RUN_STATUS_OFFSET]
    adrp    x9, k18_mmu_output
    add     x9, x9, :lo12:k18_mmu_output
    ldr     x0, [x9, #K18_MMU_OUT_TTBR0]
    ldr     x1, [x9, #K18_MMU_OUT_TCR]
    ldr     x2, [x9, #K18_MMU_OUT_MAIR]
    adrp    x9, k18_mmu_kernel_stack_alias_top
    add     x9, x9, :lo12:k18_mmu_kernel_stack_alias_top
    ldr     x3, [x9]
    b       k18_mmu_enable

.Ltest_fail_fdt:
    mov     w9, #1
    b       .Ltest_fail
.Ltest_fail_platform:
    mov     w9, #2
    b       .Ltest_fail
.Ltest_fail_memory:
    mov     w9, #3
    b       .Ltest_fail
.Ltest_fail_mmu:
    mov     w9, #4
    b       .Ltest_fail
.Ltest_fail_alias:
    mov     w9, #5
    b       .Ltest_fail
.Ltest_fail_live:
    mov     w9, #6
.Ltest_fail:
    str     w9, [x20, #MMU_RUN_STAGE_OFFSET]
    mov     w10, #2
    str     w10, [x20, #MMU_RUN_STATUS_OFFSET]
    b       .Ltest_park
.Ltest_early_halt:
    msr     DAIFSet, #15
.Ltest_park:
    adrp    x29, k18_mmu_test_result
    add     x29, x29, :lo12:k18_mmu_test_result
    msr     DAIFSet, #15
.Ltest_wait:
    wfe
    b       .Ltest_wait

// This is the sole post-enable test continuation, reached from a direct
// branch after the transition installs the guarded kernel SP.
    .balign 4
    .global k18_mmu_test_after
    .type k18_mmu_test_after,%function
k18_mmu_test_after:
    adrp    x20, k18_mmu_test_result
    add     x20, x20, :lo12:k18_mmu_test_result
    mov     x29, x20                     // QMP discovers the stable record via X29.
    mrs     x9, SCTLR_EL1
    str     x9, [x20, #MMU_RUN_SCTLR_OFFSET]
    mrs     x9, TTBR0_EL1
    str     x9, [x20, #MMU_RUN_TTBR0_OFFSET]
    mrs     x9, TCR_EL1
    str     x9, [x20, #MMU_RUN_TCR_ACTIVE_OFFSET]
    mrs     x9, MAIR_EL1
    str     x9, [x20, #MMU_RUN_MAIR_ACTIVE_OFFSET]
    mrs     x9, CurrentEL
    str     x9, [x20, #MMU_RUN_CURRENT_EL_OFFSET]
    mov     x9, sp
    str     x9, [x20, #MMU_RUN_SP_OFFSET]
    mrs     x9, DAIF
    str     x9, [x20, #MMU_RUN_DAIF_OFFSET]
#if K18_MMU_TEST_CASE == 1
    adr     x9, k18_mmu_test_text_target
    str     x9, [x20, #MMU_RUN_EXPECTED_FAR_OFFSET]
    adr     x9, .Ltrigger_write_text
    str     x9, [x20, #MMU_RUN_EXPECTED_ELR_OFFSET]
#elif K18_MMU_TEST_CASE == 2
    adr     x9, k18_mmu_test_ro_target
    str     x9, [x20, #MMU_RUN_EXPECTED_FAR_OFFSET]
    adr     x9, .Ltrigger_write_rodata
    str     x9, [x20, #MMU_RUN_EXPECTED_ELR_OFFSET]
#elif K18_MMU_TEST_CASE == 3
    adr     x9, k18_mmu_test_nx_probe
    str     x9, [x20, #MMU_RUN_EXPECTED_FAR_OFFSET]
    // Instruction abort ELR identifies the attempted fetch, not the BLR.
    adr     x9, k18_mmu_test_nx_probe
    str     x9, [x20, #MMU_RUN_EXPECTED_ELR_OFFSET]
#elif K18_MMU_TEST_CASE >= 4 && K18_MMU_TEST_CASE <= 7
#if K18_MMU_TEST_CASE == 4
    ldr     x9, =K18_MMU_KERNEL_GUARD_VA
#elif K18_MMU_TEST_CASE == 5
    ldr     x9, =K18_MMU_KERNEL_GUARD_VA
    add     x9, x9, #K18_MMU_PAGE_BYTES
    add     x9, x9, #KERNEL_STACK_SIZE
#elif K18_MMU_TEST_CASE == 6
    ldr     x9, =K18_MMU_EXCEPTION_GUARD_VA
#else
    ldr     x9, =K18_MMU_EXCEPTION_GUARD_VA
    add     x9, x9, #K18_MMU_PAGE_BYTES
    add     x9, x9, #EXCEPTION_STACK_SIZE
#endif
    str     x9, [x20, #MMU_RUN_EXPECTED_FAR_OFFSET]
    adr     x9, .Lfault_guard_store
    str     x9, [x20, #MMU_RUN_EXPECTED_ELR_OFFSET]
#endif
    mrs     x9, CTR_EL0
    ubfx    x9, x9, #16, #4              // DminLine: log2(words per line).
    mov     x10, #4
    lsl     x10, x10, x9
    sub     x11, x10, #1
    bic     x12, x20, x11
    add     x13, x20, #MMU_RUN_BYTES
.Lclean_mmu_result:
    dc      cvac, x12
    add     x12, x12, x10
    cmp     x12, x13
    b.lo    .Lclean_mmu_result
    dsb     sy

#if K18_MMU_TEST_CASE == 0
    adr     x1, .Lcontinuation_marker
    mov     x2, #(.Lcontinuation_marker_end-.Lcontinuation_marker)
    bl      write_qemu_line
    cbnz    x0, .Ltest_park
    b       .Ltest_park
#elif K18_MMU_TEST_CASE == 1
    adr     x10, k18_mmu_test_text_target
    mov     x9, #0x55
.Ltrigger_write_text:
    str     x9, [x10]
    b       .Ltest_park
#elif K18_MMU_TEST_CASE == 2
    adr     x10, k18_mmu_test_ro_target
    mov     x9, #0x55
.Ltrigger_write_rodata:
    str     x9, [x10]
    b       .Ltest_park
#elif K18_MMU_TEST_CASE == 3
    adr     x10, k18_mmu_test_nx_probe
.Ltrigger_execute_data:
    blr     x10
    b       .Ltest_park
#elif K18_MMU_TEST_CASE == 4
    ldr     x10, =K18_MMU_KERNEL_GUARD_VA
    b       .Lprepare_guard_fault
#elif K18_MMU_TEST_CASE == 5
    ldr     x10, =K18_MMU_KERNEL_GUARD_VA
    add     x10, x10, #K18_MMU_PAGE_BYTES
    add     x10, x10, #KERNEL_STACK_SIZE
    b       .Lprepare_guard_fault
#elif K18_MMU_TEST_CASE == 6
    ldr     x10, =K18_MMU_EXCEPTION_GUARD_VA
    b       .Lprepare_guard_fault
#elif K18_MMU_TEST_CASE == 7
    ldr     x10, =K18_MMU_EXCEPTION_GUARD_VA
    add     x10, x10, #K18_MMU_PAGE_BYTES
    add     x10, x10, #EXCEPTION_STACK_SIZE
    b       .Lprepare_guard_fault
#endif

#if K18_MMU_TEST_CASE >= 4 && K18_MMU_TEST_CASE <= 7
    .balign 4
.Lprepare_guard_fault:
.Lfault_guard_store:
    str     xzr, [x10]
    b       .Ltest_park
#endif

    .section .rodata.mmu_test,"a"
.Lcontinuation_marker:
    .ascii "K18 ARM MMU continuation\r\n"
.Lcontinuation_marker_end:
    .global k18_mmu_test_ro_target
k18_mmu_test_ro_target:
    .ascii "read-only K18 test page"

    .section .text.mmu_test_target,"ax"
    .balign 4
    .global k18_mmu_test_text_target
k18_mmu_test_text_target:
    nop

    .section .data.mmu_test,"aw"
    .balign 4
    .global k18_mmu_test_nx_probe
k18_mmu_test_nx_probe:
    .word 0xd503201f

    .section .bss.mmu_test,"aw",%nobits
    .balign 4096
    .global k18_mmu_test_result
k18_mmu_test_result:
    .zero MMU_RUN_BYTES
    // Task 5 maps boot_info metadata read-only. Keep this fixture on its own
    // page so it cannot make the mutable result record page read-only.
    .balign 4096
    .global k18_mmu_test_boot_info
k18_mmu_test_boot_info:
    .zero BOOT_INFO_SIZE
    .section .data.mmu_test_map,"aw"
    // Likewise isolate the read-only EFI map fixture from mutable terminal
    // state such as k18_fault_record.
    .balign 4096
    .global k18_mmu_test_map
k18_mmu_test_map:
    // EFI descriptor v1: type, pad, physical start, virtual start, pages, attrs.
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
    .quad 0x0A000000
    .quad 0
    .quad 1
    .quad 0

    .include "platform_fixture.inc"
    .section .note.GNU-stack,"",%progbits
