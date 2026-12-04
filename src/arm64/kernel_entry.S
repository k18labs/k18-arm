#include "boot_abi.inc"
#include "phase2_fdt_abi.inc"
#include "phase2_platform_abi.inc"
#include "phase2_memory_abi.inc"
#include "phase2_mmu_abi.inc"
#ifdef K18_CLOCK_TEST
#include "clock_test_abi.inc"
#endif

    .section .text.entry,"ax"
    .balign 4
    .global kernel_entry
    .type kernel_entry,%function
kernel_entry:
#ifdef K18_MMU_TEST
#ifdef K18_CLOCK_TEST
    // Test-only no-call snapshot before MMU setup. Preserve x0 and x30 for
    // k18_mmu_test_entry, and clear every scratch register touched here.
    adrp    x14, k18_clock_test_pre_record
    add     x14, x14, :lo12:k18_clock_test_pre_record
    str     x1, [x14, #CLOCK_PRE_CNTHCTL]
    str     x2, [x14, #CLOCK_PRE_HCR_EL2]
    mrs     x12, CNTFRQ_EL0
    str     x12, [x14, #CLOCK_PRE_FREQUENCY]
#ifndef K18_CLOCK_TEST_TRAP
    mrs     x12, CNTPCT_EL0
    str     x12, [x14, #CLOCK_PRE_COUNTER]
#endif
    mov     x1, xzr
    mov     x2, xzr
    mov     x12, xzr
    mov     x14, xzr
#endif
    b       k18_mmu_test_entry
#else
    // Check the loader's register contract before using any scratch register.
    cbnz    x1, .Lpark
    cbnz    x2, .Lpark
    cbnz    x3, .Lpark
    cbnz    x4, .Lpark
    cbnz    x5, .Lpark
    cbnz    x6, .Lpark
    cbnz    x7, .Lpark
    cbnz    x8, .Lpark
    cbnz    x9, .Lpark
    cbnz    x10, .Lpark
    cbnz    x11, .Lpark
    cbnz    x12, .Lpark
    cbnz    x13, .Lpark
    cbnz    x14, .Lpark
    cbnz    x15, .Lpark
    cbnz    x16, .Lpark
    cbnz    x17, .Lpark
    cbnz    x18, .Lpark
    cbnz    x19, .Lpark
    cbnz    x20, .Lpark
    cbnz    x21, .Lpark
    cbnz    x22, .Lpark
    cbnz    x23, .Lpark
    cbnz    x24, .Lpark
    cbnz    x25, .Lpark
    cbnz    x26, .Lpark
    cbnz    x27, .Lpark
    cbnz    x28, .Lpark
    cbnz    x29, .Lpark
    tst     x30, #3
    b.ne    .Lpark
    mov     x1, sp
    tst     x1, #15
    b.ne    .Lpark

    mrs     x1, CurrentEL
    cmp     x1, #4
    b.ne    .Lpark
    cbz     x0, .Lpark
    tst     x0, #(BOOT_INFO_ALIGN-1)
    b.ne    .Lpark
    ldr     x1, [x0, #MAGIC_OFFSET]
    ldr     x2, =BOOT_INFO_MAGIC
    cmp     x1, x2
    b.ne    .Lpark
    ldr     w1, [x0, #VERSION_OFFSET]
    cmp     w1, #BOOT_INFO_VERSION
    b.ne    .Lpark
    ldr     w1, [x0, #SIZE_OFFSET]
    cmp     w1, #BOOT_INFO_SIZE
    b.ne    .Lpark

    // Validate the retained map envelope before scanning it for x30's image.
    ldr     x3, [x0, #MEMORY_MAP_OFFSET]
    cbz     x3, .Lpark
    tst     x3, #7
    b.ne    .Lpark
    ldr     x4, [x0, #MEMORY_MAP_BYTES_OFFSET]
    cmp     x4, #40
    b.lo    .Lpark
    cmp     x4, #1048576
    b.hi    .Lpark
    adds    x5, x3, x4
    b.cs    .Lpark
    ldr     x6, [x0, #DESCRIPTOR_BYTES_OFFSET]
    cmp     x6, #40
    b.lo    .Lpark
    tst     x6, #7
    b.ne    .Lpark
    cmp     x6, x4
    b.hi    .Lpark
    udiv    x7, x4, x6
    msub    x8, x7, x6, x4
    cbnz    x8, .Lpark
    cbz     x7, .Lpark
    ldr     w8, [x0, #DESCRIPTOR_VERSION_OFFSET]
    cmp     w8, #1
    b.ne    .Lpark
    ldr     w8, [x0, #INITIAL_EL_OFFSET]
    cmp     w8, #1
    b.eq    .Lsource_el_ok
    cmp     w8, #2
    b.ne    .Lpark
.Lsource_el_ok:
    mov     x9, #0
    mov     x10, x3
    mov     x11, x7
.Lmap_scan:
    ldr     w12, [x10]
    cmp     w12, #1                 // EFI_LOADER_CODE
    b.ne    .Lmap_next
    ldr     x13, [x10, #8]
    ldr     x14, [x10, #24]
    cbz     x14, .Lmap_next
    lsr     x15, x14, #52           // Pages * 4096 must not wrap.
    cbnz    x15, .Lpark
    lsl     x14, x14, #12
    adds    x15, x13, x14
    b.cs    .Lpark
    cmp     x30, x13
    b.lo    .Lmap_next
    cmp     x30, x15
    b.hs    .Lmap_next
    add     x9, x9, #1
    mov     x21, x13
    mov     x22, x15
.Lmap_next:
    add     x10, x10, x6
    subs    x11, x11, #1
    b.ne    .Lmap_scan
    cmp     x9, #1                 // Reject missing or ambiguous EFI image ranges.
    b.ne    .Lpark
    adds    x23, x30, #12
    b.cs    .Lpark
    cmp     x23, x22               // The three-instruction trap must fit this code range.
    b.hi    .Lpark
    ldr     w1, [x30]
    movz    w2, #0x4fdf
    movk    w2, #0xd503, lsl #16   // msr DAIFSet, #15
    cmp     w1, w2
    b.ne    .Lpark
    ldr     w1, [x30, #4]
    movz    w2, #0x205f
    movk    w2, #0xd503, lsl #16   // wfe
    cmp     w1, w2
    b.ne    .Lpark
    ldr     w1, [x30, #8]
    movz    w2, #0xffff
    movk    w2, #0x17ff, lsl #16   // b .-4, the local WFE loop
    cmp     w1, w2
    b.ne    .Lpark

    // Check the image and both stacks before using them or installing vectors.
    ldr     x3, [x0, #KERNEL_BASE_OFFSET]
    cbz     x3, .Lpark
    tst     x3, #0xfff
    b.ne    .Lpark
    ldr     x4, [x0, #KERNEL_BYTES_OFFSET]
    cbz     x4, .Lpark
    mov     x1, #33554432
    cmp     x4, x1
    b.hi    .Lpark
    adds    x5, x3, x4
    b.cs    .Lpark
    ldr     x6, [x0, #KERNEL_ENTRY_OFFSET]
    cmp     x6, x3
    b.lo    .Lpark
    cmp     x6, x5
    b.hs    .Lpark
    tst     x6, #3
    b.ne    .Lpark
    ldr     x7, [x0, #KERNEL_STACK_BASE_OFFSET]
    cbz     x7, .Lpark
    tst     x7, #0xfff
    b.ne    .Lpark
    ldr     x8, [x0, #KERNEL_STACK_BYTES_OFFSET]
    cmp     x8, #KERNEL_STACK_SIZE
    b.ne    .Lpark
    adds    x9, x7, x8
    b.cs    .Lpark
    cmp     sp, x9
    b.ne    .Lpark
    ldr     x10, [x0, #EXCEPTION_STACK_BASE_OFFSET]
    cbz     x10, .Lpark
    tst     x10, #0xfff
    b.ne    .Lpark
    adds    x11, x10, #EXCEPTION_STACK_SIZE
    b.cs    .Lpark

    ldr     w12, [x0, #PLATFORM_ID_OFFSET]
    cmp     w12, #PLATFORM_QEMU_VIRT
    b.ne    .Lpark
    ldr     w12, [x0, #FLAGS_OFFSET]
    tst     w12, #~(FDT_VALID|QEMU_VIRT_PL011)
    b.ne    .Lpark
    tst     w12, #QEMU_VIRT_PL011
    b.eq    .Lpark
    ldr     x13, [x0, #UART_BASE_OFFSET]
    mov     x14, #QEMU_VIRT_UART_BASE
    cmp     x13, x14
    b.ne    .Lpark
    ldr     x13, [x0, #FDT_OFFSET]
    ldr     x14, [x0, #FDT_BYTES_OFFSET]
    tst     w12, #FDT_VALID
    b.ne    .Lfdt_present
    cbnz    x13, .Lpark
    cbnz    x14, .Lpark
    b       .Lfdt_ok
.Lfdt_present:
    cbz     x13, .Lpark
    cmp     x14, #40
    b.lo    .Lpark
    cmp     x14, #262144
    b.hi    .Lpark
.Lfdt_ok:
    mov     x19, x0
    adrp    x1, k18_boot_info_ptr
    add     x1, x1, :lo12:k18_boot_info_ptr
    str     x19, [x1]
    adrp    x1, k18_vectors
    add     x1, x1, :lo12:k18_vectors
    msr     VBAR_EL1, x1
    isb

#ifdef K18_PHASE2
    // Parse only the supplied bounded FDT, then require the final EFI map to
    // authorize the complete UART page before the first PL011 access.
    ldr     x0, [x19, #FDT_OFFSET]
    ldr     x1, [x19, #FDT_BYTES_OFFSET]
    cbz     x0, .Ldiscover_missing_fdt
    cbz     x1, .Ldiscover_missing_fdt
    adrp    x2, k18_fdt_workspace
    add     x2, x2, :lo12:k18_fdt_workspace
    bl      k18_fdt_validate
    cbnz    x0, .Lpark
    adrp    x0, k18_fdt_workspace
    add     x0, x0, :lo12:k18_fdt_workspace
    b       .Ldiscover_platform
.Ldiscover_missing_fdt:
    mov     x0, #0                     // Platform discovery reports FDT_MISSING.
.Ldiscover_platform:
    mov     x1, x19
    adrp    x2, k18_platform_output
    add     x2, x2, :lo12:k18_platform_output
    bl      k18_platform_discover
    cbnz    x0, .Lpark

    adrp    x9, k18_uart_authorized
    add     x9, x9, :lo12:k18_uart_authorized
    mov     w10, #1
    str     w10, [x9]
    mov     x0, x19
    adrp    x1, k18_platform_output
    add     x1, x1, :lo12:k18_platform_output
    adrp    x2, k18_memory_state
    add     x2, x2, :lo12:k18_memory_state
    bl      k18_memory_init
    cbnz    x0, .Lpark
    mov     x0, x19
    adrp    x1, k18_platform_output
    add     x1, x1, :lo12:k18_platform_output
    adrp    x2, k18_memory_state
    add     x2, x2, :lo12:k18_memory_state
    bl      k18_mmu_build
    cbnz    x0, .Lpark
    mov     x0, x19
    adrp    x1, k18_mmu_output
    add     x1, x1, :lo12:k18_mmu_output
    adrp    x2, k18_memory_state
    add     x2, x2, :lo12:k18_memory_state
    bl      k18_mmu_map_stack_aliases
    cbnz    x0, .Lpark
    adrp    x20, k18_mmu_output
    add     x20, x20, :lo12:k18_mmu_output
    ldr     x0, [x20, #K18_MMU_OUT_TTBR0]
    ldr     x1, [x20, #K18_MMU_OUT_TCR]
    ldr     x2, [x20, #K18_MMU_OUT_MAIR]
    adrp    x9, k18_mmu_kernel_stack_alias_top
    add     x9, x9, :lo12:k18_mmu_kernel_stack_alias_top
    ldr     x3, [x9]
    b       k18_mmu_enable
#else
    // Phase 1 keeps its original diagnostic contract until Task 8 integrates
    // the reviewed Phase 2 object set and enables K18_PHASE2 in product builds.
    adr     x1, .Lentry_marker
    mov     x2, #(.Lentry_end-.Lentry_marker)
    bl      write_qemu_line
    cbnz    x0, .Lpark
    adr     x1, .Lvectors_marker
    mov     x2, #(.Lvectors_end-.Lvectors_marker)
    bl      write_qemu_line
    cbnz    x0, .Lpark
#ifdef K18_FAULT_TEST
    bl      k18_test_fault
    b       .Lpark
#else
    adr     x1, .Lready_marker
    mov     x2, #(.Lready_end-.Lready_marker)
    bl      write_qemu_line
#endif
#endif
.Lpark:
    msr     DAIFSet, #15
.Lwait:
    wfe
    b       .Lwait
#endif

// Task 5 continuation symbol. Task 6's transition reaches this point only
// after switching SP to the active kernel-stack alias.
    .balign 4
    .global k18_kernel_after_mmu
    .type k18_kernel_after_mmu,%function
k18_kernel_after_mmu:
#if defined(K18_PHASE2) || defined(K18_CLOCK_TEST)
#ifdef K18_CLOCK_TEST
    b       k18_clock_test_after
#else
    bl      k18_clock_init
    cbnz    x0, .Lpark
#endif
#ifdef K18_MMU_TEST
    b       k18_mmu_test_after
#else
    adr     x1, .Lready_marker
    mov     x2, #(.Lready_end-.Lready_marker)
    bl      write_qemu_line
    msr     DAIFSet, #15
.Lclock_after_mmu_wait:
    wfe
    b       .Lclock_after_mmu_wait
#endif
#elif defined(K18_MMU_TEST)
    b       k18_mmu_test_after
#else
    adr     x1, .Lready_marker
    mov     x2, #(.Lready_end-.Lready_marker)
    bl      write_qemu_line
    msr     DAIFSet, #15
.Lafter_mmu_wait:
    wfe
    b       .Lafter_mmu_wait
#endif

// x1=bytes, x2=count; uses only the validated QEMU PL011 profile.
    .global write_qemu_line
    .type write_qemu_line,%function
write_qemu_line:
#if defined(K18_PHASE2) || defined(K18_MMU_TEST)
    adrp    x0, k18_platform_output
    add     x0, x0, :lo12:k18_platform_output
    ldr     x0, [x0, #K18_PLATFORM_OUT_UART_BASE]
#else
    ldr     x0, [x19, #UART_BASE_OFFSET]
#endif
    b       k18_pl011_write
    .ltorg

    .section .rodata,"a"
.Lentry_marker:
    .ascii "K18 ARM kernel entry v1\r\n"
.Lentry_end:
.Lvectors_marker:
    .ascii "K18 ARM vectors installed\r\n"
.Lvectors_end:
.Lready_marker:
    .ascii "K18 ARM diagnostic UART ready\r\n"
.Lready_end:

    .section .bss,"aw",%nobits
    .balign 8
    .global k18_boot_info_ptr
k18_boot_info_ptr:
    .zero 8

    .balign FAULT_RECORD_ALIGN
    .global k18_fault_record
    .global k18_fault_record_end
k18_fault_record:
    .zero FAULT_RECORD_SIZE
k18_fault_record_end:

    .balign 8
    .global k18_uart_authorized
k18_uart_authorized:
    .zero 4
    .balign 8
    .global k18_platform_output
k18_platform_output:
    .zero K18_PLATFORM_OUT_BYTES
    .balign 8
    .global k18_fdt_workspace
k18_fdt_workspace:
    .zero K18_FDT_WORKSPACE_BYTES

    .section .note.GNU-stack,"",%progbits
