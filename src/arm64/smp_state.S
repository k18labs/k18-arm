// SPDX-License-Identifier: Apache-2.0
#include "boot_abi.inc"
#include "phase2_platform_abi.inc"
#include "phase2_memory_abi.inc"
#include "phase2_mmu_abi.inc"
#include "smp_abi.inc"

// Prepare bounded per-core records and private stacks. This routine does not
// start CPUs. x0=boot_info, x1=platform output, x2=memory state.
    .text
    .p2align 2
    .global k18_smp_state_init
    .type k18_smp_state_init,%function
k18_smp_state_init:
    cbz     x0, .Lsmp_state_argument
    cbz     x1, .Lsmp_state_argument
    cbz     x2, .Lsmp_state_argument
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    adrp    x22, k18_smp_state
    add     x22, x22, :lo12:k18_smp_state
    mov     x9, x22
    mov     x10, #(K18_SMP_STATE_BYTES/16)
.Lsmp_state_clear:
    stp     xzr, xzr, [x9], #16
    subs    x10, x10, #1
    b.ne    .Lsmp_state_clear

    // Validate immutable handoff and the current private runtime records.
    tst     x19, #(BOOT_INFO_ALIGN-1)
    b.ne    .Lsmp_state_boot_info
    ldr     x9, [x19, #MAGIC_OFFSET]
    ldr     x10, =BOOT_INFO_MAGIC
    cmp     x9, x10
    b.ne    .Lsmp_state_boot_info
    ldr     w9, [x19, #VERSION_OFFSET]
    cmp     w9, #BOOT_INFO_VERSION
    b.ne    .Lsmp_state_boot_info
    ldr     w9, [x19, #SIZE_OFFSET]
    cmp     w9, #BOOT_INFO_SIZE
    b.ne    .Lsmp_state_boot_info
    ldr     x9, [x20, #K18_PLATFORM_OUT_MAGIC]
    ldr     x10, =K18_PLATFORM_MAGIC
    cmp     x9, x10
    b.ne    .Lsmp_state_platform
    ldr     w9, [x20, #K18_PLATFORM_OUT_VERSION]
    cmp     w9, #K18_PLATFORM_ABI_VERSION
    b.ne    .Lsmp_state_platform
    ldr     w9, [x20, #K18_PLATFORM_OUT_STATUS]
    cbnz    w9, .Lsmp_state_platform
    ldr     x9, [x21, #K18_MEMORY_MAGIC_OFFSET]
    ldr     x10, =K18_MEMORY_MAGIC
    cmp     x9, x10
    b.ne    .Lsmp_state_memory
    ldr     w9, [x21, #K18_MEMORY_VERSION_OFFSET]
    cmp     w9, #K18_MEMORY_VERSION
    b.ne    .Lsmp_state_memory
    ldr     w9, [x21, #K18_MEMORY_STATUS_OFFSET]
    cbnz    w9, .Lsmp_state_memory
    adrp    x9, k18_memory_state
    add     x9, x9, :lo12:k18_memory_state
    cmp     x21, x9
    b.ne    .Lsmp_state_memory

    // The FDT topology is optional for the established single-core path.
    // When present, consume only the already validated ABI v3 CPU table.
    add     x23, x20, #K18_PLATFORM_OUT_SMP_OFFSET
    ldr     w24, [x23, #K18_PLATFORM_SMP_FLAGS]
    ldr     w25, [x23, #K18_PLATFORM_SMP_CPU_COUNT]
    cbz     w25, .Lsmp_state_legacy
    cmp     w25, #K18_SMP_MAX_CPUS
    b.hi    .Lsmp_state_topology
    tbz     w24, #3, .Lsmp_state_topology
    ldr     w26, [x23, #K18_PLATFORM_SMP_BOOT_INDEX]
    cmp     w26, w25
    b.hs    .Lsmp_state_topology
    // x23 is already the SMP subrecord base; this ABI field is an absolute
    // platform-record offset, so advance by the SMP header size here.
    add     x27, x23, #K18_PLATFORM_SMP_HEADER_BYTES
    // Validate all rows before allocating any stack pages.
    mov     w28, wzr
.Lsmp_state_validate_rows:
    cmp     w28, w25
    b.hs    .Lsmp_state_rows_valid
    add     x9, x27, x28, lsl #4
    ldr     x10, [x9, #K18_PLATFORM_SMP_CPU_MPIDR]
    ldr     w11, [x9, #K18_PLATFORM_SMP_CPU_FLAGS]
    tbz     w11, #0, .Lsmp_state_topology
    ldr     x12, =0x000000ff00ffffff
    bic     x13, x10, x12
    cbnz    x13, .Lsmp_state_topology
    cmp     w28, w26
    b.ne    .Lsmp_state_validate_secondary
    tbz     w11, #2, .Lsmp_state_topology
    b       .Lsmp_state_validate_next
.Lsmp_state_validate_secondary:
    tbz     w11, #1, .Lsmp_state_topology
.Lsmp_state_validate_next:
    add     w28, w28, #1
    b       .Lsmp_state_validate_rows
.Lsmp_state_rows_valid:
    mov     w28, #0
    str     w28, [x22, #K18_SMP_BOOT_SLOT_OFFSET]
    str     w25, [x22, #K18_SMP_CPU_COUNT_OFFSET]
    b       .Lsmp_state_copy_rows
.Lsmp_state_legacy:
    // No /cpus node: preserve CPU0-only boot and derive its affinity locally.
    mov     w25, #1
    str     w25, [x22, #K18_SMP_CPU_COUNT_OFFSET]
    str     wzr, [x22, #K18_SMP_BOOT_SLOT_OFFSET]
    mrs     x10, mpidr_el1
    ldr     x11, =0x000000ff00ffffff
    and     x10, x10, x11
    add     x9, x22, #K18_SMP_CPUS_OFFSET
    str     x10, [x9, #K18_SMP_CPU_MPIDR]
    mov     w10, #K18_SMP_CPU_PREPARED
    str     w10, [x9, #K18_SMP_CPU_STATE]
    mov     w10, #K18_SMP_CPU_FLAG_BOOT
    str     w10, [x9, #K18_SMP_CPU_FLAGS]
    b       .Lsmp_state_boot_stack
.Lsmp_state_copy_rows:
    // Logical slot zero is always the executing boot CPU, independent of FDT
    // row ordering. Remaining slots retain their FDT order.
    mov     w28, wzr
.Lsmp_state_copy_loop:
    cmp     w28, w25
    b.hs    .Lsmp_state_boot_stack
    cbz     w28, .Lsmp_state_copy_source_ready
    sub     w9, w28, #1
    cmp     w9, w26
    b.lo    .Lsmp_state_copy_source_ready
    add     w9, w9, #1
    b       .Lsmp_state_copy_source_ready
.Lsmp_state_copy_source_ready:
    cbnz    w28, .Lsmp_state_copy_row_ready
    mov     w9, w26
.Lsmp_state_copy_row_ready:
    add     x10, x27, x9, lsl #4
    add     x11, x22, #K18_SMP_CPUS_OFFSET
    add     x11, x11, x28, lsl #7
    ldr     x12, [x10, #K18_PLATFORM_SMP_CPU_MPIDR]
    str     x12, [x11, #K18_SMP_CPU_MPIDR]
    mov     w12, #K18_SMP_CPU_PREPARED
    str     w12, [x11, #K18_SMP_CPU_STATE]
    cmp     w28, #0
    b.ne    .Lsmp_state_copy_next
    mov     w12, #K18_SMP_CPU_FLAG_BOOT
    str     w12, [x11, #K18_SMP_CPU_FLAGS]
.Lsmp_state_copy_next:
    add     w28, w28, #1
    b       .Lsmp_state_copy_loop

.Lsmp_state_boot_stack:
    add     x9, x22, #K18_SMP_CPUS_OFFSET
    ldr     x10, [x19, #KERNEL_STACK_BASE_OFFSET]
    ldr     x11, [x19, #KERNEL_STACK_BYTES_OFFSET]
    ldr     x12, [x19, #EXCEPTION_STACK_BASE_OFFSET]
    cbz     x10, .Lsmp_state_boot_info
    cmp     x11, #KERNEL_STACK_SIZE
    b.ne    .Lsmp_state_boot_info
    cbz     x12, .Lsmp_state_boot_info
    orr     x13, x10, x12
    tst     x13, #(K18_MEMORY_PAGE_BYTES-1)
    b.ne    .Lsmp_state_boot_info
    adds    x13, x10, x11
    b.cs    .Lsmp_state_boot_info
    adds    x14, x12, #EXCEPTION_STACK_SIZE
    b.cs    .Lsmp_state_boot_info
    cmp     x10, x14
    b.hs    .Lsmp_state_store_boot_stack
    cmp     x12, x13
    b.lo    .Lsmp_state_boot_info
.Lsmp_state_store_boot_stack:
    str     x10, [x9, #K18_SMP_CPU_KERNEL_PA]
    str     x11, [x9, #K18_SMP_CPU_KERNEL_BYTES]
    str     x12, [x9, #K18_SMP_CPU_EXCEPTION_PA]
    mov     x15, #EXCEPTION_STACK_SIZE
    str     x15, [x9, #K18_SMP_CPU_EXCEPTION_BYTES]
    // Page allocation zeroes the selected physical pages before returning.
    // Cap it to both the CPU's implemented PA width and the 39-bit identity
    // arena before touching an EFI-map-derived extent.
    mrs     x9, ID_AA64MMFR0_EL1
    and     x9, x9, #15
    cmp     x9, #6
    b.hi    .Lsmp_state_memory
    adrp    x10, .Lsmp_state_parange_bits
    add     x10, x10, :lo12:.Lsmp_state_parange_bits
    ldr     w11, [x10, x9, lsl #2]
    mov     x24, #1
    lslv    x24, x24, x11
    mov     x10, #1
    lsl     x10, x10, #K18_MMU_VA_BITS
    cmp     x24, x10
    csel    x24, x24, x10, lo
    mov     w27, #1
.Lsmp_state_alloc_loop:
    cmp     w27, w25
    b.hs    .Lsmp_state_publish
    mov     x0, #(KERNEL_STACK_SIZE/K18_MEMORY_PAGE_BYTES)
    mov     x1, #1
    mov     x2, x24
    bl      k18_page_alloc
    cbz     x0, .Lsmp_state_memory
    add     x10, x22, #K18_SMP_CPUS_OFFSET
    add     x10, x10, x27, lsl #7
    str     x0, [x10, #K18_SMP_CPU_KERNEL_PA]
    mov     x11, #KERNEL_STACK_SIZE
    str     x11, [x10, #K18_SMP_CPU_KERNEL_BYTES]
    mov     x0, #(EXCEPTION_STACK_SIZE/K18_MEMORY_PAGE_BYTES)
    mov     x1, #1
    mov     x2, x24
    bl      k18_page_alloc
    cbz     x0, .Lsmp_state_memory
    ldr     x10, [x22, #K18_SMP_CPU_COUNT_OFFSET]
    add     x11, x22, #K18_SMP_CPUS_OFFSET
    add     x11, x11, x27, lsl #7
    str     x0, [x11, #K18_SMP_CPU_EXCEPTION_PA]
    mov     x12, #EXCEPTION_STACK_SIZE
    str     x12, [x11, #K18_SMP_CPU_EXCEPTION_BYTES]
    add     w27, w27, #1
    b       .Lsmp_state_alloc_loop
.Lsmp_state_publish:
    mov     w9, #K18_SMP_VERSION
    str     w9, [x22, #K18_SMP_VERSION_OFFSET]
    mov     w9, #K18_SMP_STATUS_OK
    str     w9, [x22, #K18_SMP_STATUS_OFFSET]
    str     wzr, [x22, #K18_SMP_FLAGS_OFFSET]
    ldr     x9, =K18_SMP_MAGIC
    stlr    x9, [x22]                    // Exception entry reads magic with LDAR.
    mov     x0, #K18_SMP_STATUS_OK
    b       .Lsmp_state_return
.Lsmp_state_argument:
    mov     x0, #K18_SMP_STATUS_ARGUMENT
    ret
.Lsmp_state_boot_info:
    mov     x0, #K18_SMP_STATUS_BOOT_INFO
    b       .Lsmp_state_fail
.Lsmp_state_platform:
    mov     x0, #K18_SMP_STATUS_PLATFORM
    b       .Lsmp_state_fail
.Lsmp_state_topology:
    mov     x0, #K18_SMP_STATUS_TOPOLOGY
    b       .Lsmp_state_fail
.Lsmp_state_memory:
    mov     x0, #K18_SMP_STATUS_MEMORY
.Lsmp_state_fail:
    str     w0, [x22, #K18_SMP_STATUS_OFFSET]
.Lsmp_state_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret

    .section .bss,"aw",%nobits
    .balign 64
    .global k18_smp_state
k18_smp_state:
    .zero K18_SMP_STATE_BYTES

    .section .rodata,"a"
    .balign 4
.Lsmp_state_parange_bits:
    .word 32, 36, 40, 42, 44, 48, 48
