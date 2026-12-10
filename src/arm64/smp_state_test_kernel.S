// SPDX-License-Identifier: Apache-2.0
#include "boot_abi.inc"
#include "phase2_platform_abi.inc"
#include "phase2_memory_abi.inc"
#include "smp_abi.inc"

.equ K18_SMP_TEST_MAGIC,        0x3152455338314b // K18SER1
.equ K18_SMP_TEST_RESULT_BYTES, 112

// Isolated test kernel: synthetic FDT-derived topology, real state initializer,
// and a test-only page allocator. It never starts or signals a secondary CPU.
    .section .text.entry,"ax"
    .balign 4
    .global kernel_entry
    .type kernel_entry,%function
kernel_entry:
    cbz     x0, .Lpark
    stp     x29, x30, [sp, #-48]!
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    adrp    x19, k18_smp_state_test_result
    add     x19, x19, :lo12:k18_smp_state_test_result
    ldr     x9, =K18_SMP_TEST_MAGIC
    str     x9, [x19]
    mov     w9, #1
    str     w9, [x19, #8]
    str     wzr, [x19, #12]

    adrp    x20, .Ltest_boot_info
    add     x20, x20, :lo12:.Ltest_boot_info
    adrp    x21, .Ltest_platform
    add     x21, x21, :lo12:.Ltest_platform
    adrp    x22, k18_memory_state
    add     x22, x22, :lo12:k18_memory_state
    ldr     x9, =K18_MEMORY_MAGIC
    str     x9, [x22, #K18_MEMORY_MAGIC_OFFSET]
    mov     w9, #K18_MEMORY_VERSION
    str     w9, [x22, #K18_MEMORY_VERSION_OFFSET]
    str     wzr, [x22, #K18_MEMORY_STATUS_OFFSET]
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    bl      k18_smp_state_init
    str     w0, [x19, #12]
    adrp    x9, k18_smp_state
    add     x9, x9, :lo12:k18_smp_state
    ldr     w10, [x9, #K18_SMP_CPU_COUNT_OFFSET]
    str     w10, [x19, #16]
    ldr     w10, [x9, #K18_SMP_BOOT_SLOT_OFFSET]
    str     w10, [x19, #20]
    add     x10, x9, #K18_SMP_CPUS_OFFSET
    ldr     x11, [x10, #K18_SMP_CPU_MPIDR]
    str     x11, [x19, #24]
    add     x13, x10, #K18_SMP_CPU_BYTES
    ldr     x12, [x13, #K18_SMP_CPU_MPIDR]
    str     x12, [x19, #32]
    ldp     x11, x12, [x10, #K18_SMP_CPU_KERNEL_PA]
    stp     x11, x12, [x19, #40]
    ldp     x11, x12, [x10, #K18_SMP_CPU_EXCEPTION_PA]
    stp     x11, x12, [x19, #56]
    add     x10, x10, #K18_SMP_CPU_BYTES
    ldp     x11, x12, [x10, #K18_SMP_CPU_KERNEL_PA]
    stp     x11, x12, [x19, #72]
    ldp     x11, x12, [x10, #K18_SMP_CPU_EXCEPTION_PA]
    stp     x11, x12, [x19, #88]
    adrp    x10, k18_smp_test_alloc_calls
    add     x10, x10, :lo12:k18_smp_test_alloc_calls
    ldr     w10, [x10]
    str     w10, [x19, #104]
    adrp    x10, k18_smp_test_alloc_bad
    add     x10, x10, :lo12:k18_smp_test_alloc_bad
    ldr     w10, [x10]
    str     w10, [x19, #108]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
.Lpark:
    adrp    x29, k18_smp_state_test_result
    add     x29, x29, :lo12:k18_smp_state_test_result
    msr     DAIFSet, #15
1:  wfe
    b       1b

    .balign 8
.Ltest_boot_info:
    .quad BOOT_INFO_MAGIC
    .word BOOT_INFO_VERSION
    .word BOOT_INFO_SIZE
    .zero 72
    .quad 0x43000000
    .quad KERNEL_STACK_SIZE
    .quad 0
    .word 0
    .word 0
    .quad 0x43010000

    .balign 8
.Ltest_platform:
    .quad K18_PLATFORM_MAGIC
    .word K18_PLATFORM_ABI_VERSION
    .word K18_PLATFORM_STATUS_OK
    .zero (K18_PLATFORM_OUT_SMP_OFFSET - 16)
    // PSCI + HVC + boot matched; rows deliberately place boot CPU last.
    .word 13
    .word 10
    .word 2
    .word 1
    .word 7
    .word 0
    .zero (K18_PLATFORM_SMP_HEADER_BYTES - 24)
    .quad 0x101
    .word 3
    .word 0
    .quad 0
    .word 5
    .word 0
    .zero (K18_PLATFORM_OUT_BYTES - K18_PLATFORM_SMP_CPUS_OFFSET - 32)

    .section .bss,"aw",%nobits
    .balign 64
    .global k18_memory_state
k18_memory_state:
    .zero K18_MEMORY_STATE_BYTES
    .balign 16
    .global k18_smp_state_test_result
k18_smp_state_test_result:
    .zero K18_SMP_TEST_RESULT_BYTES
