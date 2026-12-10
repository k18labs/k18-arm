// SPDX-License-Identifier: Apache-2.0
// Bare-metal fault fixture. The HVC exists only in this test image.
#include "boot_abi.inc"
#include "phase2_mmu_abi.inc"
#include "smp_abi.inc"

    .section .text.boot,"ax"
    .global _start
_start:
    msr     DAIFSet, #15
    ldr     x9, =boot_stack_top
    mov     sp, x9
    ldr     x0, =boot_info
    bl      k18_install_boot_vectors
    ldr     x9, =k18_uart_authorized
    mov     w10, #1
    str     w10, [x9]

    // Identity RAM and the emulated UART, plus separate 4 KiB exception stack
    // aliases with empty neighbouring entries in each core's L3 table.
    ldr     x9, =table_root
    mov     x10, #0x405                  // AF | AttrIndx 1 | L1 device block.
    str     x10, [x9]
    ldr     x10, =0x40000701            // AF | ISH | L1 normal block.
    str     x10, [x9, #8]
    ldr     x10, =table_l2
    orr     x10, x10, #3
    str     x10, [x9, #(511*8)]
    .macro MAP_EXCEPTION_STACK table, stack, slot, present=1
    ldr     x9, =table_l2
    ldr     x10, =\table
    orr     x11, x10, #3
    str     x11, [x9, #((((K18_MMU_EXCEPTION_GUARD_VA >> 21) & 511)+\slot)*8)]
    .if \present
    ldr     x9, =\stack
    ldr     x11, =0x0060000000000703     // PXN | UXN | AF | ISH | page.
    orr     x9, x9, x11
    str     x9, [x10, #8]
    .endif
    .endm
    MAP_EXCEPTION_STACK table_cpu0, boot_exception_stack, 0
    MAP_EXCEPTION_STACK table_cpu1, worker_exception_stack, 1, (K18_FAULT_MODEL_CASE != 9)
    MAP_EXCEPTION_STACK table_cpu2, worker2_exception_stack, 2

    ldr     x9, =k18_smp_state
    ldr     x10, =K18_SMP_MAGIC
    stlr    x10, [x9]
    bl      enable_mmu
    .macro START_TEST_WORKER slot
    ldr     x0, =0xc4000003             // Test-only PSCI CPU_ON64 via HVC.
    mov     x1, #\slot
    ldr     x2, =worker_start
    mov     x3, #\slot                 // Independently assigned fixture slot.
    hvc     #0
    cbnz    x0, test_done
    .endm
    START_TEST_WORKER 1
#if K18_FAULT_MODEL_CASE == 8
    START_TEST_WORKER 2
#endif
    ldr     x9, =test_worker_entered
1:  ldar    w10, [x9]
    cbz     w10, 1b
#if K18_FAULT_MODEL_CASE == 8
    add     x9, x9, #4
1:  ldar    w10, [x9]
    cbz     w10, 1b
    // Both workers now have CPU-local bindings. Swap just their row affinities
    // and release the workers to exercise the corrupted table.
    ldr     x9, =(k18_smp_state + K18_SMP_CPUS_OFFSET + K18_SMP_CPU_BYTES)
    ldr     x10, [x9, #K18_SMP_CPU_MPIDR]
    ldr     x11, [x9, #(K18_SMP_CPU_BYTES + K18_SMP_CPU_MPIDR)]
    str     x11, [x9, #K18_SMP_CPU_MPIDR]
    str     x10, [x9, #(K18_SMP_CPU_BYTES + K18_SMP_CPU_MPIDR)]
    ldr     x9, =test_release_worker
    mov     w10, #1
    stlr    w10, [x9]
#endif
#if K18_FAULT_MODEL_CASE == 0 || K18_FAULT_MODEL_CASE == 5 || K18_FAULT_MODEL_CASE == 7 || K18_FAULT_MODEL_CASE == 9
    // Authenticated worker loss is published without requiring its stack.
    ldr     x9, =(k18_smp_state + K18_SMP_CPUS_OFFSET + K18_SMP_CPU_BYTES + K18_SMP_CPU_STATE)
1:  ldar    w10, [x9]
#if K18_FAULT_MODEL_CASE == 5 || K18_FAULT_MODEL_CASE == 7 || K18_FAULT_MODEL_CASE == 9
    cmp     w10, #K18_SMP_CPU_FAILED
#else
    cmp     w10, #K18_SMP_CPU_FAULTED
#endif
    b.ne    1b
    ldr     x11, [x9, #(K18_SMP_CPU_FAULT_RECORD - K18_SMP_CPU_STATE)]
#if K18_FAULT_MODEL_CASE == 5 || K18_FAULT_MODEL_CASE == 7 || K18_FAULT_MODEL_CASE == 9
    cbnz    x11, test_done
#else
    ldr     x12, =k18_fault_record + K18_SMP_FAULT_BYTES
    cmp     x11, x12
    b.ne    test_done
    ldar    x11, [x11]
    ldr     x12, =FAULT_RECORD_MAGIC
    cmp     x11, x12
    b.ne    test_done
#endif
    ldr     x9, =test_supervisor_observed
    str     w10, [x9]
#endif
#if K18_FAULT_MODEL_CASE <= 1
    ldr     x9, =test_release_worker
    mov     w10, #1
    stlr    w10, [x9]
    mov     x0, #0xb001
    mov     x1, #0xb002
    mov     x19, #0xb013
    mov     x20, #0xb014
    .global test_boot_fault
test_boot_fault:
    brk     #0x123
#endif
    .global test_done
test_done:
    wfe
    b       test_done

worker_start:
    msr     DAIFSet, #15
    mov     x28, x0                     // Fixture-owned slot from PSCI context.
    ldr     x9, =worker_stack
    add     x9, x9, x28, lsl #12
    mov     sp, x9
    mrs     x9, MPIDR_EL1
    ldr     x10, =K18_MPIDR_AFFINITY_MASK
    and     x9, x9, x10
    ldr     x10, =K18_SMP_BINDING_TAG
    orr     x9, x9, x10
    orr     x9, x9, x28, lsl #K18_SMP_BINDING_SLOT_SHIFT
    msr     TPIDR_EL1, x9
#if K18_FAULT_MODEL_CASE == 7
    ldr     x9, =k18_vectors
    msr     VBAR_EL1, x9
    isb
#else
    bl      enable_mmu
#endif
    ldr     x9, =test_worker_entered
    sub     x10, x28, #1
    add     x9, x9, x10, lsl #2
    mov     w10, #1
    stlr    w10, [x9]
#if K18_FAULT_MODEL_CASE == 1 || K18_FAULT_MODEL_CASE == 8
    ldr     x9, =test_release_worker
1:  ldar    w10, [x9]
    cbz     w10, 1b
#endif
    mov     x0, #0xc001
    mov     x1, #0xc002
    mov     x19, #0xc013
    mov     x20, #0xc014
    ldr     x9, =K18_MMU_EXCEPTION_GUARD_VA
    add     x9, x9, x28, lsl #K18_SMP_STACK_SLOT_SHIFT
    mov     x10, #0xc00a
    .global test_worker_fault
test_worker_fault:
#if K18_FAULT_MODEL_CASE == 7
    brk     #0x456                       // a secondary without local translation
#else
    mov     sp, x9
    .global test_worker_guard_load
test_worker_guard_load:
    ldr     x11, [sp]                    // Interrupted SP itself is unmapped.
#endif
1:  wfe
    b       1b

enable_mmu:
    ldr     x9, =k18_vectors
    msr     VBAR_EL1, x9
    ldr     x9, =table_root
    msr     TTBR0_EL1, x9
    mov     x9, #0xff                   // MAIR slot 0 Normal WBWA.
    msr     MAIR_EL1, x9
    // 39-bit VA, outer/inner WBWA, inner-shareable, TTBR1 walks disabled.
    ldr     x9, =0x00803519
    msr     TCR_EL1, x9
    dsb     sy
    isb
    mrs     x9, SCTLR_EL1
    orr     x9, x9, #1
    msr     SCTLR_EL1, x9
    isb
    ret

    .section .data,"aw"
    .balign 64
    .global k18_smp_state
k18_smp_state:
    .quad 0
    .word K18_SMP_VERSION, K18_SMP_STATUS_OK
#if K18_FAULT_MODEL_CASE == 4
    .word K18_SMP_MAX_CPUS + 1, 0
#else
    .word 3, 0
#endif
    .space K18_SMP_HEADER_BYTES - 24

    .macro CPU_ROW affinity, stack, alias, boot, state=K18_SMP_CPU_ONLINE
    .quad \affinity
    .word \state, 0
    .quad 0, 0, \stack, EXCEPTION_STACK_SIZE, 0, 0
    .quad \alias, \alias + EXCEPTION_STACK_SIZE
    .quad 0
    .word 0, \boot
    .space K18_SMP_CPU_BYTES - 96
    .endm
#if K18_FAULT_MODEL_CASE == 6
    CPU_ROW 1, boot_exception_stack, K18_MMU_EXCEPTION_GUARD_VA + 4096, K18_SMP_CPU_FLAG_BOOT, K18_SMP_CPU_PREPARED
#else
    CPU_ROW 0, boot_exception_stack, K18_MMU_EXCEPTION_GUARD_VA + 4096, K18_SMP_CPU_FLAG_BOOT, K18_SMP_CPU_PREPARED
#endif
#if K18_FAULT_MODEL_CASE == 2 || K18_FAULT_MODEL_CASE == 6
    CPU_ROW 0x100000001, worker_exception_stack, K18_MMU_EXCEPTION_GUARD_VA + (1 << 21) + 4096, 0
#elif K18_FAULT_MODEL_CASE == 5
    CPU_ROW 1, worker_exception_stack, K18_MMU_EXCEPTION_GUARD_VA + 4096, 0
#elif K18_FAULT_MODEL_CASE == 10
    CPU_ROW 1, worker_exception_stack, K18_MMU_EXCEPTION_GUARD_VA + (1 << 21) + 4096, 0, K18_SMP_CPU_PREPARED
#else
    CPU_ROW 1, worker_exception_stack, K18_MMU_EXCEPTION_GUARD_VA + (1 << 21) + 4096, 0
#endif
#if K18_FAULT_MODEL_CASE == 3
    CPU_ROW 1, 0, 0, 0, K18_SMP_CPU_OFFLINE
#elif K18_FAULT_MODEL_CASE == 8
    CPU_ROW 2, worker2_exception_stack, K18_MMU_EXCEPTION_GUARD_VA + (2 << 21) + 4096, 0
#else
    CPU_ROW 0x100000000, 0, 0, 0, K18_SMP_CPU_PREPARED
#endif
    .space (K18_SMP_MAX_CPUS - 3)*K18_SMP_CPU_BYTES

    .balign 8
boot_info:
    .space UART_BASE_OFFSET
    .quad QEMU_VIRT_UART_BASE
    .space EXCEPTION_STACK_BASE_OFFSET - (UART_BASE_OFFSET + 8)
    .quad boot_exception_stack

    .section .bss,"aw",%nobits
    .balign K18_SMP_FAULT_BYTES
    .global k18_fault_record
k18_fault_record:
    .zero K18_SMP_MAX_CPUS * K18_SMP_FAULT_BYTES
    .global k18_boot_info_ptr
k18_boot_info_ptr: .zero 8
    .global k18_uart_authorized
k18_uart_authorized: .zero 4
    .global test_worker_entered
test_worker_entered: .zero 8
    .global test_supervisor_observed
test_supervisor_observed: .zero 4
test_release_worker: .zero 4

    .balign 4096
table_root: .zero 4096
table_l2: .zero 4096
table_cpu0: .zero 4096
table_cpu1: .zero 4096
table_cpu2: .zero 4096
boot_stack: .zero 4096
    .global boot_stack_top
boot_stack_top:
worker_stack: .zero 4096
    .global worker_stack_top
worker_stack_top:
worker2_stack: .zero 4096
    .global boot_exception_stack
boot_exception_stack: .zero 4096
    .global worker_exception_stack
worker_exception_stack: .zero 4096
    .global worker2_exception_stack
worker2_exception_stack: .zero 4096
