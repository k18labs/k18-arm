// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
#include "boot_abi.inc"
#include "phase2_mmu_abi.inc"
#include "smp_abi.inc"

    .section .text.vectors,"ax"
    .balign 2048
    .global k18_vectors
    .type k18_vectors,%function
k18_vectors:
    .macro VECTOR_SLOT number
    .balign 128
    .global k18_vector_\number
k18_vector_\number:
    mov     x15, sp
    mov     x16, #\number
    b       k18_vector_terminal
    .endm
    VECTOR_SLOT 0
    VECTOR_SLOT 1
    VECTOR_SLOT 2
    VECTOR_SLOT 3
    VECTOR_SLOT 4
    VECTOR_SLOT 5
    VECTOR_SLOT 6
    VECTOR_SLOT 7
    VECTOR_SLOT 8
    VECTOR_SLOT 9
    VECTOR_SLOT 10
    VECTOR_SLOT 11
    VECTOR_SLOT 12
    VECTOR_SLOT 13
    VECTOR_SLOT 14
    VECTOR_SLOT 15
    .space 128 - (. - k18_vector_15)
    .global k18_vectors_end
k18_vectors_end:

// Tag the boot CPU's local affinity before installing VBAR. A zero tag means
// no CPU can use the boot stack or record before this handoff.
    .global k18_install_boot_vectors
    .type k18_install_boot_vectors,%function
k18_install_boot_vectors:
    adrp    x9, k18_boot_info_ptr
    add     x9, x9, :lo12:k18_boot_info_ptr
    str     x0, [x9]
    mrs     x10, MPIDR_EL1
    ldr     x11, =K18_MPIDR_AFFINITY_MASK
    and     x10, x10, x11
    ldr     x11, =K18_SMP_BINDING_TAG
    orr     x11, x11, x10               // Boot owns logical slot zero.
    msr     TPIDR_EL1, x11
    orr     x10, x10, #(1 << 63)
    adrp    x9, k18_fault_boot_affinity
    add     x9, x9, :lo12:k18_fault_boot_affinity
    stlr    x10, [x9]
    adrp    x9, k18_vectors
    add     x9, x9, :lo12:k18_vectors
    msr     VBAR_EL1, x9
    isb
    ret

// An in-progress record prevents a nested fault from replacing the snapshot.
    .equ FAULT_BUSY, 0x595355424b31384b // K18BUSY

    .if K18_SMP_FAULT_AFFINITY != FAULT_RECORD_SIZE
    .error "per-core fault record changed the public prefix"
    .endif

    .macro PUBLISH_FAULT state, record
    str     \record, [x7, #K18_SMP_CPU_FAULT_RECORD]
    add     x11, x7, #K18_SMP_CPU_STATE
    mov     w12, #\state
    stlr    w12, [x11]
    sev
    .endm

    .balign 4
    .global k18_vector_terminal
    .type k18_vector_terminal,%function
k18_vector_terminal:
    msr     DAIFSet, #15
    mrs     x2, MPIDR_EL1
    ldr     x3, =K18_MPIDR_AFFINITY_MASK
    and     x2, x2, x3
    adrp    x3, k18_fault_boot_affinity
    add     x3, x3, :lo12:k18_fault_boot_affinity
    ldar    x3, [x3]
    orr     x11, x2, #(1 << 63)
    cmp     x11, x3
    cset    w3, eq                       // Trusted boot CPU identity.
    mrs     x8, SCTLR_EL1               // Translation state is local to this CPU.
    mov     x6, xzr                      // Selected slot and validated row pointer.
    mov     x7, xzr
#ifdef K18_PHASE2
    adrp    x4, k18_smp_state
    add     x4, x4, :lo12:k18_smp_state
    ldar    x5, [x4]
    cbnz    x5, .Lvalidate_smp_header
    // Early boot can report from the firmware stack before rows are ready.
    // An enabled MMU with an absent table indicates corrupt runtime state.
    tbnz    x8, #0, .Lfatal_halt
    b       .Lphysical_exception_stack
.Lvalidate_smp_header:
    ldr     x11, =K18_SMP_MAGIC
    cmp     x5, x11
    b.ne    .Lfatal_halt
    ldr     w11, [x4, #K18_SMP_VERSION_OFFSET]
    cmp     w11, #K18_SMP_VERSION
    b.ne    .Lfatal_halt
    ldr     w11, [x4, #K18_SMP_STATUS_OFFSET]
    cbnz    w11, .Lfatal_halt
    ldr     w11, [x4, #K18_SMP_BOOT_SLOT_OFFSET]
    cbnz    w11, .Lfatal_halt
    ldr     w5, [x4, #K18_SMP_CPU_COUNT_OFFSET]
    cbz     w5, .Lfatal_halt
    cmp     w5, #K18_SMP_MAX_CPUS
    b.hi    .Lfatal_halt

    // Scan every bounded MPIDR, including non-runnable rows. A duplicate
    // cannot supply a stack even if only one matching row is prepared.
    add     x4, x4, #K18_SMP_CPUS_OFFSET
    mov     w11, wzr
.Lscan_affinity:
    ldr     x12, [x4, #K18_SMP_CPU_MPIDR]
    cmp     x12, x2
    b.ne    .Lscan_next
    cbnz    x7, .Lfatal_halt
    mov     x7, x4
    mov     w6, w11
.Lscan_next:
    add     x4, x4, #K18_SMP_CPU_BYTES
    add     w11, w11, #1
    cmp     w11, w5
    b.lo    .Lscan_affinity
    cbz     x7, .Lfatal_halt

    cmp     w6, #0
    cset    w12, eq
    cmp     w12, w3                      // Only the real boot CPU owns slot 0.
    b.ne    .Lfatal_halt
    // Require agreement with the CPU-local binding established at entry.
    // Correctly formed but swapped rows cannot transfer ownership.
    ldr     x11, =K18_SMP_BINDING_TAG
    orr     x11, x11, x2
    orr     x11, x11, x6, lsl #K18_SMP_BINDING_SLOT_SHIFT
    mrs     x12, TPIDR_EL1
    cmp     x11, x12
    b.ne    .Lfatal_halt
    ldr     w11, [x7, #K18_SMP_CPU_FLAGS]
    and     w11, w11, #K18_SMP_CPU_FLAG_BOOT
    cmp     w11, w3
    b.ne    .Lfatal_halt
    add     x11, x7, #K18_SMP_CPU_STATE
    ldar    w12, [x11]
    mov     w11, #K18_SMP_CPU_STARTING
    sub     w11, w11, w3                 // Boot is runnable while PREPARED.
    cmp     w12, w11
    b.lo    .Lfatal_halt
    cmp     w12, #K18_SMP_CPU_ONLINE
    b.hi    .Lfatal_halt
    tbz     x8, #0, .Lmmu_inactive

    // Confirm the row's published alias belongs to this slot. In particular,
    // a corrupted row can't direct its frame writes into another CPU's stack.
    ldr     x14, =(K18_MMU_EXCEPTION_GUARD_VA + K18_MMU_PAGE_BYTES)
    add     x14, x14, x6, lsl #K18_SMP_STACK_SLOT_SHIFT
    ldr     x12, [x7, #K18_SMP_CPU_EXCEPTION_ALIAS]
    cmp     x12, x14
    b.ne    .Lauthenticated_worker_failed
    add     x14, x14, #EXCEPTION_STACK_SIZE
    ldr     x12, [x7, #K18_SMP_CPU_EXCEPTION_TOP]
    cmp     x12, x14
    b.ne    .Lauthenticated_worker_failed
    b       .Lexception_stack_ready
.Lmmu_inactive:
    cbnz    w3, .Lphysical_exception_stack
    b       .Lauthenticated_worker_failed
.Lauthenticated_worker_failed:
    // Identity and an active worker slot were already authenticated, but its
    // private exception stack cannot safely be used. Notify the supervisor
    // without touching that stack or claiming a readable fault record.
    PUBLISH_FAULT K18_SMP_CPU_FAILED, xzr
    b       .Lfatal_halt
#elif defined(K18_MMU_TEST)
    cbz     w3, .Lfatal_halt
    tbz     x8, #0, .Lphysical_exception_stack
    adrp    x11, k18_mmu_exception_stack_alias_top
    add     x11, x11, :lo12:k18_mmu_exception_stack_alias_top
    ldr     x12, [x11]
    ldr     x14, =(K18_MMU_EXCEPTION_GUARD_VA + K18_MMU_PAGE_BYTES + EXCEPTION_STACK_SIZE)
    cmp     x12, x14
    b.ne    .Lfatal_halt
    b       .Lexception_stack_ready
#endif
.Lphysical_exception_stack:
    // No stack access at all for an unrecognized CPU or a secondary that
    // has yet to activate its guarded alias.
    cbz     w3, .Lfatal_halt
    adrp    x17, k18_boot_info_ptr
    add     x17, x17, :lo12:k18_boot_info_ptr
    ldr     x17, [x17]
    cbz     x17, .Lfatal_halt
    ldr     x14, [x17, #EXCEPTION_STACK_BASE_OFFSET]
    cbz     x14, .Lfatal_halt
    tst     x14, #(EXCEPTION_STACK_SIZE - 1)
    b.ne    .Lfatal_halt
    adds    x14, x14, #EXCEPTION_STACK_SIZE
    b.cs    .Lfatal_halt
.Lexception_stack_ready:
    adrp    x17, k18_fault_record
    add     x17, x17, :lo12:k18_fault_record
    add     x17, x17, x6, lsl #K18_SMP_FAULT_SHIFT
    ldar    x13, [x17]
    cbz     x13, .Lcapture_fault
#ifdef K18_PHASE2
    // A recursive fault can occur on the first write to the exception stack.
    // The row and its owner are already validated. Publish worker loss from
    // here without touching the stack or exposing an unfinished snapshot.
    cbz     x7, .Lfatal_halt
    cbnz    w3, .Lfatal_halt
    PUBLISH_FAULT K18_SMP_CPU_FAILED, xzr
#endif
    b       .Lfatal_halt
.Lcapture_fault:
    ldr     x13, =FAULT_BUSY
    str     x13, [x17, #FAULT_MAGIC_OFFSET]
    mov     sp, x14
    stp     x0, x1, [sp, #-16]!
    mov     x14, sp
    str     x14, [x17, #K18_SMP_FAULT_HANDLER_SP]
    str     x2, [x17, #K18_SMP_FAULT_AFFINITY]
    str     x0, [x17, #FAULT_X0_OFFSET]
    str     x1, [x17, #FAULT_X1_OFFSET]
    str     x9, [x17, #FAULT_X9_OFFSET]
    str     x10, [x17, #FAULT_X10_OFFSET]
    str     x19, [x17, #FAULT_X19_OFFSET]
    str     x20, [x17, #FAULT_X20_OFFSET]
    str     x15, [x17, #FAULT_SP_OFFSET]

    mrs     x9, ESR_EL1
    mrs     x10, ELR_EL1
    mrs     x11, FAR_EL1
    mrs     x12, SPSR_EL1
    str     x16, [x17, #FAULT_VECTOR_OFFSET]
    str     x9, [x17, #FAULT_ESR_OFFSET]
    str     x10, [x17, #FAULT_ELR_OFFSET]
    str     x11, [x17, #FAULT_FAR_OFFSET]
    str     x12, [x17, #FAULT_SPSR_OFFSET]
    ldr     x14, =FAULT_RECORD_MAGIC
    stlr    x14, [x17]
    mrs     x9, CTR_EL0
    ubfx    x9, x9, #16, #4              // DminLine: log2(words per line).
    mov     x10, #4
    lsl     x10, x10, x9
    sub     x11, x10, #1
    bic     x12, x17, x11
    add     x13, x17, #K18_SMP_FAULT_BYTES
.Lclean_fault_record:
    dc      cvac, x12
    add     x12, x12, x10
    cmp     x12, x13
    b.lo    .Lclean_fault_record
    dsb     sy

    // CPU0's supervisor may acquire the terminal state and then read the
    // fault snapshot. It never needs to borrow the worker's stack.
    cbz     x7, .Lreport_fault
    PUBLISH_FAULT K18_SMP_CPU_FAULTED, x17

.Lreport_fault:
    // Platform discovery authorizes UART only after finding its FDT identity
    // and full page-rounded EFI type-11 coverage.
    adrp    x9, k18_uart_authorized
    add     x9, x9, :lo12:k18_uart_authorized
    ldr     w14, [x9]
    cbz     w14, .Lfatal_halt

    // One CPU may print. Bound retries even if the exclusive store fails.
    adrp    x9, k18_fault_report_claim
    add     x9, x9, :lo12:k18_fault_report_claim
    mov     w10, #1
    mov     w11, #8
.Lclaim_report:
    ldaxr   w12, [x9]
    cbnz    w12, .Lfatal_halt
    stxr    w12, w10, [x9]
    cbz     w12, .Lwrite_report
    subs    w11, w11, #1
    b.ne    .Lclaim_report
    b       .Lfatal_halt
.Lwrite_report:
    mov     x21, x17                     // Keep the selected record across calls.
    adrp    x15, k18_boot_info_ptr
    add     x15, x15, :lo12:k18_boot_info_ptr
    ldr     x15, [x15]
    cbz     x15, .Lfatal_halt
    ldr     x20, [x15, #UART_BASE_OFFSET]
    adr     x1, .Lfault_marker
    mov     x2, #(.Lfault_marker_end-.Lfault_marker)
    mov     x0, x20
    bl      k18_pl011_write
    cbnz    x0, .Lfatal_halt

    .macro WRITE_VALUE offset, base=x21
    ldr     x1, [\base, #\offset]
    bl      write_hex
    cbnz    x0, .Lfatal_halt
    bl      write_crlf
    cbnz    x0, .Lfatal_halt
    .endm

    .macro WRITE_LABEL field
    adr     x1, .L\field\()_label
    mov     x2, #(.L\field\()_label_end-.L\field\()_label)
    bl      write_field
    cbnz    x0, .Lfatal_halt
    .endm

    WRITE_LABEL record
    WRITE_VALUE FAULT_MAGIC_OFFSET
    WRITE_LABEL regs
    WRITE_VALUE FAULT_X9_OFFSET
    WRITE_VALUE FAULT_X10_OFFSET
    WRITE_VALUE FAULT_X19_OFFSET
    WRITE_VALUE FAULT_X20_OFFSET
    WRITE_VALUE FAULT_SP_OFFSET
    WRITE_LABEL kernel_base
    WRITE_VALUE KERNEL_BASE_OFFSET, x15
    WRITE_LABEL vector
    WRITE_VALUE FAULT_VECTOR_OFFSET
    WRITE_LABEL esr
    WRITE_VALUE FAULT_ESR_OFFSET
    WRITE_LABEL elr
    WRITE_VALUE FAULT_ELR_OFFSET
    WRITE_LABEL far
    WRITE_VALUE FAULT_FAR_OFFSET
    WRITE_LABEL spsr
    WRITE_VALUE FAULT_SPSR_OFFSET
    WRITE_LABEL x0
    WRITE_VALUE FAULT_X0_OFFSET
    WRITE_LABEL x1
    WRITE_VALUE FAULT_X1_OFFSET

.Lfatal_halt:
    msr     DAIFSet, #15
    clrex
    dsb     sy
    .global k18_fault_park
k18_fault_park:
    wfe
    b       k18_fault_park

// x1/x2 are the field label and byte count; x20 holds the validated UART base.
write_field:
    mov     x0, x20
    b       k18_pl011_write

write_crlf:
    adr     x1, .Lcrlf
    mov     x2, #2
    mov     x0, x20
    b       k18_pl011_write

// x1 is the 64-bit value; each conversion writes exactly sixteen lowercase hex digits.
write_hex:
    stp     x29, x30, [sp, #-32]!
    add     x9, sp, #16
    mov     x10, #16
    adr     x13, .Lhex_digits
.Lhex_loop:
    lsr     x11, x1, #60
    ldrb    w12, [x13, x11]
    strb    w12, [x9], #1
    lsl     x1, x1, #4
    subs    x10, x10, #1
    b.ne    .Lhex_loop
    add     x1, sp, #16
    mov     x2, #16
    mov     x0, x20
    bl      k18_pl011_write
    ldp     x29, x30, [sp], #32
    ret

    .section .rodata,"a"
.Lfault_marker:
    .ascii "K18 ARM terminal fault\r\n"
.Lfault_marker_end:
.Lrecord_label: .ascii "record="
.Lrecord_label_end:
.Lvector_label: .ascii "vector="
.Lvector_label_end:
.Lesr_label: .ascii "esr="
.Lesr_label_end:
.Lelr_label: .ascii "elr="
.Lelr_label_end:
.Lfar_label: .ascii "far="
.Lfar_label_end:
.Lspsr_label: .ascii "spsr="
.Lspsr_label_end:
.Lx0_label: .ascii "x0="
.Lx0_label_end:
.Lx1_label: .ascii "x1="
.Lx1_label_end:
.Lregs_label: .ascii "x9/x10/x19/x20/sp="
.Lregs_label_end:
.Lkernel_base_label: .ascii "kernel_base="
.Lkernel_base_label_end:
.Lcrlf: .ascii "\r\n"
.Lhex_digits:
    .ascii "0123456789abcdef"

    .section .bss,"aw",%nobits
    .balign 8
k18_fault_boot_affinity:
    .zero 8
k18_fault_report_claim:
    .zero 4

    .section .note.GNU-stack,"",%progbits
