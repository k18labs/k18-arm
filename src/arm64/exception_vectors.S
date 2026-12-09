// SPDX-License-Identifier: Apache-2.0
#include "boot_abi.inc"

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
    .space 120
    .global k18_vectors_end
k18_vectors_end:

// These constants identify an in-progress record and prevent nested faults from
// overwriting the first snapshot. The final public record always starts K18FAULT.
    .equ FAULT_BUSY, 0x595355424b31384b // K18BUSY
    .equ RECURSIVE_FAULT, 0x5245435552534956

    .balign 4
    .global k18_vector_terminal
    .type k18_vector_terminal,%function
k18_vector_terminal:
    msr     DAIFSet, #15
#if defined(K18_PHASE2) || defined(K18_MMU_TEST)
    adrp    x17, k18_mmu_active
    add     x17, x17, :lo12:k18_mmu_active
    ldr     w14, [x17]
    cbz     w14, .Lphysical_exception_stack
    adrp    x17, k18_mmu_exception_stack_alias_top
    add     x17, x17, :lo12:k18_mmu_exception_stack_alias_top
    ldr     x14, [x17]
    cbz     x14, .Lfatal_halt
    mov     sp, x14
    b       .Lexception_stack_ready
#else
    b       .Lphysical_exception_stack
#endif
.Lphysical_exception_stack:
    adrp    x17, k18_boot_info_ptr
    add     x17, x17, :lo12:k18_boot_info_ptr
    ldr     x17, [x17]
    cbz     x17, .Lfatal_halt
    ldr     x14, [x17, #EXCEPTION_STACK_BASE_OFFSET]
    add     x14, x14, #EXCEPTION_STACK_SIZE
    mov     sp, x14
.Lexception_stack_ready:

    adrp    x17, k18_fault_record
    add     x17, x17, :lo12:k18_fault_record
    ldr     x14, [x17, #FAULT_MAGIC_OFFSET]
    cbnz    x14, .Lfatal_halt
    ldr     x14, =FAULT_BUSY
    str     x14, [x17, #FAULT_MAGIC_OFFSET]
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
    str     x14, [x17, #FAULT_MAGIC_OFFSET]
    mrs     x9, CTR_EL0
    ubfx    x9, x9, #16, #4              // DminLine: log2(words per line).
    mov     x10, #4
    lsl     x10, x10, x9
    sub     x11, x10, #1
    bic     x12, x17, x11
    add     x13, x17, #FAULT_RECORD_SIZE
.Lclean_fault_record:
    dc      cvac, x12
    add     x12, x12, x10
    cmp     x12, x13
    b.lo    .Lclean_fault_record
    dsb     sy

    // Do not touch the UART unless Task 3 proved both FDT identity and full
    // page-rounded EFI type-11 coverage. The QMP record is always available.
    adrp    x17, k18_uart_authorized
    add     x17, x17, :lo12:k18_uart_authorized
    ldr     w14, [x17]
    cbz     w14, .Lfatal_halt

    adrp    x15, k18_boot_info_ptr
    add     x15, x15, :lo12:k18_boot_info_ptr
    ldr     x15, [x15]
    ldr     x20, [x15, #UART_BASE_OFFSET]
    stp     x29, x30, [sp, #-16]!
    adr     x1, .Lfault_marker
    mov     x2, #(.Lfault_marker_end-.Lfault_marker)
    mov     x0, x20
    bl      k18_pl011_write
    cbnz    x0, .Lfatal_halt

    adr     x1, .Lrecord_label
    mov     x2, #(.Lrecord_label_end-.Lrecord_label)
    bl      write_field
    adrp    x17, k18_fault_record
    add     x17, x17, :lo12:k18_fault_record
    ldr     x1, [x17, #FAULT_MAGIC_OFFSET]
    bl      write_hex
    cbnz    x0, .Lfatal_halt
    bl      write_crlf
    cbnz    x0, .Lfatal_halt

    adr     x1, .Lregs_label
    mov     x2, #(.Lregs_label_end-.Lregs_label)
    bl      write_field
    adrp    x17, k18_fault_record
    add     x17, x17, :lo12:k18_fault_record
    ldr     x1, [x17, #FAULT_X9_OFFSET]
    bl      write_hex
    cbnz    x0, .Lfatal_halt
    bl      write_crlf
    cbnz    x0, .Lfatal_halt
    adrp    x17, k18_fault_record
    add     x17, x17, :lo12:k18_fault_record
    ldr     x1, [x17, #FAULT_X10_OFFSET]
    bl      write_hex
    cbnz    x0, .Lfatal_halt
    bl      write_crlf
    cbnz    x0, .Lfatal_halt
    adrp    x17, k18_fault_record
    add     x17, x17, :lo12:k18_fault_record
    adrp    x17, k18_fault_record
    add     x17, x17, :lo12:k18_fault_record
    ldr     x1, [x17, #FAULT_X19_OFFSET]
    bl      write_hex
    cbnz    x0, .Lfatal_halt
    bl      write_crlf
    cbnz    x0, .Lfatal_halt
    adrp    x17, k18_fault_record
    add     x17, x17, :lo12:k18_fault_record
    ldr     x1, [x17, #FAULT_X20_OFFSET]
    bl      write_hex
    cbnz    x0, .Lfatal_halt
    bl      write_crlf
    cbnz    x0, .Lfatal_halt
    adrp    x17, k18_fault_record
    add     x17, x17, :lo12:k18_fault_record
    ldr     x1, [x17, #FAULT_SP_OFFSET]
    bl      write_hex
    cbnz    x0, .Lfatal_halt
    bl      write_crlf
    cbnz    x0, .Lfatal_halt
    adr     x1, .Lkernel_base_label
    mov     x2, #(.Lkernel_base_label_end-.Lkernel_base_label)
    bl      write_field
    adrp    x17, k18_boot_info_ptr
    add     x17, x17, :lo12:k18_boot_info_ptr
    ldr     x17, [x17]
    ldr     x1, [x17, #KERNEL_BASE_OFFSET]
    bl      write_hex
    cbnz    x0, .Lfatal_halt
    bl      write_crlf
    cbnz    x0, .Lfatal_halt

    adr     x1, .Lvector_label
    mov     x2, #(.Lvector_label_end-.Lvector_label)
    bl      write_field
    adrp    x17, k18_fault_record
    add     x17, x17, :lo12:k18_fault_record
    ldr     x1, [x17, #FAULT_VECTOR_OFFSET]
    bl      write_hex
    cbnz    x0, .Lfatal_halt
    bl      write_crlf
    cbnz    x0, .Lfatal_halt

    adr     x1, .Lesr_label
    mov     x2, #(.Lesr_label_end-.Lesr_label)
    bl      write_field
    adrp    x17, k18_fault_record
    add     x17, x17, :lo12:k18_fault_record
    ldr     x1, [x17, #FAULT_ESR_OFFSET]
    bl      write_hex
    cbnz    x0, .Lfatal_halt
    bl      write_crlf
    cbnz    x0, .Lfatal_halt

    adr     x1, .Lelr_label
    mov     x2, #(.Lelr_label_end-.Lelr_label)
    bl      write_field
    adrp    x17, k18_fault_record
    add     x17, x17, :lo12:k18_fault_record
    ldr     x1, [x17, #FAULT_ELR_OFFSET]
    bl      write_hex
    cbnz    x0, .Lfatal_halt
    bl      write_crlf
    cbnz    x0, .Lfatal_halt

    adr     x1, .Lfar_label
    mov     x2, #(.Lfar_label_end-.Lfar_label)
    bl      write_field
    adrp    x17, k18_fault_record
    add     x17, x17, :lo12:k18_fault_record
    ldr     x1, [x17, #FAULT_FAR_OFFSET]
    bl      write_hex
    cbnz    x0, .Lfatal_halt
    bl      write_crlf
    cbnz    x0, .Lfatal_halt

    adr     x1, .Lspsr_label
    mov     x2, #(.Lspsr_label_end-.Lspsr_label)
    bl      write_field
    adrp    x17, k18_fault_record
    add     x17, x17, :lo12:k18_fault_record
    ldr     x1, [x17, #FAULT_SPSR_OFFSET]
    bl      write_hex
    cbnz    x0, .Lfatal_halt
    bl      write_crlf
    cbnz    x0, .Lfatal_halt

    adr     x1, .Lx0_label
    mov     x2, #(.Lx0_label_end-.Lx0_label)
    bl      write_field
    adrp    x17, k18_fault_record
    add     x17, x17, :lo12:k18_fault_record
    ldr     x1, [x17, #FAULT_X0_OFFSET]
    bl      write_hex
    cbnz    x0, .Lfatal_halt
    bl      write_crlf
    cbnz    x0, .Lfatal_halt

    adr     x1, .Lx1_label
    mov     x2, #(.Lx1_label_end-.Lx1_label)
    bl      write_field
    adrp    x17, k18_fault_record
    add     x17, x17, :lo12:k18_fault_record
    ldr     x1, [x17, #FAULT_X1_OFFSET]
    bl      write_hex
    cbnz    x0, .Lfatal_halt
    bl      write_crlf

.Lfatal_halt:
    msr     DAIFSet, #15
    dsb     sy
.Lfatal_wait:
    wfe
    b       .Lfatal_wait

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
    adrp    x9, k18_hex_buffer
    add     x9, x9, :lo12:k18_hex_buffer
    mov     x10, #16
    adr     x13, .Lhex_digits
.Lhex_loop:
    lsr     x11, x1, #60
    ldrb    w12, [x13, x11]
    strb    w12, [x9], #1
    lsl     x1, x1, #4
    subs    x10, x10, #1
    b.ne    .Lhex_loop
    adrp    x1, k18_hex_buffer
    add     x1, x1, :lo12:k18_hex_buffer
    mov     x2, #16
    mov     x0, x20
    b       k18_pl011_write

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
    .balign 16
k18_hex_buffer:
    .zero 16

    .section .note.GNU-stack,"",%progbits
