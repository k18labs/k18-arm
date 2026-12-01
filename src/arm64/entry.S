    .section .text.kernel_entry,"ax",%progbits
    .global kernel_entry
    .type kernel_entry, %function
kernel_entry:
    mrs     x1, CurrentEL
    cmp     x1, #8
    b.ne    3f
    /* UEFI may hand off at EL2; make a minimal non-secure EL1 environment. */
    mov     x2, #0x80000000
    msr     hcr_el2, x2
    mov     x2, #3
    msr     cnthctl_el2, x2
    msr     cntvoff_el2, xzr
    mov     x2, #0x3c5
    msr     spsr_el2, x2
    adr     x2, 3f
    msr     elr_el2, x2
    eret
3:
    msr     daifset, #0xf
    mrs     x1, CurrentEL
    cmp     x1, #4
    b.eq    1f
    cmp     x1, #8
    b.ne    2f
1:
    msr     spsel, #1
    adrp    x1, boot_stack_top
    add     x1, x1, :lo12:boot_stack_top
    mov     sp, x1
    bl      kernel_main
2:
    wfe
    b       2b
    .size kernel_entry, . - kernel_entry

    .section .text.vectors,"ax",%progbits
    .balign 2048
    .global k18_vectors
k18_vectors:
    .rept 16
    b       k18_vector_entry
    .balign 128
    .endr
k18_vector_entry:
    sub     sp, sp, #256
    stp     x0, x1, [sp, #0]
    stp     x2, x3, [sp, #16]
    stp     x4, x5, [sp, #32]
    stp     x6, x7, [sp, #48]
    stp     x8, x9, [sp, #64]
    stp     x10, x11, [sp, #80]
    stp     x12, x13, [sp, #96]
    stp     x14, x15, [sp, #112]
    stp     x16, x17, [sp, #128]
    stp     x18, x19, [sp, #144]
    stp     x20, x21, [sp, #160]
    stp     x22, x23, [sp, #176]
    stp     x24, x25, [sp, #192]
    stp     x26, x27, [sp, #208]
    stp     x28, x29, [sp, #224]
    str     x30, [sp, #240]
    mrs     x0, esr_el1
    mrs     x1, elr_el1
    mrs     x2, far_el1
    bl      k18_exception_handler
    ldp     x0, x1, [sp, #0]
    ldp     x2, x3, [sp, #16]
    ldp     x4, x5, [sp, #32]
    ldp     x6, x7, [sp, #48]
    ldp     x8, x9, [sp, #64]
    ldp     x10, x11, [sp, #80]
    ldp     x12, x13, [sp, #96]
    ldp     x14, x15, [sp, #112]
    ldp     x16, x17, [sp, #128]
    ldp     x18, x19, [sp, #144]
    ldp     x20, x21, [sp, #160]
    ldp     x22, x23, [sp, #176]
    ldp     x24, x25, [sp, #192]
    ldp     x26, x27, [sp, #208]
    ldp     x28, x29, [sp, #224]
    ldr     x30, [sp, #240]
    add     sp, sp, #256
    eret

    .section .text.brk_test,"ax",%progbits
    .balign 4
    .global k18_brk_selftest
    .type k18_brk_selftest, %function
k18_brk_selftest:
    brk     #0x18
    ret
    .size k18_brk_selftest, . - k18_brk_selftest

    .section .bss.stack,"aw",%nobits
    .balign 16
boot_stack:
    .space 12288
boot_stack_top:

    .section .note.GNU-stack,"",%progbits
