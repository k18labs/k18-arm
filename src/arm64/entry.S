    .section .text.kernel_entry,"ax",%progbits
    .global kernel_entry
    .type kernel_entry, %function
kernel_entry:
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

    .section .bss.stack,"aw",%nobits
    .balign 16
boot_stack:
    .space 16384
boot_stack_top:

    .section .note.GNU-stack,"",%progbits
