    .section .text.smp_secondary,"ax",%progbits
    .balign 16
    .global smp_secondary_entry
    .type smp_secondary_entry, %function
smp_secondary_entry:
    msr     daifset, #0xf
    mrs     x10, CurrentEL
    cmp     x10, #4
    b.ne    9f
    /* PSCI passes context_id in x0. Build the private stack while MMU is off. */
    cmp     x0, #4
    b.hs    9f
    mov     x9, x0
    adrp    x10, smp_stacks
    add     x10, x10, :lo12:smp_stacks
    mov     x11, #16384
    madd    x10, x9, x11, x10
    add     x10, x10, x11
    mov     sp, x10

    adrp    x10, smp_boot_vbar
    add     x10, x10, :lo12:smp_boot_vbar
    ldr     x11, [x10]
    msr     vbar_el1, x11
    adrp    x10, smp_boot_mair
    add     x10, x10, :lo12:smp_boot_mair
    ldr     x11, [x10]
    msr     mair_el1, x11
    adrp    x10, smp_boot_tcr
    add     x10, x10, :lo12:smp_boot_tcr
    ldr     x11, [x10]
    msr     tcr_el1, x11
    adrp    x10, smp_boot_ttbr0
    add     x10, x10, :lo12:smp_boot_ttbr0
    ldr     x11, [x10]
    msr     ttbr0_el1, x11
    dsb     sy
    tlbi    vmalle1
    dsb     sy
    isb
    adrp    x10, smp_boot_sctlr
    add     x10, x10, :lo12:smp_boot_sctlr
    ldr     x11, [x10]
    msr     sctlr_el1, x11
    isb
    /* Workers may run the hardware AES/PMULL paths; FP/SIMD traps are per-CPU. */
    mrs     x10, cpacr_el1
    orr     x10, x10, #(3 << 20)
    msr     cpacr_el1, x10
    isb
    mov     x0, x9
    bl      smp_secondary_main
9:
    wfe
    b       9b
    .size smp_secondary_entry, . - smp_secondary_entry

    .section .bss.smp_stacks,"aw",%nobits
    .balign 4096
    .global smp_stacks
smp_stacks:
    .space 65536

    .section .note.GNU-stack,"",%progbits
