#include "boot_abi.inc"

    .section .text.entry,"ax"
    .balign 4
    .global kernel_entry
kernel_entry:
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
    ldr     x1, [x0, #KERNEL_STACK_BASE_OFFSET]
    cbz     x1, .Lpark
    tst     x1, #15
    b.ne    .Lpark
    ldr     x2, [x0, #KERNEL_STACK_BYTES_OFFSET]
    cmp     x2, #KERNEL_STACK_SIZE
    b.ne    .Lpark
    adds    x1, x1, x2
    b.cs    .Lpark
    cmp     sp, x1
    b.ne    .Lpark
    ldr     w1, [x0, #PLATFORM_ID_OFFSET]
    cmp     w1, #PLATFORM_QEMU_VIRT
    b.ne    .Lpark
    ldr     w1, [x0, #FLAGS_OFFSET]
    tst     w1, #QEMU_VIRT_PL011
    b.eq    .Lpark
    ldr     x0, [x0, #UART_BASE_OFFSET]
    mov     x1, #QEMU_VIRT_UART_BASE
    cmp     x0, x1
    b.ne    .Lpark
    adr     x1, .Lmarkers
    mov     x2, #(.Lend-.Lmarkers)
    bl      k18_pl011_write
.Lpark:
    msr     DAIFSet, #15
.Lwait:
    wfe
    b       .Lwait
    .ltorg

    .section .rodata,"a"
.Lmarkers:
    .ascii "K18 ARM kernel entry v1\r\nK18 ARM diagnostic UART ready\r\n"
.Lend:
