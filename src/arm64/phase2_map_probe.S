#include "boot_abi.inc"

    .section .text.entry,"ax"
    .balign 4
    .global kernel_entry
    .type kernel_entry,%function
kernel_entry:
    cbnz x1, .Lpark
    cbnz x2, .Lpark
    cbnz x3, .Lpark
    cbz x0, .Lpark
    ldr w28, [x0, #INITIAL_EL_OFFSET]
    cmp w28, #1
    b.eq .Linitial_el_ok
    cmp w28, #2
    b.ne .Lpark
.Linitial_el_ok:
    ldr x19, [x0, #UART_BASE_OFFSET]
    ldr x20, [x0, #MEMORY_MAP_OFFSET]
    ldr x21, [x0, #MEMORY_MAP_BYTES_OFFSET]
    ldr x22, [x0, #DESCRIPTOR_BYTES_OFFSET]
    ldr w23, [x0, #DESCRIPTOR_VERSION_OFFSET]
    ldr x24, [x0, #FDT_OFFSET]
    ldr x25, [x0, #FDT_BYTES_OFFSET]
    cbnz x24, .Lfdt_info
    cbnz x25, .Lpark
    // AAVMF omits the DTB configuration table. Validate QEMU's documented
    // bare-metal DTB location and bounded FDT v17 block envelope instead.
    mov x24, #0x40000000
    mov x17, #2
    ldr w0, [x24]
    rev w0, w0
    movz w1, #0xfeed
    movk w1, #0xd00d, lsl #16
    cmp w0, w1
    b.ne .Lpark
    ldr w25, [x24, #4]
    rev w25, w25
    cmp w25, #40
    b.lo .Lpark
    cmp w25, #1048576
    b.hi .Lpark
    b .Lfdt_validate
.Lfdt_info:
    mov x17, #1
    cmp x25, #40
    b.lo .Lpark
    cmp x25, #262144
    b.hi .Lpark
.Lfdt_validate:
    ldr w0, [x24]
    rev w0, w0
    movz w1, #0xfeed
    movk w1, #0xd00d, lsl #16
    cmp w0, w1
    b.ne .Lpark
    ldr w0, [x24, #4]
    rev w0, w0
    cmp w0, w25
    b.ne .Lpark
    ldr w0, [x24, #20]
    rev w0, w0
    cmp w0, #17
    b.ne .Lpark
    ldr w0, [x24, #24]
    rev w0, w0
    cmp w0, #17
    b.hi .Lpark
    ldr w0, [x24, #8]
    rev w0, w0
    cmp w0, #40
    b.lo .Lpark
    ldr w1, [x24, #36]
    rev w1, w1
    adds w0, w0, w1
    b.cs .Lpark
    cmp w0, w25
    b.hi .Lpark
    ldr w0, [x24, #12]
    rev w0, w0
    cmp w0, #40
    b.lo .Lpark
    ldr w1, [x24, #32]
    rev w1, w1
    adds w0, w0, w1
    b.cs .Lpark
    cmp w0, w25
    b.hi .Lpark
    ldr w0, [x24, #16]
    rev w0, w0
    tst w0, #7
    b.ne .Lpark
    cmp w0, #40
    b.lo .Lpark
    cmp w0, w25
    b.hs .Lpark
    cbz x19, .Lpark
    cbz x20, .Lpark
    cmp x22, #40
    b.lo .Lpark
    cbz x21, .Lpark
    udiv x26, x21, x22
    cbz x26, .Lpark
    msub x27, x26, x22, x21
    cbnz x27, .Lpark
    adr x1, .Lheader
    mov x2, #(.Lheader_end-.Lheader)
    bl .Lwrite
    mov x0, x24
    bl .Lhex
    adr x1, .Lfdtbytes
    mov x2, #(.Lfdtbytes_end-.Lfdtbytes)
    bl .Lwrite
    mov x0, x25
    bl .Lhex
    adr x1, .Lmap
    mov x2, #(.Lmap_end-.Lmap)
    bl .Lwrite
    mov x0, x20
    bl .Lhex
    adr x1, .Lmapbytes
    mov x2, #(.Lmapbytes_end-.Lmapbytes)
    bl .Lwrite
    mov x0, x21
    bl .Lhex
    adr x1, .Lstride
    mov x2, #(.Lstride_end-.Lstride)
    bl .Lwrite
    mov x0, x22
    bl .Lhex
    adr x1, .Lversion
    mov x2, #(.Lversion_end-.Lversion)
    bl .Lwrite
    mov x0, x23
    bl .Lhex
    adr x1, .Lfdt_source
    mov x2, #(.Lfdt_source_end-.Lfdt_source)
    bl .Lwrite
    mov x0, x17
    bl .Lhex
    adr x1, .Linitial_el
    mov x2, #(.Linitial_el_end-.Linitial_el)
    bl .Lwrite
    mov x0, x28
    bl .Lhex
    adr x1, .Lnewline
    mov x2, #1
    bl .Lwrite
    mov x28, x20
.Ldescriptor:
    cbz x26, .Lpark
    ldr w0, [x28]
    mov w29, w0
    ldr x0, [x28, #8]
    ldr x1, [x28, #24]
    cbz x1, .Lnext
    lsr x2, x1, #52
    cbnz x2, .Lnext
    lsl x1, x1, #12
    adds x1, x0, x1
    b.cs .Lnext
    adr x1, .Ldesc
    mov x2, #(.Ldesc_end-.Ldesc)
    bl .Lwrite
    ldr x0, [x28, #8]
    bl .Lhex
    adr x1, .Lsep
    mov x2, #1
    bl .Lwrite
    ldr x1, [x28, #8]
    ldr x0, [x28, #24]
    lsl x0, x0, #12
    add x0, x0, x1
    bl .Lhex
    adr x1, .Lsep
    mov x2, #1
    bl .Lwrite
    mov x0, x29
    bl .Lhex
    adr x1, .Lnewline
    mov x2, #1
    bl .Lwrite
.Lnext:
    add x28, x28, x22
    subs x26, x26, #1
    b.ne .Ldescriptor
.Lpark:
    msr DAIFSet, #15
1:  wfe
    b 1b

// x1=address, x2=count; all helpers use the validated loader UART address.
.Lwrite:
    mov x0, x19
    b k18_pl011_write

// Emit fixed-width lower-case hexadecimal, preserving x19-x28.
.Lhex:
    stp x29, x30, [sp, #-16]!
    mov x29, x0
    mov w0, #'0'
    bl .Lputc
    mov w0, #'x'
    bl .Lputc
    mov x1, #60
2:  lsr x2, x29, x1
    and x2, x2, #15
    adr x3, .Ldigits
    ldrb w0, [x3, x2]
    bl .Lputc
    subs x1, x1, #4
    b.ge 2b
    ldp x29, x30, [sp], #16
    ret
.Lputc:
    mov w2, #65536
3:  ldr w3, [x19, #0x18]
    tbz w3, #5, 4f
    subs w2, w2, #1
    b.ne 3b
    ret
4:  str w0, [x19]
    ret

    .section .rodata,"a"
.Lheader: .ascii "K18MAP1 fdt="
.Lheader_end:
.Lfdtbytes: .ascii " fdt_bytes="
.Lfdtbytes_end:
.Lmap: .ascii " map="
.Lmap_end:
.Lmapbytes: .ascii " map_bytes="
.Lmapbytes_end:
.Lstride: .ascii " stride="
.Lstride_end:
.Lversion: .ascii " version="
.Lversion_end:
.Lfdt_source: .ascii " fdt_source="
.Lfdt_source_end:
.Linitial_el: .ascii " initial_el="
.Linitial_el_end:
.Ldesc: .ascii "D "
.Ldesc_end:
.Lsep: .byte ' '
.Lnewline: .byte 10
.Ldigits: .ascii "0123456789abcdef"
    .section .note.GNU-stack,"",%progbits
