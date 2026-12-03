    .equ EFI_TEXT_OUTPUT_STRING, 8

    .text
    .p2align 2
    .globl kernel_smoke
kernel_smoke:
    // x0 is the system table. The stub only needs the validated console in x1.
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, x1
    adrp    x1, .Lkernel_marker
    add     x1, x1, :lo12:.Lkernel_marker
    ldr     x9, [x0, #EFI_TEXT_OUTPUT_STRING]
    blr     x9
    ldp     x29, x30, [sp], #16
    ret

    .section .rdata,"dr"
    .p2align 1
.Lkernel_marker:
    // UTF-16LE "K18 ARM assembly kernel stub\r\n"
    .short 75, 49, 56, 32, 65, 82, 77, 32, 97, 115, 115, 101, 109, 98, 108, 121
    .short 32, 107, 101, 114, 110, 101, 108, 32, 115, 116, 117, 98, 13, 10, 0
