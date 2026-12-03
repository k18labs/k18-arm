    .equ EFI_SYSTEM_TABLE_CON_OUT, 64
    .equ EFI_TEXT_OUTPUT_STRING, 8

    .text
    .p2align 2
    .globl efi_main
efi_main:
    // On AArch64, x0 is the image handle and x1 is the system table.
    cbz     x1, .Lload_error
    ldr     x9, [x1, #EFI_SYSTEM_TABLE_CON_OUT]
    cbz     x9, .Lload_error
    ldr     x10, [x9, #EFI_TEXT_OUTPUT_STRING]
    cbz     x10, .Lload_error

    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x1
    mov     x20, x9

    mov     x0, x20
    adrp    x1, .Lentry_marker
    add     x1, x1, :lo12:.Lentry_marker
    blr     x10

    mov     x0, x19
    mov     x1, x20
    bl      kernel_smoke

    mov     x0, x20
    adrp    x1, .Lsuccess_marker
    add     x1, x1, :lo12:.Lsuccess_marker
    ldr     x9, [x20, #EFI_TEXT_OUTPUT_STRING]
    blr     x9

    mov     x0, #0                  // EFI_SUCCESS
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

.Lload_error:
    mov     x0, #0x8000000000000000 // EFI_ERROR_BIT
    orr     x0, x0, #1              // EFI_LOAD_ERROR
    ret

    .section .rdata,"dr"
    .p2align 1
.Lentry_marker:
    // UTF-16LE "K18 ARM assembly UEFI entry\r\n"
    .short 75, 49, 56, 32, 65, 82, 77, 32, 97, 115, 115, 101, 109, 98, 108, 121
    .short 32, 85, 69, 70, 73, 32, 101, 110, 116, 114, 121, 13, 10, 0
.Lsuccess_marker:
    // UTF-16LE "K18 ARM EFI_SUCCESS\r\n"
    .short 75, 49, 56, 32, 65, 82, 77, 32, 69, 70, 73, 95, 83, 85, 67, 67, 69, 83, 83
    .short 13, 10, 0
