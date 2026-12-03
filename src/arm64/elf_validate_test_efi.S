    .equ EFI_SYSTEM_TABLE_CON_OUT, 64
    .equ EFI_TEXT_OUTPUT_STRING, 8

    .text
    .p2align 2
    .globl efi_main
efi_main:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    cbz     x1, .Lerror
    ldr     x19, [x1, #EFI_SYSTEM_TABLE_CON_OUT]
    cbz     x19, .Lerror
    ldr     x20, [x19, #EFI_TEXT_OUTPUT_STRING]
    cbz     x20, .Lerror
    bl      k18_elf_validate_test
    cbnz    x0, .Lfailed
    adr     x1, .Lpass
    mov     x0, x19
    blr     x20
    b       .Ldone
.Lfailed:
    mov     x1, x0
    mov     x0, x19
    blr     x20
    adr     x1, .Lfail
    mov     x0, x19
    blr     x20
.Lerror:
    mov     x0, #0x8000000000000001     // EFI_LOAD_ERROR
.Ldone:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

    .p2align 1
.Lpass:
    .short 'K','1','8',' ','A','R','M',' ','E','L','F',' '
    .short 'v','a','l','i','d','a','t','o','r',' ','P','A','S','S',13,10,0
.Lfail:
    .short 'K','1','8',' ','A','R','M',' ','E','L','F',' '
    .short 'v','a','l','i','d','a','t','o','r',' ','F','A','I','L',13,10,0
