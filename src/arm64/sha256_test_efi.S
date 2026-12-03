    .equ EFI_SYSTEM_TABLE_CON_OUT, 64
    .equ EFI_TEXT_OUTPUT_STRING, 8

    .text
    .p2align 2
    .globl efi_main
efi_main:
    cbz     x1, .Lload_error
    ldr     x1, [x1, #EFI_SYSTEM_TABLE_CON_OUT]
    cbz     x1, .Lload_error
    ldr     x9, [x1, #EFI_TEXT_OUTPUT_STRING]
    cbz     x9, .Lload_error
    adr     x0, .Lprint_marker
    b       arm_sha256_test

// Translate the KAT's ASCII markers to the console's CHAR16 strings.
.Lprint_marker:
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    add     x9, sp, #16
    mov     w10, #64
.Lcopy_character:
    ldrb    w11, [x1], #1
    strh    w11, [x9], #2
    cbz     w11, .Loutput
    subs    w10, w10, #1
    b.ne    .Lcopy_character
    mov     x0, #0x8000000000000001     // EFI_LOAD_ERROR
    b       .Loutput_done
.Loutput:
    add     x1, sp, #16
    ldr     x9, [x0, #EFI_TEXT_OUTPUT_STRING]
    blr     x9
.Loutput_done:
    ldp     x29, x30, [sp], #144
    ret

.Lload_error:
    mov     x0, #0x8000000000000001     // EFI_LOAD_ERROR
    ret
