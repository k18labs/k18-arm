    .equ EFI_SYSTEM_TABLE_CON_OUT, 64
    .equ EFI_TEXT_OUTPUT_STRING, 8

    .text
    .p2align 2
    .globl efi_main
efi_main:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    cbz     x1, .Lefi_error
    ldr     x19, [x1, #EFI_SYSTEM_TABLE_CON_OUT]
    cbz     x19, .Lefi_error
    ldr     x20, [x19, #EFI_TEXT_OUTPUT_STRING]
    cbz     x20, .Lefi_error
    bl      k18_fdt_test
    cbnz    x0, .Ltest_failed
    adr     x1, .Lfdt_pass
    mov     x0, x19
    blr     x20
    b       .Lefi_done
.Ltest_failed:
    // k18_fdt_test returns a NUL-terminated fixture name for a false result.
    mov     x21, x0
    sub     sp, sp, #128
    mov     x22, sp
    mov     x23, #0
.Lcopy_name:
    cmp     x23, #60
    b.hs    .Lname_done
    ldrb    w9, [x21, x23]
    strh    w9, [x22, x23, lsl #1]
    cbz     w9, .Lname_done
    add     x23, x23, #1
    b       .Lcopy_name
.Lname_done:
    strh    wzr, [x22, x23, lsl #1]
    mov     x0, x19
    mov     x1, x22
    blr     x20
    add     sp, sp, #128
    adr     x1, .Lfdt_fail
    mov     x0, x19
    blr     x20
    mov     x0, #0x8000000000000001 // EFI_LOAD_ERROR
    b       .Lefi_done
.Lefi_error:
    mov     x0, #0x8000000000000001 // EFI_LOAD_ERROR
.Lefi_done:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

    .section .rdata,"dr"
    .p2align 1
.Lfdt_pass:
    .short 'K','1','8',' ','A','R','M',' ','F','D','T',' ','v','a','l','i','d','a','t','o','r',' ','P','A','S','S',13,10,0
.Lfdt_fail:
    .short 'K','1','8',' ','A','R','M',' ','F','D','T',' ','v','a','l','i','d','a','t','o','r',' ','F','A','I','L',13,10,0
