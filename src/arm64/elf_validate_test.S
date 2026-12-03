// Returns zero if every fixture passes, otherwise the failing case's CHAR16 name.
    .text
    .p2align 2
    .globl k18_elf_validate_test
k18_elf_validate_test:
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    adrp    x19, .Lcases
    add     x19, x19, :lo12:.Lcases
    mov     x20, x19
    adrp    x21, .Lcases_end
    add     x21, x21, :lo12:.Lcases_end
.Lcase:
    // 48-byte fixture record: data offset, length, name offset, accept (4 x u32),
    // min, span, entry offset (3 x u64), program-table offset and count (2 x u32).
    ldp     w0, w1, [x20]
    add     x22, x19, x0
    mov     x0, x22
    add     x2, sp, #48
    mov     x9, #-1
    stp     x9, x9, [x2]
    stp     x9, x9, [x2, #16]
    str     x9, [x2, #32]
    bl      k18_elf_validate
    ldr     w9, [x20, #12]
    cbnz    w9, .Laccepted
    cbz     x0, .Lfailed
    // All five words must retain the all-ones poison after rejection.
    ldp     x9, x10, [sp, #48]
    ldp     x11, x12, [sp, #64]
    ldr     x13, [sp, #80]
    and     x9, x9, x10
    and     x11, x11, x12
    and     x9, x9, x11
    and     x9, x9, x13
    cmn     x9, #1
    b.ne    .Lfailed
    b       .Lnext
.Laccepted:
    cbnz    x0, .Lfailed
    ldp     x9, x10, [sp, #48]
    ldp     x11, x12, [x20, #16]
    cmp     x9, x11
    ccmp    x10, x12, #0, eq
    b.ne    .Lfailed
    ldp     x9, x10, [sp, #64]
    ldr     x11, [x20, #32]
    ldr     w12, [x20, #40]
    add     x12, x22, x12
    cmp     x9, x11
    ccmp    x10, x12, #0, eq
    b.ne    .Lfailed
    // Compare both adjacent u32 fields. Expected phnum is zero-extended.
    ldr     x9, [sp, #80]
    ldr     w10, [x20, #44]
    cmp     x9, x10
    b.ne    .Lfailed
.Lnext:
    add     x20, x20, #48
    cmp     x20, x21
    b.lo    .Lcase
    mov     x0, #0
    b       .Ldone
.Lfailed:
    ldr     w0, [x20, #8]
    add     x0, x19, x0
.Ldone:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret

    .section .rdata,"dr"
#include "elf_validate_fixtures.inc"
