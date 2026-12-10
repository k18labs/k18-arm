// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
// Validate the restricted ELF64 format used by the K18 ARM firmware loader.
// x0 = readable file buffer, x1 = bytes, x2 = separate 40-byte output.
// Returns 0 on success. Only caller-saved registers and a bounded local
// array of 32 half-open page ranges are used; the file is never modified.
    .text
    .p2align 2
    .globl k18_elf_validate
k18_elf_validate:
    sub     sp, sp, #512
    cmp     x1, #64
    b.lo    .Lreject
    mov     x11, #(16 << 20)
    cmp     x1, x11
    b.hi    .Lreject
    adds    x11, x0, x1                 // Check file pointer + length once.
    b.cs    .Lreject

    ldr     w11, [x0]
    mov     w12, #0x457f
    movk    w12, #0x464c, lsl #16
    cmp     w11, w12
    b.ne    .Lreject
    ldrh    w11, [x0, #4]              // ELFCLASS64, ELFDATA2LSB
    cmp     w11, #0x102
    b.ne    .Lreject
    ldrb    w11, [x0, #6]
    cmp     w11, #1
    b.ne    .Lreject
    ldrh    w11, [x0, #16]
    cmp     w11, #3                     // ET_DYN
    b.ne    .Lreject
    ldrh    w11, [x0, #18]
    cmp     w11, #183                   // EM_AARCH64
    b.ne    .Lreject
    ldr     w11, [x0, #20]
    cmp     w11, #1
    b.ne    .Lreject
    ldp     x3, x4, [x0, #24]           // e_entry, e_phoff
    tst     x3, #3
    b.ne    .Lreject
    ldrh    w11, [x0, #52]
    cmp     w11, #64
    b.ne    .Lreject
    ldrh    w11, [x0, #54]
    cmp     w11, #56
    b.ne    .Lreject
    ldrh    w12, [x0, #56]
    sub     w13, w12, #1
    cmp     w13, #31
    b.hi    .Lreject
    cmp     x4, #64
    b.lo    .Lreject
    mul     x11, x11, x12
    adds    x6, x4, x11
    b.cs    .Lreject
    cmp     x6, x1
    b.hi    .Lreject
    add     x4, x0, x4                  // First phdr and one-past-last phdr
    add     x6, x0, x6
    mov     x5, x4
    mov     x7, #-1                     // Minimum nonempty load address
    mov     x8, #0                      // Maximum page end
    mov     w9, #0                      // File-backed executable entry seen
    mov     x10, sp                     // Next available range slot
.Lphdr:
    ldp     w11, w12, [x5]              // p_type, p_flags
    cmp     w11, #1
    b.eq    .Lload
    cmp     w11, #2
    b.eq    .Ldynamic
    cbz     w11, .Lnext                 // PT_NULL
    cmp     w11, #4                     // PT_NOTE
    b.eq    .Lnext
    cmp     w11, #6                     // PT_PHDR
    b.eq    .Lnext
    mov     w13, #0xe550
    movk    w13, #0x6474, lsl #16       // GNU_EH_FRAME, STACK, RELRO, PROPERTY
    sub     w11, w11, w13
    cmp     w11, #3
    b.hi    .Lreject
    cmp     w11, #1
    b.ne    .Lnext
    tbnz    w12, #0, .Lreject           // Executable GNU_STACK
    b       .Lnext

.Lload:
    and     w11, w12, #3                // PF_W | PF_X
    cmp     w11, #3
    b.eq    .Lreject
    ldp     x11, x13, [x5, #8]          // p_offset, p_vaddr
    ldp     x14, x15, [x5, #32]         // p_filesz, p_memsz
    cmp     x14, x15
    b.hi    .Lreject
    ldr     x16, [x5, #48]              // Power-of-two p_align in [1, 4096]
    sub     x17, x16, #1
    cmp     x17, #4095
    b.hi    .Lreject
    tst     x16, x17
    b.ne    .Lreject
    tst     x13, #4095
    b.ne    .Lreject
    tst     x11, x17                    // Page-aligned vaddr has residue zero.
    b.ne    .Lreject
    adds    x16, x11, x14
    b.cs    .Lreject
    cmp     x16, x1
    b.hi    .Lreject
    cbz     x15, .Lnext                 // Empty range, filesz is also zero.
    adds    x16, x13, x15
    b.cs    .Lreject
    adds    x16, x16, #4095
    b.cs    .Lreject
    and     x16, x16, #-4096            // Page-rounded exclusive end
    tbz     w12, #0, .Lcheck_range
    cmp     x3, x13
    b.lo    .Lcheck_range
    sub     x17, x3, x13
    cmp     x17, x14
    cinc    w9, w9, lo                  // At most 32 executable loads.
.Lcheck_range:
    mov     x11, sp
.Lprevious:
    cmp     x11, x10
    b.eq    .Lsave_range
    ldp     x14, x15, [x11], #16
    cmp     x13, x15                    // start < prev_end && prev_start < end
    b.hs    .Lprevious
    cmp     x14, x16
    b.lo    .Lreject
    b       .Lprevious
.Lsave_range:
    stp     x13, x16, [x10], #16
    cmp     x13, x7
    csel    x7, x13, x7, lo
    cmp     x16, x8
    csel    x8, x16, x8, hi
    b       .Lnext

.Ldynamic:
    ldr     x11, [x5, #8]               // Cursor as a file offset
    ldp     x12, x13, [x5, #32]
    cmp     x12, x13
    b.hi    .Lreject
    tst     x12, #15
    b.ne    .Lreject
    adds    x12, x11, x12               // Bounded exclusive table end
    b.cs    .Lreject
    cmp     x12, x1
    b.hi    .Lreject
    add     x11, x0, x11
    add     x12, x0, x12
.Ltag:
    cmp     x11, x12
    b.eq    .Lreject                    // Missing DT_NULL
    ldp     x13, x14, [x11], #16
    cbz     x13, .Lnext
    cmp     x13, #37
    b.hi    .Lextended_tag
    adr     x15, .Ltag_classes
    ldrb    w15, [x15, x13]
    cbz     w15, .Lreject
    cmp     w15, #1                     // Inert
    b.eq    .Ltag
    cmp     w15, #2                     // Relocation metadata
    b.eq    .Lempty_reloc
    tbnz    x14, #2, .Lreject           // DT_FLAGS: DF_TEXTREL
    b       .Ltag
.Lextended_tag:
    mov     x15, #0xfef5
    movk    x15, #0x6fff, lsl #16
    cmp     x13, x15                    // DT_GNU_HASH
    b.eq    .Ltag
    add     x15, x15, #0x104            // DT_RELACOUNT, RELCOUNT, FLAGS_1
    sub     x13, x13, x15
    cmp     x13, #2
    b.eq    .Ltag
    b.hi    .Lreject
.Lempty_reloc:
    cbnz    x14, .Lreject
    b       .Ltag

.Lnext:
    add     x5, x5, #56
    cmp     x5, x6
    b.lo    .Lphdr
    cbz     w9, .Lreject
    sub     x8, x8, x7
    mov     x11, #(32 << 20)
    cmp     x8, x11
    b.hi    .Lreject
    sub     x3, x3, x7
    ldrh    w11, [x0, #56]
    stp     x7, x8, [x2]                // Minimum and rounded span
    stp     x3, x4, [x2, #16]           // Entry offset and original phdr pointer
    str     x11, [x2, #32]              // u32 count and u32 reserved zero
    mov     x0, #0
    b       .Lreturn
.Lreject:
    mov     x0, #1
.Lreturn:
    add     sp, sp, #512
    ret

// Class indexed by d_tag: 0 forbidden, 1 inert, 2 must be zero, 3 DT_FLAGS.
.Ltag_classes:
    .byte 0,0,2,0,1,1,1,2     //  0.. 7 (DT_NULL handled above)
    .byte 2,2,1,1,0,0,0,0     //  8..15
    .byte 0,2,2,2,2,1,0,2     // 16..23
    .byte 0,0,0,0,0,0,3,0     // 24..31
    .byte 0,0,0,2,2,2         // 32..37
