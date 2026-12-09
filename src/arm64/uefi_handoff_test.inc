// SPDX-License-Identifier: Apache-2.0
// Included exclusively in fixture EFI images. No firmware-owned tables are written.
#ifdef K18_TEST_EL2
    .text
// x14 is the continuation; these probes leave the entry arguments and x30 intact.
test_inherit_el2:
    // Disable translation before toggling host extensions on this identity path.
    mrs     x12, SCTLR_EL2
    bic     x12, x12, #1
    bic     x12, x12, #4
    bic     x12, x12, #0x1000
    dsb     sy
    msr     SCTLR_EL2, x12
    isb
    mov     x12, #(1 << 31)
    msr     HCR_EL2, x12
    isb
    mrs     x13, SCTLR_EL1            // Seed the real guest SCTLR before enabling VHE.
    orr     x13, x13, #1
    orr     x13, x13, #4
    orr     x13, x13, #0x1000
    msr     SCTLR_EL1, x13
    orr     x12, x12, #(1 << 34)      // E2H, when implemented
    orr     x12, x12, #(1 << 27)      // TGE
    orr     x12, x12, #(1 << 12)      // DC
    orr     x12, x12, #(3 << 13)      // TWI/TWE
    orr     x12, x12, #1              // VM
    msr     HCR_EL2, x12
    isb
    mrs     x13, ID_AA64MMFR1_EL1
    ubfx    x13, x13, #8, #4          // VH != 0 supports the E2H fixture.
    cbz     x13, .Lcheck_inherited
    mrs     x13, HCR_EL2
    tbz     x13, #34, efi_return_trap
.Lcheck_inherited:
    mrs     x13, HCR_EL2
    mov     x12, #0x7001              // VM, DC, TWI and TWE must really be set.
    orr     x12, x12, #(1 << 27)
    and     x13, x13, x12
    cmp     x13, x12
    b.ne    efi_return_trap
    br      x14

test_check_el2:
    mrs     x12, CurrentEL
    cmp     x12, #8
    b.ne    efi_return_trap
    mrs     x12, HCR_EL2
    mov     x13, #(1 << 31)
    cmp     x12, x13
    b.ne    efi_return_trap
    mrs     x12, SCTLR_EL1
    mov     x13, #0x1005
    tst     x12, x13
    b.ne    efi_return_trap
    br      x14
#endif
#ifdef K18_TEST_STALE
#if K18_TEST_STALE != 1 && K18_TEST_STALE != 2
#error "K18_TEST_STALE is 1 (recover once) or 2 (exhaustion)"
#endif
    .text
test_announce:
    enter
    addr    x0, test_trace
    addr    x1, test_trace_hex
    bl      test_hex16
    addr    x0, .Lhalt_start
    addr    x1, test_start_hex
    bl      test_hex16
    addr    x0, .Lhalt_end
    addr    x1, test_end_hex
    bl      test_hex16
    addr    x1, test_message
    bl      print_line
    cbnz    x0, .Lfail
    leave

test_hex16:
    mov     x2, #16
.Lnibble:
    ror     x0, x0, #60
    and     w3, w0, #15
    add     w4, w3, #'0'
    add     w5, w3, #('a'-10)
    cmp     w3, #10
    csel    w4, w4, w5, lo
    strb    w4, [x1], #1
    subs    x2, x2, #1
    b.ne    .Lnibble
    ret

// x0=kind, x2=passed key, x3=actual status. Publish complete events to PoC
// before the count so a paused physical reader can trust every committed record.
test_record:
    enter
    addr    x4, test_trace
    ldr     x5, [x4, #8]
    cmp     x5, #16
    b.hs    efi_return_trap
    add     x6, x4, #16
    add     x6, x6, x5, lsl #5
    ldr     x1, [x19, #map_key]
    stp     x0, x1, [x6]
    stp     x2, x3, [x6, #16]
    mov     x0, x6
    mov     x1, #32
    bl      clean_range
    dsb     sy
    add     x5, x5, #1
    str     x5, [x4, #8]
    mov     x0, x4
    mov     x1, #16
    bl      clean_range
    dsb     sy
    leave

    .data
    .balign 8
test_trace:
    .ascii "K18EBST1"
    .quad 0
    .space 512
test_key_a:
    .quad 0
test_message:
    .ascii "K18 ARM EBS trace 0x"
test_trace_hex:
    .space 16
    .ascii " 0x"
test_start_hex:
    .space 16
    .ascii " 0x"
test_end_hex:
    .space 16
    .byte 0
#endif

#ifdef K18_TEST_FDT
#if K18_TEST_FDT < 1 || K18_TEST_FDT > 21
#error "unknown K18_TEST_FDT fixture"
#endif
    .text
// Substitute the private (count, table pointer) inputs to the normal scanner.
// For gap and adjacency cases, change only the loader's preliminary map copy.
// Every subsequent final GetMemoryMap still comes directly from boot services.
test_fdt_configuration:
    addr    x23, test_configuration
    mov     x24, #1
    addr    x9, dtb_guid
    ldp     x10, x11, [x9]
    stp     x10, x11, [x23]
    addr    x12, test_blob
    str     x12, [x23, #16]
#if K18_TEST_FDT == 1                 // No tables (QEMU profile only)
    mov     x24, #0
    mov     x23, #0
#elif K18_TEST_FDT == 2               // Duplicate DTB GUID
    stp     x10, x11, [x23, #24]
    str     x12, [x23, #40]
    mov     x24, #2
#elif K18_TEST_FDT == 4               // Unreadable header at an MMIO address
    mov     x9, #QEMU_VIRT_UART_BASE
    str     x9, [x23, #16]
#elif K18_TEST_FDT == 8               // Nonempty array with null pointer
    mov     x23, #0
#elif K18_TEST_FDT == 9               // Count * sizeof(EFI_CONFIGURATION_TABLE) wraps
    mov     x24, #-1
#elif K18_TEST_FDT == 10              // Config array outside virt RAM
    mov     x23, #0x50000000
#elif K18_TEST_FDT == 12              // A present GUID must have a usable VendorTable.
    str     xzr, [x23, #16]
#elif K18_TEST_FDT == 13              // Header exclusive end wraps
    mov     x9, #-16
    str     x9, [x23, #16]
#elif K18_TEST_FDT == 6 || K18_TEST_FDT == 14 || K18_TEST_FDT == 15 || K18_TEST_FDT == 16 || K18_TEST_FDT >= 17
    // Work only on the covering descriptor in the private preliminary map.
#if K18_TEST_FDT == 18
    mov     x12, x23                  // Configuration array straddles a page.
#endif
    ldr     x9, [x19, #map_base]
    ldr     x10, [x19, #map_len]
    add     x10, x9, x10
    ldr     x11, [x19, #map_stride]
.Lfind_blob:
    ldr     x13, [x9, #8]
    ldr     x14, [x9, #24]
    add     x15, x13, x14, lsl #12
    cmp     x12, x13
    b.lo    .Lskip_blob
    and     x16, x12, #-4096
    add     x16, x16, #8192
    cmp     x16, x15
    b.ls    .Lsplit_blob
.Lskip_blob:
    add     x9, x9, x11
    cmp     x9, x10
    b.lo    .Lfind_blob
    b       .Lfixture_error
.Lsplit_blob:
#if K18_TEST_FDT == 17
    mov     w14, #9                  // Preserve this case as a valid DTB source.
    str     w14, [x9]
    ldr     x14, [x9, #32]
    orr     x14, x14, #0x2000        // Capability only. Actual page remains readable.
    str     x14, [x9, #32]
#elif K18_TEST_FDT == 20 || K18_TEST_FDT == 21
#if K18_TEST_FDT == 20
    mov     w14, #7                  // Conventional memory is not a UEFI DTB table allocation.
#else
    mov     w14, #9                  // Positive control: UEFI ACPI reclaim type.
#endif
    str     w14, [x9]
#else
    and     x16, x12, #-4096
    add     x16, x16, #4096
#if K18_TEST_FDT != 6
    ldr     x14, [x19, #map_len]
    add     x14, x14, x11
    ldr     x17, [x19, #map_cap]
    cmp     x14, x17
    b.hi    .Lfixture_error
    str     x14, [x19, #map_len]
#if K18_TEST_FDT == 14 || K18_TEST_FDT == 15 || K18_TEST_FDT == 16 || K18_TEST_FDT == 18 || K18_TEST_FDT == 19
    mov     w14, #9                  // Adjacent DTB-source descriptors remain ACPI reclaim.
    str     w14, [x9]
    str     w14, [x10]
#else
    ldr     w14, [x9]
    str     w14, [x10]
#endif
    str     x16, [x10, #8]
    sub     x14, x15, x16
    lsr     x14, x14, #12
    str     x14, [x10, #24]
    ldr     x14, [x9, #32]
    str     x14, [x10, #32]
#endif
    sub     x14, x16, x13
    lsr     x14, x14, #12
    str     x14, [x9, #24]
#endif
#endif
    ret
#if K18_TEST_FDT == 6 || K18_TEST_FDT == 14 || K18_TEST_FDT == 15 || K18_TEST_FDT == 16 || K18_TEST_FDT >= 17
.Lfixture_error:
    addr    x9, msg_error              // A fixture setup failure is never an FDT rejection.
    str     x9, [x19, #diag]
    b       .Lfail
#endif
    .data
    .balign 8
#if K18_TEST_FDT == 18
    .balign 4096
    .space 4080
#endif
test_configuration:
    .space 48
#if K18_TEST_FDT == 6 || K18_TEST_FDT == 14 || K18_TEST_FDT == 17 || K18_TEST_FDT == 19
    .balign 4096
#if K18_TEST_FDT == 19
    .space 4080                       // The 40-byte header crosses the descriptor split.
#endif
#endif
test_blob:
#if K18_TEST_FDT == 3                 // Invalid magic
    .long 0
#else
    .byte 0xd0,0x0d,0xfe,0xed
#endif
#if K18_TEST_FDT == 5                 // Shorter than fixed header
    .byte 0,0,0,39
#elif K18_TEST_FDT == 11              // 256 KiB + 1
    .byte 0,4,0,1
#elif K18_TEST_FDT == 6 || K18_TEST_FDT == 14
    .byte 0,0,0x10,0x28
    .space 8184
#else                                 // Valid 40-byte envelope, no node parsing
    .byte 0,0,0,40
#endif
    .space 32
#if K18_TEST_FDT >= 17
    .space 8192                       // Back both pages used by the descriptor fixture.
#endif
#endif
