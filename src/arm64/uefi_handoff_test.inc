// Included exclusively in fixture EFI images. No firmware-owned tables are written.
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
#if K18_TEST_FDT < 1 || K18_TEST_FDT > 14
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
#elif K18_TEST_FDT == 6 || K18_TEST_FDT == 14
    // Keep the complete header in page one. Split its covering descriptor
    // at page two. The gap fixture omits the rest of that descriptor.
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
    add     x16, x12, #8192
    cmp     x16, x15
    b.ls    .Lsplit_blob
.Lskip_blob:
    add     x9, x9, x11
    cmp     x9, x10
    b.lo    .Lfind_blob
    b       .Lfixture_error
.Lsplit_blob:
    add     x16, x12, #4096
#if K18_TEST_FDT == 14
    ldr     x14, [x19, #map_len]
    add     x14, x14, x11
    ldr     x17, [x19, #map_cap]
    cmp     x14, x17
    b.hi    .Lfixture_error
    str     x14, [x19, #map_len]
    ldr     w14, [x9]
    str     w14, [x10]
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
    ret
#if K18_TEST_FDT == 6 || K18_TEST_FDT == 14
.Lfixture_error:
    addr    x9, msg_error              // A fixture setup failure is never an FDT rejection.
    str     x9, [x19, #diag]
    b       .Lfail
#endif
    .data
    .balign 8
test_configuration:
    .space 48
#if K18_TEST_FDT == 6 || K18_TEST_FDT == 14
    .balign 4096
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
#endif
