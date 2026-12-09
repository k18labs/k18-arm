// SPDX-License-Identifier: Apache-2.0
#include "boot_abi.inc"
#ifdef K18_CLOCK_TEST
#include "clock_test_abi.inc"
#endif

// UEFI 2.11 sections 4.3, 4.4, 9.1, 12.4, 13.4 and 13.5.
// AArch64 uses a 24-byte EFI_TABLE_HEADER and eight-byte dispatch slots.
    .equ ST_CONOUT, 64
    .equ ST_BOOT, 96
    .equ ST_COUNT, 104
    .equ ST_CONFIG, 112
    .equ BS_ALLOC_PAGES, 40
    .equ BS_FREE_PAGES, 48
    .equ BS_GET_MAP, 56
    .equ BS_HANDLE_PROTOCOL, 152
    .equ BS_EXIT, 232
    .equ FILE_OPEN, 8
    .equ FILE_CLOSE, 16
    .equ FILE_READ, 32
    .equ FILE_GET_INFO, 64
    .equ EFI_LOADER_CODE, 1
    .equ EFI_LOADER_DATA, 2
    .equ EFI_ACPI_RECLAIM_MEMORY, 9
    .equ MAP_INITIAL, 65536
    .equ MAP_MAX, 1048576
    .equ INFO_CAPACITY, 1024
    .equ LEDGER_LIMIT, 16
    .equ LOAD_ERROR, 0x8000000000000001
    .equ INVALID_PARAMETER, 0x8000000000000002
    .equ BUFFER_TOO_SMALL, 0x8000000000000005

// x19 = context, x20 = EFI system table, x21 = boot services,
// x22 = boot_info once allocated, x28 = original save frame. Internal failures
// unwind directly to x28. Firmware and the two external assembly APIs use AAPCS64.
    .equ image_handle, 0
    .equ console, 8
    .equ diag, 16
    .equ protocol, 24
    .equ root, 32
    .equ file, 40
    .equ file_data, 48
    .equ file_len, 56
    .equ io_len, 64
    .equ efi_base, 72
    .equ efi_len, 80
    .equ kernel_base, 88
    .equ map_base, 96
    .equ map_cap, 104
    .equ map_len, 112
    .equ map_key, 120
    .equ map_stride, 128
    .equ map_revision, 136
    .equ growths, 144
    .equ attempts, 152
    .equ owned_count, 160
    .equ owned, 176                  // (page base, page count); zero count = released
    .equ layout, owned + 16 * LEDGER_LIMIT
    .equ digest, layout + 40
    .equ info, digest + 32
    .equ message, info + INFO_CAPACITY
    .equ context_size, message + 256

    .macro addr reg, label
    adrp    \reg, \label
    add     \reg, \reg, :lo12:\label
    .endm
    .macro ptr reg, extent
    cbz     \reg, .Lfail
    tst     \reg, #7
    b.ne    .Lfail
    adds    xzr, \reg, #\extent
    b.cs    .Lfail
    .endm
    .macro function reg
    cbz     \reg, .Lfail
    tst     \reg, #3
    b.ne    .Lfail
    .endm
    .macro call_slot base, offset
    ldr     x16, [\base, #\offset]
    function x16
    blr     x16
    .endm
    .macro enter
    str     x30, [sp, #-16]!
    .endm
    .macro leave
    ldr     x30, [sp], #16
    ret
    .endm

    .text
    .balign 4
    .global efi_main
efi_main:
    stp     x29, x30, [sp, #-96]!
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x28, sp
    mov     x20, x1
    addr    x19, loader_context
    mov     x10, #context_size
    mov     x9, x19
.Linit:
    strb    wzr, [x9], #1
    subs    x10, x10, #1
    b.ne    .Linit
    str     x0, [x19, #image_handle]
    addr    x1, msg_error
    str     x1, [x19, #diag]
    ptr     x20, 120
    ldr     x9, [x20]
    ldr     x10, =0x5453595320494249   // EFI_SYSTEM_TABLE_SIGNATURE
    cmp     x9, x10
    b.ne    .Lfail
    ldr     w9, [x20, #12]
    cmp     w9, #120
    b.lo    .Lfail
    ldr     x9, [x20, #ST_CONOUT]
    ptr     x9, 16
    ldr     x10, [x9, #8]
    function x10
    str     x9, [x19, #console]
    cbz     x0, .Lfail
    ldr     x21, [x20, #ST_BOOT]
    ptr     x21, 240
    ldr     x9, [x21]
    ldr     x10, =0x56524553544f4f42   // EFI_BOOT_SERVICES_SIGNATURE
    cmp     x9, x10
    b.ne    .Lfail
    ldr     w9, [x21, #12]
    cmp     w9, #240
    b.lo    .Lfail
    .irp slot,BS_ALLOC_PAGES,BS_FREE_PAGES,BS_GET_MAP,BS_HANDLE_PROTOCOL,BS_EXIT
    ldr     x9, [x21, #\slot]
    function x9
    .endr
    mrs     x9, CurrentEL
    cmp     x9, #4
    b.eq    .Lsupported
    cmp     x9, #8
    b.ne    .Lfail
.Lsupported:
    addr    x1, msg_entry
    bl      print_line
    cbnz    x0, .Lfail
    bl      find_kernel_file
    bl      close_files
    cbnz    x0, .Lfail
    add     x0, x19, #digest
    ldp     x1, x2, [x19, #file_data]
    bl      arm_sha256_digest
    cbnz    x0, .Lfail
    addr    x0, kernel_pin
    add     x1, x19, #digest
    mov     x2, #32
    mov     w3, #0
.Lcompare:
    ldrb    w4, [x0], #1
    ldrb    w5, [x1]
    strb    wzr, [x1], #1
    eor     w4, w4, w5
    orr     w3, w3, w4
    subs    x2, x2, #1
    b.ne    .Lcompare
    cbnz    w3, .Lpin_failed
    addr    x1, msg_verified
    bl      print_line
    cbnz    x0, .Lfail
    bl      load_kernel_elf
    ldr     x0, [x19, #file_data]
    bl      release_pages
    cbnz    x0, .Lfail
    str     xzr, [x19, #file_data]
    addr    x1, msg_loaded
    bl      print_line
    cbnz    x0, .Lfail
    mov     x1, #EFI_LOADER_DATA
    mov     x2, #1
    bl      allocate_pages
    mov     x22, x0
    mov     x1, #BOOT_INFO_SIZE
    bl      zero_bytes
    ldr     x9, =BOOT_INFO_MAGIC
    str     x9, [x22, #MAGIC_OFFSET]
    mov     w9, #BOOT_INFO_VERSION
    mov     w10, #BOOT_INFO_SIZE
    stp     w9, w10, [x22, #VERSION_OFFSET]
    mov     w9, #QEMU_VIRT_PL011
    str     w9, [x22, #FLAGS_OFFSET]
    mov     x9, #QEMU_VIRT_UART_BASE
    str     x9, [x22, #UART_BASE_OFFSET]
    mov     w9, #PLATFORM_QEMU_VIRT
    mrs     x10, CurrentEL
    lsr     x10, x10, #2
    stp     w9, w10, [x22, #PLATFORM_ID_OFFSET]
    ldr     x9, [x19, #kernel_base]
    ldp     x10, x11, [x19, #(layout+8)]
    stp     x9, x10, [x22, #KERNEL_BASE_OFFSET]
    add     x11, x9, x11
    str     x11, [x22, #KERNEL_ENTRY_OFFSET]
    bl      wipe_metadata
    mov     x1, #EFI_LOADER_DATA
    mov     x2, #(KERNEL_STACK_SIZE >> 12)
    bl      allocate_pages
    mov     x1, #KERNEL_STACK_SIZE
    stp     x0, x1, [x22, #KERNEL_STACK_BASE_OFFSET]
    bl      zero_bytes
    mov     x1, #EFI_LOADER_DATA
    mov     x2, #(EXCEPTION_STACK_SIZE >> 12)
    bl      allocate_pages
    str     x0, [x22, #EXCEPTION_STACK_BASE_OFFSET]
    mov     x1, #EXCEPTION_STACK_SIZE
    bl      zero_bytes
    bl      copy_fdt_header_bounded
#ifdef K18_TEST_STALE
    bl      test_announce
    bl      acquire_final_memory_map   // Save real key A, then change the map.
    ldr     x9, [x19, #map_key]
    addr    x10, test_key_a
    str     x9, [x10]
    mov     x1, #EFI_LOADER_DATA
    mov     x2, #1
    bl      allocate_pages
#endif
    b       exit_services_retry

.Lpin_failed:
    addr    x1, msg_pin_failed
    b       .Lset_failure
.Lelf_failed:
    addr    x1, msg_elf_failed
.Lset_failure:
    str     x1, [x19, #diag]
.Lfail:
    ldr     x9, [x19, #attempts]
    cbnz    x9, efi_return_trap
    mov     sp, x28
    bl      close_files
    cbnz    x0, .Lcleanup_error
    b       .Lwipe
.Lcleanup_error:
    addr    x9, msg_error
    str     x9, [x19, #diag]
.Lwipe:
    bl      wipe_metadata
    ldr     x23, [x19, #owned_count]
.Lunwind:
    cbz     x23, .Ldiagnose
    sub     x23, x23, #1
    add     x9, x19, #owned
    add     x9, x9, x23, lsl #4
    ldp     x0, x1, [x9]
    cbz     x1, .Lunwind
    str     xzr, [x9, #8]
    ldr     x16, [x21, #BS_FREE_PAGES] // Checked before acquisition.
    blr     x16
    cbz     x0, .Lunwind
    addr    x9, msg_error
    str     x9, [x19, #diag]
    b       .Lunwind
.Ldiagnose:
    ldr     x0, [x19, #console]
    cbz     x0, .Lreturn_error
    ldr     x1, [x19, #diag]
    bl      print_line
    // OutputString failure still returns EFI_LOAD_ERROR.
.Lreturn_error:
    mov     x0, #LOAD_ERROR
    ldp     x19, x20, [sp, #16]
    ldp     x21, x22, [sp, #32]
    ldp     x23, x24, [sp, #48]
    ldp     x25, x26, [sp, #64]
    ldp     x27, x28, [sp, #80]
    ldp     x29, x30, [sp], #96
    ret

// Widen a bounded internal ASCII diagnostic into the private UTF-16 buffer.
print_line:
    add     x2, x19, #message
    mov     x3, #125
.Lwiden:
    ldrb    w4, [x1], #1
    cbz     w4, .Lnewline
    strh    w4, [x2], #2
    subs    x3, x3, #1
    b.ne    .Lwiden
    mov     x0, #LOAD_ERROR
    ret
.Lnewline:
    mov     w4, #13
    strh    w4, [x2], #2
    mov     w4, #10
    strh    w4, [x2], #2
    strh    wzr, [x2]
    ldr     x0, [x19, #console]
    add     x1, x19, #message
    ldr     x16, [x0, #8]             // Console validated before being recorded.
    br      x16

// AnyPages, memory type x1, count x2. Record each success before checking
// its physical range. Internal helpers preserve x23-x28 unless noted.
allocate_pages:
    enter
    ldr     x10, [x19, #owned_count]
    cmp     x10, #LEDGER_LIMIT
    b.hs    .Lfail
    add     x3, x19, #owned
    add     x3, x3, x10, lsl #4
    stp     xzr, x2, [x3]
    mov     x0, #0
    call_slot x21, BS_ALLOC_PAGES
    cbnz    x0, .Lfail
    ldr     x10, [x19, #owned_count]
    add     x11, x10, #1
    str     x11, [x19, #owned_count]
    add     x9, x19, #owned
    add     x9, x9, x10, lsl #4
    ldp     x0, x1, [x9]
    cbz     x0, .Lfail
    tst     x0, #4095
    b.ne    .Lfail
    adds    xzr, x0, x1, lsl #12
    b.cs    .Lfail
    leave

release_pages:
    ldr     x10, [x19, #owned_count]
    add     x9, x19, #owned
.Llookup:
    cbz     x10, .Lfail
    ldp     x11, x1, [x9], #16
    sub     x10, x10, #1
    cbz     x1, .Llookup
    cmp     x0, x11
    b.ne    .Llookup
    stur    xzr, [x9, #-8]
    ldr     x16, [x21, #BS_FREE_PAGES]
    br      x16

wipe_metadata:
    str     xzr, [x19, #protocol]
    stp     xzr, xzr, [x19, #file_len]
    add     x0, x19, #layout
    mov     x1, #(40 + 32 + INFO_CAPACITY)
zero_bytes:
    cbz     x1, .Lzero_done
.Lzero:
    strb    wzr, [x0], #1
    subs    x1, x1, #1
    b.ne    .Lzero
.Lzero_done:
    ret

// x0 = destination, x1 = source, x2 = bounded byte count. The PHDR table
// and FDT are allowed unaligned file offsets.
copy_bytes:
    cbz     x2, .Lcopy_done
.Lcopy:
    ldrb    w9, [x1], #1
    strb    w9, [x0], #1
    subs    x2, x2, #1
    b.ne    .Lcopy
.Lcopy_done:
    ret
    .ltorg

find_kernel_file:
    enter
    ldr     x0, [x19, #image_handle]
    addr    x1, loaded_image_guid
    bl      handle_protocol
    ptr     x0, 80
    ldr     w9, [x0]
    cmp     w9, #0x1000
    b.lo    .Lfail
    ldp     x9, x10, [x0, #64]        // LoadedImage.ImageBase, ImageSize
    cbz     x9, .Lfail
    tst     x9, #4095
    b.ne    .Lfail
    adds    x11, x9, x10
    b.cs    .Lfail
    addr    x12, efi_main
    cmp     x12, x9
    b.lo    .Lfail
    cmp     x12, x11
    b.hs    .Lfail
    cmp     x19, x9
    b.lo    .Lfail
    add     x12, x19, #context_size
    cmp     x12, x11
    b.hi    .Lfail
    stp     x9, x10, [x19, #efi_base]
    ldr     x0, [x0, #24]             // LoadedImage.DeviceHandle
    cbz     x0, .Lfail
    addr    x1, filesystem_guid
    bl      handle_protocol
    ptr     x0, 16
    ldr     x9, [x0]
    cmp     x9, #0x10000
    b.lo    .Lfail
    add     x1, x19, #protocol        // Publish ownership only on success.
    str     xzr, [x1]
    call_slot x0, 8                   // SimpleFileSystem.OpenVolume
    cbnz    x0, .Lfail
    ldr     x0, [x19, #protocol]
    bl      validate_file_handle
    str     x0, [x19, #root]
    ldr     x9, [x0]                    // EFI_FILE_PROTOCOL.Revision
    cmp     x9, #0x10000
    b.lo    .Lfail
    add     x1, x19, #protocol
    str     xzr, [x1]
    addr    x2, kernel_name
    mov     x3, #1                    // EFI_FILE_MODE_READ
    mov     x4, #0
    call_slot x0, FILE_OPEN
    cbnz    x0, .Lfail
    ldr     x0, [x19, #protocol]
    bl      validate_file_handle
    str     x0, [x19, #file]
    ldr     x9, [x0]
    cmp     x9, #0x10000
    b.lo    .Lfail
    addr    x1, file_info_guid
    mov     x9, #INFO_CAPACITY
    str     x9, [x19, #io_len]
    add     x2, x19, #io_len
    add     x3, x19, #info
    call_slot x0, FILE_GET_INFO
    cbnz    x0, .Lfail
    ldr     x9, [x19, #io_len]
    cmp     x9, #82                    // Fixed 80 bytes + one CHAR16 NUL.
    b.lo    .Lfail
    cmp     x9, #INFO_CAPACITY
    b.hi    .Lfail
    add     x10, x19, #info
    ldp     x11, x23, [x10]            // EFI_FILE_INFO.Size, FileSize
    cmp     x11, x9
    b.ne    .Lfail
    tbnz    x11, #0, .Lfail
    add     x11, x10, x11
    ldurh   w11, [x11, #-2]
    cbnz    w11, .Lfail
    ldr     x9, [x10, #72]            // Attribute
    tbnz    x9, #4, .Lfail            // EFI_FILE_DIRECTORY
    cbz     x23, .Lfail
    mov     x9, #(16 << 20)
    cmp     x23, x9
    b.hi    .Lfail
    str     x23, [x19, #file_len]
    add     x2, x23, #4095
    lsr     x2, x2, #12
    mov     x1, #EFI_LOADER_DATA
    bl      allocate_pages
    str     x0, [x19, #file_data]
    mov     x2, x0
    ldr     x0, [x19, #file]
    add     x1, x19, #io_len
    str     x23, [x1]
    call_slot x0, FILE_READ
    cbnz    x0, .Lfail
    ldr     x9, [x19, #io_len]
    cmp     x9, x23
    b.ne    .Lfail
    ldr     x0, [x19, #file]
    mov     x9, #1
    add     x1, x19, #io_len
    str     x9, [x1]
    add     x2, x19, #info
    call_slot x0, FILE_READ
    cbnz    x0, .Lfail
    ldr     x9, [x19, #io_len]
    cbnz    x9, .Lfail
    leave

handle_protocol:
    enter
    add     x2, x19, #protocol
    str     xzr, [x2]
    call_slot x21, BS_HANDLE_PROTOCOL
    cbnz    x0, .Lfail
    ldr     x0, [x19, #protocol]
    leave

validate_file_handle:
    ptr     x0, 72
    ldr     x9, [x0, #FILE_CLOSE]
    function x9
    ret

close_files:
    enter
    add     x0, x19, #file
    bl      close_one
    str     x0, [sp, #8]
    add     x0, x19, #root
    bl      close_one
    ldr     x9, [sp, #8]
    orr     x0, x0, x9
    leave
close_one:
    ldr     x9, [x0]
    str     xzr, [x0]
    mov     x0, x9
    cbz     x0, .Lclosed
    ldr     x16, [x0, #FILE_CLOSE]
    br      x16
.Lclosed:
    ret

load_kernel_elf:
    enter
    ldp     x0, x1, [x19, #file_data]
    add     x2, x19, #layout
    bl      k18_elf_validate
    cbnz    x0, .Lelf_failed
    ldr     x24, [x19, #(layout+8)]
    lsr     x2, x24, #12
    mov     x1, #EFI_LOADER_CODE
    bl      allocate_pages
    str     x0, [x19, #kernel_base]
    mov     x1, x24
    bl      zero_bytes                 // Zero holes, page padding and all BSS tails.
    ldr     x23, [x19, #(layout+24)]
    ldr     w24, [x19, #(layout+32)]
.Lsegment:
    ldr     w9, [x23]
    cmp     w9, #1                    // PT_LOAD
    b.ne    .Lnext_segment
    ldr     x2, [x23, #32]
    cbz     x2, .Lnext_segment       // Empty loads need not lie inside the span.
    ldr     x0, [x23, #16]
    ldr     x9, [x19, #layout]
    sub     x0, x0, x9
    ldr     x9, [x19, #kernel_base]
    add     x0, x9, x0
    ldr     x1, [x23, #8]
    ldr     x9, [x19, #file_data]
    add     x1, x9, x1
    bl      copy_bytes                // Immutable file and validated nonwrapping extents.
.Lnext_segment:
    add     x23, x23, #56
    subs    w24, w24, #1
    b.ne    .Lsegment
    ldr     x0, [x19, #kernel_base]
    ldr     x1, [x19, #(layout+8)]
    bl      clean_range
    dsb     sy
    ldr     x0, [x19, #kernel_base]
    ldr     x1, [x19, #(layout+8)]
    mrs     x9, CTR_EL0
    and     x9, x9, #15               // IminLine
    mov     x10, #4
    lsl     x10, x10, x9
    add     x11, x0, x1
    sub     x9, x10, #1
    bic     x0, x0, x9
.Licache:
    ic      ivau, x0
    add     x0, x0, x10
    cmp     x0, x11
    b.lo    .Licache
    dsb     sy
    isb
    leave

// Clean [x0,x0+x1) to PoC. Callers supply a checked non-wrapping range.
clean_range:
    cbz     x1, .Lclean_done
    mrs     x9, CTR_EL0
    ubfx    x9, x9, #16, #4           // DminLine
    mov     x10, #4
    lsl     x10, x10, x9
    add     x11, x0, x1
    sub     x9, x10, #1
    bic     x0, x0, x9
.Ldcache:
    dc      cvac, x0
    adds    x0, x0, x10
    b.cs    .Lclean_done
    cmp     x0, x11
    b.lo    .Ldcache
.Lclean_done:
    ret

// Also used for the preliminary FDT map. All allocations change the key.
acquire_final_memory_map:
    enter
    ldr     x9, [x19, #map_cap]
    cbnz    x9, .Lget_map
    mov     x9, #MAP_INITIAL
.Lallocate_map:
    str     x9, [x19, #map_cap]
    add     x2, x9, #4095
    lsr     x2, x2, #12
    mov     x1, #EFI_LOADER_DATA
    bl      allocate_pages
    ldr     x9, [x19, #map_base]
    str     x0, [x19, #map_base]
    cbz     x9, .Lget_map
    ldr     x10, [x19, #attempts]
    cbnz    x10, .Lget_map             // Old map pages remain loader data after attempt.
    mov     x0, x9
    bl      release_pages
    cbnz    x0, .Lfail
.Lget_map:
    ldr     x9, [x19, #map_cap]
    str     x9, [x19, #map_len]
    add     x0, x19, #map_len
    ldr     x1, [x19, #map_base]
    add     x2, x19, #map_key
    add     x3, x19, #map_stride
    add     x4, x19, #map_revision
#if K18_TEST_FDT == 15
    mov     x0, xzr                   // Force real EFI_INVALID_PARAMETER on preliminary map.
#endif
    call_slot x21, BS_GET_MAP
    cbz     x0, .Lmap_ok
    ldr     x9, =BUFFER_TOO_SMALL
    cmp     x0, x9
    b.ne    .Lfail
    ldr     x9, [x19, #growths]
    cmp     x9, #5
    b.hs    .Lfail
    add     x9, x9, #1
    str     x9, [x19, #growths]
    ldr     x10, [x19, #map_cap]
    cmp     x10, #MAP_MAX
    b.hs    .Lfail
    ldr     x9, [x19, #map_len]
    cmp     x9, #MAP_MAX
    b.hi    .Lfail
    cmp     x9, x10
    b.ls    .Lfail
    add     x9, x9, #MAP_INITIAL      // Both operands bounded at 1 MiB.
    lsl     x10, x10, #1
    cmp     x9, x10
    csel    x9, x9, x10, hi
    mov     x10, #MAP_MAX
    cmp     x9, x10
    csel    x9, x9, x10, lo
    b       .Lallocate_map
.Lmap_ok:
    ldp     x9, x10, [x19, #map_base] // Allocation is checked page-aligned and non-null.
    ldr     x11, [x19, #map_len]
    cbz     x11, .Lfail
    cmp     x11, x10
    b.hi    .Lfail
    ldr     x12, [x19, #map_stride]
    cmp     x12, #40
    b.lo    .Lfail
    udiv    x13, x11, x12
    msub    x13, x13, x12, x11
    cbnz    x13, .Lfail
    ldr     w13, [x19, #map_revision]
    cmp     w13, #1
    b.ne    .Lfail
#ifdef K18_TEST_STALE
    mov     x0, #1
    mov     x2, #0
    mov     x3, #0
    bl      test_record
#endif
    leave

copy_fdt_header_bounded:
    enter
    bl      acquire_final_memory_map
    ldp     x24, x23, [x20, #ST_COUNT]
#ifdef K18_TEST_FDT
    bl      test_fdt_configuration
#endif
    cbz     x24, .Lfdt_done           // This image selects only QEMU virt.
    cbz     x23, .Lfdt_invalid
    tst     x23, #7
    b.ne    .Lfdt_invalid
    mov     x9, #24
    umulh   x10, x24, x9
    cbnz    x10, .Lfdt_invalid
    mul     x1, x24, x9
    mov     x0, x23
    mov     x2, #0                    // The array can span adjacent RAM descriptors.
    bl      readable_range            // Prove the entire config array before reading any GUID.
    cbnz    x0, .Lfdt_invalid
    mov     x25, #0
    addr    x10, dtb_guid
    ldp     x11, x12, [x10]
.Lconfig:
    ldp     x9, x10, [x23]
    cmp     x9, x11
    ccmp    x10, x12, #0, eq
    b.ne    .Lnext_config
    cbnz    x25, .Lfdt_invalid        // Duplicate DTB GUID.
    ldr     x25, [x23, #16]
    cbz     x25, .Lfdt_invalid
.Lnext_config:
    add     x23, x23, #24
    subs    x24, x24, #1
    b.ne    .Lconfig
    cbz     x25, .Lfdt_done
    mov     x0, x25
    mov     x1, #40
    mov     x2, #2                    // A DTB configuration-table source must be ACPI reclaim memory.
    bl      readable_range
    cbnz    x0, .Lfdt_invalid
    ldr     w9, [x25]                 // Big-endian flattened device tree header.
    rev     w9, w9
    mov     w10, #0xfeed
    movk    w10, #0xd00d, lsl #16
    cmp     w9, w10
    b.ne    .Lfdt_invalid
    ldr     w27, [x25, #4]
    rev     w27, w27
    cmp     w27, #40
    b.lo    .Lfdt_invalid
    cmp     w27, #(256 << 10)
    b.hi    .Lfdt_invalid
    mov     x0, x25
    mov     x1, x27
    mov     x2, #2
    bl      readable_range
    cbnz    x0, .Lfdt_invalid
    add     x2, x27, #4095
    lsr     x2, x2, #12
    mov     x1, #EFI_LOADER_DATA
#if K18_TEST_FDT == 16
    mov     x2, #(1 << 18)            // Force real allocation failure (1 GiB on 256 MiB virt).
#endif
    bl      allocate_pages
    stp     x0, x27, [x22, #FDT_OFFSET]
    mov     x1, x25
    mov     x2, x27
    bl      copy_bytes
    ldr     w9, [x22, #FLAGS_OFFSET]
    orr     w9, w9, #FDT_VALID
    str     w9, [x22, #FLAGS_OFFSET]
.Lfdt_done:
    leave
.Lfdt_invalid:
    addr    x1, msg_fdt_failed
    b       .Lset_failure

// Cover [x0,x0+x1) with readable memory. x2=1 requires one descriptor;
// x2=2 requires only EFI_ACPI_RECLAIM_MEMORY (adjacent descriptors are okay).
// Maps need not be sorted. Scan every descriptor at each covered boundary,
// including overlaps, so an overlapping non-RAM entry rejects.
readable_range:
    cbz     x0, .Lunreadable
    adds    x3, x0, x1
    b.cs    .Lunreadable
    mov     x4, x0                     // First address not yet proved readable.
    ldr     x7, [x19, #map_stride]
.Lcover:
    ldr     x5, [x19, #map_base]
    ldr     x6, [x19, #map_len]
    add     x6, x5, x6
    mov     x8, x4
.Ldescriptor:
    ldr     x9, [x5, #8]              // PhysicalStart
    tst     x9, #4095
    b.ne    .Lfail                    // Corrupt map metadata is a loader failure.
    ldr     x10, [x5, #24]            // NumberOfPages
    cbz     x10, .Lfail
    lsr     x11, x10, #52
    cbnz    x11, .Lfail
    adds    x10, x9, x10, lsl #12
    b.cs    .Lfail
    cmp     x9, x3
    b.hs    .Lnext_descriptor
    cmp     x10, x4
    b.ls    .Lnext_descriptor
    ldr     w11, [x5]
    cmp     x2, #2
    b.ne    .Lreadable_type
    cmp     w11, #EFI_ACPI_RECLAIM_MEMORY
    b.ne    .Lunreadable
    b       .Lram
.Lreadable_type:
    sub     w12, w11, #1               // Loader, boot/runtime services and conventional RAM.
    cmp     w12, #6
    b.ls    .Lram
    sub     w12, w11, #9               // ACPI reclaim and ACPI NVS.
    cmp     w12, #1
    b.hi    .Lunreadable
.Lram:
    cmp     x9, x4
    b.hi    .Lnext_descriptor
    cmp     x10, x8
    csel    x8, x10, x8, hi
.Lnext_descriptor:
    add     x5, x5, x7
    cmp     x5, x6
    b.lo    .Ldescriptor
    cmp     x8, x3
    b.hs    .Lreadable
    cmp     x2, #1
    b.eq    .Lunreadable
    cmp     x8, x4
    b.ls    .Lunreadable               // No descriptor covers the next byte.
    mov     x4, x8
    b       .Lcover
.Lreadable:
    // GetMemoryMap attributes describe capabilities. Ask the active translation
    // regime whether each touched page is currently readable and identity mapped.
    mrs     x5, PAR_EL1
    mrs     x6, CurrentEL
    and     x4, x0, #-4096
.Lprobe_page:
    cmp     x6, #8
    b.eq    .Lprobe_el2
    at      s1e1r, x4
    b       .Lprobe_result
.Lprobe_el2:
    at      s1e2r, x4
.Lprobe_result:
    isb
    mrs     x7, PAR_EL1
    tbnz    x7, #0, .Lprobe_failed
    ubfx    x7, x7, #12, #36         // QEMU virt uses physical addresses below 48 bits.
    cmp     x7, x4, lsr #12
    b.ne    .Lprobe_failed
    adds    x4, x4, #4096
    b.cs    .Lprobe_done
    cmp     x4, x3
    b.lo    .Lprobe_page
.Lprobe_done:
    msr     PAR_EL1, x5
    mov     x0, #0
    ret
.Lprobe_failed:
    msr     PAR_EL1, x5
.Lunreadable:
    mov     x0, #1
    ret

exit_services_retry:
    bl      acquire_final_memory_map
    ldr     x9, [x19, #map_base]
    ldr     x10, [x19, #map_len]
    stp     x9, x10, [x22, #MEMORY_MAP_OFFSET]
    ldr     x9, [x19, #map_stride]
    str     x9, [x22, #DESCRIPTOR_BYTES_OFFSET]
    ldr     w9, [x19, #map_revision]
    str     w9, [x22, #DESCRIPTOR_VERSION_OFFSET]
    ldr     x1, [x19, #map_key]
    ldr     x9, [x19, #attempts]
#ifdef K18_TEST_STALE
    addr    x10, test_key_a
    ldr     x10, [x10]
    cmp     x10, x1
    b.eq    .Lfail                    // Test setup failed; never manufacture a status.
#if K18_TEST_STALE == 1
    cmp     x9, #0
    csel    x1, x10, x1, eq
#else
    mov     x1, x10
#endif
    mov     x23, x1
#endif
    add     x9, x9, #1
    str     x9, [x19, #attempts]       // From here, every failure goes to the local halt.
    ldr     x0, [x19, #image_handle]
    call_slot x21, BS_EXIT
#ifdef K18_TEST_STALE
    mov     x24, x0
    mov     x3, x0
    mov     x0, #2
    mov     x2, x23
    bl      test_record
    mov     x0, x24
#endif
    cbz     x0, enter_kernel
    ldr     x9, =INVALID_PARAMETER
    cmp     x0, x9
    b.ne    efi_return_trap
    ldr     x9, [x19, #attempts]
    cmp     x9, #5
    b.lo    exit_services_retry
efi_return_trap:
    msr     DAIFSet, #15
.Lhalt_start:
    wfe
    b       .Lhalt_start
.Lhalt_end:

enter_kernel:
    msr     DAIFSet, #15
    ldp     x0, x1, [x19, #efi_base]
    bl      clean_range
    ldp     x0, x1, [x22, #KERNEL_BASE_OFFSET]
    bl      clean_range
    ldp     x0, x1, [x22, #MEMORY_MAP_OFFSET]
    bl      clean_range
    mov     x0, x22
    mov     x1, #BOOT_INFO_SIZE
    bl      clean_range
    ldp     x0, x1, [x22, #FDT_OFFSET]
    bl      clean_range
    ldp     x0, x1, [x22, #KERNEL_STACK_BASE_OFFSET]
    bl      clean_range
    ldr     x0, [x22, #EXCEPTION_STACK_BASE_OFFSET]
    mov     x1, #EXCEPTION_STACK_SIZE
    bl      clean_range
    dsb     sy
    isb
    // All remaining operands are in registers before disabling translation.
    mov     x0, x22
    ldr     x9, [x22, #KERNEL_ENTRY_OFFSET]
    ldp     x10, x11, [x22, #KERNEL_STACK_BASE_OFFSET]
    add     x10, x10, x11
    mov     x11, #0x3c5               // DAIF masked, EL1h.
    addr    x30, efi_return_trap
    mrs     x12, CurrentEL
    cmp     x12, #8
    b.eq    .Lfrom_el2
    msr     ELR_EL1, x9
    msr     SPSR_EL1, x11
    msr     SPSel, #1
    mov     sp, x10
    mrs     x12, SCTLR_EL1
    bic     x12, x12, #1
    bic     x12, x12, #4
    bic     x12, x12, #0x1000
    dsb     sy
    msr     SCTLR_EL1, x12
    isb
    b       .Lscrub
.Lfrom_el2:
#ifdef K18_TEST_EL2
    adr     x14, .Lseeded
    b       test_inherit_el2
.Lseeded:
#endif
    // Leave firmware's translation regime before changing host extensions.
    mrs     x12, SCTLR_EL2
    bic     x12, x12, #1
    bic     x12, x12, #4
    bic     x12, x12, #0x1000
    dsb     sy
    msr     SCTLR_EL2, x12
    isb
    // Set an explicit non-host AArch64 EL1 regime. DC can force stage two
    // even with VM clear; TWI/TWE trap waits and E2H aliases EL1 registers.
    mov     x12, #(1 << 31)           // RW=1; remaining HCR controls clear.
    msr     HCR_EL2, x12
    isb
#ifdef K18_CLOCK_TEST
    adrp    x13, k18_clock_test_hcr_snapshot
    add     x13, x13, :lo12:k18_clock_test_hcr_snapshot
    str     x12, [x13]
#endif
    mrs     x12, SCTLR_EL1
    bic     x12, x12, #1
    bic     x12, x12, #4
    bic     x12, x12, #0x1000
    bic     x12, x12, #(1 << 25)      // Little-endian EL1.
    msr     SCTLR_EL1, x12
    isb
#ifdef K18_CLOCK_TEST_TRAP
    // This test-only path deliberately withholds EL1PCTEN and catches the
    // resulting lower-EL system-register trap in an EL2 RAM-record vector.
    adrp    x13, k18_clock_el2_vectors
    add     x13, x13, :lo12:k18_clock_el2_vectors
    msr     VBAR_EL2, x13
    isb
#endif
    mrs     x12, CNTHCTL_EL2
#ifdef K18_CLOCK_TEST_TRAP
    bic     x12, x12, #1              // Deliberate negative test only.
#else
    orr     x12, x12, #1              // EL1PCTEN; preserve all other controls.
#endif
    msr     CNTHCTL_EL2, x12
#ifdef K18_CLOCK_TEST
    adrp    x13, k18_clock_test_cnthctl_snapshot
    add     x13, x13, :lo12:k18_clock_test_cnthctl_snapshot
    str     x12, [x13]
#endif
    msr     SP_EL1, x10
    msr     ELR_EL2, x9
    msr     SPSR_EL2, x11
.Lscrub:
#ifdef K18_TEST_EL2
    adr     x14, .Lchecked
    b       test_check_el2
.Lchecked:
#endif
    .irp n,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29
    mov     x\n, xzr
    .endr
#ifdef K18_CLOCK_TEST
    // Pass the value captured immediately before ERET in x1. The test kernel
    // snapshots it with a no-call hook before entering Task 6's fixture.
    adrp    x1, k18_clock_test_cnthctl_snapshot
    add     x1, x1, :lo12:k18_clock_test_cnthctl_snapshot
    ldr     x1, [x1]
    adrp    x2, k18_clock_test_hcr_snapshot
    add     x2, x2, :lo12:k18_clock_test_hcr_snapshot
    ldr     x2, [x2]
#endif
    eret
    .ltorg

#ifdef K18_CLOCK_TEST_TRAP
// EL2 lower-EL AArch64 synchronous exception slot (VBAR_EL2 + 0x400).
// This handler is only linked into a Task 7 test EFI image.
    .balign 2048
    .global k18_clock_el2_vectors
k18_clock_el2_vectors:
    .irp n,0,1,2,3,4,5,6,7
    .balign 128
    mov     x16, #\n
    b       .Lclock_el2_unexpected
    .endr
    .balign 128
    mov     x16, #8
    b       .Lclock_el2_sync
    .irp n,9,10,11,12,13,14,15
    .balign 128
    mov     x16, #\n
    b       .Lclock_el2_unexpected
    .endr

.Lclock_el2_sync:
    msr     DAIFSet, #15
    // x9 is seeded by the test-only k18_clock_read immediately before MRS.
    ldr     x10, =CLOCK_EL2_FAULT_BUSY
    str     x10, [x9, #0]
    str     x16, [x9, #8]
    mrs     x10, ESR_EL2
    str     x10, [x9, #16]
    mrs     x10, ELR_EL2
    str     x10, [x9, #24]
    mrs     x10, FAR_EL2
    str     x10, [x9, #32]
    mrs     x10, SPSR_EL2
    str     x10, [x9, #40]
    ldr     x10, =CLOCK_EL2_FAULT_MAGIC
    str     x10, [x9, #0]
    mrs     x10, CTR_EL0
    ubfx    x10, x10, #16, #4
    mov     x11, #4
    lsl     x11, x11, x10
    sub     x12, x11, #1
    bic     x13, x9, x12
    add     x14, x9, #CLOCK_EL2_FAULT_RECORD_BYTES
.Lclock_el2_clean:
    dc      cvac, x13
    add     x13, x13, x11
    cmp     x13, x14
    b.lo    .Lclock_el2_clean
    dsb     sy
.Lclock_el2_halt:
    wfe
    b       .Lclock_el2_halt
.Lclock_el2_unexpected:
    msr     DAIFSet, #15
    dsb     sy
.Lclock_el2_unexpected_halt:
    wfe
    b       .Lclock_el2_unexpected_halt
#endif

#if defined(K18_TEST_FDT) || defined(K18_TEST_STALE) || defined(K18_TEST_EL2)
#include "uefi_handoff_test.inc"
#endif

    .section .rdata,"dr"
    .balign 8
loaded_image_guid:
    .long 0x5b1b31a1
    .short 0x9562,0x11d2
    .byte 0x8e,0x3f,0x00,0xa0,0xc9,0x69,0x72,0x3b
filesystem_guid:
    .long 0x964e5b22
    .short 0x6459,0x11d2
    .byte 0x8e,0x39,0x00,0xa0,0xc9,0x69,0x72,0x3b
file_info_guid:
    .long 0x09576e92
    .short 0x6d3f,0x11d2
    .byte 0x8e,0x39,0x00,0xa0,0xc9,0x69,0x72,0x3b
dtb_guid:
    .long 0xb1b621d5
    .short 0xf19c,0x41a5
    .byte 0x83,0x0b,0xd9,0x15,0x2c,0x69,0xaa,0xe0
kernel_name:
    .short 92,75,69,82,78,69,76,46,69,76,70,0
kernel_pin:
#include "kernel_pin.inc"
msg_entry:       .asciz "K18 ARM UEFI entry"
msg_verified:    .asciz "K18 ARM kernel SHA-256 pin verified"
msg_loaded:      .asciz "K18 ARM kernel ELF loaded"
msg_pin_failed:  .asciz "K18 ARM kernel SHA-256 pin mismatch"
msg_elf_failed:  .asciz "K18 ARM kernel ELF rejected"
msg_fdt_failed:  .asciz "K18 ARM FDT rejected"
msg_error:       .asciz "K18 ARM loader error"

    .bss
    .balign 8
loader_context:
    .space context_size
#ifdef K18_CLOCK_TEST
    .balign 8
    .global k18_clock_test_hcr_snapshot
k18_clock_test_hcr_snapshot:
    .space 8
    .balign 8
    .global k18_clock_test_cnthctl_snapshot
k18_clock_test_cnthctl_snapshot:
    .space 8
#endif
