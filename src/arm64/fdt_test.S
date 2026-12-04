#include "phase2_fdt_abi.inc"

// Return zero if every generated fixture has the expected parse result and table shape.
// On failure return the fixture name pointer for a compact EFI diagnostic.
    .text
    .p2align 2
    .globl k18_fdt_test
k18_fdt_test:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    adrp    x19, k18_fdt_fixture_table
    add     x19, x19, :lo12:k18_fdt_fixture_table
    mov     x20, x19
    // The parser contract requires the blob base to be 8-byte aligned.
    ldr     w9, [x20, #4]
    ldr     w11, [x20]
    add     x0, x19, x11
    add     x0, x0, #1
    mov     x1, x9
    adrp    x2, .Lfdt_workspace
    add     x2, x2, :lo12:.Lfdt_workspace
    bl      k18_fdt_validate
    cmp     w0, #K18_FDT_STATUS_ARGUMENT
    b.ne    .Lfail_unaligned
    // A wrapping blob range must be rejected before reading from the synthetic address.
    mov     x0, #-8
    mov     x1, #40
    adrp    x2, .Lfdt_workspace
    add     x2, x2, :lo12:.Lfdt_workspace
    bl      k18_fdt_validate
    cmp     w0, #K18_FDT_STATUS_ARGUMENT
    b.ne    .Lfail_blob_wrap
    // A wrapping workspace range must be rejected before writing through x2.
    ldr     w9, [x20, #4]
    ldr     w11, [x20]
    add     x0, x19, x11
    mov     x1, x9
    mov     x2, #-8
    bl      k18_fdt_validate
    cmp     w0, #K18_FDT_STATUS_ARGUMENT
    b.ne    .Lfail_workspace_wrap
    // An overlapping workspace must be rejected without changing the input header.
    ldr     w9, [x20, #4]
    ldr     w11, [x20]
    add     x0, x19, x11
    mov     x21, x0
    ldr     w22, [x21, #8]
    mov     x1, x9
    add     x2, x21, #8
    bl      k18_fdt_validate
    cmp     w0, #K18_FDT_STATUS_ARGUMENT
    b.ne    .Lfail_workspace_overlap
    ldr     w9, [x21, #8]
    cmp     w9, w22
    b.ne    .Lfail_overlap_write
.Lfixture_loop:
    ldr     w9, [x20, #4]
    cbz     w9, .Lall_passed
    ldr     w10, [x20, #8]
    ldr     w11, [x20]
    add     x0, x19, x11
    mov     x1, x9
    // The first fixture's sole compatibility-list padding byte is offset 0x67.
    // Keep this byte-level assertion separate from parser workspace checks.
    cmp     x20, x19
    b.ne    .Lfixture_input_checked
    ldrb    w12, [x0, #103]
    cbnz    w12, .Lfixture_fail
.Lfixture_input_checked:
    adrp    x2, .Lfdt_workspace
    add     x2, x2, :lo12:.Lfdt_workspace
    mov     x21, x0                  // immutable fixture blob
    mov     x22, x1                  // exact fixture byte count
    bl      k18_fdt_validate
    ldr     w9, [x20, #36]           // optional exact rejection status
    cbz     w9, .Lcheck_fixture_validity
    cmp     w0, w9
    b.ne    .Lfixture_fail
.Lcheck_fixture_validity:
    ldr     w10, [x20, #8]
    cmp     w0, #0                   // convert parser status to expected_valid
    cset    w11, eq
    cmp     w11, w10
    b.ne    .Lfail_parser_status
    cbz     w10, .Lnext_fixture
.Lexpect_ok:
    adrp    x9, .Lfdt_workspace
    add     x9, x9, :lo12:.Lfdt_workspace
    ldr     w10, [x9, #K18_FDT_WS_MAGIC]
    ldr     w11, =K18_FDT_MAGIC
    cmp     w10, w11
    b.ne    .Lfail_magic
    ldr     w10, [x9, #K18_FDT_WS_VERSION]
    cmp     w10, #K18_FDT_ABI_VERSION
    b.ne    .Lfail_version
    // Expected node/property/reservation/token/depth counts are fixture-table words 4..8.
    ldr     w10, [x9, #K18_FDT_WS_NODE_COUNT]
    ldr     w11, [x20, #16]
    cmp     w10, w11
    b.ne    .Lfail_node_count
    ldr     w10, [x9, #K18_FDT_WS_PROPERTY_COUNT]
    ldr     w11, [x20, #20]
    cmp     w10, w11
    b.ne    .Lfail_property_count
    ldr     w10, [x9, #K18_FDT_WS_RESERVATION_COUNT]
    ldr     w11, [x20, #24]
    cmp     w10, w11
    b.ne    .Lfail_reservation_count
    ldr     w10, [x9, #K18_FDT_WS_TOKEN_COUNT]
    ldr     w11, [x20, #28]
    cmp     w10, w11
    b.ne    .Lfail_token_count
    ldr     w10, [x9, #K18_FDT_WS_MAX_DEPTH]
    ldr     w11, [x20, #32]
    cmp     w10, w11
    b.ne    .Lfail_depth
    bl      .Lcheck_nodes
    cbnz    w0, .Lfail_nodes
    bl      .Lcheck_properties
    cbnz    w0, .Lfail_properties
    bl      .Lcheck_reservations
    cbnz    w0, .Lfail_reservations
.Lnext_fixture:
    add     x20, x20, #40
    b       .Lfixture_loop
.Lfixture_fail:
    ldr     w9, [x20, #12]
    add     x0, x19, x9
    b       .Ltest_return
.Lfail_parser_status:
    cbz     w0, .Lfixture_fail      // Name the invalid fixture that parsed successfully.
    cmp     w0, #8
    b.eq    .Lfail_property_name
    cmp     w0, #9
    b.eq    .Lfail_property_semantic
    cmp     w0, #10
    b.eq    .Lfail_property_duplicate
    cmp     w0, #11
    b.eq    .Lfail_property_padding
    adr     x0, .Lfdt_diag_parser_status
    b       .Ltest_return
.Lfail_property_name:      adr x0, .Lfdt_diag_property_name; b .Ltest_return
.Lfail_property_semantic:  adr x0, .Lfdt_diag_property_semantic; b .Ltest_return
.Lfail_property_duplicate: adr x0, .Lfdt_diag_property_duplicate; b .Ltest_return
.Lfail_property_padding:   adr x0, .Lfdt_diag_property_padding; b .Ltest_return
.Lfail_unaligned:          adr x0, .Lfdt_diag_unaligned; b .Ltest_return
.Lfail_blob_wrap:          adr x0, .Lfdt_diag_blob_wrap; b .Ltest_return
.Lfail_workspace_wrap:     adr x0, .Lfdt_diag_workspace_wrap; b .Ltest_return
.Lfail_workspace_overlap:  adr x0, .Lfdt_diag_workspace_overlap; b .Ltest_return
.Lfail_overlap_write:      adr x0, .Lfdt_diag_overlap_write; b .Ltest_return
.Lfail_magic:             adr x0, .Lfdt_diag_magic; b .Ltest_return
.Lfail_version:           adr x0, .Lfdt_diag_version; b .Ltest_return
.Lfail_node_count:        adr x0, .Lfdt_diag_node_count; b .Ltest_return
.Lfail_property_count:    adr x0, .Lfdt_diag_property_count; b .Ltest_return
.Lfail_reservation_count: adr x0, .Lfdt_diag_reservation_count; b .Ltest_return
.Lfail_token_count:       adr x0, .Lfdt_diag_token_count; b .Ltest_return
.Lfail_depth:             adr x0, .Lfdt_diag_depth; b .Ltest_return
.Lfail_nodes:             adr x0, .Lfdt_diag_nodes; b .Ltest_return
.Lfail_properties:        adr x0, .Lfdt_diag_properties; b .Ltest_return
.Lfail_reservations:      adr x0, .Lfdt_diag_reservations; b .Ltest_return
.Lall_passed:
    mov     x0, #0
.Ltest_return:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

// Check every node name span, parent/depth relation, and per-node property interval.
.Lcheck_nodes:
    stp     x19, x20, [sp, #-16]!
    adrp    x9, .Lfdt_workspace
    add     x9, x9, :lo12:.Lfdt_workspace
    ldr     w10, [x9, #K18_FDT_WS_NODE_COUNT]
    ldr     w11, [x9, #K18_FDT_WS_PROPERTY_COUNT]
    mov     w12, #K18_FDT_WS_HEADER_BYTES
    add     x12, x9, x12
    mov     x13, #0
.Lcheck_node_loop:
    cmp     x13, x10
    b.hs    .Lnodes_good
    mov     w14, #K18_FDT_NODE_BYTES
    madd    x15, x13, x14, x12
    ldr     w16, [x15, #K18_FDT_NODE_PARENT]
    ldr     w17, [x15, #K18_FDT_NODE_DEPTH]
    ldr     w18, [x15, #K18_FDT_NODE_NAME_OFFSET]
    ldr     w14, [x15, #K18_FDT_NODE_NAME_LENGTH]
    add     w19, w18, w14
    cmp     w19, w22
    b.hs    .Lnodes_bad
    ldrb    w19, [x21, x19]
    cbnz    w19, .Lnodes_bad
    mov     w19, #K18_FDT_NIL_NODE
    cmp     w16, w19
    b.eq    .Lroot_check
    cmp     w16, w10
    b.hs    .Lnodes_bad
    mov     w19, #K18_FDT_NODE_BYTES
    madd    x20, x16, x19, x12
    ldr     w19, [x20, #K18_FDT_NODE_DEPTH]
    add     w19, w19, #1
    cmp     w19, w17
    b.ne    .Lnodes_bad
    b       .Lnode_property_bounds
.Lroot_check:
    cbnz    w17, .Lnodes_bad
.Lnode_property_bounds:
    ldr     w19, [x15, #K18_FDT_NODE_FIRST_PROPERTY]
    ldr     w20, [x15, #K18_FDT_NODE_PROPERTY_COUNT]
    adds    w19, w19, w20
    b.cs    .Lnodes_bad
    cmp     w19, w11
    b.hi    .Lnodes_bad
    add     x13, x13, #1
    b       .Lcheck_node_loop
.Lnodes_good:
    mov     w0, #0
    ldp     x19, x20, [sp], #16
    ret
.Lnodes_bad:
    mov     w0, #1
    ldp     x19, x20, [sp], #16
    ret

// Check property owner, exact bounded value/name offsets, and terminated names.
.Lcheck_properties:
    adrp    x9, .Lfdt_workspace
    add     x9, x9, :lo12:.Lfdt_workspace
    ldr     w10, [x9, #K18_FDT_WS_PROPERTY_COUNT]
    ldr     w11, [x9, #K18_FDT_WS_NODE_COUNT]
    ldr     w12, [x9, #K18_FDT_WS_PROPERTIES_OFFSET]
    add     x12, x9, x12
    mov     x13, #0
.Lcheck_property_loop:
    cmp     x13, x10
    b.hs    .Lcheck_ok
    mov     w14, #K18_FDT_PROPERTY_BYTES
    madd    x15, x13, x14, x12
    ldr     w16, [x15, #K18_FDT_PROPERTY_NODE]
    cmp     w16, w11
    b.hs    .Lcheck_bad
    ldr     w16, [x15, #K18_FDT_PROPERTY_NAME_OFFSET]
    ldr     w17, [x15, #K18_FDT_PROPERTY_NAME_LENGTH]
    adds    w18, w16, w17
    b.cs    .Lcheck_bad
    cmp     w18, w22
    b.hs    .Lcheck_bad
    ldrb    w18, [x21, x18]
    cbnz    w18, .Lcheck_bad
    ldr     w16, [x15, #K18_FDT_PROPERTY_VALUE_OFFSET]
    ldr     w17, [x15, #K18_FDT_PROPERTY_LENGTH]
    adds    w18, w16, w17
    b.cs    .Lcheck_bad
    cmp     w18, w22
    b.hi    .Lcheck_bad
    add     x13, x13, #1
    b       .Lcheck_property_loop

.Lcheck_reservations:
    adrp    x9, .Lfdt_workspace
    add     x9, x9, :lo12:.Lfdt_workspace
    ldr     w10, [x9, #K18_FDT_WS_RESERVATION_COUNT]
    ldr     w11, [x9, #K18_FDT_WS_RESERVATIONS_OFFSET]
    add     x11, x9, x11
    mov     x12, #0
.Lcheck_reservation_loop:
    cmp     x12, x10
    b.hs    .Lcheck_ok
    mov     w13, #K18_FDT_RESERVATION_BYTES
    madd    x14, x12, x13, x11
    ldr     x15, [x14, #K18_FDT_RESERVATION_ADDRESS]
    ldr     x16, [x14, #K18_FDT_RESERVATION_LENGTH]
    adds    x17, x15, x16
    b.cs    .Lcheck_bad
    add     x12, x12, #1
    b       .Lcheck_reservation_loop
.Lcheck_ok:
    mov     w0, #0
    ret
.Lcheck_bad:
    mov     w0, #1
    ret

    .section .rdata,"dr"
.Lfdt_diag_parser_status:     .asciz "parser_status"
.Lfdt_diag_property_name:     .asciz "parser_property_name"
.Lfdt_diag_property_semantic: .asciz "parser_property_semantic"
.Lfdt_diag_property_duplicate: .asciz "parser_property_duplicate"
.Lfdt_diag_property_padding:  .asciz "parser_property_padding"
.Lfdt_diag_unaligned:         .asciz "parser_unaligned"
.Lfdt_diag_blob_wrap:         .asciz "parser_blob_wrap"
.Lfdt_diag_workspace_wrap:    .asciz "parser_workspace_wrap"
.Lfdt_diag_workspace_overlap:.asciz "parser_workspace_overlap"
.Lfdt_diag_overlap_write:     .asciz "parser_overlap_write"
.Lfdt_diag_magic:             .asciz "assert_magic"
.Lfdt_diag_version:           .asciz "assert_version"
.Lfdt_diag_node_count:        .asciz "assert_node_count"
.Lfdt_diag_property_count:    .asciz "assert_property_count"
.Lfdt_diag_reservation_count: .asciz "assert_reservation_count"
.Lfdt_diag_token_count:       .asciz "assert_token_count"
.Lfdt_diag_depth:             .asciz "assert_depth"
.Lfdt_diag_nodes:             .asciz "assert_nodes"
.Lfdt_diag_properties:        .asciz "assert_properties"
.Lfdt_diag_reservations:      .asciz "assert_reservations"

    .bss
    .p2align 4
.Lfdt_workspace:
    .zero K18_FDT_WORKSPACE_BYTES
    .include "fdt_fixtures.inc"
