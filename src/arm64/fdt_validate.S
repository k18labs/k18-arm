// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
#include "phase2_fdt_abi.inc"

// k18_fdt_validate(x0=blob, x1=exact bytes, x2=workspace) -> x0=status.
// The workspace is caller-owned, fixed-size, and written only after input bounds checks.
    .text
    .p2align 2
    .globl k18_fdt_validate
k18_fdt_validate:
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    cbz     x19, .Larg
    cbz     x21, .Larg
    tst     x19, #7
    b.ne    .Larg
    movz    w9, #K18_FDT_WORKSPACE_BYTES_LO16
    movk    w9, #K18_FDT_WORKSPACE_BYTES_HI16, lsl #16
    adds    x10, x21, x9
    b.cs    .Larg
    cmp     x20, #40
    b.lo    .Larg
    mov     w9, #K18_FDT_MAX_BYTES
    cmp     x20, x9
    b.hi    .Larg
    adds    x9, x19, x20
    b.cs    .Larg
    // Blob and workspace are separate, caller-owned regions.
    cmp     x9, x21
    b.ls    .Linput_spans_ok
    cmp     x10, x19
    b.ls    .Linput_spans_ok
    b       .Larg
.Linput_spans_ok:

    ldr     w9, [x19]
    rev     w9, w9
    mov     w10, #0xfeed
    movk    w10, #0xd00d, lsl #16
    cmp     w9, w10
    b.ne    .Lheader
    ldr     w9, [x19, #4]
    rev     w9, w9
    cmp     w9, w20
    b.ne    .Lheader
    cmp     w9, #K18_FDT_MAX_BYTES
    b.hi    .Lheader
    ldr     w9, [x19, #20]
    rev     w9, w9
    cmp     w9, #17
    b.lo    .Lheader
    ldr     w10, [x19, #24]
    rev     w10, w10
    cmp     w10, #17
    b.hi    .Lheader

    // Capture and validate structure/string blocks before any token/property reads.
    ldr     w9, [x19, #8]
    rev     w9, w9
    ldr     w10, [x19, #36]
    rev     w10, w10
    tst     w9, #3
    b.ne    .Llayout
    cmp     w9, #40
    b.lo    .Llayout
    adds    w11, w9, w10
    b.cs    .Llayout
    cmp     w11, w20
    b.hi    .Llayout
    cbz     w10, .Llayout
    mov     x22, x19
    add     x22, x22, x9
    add     x23, x22, x10

    ldr     w9, [x19, #12]
    rev     w9, w9
    ldr     w10, [x19, #32]
    rev     w10, w10
    cmp     w9, #40
    b.lo    .Llayout
    adds    w11, w9, w10
    b.cs    .Llayout
    cmp     w11, w20
    b.hi    .Llayout
    mov     x24, x19
    add     x24, x24, x9
    mov     x25, x10
    // Structure and strings must be disjoint.
    mov     w12, w9
    ldr     w13, [x19, #8]
    rev     w13, w13
    ldr     w14, [x19, #36]
    rev     w14, w14
    adds    w15, w13, w14
    b.cs    .Llayout
    cmp     w12, w15
    b.hs    .Lblocks_ok
    cmp     w13, w11
    b.lo    .Llayout
.Lblocks_ok:
    // Reserve map is bounded by total-size and must terminate before overlapping data blocks.
    ldr     w9, [x19, #16]
    rev     w9, w9
    tst     w9, #7
    b.ne    .Llayout
    cmp     w9, #40
    b.lo    .Llayout
    cmp     x9, x20
    b.hi    .Lreserve_error
    adds    x10, x19, x9
    b.cs    .Lreserve_error
    str     w9, [sp, #144]
    mov     w27, #0
    mov     w28, #0
.Lreserve:
    sub     x11, x19, x10
    neg     x11, x11
    cmp     x11, x20
    b.hi    .Lreserve_error
    sub     x11, x20, x11
    cmp     x11, #16
    b.lo    .Lreserve_error
    ldr     x12, [x10]
    rev     x12, x12
    ldr     x13, [x10, #8]
    rev     x13, x13
    add     x10, x10, #16
    cbnz    x12, .Lreserve_item
    cbz     x13, .Lreserve_done
.Lreserve_item:
    adds    x14, x12, x13
    b.cs    .Lreserve_error
    cmp     w28, #K18_FDT_MAX_RESERVATIONS
    b.hs    .Llimit
    // Save physical addresses as 64-bit values in the workspace.
    ldr     x15, =K18_FDT_WS_RESERVATIONS_OFFSET_VALUE
    add     x15, x21, x15
    mov     w16, #K18_FDT_RESERVATION_BYTES
    madd    x15, x28, x16, x15
    str     x12, [x15]
    str     x13, [x15, #8]
    add     w28, w28, #1
    b       .Lreserve
.Lreserve_done:
    sub     x11, x19, x10
    neg     x11, x11
    ldr     w12, [x19, #8]
    rev     w12, w12
    ldr     w13, [x19, #36]
    rev     w13, w13
    add     w14, w12, w13
    ldr     w13, [sp, #144]
    cmp     w13, w14
    b.hs    .Lres_no_struct
    cmp     x11, w12, uxtw
    b.ls    .Lres_no_struct
    b       .Lreserve_error
.Lres_no_struct:
    ldr     w12, [x19, #12]
    rev     w12, w12
    ldr     w13, [x19, #32]
    rev     w13, w13
    add     w14, w12, w13
    ldr     w13, [sp, #144]
    cmp     w13, w14
    b.hs    .Lres_ok
    cmp     x11, w12, uxtw
    b.ls    .Lres_ok
    b       .Lreserve_error
.Lres_ok:
    // Clear only workspace header and publish immutable schema offsets.
    mov     x9, xzr
    mov     x10, #K18_FDT_WS_HEADER_BYTES
.Lclear_header:
    str     xzr, [x21, x9]
    add     x9, x9, #8
    cmp     x9, x10
    b.lo    .Lclear_header
    ldr     w9, =K18_FDT_MAGIC
    str     w9, [x21, #K18_FDT_WS_MAGIC]
    mov     w9, #K18_FDT_ABI_VERSION
    str     w9, [x21, #K18_FDT_WS_VERSION]
    mov     w9, #K18_FDT_WS_NODES_OFFSET_VALUE
    str     w9, [x21, #K18_FDT_WS_NODES_OFFSET]
    mov     w9, #K18_FDT_WS_PROPERTIES_OFFSET_VALUE
    str     w9, [x21, #K18_FDT_WS_PROPERTIES_OFFSET]
    ldr     w9, =K18_FDT_WS_RESERVATIONS_OFFSET_VALUE
    str     w9, [x21, #K18_FDT_WS_RESERVATIONS_OFFSET]
    ldr     w9, =K18_FDT_WORKSPACE_BYTES
    str     w9, [x21, #K18_FDT_WS_BYTES]
    str     w28, [x21, #K18_FDT_WS_RESERVATION_COUNT]

    mov     x26, #0                  // token count
    mov     x27, #0                  // node count
    mov     x28, #0                  // property count
    mov     w9, #0                   // current depth
    mov     w10, #0                  // saw root
    mov     x11, x22                 // structure cursor
    mov     w12, #K18_FDT_NIL_NODE   // current parent node index
    mov     x13, #K18_FDT_WS_HEADER_BYTES
    add     x13, x21, x13            // node table
    mov     x14, #K18_FDT_WS_PROPERTIES_OFFSET_VALUE
    add     x14, x21, x14            // property table
.Ltoken:
    cmp     x11, x23
    b.hs    .Lstructure_error
    sub     x15, x23, x11
    cmp     x15, #4
    b.lo    .Lstructure_error
    ldr     w15, [x11], #4
    rev     w15, w15
    add     x26, x26, #1
    cmp     x26, #K18_FDT_MAX_TOKENS
    b.hi    .Llimit
    cmp     w15, #K18_FDT_TOKEN_BEGIN_NODE
    b.eq    .Lbegin_node
    cmp     w15, #K18_FDT_TOKEN_END_NODE
    b.eq    .Lend_node
    cmp     w15, #K18_FDT_TOKEN_PROPERTY
    b.eq    .Lproperty
    cmp     w15, #K18_FDT_TOKEN_NOP
    b.eq    .Ltoken
    cmp     w15, #K18_FDT_TOKEN_END
    b.eq    .Lend
    b       .Lstructure_error
.Lbegin_node:
    cbnz    w10, .Lnode_nonroot
    cbnz    w9, .Lstructure_error
    mov     w10, #1
    b       .Lnode_common
.Lnode_nonroot:
    cbz     w9, .Lstructure_error
.Lnode_common:
    cmp     w9, #K18_FDT_MAX_DEPTH
    b.hs    .Llimit
    cmp     x27, #K18_FDT_MAX_NODES
    b.hs    .Llimit
    mov     x15, x11
    str     x15, [sp, #128]
    mov     x16, x11
.Lnode_name_scan:
    cmp     x16, x23
    b.hs    .Lstructure_error
    ldrb    w17, [x16], #1
    cbnz    w17, .Lnode_name_scan
    sub     x17, x16, x15
    sub     x17, x17, #1             // name length
    str     x17, [sp, #136]
    cbnz    w9, .Lnode_name_contract_ok
    cbnz    x17, .Lstructure_error    // the one root node must have an empty name
.Lnode_name_contract_ok:
    mov     x11, x16                 // the scan checked NUL; validate alignment only
    adds    x16, x16, #3
    b.cs    .Lstructure_error
    and     x16, x16, #-4
    cmp     x16, x23
    b.hi    .Lstructure_error
    // Required alignment bytes after names must be zero.
.Lnode_padding:
    cmp     x11, x16
    b.hs    .Lnode_saved
    ldrb    w18, [x11], #1
    cbnz    w18, .Lstructure_error
    b       .Lnode_padding
.Lnode_saved:
    mov     x11, x16
    mov     x15, x27
    mov     w16, #K18_FDT_NODE_BYTES
    madd    x15, x15, x16, x13
    str     w12, [x15, #K18_FDT_NODE_PARENT]
    str     w9, [x15, #K18_FDT_NODE_DEPTH]
    ldr     x16, [sp, #128]
    sub     x16, x16, x19
    str     w16, [x15, #K18_FDT_NODE_NAME_OFFSET]
    ldr     x17, [sp, #136]
    str     w17, [x15, #K18_FDT_NODE_NAME_LENGTH]
    str     w28, [x15, #K18_FDT_NODE_FIRST_PROPERTY]
    str     wzr, [x15, #K18_FDT_NODE_PROPERTY_COUNT]
    str     wzr, [x15, #K18_FDT_NODE_HAS_CHILD]
    cbz     w9, .Lnode_parent_done
    mov     w17, #K18_FDT_NODE_BYTES
    madd    x17, x12, x17, x13
    mov     w18, #1
    str     w18, [x17, #K18_FDT_NODE_HAS_CHILD]
.Lnode_parent_done:
    mov     x12, x27
    add     x27, x27, #1
    add     w9, w9, #1
    ldr     w16, [x21, #K18_FDT_WS_MAX_DEPTH]
    cmp     w9, w16
    b.ls    .Ltoken
    str     w9, [x21, #K18_FDT_WS_MAX_DEPTH]
    b       .Ltoken
.Lend_node:
    cbz     w9, .Lstructure_error
    mov     w17, #K18_FDT_NODE_BYTES
    madd    x16, x12, x17, x13
    ldr     w12, [x16, #K18_FDT_NODE_PARENT]
    sub     w9, w9, #1
    b       .Ltoken
.Lproperty:
    cbz     w9, .Lstructure_error
    sub     x15, x23, x11
    cmp     x15, #8
    b.lo    .Lstructure_error
    ldp     w15, w16, [x11], #8
    rev     w15, w15
    rev     w16, w16
    cmp     x28, #K18_FDT_MAX_PROPERTIES
    b.hs    .Llimit
    // Value bytes and rounded padding must remain in the structure block.
    adds    x17, x11, w15, uxtw
    b.cs    .Lstructure_error
    cmp     x17, x23
    b.hi    .Lstructure_error
    adds    x18, x17, #3
    b.cs    .Lstructure_error
    and     x18, x18, #-4
    cmp     x18, x23
    b.hi    .Lstructure_error
    str     x18, [sp, #160]
    str     w16, [sp, #128]
    mov     w17, #K18_FDT_NODE_BYTES
    madd    x17, x12, x17, x13
    ldr     w18, [x17, #K18_FDT_NODE_HAS_CHILD]
    cbnz    w18, .Lstructure_error
    sub     x18, x11, x19
    str     w18, [sp, #136]
    str     w15, [sp, #144]
    sub     x18, x11, x19
    str     w18, [sp, #152]
    // Scan offsets within the validated strings block before forming a name pointer.
    mov     x17, x16
.Lprop_name_scan:
    cmp     x17, x25
    b.hs    .Lproperty_name_error
    ldrb    w18, [x24, x17]
    cbz     w18, .Lprop_name_done
    add     x17, x17, #1
    b       .Lprop_name_scan
.Lprop_name_done:
    sub     x18, x17, x16
    cbz     x18, .Lproperty_name_error
    add     x16, x24, x16
    str     w18, [sp, #216]
    // Preserve parser values across validation helpers.
    sub     x17, x16, x19
    str     w17, [sp, #168]
    str     w12, [sp, #176]
    str     x11, [sp, #184]
    str     x16, [sp, #192]
    str     x13, [sp, #200]
    str     x14, [sp, #208]
    str     w9, [sp, #220]
    str     w10, [sp, #224]
    // Validate known cell-width scalars and string-list properties.
    mov     x0, x16
    mov     x1, x18
    mov     x2, x11
    mov     x3, x15
    bl      .Lfdt_validate_property
    ldr     w9, [sp, #220]
    ldr     w10, [sp, #224]
    cbnz    w0, .Lproperty_semantic_error
    ldr     x11, [sp, #184]
    ldr     x13, [sp, #200]
    ldr     x14, [sp, #208]
    ldr     x12, [sp, #176]
    ldr     w15, [sp, #144]
    ldr     x16, [sp, #192]
    ldr     w18, [sp, #216]
    // Reject duplicate interpretation-sensitive property names on the same node.
    mov     x0, x12
    mov     x1, x16
    mov     x2, x18
    mov     x3, x14
    mov     x4, x28
    bl      .Lfdt_reject_duplicate
    ldr     w9, [sp, #220]
    ldr     w10, [sp, #224]
    cbnz    w0, .Lproperty_duplicate_error
    ldr     x11, [sp, #184]
    ldr     x13, [sp, #200]
    ldr     x14, [sp, #208]
    ldr     x12, [sp, #176]
    ldr     w15, [sp, #144]
    ldr     x16, [sp, #192]
    ldr     w18, [sp, #216]
    // Store bounded property record.
    mov     x17, x28
    mov     w18, #K18_FDT_PROPERTY_BYTES
    madd    x17, x17, x18, x14
    str     w12, [x17, #K18_FDT_PROPERTY_NODE]
    ldr     w16, [sp, #168]
    str     w16, [x17, #K18_FDT_PROPERTY_NAME_OFFSET]
    ldr     w16, [sp, #216]
    str     w16, [x17, #K18_FDT_PROPERTY_NAME_LENGTH]
    ldr     w16, [sp, #152]
    str     w16, [x17, #K18_FDT_PROPERTY_VALUE_OFFSET]
    ldr     w16, [sp, #144]
    str     w16, [x17, #K18_FDT_PROPERTY_LENGTH]
    // Advance property count on the owning node.
    mov     x16, x12
    mov     w18, #K18_FDT_NODE_BYTES
    madd    x16, x16, x18, x13
    ldr     w18, [x16, #K18_FDT_NODE_PROPERTY_COUNT]
    add     w18, w18, #1
    str     w18, [x16, #K18_FDT_NODE_PROPERTY_COUNT]
    add     x28, x28, #1
    // All padding is required to be zero.
    ldr     w16, [sp, #144]
    add     x11, x11, x16
.Lprop_padding:
    ldr     x18, [sp, #160]
    cmp     x11, x18
    b.hs    .Ltoken
    ldrb    w16, [x11], #1
    cbz     w16, .Lprop_padding
    b       .Lproperty_padding_error
.Lend:
    cbz     w10, .Lstructure_error
    cbnz    w9, .Lstructure_error
    cmp     x11, x23
    b.ne    .Lstructure_error
    str     w27, [x21, #K18_FDT_WS_NODE_COUNT]
    str     w28, [x21, #K18_FDT_WS_PROPERTY_COUNT]
    str     w26, [x21, #K18_FDT_WS_TOKEN_COUNT]
    mov     w0, #K18_FDT_STATUS_OK
    b       .Lreturn

// Property validation inputs: x0=name, x1=name length, x2=value, x3=value length.
.Lfdt_validate_property:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    // String-list properties require one or more nonempty, NUL-terminated elements.
    mov     x8, x0
    mov     x9, x1
    adrp    x10, .Lfdt_compatible_name
    add     x10, x10, :lo12:.Lfdt_compatible_name
    mov     x11, #10
    bl      .Lfdt_name_equals
    cbz     w0, .Lcheck_status
    b       .Lfdt_string_list
.Lcheck_status:
    adrp    x10, .Lfdt_status_name
    add     x10, x10, :lo12:.Lfdt_status_name
    mov     x11, #6
    bl      .Lfdt_name_equals
    cbz     w0, .Lcheck_device_type
    b       .Lfdt_string_list
.Lcheck_device_type:
    adrp    x10, .Lfdt_device_type_name
    add     x10, x10, :lo12:.Lfdt_device_type_name
    mov     x11, #11
    bl      .Lfdt_name_equals
    cbz     w0, .Lcheck_cells
    b       .Lfdt_string_list
.Lcheck_cells:
    adrp    x10, .Lfdt_address_cells_name
    add     x10, x10, :lo12:.Lfdt_address_cells_name
    mov     x11, #14
    bl      .Lfdt_name_equals
    // PCI uses three address cells. Interrupt domains may use zero.
    mov     w15, #3
    cbnz    w0, .Lfdt_check_cell_value
    adrp    x10, .Lfdt_size_cells_name
    add     x10, x10, :lo12:.Lfdt_size_cells_name
    mov     x11, #11
    bl      .Lfdt_name_equals
    cbz     w0, .Lfdt_property_ok
    // A zero size count omits the size field from child reg entries.
    mov     w15, #2
.Lfdt_check_cell_value:
    cmp     x3, #4
    b.ne    .Lfdt_bad_property
    ldr     w12, [x2]
    rev     w12, w12
    cmp     w12, w15
    b.hi    .Lfdt_bad_property
.Lfdt_property_ok:
    mov     w0, #0
    ldp     x29, x30, [sp], #16
    ret
.Lfdt_string_list:
    cbz     x3, .Lfdt_bad_property
    mov     x12, #0
.Lfdt_string_loop:
    cmp     x12, x3
    b.hs    .Lfdt_bad_property
    mov     x13, x12
.Lfdt_string_scan:
    cmp     x13, x3
    b.hs    .Lfdt_bad_property
    ldrb    w14, [x2, x13]
    cbz     w14, .Lfdt_string_end
    add     x13, x13, #1
    b       .Lfdt_string_scan
.Lfdt_string_end:
    cmp     x13, x12
    b.eq    .Lfdt_bad_property
    add     x12, x13, #1
    cmp     x12, x3
    b.lo    .Lfdt_string_loop
    mov     w0, #0
    ldp     x29, x30, [sp], #16
    ret
.Lfdt_bad_property:
    mov     w0, #1
    ldp     x29, x30, [sp], #16
    ret

// x0=node, x1=name pointer, x2=name length, x3=property table, x4=count.
.Lfdt_reject_duplicate:
    stp     x29, x30, [sp, #-64]!
    stp     x0, x1, [sp, #16]
    stp     x2, x3, [sp, #32]
    str     x4, [sp, #48]
    mov     x29, sp
    mov     x8, x1
    mov     x9, x2
    adrp    x10, .Lfdt_compatible_name
    add     x10, x10, :lo12:.Lfdt_compatible_name
    mov     x11, #10
    bl      .Lfdt_name_equals
    cbnz    w0, .Lfdt_check_duplicates
    ldr     x1, [sp, #24]
    ldr     x2, [sp, #32]
    mov     x8, x1
    mov     x9, x2
    adrp    x10, .Lfdt_status_name
    add     x10, x10, :lo12:.Lfdt_status_name
    mov     x11, #6
    bl      .Lfdt_name_equals
    cbnz    w0, .Lfdt_check_duplicates
    ldr     x1, [sp, #24]
    ldr     x2, [sp, #32]
    mov     x8, x1
    mov     x9, x2
    adrp    x10, .Lfdt_reg_name
    add     x10, x10, :lo12:.Lfdt_reg_name
    mov     x11, #3
    bl      .Lfdt_name_equals
    cbnz    w0, .Lfdt_check_duplicates
    ldr     x1, [sp, #24]
    ldr     x2, [sp, #32]
    mov     x8, x1
    mov     x9, x2
    adrp    x10, .Lfdt_ranges_name
    add     x10, x10, :lo12:.Lfdt_ranges_name
    mov     x11, #6
    bl      .Lfdt_name_equals
    cbnz    w0, .Lfdt_check_duplicates
    ldr     x1, [sp, #24]
    ldr     x2, [sp, #32]
    mov     x8, x1
    mov     x9, x2
    adrp    x10, .Lfdt_interrupts_name
    add     x10, x10, :lo12:.Lfdt_interrupts_name
    mov     x11, #10
    bl      .Lfdt_name_equals
    cbnz    w0, .Lfdt_check_duplicates
    ldr     x1, [sp, #24]
    ldr     x2, [sp, #32]
    mov     x8, x1
    mov     x9, x2
    adrp    x10, .Lfdt_address_cells_name
    add     x10, x10, :lo12:.Lfdt_address_cells_name
    mov     x11, #14
    bl      .Lfdt_name_equals
    cbnz    w0, .Lfdt_check_duplicates
    ldr     x1, [sp, #24]
    ldr     x2, [sp, #32]
    mov     x8, x1
    mov     x9, x2
    adrp    x10, .Lfdt_size_cells_name
    add     x10, x10, :lo12:.Lfdt_size_cells_name
    mov     x11, #11
    bl      .Lfdt_name_equals
    cbnz    w0, .Lfdt_check_duplicates
    mov     w0, #0
    b       .Lfdt_dup_return
.Lfdt_check_duplicates:
    // Deliberately kept fail-closed for relevant duplicate names in this fixed schema.
    // Existing records are scanned by node and bytewise string equality.
    ldr     x0, [sp, #16]
    ldr     x1, [sp, #24]
    ldr     x2, [sp, #32]
    ldr     x3, [sp, #40]
    ldr     x4, [sp, #48]
    mov     x8, #0
.Lfdt_duplicate_loop:
    cmp     x8, x4
    b.hs    .Lfdt_duplicate_ok
    mov     w9, #K18_FDT_PROPERTY_BYTES
    madd    x10, x8, x9, x3
    ldr     w11, [x10, #K18_FDT_PROPERTY_NODE]
    cmp     w11, w0
    b.ne    .Lfdt_duplicate_next
    mov     w12, #0
    ldr     w13, [x10, #K18_FDT_PROPERTY_NAME_LENGTH]
    cmp     w13, w2
    b.ne    .Lfdt_duplicate_next
    ldr     w14, [x10, #K18_FDT_PROPERTY_NAME_OFFSET]
    // Prior property names are offsets into the original blob, held in parser global x19.
    add     x14, x19, x14
.Lfdt_duplicate_bytes:
    cmp     w12, w2
    b.hs    .Lfdt_duplicate_found
    ldrb    w15, [x14, x12]
    ldrb    w16, [x1, x12]
    cmp     w15, w16
    b.ne    .Lfdt_duplicate_next
    add     w12, w12, #1
    b       .Lfdt_duplicate_bytes
.Lfdt_duplicate_found:
    mov     w0, #1
    b       .Lfdt_dup_return
.Lfdt_duplicate_next:
    add     x8, x8, #1
    b       .Lfdt_duplicate_loop
.Lfdt_duplicate_ok:
    mov     w0, #0
.Lfdt_dup_return:
    ldp     x29, x30, [sp], #64
    ret

// x8=blob string pointer, x9=length, x10=literal, x11=literal length.
.Lfdt_name_equals:
    cmp     x9, x11
    b.ne    .Lfdt_name_no
    mov     x12, #0
.Lfdt_name_cmp:
    cmp     x12, x9
    b.hs    .Lfdt_name_yes
    ldrb    w13, [x8, x12]
    ldrb    w14, [x10, x12]
    cmp     w13, w14
    b.ne    .Lfdt_name_no
    add     x12, x12, #1
    b       .Lfdt_name_cmp
.Lfdt_name_yes:
    mov     w0, #1
    ret
.Lfdt_name_no:
    mov     w0, #0
    ret

.Larg:          mov w0, #K18_FDT_STATUS_ARGUMENT; b .Lreturn
.Lheader:       mov w0, #K18_FDT_STATUS_HEADER; b .Lreturn
.Llayout:       mov w0, #K18_FDT_STATUS_LAYOUT; b .Lreturn
.Lreserve_error:mov w0, #K18_FDT_STATUS_RESERVATION; b .Lreturn
.Lstructure_error: mov w0, #K18_FDT_STATUS_STRUCTURE; b .Lreturn
.Llimit:        mov w0, #K18_FDT_STATUS_LIMIT; b .Lreturn
.Lproperty_error: mov w0, #K18_FDT_STATUS_PROPERTY; b .Lreturn
.Lproperty_name_error: mov w0, #8; b .Lreturn
.Lproperty_semantic_error: mov w0, #9; b .Lreturn
.Lproperty_duplicate_error: mov w0, #10; b .Lreturn
.Lproperty_padding_error: mov w0, #11; b .Lreturn
.Lreturn:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret

    .section .rodata
.Lfdt_compatible_name:   .ascii "compatible"
.Lfdt_status_name:       .ascii "status"
.Lfdt_device_type_name:  .ascii "device_type"
.Lfdt_address_cells_name:.ascii "#address-cells"
.Lfdt_size_cells_name:   .ascii "#size-cells"
.Lfdt_reg_name:          .ascii "reg"
.Lfdt_ranges_name:       .ascii "ranges"
.Lfdt_interrupts_name:  .ascii "interrupts"
