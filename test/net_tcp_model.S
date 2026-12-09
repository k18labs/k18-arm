// SPDX-License-Identifier: Apache-2.0
#include "net_tcp_abi.inc"

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    adrp    x9, test_stack_top
    add     x9, x9, :lo12:test_stack_top
    mov     sp, x9

    ldr     x0, =ip4_view
    ldr     x1, =tcp4_packet
    ldr     x2, =tcp4_output
    bl      k18_net_tcp_parse
    cbnz    x0, fail_v4_parse
    ldr     x9, =tcp4_output
    ldrh    w10, [x9, #K18_TCP_OUT_SOURCE_PORT]
    mov     w11, #12345
    cmp     w10, w11
    b.ne    fail_v4_fields
    ldrh    w10, [x9, #K18_TCP_OUT_DEST_PORT]
    cmp     w10, #80
    b.ne    fail_v4_fields
    ldr     w10, [x9, #K18_TCP_OUT_SEQUENCE]
    ldr     w11, =0x01020304
    cmp     w10, w11
    b.ne    fail_v4_fields
    ldrh    w10, [x9, #K18_TCP_OUT_FLAGS]
    cmp     w10, #(K18_TCP_FLAG_PSH | K18_TCP_FLAG_ACK)
    b.ne    fail_v4_fields
    ldr     x10, [x9, #K18_TCP_OUT_PAYLOAD]
    ldr     x11, =tcp4_packet + 20
    cmp     x10, x11
    b.ne    fail_v4_fields
    ldr     x10, [x9, #K18_TCP_OUT_PAYLOAD_LENGTH]
    cmp     x10, #3
    b.ne    fail_v4_fields

    ldr     x0, =ip6_view
    ldr     x1, =tcp6_packet
    ldr     x2, =tcp6_output
    bl      k18_net_tcp_parse
    cbnz    x0, fail_v6_parse
    ldr     x9, =tcp6_output
    ldrh    w10, [x9, #K18_TCP_OUT_WINDOW]
    cmp     w10, #2048
    b.ne    fail_v6_fields
    ldr     x10, [x9, #K18_TCP_OUT_PAYLOAD_LENGTH]
    cmp     x10, #2
    b.ne    fail_v6_fields

    ldr     x0, =ip4_view
    ldr     x1, =tcp4_packet
    mov     x2, #23
    mov     x3, #6
    bl      k18_net_transport_checksum
    cbnz    x0, fail_checksum
    cbnz    x1, fail_checksum

    ldr     x0, =ip4_build_view
    ldr     x1, =tcp4_build_args
    ldr     x2, =tcp4_data
    mov     x3, #3
    ldr     x4, =tcp4_built
    mov     x5, #23
    bl      k18_net_tcp_build
    cmp     x0, #K18_TCP_ERR_ARGUMENT
    b.eq    fail_build_argument
    cmp     x0, #K18_TCP_ERR_LENGTH
    b.eq    fail_build_length
    cmp     x0, #K18_TCP_ERR_CAPACITY
    b.eq    fail_build_capacity
    cmp     x0, #K18_TCP_ERR_FORMAT
    b.eq    fail_build_format
    cmp     x0, #K18_TCP_ERR_UNSUPPORTED
    b.eq    fail_build_unsupported
    cmp     x0, #K18_TCP_ERR_CHECKSUM
    b.eq    fail_build_checksum
    cbnz    x0, fail_build
    cmp     x1, #23
    b.ne    fail_build
    ldr     x9, =tcp4_built
    ldr     x10, =tcp4_expected
    mov     x11, #23
.Lcompare_built:
    cbz     x11, .Lbuilt_equal
    ldrb    w12, [x9], #1
    ldrb    w13, [x10], #1
    cmp     w12, w13
    b.ne    fail_build_bytes
    sub     x11, x11, #1
    b       .Lcompare_built
.Lbuilt_equal:

    // IPv6 minimal builder uses the same checksum engine and exact wire image.
    ldr     x0, =ip6_view
    ldr     x1, =tcp6_build_args
    ldr     x2, =tcp6_data
    mov     x3, #2
    ldr     x4, =tcp6_built
    mov     x5, #22
    bl      k18_net_tcp_build
    cbnz    x0, fail_build_v6
    cmp     x1, #22
    b.ne    fail_build_v6
    ldr     x9, =tcp6_built
    ldr     x10, =tcp6_expected
    mov     x11, #22
.Lcompare_built_v6:
    cbz     x11, .Lbuilt_v6_equal
    ldrb    w12, [x9], #1
    ldrb    w13, [x10], #1
    cmp     w12, w13
    b.ne    fail_build_v6_bytes
    sub     x11, x11, #1
    b       .Lcompare_built_v6
.Lbuilt_v6_equal:

    // A valid SYN MSS option is bounded and extracted.
    ldr     x0, =ip4_mss_view
    ldr     x1, =tcp_mss_packet
    ldr     x2, =tcp_mss_output
    bl      k18_net_tcp_parse
    cbnz    x0, fail_mss_option
    ldr     x9, =tcp_mss_output
    ldrh    w10, [x9, #K18_TCP_OUT_MSS]
    cmp     w10, #1460
    b.ne    fail_mss_option
    ldrb    w10, [x9, #K18_TCP_OUT_MSS_PRESENT]
    cmp     w10, #1
    b.ne    fail_mss_option

    // Invalid MSS length, a duplicate MSS, and MSS on a non-SYN are rejected.
    ldr     x9, =tcp_mss_packet
    mov     w10, #1
    strb    w10, [x9, #21]
    ldr     x0, =ip4_mss_view
    ldr     x1, =tcp_mss_packet
    ldr     x2, =tcp_mss_output
    bl      k18_net_tcp_parse
    cmp     x0, #K18_TCP_ERR_FORMAT
    b.ne    fail_bad_option_length
    ldr     x9, =tcp_mss_packet
    mov     w10, #4
    strb    w10, [x9, #21]
    mov     w10, #0x10
    strb    w10, [x9, #13]
    ldr     x0, =ip4_mss_view
    ldr     x1, =tcp_mss_packet
    ldr     x2, =tcp_mss_output
    bl      k18_net_tcp_parse
    cmp     x0, #K18_TCP_ERR_FORMAT
    b.ne    fail_mss_non_syn
    mov     w10, #0x02
    strb    w10, [x9, #13]

    // Duplicate MSS is invalid, even though each option is otherwise bounded.
    ldr     x0, =ip4_dup_mss_view
    ldr     x1, =tcp_dup_mss_packet
    ldr     x2, =tcp_mss_output
    bl      k18_net_tcp_parse
    cmp     x0, #K18_TCP_ERR_FORMAT
    b.ne    fail_duplicate_mss

    // An output record may not overlap packet bytes; invalid view lengths fail.
    ldr     x0, =ip4_view
    ldr     x1, =tcp4_packet
    ldr     x2, =tcp4_packet
    bl      k18_net_tcp_parse
    cmp     x0, #K18_TCP_ERR_ARGUMENT
    b.ne    fail_parse_alias
    ldr     x9, =ip4_view
    ldr     w10, [x9, #K18_NET_IP_OUT_TOTAL]
    str     w10, [x9, #K18_NET_IP_OUT_TOTAL]
    mov     w11, #42
    str     w11, [x9, #K18_NET_IP_OUT_TOTAL]
    ldr     x0, =ip4_view
    ldr     x1, =tcp4_packet
    ldr     x2, =tcp4_output
    bl      k18_net_tcp_parse
    cmp     x0, #K18_TCP_ERR_ARGUMENT
    b.ne    fail_view_length
    ldr     x9, =ip4_view
    mov     w10, #43
    str     w10, [x9, #K18_NET_IP_OUT_TOTAL]

    ldr     x9, =tcp4_packet
    mov     w10, #0x40
    strb    w10, [x9, #12]
    ldr     x0, =ip4_view
    ldr     x1, =tcp4_packet
    ldr     x2, =tcp4_output
    bl      k18_net_tcp_parse
    cmp     x0, #K18_TCP_ERR_FORMAT
    b.ne    fail_bad_offset
    ldr     x9, =tcp4_packet
    mov     w10, #0x50
    strb    w10, [x9, #12]
    mov     w10, #0x05
    strb    w10, [x9, #17]
    ldr     x0, =ip4_view
    ldr     x1, =tcp4_packet
    ldr     x2, =tcp4_output
    bl      k18_net_tcp_parse
    cmp     x0, #K18_TCP_ERR_CHECKSUM
    b.ne    fail_bad_checksum

    // Reserved TCP bits and a data offset beyond the supplied segment fail.
    ldr     x9, =tcp4_packet
    mov     w10, #0x52
    strb    w10, [x9, #12]
    ldr     x0, =ip4_view
    ldr     x1, =tcp4_packet
    ldr     x2, =tcp4_output
    bl      k18_net_tcp_parse
    cmp     x0, #K18_TCP_ERR_FORMAT
    b.ne    fail_reserved_bits
    ldr     x9, =tcp4_packet
    mov     w10, #0xf0
    strb    w10, [x9, #12]
    ldr     x0, =ip4_view
    ldr     x1, =tcp4_packet
    ldr     x2, =tcp4_output
    bl      k18_net_tcp_parse
    cmp     x0, #K18_TCP_ERR_LENGTH
    b.ne    fail_offset_length
    ldr     x9, =tcp4_packet
    mov     w10, #0x50
    strb    w10, [x9, #12]

    // Builder capacity, output overlap, and pointer-wrap checks are fail-closed.
    ldr     x0, =ip4_build_view
    ldr     x1, =tcp4_build_args
    ldr     x2, =tcp4_data
    mov     x3, #3
    ldr     x4, =tcp4_built
    mov     x5, #22
    bl      k18_net_tcp_build
    cmp     x0, #K18_TCP_ERR_CAPACITY
    b.ne    fail_short_capacity
    ldr     x0, =ip4_build_view
    ldr     x1, =tcp4_build_args
    ldr     x2, =tcp_payload_area
    mov     x3, #3
    ldr     x4, =tcp_payload_area
    mov     x5, #23
    bl      k18_net_tcp_build
    cmp     x0, #K18_TCP_ERR_ARGUMENT
    b.ne    fail_build_alias
    ldr     x0, =ip4_build_view
    ldr     x1, =tcp4_build_args
    ldr     x2, =tcp4_data
    mov     x3, #3
    mov     x4, #-8
    mov     x5, #23
    bl      k18_net_tcp_build
    cmp     x0, #K18_TCP_ERR_ARGUMENT
    b.ne    fail_build_wrap

    ldr     x0, =msg_pass
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_success
    hlt     #0xf000
1:  wfe
    b       1b

semihost_write0:
    mov     x1, x0
    mov     x0, #4
    hlt     #0xf000
    ret

.macro FAIL name
\name:
    ldr     x0, =msg_\name
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_failure
    hlt     #0xf000
2:  wfe
    b       2b
.endm
FAIL fail_v4_parse
FAIL fail_v4_fields
FAIL fail_v6_parse
FAIL fail_v6_fields
FAIL fail_checksum
FAIL fail_build
FAIL fail_build_argument
FAIL fail_build_length
FAIL fail_build_capacity
FAIL fail_build_format
FAIL fail_build_unsupported
FAIL fail_build_checksum
FAIL fail_build_bytes
FAIL fail_mss_option
FAIL fail_bad_offset
FAIL fail_bad_checksum
FAIL fail_build_v6
FAIL fail_build_v6_bytes
FAIL fail_bad_option_length
FAIL fail_mss_non_syn
FAIL fail_duplicate_mss
FAIL fail_parse_alias
FAIL fail_view_length
FAIL fail_reserved_bits
FAIL fail_offset_length
FAIL fail_short_capacity
FAIL fail_build_alias
FAIL fail_build_wrap

.section .data,"aw"
.balign 8
ip4_view:
    .byte 4,6
    .hword 20
    .word 43
    .quad tcp4_packet
    .quad 23
    .byte 192,0,2,1
    .zero 12
    .byte 198,51,100,2
    .zero 12
    .zero 8
ip6_view:
    .byte 6,6
    .hword 40
    .word 62
    .quad tcp6_packet
    .quad 22
    .byte 0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,1
    .byte 0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,2
    .zero 8
ip4_build_view:
    .byte 4,6
    .hword 20
    .word 43
    .quad 0
    .quad 0
    .byte 192,0,2,1
    .zero 12
    .byte 198,51,100,2
    .zero 12
    .zero 8
ip4_mss_view:
    .byte 4,6
    .hword 20
    .word 44
    .quad tcp_mss_packet
    .quad 24
    .byte 192,0,2,1
    .zero 12
    .byte 198,51,100,2
    .zero 12
    .zero 8
ip4_dup_mss_view:
    .byte 4,6
    .hword 20
    .word 48
    .quad tcp_dup_mss_packet
    .quad 28
    .byte 192,0,2,1
    .zero 12
    .byte 198,51,100,2
    .zero 12
    .zero 8
tcp4_packet: .byte 0x30,0x39,0x00,0x50,0x01,0x02,0x03,0x04,0,0,0,0,0x50,0x18,0x10,0,0xba,0xa0,0,0,0x61,0x62,0x63
tcp6_packet: .byte 0x04,0xd2,0x16,0x2e,0,0,0,1,0,0,0,0,0x50,0x18,0x08,0,0xb8,0xdb,0,0,0x78,0x79
tcp_mss_packet: .byte 0x30,0x39,0x00,0x50,0x01,0x02,0x03,0x04,0,0,0,0,0x60,0x02,0x10,0,0x67,0x60,0,0,2,4,5,0xb4
tcp_dup_mss_packet: .byte 0x30,0x39,0x00,0x50,0x01,0x02,0x03,0x04,0,0,0,0,0x70,0x02,0x10,0,0,0,0,0,2,4,5,0xb4,2,4,4,0xb0
tcp4_data: .byte 0x61,0x62,0x63
tcp6_data: .byte 0x78,0x79
tcp_payload_area: .space 64
.balign 8
tcp4_build_args:
    .hword 12345,80
    .word 0x01020304,0
    .hword (K18_TCP_FLAG_PSH | K18_TCP_FLAG_ACK),4096
    .hword 0
    .zero 6
tcp6_build_args:
    .hword 1234,5678
    .word 1,0
    .hword (K18_TCP_FLAG_PSH | K18_TCP_FLAG_ACK),2048
    .hword 0
    .zero 6
.section .rodata,"a"
tcp4_expected: .byte 0x30,0x39,0x00,0x50,0x01,0x02,0x03,0x04,0,0,0,0,0x50,0x18,0x10,0,0xba,0xa0,0,0,0x61,0x62,0x63
tcp6_expected: .byte 0x04,0xd2,0x16,0x2e,0,0,0,1,0,0,0,0,0x50,0x18,0x08,0,0xb8,0xdb,0,0,0x78,0x79
msg_pass: .asciz "NET_TCP_MODEL_PASS\n"
msg_fail_v4_parse: .asciz "NET_TCP_FAIL_V4_PARSE\n"
msg_fail_v4_fields: .asciz "NET_TCP_FAIL_V4_FIELDS\n"
msg_fail_v6_parse: .asciz "NET_TCP_FAIL_V6_PARSE\n"
msg_fail_v6_fields: .asciz "NET_TCP_FAIL_V6_FIELDS\n"
msg_fail_checksum: .asciz "NET_TCP_FAIL_CHECKSUM\n"
msg_fail_build: .asciz "NET_TCP_FAIL_BUILD\n"
msg_fail_build_argument: .asciz "NET_TCP_FAIL_BUILD_ARGUMENT\n"
msg_fail_build_length: .asciz "NET_TCP_FAIL_BUILD_LENGTH\n"
msg_fail_build_capacity: .asciz "NET_TCP_FAIL_BUILD_CAPACITY\n"
msg_fail_build_format: .asciz "NET_TCP_FAIL_BUILD_FORMAT\n"
msg_fail_build_unsupported: .asciz "NET_TCP_FAIL_BUILD_UNSUPPORTED\n"
msg_fail_build_checksum: .asciz "NET_TCP_FAIL_BUILD_CHECKSUM\n"
msg_fail_build_bytes: .asciz "NET_TCP_FAIL_BUILD_BYTES\n"
msg_fail_mss_option: .asciz "NET_TCP_FAIL_MSS_OPTION\n"
msg_fail_bad_offset: .asciz "NET_TCP_FAIL_BAD_OFFSET\n"
msg_fail_bad_checksum: .asciz "NET_TCP_FAIL_BAD_CHECKSUM\n"
msg_fail_build_v6: .asciz "NET_TCP_FAIL_BUILD_V6\n"
msg_fail_build_v6_bytes: .asciz "NET_TCP_FAIL_BUILD_V6_BYTES\n"
msg_fail_bad_option_length: .asciz "NET_TCP_FAIL_BAD_OPTION_LENGTH\n"
msg_fail_mss_non_syn: .asciz "NET_TCP_FAIL_MSS_NON_SYN\n"
msg_fail_duplicate_mss: .asciz "NET_TCP_FAIL_DUPLICATE_MSS\n"
msg_fail_parse_alias: .asciz "NET_TCP_FAIL_PARSE_ALIAS\n"
msg_fail_view_length: .asciz "NET_TCP_FAIL_VIEW_LENGTH\n"
msg_fail_reserved_bits: .asciz "NET_TCP_FAIL_RESERVED_BITS\n"
msg_fail_offset_length: .asciz "NET_TCP_FAIL_OFFSET_LENGTH\n"
msg_fail_short_capacity: .asciz "NET_TCP_FAIL_SHORT_CAPACITY\n"
msg_fail_build_alias: .asciz "NET_TCP_FAIL_BUILD_ALIAS\n"
msg_fail_build_wrap: .asciz "NET_TCP_FAIL_BUILD_WRAP\n"
exit_success: .xword 0x20026, 0
exit_failure: .xword 0x20026, 1
.section .bss,"aw",%nobits
.balign 8
tcp4_output: .skip K18_TCP_OUT_BYTES
tcp6_output: .skip K18_TCP_OUT_BYTES
tcp_mss_output: .skip K18_TCP_OUT_BYTES
tcp4_built: .skip 24
tcp6_built: .skip 24
.balign 16
test_stack: .skip 4096
test_stack_top:
