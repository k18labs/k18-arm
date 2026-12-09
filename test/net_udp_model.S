// SPDX-License-Identifier: Apache-2.0
#include "net_udp_abi.inc"

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    adrp    x9, test_stack_top
    add     x9, x9, :lo12:test_stack_top
    mov     sp, x9

    // Parse valid IPv4 UDP with an independently computed odd-length checksum.
    ldr     x9, =udp4_output
    mov     w10, #0xffff
    strh    w10, [x9, #6]
    ldr     x0, =ip4_view
    ldr     x1, =udp4_packet
    ldr     x2, =udp4_output
    bl      k18_net_udp_parse
    cbnz    x0, fail_v4_valid
    ldr     x9, =udp4_output
    ldrh    w10, [x9, #K18_UDP_OUT_SOURCE_PORT]
    mov     w11, #12345
    cmp     w10, w11
    b.ne    fail_v4_fields
    ldrh    w10, [x9, #K18_UDP_OUT_DEST_PORT]
    cmp     w10, #53
    b.ne    fail_v4_fields
    ldr     x10, [x9, #K18_UDP_OUT_PAYLOAD]
    ldr     x11, =udp4_packet + 8
    cmp     x10, x11
    b.ne    fail_v4_fields
    ldrh    w10, [x9, #K18_UDP_OUT_LENGTH]
    cmp     w10, #11
    b.ne    fail_v4_fields
    ldr     x10, [x9, #K18_UDP_OUT_PAYLOAD_LEN]
    cmp     x10, #3
    b.ne    fail_v4_fields
    ldrh    w10, [x9, #6]
    cbnz    w10, fail_v4_fields

    // Output overlapping the datagram must be rejected before any output
    // write can corrupt the packet being parsed.
    ldr     x0, =ip4_view
    ldr     x1, =udp4_packet
    ldr     x2, =udp4_packet
    bl      k18_net_udp_parse
    cmp     x0, #K18_UDP_ERR_ARGUMENT
    b.ne    fail_parse_packet_overlap
    ldr     x9, =udp4_packet
    ldr     x10, =udp4_expected
    mov     x11, #11
.Lcompare_parse_overlap:
    cbz     x11, .Lparse_overlap_unchanged
    ldrb    w12, [x9], #1
    ldrb    w13, [x10], #1
    cmp     w12, w13
    b.ne    fail_parse_packet_overlap
    sub     x11, x11, #1
    b       .Lcompare_parse_overlap
.Lparse_overlap_unchanged:

    // Partial overlap at the datagram tail is rejected too. The output is
    // aligned, but its first byte overlaps the final three input bytes.
    ldr     x0, =ip4_view
    ldr     x1, =udp4_packet
    ldr     x2, =(udp4_packet + 8)
    bl      k18_net_udp_parse
    cmp     x0, #K18_UDP_ERR_ARGUMENT
    b.ne    fail_parse_partial_overlap
    ldr     x9, =udp4_packet
    ldr     x10, =udp4_expected
    mov     x11, #11
.Lcompare_partial_overlap:
    cbz     x11, .Lpartial_overlap_unchanged
    ldrb    w12, [x9], #1
    ldrb    w13, [x10], #1
    cmp     w12, w13
    b.ne    fail_parse_partial_overlap
    sub     x11, x11, #1
    b       .Lcompare_partial_overlap
.Lpartial_overlap_unchanged:

    // A forged/inconsistent IP result cannot widen or shorten the UDP view.
    ldr     x9, =ip4_view
    ldr     w10, [x9, #K18_NET_IP_OUT_TOTAL]
    add     w11, w10, #1
    str     w11, [x9, #K18_NET_IP_OUT_TOTAL]
    ldr     x0, =ip4_view
    ldr     x1, =udp4_packet
    ldr     x2, =udp4_output
    bl      k18_net_udp_parse
    cmp     x0, #K18_UDP_ERR_ARGUMENT
    b.ne    fail_v4_view
    ldr     x9, =ip4_view
    mov     w10, #31
    str     w10, [x9, #K18_NET_IP_OUT_TOTAL]

    // IPv4 is allowed to omit its UDP checksum.
    ldr     x9, =udp4_packet
    strb    wzr, [x9, #6]
    strb    wzr, [x9, #7]
    ldr     x0, =ip4_view
    ldr     x1, =udp4_packet
    ldr     x2, =udp4_output
    bl      k18_net_udp_parse
    cbnz    x0, fail_v4_zero_checksum
    ldr     x9, =udp4_packet
    mov     w10, #0x88
    strb    w10, [x9, #6]
    mov     w10, #0xee
    strb    w10, [x9, #7]

    // A checksum mutation is rejected.
    ldr     x9, =udp4_packet
    eor     w10, w10, #1
    strb    w10, [x9, #7]
    ldr     x0, =ip4_view
    ldr     x1, =udp4_packet
    ldr     x2, =udp4_output
    bl      k18_net_udp_parse
    cmp     x0, #K18_UDP_ERR_CHECKSUM
    b.ne    fail_v4_bad_checksum
    ldr     x9, =udp4_packet
    mov     w10, #0xee
    strb    w10, [x9, #7]

    // UDP length < 8 and a length inconsistent with the IP tuple are rejected.
    ldr     x9, =udp4_packet
    mov     w10, #7
    strb    w10, [x9, #5]
    ldr     x0, =ip4_view
    ldr     x1, =udp4_packet
    ldr     x2, =udp4_output
    bl      k18_net_udp_parse
    cmp     x0, #K18_UDP_ERR_LENGTH
    b.ne    fail_v4_short
    ldr     x9, =udp4_packet
    mov     w10, #12
    strb    w10, [x9, #5]
    ldr     x0, =ip4_view
    ldr     x1, =udp4_packet
    ldr     x2, =udp4_output
    bl      k18_net_udp_parse
    cmp     x0, #K18_UDP_ERR_LENGTH
    b.ne    fail_v4_mismatch
    ldr     x9, =udp4_packet
    mov     w10, #11
    strb    w10, [x9, #5]

    // IPv6 verifies a nonzero pseudoheader checksum and extracts the payload.
    ldr     x0, =ip6_view
    ldr     x1, =udp6_packet
    ldr     x2, =udp6_output
    bl      k18_net_udp_parse
    cbnz    x0, fail_v6_valid
    ldr     x9, =udp6_output
    ldrh    w10, [x9, #K18_UDP_OUT_SOURCE_PORT]
    mov     w11, #1234
    cmp     w10, w11
    b.ne    fail_v6_fields
    ldrh    w10, [x9, #K18_UDP_OUT_DEST_PORT]
    mov     w11, #5678
    cmp     w10, w11
    b.ne    fail_v6_fields
    ldrh    w10, [x9, #K18_UDP_OUT_LENGTH]
    cmp     w10, #10
    b.ne    fail_v6_fields
    ldr     x10, [x9, #K18_UDP_OUT_PAYLOAD_LEN]
    cmp     x10, #2
    b.ne    fail_v6_fields
    ldr     x9, =udp6_packet
    strb    wzr, [x9, #6]
    strb    wzr, [x9, #7]
    ldr     x0, =ip6_view
    ldr     x1, =udp6_packet
    ldr     x2, =udp6_output
    bl      k18_net_udp_parse
    cmp     x0, #K18_UDP_ERR_CHECKSUM
    b.ne    fail_v6_zero_checksum
    ldr     x9, =udp6_packet
    mov     w10, #0x10
    strb    w10, [x9, #6]
    mov     w10, #0xec
    strb    w10, [x9, #7]
    mov     w10, #0xed
    strb    w10, [x9, #7]
    ldr     x0, =ip6_view
    ldr     x1, =udp6_packet
    ldr     x2, =udp6_output
    bl      k18_net_udp_parse
    cmp     x0, #K18_UDP_ERR_CHECKSUM
    b.ne    fail_v6_bad_checksum
    ldr     x9, =udp6_packet
    mov     w10, #0xec
    strb    w10, [x9, #7]

    // Pointer overflow in an untrusted IP view must fail before any read.
    ldr     x9, =ip4_view
    mov     x10, #-8
    str     x10, [x9, #K18_NET_IP_OUT_PAYLOAD]
    ldr     x0, =ip4_view
    ldr     x1, =udp4_packet
    ldr     x2, =udp4_packet
    bl      k18_net_udp_parse
    cmp     x0, #K18_UDP_ERR_ARGUMENT
    b.ne    fail_parse_alias
    ldr     x0, =ip4_view
    ldr     x1, =udp4_packet
    ldr     x2, =udp4_output
    bl      k18_net_udp_parse
    cmp     x0, #K18_UDP_ERR_ARGUMENT
    b.ne    fail_pointer_wrap
    ldr     x9, =ip4_view
    ldr     x10, =udp4_packet
    str     x10, [x9, #K18_NET_IP_OUT_PAYLOAD]

    // Builder emits the complete IPv4 UDP vector (including checksum 0x88ee).
    ldr     x0, =ip4_view
    mov     x1, #12345
    mov     x2, #53
    ldr     x3, =udp4_data
    mov     x4, #3
    ldr     x5, =udp4_built
    mov     x6, #11
    bl      k18_net_udp_build
    cbnz    x0, fail_build_v4
    ldr     x9, =udp4_built
    ldr     x10, =udp4_expected
    mov     x11, #11
.Lcompare_v4:
    cbz     x11, .Lbuild_v4_equal
    ldrb    w12, [x9], #1
    ldrb    w13, [x10], #1
    cmp     w12, w13
    b.ne    fail_build_v4_bytes
    sub     x11, x11, #1
    b       .Lcompare_v4
.Lbuild_v4_equal:
    ldr     x0, =ip4_view
    mov     x1, #12345
    mov     x2, #53
    ldr     x3, =udp4_data
    mov     x4, #3
    ldr     x5, =udp4_built
    mov     x6, #10
    bl      k18_net_udp_build
    cmp     x0, #K18_UDP_ERR_LENGTH
    b.ne    fail_build_short
    // Out-of-range port numbers and output/input aliasing fail pre-write.
    ldr     x0, =ip4_view
    movz    x1, #1, lsl #16
    mov     x2, #53
    ldr     x3, =udp4_data
    mov     x4, #3
    ldr     x5, =udp4_built
    mov     x6, #11
    bl      k18_net_udp_build
    cmp     x0, #K18_UDP_ERR_ARGUMENT
    b.ne    fail_build_port
    ldr     x0, =ip4_view
    mov     x1, #12345
    mov     x2, #53
    ldr     x3, =udp4_data
    mov     x4, #3
    mov     x5, x3
    mov     x6, #11
    bl      k18_net_udp_build
    cmp     x0, #K18_UDP_ERR_ARGUMENT
    b.ne    fail_build_alias

    // An arithmetic checksum result of zero must be encoded as 0xffff.
    ldr     x0, =ip4_zero_view
    movz    x1, #0x7dc5
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    ldr     x5, =udp4_zero_built
    mov     x6, #8
    bl      k18_net_udp_build
    cbnz    x0, fail_zero_normalize
    cmp     x1, #8
    b.ne    fail_zero_normalize
    ldr     x9, =udp4_zero_built
    ldr     x10, =udp4_zero_expected
    mov     x11, #8
.Lcompare_zero:
    cbz     x11, .Lbuild_zero_equal
    ldrb    w12, [x9], #1
    ldrb    w13, [x10], #1
    cmp     w12, w13
    b.ne    fail_zero_normalize
    sub     x11, x11, #1
    b       .Lcompare_zero
.Lbuild_zero_equal:

    // Builder handles IPv6 and odd checksum result normalization.
    ldr     x0, =ip6_view
    mov     x1, #1234
    mov     x2, #5678
    ldr     x3, =udp6_data
    mov     x4, #2
    ldr     x5, =udp6_built
    mov     x6, #10
    bl      k18_net_udp_build
    cbnz    x0, fail_build_v6
    ldr     x9, =udp6_built
    ldr     x10, =udp6_expected
    mov     x11, #10
.Lcompare_v6:
    cbz     x11, .Lpass
    ldrb    w12, [x9], #1
    ldrb    w13, [x10], #1
    cmp     w12, w13
    b.ne    fail_build_v6_bytes
    sub     x11, x11, #1
    b       .Lcompare_v6

.Lpass:
    ldr     x0, =msg_pass
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_success
    hlt     #0xf000
1:  wfe
    b       1b

fail_v4_valid:         ldr x0, =msg_v4_valid; b .Lfail
fail_v4_fields:        ldr x0, =msg_v4_fields; b .Lfail
fail_v4_view:          ldr x0, =msg_v4_view; b .Lfail
fail_v4_zero_checksum: ldr x0, =msg_v4_zero; b .Lfail
fail_v4_bad_checksum:  ldr x0, =msg_v4_checksum; b .Lfail
fail_v4_short:         ldr x0, =msg_v4_short; b .Lfail
fail_v4_mismatch:      ldr x0, =msg_v4_mismatch; b .Lfail
fail_v6_valid:         ldr x0, =msg_v6_valid; b .Lfail
fail_v6_fields:        ldr x0, =msg_v6_fields; b .Lfail
fail_v6_zero_checksum: ldr x0, =msg_v6_zero; b .Lfail
fail_v6_bad_checksum:  ldr x0, =msg_v6_checksum; b .Lfail
fail_pointer_wrap:     ldr x0, =msg_pointer; b .Lfail
fail_parse_alias:      ldr x0, =msg_parse_alias; b .Lfail
fail_parse_packet_overlap: ldr x0, =msg_parse_packet_overlap; b .Lfail
fail_parse_partial_overlap: ldr x0, =msg_parse_partial_overlap; b .Lfail
fail_build_v4:         ldr x0, =msg_build_v4; b .Lfail
fail_build_v4_bytes:   ldr x0, =msg_build_v4_bytes; b .Lfail
fail_build_short:      ldr x0, =msg_build_short; b .Lfail
fail_build_port:       ldr x0, =msg_build_port; b .Lfail
fail_build_alias:      ldr x0, =msg_build_alias; b .Lfail
fail_zero_normalize:   ldr x0, =msg_zero_normalize; b .Lfail
fail_build_v6:         ldr x0, =msg_build_v6; b .Lfail
fail_build_v6_bytes:   ldr x0, =msg_build_v6_bytes; b .Lfail
.Lfail:
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_failure
    hlt     #0xf000
2:  wfe
    b       2b

semihost_write0:
    mov     x1, x0
    mov     x0, #4
    hlt     #0xf000
    ret

.section .data,"aw"
.balign 8
ip4_view:
    .byte 4,17
    .hword 20
    .word 31
    .quad udp4_packet
    .quad 11
    .byte 192,168,0,1
    .zero 12
    .byte 192,168,0,199
    .zero 12
    .zero 8
ip6_view:
    .byte 6,17
    .hword 40
    .word 50
    .quad udp6_packet
    .quad 10
    .byte 0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,1
    .byte 0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,2
    .zero 8
ip4_zero_view:
    .byte 4,17
    .hword 20
    .word 28
    .quad 0
    .quad 0
    .byte 192,168,0,1
    .zero 12
    .byte 192,168,0,199
    .zero 12
    .zero 8
udp4_packet: .byte 0x30,0x39,0x00,0x35,0x00,0x0b,0x88,0xee,0x61,0x62,0x63
udp6_packet: .byte 0x04,0xd2,0x16,0x2e,0x00,0x0a,0x10,0xec,0x78,0x79
udp4_data: .byte 0x61,0x62,0x63
udp6_data: .byte 0x78,0x79
.section .rodata,"a"
udp4_expected: .byte 0x30,0x39,0x00,0x35,0x00,0x0b,0x88,0xee,0x61,0x62,0x63
udp6_expected: .byte 0x04,0xd2,0x16,0x2e,0x00,0x0a,0x10,0xec,0x78,0x79
udp4_zero_expected: .byte 0x7d,0xc5,0x00,0x00,0x00,0x08,0xff,0xff
msg_pass: .asciz "NET_UDP_MODEL_PASS\n"
msg_v4_valid: .asciz "NET_UDP_FAIL_V4_VALID\n"
msg_v4_fields: .asciz "NET_UDP_FAIL_V4_FIELDS\n"
msg_v4_view: .asciz "NET_UDP_FAIL_V4_VIEW\n"
msg_v4_zero: .asciz "NET_UDP_FAIL_V4_ZERO_CHECKSUM\n"
msg_v4_checksum: .asciz "NET_UDP_FAIL_V4_CHECKSUM\n"
msg_v4_short: .asciz "NET_UDP_FAIL_V4_SHORT\n"
msg_v4_mismatch: .asciz "NET_UDP_FAIL_V4_MISMATCH\n"
msg_v6_valid: .asciz "NET_UDP_FAIL_V6_VALID\n"
msg_v6_fields: .asciz "NET_UDP_FAIL_V6_FIELDS\n"
msg_v6_zero: .asciz "NET_UDP_FAIL_V6_ZERO_CHECKSUM\n"
msg_v6_checksum: .asciz "NET_UDP_FAIL_V6_CHECKSUM\n"
msg_pointer: .asciz "NET_UDP_FAIL_POINTER_WRAP\n"
msg_parse_alias: .asciz "NET_UDP_FAIL_PARSE_ALIAS\n"
msg_parse_packet_overlap: .asciz "NET_UDP_FAIL_PARSE_PACKET_OVERLAP\n"
msg_parse_partial_overlap: .asciz "NET_UDP_FAIL_PARSE_PARTIAL_OVERLAP\n"
msg_build_v4: .asciz "NET_UDP_FAIL_BUILD_V4\n"
msg_build_v4_bytes: .asciz "NET_UDP_FAIL_BUILD_V4_BYTES\n"
msg_build_short: .asciz "NET_UDP_FAIL_BUILD_SHORT\n"
msg_build_port: .asciz "NET_UDP_FAIL_BUILD_PORT\n"
msg_build_alias: .asciz "NET_UDP_FAIL_BUILD_ALIAS\n"
msg_zero_normalize: .asciz "NET_UDP_FAIL_ZERO_NORMALIZE\n"
msg_build_v6: .asciz "NET_UDP_FAIL_BUILD_V6\n"
msg_build_v6_bytes: .asciz "NET_UDP_FAIL_BUILD_V6_BYTES\n"
exit_success: .xword 0x20026, 0
exit_failure: .xword 0x20026, 1
.section .bss,"aw",%nobits
.balign 16
udp4_output: .skip K18_UDP_OUT_BYTES
udp6_output: .skip K18_UDP_OUT_BYTES
udp4_built: .skip 16
udp6_built: .skip 16
udp4_zero_built: .skip 8
.balign 16
test_stack: .skip 4096
test_stack_top:
