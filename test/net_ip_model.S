// SPDX-License-Identifier: Apache-2.0
#include "net_ip_abi.inc"

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    adrp    x9, test_stack_top
    add     x9, x9, :lo12:test_stack_top
    mov     sp, x9

    // Generic checksum: odd trailing byte is the high half of its word.
    ldr     x0, =odd_bytes
    mov     x1, #3
    bl      k18_net_checksum
    cbnz    x1, fail_checksum_error
    cmp     x0, #0x0dfe
    b.ne    fail_checksum_value

    ldr     x0, =ipv4_packet
    mov     x1, #40
    bl      k18_net_checksum
    cbnz    x1, fail_checksum_error
    cbnz    x0, fail_ipv4_checksum

    // Valid IPv4 fixed header and extracted tuple.
    ldr     x0, =ipv4_packet
    mov     x1, #40
    ldr     x2, =ip_output
    bl      k18_net_ipv4_parse
    cbnz    x0, fail_ipv4_valid
    ldr     x9, =ip_output
    ldrb    w10, [x9, #K18_NET_IP_OUT_FAMILY]
    cmp     w10, #4
    b.ne    fail_ipv4_fields
    ldrb    w10, [x9, #K18_NET_IP_OUT_PROTOCOL]
    cmp     w10, #6
    b.ne    fail_ipv4_fields
    ldrh    w10, [x9, #K18_NET_IP_OUT_HEADER]
    cmp     w10, #20
    b.ne    fail_ipv4_fields
    ldr     w10, [x9, #K18_NET_IP_OUT_TOTAL]
    cmp     w10, #40
    b.ne    fail_ipv4_fields
    ldr     x10, [x9, #K18_NET_IP_OUT_PAYLOAD]
    ldr     x11, =ipv4_packet + 20
    cmp     x10, x11
    b.ne    fail_ipv4_fields
    ldr     x10, [x9, #K18_NET_IP_OUT_LENGTH]
    cmp     x10, #20
    b.ne    fail_ipv4_fields
    ldr     w10, [x9, #K18_NET_IP_OUT_SOURCE]
    ldr     w11, =0x0100a8c0
    cmp     w10, w11
    b.ne    fail_ipv4_fields
    ldr     w10, [x9, #K18_NET_IP_OUT_DEST]
    ldr     w11, =0xc700a8c0
    cmp     w10, w11
    b.ne    fail_ipv4_fields
    ldr     x10, [x9, #K18_NET_IP_OUT_SOURCE + 8]
    cbnz    x10, fail_ipv4_fields
    ldr     x10, [x9, #K18_NET_IP_OUT_DEST + 8]
    cbnz    x10, fail_ipv4_fields

    // The same validated header at an unaligned address must parse safely.
    ldr     x0, =ipv4_unaligned
    mov     x1, #40
    ldr     x2, =ip_output
    bl      k18_net_ipv4_parse
    cbnz    x0, fail_ipv4_unaligned

    // IPv4 truncation, options, fragments, short total length and bad checksum.
    ldr     x0, =ipv4_packet
    mov     x1, #19
    ldr     x2, =ip_output
    bl      k18_net_ipv4_parse
    cmp     x0, #K18_NET_IP_LENGTH
    b.ne    fail_ipv4_truncated
    ldr     x9, =ipv4_packet
    mov     w10, #0x46
    strb    w10, [x9]
    mov     x0, x9
    mov     x1, #40
    ldr     x2, =ip_output
    bl      k18_net_ipv4_parse
    cmp     x0, #K18_NET_IP_FORMAT
    b.ne    fail_ipv4_options
    ldr     x9, =ipv4_packet
    mov     w10, #0x45
    strb    w10, [x9]
    mov     w10, #0x65
    strb    w10, [x9]
    mov     x0, x9
    mov     x1, #40
    ldr     x2, =ip_output
    bl      k18_net_ipv4_parse
    cmp     x0, #K18_NET_IP_FORMAT
    b.ne    fail_ipv4_options
    ldr     x9, =ipv4_packet
    mov     w10, #0x45
    strb    w10, [x9]
    mov     w10, #0x20
    strb    w10, [x9, #6]
    strb    wzr, [x9, #7]
    mov     x0, x9
    mov     x1, #40
    ldr     x2, =ip_output
    bl      k18_net_ipv4_parse
    cmp     x0, #K18_NET_IP_FORMAT
    b.ne    fail_ipv4_fragment
    ldr     x9, =ipv4_packet
    mov     w10, #0x40
    strb    w10, [x9, #6]
    mov     w10, #1
    strb    w10, [x9, #7]
    mov     x0, x9
    mov     x1, #40
    ldr     x2, =ip_output
    bl      k18_net_ipv4_parse
    cmp     x0, #K18_NET_IP_FORMAT
    b.ne    fail_ipv4_fragment
    ldr     x9, =ipv4_packet
    strb    wzr, [x9, #7]
    mov     w10, #0x80
    strb    w10, [x9, #6]
    mov     x0, x9
    mov     x1, #40
    ldr     x2, =ip_output
    bl      k18_net_ipv4_parse
    cmp     x0, #K18_NET_IP_FORMAT
    b.ne    fail_ipv4_fragment
    ldr     x9, =ipv4_packet
    mov     w10, #0x40
    strb    w10, [x9, #6]
    mov     x0, x9
    mov     x1, #39
    ldr     x2, =ip_output
    bl      k18_net_ipv4_parse
    cmp     x0, #K18_NET_IP_LENGTH
    b.ne    fail_ipv4_total
    ldr     x9, =ipv4_packet
    mov     w10, #1
    strb    w10, [x9, #1]
    mov     x0, x9
    mov     x1, #40
    ldr     x2, =ip_output
    bl      k18_net_ipv4_parse
    cmp     x0, #K18_NET_IP_CHECKSUM
    b.ne    fail_ipv4_bad_checksum
    ldr     x9, =ipv4_packet
    strb    wzr, [x9, #1]
    mov     x0, x9
    mov     x1, #40
    mov     x2, x9 // Output/input overlap must be rejected before writing.
    bl      k18_net_ipv4_parse
    cmp     x0, #K18_NET_IP_ARGUMENT
    b.ne    fail_ipv4_overlap

    // Valid IPv6 base header with TCP payload.
    ldr     x0, =ipv6_packet
    mov     x1, #48
    ldr     x2, =ip_output
    bl      k18_net_ipv6_parse
    cbnz    x0, fail_ipv6_valid
    ldr     x9, =ip_output
    ldrb    w10, [x9, #K18_NET_IP_OUT_FAMILY]
    cmp     w10, #6
    b.ne    fail_ipv6_fields
    ldrb    w10, [x9, #K18_NET_IP_OUT_PROTOCOL]
    cmp     w10, #6
    b.ne    fail_ipv6_fields
    ldrh    w10, [x9, #K18_NET_IP_OUT_HEADER]
    cmp     w10, #40
    b.ne    fail_ipv6_fields
    ldr     w10, [x9, #K18_NET_IP_OUT_TOTAL]
    cmp     w10, #48
    b.ne    fail_ipv6_fields
    ldr     x10, [x9, #K18_NET_IP_OUT_PAYLOAD]
    ldr     x11, =ipv6_packet + 40
    cmp     x10, x11
    b.ne    fail_ipv6_fields
    ldr     x10, [x9, #K18_NET_IP_OUT_LENGTH]
    cmp     x10, #8
    b.ne    fail_ipv6_fields
    ldr     x10, [x9, #K18_NET_IP_OUT_SOURCE]
    ldr     x11, =ipv6_packet + 8
    ldr     x12, [x11]
    cmp     x10, x12
    b.ne    fail_ipv6_fields
    ldr     x10, [x9, #K18_NET_IP_OUT_SOURCE + 8]
    ldr     x12, [x11, #8]
    cmp     x10, x12
    b.ne    fail_ipv6_fields
    ldr     x10, [x9, #K18_NET_IP_OUT_DEST]
    ldr     x11, =ipv6_packet + 24
    ldr     x12, [x11]
    cmp     x10, x12
    b.ne    fail_ipv6_fields

    // IPv6 truncation and payload overrun.
    ldr     x0, =ipv6_packet
    mov     x1, #39
    ldr     x2, =ip_output
    bl      k18_net_ipv6_parse
    cmp     x0, #K18_NET_IP_LENGTH
    b.ne    fail_ipv6_truncated
    ldr     x9, =ipv6_packet
    mov     w10, #9
    strb    w10, [x9, #5]
    mov     x0, x9
    mov     x1, #48
    ldr     x2, =ip_output
    bl      k18_net_ipv6_parse
    cmp     x0, #K18_NET_IP_LENGTH
    b.ne    fail_ipv6_payload_length
    ldr     x9, =ipv6_packet
    mov     w10, #8
    strb    w10, [x9, #5]

    // Extension, fragmentation, and unsupported upper-layer headers are rejected.
    mov     w10, #0
    strb    w10, [x9, #6] // Hop-by-hop options
    mov     x0, x9
    mov     x1, #48
    ldr     x2, =ip_output
    bl      k18_net_ipv6_parse
    cmp     x0, #K18_NET_IP_UNSUPPORTED
    b.ne    fail_ipv6_extension
    ldr     x9, =ipv6_packet
    mov     w10, #44
    strb    w10, [x9, #6]
    mov     x0, x9
    mov     x1, #48
    ldr     x2, =ip_output
    bl      k18_net_ipv6_parse
    cmp     x0, #K18_NET_IP_UNSUPPORTED
    b.ne    fail_ipv6_fragment
    ldr     x9, =ipv6_packet
    mov     w10, #99
    strb    w10, [x9, #6]
    mov     x0, x9
    mov     x1, #48
    ldr     x2, =ip_output
    bl      k18_net_ipv6_parse
    cmp     x0, #K18_NET_IP_UNSUPPORTED
    b.ne    fail_ipv6_protocol
    ldr     x9, =ipv6_packet
    mov     w10, #17
    strb    w10, [x9, #6]
    mov     x0, x9
    mov     x1, #48
    ldr     x2, =ip_output
    bl      k18_net_ipv6_parse
    cbnz    x0, fail_ipv6_udp
    ldr     x9, =ipv6_packet
    mov     w10, #58
    strb    w10, [x9, #6]
    mov     x0, x9
    mov     x1, #48
    ldr     x2, =ip_output
    bl      k18_net_ipv6_parse
    cbnz    x0, fail_ipv6_icmp
    ldr     x0, =msg_pass
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_success
    hlt     #0xf000
1:  wfe
    b       1b

fail_checksum_error:       ldr x0, =msg_checksum_error; b test_fail
fail_checksum_value:       ldr x0, =msg_checksum_value; b test_fail
fail_ipv4_checksum:        ldr x0, =msg_ipv4_checksum; b test_fail
fail_ipv4_valid:           ldr x0, =msg_ipv4_valid; b test_fail
fail_ipv4_fields:          ldr x0, =msg_ipv4_fields; b test_fail
fail_ipv4_unaligned:       ldr x0, =msg_ipv4_unaligned; b test_fail
fail_ipv4_truncated:       ldr x0, =msg_ipv4_truncated; b test_fail
fail_ipv4_options:         ldr x0, =msg_ipv4_options; b test_fail
fail_ipv4_fragment:        ldr x0, =msg_ipv4_fragment; b test_fail
fail_ipv4_total:           ldr x0, =msg_ipv4_total; b test_fail
fail_ipv4_bad_checksum:    ldr x0, =msg_ipv4_bad_checksum; b test_fail
fail_ipv4_overlap:         ldr x0, =msg_ipv4_overlap; b test_fail
fail_ipv6_valid:           ldr x0, =msg_ipv6_valid; b test_fail
fail_ipv6_fields:          ldr x0, =msg_ipv6_fields; b test_fail
fail_ipv6_truncated:       ldr x0, =msg_ipv6_truncated; b test_fail
fail_ipv6_payload_length:  ldr x0, =msg_ipv6_payload; b test_fail
fail_ipv6_extension:       ldr x0, =msg_ipv6_extension; b test_fail
fail_ipv6_fragment:        ldr x0, =msg_ipv6_fragment; b test_fail
fail_ipv6_protocol:        ldr x0, =msg_ipv6_protocol; b test_fail
fail_ipv6_udp:             ldr x0, =msg_ipv6_udp; b test_fail
fail_ipv6_icmp:            ldr x0, =msg_ipv6_icmp; b test_fail
test_fail:
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_failure
    hlt     #0xf000
2:  wfe
    b       2b

semihost_write0:
    mov     x1, x0
    mov     x0, #0x04
    hlt     #0xf000
    ret

.section .rodata,"a"
msg_pass:                  .asciz "NET_IP_MODEL_PASS\n"
msg_checksum_error:        .asciz "NET_IP_FAIL_CHECKSUM_ERROR\n"
msg_checksum_value:        .asciz "NET_IP_FAIL_CHECKSUM_VALUE\n"
msg_ipv4_checksum:         .asciz "NET_IP_FAIL_IPV4_CHECKSUM\n"
msg_ipv4_valid:            .asciz "NET_IP_FAIL_IPV4_VALID\n"
msg_ipv4_fields:           .asciz "NET_IP_FAIL_IPV4_FIELDS\n"
msg_ipv4_unaligned:        .asciz "NET_IP_FAIL_IPV4_UNALIGNED\n"
msg_ipv4_truncated:        .asciz "NET_IP_FAIL_IPV4_TRUNCATED\n"
msg_ipv4_options:          .asciz "NET_IP_FAIL_IPV4_OPTIONS\n"
msg_ipv4_fragment:         .asciz "NET_IP_FAIL_IPV4_FRAGMENT\n"
msg_ipv4_total:            .asciz "NET_IP_FAIL_IPV4_TOTAL\n"
msg_ipv4_bad_checksum:     .asciz "NET_IP_FAIL_IPV4_BAD_CHECKSUM\n"
msg_ipv4_overlap:          .asciz "NET_IP_FAIL_IPV4_OVERLAP\n"
msg_ipv6_valid:            .asciz "NET_IP_FAIL_IPV6_VALID\n"
msg_ipv6_fields:           .asciz "NET_IP_FAIL_IPV6_FIELDS\n"
msg_ipv6_truncated:        .asciz "NET_IP_FAIL_IPV6_TRUNCATED\n"
msg_ipv6_payload:          .asciz "NET_IP_FAIL_IPV6_PAYLOAD\n"
msg_ipv6_extension:        .asciz "NET_IP_FAIL_IPV6_EXTENSION\n"
msg_ipv6_fragment:         .asciz "NET_IP_FAIL_IPV6_FRAGMENT\n"
msg_ipv6_protocol:         .asciz "NET_IP_FAIL_IPV6_PROTOCOL\n"
msg_ipv6_udp:              .asciz "NET_IP_FAIL_IPV6_UDP\n"
msg_ipv6_icmp:             .asciz "NET_IP_FAIL_IPV6_ICMP\n"
odd_bytes:                 .byte 0, 1, 0xf2

.section .data,"aw"
.balign 8
ipv4_packet:
    .byte 0x45,0x00,0x00,0x28,0x1c,0x46,0x40,0x00
    .byte 0x40,0x06,0x9c,0x71,0xc0,0xa8,0x00,0x01
    .byte 0xc0,0xa8,0x00,0xc7
    .zero 20
.byte 0xaa
ipv4_unaligned:
    .byte 0x45,0x00,0x00,0x28,0x1c,0x46,0x40,0x00
    .byte 0x40,0x06,0x9c,0x71,0xc0,0xa8,0x00,0x01
    .byte 0xc0,0xa8,0x00,0xc7
    .zero 20
.balign 8
ipv6_packet:
    .byte 0x60,0x00,0x00,0x00,0x00,0x08,0x06,0x40
    .byte 0x20,0x01,0x0d,0xb8,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01
    .byte 0x20,0x01,0x0d,0xb8,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x02
    .byte 0x00,0x01,0x00,0x02,0x00,0x08,0x00,0x00
.balign 8
exit_success: .xword 0x20026, 0
exit_failure: .xword 0x20023, 1

.section .bss,"aw",%nobits
.balign 16
ip_output: .skip K18_NET_IP_OUT_BYTES
.skip 256
test_stack_top:
