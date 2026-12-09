// SPDX-License-Identifier: Apache-2.0
#include "net_ip_abi.inc"

.section .text.net_ip,"ax"
.balign 4

// x0=bytes, x1=length -> x0=Internet checksum, x1=error.
// Byte loads keep this safe for unaligned packet buffers. The configured
// maximum ensures the 64-bit accumulator cannot overflow.
.global k18_net_checksum
.type k18_net_checksum,%function
k18_net_checksum:
    mov     x9, #K18_NET_IP_MAX_PACKET
    cmp     x1, x9
    b.hi    .Lchecksum_length
    cbz     x1, .Lchecksum_empty
    cbz     x0, .Lchecksum_argument
    adds    x9, x0, x1
    b.cs    .Lchecksum_argument
    stp     x19, x20, [sp, #-32]!
    stp     x21, x22, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x21, xzr
.Lchecksum_loop:
    cmp     x20, #2
    b.lo    .Lchecksum_odd
    ldrb    w9, [x19]
    ldrb    w10, [x19, #1]
    orr     w9, w10, w9, lsl #8
    add     x21, x21, x9
    add     x19, x19, #2
    sub     x20, x20, #2
    cbnz    x20, .Lchecksum_loop
    b       .Lchecksum_fold
.Lchecksum_odd:
    cbz     x20, .Lchecksum_fold
    ldrb    w9, [x19]
    lsl     w9, w9, #8
    add     x21, x21, x9
.Lchecksum_fold:
    lsr     x9, x21, #16
    and     x10, x21, #0xffff
    add     x21, x9, x10
    lsr     x9, x21, #16
    and     x10, x21, #0xffff
    add     x21, x9, x10
    mvn     w0, w21
    and     w0, w0, #0xffff
    mov     x1, #K18_NET_IP_OK
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #32
    ret
.Lchecksum_empty:
    mov     x0, #0xffff
    mov     x1, #K18_NET_IP_OK
    ret
.Lchecksum_argument:
    mov     x0, xzr
    mov     x1, #K18_NET_IP_ARGUMENT
    ret
.Lchecksum_length:
    mov     x0, xzr
    mov     x1, #K18_NET_IP_LENGTH
    ret

// Common input/output span validation is inlined to keep the parser functions
// leaf-local after their setup and to make their failure paths easy to audit.
// x0=packet, x1=actual packet bytes, x2=output record.
.global k18_net_ipv4_parse
.type k18_net_ipv4_parse,%function
k18_net_ipv4_parse:
    cbz     x0, .Lipv4_argument
    cbz     x2, .Lipv4_argument
    tst     x2, #7
    b.ne    .Lipv4_argument
    cmp     x1, #20
    b.lo    .Lipv4_length
    mov     x9, #K18_NET_IP_MAX_PACKET
    cmp     x1, x9
    b.hi    .Lipv4_length
    adds    x9, x0, x1
    b.cs    .Lipv4_argument
    adds    x10, x2, #K18_NET_IP_OUT_BYTES
    b.cs    .Lipv4_argument
    cmp     x0, x10
    b.hs    .Lipv4_disjoint
    cmp     x2, x9
    b.lo    .Lipv4_argument
.Lipv4_disjoint:
    stp     x19, x20, [sp, #-80]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x29, x30, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    ldrb    w9, [x19]
    lsr     w10, w9, #4
    cmp     w10, #4
    b.ne    .Lipv4_format
    and     w10, w9, #0xf
    cmp     w10, #5
    b.ne    .Lipv4_format
    ldrb    w9, [x19, #2]
    ldrb    w10, [x19, #3]
    orr     w22, w10, w9, lsl #8
    cmp     w22, #20
    b.lo    .Lipv4_format
    cmp     x22, x20
    b.hi    .Lipv4_length_saved
    ldrb    w9, [x19, #6]
    ldrb    w10, [x19, #7]
    orr     w9, w10, w9, lsl #8
    mov     w10, #0xbfff
    and     w9, w9, w10 // Permit DF only; reject reserved/MF/offset.
    cbnz    w9, .Lipv4_format
    mov     x0, x19
    mov     x1, #20
    bl      k18_net_checksum
    cbnz    x1, .Lipv4_checksum_error
    cbnz    x0, .Lipv4_bad_checksum
    ldrb    w23, [x19, #9]
    add     x24, x19, #20
    sub     x25, x22, #20
    // Deterministic output record: clear all padding and IPv4's unused halves.
    stp     xzr, xzr, [x21]
    stp     xzr, xzr, [x21, #16]
    stp     xzr, xzr, [x21, #32]
    stp     xzr, xzr, [x21, #48]
    mov     w9, #4
    strb    w9, [x21, #K18_NET_IP_OUT_FAMILY]
    strb    w23, [x21, #K18_NET_IP_OUT_PROTOCOL]
    mov     w9, #20
    strh    w9, [x21, #K18_NET_IP_OUT_HEADER]
    str     w22, [x21, #K18_NET_IP_OUT_TOTAL]
    str     x24, [x21, #K18_NET_IP_OUT_PAYLOAD]
    str     x25, [x21, #K18_NET_IP_OUT_LENGTH]
    ldrb    w9, [x19, #12]
    strb    w9, [x21, #K18_NET_IP_OUT_SOURCE]
    ldrb    w9, [x19, #13]
    strb    w9, [x21, #K18_NET_IP_OUT_SOURCE + 1]
    ldrb    w9, [x19, #14]
    strb    w9, [x21, #K18_NET_IP_OUT_SOURCE + 2]
    ldrb    w9, [x19, #15]
    strb    w9, [x21, #K18_NET_IP_OUT_SOURCE + 3]
    ldrb    w9, [x19, #16]
    strb    w9, [x21, #K18_NET_IP_OUT_DEST]
    ldrb    w9, [x19, #17]
    strb    w9, [x21, #K18_NET_IP_OUT_DEST + 1]
    ldrb    w9, [x19, #18]
    strb    w9, [x21, #K18_NET_IP_OUT_DEST + 2]
    ldrb    w9, [x19, #19]
    strb    w9, [x21, #K18_NET_IP_OUT_DEST + 3]
    mov     x0, #K18_NET_IP_OK
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x29, x30, [sp, #64]
    ldp     x19, x20, [sp], #80
    ret
.Lipv4_checksum_error:
    mov     w26, w1
    b       .Lipv4_return_error
.Lipv4_bad_checksum:
    mov     w26, #K18_NET_IP_CHECKSUM
    b       .Lipv4_return_error
.Lipv4_format:
    mov     w26, #K18_NET_IP_FORMAT
    b       .Lipv4_return_error
.Lipv4_length_saved:
    mov     w26, #K18_NET_IP_LENGTH
.Lipv4_return_error:
    mov     w0, w26
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x29, x30, [sp, #64]
    ldp     x19, x20, [sp], #80
    ret
.Lipv4_argument:
    mov     x0, #K18_NET_IP_ARGUMENT
    ret
.Lipv4_length:
    mov     x0, #K18_NET_IP_LENGTH
    ret

// x0=IPv6 packet, x1=actual bytes, x2=64-byte result.
.global k18_net_ipv6_parse
.type k18_net_ipv6_parse,%function
k18_net_ipv6_parse:
    cbz     x0, .Lipv6_argument
    cbz     x2, .Lipv6_argument
    tst     x2, #7
    b.ne    .Lipv6_argument
    cmp     x1, #40
    b.lo    .Lipv6_length
    mov     x9, #65535
    add     x9, x9, #40
    cmp     x1, x9
    b.hi    .Lipv6_length
    adds    x9, x0, x1
    b.cs    .Lipv6_argument
    adds    x10, x2, #K18_NET_IP_OUT_BYTES
    b.cs    .Lipv6_argument
    cmp     x0, x10
    b.hs    .Lipv6_disjoint
    cmp     x2, x9
    b.lo    .Lipv6_argument
.Lipv6_disjoint:
    stp     x19, x20, [sp, #-80]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x29, x30, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    ldrb    w9, [x19]
    lsr     w9, w9, #4
    cmp     w9, #6
    b.ne    .Lipv6_format
    ldrb    w9, [x19, #4]
    ldrb    w10, [x19, #5]
    orr     w22, w10, w9, lsl #8
    add     w23, w22, #40
    cmp     x23, x20
    b.hi    .Lipv6_length_saved
    ldrb    w24, [x19, #6]
    cmp     w24, #6
    b.eq    .Lipv6_protocol_ok
    cmp     w24, #17
    b.eq    .Lipv6_protocol_ok
    cmp     w24, #58
    b.ne    .Lipv6_unsupported
.Lipv6_protocol_ok:
    add     x25, x19, #40
    // Clear the result, including all bytes not occupied by IPv6 addresses.
    stp     xzr, xzr, [x21]
    stp     xzr, xzr, [x21, #16]
    stp     xzr, xzr, [x21, #32]
    stp     xzr, xzr, [x21, #48]
    mov     w9, #6
    strb    w9, [x21, #K18_NET_IP_OUT_FAMILY]
    strb    w24, [x21, #K18_NET_IP_OUT_PROTOCOL]
    mov     w9, #40
    strh    w9, [x21, #K18_NET_IP_OUT_HEADER]
    str     w23, [x21, #K18_NET_IP_OUT_TOTAL]
    str     x25, [x21, #K18_NET_IP_OUT_PAYLOAD]
    str     x22, [x21, #K18_NET_IP_OUT_LENGTH]
    mov     x26, #0
.Lipv6_copy_addresses:
    cmp     x26, #16
    b.hs    .Lipv6_copy_done
    ldrb    w9, [x19, #8]
    add     x10, x19, #8
    ldrb    w9, [x10, x26]
    add     x11, x21, #K18_NET_IP_OUT_SOURCE
    strb    w9, [x11, x26]
    add     x10, x19, #24
    ldrb    w9, [x10, x26]
    add     x11, x21, #K18_NET_IP_OUT_DEST
    strb    w9, [x11, x26]
    add     x26, x26, #1
    b       .Lipv6_copy_addresses
.Lipv6_copy_done:
    mov     x0, #K18_NET_IP_OK
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x29, x30, [sp, #64]
    ldp     x19, x20, [sp], #80
    ret
.Lipv6_format:
    mov     w26, #K18_NET_IP_FORMAT
    b       .Lipv6_return_error
.Lipv6_length_saved:
    mov     w26, #K18_NET_IP_LENGTH
    b       .Lipv6_return_error
.Lipv6_unsupported:
    mov     w26, #K18_NET_IP_UNSUPPORTED
.Lipv6_return_error:
    mov     w0, w26
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x29, x30, [sp, #64]
    ldp     x19, x20, [sp], #80
    ret
.Lipv6_argument:
    mov     x0, #K18_NET_IP_ARGUMENT
    ret
.Lipv6_length:
    mov     x0, #K18_NET_IP_LENGTH
    ret

// x0=20-byte output buffer, x1=capacity, x2=24-byte build arguments.
// Input fields are copied to a private header, checksummed there, then
// published bytewise so errors cannot leave a partial IPv4 header.
.global k18_net_ipv4_write
.type k18_net_ipv4_write,%function
k18_net_ipv4_write:
    cbz     x0, .Lip4_write_argument
    cbz     x2, .Lip4_write_argument
    cmp     x1, #20
    b.lo    .Lip4_write_length
    tst     x2, #7
    b.ne    .Lip4_write_argument
    adds    x9, x0, #20
    b.cs    .Lip4_write_argument
    adds    x10, x2, #K18_IPV4_BUILD_ARGS_BYTES
    b.cs    .Lip4_write_argument

    ldrh    w11, [x2, #K18_IPV4_BUILD_TOTAL]
    cmp     w11, #20
    b.lo    .Lip4_write_length
    ldrh    w12, [x2, #K18_IPV4_BUILD_FLAGS]
    mov     w13, #0xbfff
    and     w13, w12, w13
    cbnz    w13, .Lip4_write_format
    ldrb    w13, [x2, #K18_IPV4_BUILD_TTL]
    cbz     w13, .Lip4_write_format
    ldur    x13, [x2, #K18_IPV4_BUILD_TOS]
    lsr     x13, x13, #8
    cbnz    x13, .Lip4_write_format

    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x2
    mov     w21, w11
    mov     w22, w12
    add     x9, sp, #48

    // Version 4, fixed 20-byte header, and caller-selected TOS.
    mov     w10, #0x45
    strb    w10, [x9, #0]
    ldrb    w10, [x20, #K18_IPV4_BUILD_TOS]
    strb    w10, [x9, #1]
    lsr     w10, w21, #8
    strb    w10, [x9, #2]
    strb    w21, [x9, #3]
    ldrh    w10, [x20, #K18_IPV4_BUILD_IDENT]
    lsr     w11, w10, #8
    strb    w11, [x9, #4]
    strb    w10, [x9, #5]
    lsr     w10, w22, #8
    strb    w10, [x9, #6]
    strb    w22, [x9, #7]
    ldrb    w10, [x20, #K18_IPV4_BUILD_TTL]
    strb    w10, [x9, #8]
    ldrb    w10, [x20, #K18_IPV4_BUILD_PROTOCOL]
    strb    w10, [x9, #9]
    strh    wzr, [x9, #10]
    add     x10, x20, #K18_IPV4_BUILD_SOURCE
    ldr     w11, [x10]
    str     w11, [x9, #12]
    add     x10, x20, #K18_IPV4_BUILD_DEST
    ldr     w11, [x10]
    str     w11, [x9, #16]

    mov     x0, x9
    mov     x1, #20
    bl      k18_net_checksum
    cbnz    x1, .Lip4_write_checksum
    add     x9, sp, #48
    lsr     w10, w0, #8
    strb    w10, [x9, #10]
    strb    w0, [x9, #11]
    mov     x10, xzr
.Lip4_write_publish:
    ldrb    w11, [x9, x10]
    strb    w11, [x19, x10]
    add     x10, x10, #1
    cmp     x10, #20
    b.lo    .Lip4_write_publish
    mov     x0, #K18_NET_IP_OK
    mov     x1, #20
    b       .Lip4_write_return
.Lip4_write_checksum:
    mov     x0, #K18_NET_IP_CHECKSUM
    mov     x1, xzr
    b       .Lip4_write_return
.Lip4_write_argument:
    mov     x0, #K18_NET_IP_ARGUMENT
    mov     x1, xzr
    ret
.Lip4_write_length:
    mov     x0, #K18_NET_IP_LENGTH
    mov     x1, xzr
    ret
.Lip4_write_format:
    mov     x0, #K18_NET_IP_FORMAT
    mov     x1, xzr
    ret
.Lip4_write_return:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
