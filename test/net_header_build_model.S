// SPDX-License-Identifier: Apache-2.0
#include "net_l2_abi.inc"
#include "net_ip_abi.inc"

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    adrp    x9, model_stack_top
    add     x9, x9, :lo12:model_stack_top
    mov     sp, x9
    bl      test_eth
    cbnz    x0, fail_eth
    bl      test_ipv4
    cbnz    x0, fail_ipv4
    mov     x0, #4
    ldr     x1, =msg_pass
    hlt     #0xf000
    ldr     x1, =exit_success
    mov     x0, #0x20
    hlt     #0xf000
fail_eth:
    ldr     x1, =msg_eth
    b       fail
fail_ipv4:
    ldr     x1, =msg_ipv4
fail:
    mov     x0, #4
    hlt     #0xf000
    ldr     x1, =exit_failure
    mov     x0, #0x20
    hlt     #0xf000
.Lhalt:
    wfe
    b       .Lhalt

test_eth:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    ldr     x0, =eth_out
    mov     x1, #32
    mov     x2, #0x0800
    ldr     x3, =eth_dst
    ldr     x4, =eth_src
    bl      k18_net_eth_write
    cbnz    x0, .Leth_fail
    cmp     x1, #14
    b.ne    .Leth_fail
    ldr     x9, =eth_out
    ldr     x10, =eth_expected
    mov     x11, #14
    bl      compare_bytes
    cbnz    x0, .Leth_fail

    bl      fill_eth
    ldr     x0, =eth_out
    mov     x1, #13
    mov     x2, #0x0800
    ldr     x3, =eth_dst
    ldr     x4, =eth_src
    bl      k18_net_eth_write
    cmp     x0, #K18_NET_ERR_LENGTH
    b.ne    .Leth_fail
    cbnz    x1, .Leth_fail
    bl      check_eth_sentinel
    cbnz    x0, .Leth_fail

    ldr     x0, =eth_out
    mov     x1, #32
    mov     x2, #0x0500             // IEEE length field, not an EtherType.
    ldr     x3, =eth_dst
    ldr     x4, =eth_src
    bl      k18_net_eth_write
    cmp     x0, #K18_NET_ERR_FORMAT
    b.ne    .Leth_fail
    bl      check_eth_sentinel
    cbnz    x0, .Leth_fail

    // Invalid source MAC and all-zero destination are rejected untouched.
    ldr     x0, =eth_out
    mov     x1, #32
    mov     x2, #0x0800
    ldr     x3, =eth_dst
    ldr     x4, =eth_multicast_src
    bl      k18_net_eth_write
    cmp     x0, #K18_NET_ERR_FORMAT
    b.ne    .Leth_fail
    ldr     x0, =eth_out
    mov     x1, #32
    mov     x2, #0x0800
    ldr     x3, =eth_zero
    ldr     x4, =eth_src
    bl      k18_net_eth_write
    cmp     x0, #K18_NET_ERR_FORMAT
    b.ne    .Leth_fail
    bl      check_eth_sentinel
    cbnz    x0, .Leth_fail

    // Destination/source inputs overlap output; snapshotting preserves them.
    ldr     x0, =eth_overlap
    mov     x1, #32
    mov     x2, #0x0806
    add     x3, x0, #6
    mov     x4, x0
    bl      k18_net_eth_write
    cbnz    x0, .Leth_fail
    ldr     x9, =eth_overlap
    ldr     x10, =eth_expected_arp
    mov     x11, #14
    bl      compare_bytes
    cbnz    x0, .Leth_fail
    mov     x0, xzr
    ldp     x29, x30, [sp], #32
    ret
.Leth_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #32
    ret

test_ipv4:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    ldr     x0, =ipv4_out
    mov     x1, #32
    ldr     x2, =ipv4_args
    bl      k18_net_ipv4_write
    cbnz    x0, .Lip4_fail
    cmp     x1, #20
    b.ne    .Lip4_fail
    ldr     x9, =ipv4_out
    ldr     x10, =ipv4_expected
    mov     x11, #20
    bl      compare_bytes
    cbnz    x0, .Lip4_fail
    ldr     x0, =ipv4_out
    mov     x1, #20
    bl      k18_net_checksum
    cbnz    x1, .Lip4_fail
    cbnz    x0, .Lip4_fail

    // Capacity, TTL, fragmentation, total length, and reserved bytes.
    bl      fill_ipv4
    ldr     x0, =ipv4_out
    mov     x1, #19
    ldr     x2, =ipv4_args
    bl      k18_net_ipv4_write
    cmp     x0, #K18_NET_IP_LENGTH
    b.ne    .Lip4_fail
    bl      check_ipv4_sentinel
    cbnz    x0, .Lip4_fail

    ldr     x9, =ipv4_args
    strb    wzr, [x9, #K18_IPV4_BUILD_TTL]
    ldr     x0, =ipv4_out
    mov     x1, #32
    mov     x2, x9
    bl      k18_net_ipv4_write
    cmp     x0, #K18_NET_IP_FORMAT
    b.ne    .Lip4_fail
    bl      check_ipv4_sentinel
    cbnz    x0, .Lip4_fail
    ldr     x9, =ipv4_args
    mov     w10, #64
    strb    w10, [x9, #K18_IPV4_BUILD_TTL]

    mov     w10, #0x2000             // MF is not supported.
    strh    w10, [x9, #K18_IPV4_BUILD_FLAGS]
    ldr     x0, =ipv4_out
    mov     x1, #32
    mov     x2, x9
    bl      k18_net_ipv4_write
    cmp     x0, #K18_NET_IP_FORMAT
    b.ne    .Lip4_fail
    bl      check_ipv4_sentinel
    cbnz    x0, .Lip4_fail
    ldr     x9, =ipv4_args
    mov     w10, #0x4000
    strh    w10, [x9, #K18_IPV4_BUILD_FLAGS]

    mov     w10, #19
    strh    w10, [x9, #K18_IPV4_BUILD_TOTAL]
    ldr     x0, =ipv4_out
    mov     x1, #32
    mov     x2, x9
    bl      k18_net_ipv4_write
    cmp     x0, #K18_NET_IP_LENGTH
    b.ne    .Lip4_fail
    bl      check_ipv4_sentinel
    cbnz    x0, .Lip4_fail
    ldr     x9, =ipv4_args
    mov     w10, #28
    strh    w10, [x9, #K18_IPV4_BUILD_TOTAL]

    mov     w10, #1
    strb    w10, [x9, #K18_IPV4_BUILD_RESERVED]
    ldr     x0, =ipv4_out
    mov     x1, #32
    mov     x2, x9
    bl      k18_net_ipv4_write
    cmp     x0, #K18_NET_IP_FORMAT
    b.ne    .Lip4_fail
    bl      check_ipv4_sentinel
    cbnz    x0, .Lip4_fail
    ldr     x9, =ipv4_args
    strb    wzr, [x9, #K18_IPV4_BUILD_RESERVED]

    // Pointer wrap is rejected before output access. Args/output aliasing works.
    mov     x0, #0xfffffffffffffff0
    mov     x1, #20
    ldr     x2, =ipv4_args
    bl      k18_net_ipv4_write
    cmp     x0, #K18_NET_IP_ARGUMENT
    b.ne    .Lip4_fail
    cbnz    x1, .Lip4_fail

    bl      fill_ipv4
    ldr     x0, =ipv4_out
    mov     x1, #32
    mov     x2, #0xfffffffffffffff8  // aligned pointer whose 24-byte span wraps
    bl      k18_net_ipv4_write
    cmp     x0, #K18_NET_IP_ARGUMENT
    b.ne    .Lip4_fail
    cbnz    x1, .Lip4_fail
    bl      check_ipv4_sentinel
    cbnz    x0, .Lip4_fail

    bl      copy_ipv4_args
    ldr     x0, =ipv4_alias
    mov     x1, #24
    mov     x2, x0
    bl      k18_net_ipv4_write
    cbnz    x0, .Lip4_fail
    ldr     x9, =ipv4_alias
    ldr     x10, =ipv4_expected
    mov     x11, #20
    bl      compare_bytes
    cbnz    x0, .Lip4_fail
    mov     x0, xzr
    ldp     x29, x30, [sp], #32
    ret
.Lip4_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #32
    ret

// compare_bytes(x9=actual,x10=expected,x11=count) -> x0=0|1
compare_bytes:
.Lcompare_bytes:
    cbz     x11, .Lcompare_equal
    ldrb    w12, [x9], #1
    ldrb    w13, [x10], #1
    cmp     w12, w13
    b.ne    .Lcompare_different
    sub     x11, x11, #1
    b       .Lcompare_bytes
.Lcompare_equal:
    mov     x0, xzr
    ret
.Lcompare_different:
    mov     x0, #1
    ret

fill_eth:
    ldr     x9, =eth_out
    b       fill_32
check_eth_sentinel:
    ldr     x9, =eth_out
    b       check_32
fill_ipv4:
    ldr     x9, =ipv4_out
fill_32:
    mov     w10, #0x5a
    mov     x11, #32
.Lfill_32:
    strb    w10, [x9], #1
    subs    x11, x11, #1
    b.ne    .Lfill_32
    ret
check_ipv4_sentinel:
    ldr     x9, =ipv4_out
check_32:
    mov     w10, #0x5a
    mov     x11, #32
.Lcheck_32:
    ldrb    w12, [x9], #1
    cmp     w12, w10
    b.ne    .Lcheck_32_bad
    subs    x11, x11, #1
    b.ne    .Lcheck_32
    mov     x0, xzr
    ret
.Lcheck_32_bad:
    mov     x0, #1
    ret

copy_ipv4_args:
    ldr     x9, =ipv4_args
    ldr     x10, =ipv4_alias
    mov     x11, #K18_IPV4_BUILD_ARGS_BYTES
.Lcopy_args:
    cbz     x11, .Lcopy_args_done
    ldrb    w12, [x9], #1
    strb    w12, [x10], #1
    sub     x11, x11, #1
    b       .Lcopy_args
.Lcopy_args_done:
    ret

.section .rodata,"a"
msg_pass: .asciz "NET_HEADER_BUILD_MODEL_PASS"
msg_eth: .asciz "NET_HEADER_BUILD_FAIL_ETH"
msg_ipv4: .asciz "NET_HEADER_BUILD_FAIL_IPV4"
exit_success: .xword 0x20026,0
exit_failure: .xword 0x20026,1
eth_dst: .byte 0xff,0xff,0xff,0xff,0xff,0xff
eth_src: .byte 0x02,0,0,0,0,1
eth_zero: .byte 0,0,0,0,0,0
eth_multicast_src: .byte 0x03,0,0,0,0,1
eth_expected: .byte 0xff,0xff,0xff,0xff,0xff,0xff,0x02,0,0,0,0,1,0x08,0
eth_expected_arp: .byte 0x02,0,0,0,0,2,0x02,0,0,0,0,1,0x08,0x06
ipv4_expected: .byte 0x45,0x10,0,28,0x12,0x34,0x40,0,64,17,0x66,0x8c
                .byte 192,0,2,1,255,255,255,255

.section .data,"aw"
.balign 8
ipv4_args:
    .byte 192,0,2,1,255,255,255,255
    .hword 28,0x1234,0x4000
    .byte 64,17,0x10,0
    .zero 6
ipv4_alias: .zero K18_IPV4_BUILD_ARGS_BYTES
eth_overlap:
    .byte 0x02,0,0,0,0,1
    .byte 0x02,0,0,0,0,2
.section .bss,"aw",%nobits
.balign 8
eth_out: .zero 32
ipv4_out: .zero 32
.balign 16
model_stack: .zero 4096
model_stack_top:
.section .note.GNU-stack,"",%progbits
