// SPDX-License-Identifier: Apache-2.0
#include "net_l2_abi.inc"

.section .text.boot,"ax"
.global _start
_start:
    msr daifset, #15
    adrp x9, stack_top
    add x9, x9, :lo12:stack_top
    mov sp, x9
    bl test_ethernet
    cbnz x0, .Lfail_eth
    bl test_arp_parse
    cbnz x0, .Lfail_arp_parse
    bl test_arp_write
    cbnz x0, .Lfail_arp_write
    ldr x0, =msg_pass
    b .Lexit
.Lfail_eth:
    ldr x0, =msg_eth
    b .Lexit_fail
.Lfail_arp_parse:
    ldr x0, =msg_arp_parse
    b .Lexit_fail
.Lfail_arp_write:
    ldr x0, =msg_arp_write
.Lexit_fail:
    bl semihost_write0
    mov x0, #0x20
    ldr x1, =exit_failure
    hlt #0xf000
    b .Lhalt
.Lexit:
    bl semihost_write0
    mov x0, #0x20
    ldr x1, =exit_success
    hlt #0xf000
.Lhalt:
    wfe
    b .Lhalt

semihost_write0:
    mov x1, x0
    mov x0, #4
    hlt #0xf000
    ret

.section .text.tests,"ax"
.macro ASSERT_BYTES actual, expected, count, failure
    mov x14, #0
.Lassert_bytes_loop\@:
    ldrb w15, [\actual, x14]
    ldrb w16, [\expected, x14]
    cmp w15, w16
    b.ne \failure
    add x14, x14, #1
    cmp x14, #\count
    b.lo .Lassert_bytes_loop\@
.endm

test_ethernet:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    ldr x0, =eth_frame
    mov x1, #14
    ldr x2, =eth_out
    bl k18_net_eth_parse
    cbnz x0, .Leth_fail
    ldr x9, =eth_out
    ldrh w10, [x9, #K18_ETH_OUT_TYPE]
    mov w11, #0x0806
    cmp w10, w11
    b.ne .Leth_fail
    ldrb w10, [x9, #K18_ETH_OUT_DST]
    cmp w10, #0xff
    b.ne .Leth_fail
    ldrb w10, [x9, #K18_ETH_OUT_SRC]
    cmp w10, #0x02
    b.ne .Leth_fail
    // Fixed-size output can safely alias a minimum-sized frame.
    ldr x0, =eth_alias
    mov x1, #14
    mov x2, x0
    bl k18_net_eth_parse
    cbnz x0, .Leth_fail
    ldr x9, =eth_alias
    ldrh w10, [x9, #K18_ETH_OUT_TYPE]
    mov w11, #0x0806
    cmp w10, w11
    b.ne .Leth_fail
    // One byte too short, null input, and null output must reject.
    ldr x0, =eth_frame
    mov x1, #13
    ldr x2, =eth_out
    bl k18_net_eth_parse
    cmp x0, #K18_NET_ERR_LENGTH
    b.ne .Leth_fail
    mov x0, xzr
    mov x1, #14
    ldr x2, =eth_out
    bl k18_net_eth_parse
    cmp x0, #K18_NET_ERR_ARGUMENT
    b.ne .Leth_fail
    ldr x0, =eth_frame
    mov x1, #14
    mov x2, #-8
    bl k18_net_eth_parse
    cmp x0, #K18_NET_ERR_ARGUMENT
    b.ne .Leth_fail
    mov x0, #-8
    mov x1, #14
    ldr x2, =eth_out
    bl k18_net_eth_parse
    cmp x0, #K18_NET_ERR_ARGUMENT
    b.ne .Leth_fail
    ldr x0, =eth_frame
    mov x1, #14
    mov x2, xzr
    bl k18_net_eth_parse
    cmp x0, #K18_NET_ERR_ARGUMENT
    b.ne .Leth_fail
    mov x0, xzr
    b .Leth_done
.Leth_fail:
    mov x0, #1
.Leth_done:
    ldp x29, x30, [sp], #16
    ret

test_arp_parse:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    // Parser output partially overlaps its input; it must snapshot before writing.
    ldr x0, =arp_alias
    mov x1, #28
    add x2, x0, #4
    bl k18_net_arp_parse
    cbnz x0, .Larp_parse_fail
    ldr x9, =arp_alias+4
    ldrh w10, [x9, #K18_ARP_OUT_OPCODE]
    cmp w10, #1
    b.ne .Larp_alias_opcode_fail
    add x9, x9, #K18_ARP_OUT_SHA
    ldr x10, =arp_payload+8
    ASSERT_BYTES x9, x10, 20, .Larp_alias_fields_fail
    ldr x9, =arp_alias+4
    ldrb w10, [x9, #22]
    cbnz w10, .Larp_alias_reserved_fail
    ldrb w10, [x9, #23]
    cbnz w10, .Larp_alias_reserved_fail
    ldr x0, =arp_payload
    mov x1, #28
    ldr x2, =arp_out
    bl k18_net_arp_parse
    cbnz x0, .Larp_parse_fail
    ldr x9, =arp_out
    ldrh w10, [x9, #K18_ARP_OUT_OPCODE]
    cmp w10, #1
    b.ne .Larp_parse_fail
    ldrb w10, [x9, #K18_ARP_OUT_SPA]
    cmp w10, #192
    b.ne .Larp_parse_fail
    ldrb w10, [x9, #K18_ARP_OUT_SPA+3]
    cmp w10, #10
    b.ne .Larp_parse_fail
    // Reject short, malformed format, bad operation, and null output.
    ldr x0, =arp_payload
    mov x1, #27
    ldr x2, =arp_out
    bl k18_net_arp_parse
    cmp x0, #K18_NET_ERR_LENGTH
    b.ne .Larp_parse_fail
    ldr x0, =arp_bad_hlen
    mov x1, #28
    ldr x2, =arp_out
    bl k18_net_arp_parse
    cmp x0, #K18_NET_ERR_FORMAT
    b.ne .Larp_parse_fail
    ldr x0, =arp_bad_hrd
    mov x1, #28
    ldr x2, =arp_out
    bl k18_net_arp_parse
    cmp x0, #K18_NET_ERR_FORMAT
    b.ne .Larp_parse_fail
    ldr x0, =arp_bad_pro
    mov x1, #28
    ldr x2, =arp_out
    bl k18_net_arp_parse
    cmp x0, #K18_NET_ERR_FORMAT
    b.ne .Larp_parse_fail
    ldr x0, =arp_bad_op
    mov x1, #28
    ldr x2, =arp_out
    bl k18_net_arp_parse
    cmp x0, #K18_NET_ERR_FORMAT
    b.ne .Larp_parse_fail
    ldr x0, =arp_bad_plen
    mov x1, #28
    ldr x2, =arp_out
    bl k18_net_arp_parse
    cmp x0, #K18_NET_ERR_FORMAT
    b.ne .Larp_parse_fail
    // Padding is accepted; wrapping input and output pointer ranges are not.
    ldr x0, =arp_payload
    mov x1, #60
    ldr x2, =arp_out
    bl k18_net_arp_parse
    cbnz x0, .Larp_parse_fail
    mov x0, #-8
    mov x1, #28
    ldr x2, =arp_out
    bl k18_net_arp_parse
    cmp x0, #K18_NET_ERR_ARGUMENT
    b.ne .Larp_parse_fail
    ldr x0, =arp_payload
    mov x1, #28
    mov x2, #-8
    bl k18_net_arp_parse
    cmp x0, #K18_NET_ERR_ARGUMENT
    b.ne .Larp_parse_fail
    ldr x0, =arp_payload
    mov x1, #28
    mov x2, xzr
    bl k18_net_arp_parse
    cmp x0, #K18_NET_ERR_ARGUMENT
    b.ne .Larp_parse_fail
    mov x0, xzr
    b .Larp_parse_done
.Larp_parse_fail:
    mov x0, #1
.Larp_parse_done:
    ldp x29, x30, [sp], #16
    ret
.Larp_alias_opcode_fail:
    ldr x0, =msg_arp_alias_opcode
    b .Lexit_fail
.Larp_alias_fields_fail:
    ldr x0, =msg_arp_alias_fields
    b .Lexit_fail
.Larp_alias_reserved_fail:
    ldr x0, =msg_arp_alias_reserved
    b .Lexit_fail

test_arp_write:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    ldr x0, =arp_written
    mov x1, #28
    mov x2, #2
    ldr x3, =local_mac
    ldr x4, =local_ip
    ldr x5, =peer_mac
    ldr x6, =peer_ip
    bl k18_net_arp_write
    cbnz x0, .Larp_write_build_fail
    ldr x0, =arp_written
    mov x1, #28
    ldr x2, =arp_roundtrip
    bl k18_net_arp_parse
    cbnz x0, .Larp_write_parse_fail
    ldr x9, =arp_roundtrip
    ldrh w10, [x9, #K18_ARP_OUT_OPCODE]
    cmp w10, #2
    b.ne .Larp_write_opcode_fail
    ldrb w10, [x9, #K18_ARP_OUT_TPA+3]
    cmp w10, #20
    b.ne .Larp_write_tpa_fail
    ldr x0, =arp_written
    mov x1, #27
    mov x2, #1
    ldr x3, =local_mac
    ldr x4, =local_ip
    ldr x5, =peer_mac
    ldr x6, =peer_ip
    bl k18_net_arp_write
    cmp x0, #K18_NET_ERR_LENGTH
    b.ne .Larp_write_short_fail
    ldr x0, =arp_written
    mov x1, #28
    mov x2, #1
    mov x3, xzr
    ldr x4, =local_ip
    ldr x5, =peer_mac
    ldr x6, =peer_ip
    bl k18_net_arp_write
    cmp x0, #K18_NET_ERR_ARGUMENT
    b.ne .Larp_write_badop_fail
    ldr x0, =arp_written
    mov x1, #28
    mov x2, #3
    ldr x3, =local_mac
    ldr x4, =local_ip
    ldr x5, =peer_mac
    ldr x6, =peer_ip
    bl k18_net_arp_write
    cmp x0, #K18_NET_ERR_FORMAT
    b.ne .Larp_write_badop_fail
    mov x0, #-8
    mov x1, #28
    mov x2, #1
    ldr x3, =local_mac
    ldr x4, =local_ip
    ldr x5, =peer_mac
    ldr x6, =peer_ip
    bl k18_net_arp_write
    cmp x0, #K18_NET_ERR_ARGUMENT
    b.ne .Larp_write_badop_fail
    // This input MAC aliases the destination, so the writer must snapshot it
    // before writing the ARP header over the first six bytes.
    ldr x0, =arp_write_alias
    mov x1, #28
    mov x2, #1
    mov x3, x0
    ldr x4, =local_ip
    ldr x5, =peer_mac
    ldr x6, =peer_ip
    bl k18_net_arp_write
    cbnz x0, .Larp_write_badop_fail
    ldr x0, =arp_write_alias
    mov x1, #28
    ldr x2, =arp_roundtrip
    bl k18_net_arp_parse
    cbnz x0, .Larp_write_parse_fail
    ldr x9, =arp_roundtrip
    ldrh w10, [x9, #K18_ARP_OUT_OPCODE]
    cmp w10, #1
    b.ne .Larp_write_alias_fail
    add x9, x9, #K18_ARP_OUT_SHA
    ldr x10, =arp_write_alias_mac
    ASSERT_BYTES x9, x10, 6, .Larp_write_alias_fail
    ldr x9, =arp_roundtrip+K18_ARP_OUT_SPA
    ldr x10, =local_ip
    ASSERT_BYTES x9, x10, 4, .Larp_write_alias_fail
    ldr x9, =arp_roundtrip+K18_ARP_OUT_THA
    ldr x10, =peer_mac
    ASSERT_BYTES x9, x10, 6, .Larp_write_alias_fail
    ldr x9, =arp_roundtrip+K18_ARP_OUT_TPA
    ldr x10, =peer_ip
    ASSERT_BYTES x9, x10, 4, .Larp_write_alias_fail
    mov x0, xzr
    b .Larp_write_done
.Larp_write_done:
    ldp x29, x30, [sp], #16
    ret
.Larp_write_build_fail:
    ldr x0, =msg_write_build
    b .Lexit_fail
.Larp_write_parse_fail:
    ldr x0, =msg_write_parse
    b .Lexit_fail
.Larp_write_opcode_fail:
    ldr x0, =msg_write_opcode
    b .Lexit_fail
.Larp_write_tpa_fail:
    ldr x0, =msg_write_tpa
    b .Lexit_fail
.Larp_write_short_fail:
    ldr x0, =msg_write_short
    b .Lexit_fail
.Larp_write_badop_fail:
    ldr x0, =msg_write_badop
    b .Lexit_fail
.Larp_write_alias_fail:
    ldr x0, =msg_write_alias
    b .Lexit_fail

.section .rodata,"a"
msg_pass: .asciz "NET_L2_MODEL_PASS\n"
msg_eth: .asciz "NET_L2_FAIL_ETH\n"
msg_arp_parse: .asciz "NET_L2_FAIL_ARP_PARSE\n"
msg_arp_alias_opcode: .asciz "NET_L2_FAIL_ARP_ALIAS_OPCODE\n"
msg_arp_alias_fields: .asciz "NET_L2_FAIL_ARP_ALIAS_FIELDS\n"
msg_arp_alias_reserved: .asciz "NET_L2_FAIL_ARP_ALIAS_RESERVED\n"
msg_arp_write: .asciz "NET_L2_FAIL_ARP_WRITE\n"
msg_write_build: .asciz "NET_L2_FAIL_BUILD\n"
msg_write_parse: .asciz "NET_L2_FAIL_WRITE_PARSE\n"
msg_write_opcode: .asciz "NET_L2_FAIL_WRITE_OPCODE\n"
msg_write_tpa: .asciz "NET_L2_FAIL_WRITE_TPA\n"
msg_write_short: .asciz "NET_L2_FAIL_WRITE_SHORT\n"
msg_write_badop: .asciz "NET_L2_FAIL_WRITE_BADOP\n"
msg_write_alias: .asciz "NET_L2_FAIL_WRITE_ALIAS\n"
.balign 8
exit_success: .dword 0x20026, 0
exit_failure: .dword 0x20026, 1

.section .data,"aw"
.balign 8
eth_frame: .byte 0xff,0xff,0xff,0xff,0xff,0xff,0x02,0x11,0x22,0x33,0x44,0x55,0x08,0x06
eth_alias: .byte 0xff,0xff,0xff,0xff,0xff,0xff,0x02,0x11,0x22,0x33,0x44,0x55,0x08,0x06
arp_payload: .byte 0x00,0x01,0x08,0x00,0x06,0x04,0x00,0x01
            .byte 0x02,0x11,0x22,0x33,0x44,0x55,192,0,2,10
            .byte 0,0,0,0,0,0,192,0,2,20
            .space 32, 0
arp_bad_hlen: .byte 0x00,0x01,0x08,0x00,0x05,0x04,0x00,0x01
              .byte 0x02,0x11,0x22,0x33,0x44,0x55,192,0,2,10,0,0,0,0,0,0,192,0,2,20
arp_bad_hrd: .byte 0x00,0x02,0x08,0x00,0x06,0x04,0x00,0x01
             .byte 0x02,0x11,0x22,0x33,0x44,0x55,192,0,2,10,0,0,0,0,0,0,192,0,2,20
arp_bad_pro: .byte 0x00,0x01,0x08,0x01,0x06,0x04,0x00,0x01
             .byte 0x02,0x11,0x22,0x33,0x44,0x55,192,0,2,10,0,0,0,0,0,0,192,0,2,20
arp_bad_op: .byte 0x00,0x01,0x08,0x00,0x06,0x04,0x00,0x03
            .byte 0x02,0x11,0x22,0x33,0x44,0x55,192,0,2,10,0,0,0,0,0,0,192,0,2,20
arp_bad_plen: .byte 0x00,0x01,0x08,0x00,0x06,0x05,0x00,0x01
              .byte 0x02,0x11,0x22,0x33,0x44,0x55,192,0,2,10,0,0,0,0,0,0,192,0,2,20
local_mac: .byte 0x02,0xaa,0xbb,0xcc,0xdd,0xee
peer_mac: .byte 0x02,0x11,0x22,0x33,0x44,0x55
local_ip: .byte 192,0,2,10
peer_ip: .byte 192,0,2,20
.balign 8
eth_out: .space K18_ETH_OUT_BYTES
arp_out: .space K18_ARP_OUT_BYTES
arp_roundtrip: .space K18_ARP_OUT_BYTES
arp_written: .space 28
arp_alias: .byte 0x00,0x01,0x08,0x00,0x06,0x04,0x00,0x01
           .byte 0x02,0x11,0x22,0x33,0x44,0x55,192,0,2,10
           .byte 0,0,0,0,0,0,192,0,2,20
arp_write_alias_mac: .byte 0x02,0xa1,0xb2,0xc3,0xd4,0xe5
arp_write_alias: .byte 0x02,0xa1,0xb2,0xc3,0xd4,0xe5
                 .space 22, 0

.section .bss,"aw",%nobits
.balign 16
stack: .space 8192
stack_top:
