// SPDX-License-Identifier: Apache-2.0
#include "net_tcp_frame_abi.inc"

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    adrp    x9, frame6_stack_top
    add     x9, x9, :lo12:frame6_stack_top
    mov     sp, x9

    bl      frame6_fill_output
    ldr     x0, =frame6_addr
    ldr     x1, =frame6_tcp_args
    ldr     x2, =frame6_payload
    mov     x3, #3
    ldr     x4, =frame6_output
    mov     x5, #128
    ldr     x6, =frame6_segment
    mov     x7, #64
    bl      k18_net_tcp_frame6_build
    cbnz    x0, fail_valid
    cmp     x1, #77
    b.ne    fail_valid
    ldr     x9, =frame6_output
    ldr     x10, =frame6_expected
    mov     x11, #77
.Lframe6_compare:
    cbz     x11, .Lframe6_equal
    ldrb    w12, [x9], #1
    ldrb    w13, [x10], #1
    cmp     w12, w13
    b.ne    fail_bytes
    sub     x11, x11, #1
    b       .Lframe6_compare
.Lframe6_equal:

    // A packet beyond the configured MTU is rejected before output changes.
    bl      frame6_fill_output
    ldr     x9, =frame6_addr
    mov     w10, #1280
    strh    w10, [x9, #K18_TCP_FRAME6_ADDR_MTU]
    ldr     x0, =frame6_addr
    ldr     x1, =frame6_tcp_args
    ldr     x2, =frame6_long_payload
    mov     x3, #1221
    ldr     x4, =frame6_output
    mov     x5, #1400
    ldr     x6, =frame6_segment
    mov     x7, #65536
    bl      k18_net_tcp_frame6_build
    cmp     x0, #K18_TCP_FRAME_LENGTH
    b.ne    fail_mtu_length
    bl      frame6_check_sentinel
    cbnz    x0, fail_sentinel
    ldr     x9, =frame6_addr
    mov     w10, #1500
    strh    w10, [x9, #K18_TCP_FRAME6_ADDR_MTU]

    // A too-small output leaves every byte untouched.
    bl      frame6_fill_output
    bl      frame6_call_small
    cmp     x0, #K18_TCP_FRAME_CAPACITY
    b.ne    fail_capacity
    bl      frame6_check_sentinel
    cbnz    x0, fail_sentinel

    // Reject undersized MTUs, multicast addresses and oversized payloads.
    ldr     x9, =frame6_addr
    mov     w10, #1279
    strh    w10, [x9, #K18_TCP_FRAME6_ADDR_MTU]
    bl      frame6_call
    cmp     x0, #K18_TCP_FRAME_FORMAT
    b.ne    fail_mtu_min
    ldr     x9, =frame6_addr
    mov     w10, #1500
    strh    w10, [x9, #K18_TCP_FRAME6_ADDR_MTU]
    mov     w10, #0xff
    strb    w10, [x9, #K18_TCP_FRAME6_ADDR_DST_IP]
    bl      frame6_call
    cmp     x0, #K18_TCP_FRAME_FORMAT
    b.ne    fail_multicast
    ldr     x9, =frame6_addr
    strb    wzr, [x9, #K18_TCP_FRAME6_ADDR_DST_IP]
    ldr     x0, =frame6_addr
    ldr     x1, =frame6_tcp_args
    mov     x2, xzr
    mov     x3, #(K18_TCP_FRAME6_MAX_PAYLOAD+1)
    ldr     x4, =frame6_output
    mov     x5, #65536
    ldr     x6, =frame6_segment
    mov     x7, #65536
    bl      k18_net_tcp_frame6_build
    cmp     x0, #K18_TCP_FRAME_LENGTH
    b.ne    fail_oversize
    cbnz    x1, fail_oversize

    ldr     x1, =frame6_pass
    b       .Lframe6_exit_success
fail_valid:
    cmp     x0, #K18_TCP_FRAME_ARGUMENT
    b.eq    fail_valid_argument
    cmp     x0, #K18_TCP_FRAME_LENGTH
    b.eq    fail_valid_length
    cmp     x0, #K18_TCP_FRAME_FORMAT
    b.eq    fail_valid_format
    cmp     x0, #K18_TCP_FRAME_CAPACITY
    b.eq    fail_valid_capacity
    cmp     x0, #K18_TCP_FRAME_CHECKSUM
    b.eq    fail_valid_checksum
    ldr     x1, =frame6_fail_valid
    b       .Lframe6_exit_failure
fail_valid_argument: ldr x1, =frame6_fail_arg; b .Lframe6_exit_failure
fail_valid_length:   ldr x1, =frame6_fail_len; b .Lframe6_exit_failure
fail_valid_format:   ldr x1, =frame6_fail_format; b .Lframe6_exit_failure
fail_valid_capacity: ldr x1, =frame6_fail_cap; b .Lframe6_exit_failure
fail_valid_checksum: ldr x1, =frame6_fail_sum; b .Lframe6_exit_failure
fail_bytes:      ldr x1, =frame6_fail_bytes; b .Lframe6_exit_failure
fail_mtu_length: ldr x1, =frame6_fail_mtu_len; b .Lframe6_exit_failure
fail_capacity:   ldr x1, =frame6_fail_capacity; b .Lframe6_exit_failure
fail_mtu_min:    ldr x1, =frame6_fail_mtu_min; b .Lframe6_exit_failure
fail_multicast:  ldr x1, =frame6_fail_multicast; b .Lframe6_exit_failure
fail_oversize:   ldr x1, =frame6_fail_oversize; b .Lframe6_exit_failure
fail_sentinel:   ldr x1, =frame6_fail_sentinel
.Lframe6_exit_failure:
    mov     x0, #0x04
    hlt     #0xf000
    ldr     x1, =frame6_exit_failure_record
    mov     x0, #0x20
    hlt     #0xf000
.Lframe6_exit_success:
    mov     x0, #0x04
    hlt     #0xf000
    ldr     x1, =frame6_exit_success_record
    mov     x0, #0x20
    hlt     #0xf000

frame6_call:
    ldr     x0, =frame6_addr
    ldr     x1, =frame6_tcp_args
    ldr     x2, =frame6_payload
    mov     x3, #3
    ldr     x4, =frame6_output
    mov     x5, #128
    ldr     x6, =frame6_segment
    mov     x7, #64
    b       k18_net_tcp_frame6_build
frame6_call_small:
    ldr     x0, =frame6_addr
    ldr     x1, =frame6_tcp_args
    ldr     x2, =frame6_payload
    mov     x3, #3
    ldr     x4, =frame6_output
    mov     x5, #74
    ldr     x6, =frame6_segment
    mov     x7, #64
    b       k18_net_tcp_frame6_build
frame6_fill_output:
    ldr     x9, =frame6_output
    mov     w10, #0x5a
    mov     x11, #1400
.Lframe6_fill:
    strb    w10, [x9], #1
    subs    x11, x11, #1
    b.ne    .Lframe6_fill
    ret
frame6_check_sentinel:
    ldr     x9, =frame6_output
    mov     x10, #0x5a
    mov     x11, #1400
.Lframe6_sentinel:
    ldrb    w12, [x9], #1
    cmp     w12, w10
    b.ne    .Lframe6_sentinel_bad
    subs    x11, x11, #1
    b.ne    .Lframe6_sentinel
    mov     x0, xzr
    ret
.Lframe6_sentinel_bad:
    mov     x0, #1
    ret

.section .rodata,"a"
frame6_expected:
    .byte 0x02,0,0,0,0,2,0x02,0,0,0,0,1,0x86,0xdd
    .byte 0x62,0xe0,0,0,0,0x17,6,64
    .byte 0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,1
    .byte 0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,2
    .byte 0x30,0x39,0,0x50,1,2,3,4,0,0,0,0,0x50,0x18,0x10,0
    .byte 0x4b,0x63,0,0,0x61,0x62,0x63
frame6_pass: .asciz "NET_TCP_FRAME6_MODEL_PASS"
frame6_fail_valid: .asciz "NET_TCP_FRAME6_FAIL_VALID"
frame6_fail_arg: .asciz "NET_TCP_FRAME6_FAIL_ARGUMENT"
frame6_fail_len: .asciz "NET_TCP_FRAME6_FAIL_LENGTH"
frame6_fail_format: .asciz "NET_TCP_FRAME6_FAIL_FORMAT"
frame6_fail_cap: .asciz "NET_TCP_FRAME6_FAIL_TCP_CAPACITY"
frame6_fail_sum: .asciz "NET_TCP_FRAME6_FAIL_CHECKSUM"
frame6_fail_bytes: .asciz "NET_TCP_FRAME6_FAIL_BYTES"
frame6_fail_mtu_len: .asciz "NET_TCP_FRAME6_FAIL_MTU_LENGTH"
frame6_fail_capacity: .asciz "NET_TCP_FRAME6_FAIL_CAPACITY"
frame6_fail_mtu_min: .asciz "NET_TCP_FRAME6_FAIL_MIN_MTU"
frame6_fail_multicast: .asciz "NET_TCP_FRAME6_FAIL_MULTICAST"
frame6_fail_oversize: .asciz "NET_TCP_FRAME6_FAIL_OVERSIZE"
frame6_fail_sentinel: .asciz "NET_TCP_FRAME6_FAIL_SENTINEL"
frame6_exit_success_record: .xword 0x20026,0
frame6_exit_failure_record: .xword 0x20026,1

.section .data,"aw"
.balign 8
frame6_addr:
    .byte 0x02,0,0,0,0,1,0x02,0,0,0,0,2
    .byte 0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,1
    .byte 0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,2
    .byte 64,0x2e
    .hword 1500
frame6_tcp_args:
    .hword 12345,80
    .word 0x01020304,0
    .hword (K18_TCP_FLAG_PSH | K18_TCP_FLAG_ACK),4096
    .hword 0,0
    .word 0
frame6_payload: .ascii "abc"
frame6_long_payload: .zero 1221

.section .bss,"aw",%nobits
.balign 8
frame6_output: .zero 1400
frame6_segment: .zero 65536
.balign 16
frame6_stack: .zero 4096
frame6_stack_top:
.section .note.GNU-stack,"",%progbits
