// SPDX-License-Identifier: Apache-2.0
#include "net_tcp_frame_abi.inc"

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    adrp    x9, frame_stack_top
    add     x9, x9, :lo12:frame_stack_top
    mov     sp, x9

    // Build one odd-length TCP payload and compare the complete Ethernet frame.
    bl      fill_output
    bl      call_valid
    cbnz    x0, fail_valid
    cmp     x1, #57
    b.ne    fail_valid
    ldr     x9, =frame_output
    ldr     x10, =frame_expected
    mov     x11, #57
.Lcompare_frame:
    cbz     x11, .Lframe_equal
    ldrb    w12, [x9], #1
    ldrb    w13, [x10], #1
    cmp     w12, w13
    b.ne    fail_frame_bytes
    sub     x11, x11, #1
    b       .Lcompare_frame
.Lframe_equal:

    // Too-small output capacity is rejected without changing the destination.
    bl      fill_output
    ldr     x0, =frame_addr
    ldr     x1, =tcp_args
    ldr     x2, =frame_payload
    mov     x3, #3
    ldr     x4, =frame_output
    mov     x5, #56
    ldr     x6, =segment_scratch
    mov     x7, #64
    bl      k18_net_tcp_frame4_build
    cmp     x0, #K18_TCP_FRAME_CAPACITY
    b.ne    fail_capacity
    cbnz    x1, fail_capacity
    bl      check_sentinel
    cbnz    x0, fail_sentinel

    // The caller-provided temporary segment must also fit before any publish.
    bl      fill_output
    ldr     x0, =frame_addr
    ldr     x1, =tcp_args
    ldr     x2, =frame_payload
    mov     x3, #3
    ldr     x4, =frame_output
    mov     x5, #64
    ldr     x6, =segment_scratch
    mov     x7, #22
    bl      k18_net_tcp_frame4_build
    cmp     x0, #K18_TCP_FRAME_CAPACITY
    b.ne    fail_scratch_capacity
    cbnz    x1, fail_scratch_capacity
    bl      check_sentinel
    cbnz    x0, fail_sentinel

    // Invalid TTL and multicast source MAC fail before output publication.
    bl      fill_output
    ldr     x9, =frame_addr
    strb    wzr, [x9, #K18_TCP_FRAME_ADDR_TTL]
    bl      call_valid
    cmp     x0, #K18_TCP_FRAME_FORMAT
    b.ne    fail_ttl
    bl      check_sentinel
    cbnz    x0, fail_sentinel
    ldr     x9, =frame_addr
    mov     w10, #64
    strb    w10, [x9, #K18_TCP_FRAME_ADDR_TTL]

    mov     w10, #3
    strb    w10, [x9, #K18_TCP_FRAME_ADDR_SRC_MAC]
    bl      call_valid
    cmp     x0, #K18_TCP_FRAME_FORMAT
    b.ne    fail_mac
    bl      check_sentinel
    cbnz    x0, fail_sentinel
    ldr     x9, =frame_addr
    mov     w10, #2
    strb    w10, [x9, #K18_TCP_FRAME_ADDR_SRC_MAC]

    // Invalid source IP and TCP reserved flags are rejected before publish.
    bl      fill_output
    ldr     x9, =frame_addr
    mov     w10, #224
    strb    w10, [x9, #K18_TCP_FRAME_ADDR_SRC_IP]
    bl      call_valid
    cmp     x0, #K18_TCP_FRAME_FORMAT
    b.ne    fail_ip
    bl      check_sentinel
    cbnz    x0, fail_sentinel
    ldr     x9, =frame_addr
    mov     w10, #192
    strb    w10, [x9, #K18_TCP_FRAME_ADDR_SRC_IP]

    bl      fill_output
    ldr     x9, =tcp_args
    ldrh    w10, [x9, #K18_TCP_BUILD_FLAGS]
    strh    w10, [x9, #K18_TCP_BUILD_FLAGS]
    mov     w11, #0x200
    strh    w11, [x9, #K18_TCP_BUILD_FLAGS]
    bl      call_valid
    cmp     x0, #K18_TCP_FRAME_FORMAT
    b.ne    fail_tcp_args
    bl      check_sentinel
    cbnz    x0, fail_sentinel
    ldr     x9, =tcp_args
    mov     w10, #(K18_TCP_FLAG_PSH | K18_TCP_FLAG_ACK)
    strh    w10, [x9, #K18_TCP_BUILD_FLAGS]

    // Output may not alias the address record, even with a padded gap before args.
    ldr     x0, =frame_addr
    ldr     x1, =tcp_args
    ldr     x2, =frame_payload
    mov     x3, #3
    ldr     x4, =frame_addr
    mov     x5, #64
    ldr     x6, =segment_scratch
    mov     x7, #64
    bl      k18_net_tcp_frame4_build
    cmp     x0, #K18_TCP_FRAME_ARGUMENT
    b.ne    fail_output_alias
    cbnz    x1, fail_output_alias
    bl      check_addr_original
    cbnz    x0, fail_addr_changed

    // Temporary TCP segment may not overwrite the address record either.
    bl      fill_output
    ldr     x0, =frame_addr
    ldr     x1, =tcp_args
    ldr     x2, =frame_payload
    mov     x3, #3
    ldr     x4, =frame_output
    mov     x5, #64
    ldr     x6, =frame_addr
    mov     x7, #64
    bl      k18_net_tcp_frame4_build
    cmp     x0, #K18_TCP_FRAME_ARGUMENT
    b.ne    fail_scratch_alias
    cbnz    x1, fail_scratch_alias
    bl      check_sentinel
    cbnz    x0, fail_sentinel
    bl      check_addr_original
    cbnz    x0, fail_addr_changed

    // Reject a payload too large for IPv4 without dereferencing its pointer.
    ldr     x0, =frame_addr
    ldr     x1, =tcp_args
    mov     x2, xzr
    mov     x3, #(K18_TCP_FRAME_MAX_PAYLOAD+1)
    ldr     x4, =frame_output
    mov     x5, #65536
    ldr     x6, =segment_scratch
    mov     x7, #65536
    bl      k18_net_tcp_frame4_build
    cmp     x0, #K18_TCP_FRAME_LENGTH
    b.ne    fail_length
    cbnz    x1, fail_length

    mov     x0, #0x04
    ldr     x1, =pass_message
    hlt     #0xf000
    ldr     x1, =exit_success
    mov     x0, #0x20
    hlt     #0xf000

call_valid:
    ldr     x0, =frame_addr
    ldr     x1, =tcp_args
    ldr     x2, =frame_payload
    mov     x3, #3
    ldr     x4, =frame_output
    mov     x5, #64
    ldr     x6, =segment_scratch
    mov     x7, #64
    b       k18_net_tcp_frame4_build

fill_output:
    ldr     x9, =frame_output
    mov     w10, #0x5a
    mov     x11, #64
.Lfill:
    strb    w10, [x9], #1
    subs    x11, x11, #1
    b.ne    .Lfill
    ret

check_sentinel:
    ldr     x9, =frame_output
    mov     x10, #0x5a
    mov     x11, #64
.Lcheck_sentinel:
    ldrb    w12, [x9], #1
    cmp     w12, w10
    b.ne    .Lbad_sentinel
    subs    x11, x11, #1
    b.ne    .Lcheck_sentinel
    mov     x0, xzr
    ret
.Lbad_sentinel:
    mov     x0, #1
    ret

check_addr_original:
    ldr     x9, =frame_addr
    ldr     x10, =frame_addr_expected
    mov     x11, #K18_TCP_FRAME_ADDR_BYTES
.Lcheck_addr:
    cbz     x11, .Laddr_equal
    ldrb    w12, [x9], #1
    ldrb    w13, [x10], #1
    cmp     w12, w13
    b.ne    .Laddr_changed
    sub     x11, x11, #1
    b       .Lcheck_addr
.Laddr_equal:
    mov     x0, xzr
    ret
.Laddr_changed:
    mov     x0, #1
    ret

fail_valid:       ldr x1, =msg_valid; b .Lfail
fail_frame_bytes:
    ldr     x1, =msg_frame_bytes
    mov     x0, #0x04
    hlt     #0xf000
    ldr     x9, =frame_output
    ldr     x10, =hex_digits
    mov     x11, #57
.Ldump_frame:
    cbz     x11, .Ldump_done
    ldrb    w12, [x9], #1
    lsr     w13, w12, #4
    and     w14, w12, #15
    ldrb    w15, [x10, w13, uxtw]
    ldrb    w16, [x10, w14, uxtw]
    ldr     x17, =debug_char
    strb    w15, [x17]
    mov     x0, #3
    mov     x1, x17
    hlt     #0xf000
    strb    w16, [x17]
    mov     x0, #3
    mov     x1, x17
    hlt     #0xf000
    sub     x11, x11, #1
    b       .Ldump_frame
.Ldump_done:
    ldr     x17, =debug_char
    mov     w15, #10
    strb    w15, [x17]
    mov     x0, #3
    mov     x1, x17
    hlt     #0xf000
    ldr     x1, =msg_frame_bytes
    b       .Lfail
fail_capacity:    ldr x1, =msg_capacity; b .Lfail
fail_scratch_capacity: ldr x1, =msg_scratch_capacity; b .Lfail
fail_output_alias: ldr x1, =msg_output_alias; b .Lfail
fail_scratch_alias: ldr x1, =msg_scratch_alias; b .Lfail
fail_addr_changed: ldr x1, =msg_addr_changed; b .Lfail
fail_ttl:         ldr x1, =msg_ttl; b .Lfail
fail_mac:         ldr x1, =msg_mac; b .Lfail
fail_ip:          ldr x1, =msg_ip; b .Lfail
fail_tcp_args:    ldr x1, =msg_tcp_args; b .Lfail
fail_length:      ldr x1, =msg_length; b .Lfail
fail_sentinel:    ldr x1, =msg_sentinel; b .Lfail
.Lfail:
    mov     x0, #0x04
    hlt     #0xf000
    ldr     x1, =exit_failure
    mov     x0, #0x20
    hlt     #0xf000
.Lhalt:
    wfe
    b       .Lhalt

.section .rodata,"a"
pass_message:       .asciz "NET_TCP_FRAME_MODEL_PASS"
msg_valid:          .asciz "NET_TCP_FRAME_FAIL_VALID"
msg_frame_bytes:    .asciz "NET_TCP_FRAME_FAIL_BYTES"
msg_capacity:       .asciz "NET_TCP_FRAME_FAIL_CAPACITY"
msg_scratch_capacity: .asciz "NET_TCP_FRAME_FAIL_SCRATCH_CAPACITY"
msg_output_alias:   .asciz "NET_TCP_FRAME_FAIL_OUTPUT_ALIAS"
msg_scratch_alias:  .asciz "NET_TCP_FRAME_FAIL_SCRATCH_ALIAS"
msg_addr_changed:   .asciz "NET_TCP_FRAME_FAIL_ADDR_CHANGED"
msg_ttl:            .asciz "NET_TCP_FRAME_FAIL_TTL"
msg_mac:            .asciz "NET_TCP_FRAME_FAIL_MAC"
msg_ip:             .asciz "NET_TCP_FRAME_FAIL_IP"
msg_tcp_args:       .asciz "NET_TCP_FRAME_FAIL_TCP_ARGS"
msg_length:         .asciz "NET_TCP_FRAME_FAIL_LENGTH"
msg_sentinel:       .asciz "NET_TCP_FRAME_FAIL_SENTINEL"
hex_digits:         .ascii "0123456789abcdef"
exit_success:       .xword 0x20026,0
exit_failure:       .xword 0x20026,1

.section .data,"aw"
debug_char: .byte 0

.balign 8
.section .data,"aw"
.balign 8
frame_addr:
    .byte 0x02,0,0,0,0,1             // source MAC
    .byte 0x02,0,0,0,0,2             // destination MAC
    .byte 192,0,2,1                   // source IPv4
    .byte 198,51,100,2                // destination IPv4
    .byte 64,0,0,0                    // TTL, TOS, reserved
    .space 64                         // isolate metadata overlap checks from args
frame_addr_expected:
    .byte 0x02,0,0,0,0,1,0x02,0,0,0,0,2
    .byte 192,0,2,1,198,51,100,2,64,0,0,0

.section .data,"aw"
tcp_args:
    .hword 12345,80
    .word 0x01020304,0
    .hword (K18_TCP_FLAG_PSH | K18_TCP_FLAG_ACK),4096
    .hword 0,0
    .word 0

.section .rodata,"a"
frame_payload: .ascii "abc"
frame_expected:
    .byte 0x02,0,0,0,0,2,0x02,0,0,0,0,1,0x08,0x00
    .byte 0x45,0,0,0x2b,0,0,0x40,0,64,6,0x4e,0x96
    .byte 192,0,2,1,198,51,100,2
    .byte 0x30,0x39,0,0x50,1,2,3,4,0,0,0,0,0x50,0x18,0x10,0
    .byte 0xba,0xa0,0,0,0x61,0x62,0x63

.section .bss,"aw",%nobits
.balign 8
frame_output: .zero 64
segment_scratch: .zero 64
.balign 16
frame_stack: .zero 4096
frame_stack_top:

.section .note.GNU-stack,"",%progbits
