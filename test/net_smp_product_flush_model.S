// SPDX-License-Identifier: Apache-2.0
// Isolated behavioral model for the production SYN-ACK flush routine.
#include "net_smp_product_abi.inc"
#include "net_runtime_abi.inc"

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    ldr     x9, =stack_top
    mov     sp, x9

    // Successful runtime submission must return to this call site exactly
    // once and clear the pending SYN-ACK.
    ldr     x9, =k18_net_smp_product_pending_synack_len
    mov     x10, #54
    str     x10, [x9]
    ldr     x9, =runtime_status
    str     wzr, [x9]
    mov     x0, #100
    bl      k18_net_smp_product_flush_synack
    cbnz    x0, fail_success_status
    ldr     x9, =k18_net_smp_product_pending_synack_len
    ldr     x10, [x9]
    cbnz    x10, fail_success_pending
    ldr     x9, =runtime_calls
    ldr     w10, [x9]
    cmp     w10, #1
    b.ne    fail_success_calls

    // BUSY retains the same SYN-ACK for a later bounded retry.
    ldr     x9, =k18_net_smp_product_pending_synack_len
    mov     x10, #64
    str     x10, [x9]
    ldr     x9, =runtime_status
    mov     w10, #K18_NETRT_ERR_BUSY
    str     w10, [x9]
    mov     x0, #200
    bl      k18_net_smp_product_flush_synack
    cmp     x0, #K18_NET_SMP_PRODUCT_BUSY
    b.ne    fail_busy_status
    ldr     x9, =k18_net_smp_product_pending_synack_len
    ldr     x10, [x9]
    cmp     x10, #64
    b.ne    fail_busy_pending
    ldr     x9, =runtime_calls
    ldr     w10, [x9]
    cmp     w10, #2
    b.ne    fail_busy_calls

    // Terminal runtime failure is reported and also preserves pending data.
    ldr     x9, =runtime_status
    mov     w10, #K18_NETRT_ERR_QUEUE
    str     w10, [x9]
    mov     x0, #300
    bl      k18_net_smp_product_flush_synack
    cmp     x0, #K18_NET_SMP_PRODUCT_FATAL
    b.ne    fail_fatal_status
    ldr     x9, =k18_net_smp_product_pending_synack_len
    ldr     x10, [x9]
    cmp     x10, #64
    b.ne    fail_fatal_pending
    ldr     x9, =runtime_calls
    ldr     w10, [x9]
    cmp     w10, #3
    b.ne    fail_fatal_calls

    ldr     x0, =pass_message
    bl      semihost_write0
    ldr     x1, =exit_success
    b       semihost_exit

.macro FAIL label, message
\label:
    ldr     x0, =\message
    bl      semihost_write0
    ldr     x1, =exit_failure
    b       semihost_exit
.endm
FAIL fail_success_status, msg_success_status
FAIL fail_success_pending, msg_success_pending
FAIL fail_success_calls, msg_success_calls
FAIL fail_busy_status, msg_busy_status
FAIL fail_busy_pending, msg_busy_pending
FAIL fail_busy_calls, msg_busy_calls
FAIL fail_fatal_status, msg_fatal_status
FAIL fail_fatal_pending, msg_fatal_pending
FAIL fail_fatal_calls, msg_fatal_calls

semihost_write0:
    mov     x1, x0
    mov     x0, #4
    hlt     #0xf000
    ret
semihost_exit:
    mov     x0, #0x20
    hlt     #0xf000

.global k18_net_runtime_tx_submit
k18_net_runtime_tx_submit:
    ldr     x9, =runtime_calls
    ldr     w10, [x9]
    add     w10, w10, #1
    str     w10, [x9]
    ldr     x9, =runtime_status
    ldr     w0, [x9]
    ret

.section .rodata,"a"
pass_message: .asciz "NET_SMP_PRODUCT_FLUSH_MODEL_PASS"
msg_success_status: .asciz "successful flush did not return OK"
msg_success_pending: .asciz "successful flush retained pending SYN-ACK"
msg_success_calls: .asciz "successful flush called runtime more than once"
msg_busy_status: .asciz "BUSY flush did not return BUSY"
msg_busy_pending: .asciz "BUSY flush did not retain pending SYN-ACK"
msg_busy_calls: .asciz "BUSY flush runtime call count is wrong"
msg_fatal_status: .asciz "terminal flush did not return FATAL"
msg_fatal_pending: .asciz "terminal flush changed pending SYN-ACK"
msg_fatal_calls: .asciz "terminal flush runtime call count is wrong"
exit_success: .word 0x20026
exit_failure: .word 0x20023

.section .data,"aw"
.balign 8
.global k18_net_smp_product_pending_synack_len
k18_net_smp_product_pending_synack_len: .quad 0
.global k18_net_runtime_state
k18_net_runtime_state: .zero 928
.global k18_net_smp_product_route_frame
k18_net_smp_product_route_frame: .zero 1536
runtime_status: .word 0
runtime_calls: .word 0

.section .bss,"aw",%nobits
.balign 16
stack: .skip 4096
stack_top:
.section .note.GNU-stack,"",%progbits
