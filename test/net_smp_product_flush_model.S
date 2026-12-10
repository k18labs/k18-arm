// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
// Isolated behavioral model for the product's CPU0 TX hooks.
#include "net_smp_product_abi.inc"
#include "net_service_abi.inc"
#include "net_smp_egress_abi.inc"

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    ldr     x9, =stack_top
    mov     sp, x9

    ldr     x20, =k18_net_smp_product_state
    ldr     x9, =K18_NET_SMP_PRODUCT_MAGIC
    str     x9, [x20, #K18_NET_SMP_PRODUCT_MAGIC_OFF]
    mov     w9, #2
    str     w9, [x20, #K18_NET_SMP_PRODUCT_WORKERS_OFF]
    mov     x9, #0x77
    str     x9, [x20, #K18_NET_SMP_PRODUCT_QGEN_OFF]
    ldr     x9, =K18_SMP_BINDING_TAG
    msr     TPIDR_EL1, x9
    ldr     x9, =k18_smp_state
    ldr     x10, =K18_SMP_MAGIC
    str     x10, [x9, #K18_SMP_MAGIC_OFFSET]
    mov     w10, #K18_SMP_VERSION
    str     w10, [x9, #K18_SMP_VERSION_OFFSET]
    bl      stage_synack
    ldr     x19, =k18_net_smp_product_pending_synack_len
    ldp     x9, x10, [x19, #K18_NET_SMP_SYNACK_SLOT]
    cmp     x9, #1
    ccmp    x10, #7, #0, eq
    b.ne    fail_token
    ldp     x9, x10, [x19, #K18_NET_SMP_SYNACK_WORKER]
    cmp     x9, #1
    mov     x11, #0x77
    ccmp    x10, x11, #0, eq
    b.ne    fail_token

    // Stale generations and mismatched slots cannot authorize TX.
    mov     x9, #8
    str     x9, [x19, #K18_NET_SMP_SYNACK_CLIENT_GEN]
    bl      k18_net_smp_product_flush_synack
    cmp     x0, #K18_NET_SMP_PRODUCT_FATAL
    b.ne    fail_token
    mov     x9, #7
    str     x9, [x19, #K18_NET_SMP_SYNACK_CLIENT_GEN]
    str     xzr, [x19, #K18_NET_SMP_SYNACK_SLOT]
    bl      k18_net_smp_product_flush_synack
    cmp     x0, #K18_NET_SMP_PRODUCT_FATAL
    b.ne    fail_token
    mov     x9, #1
    str     x9, [x19, #K18_NET_SMP_SYNACK_SLOT]
    // Same exact row and epoch, different sticky worker. Keep the frame.
    str     xzr, [x19, #K18_NET_SMP_SYNACK_WORKER]
    mov     x0, #90
    bl      k18_net_smp_product_flush_synack
    cmp     x0, #K18_NET_SMP_PRODUCT_FATAL
    b.ne    fail_token
    mov     x9, #1
    str     x9, [x19, #K18_NET_SMP_SYNACK_WORKER]
    str     xzr, [x19, #K18_NET_SMP_SYNACK_QGEN]
    mov     x0, #91
    bl      k18_net_smp_product_flush_synack
    cmp     x0, #K18_NET_SMP_PRODUCT_FATAL
    b.ne    fail_token
    mov     x9, #0x77
    str     x9, [x19, #K18_NET_SMP_SYNACK_QGEN]
    mov     w9, #1
    str     w9, [x20, #K18_NET_SMP_PRODUCT_CLOSED_OFF]
    str     wzr, [x20, #K18_NET_SMP_PRODUCT_WORKERS_OFF]
    mov     x0, #92
    bl      k18_net_smp_product_flush_synack
    cmp     x0, #K18_NET_SMP_PRODUCT_BUSY
    b.ne    fail_token
    bl      stage_synack             // closed even on singleton fallback
    ldr     x9, [x19, #K18_NET_SMP_SYNACK_LEN]
    cmp     x9, #54
    b.ne    fail_token
    ldr     w9, runtime_calls
    cbnz    w9, fail_token
    str     wzr, [x20, #K18_NET_SMP_PRODUCT_CLOSED_OFF]
    mov     w9, #2
    str     w9, [x20, #K18_NET_SMP_PRODUCT_WORKERS_OFF]

    // Successful runtime submission must return to this call site exactly
    // once and clear the pending SYN-ACK.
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

    bl      stage_synack
    // BUSY retains the same SYN-ACK for a later bounded retry.
    ldr     x9, =runtime_status
    mov     w10, #K18_NETRT_ERR_BUSY
    str     w10, [x9]
    mov     x0, #200
    bl      k18_net_smp_product_flush_synack
    cmp     x0, #K18_NET_SMP_PRODUCT_BUSY
    b.ne    fail_busy_status
    ldr     x9, =k18_net_smp_product_pending_synack_len
    ldr     x10, [x9]
    cmp     x10, #54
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
    cmp     x10, #54
    b.ne    fail_fatal_pending
    ldr     x9, =runtime_calls
    ldr     w10, [x9]
    cmp     w10, #3
    b.ne    fail_fatal_calls

#if K18_IPV6_SERVICE
    // Even if the device completed its IPv6 descriptor, the service has
    // exclusive authority until its next turn retires the recorded owner.
    ldr     x9, =k18_net_service_ipv6_state
    mov     w10, #1
    strb    w10, [x9, #K18_NET_SERVICE_IPV6_TX_KIND]
    ldr     x9, =runtime_status
    str     wzr, [x9]
    ldr     x9, =k18_net_smp_product_state
    str     w10, [x9, #K18_NET_SMP_PRODUCT_WORKERS_OFF]
    mov     x0, #400
    bl      k18_net_smp_product_flush_synack
    cmp     x0, #K18_NET_SMP_PRODUCT_BUSY
    b.ne    fail_ipv6_authority
    ldr     x9, =k18_net_smp_product_pending_synack_len
    ldr     x10, [x9]
    cmp     x10, #54
    b.ne    fail_ipv6_authority
    mov     x0, #400
    bl      k18_net_smp_product_drain_tx
    cbnz    x0, fail_ipv6_authority
    ldr     x9, =runtime_calls
    ldr     w10, [x9]
    cmp     w10, #3
    b.ne    fail_ipv6_authority
    ldr     x9, =drain_calls
    ldr     w10, [x9]
    cbnz    w10, fail_ipv6_authority

    ldr     x9, =k18_net_service_ipv6_state
    strb    wzr, [x9, #K18_NET_SERVICE_IPV6_TX_KIND]
    mov     x0, #500
    bl      k18_net_smp_product_flush_synack
    cbnz    x0, fail_ipv6_resume
    ldr     x9, =k18_net_smp_product_pending_synack_len
    ldr     x10, [x9]
    cbnz    x10, fail_ipv6_resume
    ldr     x9, =runtime_calls
    ldr     w10, [x9]
    cmp     w10, #4
    b.ne    fail_ipv6_resume
    mov     x0, #500
    bl      k18_net_smp_product_drain_tx
    cbnz    x0, fail_ipv6_resume
    ldr     x9, =drain_calls
    ldr     w10, [x9]
    cmp     w10, #1
    b.ne    fail_ipv6_resume

    // An empty pending queue must still allow a CPU0 RX/ND turn.
    ldr     x9, =k18_net_service_ipv6_state
    mov     w10, #1
    strb    w10, [x9, #K18_NET_SERVICE_IPV6_TX_KIND]
    mov     x0, #600
    bl      k18_net_smp_product_flush_synack
    cbnz    x0, fail_ipv6_authority
#endif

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
FAIL fail_token, msg_token
FAIL fail_success_status, msg_success_status
FAIL fail_success_pending, msg_success_pending
FAIL fail_success_calls, msg_success_calls
FAIL fail_busy_status, msg_busy_status
FAIL fail_busy_pending, msg_busy_pending
FAIL fail_busy_calls, msg_busy_calls
FAIL fail_fatal_status, msg_fatal_status
FAIL fail_fatal_pending, msg_fatal_pending
FAIL fail_fatal_calls, msg_fatal_calls
FAIL fail_ipv6_authority, msg_ipv6_authority
FAIL fail_ipv6_resume, msg_ipv6_resume

stage_synack:
    str     x30, [sp, #-16]!
    // Route fixture returns a new published client. Its worker ID differs
    // from the caller's preferred worker and its qgen from the row generation.
    mov     x3, xzr
    mov     x4, #K18_TCP_FLAG_SYN
    mov     x5, xzr
    bl      k18_net_smp_product_route_borrowed
    cbnz    x0, fail_token
    ldr     x30, [sp], #16
    ret
.global k18_net_smp_route_ipv4
k18_net_smp_route_ipv4:
    mov     x0, xzr
    mov     x1, #54
    mov     x2, #1
    mov     x3, #7
    mov     x4, #1
    mov     x5, #0x77
    ret
.global k18_net_smp_cpu0_dispatch_borrowed
k18_net_smp_cpu0_dispatch_borrowed:
    b       fail_token
.global k18_random_bytes
k18_random_bytes:
    mov     w9, #5
    str     w9, [x0]
    mov     x0, xzr
    ret
.global k18_net_client_context
k18_net_client_context:
    cmp     x0, #1
    ccmp    x1, #7, #0, eq
    b.ne    1f
    mov     x5, #1
    mov     x6, #0x77
    mov     x0, #K18_NET_CLIENT_OK
    ret
1:  mov     x0, #K18_NET_CLIENT_STALE
    ret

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

.global k18_net_smp_cpu0_drain_tx
k18_net_smp_cpu0_drain_tx:
    ldr     x9, =drain_calls
    ldr     w10, [x9]
    add     w10, w10, #1
    str     w10, [x9]
    mov     x0, #K18_NET_SMP_EGRESS_OK
    ret

.section .rodata,"a"
pass_message: .asciz "NET_SMP_PRODUCT_FLUSH_MODEL_PASS"
msg_token: .asciz "staged SYN-ACK token or admission changed"
msg_success_status: .asciz "successful flush did not return OK"
msg_success_pending: .asciz "successful flush retained pending SYN-ACK"
msg_success_calls: .asciz "successful flush called runtime more than once"
msg_busy_status: .asciz "BUSY flush did not return BUSY"
msg_busy_pending: .asciz "BUSY flush did not retain pending SYN-ACK"
msg_busy_calls: .asciz "BUSY flush runtime call count is wrong"
msg_fatal_status: .asciz "terminal flush did not return FATAL"
msg_fatal_pending: .asciz "terminal flush changed pending SYN-ACK"
msg_fatal_calls: .asciz "terminal flush runtime call count is wrong"
msg_ipv6_authority: .asciz "IPv6 authority did not preserve pending SMP TX"
msg_ipv6_resume: .asciz "SMP TX did not resume after IPv6 authority retired"
exit_success: .word 0x20026
exit_failure: .word 0x20023

.section .data,"aw"
.balign 8
.global k18_net_smp_product_pending_synack_len
k18_net_smp_product_pending_synack_len: .zero K18_NET_SMP_SYNACK_BYTES
.global k18_net_smp_product_config
k18_net_smp_product_config: .zero K18_NET_SMP_PRODUCT_CONFIG_BYTES
.global k18_net_smp_product_iss_scratch
k18_net_smp_product_iss_scratch: .zero 16
.global k18_net_service_state
k18_net_service_state: .zero K18_NET_SERVICE_STATE_BYTES
.global k18_smp_state
k18_smp_state: .zero K18_SMP_STATE_BYTES
.global k18_net_runtime_state
k18_net_runtime_state: .zero 928
.global k18_net_smp_product_route_frame
k18_net_smp_product_route_frame: .zero 1536
.global k18_net_smp_product_state
k18_net_smp_product_state: .zero K18_NET_SMP_PRODUCT_STATE_BYTES
.global k18_net_service_ipv6_state
k18_net_service_ipv6_state: .zero 16
runtime_status: .word 0
runtime_calls: .word 0
drain_calls: .word 0

.section .bss,"aw",%nobits
.balign 16
stack: .skip 4096
stack_top:
.section .note.GNU-stack,"",%progbits
