// SPDX-License-Identifier: Apache-2.0
#include "net_smp_product_abi.inc"
#include "net_smp_egress_abi.inc"
#include "net_tcp_frame_abi.inc"

.equ OLD_QGEN, 0x123
.equ NEXT_QGEN, OLD_QGEN + 1
.equ PSCI_CPU_ON64, 0xc4000003

.macro status expected, failure
    cmp     x0, #\expected
    b.ne    \failure
.endm

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    ldr     x9, =stack0_top
    mov     sp, x9
    bl      init_smp
    mov     x0, #1000
    bl      k18_net_smp_product_init
    cbnz    x0, fail_init
    cmp     x1, #2
    b.ne    fail_init
    ldr     x19, =k18_smp_dispatch_state
    ldr     x20, =k18_net_smp_product_state

    // Both assigned workers are unresponsive even though there are no
    // outstanding queues, slabs or rows.
    mov     x0, #OLD_QGEN
    bl      k18_net_smp_product_pause
    status  K18_NET_SMP_PRODUCT_TIMEOUT, fail_timeout
    ldr     w9, [x20, #K18_NET_SMP_PRODUCT_CLOSED_OFF]
    cmp     w9, #1
    b.ne    fail_gates
    ldr     w9, [x19, #K18_DISPATCH_INGRESS_CLOSED_OFF]
    cmp     w9, #1
    b.ne    fail_gates
    mov     x0, #OLD_QGEN
    bl      k18_smp_dispatch_rekey
    cbz     x0, fail_rekey

    // Only the fixture reopens the gates to queue traffic before launch.
    str     wzr, [x20, #K18_NET_SMP_PRODUCT_CLOSED_OFF]
    str     wzr, [x19, #K18_DISPATCH_INGRESS_CLOSED_OFF]
    mov     x0, #OLD_QGEN
    bl      make_row
    mov     x21, x0
    ldr     x22, =k18_net_client0_service_state
    mov     x9, #0x456
    str     x9, [x22, #K18_NET_WORKER_ST_CONN]
    ldr     x9, =k18_net_smp_product_pending_synack_len
    mov     x10, #K18_TCP_FRAME_HEADER_BYTES
    str     x10, [x9, #K18_NET_SMP_SYNACK_LEN]
    str     x21, [x9, #K18_NET_SMP_SYNACK_CLIENT_GEN]
    mov     x10, #OLD_QGEN
    str     x10, [x9, #K18_NET_SMP_SYNACK_QGEN]
    ldr     x9, =k18_net_smp_product_route_frame
    str     x10, [x9]

    // Fill both streams. CPU0 then retains the oldest TX across TX_BUSY.
    mov     x23, #K18_DISPATCH_WORKER_SLOTS
1:  bl      make_frame_args
    bl      k18_smp_dispatch_submit_rx
    cbnz    x0, fail_queue
    bl      make_frame_args
    bl      k18_smp_dispatch_submit_tx
    cbnz    x0, fail_queue
    subs    x23, x23, #1
    b.ne    1b
    bl      make_frame_args
    bl      k18_smp_dispatch_submit_rx
    status  K18_DISPATCH_FULL, fail_queue
    mov     x0, #0
    mov     x1, #OLD_QGEN
    mov     x2, #0
    bl      k18_net_smp_cpu0_drain_tx
    status  K18_NET_SMP_EGRESS_BUSY, fail_queue

    // A lease outside the worker runtime still blocks global pause.
    mov     x0, #0
    mov     x1, x21
    bl      k18_net_client_context_acquire
    cbnz    x0, fail_lease
    mov     x24, #1
    bl      start_secondary
    mov     x24, #2
    bl      start_secondary
    mov     x0, #OLD_QGEN
    bl      k18_net_smp_product_pause
    status  K18_NET_SMP_PRODUCT_TIMEOUT, fail_lease
    ldr     x9, =k18_net_smp_product_pending_synack_len
    ldr     x10, [x9]
    cmp     x10, #K18_TCP_FRAME_HEADER_BYTES
    b.ne    fail_lease
    mov     x0, #0
    mov     x1, x21
    bl      k18_net_client_context_release
    cbnz    x0, fail_lease

    mov     x0, #OLD_QGEN
    bl      k18_net_smp_product_pause
    cbnz    x0, fail_barrier
    ldr     x9, =k18_net_smp_product_pending_synack_len
    ldr     x10, [x9]
    cbnz    x10, fail_barrier
    ldr     x9, =k18_net_smp_product_route_frame
    ldr     x10, [x9]
    cbnz    x10, fail_barrier
    ldr     x9, [x22, #K18_NET_WORKER_ST_CONN]
    cmp     x9, #0x456
    b.ne    fail_barrier
    ldr     x9, =tx_calls
    ldr     w9, [x9]
    cmp     w9, #1
    b.ne    fail_queue

    // The lower-level rekey cannot advance while a client row is active.
    mov     x0, #OLD_QGEN
    bl      k18_smp_dispatch_rekey
    cbz     x0, fail_rekey
    mov     x0, #OLD_QGEN
    bl      k18_net_smp_product_rekey
    cbnz    x0, fail_rekey
    cmp     x1, #NEXT_QGEN
    b.ne    fail_rekey
    ldr     x9, [x22, #K18_NET_WORKER_ST_CONN]
    cbnz    x9, fail_rekey
    mov     x0, #NEXT_QGEN
    bl      k18_smp_dispatch_validate_quiescent
    cbnz    x0, fail_rekey

    ldr     x23, =(k18_smp_worker_sched_states + 2*K18_SMP_WORKER_SCHED_BYTES)
    mov     x9, #(OLD_QGEN - 1)
    str     x9, [x23, #K18_SMP_WORKER_SCHED_PAUSE_ACK]
    mov     x0, #OLD_QGEN
    mov     x1, #NEXT_QGEN
    bl      k18_net_smp_product_resume
    cbz     x0, fail_resume
    ldr     x9, =(k18_smp_worker_sched_states + K18_SMP_WORKER_SCHED_BYTES)
    ldr     x9, [x9, #K18_SMP_WORKER_SCHED_PAUSE_REQUEST]
    cmp     x9, #OLD_QGEN
    b.ne    fail_resume
    mov     x9, #OLD_QGEN
    str     x9, [x23, #K18_SMP_WORKER_SCHED_PAUSE_ACK]
    mov     x0, #OLD_QGEN
    mov     x1, #NEXT_QGEN
    bl      k18_net_smp_product_resume
    cbnz    x0, fail_resume
    ldr     x9, [x23, #K18_SMP_WORKER_SCHED_RUNTIME + K18_SMP_WORKER_ST_QUEUE_GEN]
    cmp     x9, #NEXT_QGEN
    b.ne    fail_resume
    bl      make_frame_args
    bl      k18_smp_dispatch_submit_rx
    status  K18_DISPATCH_STALE, fail_resume
    mov     x0, #NEXT_QGEN
    bl      make_row
    cmp     x0, x21
    b.ls    fail_resume
    mov     x21, x0
    bl      make_frame_args
    mov     x2, #NEXT_QGEN
    bl      k18_smp_dispatch_submit_rx
    cbnz    x0, fail_resume
    mrs     x9, cntvct_el0
    mrs     x10, cntfrq_el0
    add     x10, x9, x10
    ldr     x11, =rx_seen
2:  ldar    w12, [x11]
    cmp     w12, #(K18_DISPATCH_WORKER_SLOTS + 1)
    b.eq    pass
    mrs     x9, cntvct_el0
    cmp     x9, x10
    b.lo    2b
    b       fail_resume

make_frame_args:
    mov     x0, x19
    mov     x1, #0
    mov     x2, #OLD_QGEN
    mov     x3, x21
    ldr     x4, =frame
    mov     x5, #64
    mov     x6, #0
    ret

make_row:
    stp     x25, x30, [sp, #-16]!
    mov     x25, x0
    mov     x0, #K18_NET_CLIENT_IPV4
    adr     x1, local4
    mov     x2, #443
    adr     x3, remote4
    mov     x4, #54001
    mov     x5, #0
    mov     x6, x25
    bl      k18_net_client_reserve
    cbnz    x0, fail_init
    cbnz    x1, fail_init
    mov     x0, x1
    mov     x1, x2
    mov     x2, x25
    mov     x25, x1
    bl      k18_net_client_publish
    cbnz    x0, fail_init
    mov     x0, x25
    ldp     x25, x30, [sp], #16
    ret

init_smp:
    ldr     x9, =k18_smp_state
    ldr     x10, =K18_SMP_MAGIC
    str     x10, [x9, #K18_SMP_MAGIC_OFFSET]
    mov     w10, #K18_SMP_VERSION
    str     w10, [x9, #K18_SMP_VERSION_OFFSET]
    mov     w10, #3
    str     w10, [x9, #K18_SMP_CPU_COUNT_OFFSET]
    mrs     x10, MPIDR_EL1
    ldr     x11, =K18_MPIDR_AFFINITY_MASK
    and     x10, x10, x11
    str     x10, [x9, #K18_SMP_CPUS_OFFSET + K18_SMP_CPU_MPIDR]
    ldr     x10, =K18_SMP_BINDING_TAG
    msr     TPIDR_EL1, x10
    add     x9, x9, #K18_SMP_CPUS_OFFSET + K18_SMP_CPU_BYTES
    mov     x10, #1
    mov     w11, #K18_SMP_CPU_ONLINE
    mov     w12, #(K18_SMP_CAP_RNDR | K18_SMP_CAP_DRBG_READY | K18_SMP_CAP_TLS)
1:  str     x10, [x9, #K18_SMP_CPU_MPIDR]
    str     w11, [x9, #K18_SMP_CPU_STATE]
    str     w12, [x9, #K18_SMP_CPU_CAPABILITIES]
    add     x9, x9, #K18_SMP_CPU_BYTES
    add     x10, x10, #1
    cmp     x10, #3
    b.lo    1b
    ret

start_secondary:
    ldr     x0, =PSCI_CPU_ON64
    mov     x1, x24
    adr     x2, secondary_entry
    mov     x3, x24
    hvc     #0
    cbnz    x0, fail_init
    ret

secondary_entry:
    msr     daifset, #15
    ldr     x9, =stack1_top
    cmp     x0, #1
    b.eq    1f
    ldr     x9, =stack2_top
1:  mov     sp, x9
    ldr     x9, =k18_smp_worker_sched_states
    mov     x10, #K18_SMP_WORKER_SCHED_BYTES
    madd    x0, x0, x10, x9
    adr     x1, read_tick
    bl      k18_smp_worker_sched_secondary
    b       fail_barrier

read_tick:
    mrs     x0, cntvct_el0
    ret

// The model links real worker runtime and client locks. Its TLS callback
// produces one response per data frame to force egress backpressure.
.global k18_net_https_worker_step
k18_net_https_worker_step:
    mov     x0, #0
    mov     x1, #0
    cbz     x2, 1f
    str     xzr, [x6]
    mov     x1, #64
    ldr     x9, =rx_seen
    ldr     w10, [x9]
    add     w10, w10, #1
    stlr    w10, [x9]
1:  mov     x2, #0
    ret

.global k18_net_runtime_tx_submit
k18_net_runtime_tx_submit:
    ldr     x9, =tx_calls
    ldr     w10, [x9]
    add     w10, w10, #1
    str     w10, [x9]
    mov     x0, #K18_NETRT_ERR_BUSY
    ret

.global k18_random_bytes
k18_random_bytes:
    mov     x9, #OLD_QGEN
    str     x9, [x0]
    mov     x0, #0
    ret

.global k18_https_client_prepare_ctx
k18_https_client_prepare_ctx:
    mov     x0, #0
    ret

.global k18_net_service_worker_close
.global k18_net_smp_route_ipv4
.global k18_net_runtime_rx_borrow
.global k18_net_runtime_rx_rearm
k18_net_service_worker_close:
k18_net_smp_route_ipv4:
k18_net_runtime_rx_borrow:
k18_net_runtime_rx_rearm:
    b       fail_unexpected

.macro failure label, message
\label:
    ldr     x1, =\message
    mov     x0, #4
    hlt     #0xf000
    ldr     x1, =exit_failure
    b       exit
.endm
failure fail_init, msg_init
failure fail_timeout, msg_timeout
failure fail_gates, msg_gates
failure fail_queue, msg_queue
failure fail_lease, msg_lease
failure fail_barrier, msg_barrier
failure fail_rekey, msg_rekey
failure fail_resume, msg_resume
failure fail_unexpected, msg_unexpected
pass:
    ldr     x1, =msg_pass
    mov     x0, #4
    hlt     #0xf000
    ldr     x1, =exit_success
exit:
    mov     x0, #0x20
    hlt     #0xf000
    b       .

.section .rodata,"a"
local4: .byte 10, 0, 0, 2
remote4: .byte 10, 0, 0, 3
msg_init: .asciz "recovery fixture initialization failed\n"
msg_timeout: .asciz "unresponsive worker did not time out\n"
msg_gates: .asciz "failed pause left ingress open\n"
msg_queue: .asciz "full queue or retained TX check failed\n"
msg_lease: .asciz "active row lease did not block the pause\n"
msg_barrier: .asciz "barrier did not settle worker ownership and staging\n"
msg_rekey: .asciz "dispatcher or client rekey failed\n"
msg_resume: .asciz "exact or stale resume check failed\n"
msg_unexpected: .asciz "unexpected network callback\n"
msg_pass: .asciz "NET_SMP_RECOVERY_MODEL_PASS\n"
.balign 8
exit_success: .xword 0x20026, 0
exit_failure: .xword 0x20026, 1

.bss
.balign 64
.global k18_smp_state
k18_smp_state: .zero K18_SMP_STATE_BYTES
.global k18_net_runtime_state
k18_net_runtime_state: .zero 64
.global k18_net_service_state
k18_net_service_state: .zero 4096
frame: .zero 64
rx_seen: .zero 4
tx_calls: .zero 4
.balign 16
stack0: .zero 8192
stack0_top:
stack1: .zero 8192
stack1_top:
stack2: .zero 8192
stack2_top:
