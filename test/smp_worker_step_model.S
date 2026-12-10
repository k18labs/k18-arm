// SPDX-License-Identifier: Apache-2.0
#include "smp_worker_abi.inc"
#include "net_client_abi.inc"
#include "net_https_worker_abi.inc"

.equ PSCI_CPU_ON64, 0xc4000003

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    ldr     x9, =cpu0_stack_top
    mov     sp, x9
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0x123
    bl      k18_smp_dispatch_init
    cbnz    x0, fail
    // One active client row is available to the worker's timer-poll scan.
    adrp    x9, k18_net_client_table
    add     x9, x9, :lo12:k18_net_client_table
    ldr     x10, =K18_NET_CLIENT_MAGIC
    str     x10, [x9, #K18_NET_CLIENT_H_MAGIC]
    mov     w10, #K18_NET_CLIENT_VERSION
    str     w10, [x9, #K18_NET_CLIENT_H_VERSION]
    mov     w10, #K18_NET_CLIENT_MAX
    str     w10, [x9, #K18_NET_CLIENT_H_COUNT]
    add     x9, x9, #K18_NET_CLIENT_ROWS
    mov     w10, #K18_NET_CLIENT_ACTIVE
    stlr    w10, [x9, #K18_NET_CLIENT_R_STATUS]
    mov     x10, #0x456
    str     x10, [x9, #K18_NET_CLIENT_R_GENERATION]
    mov     w10, #1
    str     w10, [x9, #K18_NET_CLIENT_R_WORKER]
    ldr     x10, =client_contexts
    str     x10, [x9, #K18_NET_CLIENT_R_SERVICE_STATE]
    ldr     x10, =https_context
    str     x10, [x9, #K18_NET_CLIENT_R_HTTPS_STATE]
    add     x9, x9, #K18_NET_CLIENT_ROW_BYTES
    mov     w10, #K18_NET_CLIENT_ACTIVE
    stlr    w10, [x9, #K18_NET_CLIENT_R_STATUS]
    mov     x10, #0x457
    str     x10, [x9, #K18_NET_CLIENT_R_GENERATION]
    str     wzr, [x9, #K18_NET_CLIENT_R_WORKER]
    ldr     x10, =client_contexts
    ldr     x11, =K18_NET_WORKER_STATE_BYTES
    add     x10, x10, x11
    str     x10, [x9, #K18_NET_CLIENT_R_SERVICE_STATE]
    ldr     x10, =https_context1
    str     x10, [x9, #K18_NET_CLIENT_R_HTTPS_STATE]
    ldr     x11, =client_contexts
    mov     w10, #K18_TCP_CONN_ESTABLISHED
    str     w10, [x11, #(K18_NET_WORKER_ST_CONN + K18_TCP_CONN_ST_MODE)]
    ldr     x0, =worker_runtime
    mov     x1, #1
    mov     x2, #0x123
    ldr     x3, =client_contexts
    bl      k18_smp_worker_init
    cmp     x0, #K18_SMP_WORKER_DONE
    b.ne    fail

    // Submit a copied ingress frame, then run one worker turn on CPU1.
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #0x123
    mov     x3, #0x456
    ldr     x4, =rx_frame
    mov     x5, #64
    mov     x6, #0
    bl      k18_smp_dispatch_submit_rx
    cbnz    x0, fail
    ldr     x0, =PSCI_CPU_ON64
    mov     x1, #1
    ldr     x2, =worker_cpu_entry
    mov     x3, #0
    hvc     #0
    cbnz    x0, fail
    mov     w9, #1
    ldr     x10, =worker_command
    str     w9, [x10]
    dsb     ishst
    sev
    ldr     x10, =worker_done
1:  ldar    w9, [x10]
    cbz     w9, 1b
    ldr     x10, =worker_result
    ldr     w9, [x10]
    cmp     w9, #K18_SMP_WORKER_DONE
    b.ne    fail
    ldr     x9, =client_lease_count
    ldr     w10, [x9]
    cmp     w10, #1
    b.ne    fail

    // CPU0 takes and releases the copied response.
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #0x123
    bl      k18_smp_dispatch_take_tx
    cbnz    x0, fail
    cmp     x2, #64
    b.ne    fail
    cmp     x4, #0x456
    b.ne    fail
    cbnz    x5, fail
    cmp     x6, #K18_DISPATCH_META_FLAG_CLIENT_LEASE
    b.ne    fail
    ldrb    w9, [x1]
    cmp     w9, #0xa5
    b.ne    fail
    mov     x19, x3
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #0x123
    mov     x3, x19
    mov     x4, #0x456
    mov     x5, #K18_DISPATCH_RELEASE_SENT
    mov     x7, #0
    bl      k18_smp_dispatch_release_tx
    cbnz    x0, fail
    ldr     x9, =client_lease_count
    ldr     w10, [x9]
    cbnz    w10, fail

    // A timer poll that creates a frame takes an independent egress lease.
    // The worker pin is released only after publication; CPU0 releases the
    // remaining ref after taking and retiring the descriptor.
    ldr     x9, =timer_poll_mode
    mov     w10, #1
    str     w10, [x9]
    ldr     x0, =worker_runtime
    ldr     x1, =k18_smp_dispatch_state
    mov     x2, #106
    bl      k18_smp_worker_step
    cmp     x0, #K18_SMP_WORKER_WORK
    b.ne    fail
    ldr     x0, =worker_runtime
    ldr     x1, =k18_smp_dispatch_state
    mov     x2, #107
    bl      k18_smp_worker_step
    cmp     x0, #K18_SMP_WORKER_DONE
    b.ne    fail
    ldr     x9, =client_lease_count
    ldr     w10, [x9]
    cmp     w10, #1
    b.ne    fail
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #0x123
    bl      k18_smp_dispatch_take_tx
    cbnz    x0, fail
    cmp     x2, #64
    b.ne    fail
    cmp     x6, #K18_DISPATCH_META_FLAG_CLIENT_LEASE
    b.ne    fail
    mov     x19, x3
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #0x123
    mov     x3, x19
    mov     x4, #0x456
    mov     x5, #K18_DISPATCH_RELEASE_SENT
    mov     x7, #0
    bl      k18_smp_dispatch_release_tx
    cbnz    x0, fail
    ldr     x9, =client_lease_count
    ldr     w10, [x9]
    cbnz    w10, fail

    ldr     x9, =timer_poll_mode
    str     wzr, [x9]
    ldr     x0, =worker_runtime
    ldr     x1, =k18_smp_dispatch_state
    mov     x2, #105
    bl      k18_smp_worker_step
    cmp     x0, #K18_SMP_WORKER_IDLE
    b.ne    fail
    // An idle worker wake is also its bounded timer-poll opportunity. The
    // active client must be pinned while HTTPS/TCP are polled and released
    // again when no frame is produced.
    ldr     x9, =timer_poll_count
    ldr     w10, [x9]
    cmp     w10, #2
    b.ne    fail
    ldr     x9, =client_lease_count
    ldr     w10, [x9]
    cbnz    w10, fail

    // A close_notify terminal action can outlive an outstanding TX. The
    // timer retries close after the ACK, retaining disposition across BUSY.
    ldr     x9, =worker_runtime
    mov     w10, #HTTPS_AFTER_TCP_CLOSE
    str     w10, [x9, #K18_SMP_WORKER_ST_TERMINAL_MAP]
    mov     x10, #0x456
    str     x10, [x9, #K18_SMP_WORKER_ST_TERMINAL_GEN0]
    ldr     x9, =timer_close_busy_count
    mov     w10, #1
    str     w10, [x9]
    ldr     x0, =worker_runtime
    ldr     x1, =k18_smp_dispatch_state
    mov     x2, #106
    bl      k18_smp_worker_step
    cmp     x0, #K18_SMP_WORKER_IDLE
    b.ne    fail
    ldr     x9, =timer_close_count
    ldr     w10, [x9]
    cmp     w10, #1
    b.ne    fail
    ldr     x9, =worker_runtime
    ldr     w10, [x9, #K18_SMP_WORKER_ST_TERMINAL_MAP]
    cmp     w10, #HTTPS_AFTER_TCP_CLOSE
    b.ne    fail
    ldr     x0, =worker_runtime
    ldr     x1, =k18_smp_dispatch_state
    mov     x2, #107
    bl      k18_smp_worker_step
    cmp     x0, #K18_SMP_WORKER_WORK
    b.ne    fail
    ldr     x0, =worker_runtime
    ldr     x1, =k18_smp_dispatch_state
    mov     x2, #108
    bl      k18_smp_worker_step
    cmp     x0, #K18_SMP_WORKER_DONE
    b.ne    fail
    ldr     x9, =worker_runtime
    ldr     w10, [x9, #K18_SMP_WORKER_ST_TERMINAL_MAP]
    cbnz    w10, fail
    ldr     x9, =client_lease_count
    ldr     w10, [x9]
    cmp     w10, #1
    b.ne    fail
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #0x123
    bl      k18_smp_dispatch_take_tx
    cbnz    x0, fail
    cmp     x2, #64
    b.ne    fail
    mov     x19, x3
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #0x123
    mov     x3, x19
    mov     x4, #0x456
    mov     x5, #K18_DISPATCH_RELEASE_SENT
    mov     x7, #0
    bl      k18_smp_dispatch_release_tx
    cbnz    x0, fail
    ldr     x9, =client_lease_count
    ldr     w10, [x9]
    cbnz    w10, fail

    // Each terminal timer path after context_acquire must retire its row pin.
    adrp    x9, k18_net_client_table
    add     x9, x9, :lo12:k18_net_client_table
    add     x9, x9, #K18_NET_CLIENT_ROWS
    mov     w10, #K18_NET_CLIENT_ACTIVE
    stlr    w10, [x9, #K18_NET_CLIENT_R_STATUS]
    ldr     x9, =client_contexts
    mov     w10, #K18_TCP_CONN_ESTABLISHED
    str     w10, [x9, #(K18_NET_WORKER_ST_CONN + K18_TCP_CONN_ST_MODE)]

    // HTTPS timer poll error.
    ldr     x9, =timer_https_mode
    mov     w10, #1
    str     w10, [x9]
    ldr     x0, =worker_runtime
    mov     x1, #1
    mov     x2, #0x123
    ldr     x3, =client_contexts
    bl      k18_smp_worker_init
    ldr     x9, =client_release_busy
    mov     w10, #1
    str     w10, [x9]
    ldr     x0, =worker_runtime
    ldr     x1, =k18_smp_dispatch_state
    mov     x2, #110
    bl      k18_smp_worker_step
    cmp     x0, #K18_SMP_WORKER_WORK
    b.ne    fail
    ldr     w9, client_lease_count
    cmp     w9, #1
    b.ne    fail
    ldr     x9, =timer_https_mode
    str     wzr, [x9]                 // A retry must release, never rerun HTTPS.
    ldr     x0, =worker_runtime
    ldr     x1, =k18_smp_dispatch_state
    mov     x2, #110
    bl      k18_smp_worker_step
    cmp     x0, #K18_SMP_WORKER_FATAL
    b.ne    fail
    bl      assert_no_timer_client_lease

    // TCP close status error.
    ldr     x9, =timer_https_mode
    str     wzr, [x9]
    ldr     x9, =timer_close_mode
    mov     w10, #1
    str     w10, [x9]
    ldr     x0, =worker_runtime
    mov     x1, #1
    mov     x2, #0x123
    ldr     x3, =client_contexts
    bl      k18_smp_worker_init
    ldr     x9, =worker_runtime
    mov     w10, #HTTPS_AFTER_TCP_CLOSE
    str     w10, [x9, #K18_SMP_WORKER_ST_TERMINAL_MAP]
    mov     x10, #0x456
    str     x10, [x9, #K18_SMP_WORKER_ST_TERMINAL_GEN0]
    ldr     x0, =worker_runtime
    ldr     x1, =k18_smp_dispatch_state
    mov     x2, #111
    bl      k18_smp_worker_step
    cmp     x0, #K18_SMP_WORKER_FATAL
    b.ne    fail
    bl      assert_no_timer_client_lease

    // TCP close returned success with no output frame.
    ldr     x9, =timer_close_mode
    mov     w10, #2
    str     w10, [x9]
    ldr     x0, =worker_runtime
    mov     x1, #1
    mov     x2, #0x123
    ldr     x3, =client_contexts
    bl      k18_smp_worker_init
    ldr     x9, =worker_runtime
    mov     w10, #HTTPS_AFTER_TCP_CLOSE
    str     w10, [x9, #K18_SMP_WORKER_ST_TERMINAL_MAP]
    mov     x10, #0x456
    str     x10, [x9, #K18_SMP_WORKER_ST_TERMINAL_GEN0]
    ldr     x0, =worker_runtime
    ldr     x1, =k18_smp_dispatch_state
    mov     x2, #112
    bl      k18_smp_worker_step
    cmp     x0, #K18_SMP_WORKER_FATAL
    b.ne    fail
    bl      assert_no_timer_client_lease

    // Oversized output returned by the HTTPS worker.
    ldr     x9, =timer_close_mode
    str     wzr, [x9]
    ldr     x9, =timer_https_mode
    mov     w10, #2
    str     w10, [x9]
    ldr     x0, =worker_runtime
    mov     x1, #1
    mov     x2, #0x123
    ldr     x3, =client_contexts
    bl      k18_smp_worker_init
    ldr     x0, =worker_runtime
    ldr     x1, =k18_smp_dispatch_state
    mov     x2, #113
    bl      k18_smp_worker_step
    cmp     x0, #K18_SMP_WORKER_FATAL
    b.ne    fail
    bl      assert_no_timer_client_lease
    ldr     x9, =timer_https_mode
    str     wzr, [x9]

    // TIME_WAIT expiration is observed only by the timer poll. CLOSED moves
    // the row to DRAINING while its timer pin is held, retires that pin, and
    // publishes no TX descriptor during the wait.
    ldr     x9, =client_contexts
    mov     w10, #K18_TCP_CONN_CLOSED
    str     w10, [x9, #(K18_NET_WORKER_ST_CONN + K18_TCP_CONN_ST_MODE)]
    ldr     x0, =worker_runtime
    ldr     x1, =k18_smp_dispatch_state
    mov     x2, #108
    bl      k18_smp_worker_step
    cmp     x0, #K18_SMP_WORKER_WORK
    b.ne    fail
    ldr     x0, =worker_runtime
    ldr     x1, =k18_smp_dispatch_state
    mov     x2, #109
    bl      k18_smp_worker_step
    cmp     x0, #K18_SMP_WORKER_IDLE
    b.ne    fail
    adrp    x9, k18_net_client_table
    add     x9, x9, :lo12:k18_net_client_table
    add     x9, x9, #K18_NET_CLIENT_ROWS
    add     x9, x9, #K18_NET_CLIENT_R_STATUS
    ldar    w10, [x9]
    cmp     w10, #K18_NET_CLIENT_DRAINING
    b.ne    fail
    ldr     x9, =client_lease_count
    ldr     w10, [x9]
    cbnz    w10, fail
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #1
    mov     x2, #0x123
    bl      k18_smp_dispatch_take_tx
    cmp     x0, #K18_DISPATCH_EMPTY
    b.ne    fail

    ldr     x9, =k18_smp_dispatch_state
    mov     x10, #106
    str     x10, [x9, #K18_DISPATCH_GENERATION_OFF]
    ldr     x0, =worker_runtime
    ldr     x1, =k18_smp_dispatch_state
    mov     x2, #106
    bl      k18_smp_worker_step
    cmp     x0, #K18_SMP_WORKER_FATAL
    b.ne    fail
    ldr     x0, =pass_message
    bl      semihost_write0
    mov     x0, #0x18
    mov     x1, #0
    hlt     #0xf000

worker_cpu_entry:
    ldr     x9, =cpu1_stack_top
    mov     sp, x9
    ldr     x10, =worker_command
2:  ldar    w9, [x10]
    cbz     w9, 2b
    stlr    wzr, [x10]
    ldr     x0, =worker_runtime
    ldr     x1, =k18_smp_dispatch_state
    mov     x2, #100
    bl      k18_smp_worker_step
    ldr     x10, =worker_result
    str     w0, [x10]
    ldr     x10, =worker_done
    mov     w9, #1
    stlr    w9, [x10]
    dsb     ishst
    sev
3:  wfe
    b       3b

.section .text.net_service_worker,"ax"
// Isolated manager snapshot for the fixture's single assigned client.
.global k18_net_client_context
k18_net_client_context:
    cbz     x0, 1f
    cmp     x0, #1
    b.ne    fail
    cmp     x1, #0x457
    b.ne    fail
    ldr     x1, =client_contexts
    ldr     x9, =K18_NET_WORKER_STATE_BYTES
    add     x1, x1, x9
    ldr     x2, =https_context1
    mov     x5, xzr
    mov     x6, #0x123
    mov     x0, #0
    ret
1:  cmp     x1, #0x456
    b.ne    fail
    ldr     x1, =client_contexts
    ldr     x2, =https_context
    mov     x5, #1
    mov     x6, #0x123
    mov     x0, #0
    ret

.global k18_net_client_context_acquire
k18_net_client_context_acquire:
    stp     x29, x30, [sp, #-16]!
    bl      k18_net_client_context
    cbnz    x0, 1f
    ldr     x9, =client_lease_count
    ldr     w10, [x9]
    add     w10, w10, #1
    str     w10, [x9]
1:  ldp     x29, x30, [sp], #16
    ret
.global k18_net_client_context_release
k18_net_client_context_release:
    ldr     x9, =client_release_busy
    ldr     w10, [x9]
    cbz     w10, 2f
    sub     w10, w10, #1
    str     w10, [x9]
    mov     x0, #K18_NET_CLIENT_BUSY
    ret
2:
    ldr     x9, =client_lease_count
    ldr     w10, [x9]
    cbz     w10, 1f
    sub     w10, w10, #1
    str     w10, [x9]
    mov     x0, #0
    ret
1:  mov     x0, #4
    ret
.global k18_net_client_mark_draining
k18_net_client_mark_draining:
    cbnz    x0, 1f
    cmp     x1, #0x456
    b.ne    1f
    adrp    x9, k18_net_client_table
    add     x9, x9, :lo12:k18_net_client_table
    add     x9, x9, #K18_NET_CLIENT_ROWS
    mov     w10, #K18_NET_CLIENT_DRAINING
    stlr    w10, [x9, #K18_NET_CLIENT_R_STATUS]
    mov     x0, xzr
    ret
1:  mov     x0, #K18_NET_CLIENT_STALE
    ret
.global k18_net_https_worker_step
k18_net_https_worker_step:
    cbnz    x2, 1f
    ldr     x9, =timer_poll_count
    ldr     w10, [x9]
    add     w10, w10, #1
    str     w10, [x9]
    ldr     x9, =timer_poll_mode
    ldr     w10, [x9]
    ldr     x9, =timer_https_mode
    ldr     w11, [x9]
    cmp     w11, #1
    b.eq    3f
    cmp     w11, #2
    b.eq    4f
    cbz     w10, 2f
    mov     w9, #0xa5
    strb    w9, [x6]
    mov     x0, xzr
    mov     x1, #64
    mov     x2, xzr
    ret
2:  mov     x0, #1
    mov     x1, xzr
    mov     x2, xzr
    ret
3:  mov     x0, #K18_HTTPS_WORKER_TLS
    mov     x1, xzr
    mov     x2, xzr
    ret
4:  mov     x0, #K18_HTTPS_WORKER_OK
    mov     x1, #(K18_DISPATCH_MAX_FRAME_BYTES+1)
    mov     x2, xzr
    ret
1:
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    mov     x4, x6
    mov     x5, x7
    b       k18_net_service_worker_step

.global k18_net_service_worker_step
k18_net_service_worker_step:
    cmp     x2, #64
    b.ne    4f
    ldrb    w9, [x1]
    cmp     w9, #0x5a
    b.ne    4f
    mov     w9, #0xa5
    strb    w9, [x4]
    mov     x0, #K18_NET_WORKER_OK
    mov     x1, #64
    mov     x2, xzr
    ret
4:  mov     x0, #K18_NET_WORKER_DROP
    mov     x1, #0
    mov     x2, xzr
    ret

.global k18_net_service_worker_close
k18_net_service_worker_close:
    ldr     x9, =timer_close_count
    ldr     w10, [x9]
    add     w10, w10, #1
    str     w10, [x9]
    ldr     x9, =timer_close_mode
    ldr     w10, [x9]
    cmp     w10, #1
    b.eq    2f
    cmp     w10, #2
    b.eq    3f
    ldr     x9, =timer_close_busy_count
    ldr     w10, [x9]
    cbz     w10, 1f
    sub     w10, w10, #1
    str     w10, [x9]
    mov     x0, #K18_NET_WORKER_BUSY
    mov     x1, xzr
    ret
1:  mov     w9, #0x5c
    strb    w9, [x2]
    mov     x0, #K18_NET_WORKER_OK
    mov     x1, #64
    ret
2:  mov     x0, #K18_NET_WORKER_DROP
    mov     x1, xzr
    ret
3:  mov     x0, #K18_NET_WORKER_OK
    mov     x1, xzr
    ret

.section .text.boot,"ax"
fail:
    ldr     x0, =fail_message
    bl      semihost_write0
    mov     x0, #0x18
    mov     x1, #1
    hlt     #0xf000
assert_no_timer_client_lease:
    ldr     x9, =client_lease_count
    ldr     w10, [x9]
    cbnz    w10, fail
    ret
semihost_write0:
    mov     x1, x0
    mov     x0, #4
    hlt     #0xf000
    ret

.section .rodata
pass_message: .asciz "SMP_WORKER_STEP_MODEL_PASS\n"
fail_message: .asciz "SMP_WORKER_STEP_MODEL_FAIL\n"
.balign 2
rx_frame: .byte 0x5a; .zero 63

.section .bss,"aw",%nobits
.balign 64
worker_runtime: .zero K18_SMP_WORKER_STATE_BYTES
.balign 16
client_contexts: .zero (K18_NET_WORKER_STATE_BYTES*K18_DISPATCH_MAX_CLIENTS)
.balign 16
https_context: .zero K18_HTTPS_STATE_BYTES
.balign 16
https_context1: .zero K18_HTTPS_STATE_BYTES
.balign 64
.global k18_net_client_table
k18_net_client_table: .zero K18_NET_CLIENT_TABLE_BYTES
.balign 16
worker_command: .zero 8
worker_done: .zero 8
worker_result: .zero 8
client_lease_count: .zero 4
timer_poll_count: .zero 4
timer_poll_mode: .zero 4
timer_close_busy_count: .zero 4
client_release_busy: .zero 4
timer_close_count: .zero 4
timer_https_mode: .zero 4
timer_close_mode: .zero 4
.balign 16
cpu0_stack: .zero 4096
cpu0_stack_top:
cpu1_stack: .zero 4096
cpu1_stack_top:
