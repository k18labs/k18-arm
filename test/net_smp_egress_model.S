// SPDX-License-Identifier: Apache-2.0
// CPU0 egress bridge model: runtime copy, BUSY retry, and terminal drop.
#include "net_smp_egress_abi.inc"
#include "net_smp_product_abi.inc"

.section .text.boot,"ax"
.global _start
_start:
    ldr     x9, =cpu0_stack_top
    mov     sp, x9
    ldr     x9, =K18_SMP_BINDING_TAG
    msr     tpidr_el1, x9
    isb
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0x99
    bl      k18_smp_dispatch_init
    cbnz    x0, fail_init
    ldr     x9, =k18_net_smp_product_state
    ldr     x10, =K18_NET_SMP_PRODUCT_MAGIC
    str     x10, [x9, #K18_NET_SMP_PRODUCT_MAGIC_OFF]
    mov     w10, #K18_NET_SMP_PRODUCT_VERSION
    str     w10, [x9, #K18_NET_SMP_PRODUCT_VERSION_OFF]
    mov     w10, #K18_DISPATCH_MAX_WORKERS
    str     w10, [x9, #K18_NET_SMP_PRODUCT_WORKERS_OFF]
    mov     x10, #0x99
    str     x10, [x9, #K18_NET_SMP_PRODUCT_QGEN_OFF]
    ldr     x9, =client_valid
    mov     w10, #1
    str     w10, [x9]

    bl      submit_frame
    cbnz    x0, fail_submit
    ldr     x9, =mock_release_busy
    mov     w10, #2
    str     w10, [x9]
    ldr     x9, =mock_status
    str     wzr, [x9]
    mov     x19, #2
.Lsent_release_busy:
    mov     x0, #0
    mov     x1, #0x99
    mov     x2, #99
    bl      k18_net_smp_cpu0_drain_tx
    cmp     x0, #K18_NET_SMP_EGRESS_BUSY
    b.ne    fail_busy_drain
    ldr     w9, mock_calls
    cmp     w9, #1
    b.ne    fail_runtime_calls
    ldr     w9, client_lease_count
    cmp     w9, #1
    b.ne    fail_lease_count
    ldr     x9, mock_last_slab
    ldrb    w9, [x9]
    cmp     w9, #0x5a
    b.ne    fail_retry_slab
    subs    x19, x19, #1
    b.ne    .Lsent_release_busy
    mov     x0, #0
    mov     x1, #0x99
    mov     x2, #100
    bl      k18_net_smp_cpu0_drain_tx
    cmp     x0, #K18_NET_SMP_EGRESS_OK
    b.ne    fail_ok_drain
    ldr     x9, =client_lease_count
    ldr     w10, [x9]
    cbnz    w10, fail_lease_count
    ldr     w9, mock_calls
    cmp     w9, #1
    b.ne    fail_runtime_calls
    bl      assert_empty

    // BUSY leaves the exact CPU-owned slab pending. The next drain retries
    // those bytes before taking another descriptor.
    bl      submit_frame
    cbnz    x0, fail_submit
    mov     w9, #K18_NETRT_ERR_BUSY
    ldr     x10, =mock_status
    str     w9, [x10]
    mov     x0, #0
    mov     x1, #0x99
    mov     x2, #200
    bl      k18_net_smp_cpu0_drain_tx
    cmp     x0, #K18_NET_SMP_EGRESS_BUSY
    b.ne    fail_busy_drain
    ldr     x9, =client_lease_count
    ldr     w10, [x9]
    cmp     w10, #1
    b.ne    fail_lease_count
    ldr     x9, =k18_net_smp_egress_pending
    ldr     w10, [x9, #K18_NET_SMP_EGRESS_PENDING_VALID]
    cmp     w10, #1
    b.ne    fail_busy_pending
    ldr     x11, [x9, #K18_NET_SMP_EGRESS_PENDING_SLAB]
    ldr     x12, =saved_slab
    str     x11, [x12]
    ldr     w9, mock_calls
    cmp     w9, #2
    b.ne    fail_runtime_calls
    // A corrupted pending source pointer must fail closed before the runtime
    // or dispatcher release sees it; then restore the valid address to prove
    // the same lease remains retryable.
    ldr     x9, =k18_net_smp_egress_pending
    ldr     x10, =source_frame
    str     x10, [x9, #K18_NET_SMP_EGRESS_PENDING_SLAB]
    mov     x0, #0
    mov     x1, #0x99
    mov     x2, #200
    bl      k18_net_smp_cpu0_drain_tx
    cmp     x0, #K18_NET_SMP_EGRESS_STATE
    b.ne    fail_pointer_guard
    ldr     w9, mock_calls
    cmp     w9, #2
    b.ne    fail_pointer_guard
    ldr     x9, =k18_net_smp_egress_pending
    ldr     x10, =saved_slab
    ldr     x10, [x10]
    str     x10, [x9, #K18_NET_SMP_EGRESS_PENDING_SLAB]
    mov     w10, #65
    str     w10, [x9, #K18_NET_SMP_EGRESS_PENDING_LENGTH]
    mov     x0, #0
    mov     x1, #0x99
    mov     x2, #200
    bl      k18_net_smp_cpu0_drain_tx
    cmp     x0, #K18_NET_SMP_EGRESS_STATE
    b.ne    fail_lease_guard
    ldr     w9, mock_calls
    cmp     w9, #2
    b.ne    fail_lease_guard
    ldr     x9, =k18_net_smp_egress_pending
    mov     w10, #64
    str     w10, [x9, #K18_NET_SMP_EGRESS_PENDING_LENGTH]
    str     wzr, [x9, #K18_NET_SMP_EGRESS_PENDING_CLIENT_SLOT]
    mov     x0, #0
    mov     x1, #0x99
    mov     x2, #200
    bl      k18_net_smp_cpu0_drain_tx
    cmp     x0, #K18_NET_SMP_EGRESS_STATE
    b.ne    fail_lease_guard
    ldr     w9, mock_calls
    cmp     w9, #2
    b.ne    fail_lease_guard
    ldr     x9, =k18_net_smp_egress_pending
    mov     w10, #1
    str     w10, [x9, #K18_NET_SMP_EGRESS_PENDING_CLIENT_SLOT]
    mov     w9, #1
    ldr     x10, =mock_status
    str     w9, [x10]
    mov     x0, #0
    mov     x1, #0x99
    mov     x2, #201
    bl      k18_net_smp_cpu0_drain_tx
    cmp     x0, #K18_NET_SMP_EGRESS_RUNTIME
    b.ne    fail_terminal_drain
    ldr     x9, =k18_net_smp_egress_pending
    ldr     w10, [x9, #K18_NET_SMP_EGRESS_PENDING_VALID]
    cbnz    w10, fail_busy_pending
    ldr     x9, mock_last_slab
    ldr     x10, saved_slab
    cmp     x9, x10
    b.ne    fail_retry_slab
    bl      assert_empty
    ldr     x9, =client_lease_count
    ldr     w10, [x9]
    cbnz    w10, fail_lease_count

    // A new terminally rejected runtime output is dropped once and its
    // dispatcher lease is released without repeating the TX call.
    bl      submit_frame
    cbnz    x0, fail_submit
    mov     w9, #K18_NETRT_ERR_TIMEOUT
    ldr     x10, =mock_status
    str     w9, [x10]
    ldr     x9, =mock_release_busy
    mov     w10, #1
    str     w10, [x9]
    mov     x0, #0
    mov     x1, #0x99
    mov     x2, #300
    bl      k18_net_smp_cpu0_drain_tx
    cmp     x0, #K18_NET_SMP_EGRESS_BUSY
    b.ne    fail_terminal_drain
    ldr     w9, client_lease_count
    cmp     w9, #1
    b.ne    fail_lease_count
    mov     x0, #0
    mov     x1, #0x99
    mov     x2, #301
    bl      k18_net_smp_cpu0_drain_tx
    cmp     x0, #K18_NET_SMP_EGRESS_RUNTIME
    b.ne    fail_terminal_drain
    bl      assert_empty
    ldr     w9, mock_calls
    cmp     w9, #4
    b.ne    fail_runtime_calls

    // Draining clients are rejected and their queued output is dropped
    // without exposing stale bytes to the runtime.
    bl      submit_frame
    cbnz    x0, fail_submit
    ldr     x9, =client_valid
    str     wzr, [x9]
    mov     x0, #0
    mov     x1, #0x99
    mov     x2, #350
    bl      k18_net_smp_cpu0_drain_tx
    cmp     x0, #K18_NET_SMP_EGRESS_STALE
    b.ne    fail_stale_drain
    bl      assert_empty
    ldr     x9, =client_lease_count
    ldr     w10, [x9]
    cbnz    w10, fail_lease_count
    ldr     w9, mock_calls
    cmp     w9, #4
    b.ne    fail_runtime_calls

    // Worker 1 binding cannot access the CPU0 runtime egress path.
    ldr     x9, =(K18_SMP_BINDING_TAG | (1 << K18_SMP_BINDING_SLOT_SHIFT))
    msr     tpidr_el1, x9
    isb
    mov     x0, #0
    mov     x1, #0x99
    mov     x2, #400
    bl      k18_net_smp_cpu0_drain_tx
    cmp     x0, #K18_NET_SMP_EGRESS_NOT_CPU0
    b.ne    fail_cpu_gate

    // Recovery drop is only enabled after admission closes. It removes at
    // most one queued or retained owner and never calls runtime TX.
    ldr     x9, =k18_smp_state
    ldr     x10, =K18_SMP_BINDING_TAG
    msr     tpidr_el1, x10
    mov     w10, #1
    ldr     x11, =k18_net_smp_product_state
    add     x11, x11, #K18_NET_SMP_PRODUCT_CLOSED_OFF
    stlr    w10, [x11]
    ldr     x11, =k18_smp_dispatch_state
    add     x11, x11, #K18_DISPATCH_INGRESS_CLOSED_OFF
    stlr    w10, [x11]
    // Queue-only frame: do not transmit it, release its exact lease.
    ldr     x9, =mock_calls
    ldr     w21, [x9]
    bl      submit_frame
    cbnz    x0, fail_recovery_drop
    mov     x0, #0
    mov     x1, #0x99
    bl      k18_net_smp_cpu0_discard_tx
    cbnz    x0, fail_recovery_queue
    ldr     x9, =mock_calls
    ldr     w10, [x9]
    cmp     w10, w21
    b.ne    fail_runtime_calls
    ldr     w9, client_lease_count
    cbnz    w9, fail_lease_count
    bl      assert_empty
    mov     x0, #0
    mov     x1, #0x99
    bl      k18_net_smp_cpu0_discard_tx
    cmp     x0, #K18_NET_SMP_EGRESS_EMPTY
    b.ne    fail_recovery_empty
    ldr     x9, =k18_net_smp_egress_pending
    add     x9, x9, #K18_NET_SMP_EGRESS_PENDING_VALID
    ldar    w10, [x9]
    cbnz    w10, fail_recovery_empty

    // A pending unsent slab becomes release-only; BUSY preserves exact
    // identity and a retry still performs no runtime submission.
    ldr     x9, =client_valid
    mov     w10, #1
    str     w10, [x9]
    bl      submit_frame
    cbnz    x0, fail_recovery_pending_submit
    mov     w9, #K18_NETRT_ERR_BUSY
    ldr     x10, =mock_status
    str     w9, [x10]
    mov     x0, #0
    mov     x1, #0x99
    mov     x2, #500
    bl      k18_net_smp_cpu0_drain_tx
    cmp     x0, #K18_NET_SMP_EGRESS_BUSY
    b.eq    1f
    cmp     x0, #K18_NET_SMP_EGRESS_STATE
    b.eq    fail_recovery_pending_drain_state
    cmp     x0, #K18_NET_SMP_EGRESS_DISPATCH
    b.eq    fail_recovery_pending_drain_dispatch
    cmp     x0, #K18_NET_SMP_EGRESS_EMPTY
    b.eq    fail_recovery_pending_drain_empty
    cmp     x0, #K18_NET_SMP_EGRESS_RUNTIME
    b.eq    fail_recovery_pending_drain_runtime
    cmp     x0, #K18_NET_SMP_EGRESS_NOT_CPU0
    b.eq    fail_recovery_pending_drain_cpu
    cmp     x0, #K18_NET_SMP_EGRESS_ARGUMENT
    b.eq    fail_recovery_pending_drain_argument
    cmp     x0, #K18_NET_SMP_EGRESS_STALE
    b.eq    fail_recovery_pending_drain_stale
    b       fail_recovery_pending_drain
1:
    ldr     x9, =mock_calls
    ldr     w21, [x9]
    ldr     x9, =mock_release_busy
    mov     w10, #1
    str     w10, [x9]
    mov     x0, #0
    mov     x1, #0x99
    bl      k18_net_smp_cpu0_discard_tx
    cmp     x0, #K18_NET_SMP_EGRESS_BUSY
    b.ne    fail_recovery_pending_busy
    ldr     x9, =k18_net_smp_egress_pending
    ldr     w10, [x9, #K18_NET_SMP_EGRESS_PENDING_VALID]
    cmp     w10, #K18_NET_SMP_EGRESS_RELEASE_PENDING
    b.ne    fail_recovery_pending_state
    ldr     w10, [x9, #K18_NET_SMP_EGRESS_PENDING_RESULT]
    cmp     w10, #K18_NET_SMP_EGRESS_RECOVERY_DROP
    b.ne    fail_recovery_pending_result
    mov     x0, #0
    mov     x1, #0x99
    bl      k18_net_smp_cpu0_discard_tx
    cbnz    x0, fail_recovery_pending_retry
    ldr     x9, =mock_calls
    ldr     w10, [x9]
    cmp     w10, w21
    b.ne    fail_runtime_calls
    ldr     w9, client_lease_count
    cbnz    w9, fail_lease_count
    bl      assert_empty

    // A normal terminal STATE release may be waiting on the row lock. The
    // recovery helper must finish that exact retained drop, not reject it.
    ldr     x9, =client_error
    mov     w10, #1
    str     w10, [x9]
    bl      submit_frame
    cbnz    x0, fail_recovery_state_submit
    ldr     x9, =mock_release_busy
    mov     w10, #1
    str     w10, [x9]
    mov     x0, #0
    mov     x1, #0x99
    mov     x2, #550
    bl      k18_net_smp_cpu0_drain_tx
    cmp     x0, #K18_NET_SMP_EGRESS_BUSY
    b.ne    fail_recovery_state_drain
    ldr     x9, =k18_net_smp_egress_pending
    ldr     w10, [x9, #K18_NET_SMP_EGRESS_PENDING_VALID]
    cmp     w10, #K18_NET_SMP_EGRESS_RELEASE_PENDING
    b.ne    fail_recovery_state_record
    ldr     w10, [x9, #K18_NET_SMP_EGRESS_PENDING_RESULT]
    cmp     w10, #K18_NET_SMP_EGRESS_STATE
    b.ne    fail_recovery_state_record
    ldr     x9, =client_error
    str     wzr, [x9]
    mov     x0, #0
    mov     x1, #0x99
    bl      k18_net_smp_cpu0_discard_tx
    cbnz    x0, fail_recovery_state_release
    ldr     w9, client_lease_count
    cbnz    w9, fail_lease_count
    bl      assert_empty

    // A corrupt retained slab identity is quarantined and never submitted.
    bl      submit_frame
    cbnz    x0, fail_recovery_corrupt_submit
    mov     x0, #0
    mov     x1, #0x99
    mov     x2, #600
    bl      k18_net_smp_cpu0_drain_tx
    cmp     x0, #K18_NET_SMP_EGRESS_BUSY
    b.ne    fail_recovery_corrupt_drain
    ldr     x9, =mock_calls
    ldr     w21, [x9]
    ldr     x9, =k18_net_smp_egress_pending
    ldr     x10, [x9, #K18_NET_SMP_EGRESS_PENDING_SLAB]
    add     x10, x10, #8
    str     x10, [x9, #K18_NET_SMP_EGRESS_PENDING_SLAB]
    mov     x0, #0
    mov     x1, #0x99
    bl      k18_net_smp_cpu0_discard_tx
    cmp     x0, #K18_NET_SMP_EGRESS_STATE
    b.ne    fail_recovery_corrupt_discard
    ldr     x9, =k18_net_smp_egress_pending
    ldr     w10, [x9, #K18_NET_SMP_EGRESS_PENDING_POISON]
    cmp     w10, #1
    b.ne    fail_recovery_corrupt_poison
    ldr     w10, [x9, #K18_NET_SMP_EGRESS_PENDING_VALID]
    cmp     w10, #1
    b.ne    fail_recovery_corrupt_poison
    ldr     x9, =mock_calls
    ldr     w10, [x9]
    cmp     w10, w21
    b.ne    fail_runtime_calls

    ldr     x0, =pass_message
    bl      semihost_write0
    ldr     x1, =exit_success
    b       semihost_exit

submit_frame:
    stp     x29, x30, [sp, #-32]!
    stp     x19, x20, [sp, #16]
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x99
    mov     x3, #0x55
    ldr     x4, =source_frame
    mov     x5, #64
    mov     x6, #1
    mov     x19, x3
    mov     x20, x6
    mov     x0, x20
    mov     x1, x19
    bl      k18_net_client_context_acquire
    cbnz    x0, .Lsubmit_frame_return
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x99
    mov     x3, x19
    ldr     x4, =source_frame
    mov     x5, #64
    mov     x6, x20
    bl      k18_smp_dispatch_submit_tx_leased
    mov     x19, x0
    cbz     x19, .Lsubmit_frame_return
    mov     x0, x20
    mov     x1, #0x55
    bl      k18_net_client_context_release
    mov     x0, x19
.Lsubmit_frame_return:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

assert_empty:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldr     x0, =k18_smp_dispatch_state
    mov     x1, #0
    mov     x2, #0x99
    bl      k18_smp_dispatch_take_tx
    cmp     x0, #K18_DISPATCH_EMPTY
    b.ne    fail_not_empty
    ldp     x29, x30, [sp], #16
    ret

.macro FAIL label, message
\label:
    ldr     x0, =\message
    bl      semihost_write0
    ldr     x1, =exit_failure
    b       semihost_exit
.endm
FAIL fail_init, msg_init
FAIL fail_submit, msg_submit
FAIL fail_ok_drain, msg_ok_drain
FAIL fail_busy_drain, msg_busy_drain
FAIL fail_busy_pending, msg_busy_pending
FAIL fail_terminal_drain, msg_terminal_drain
FAIL fail_retry_slab, msg_retry_slab
FAIL fail_runtime_calls, msg_runtime_calls
FAIL fail_not_empty, msg_not_empty
FAIL fail_cpu_gate, msg_cpu_gate
FAIL fail_recovery_drop, msg_recovery_drop
FAIL fail_recovery_queue, msg_recovery_queue
FAIL fail_recovery_empty, msg_recovery_empty
FAIL fail_recovery_pending_submit, msg_recovery_pending_submit
FAIL fail_recovery_pending_drain, msg_recovery_pending_drain
FAIL fail_recovery_pending_drain_state, msg_recovery_pending_drain_state
FAIL fail_recovery_pending_drain_dispatch, msg_recovery_pending_drain_dispatch
FAIL fail_recovery_pending_drain_empty, msg_recovery_pending_drain_empty
FAIL fail_recovery_pending_drain_runtime, msg_recovery_pending_drain_runtime
FAIL fail_recovery_pending_drain_cpu, msg_recovery_pending_drain_cpu
FAIL fail_recovery_pending_drain_argument, msg_recovery_pending_drain_argument
FAIL fail_recovery_pending_drain_stale, msg_recovery_pending_drain_stale
FAIL fail_recovery_pending_busy, msg_recovery_pending_busy
FAIL fail_recovery_pending_state, msg_recovery_pending_state
FAIL fail_recovery_pending_result, msg_recovery_pending_result
FAIL fail_recovery_pending_retry, msg_recovery_pending_retry
FAIL fail_recovery_state_submit, msg_recovery_state_submit
FAIL fail_recovery_state_drain, msg_recovery_state_drain
FAIL fail_recovery_state_record, msg_recovery_state_record
FAIL fail_recovery_state_release, msg_recovery_state_release
FAIL fail_recovery_corrupt_submit, msg_recovery_corrupt_submit
FAIL fail_recovery_corrupt_drain, msg_recovery_corrupt_drain
FAIL fail_recovery_corrupt_discard, msg_recovery_corrupt_discard
FAIL fail_recovery_corrupt_poison, msg_recovery_corrupt_poison
FAIL fail_stale_drain, msg_stale_drain
FAIL fail_pointer_guard, msg_pointer_guard
FAIL fail_lease_guard, msg_lease_guard
FAIL fail_client_identity, msg_client_identity
FAIL fail_lease_count, msg_lease_count

semihost_write0:
    mov     x1, x0
    mov     x0, #4
    hlt     #0xf000
    ret
semihost_exit:
    mov     x0, #0x20
    hlt     #0xf000

// Runtime TX stub validates the copied source and records the slab identity.
.global k18_net_runtime_tx_submit
k18_net_runtime_tx_submit:
    cbz     x1, fail_runtime_frame
    cmp     x2, #64
    b.ne    fail_runtime_frame
    ldrb    w9, [x1]
    cmp     w9, #0x5a
    b.ne    fail_runtime_frame
    ldr     x9, =mock_last_slab
    str     x1, [x9]
    ldr     w9, mock_calls
    add     w9, w9, #1
    ldr     x10, =mock_calls
    str     w9, [x10]
    ldr     w0, mock_status
    ret
FAIL fail_runtime_frame, msg_runtime_frame

.global k18_net_client_completion_valid
k18_net_client_completion_valid:
    cmp     x0, #1
    b.ne    fail_client_identity
    cmp     x1, #0x55
    b.ne    fail_client_identity
    cmp     x2, #0x99
    b.ne    fail_client_identity
    ldr     x9, =client_error
    ldr     w9, [x9]
    cbnz    w9, 2f
    ldr     x9, =client_valid
    ldr     w9, [x9]
    cbz     w9, 1f
    mov     x0, #K18_NET_CLIENT_OK
    ret
1:  mov     x0, #K18_NET_CLIENT_STALE
    ret
2:  mov     x0, #K18_NET_CLIENT_STATE
    ret

.global k18_net_client_context_acquire
k18_net_client_context_acquire:
    cmp     x0, #1
    b.ne    fail_client_identity
    cmp     x1, #0x55
    b.ne    fail_client_identity
    ldr     x9, =client_lease_count
    ldr     w10, [x9]
    add     w10, w10, #1
    str     w10, [x9]
    mov     x0, #K18_NET_CLIENT_OK
    ret

.global k18_net_client_context_release
k18_net_client_context_release:
    ldr     x9, =mock_release_busy
    ldr     w10, [x9]
    cbz     w10, 1f
    sub     w10, w10, #1
    str     w10, [x9]
    mov     x0, #K18_NET_CLIENT_BUSY
    ret
1:
    ldr     x9, =client_lease_count
    ldr     w10, [x9]
    cbz     w10, fail_lease_count
    sub     w10, w10, #1
    str     w10, [x9]
    mov     x0, #K18_NET_CLIENT_OK
    ret

.section .rodata,"a"
pass_message: .asciz "NET_SMP_EGRESS_MODEL_PASS"
msg_init: .asciz "dispatcher initialization failed"
msg_submit: .asciz "egress dispatch submission failed"
msg_ok_drain: .asciz "successful CPU0 egress drain failed"
msg_busy_drain: .asciz "busy runtime drain did not retain work"
msg_busy_pending: .asciz "pending egress ownership record is invalid"
msg_terminal_drain: .asciz "terminal runtime failure was not dropped"
msg_retry_slab: .asciz "BUSY retry changed the retained slab"
msg_runtime_calls: .asciz "unexpected number of runtime TX attempts"
msg_not_empty: .asciz "released egress descriptor was not reusable"
msg_cpu_gate: .asciz "secondary CPU reached CPU0 egress runtime"
msg_recovery_drop: .asciz "recovery egress discard lost or transmitted an owned slab"
msg_recovery_queue: .asciz "recovery queue-only discard failed"
msg_recovery_empty: .asciz "empty recovery discard retained a reservation"
msg_recovery_pending_submit: .asciz "recovery pending setup submit failed"
msg_recovery_pending_drain: .asciz "recovery pending setup drain failed"
msg_recovery_pending_drain_state: .asciz "recovery pending setup drain returned STATE"
msg_recovery_pending_drain_dispatch: .asciz "recovery pending setup drain returned DISPATCH"
msg_recovery_pending_drain_empty: .asciz "recovery pending setup drain returned EMPTY"
msg_recovery_pending_drain_runtime: .asciz "recovery pending setup drain returned RUNTIME"
msg_recovery_pending_drain_cpu: .asciz "recovery pending setup drain returned NOT_CPU0"
msg_recovery_pending_drain_argument: .asciz "recovery pending setup drain returned ARGUMENT"
msg_recovery_pending_drain_stale: .asciz "recovery pending setup drain returned STALE"
msg_recovery_pending_busy: .asciz "recovery pending release did not return busy"
msg_recovery_pending_state: .asciz "recovery pending record not release-only"
msg_recovery_pending_result: .asciz "recovery pending result was not drop"
msg_recovery_pending_retry: .asciz "recovery pending release retry failed"
msg_recovery_state_submit: .asciz "recovery STATE outcome setup submit failed"
msg_recovery_state_drain: .asciz "recovery STATE outcome setup drain failed"
msg_recovery_state_record: .asciz "recovery STATE outcome record changed"
msg_recovery_state_release: .asciz "recovery STATE outcome release failed"
msg_recovery_corrupt_submit: .asciz "corrupt recovery setup submit failed"
msg_recovery_corrupt_drain: .asciz "corrupt recovery setup drain failed"
msg_recovery_corrupt_discard: .asciz "corrupt recovery discard was not rejected"
msg_recovery_corrupt_poison: .asciz "corrupt recovery lease was not quarantined"
msg_runtime_frame: .asciz "runtime egress bytes or bounds invalid"
msg_stale_drain: .asciz "stale client egress reached runtime or leaked lease"
msg_client_identity: .asciz "wrong client identity reached egress validation"
msg_lease_count: .asciz "client row reference was leaked or released early"
msg_pointer_guard: .asciz "corrupt pending pointer reached runtime or released lease"
msg_lease_guard: .asciz "corrupt pending length/client identity reached runtime"
exit_success: .word 0x20026
exit_failure: .word 0x20023

.section .data,"aw"
.balign 64
source_frame:
    .fill 64, 1, 0x5a
mock_status: .word 0
mock_release_busy: .word 0
mock_calls: .word 0
client_error: .word 0
.balign 8
mock_last_slab: .quad 0
saved_slab: .quad 0
client_valid: .word 0
client_lease_count: .word 0
.global k18_net_runtime_state
k18_net_runtime_state: .zero 1024
.balign 64
.global k18_net_smp_product_state
k18_net_smp_product_state: .zero K18_NET_SMP_PRODUCT_STATE_BYTES
.balign 64
.global k18_smp_state
k18_smp_state:
    .quad K18_SMP_MAGIC
    .word K18_SMP_VERSION
    .word 0
    .word 1
    .word 0
    .quad 0
    .quad 0
    .quad 0
    .quad 0
    .quad 0
    .quad 0
    .quad 0
    .zero (K18_SMP_CPU_BYTES * K18_SMP_MAX_CPUS)

.section .bss,"aw",%nobits
.balign 16
cpu0_stack: .skip 4096
cpu0_stack_top:
.section .note.GNU-stack,"",%progbits
