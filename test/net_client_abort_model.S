// SPDX-License-Identifier: Apache-2.0
// Isolated recovery-only batch abort model. External proof APIs are stubs.
#include "net_client_abi.inc"
#include "net_smp_product_abi.inc"
#include "net_smp_bridge_abi.inc"
#include "smp_dispatch_abi.inc"
#include "smp_abi.inc"

.macro FAIL label, msg
\label:
    ldr x0, =\msg
    bl semihost_write0
    mov x0, #0x20
    ldr x1, =exit_failure
    hlt #0xf000
    wfe
    b .-4
.endm

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr daifset, #15
    ldr x9, =stack_top
    mov sp, x9

    // Authenticate the boot PE for k18_require_cpu0.
    ldr x9, =k18_smp_state
    ldr x10, =K18_SMP_MAGIC
    str x10, [x9, #K18_SMP_MAGIC_OFFSET]
    mov w10, #K18_SMP_VERSION
    str w10, [x9, #K18_SMP_VERSION_OFFSET]
    str wzr, [x9, #K18_SMP_BOOT_SLOT_OFFSET]
    mrs x10, MPIDR_EL1
    ldr x11, =K18_MPIDR_AFFINITY_MASK
    and x10, x10, x11
    str x10, [x9, #K18_SMP_CPUS_OFFSET + K18_SMP_CPU_MPIDR]
    ldr x11, =K18_SMP_BINDING_TAG
    orr x11, x11, x10
    msr TPIDR_EL1, x11

    bl k18_net_client_table_init
    cbnz x0, fail_setup
    bl setup_product
    cbnz x0, fail_setup

    // Seed stable configs, shared IPv6 control and both client contexts.
    ldr x9, =k18_net_client_table
    ldr x10, =0x1122334455667788
    ldr x11, =k18_net_client0_https_state
    ldr x12, =HTTPS_TICK_HZ_VALUE
    str x10, [x11, x12]
    ldr x13, =site_marker
    ldr x12, =HTTPS_SITE_DESC
    add x12, x11, x12
    str x13, [x12, #K18_HTTP_SITE_BASE]
    mov x14, #0x3344
    strh w14, [x12, #K18_HTTP_SITE_LENGTH]
    ldr x11, =k18_net_client1_https_state
    ldr x12, =HTTPS_TICK_HZ_VALUE
    str x10, [x11, x12]
    ldr x13, =site_marker
    ldr x12, =HTTPS_SITE_DESC
    add x12, x11, x12
    str x13, [x12, #K18_HTTP_SITE_BASE]
    mov x14, #0x3344
    strh w14, [x12, #K18_HTTP_SITE_LENGTH]
    ldr x11, =k18_net_service_ipv6_state
    ldr x10, =0xfeedbabe12345678
    str x10, [x11, #K18_NET_CLIENT_IPV6_PRIVATE_BYTES]

    // Publish two live rows; row 0 backs the staged SYN-ACK, row 1 is
    // established/TLS state. Initialize through the real reservation API.
    mov x0, #K18_NET_CLIENT_IPV4
    ldr x1, =local4
    mov x2, #443
    ldr x3, =remote4
    mov x4, #54001
    mov x5, #0
    mov x6, #0x77
    bl k18_net_client_reserve
    cbnz x0, fail_setup
    mov x19, x1
    mov x20, x2
    mov x21, x5
    mov x0, x19
    mov x1, x20
    mov x2, #0x77
    bl k18_net_client_publish
    cbnz x0, fail_setup
    ldr x0, =k18_net_client_table
    add x0, x0, #K18_NET_CLIENT_ROWS
    ldr x1, =0x556677
    str x1, [x21, #K18_NET_WORKER_ST_CONN]

    mov x0, #K18_NET_CLIENT_IPV6
    ldr x1, =local6
    mov x2, #443
    ldr x3, =remote6
    mov x4, #54002
    mov x5, #1
    mov x6, #0x77
    bl k18_net_client_reserve
    cbnz x0, fail_setup
    mov x22, x1
    mov x23, x2
    mov x24, x5
    mov x0, x22
    mov x1, x23
    mov x2, #0x77
    bl k18_net_client_publish
    cbnz x0, fail_setup
    ldr x10, =0xaabbccdd11223344
    str x10, [x24, #K18_NET_WORKER_ST_CONN]
    ldr x10, =k18_net_client1_https_state
    ldr x11, =0xdeadbeef00112233
    str x11, [x10]
    ldr x10, =k18_net_client1_ipv6_private
    str x11, [x10]

    // Give row 0's matching staged token and dirty the entire route frame.
    ldr x9, =k18_net_smp_product_pending_synack_len
    mov x10, #K18_TCP_FRAME_HEADER_BYTES
    str x10, [x9, #K18_NET_SMP_SYNACK_LEN]
    str wzr, [x9, #K18_NET_SMP_SYNACK_SLOT]
    str x20, [x9, #K18_NET_SMP_SYNACK_CLIENT_GEN]
    str wzr, [x9, #K18_NET_SMP_SYNACK_WORKER]
    mov x10, #0x77
    str x10, [x9, #K18_NET_SMP_SYNACK_QGEN]
    ldr x10, =k18_net_smp_product_route_frame
    ldr x11, =0x5a5a5a5a5a5a5a5a
    mov x12, #0
1:  cmp x12, #K18_NET_SMP_PRODUCT_ROUTE_FRAME_BYTES
    b.hs 2f
    str x11, [x10, x12]
    add x12, x12, #8
    b 1b
2:
    bl reset_proofs

    // Corrupt row 1 after row 0 would pass preflight. The batch must reject
    // without changing row 0, row 1, or the staged SYN-ACK/frame.
    ldr x9, =k18_net_client_table
    add x9, x9, #K18_NET_CLIENT_ROWS + K18_NET_CLIENT_ROW_BYTES
    ldr x19, [x9, #K18_NET_CLIENT_R_HTTPS_STATE]
    str xzr, [x9, #K18_NET_CLIENT_R_HTTPS_STATE]
    mov x0, #0x77
    bl k18_net_client_abort_epoch
    cmp x0, #K18_NET_CLIENT_ABORT_STATE
    b.ne fail_corrupt_status
    ldr x9, =k18_net_client_table
    add x9, x9, #K18_NET_CLIENT_ROWS
    ldr w10, [x9, #K18_NET_CLIENT_R_STATUS]
    cmp x10, #K18_NET_CLIENT_ACTIVE
    b.ne fail_corrupt_row_status
    ldr x10, [x9, #K18_NET_CLIENT_R_SERVICE_STATE]
    ldr x10, [x10, #K18_NET_WORKER_ST_CONN]
    cbz x10, fail_corrupt_row_service
    ldr x10, =k18_net_smp_product_route_frame
    ldr x11, [x10]
    ldr x12, =0x5a5a5a5a5a5a5a5a
    cmp x11, x12
    b.ne fail_corrupt_row_frame
    ldr x10, =k18_net_smp_product_pending_synack_len
    ldr x11, [x10, #K18_NET_SMP_SYNACK_LEN]
    cmp x11, #K18_TCP_FRAME_HEADER_BYTES
    b.ne fail_corrupt_row_token
    ldr x9, =k18_net_client_table
    add x9, x9, #K18_NET_CLIENT_ROWS + K18_NET_CLIENT_ROW_BYTES
    str x19, [x9, #K18_NET_CLIENT_R_HTTPS_STATE]
    bl reset_proofs

    // Upper slot bits are part of the CPU0 staged identity.
    ldr x9, =k18_net_smp_product_pending_synack_len
    mov x10, #(1 << 32)
    str x10, [x9, #K18_NET_SMP_SYNACK_SLOT]
    mov x0, #0x77
    bl k18_net_client_prepare_abort_epoch
    cmp x0, #K18_NET_CLIENT_ABORT_STATE
    b.ne fail_corrupt_row_token
    ldr x9, =k18_net_smp_product_pending_synack_len
    str xzr, [x9, #K18_NET_SMP_SYNACK_SLOT]
    bl reset_proofs

    // Global pause may retire a staged reply only when both rows are
    // lease-free. The TCP state is preserved until the reset has completed.
    mov x0, #0
    mov x1, x20
    bl k18_net_client_context_acquire
    cbnz x0, fail_setup
    mov x0, #0x77
    bl k18_net_client_prepare_abort_epoch
    cmp x0, #K18_NET_CLIENT_ABORT_BUSY
    b.ne fail_corrupt_row_token
    mov x0, #0
    mov x1, x20
    bl k18_net_client_context_release
    cbnz x0, fail_setup
    bl reset_proofs
    mov x0, #0x77
    bl k18_net_client_prepare_abort_epoch
    cbnz x0, fail_corrupt_row_token
    ldr x9, =k18_net_smp_product_pending_synack_len
    ldr x9, [x9]
    cbnz x9, fail_corrupt_row_token
    ldr x9, [x21, #K18_NET_WORKER_ST_CONN]
    cbz x9, fail_corrupt_row_service
    bl reset_proofs
    mov x0, #0x77
    bl k18_net_client_validate_aborted_epoch
    cbz x0, fail_corrupt_row_status

    // An otherwise reapable DRAINING row remains intact during the barrier.
    mov x0, #0
    mov x1, x20
    bl k18_net_client_mark_draining
    cbnz x0, fail_setup
    str wzr, [x21, #K18_NET_WORKER_ST_CONN + K18_TCP_CONN_ST_MODE]
    mov x0, #0
    mov x1, x20
    bl k18_net_client_reap
    cmp x0, #K18_NET_CLIENT_BUSY
    b.ne fail_corrupt_row_service
    bl reset_proofs

    // Exact successful scrub.
    mov x0, #0x77
    bl k18_net_client_abort_epoch
    mov x19, x0
    mov x0, x19
    cbz x0, 10f
    mov x20, x0
    ldr x0, =msg_first_status
    bl semihost_write0
    mov x0, #0x20
    ldr x1, =exit_failure
    hlt #0xf000
10:
    bl check_success
    cbz x0, 8f
    mov x19, x0
    b fail_check
8:
    // A second call is idempotent for two FREE rows and empty staging.
    bl reset_proofs
    mov x0, #0x77
    bl k18_net_client_abort_epoch
    cbz x0, 9f
    mov x19, x0
    b fail_repeat
9:
    bl reset_proofs
    mov x0, #0x77
    bl k18_net_client_validate_aborted_epoch
    cbnz x0, fail_repeat

    ldr x0, =pass_message
    bl semihost_write0
    mov x0, #0x20
    ldr x1, =exit_success
    hlt #0xf000

FAIL fail_setup, msg_setup
FAIL fail_corrupt_status, msg_corrupt_status
FAIL fail_corrupt_row_status, msg_corrupt_row_status
FAIL fail_corrupt_row_service, msg_corrupt_row_service
FAIL fail_corrupt_row_frame, msg_corrupt_row_frame
FAIL fail_corrupt_row_token, msg_corrupt_row_token
fail_repeat:
    ldr x10, =proof_polls
    ldr x11, [x10]
    cbnz x11, fail_repeat_polls
    ldr x10, =proof_dispatch
    ldr x11, [x10]
    cmp x11, #1
    b.ne fail_repeat_dispatch
    ldr x10, =proof_pin
    ldr x11, [x10]
    cmp x11, #1
    b.ne fail_repeat_pin
    ldr x10, =k18_net_client_table
    ldr w11, [x10, #K18_NET_CLIENT_H_LOCK]
    cbnz w11, fail_repeat_lock
    ldr x0, =msg_repeat_status
    b fail_repeat_emit
fail_repeat_polls:
    ldr x10, =msg_repeat_status
    add w11, w11, #48
    strb w11, [x10, #14]
    mov x0, x10
    b fail_repeat_emit
fail_repeat_dispatch:
    ldr x0, =msg_repeat_dispatch
    b fail_repeat_emit
fail_repeat_pin:
    ldr x0, =msg_repeat_pin
    b fail_repeat_emit
fail_repeat_lock:
    ldr x0, =msg_repeat_lock
fail_repeat_emit:
    bl semihost_write0
    mov x0, #0x20
    ldr x1, =exit_failure
    hlt #0xf000

fail_check:
    cmp x19, #1
    b.eq fail_check_proofs
    cmp x19, #2
    b.eq fail_check_staging
    cmp x19, #3
    b.eq fail_check_generation
    cmp x19, #4
    b.eq fail_check_service
    cmp x19, #5
    b.eq fail_check_https
    cmp x19, #6
    b.eq fail_check_ipv6
    ldr x0, =msg_check_shared_ipv6
    b fail_check_exit
fail_check_proofs:
    ldr x0, =msg_check_proofs
    b fail_check_exit
fail_check_staging:
    ldr x0, =msg_check_staging
    b fail_check_exit
fail_check_generation:
    ldr x0, =msg_check_generation
    b fail_check_exit
fail_check_service:
    ldr x0, =msg_check_service
    b fail_check_exit
fail_check_https:
    ldr x0, =msg_check_https
    b fail_check_exit
fail_check_ipv6:
    ldr x0, =msg_check_ipv6
fail_check_exit:
    bl semihost_write0
    mov x0, #0x20
    ldr x1, =exit_failure
    hlt #0xf000

semihost_write0:
    mov x1, x0
    mov x0, #4
    hlt #0xf000
    ret

setup_product:
    ldr x9, =k18_net_smp_product_state
    ldr x10, =K18_NET_SMP_PRODUCT_MAGIC
    str x10, [x9, #K18_NET_SMP_PRODUCT_MAGIC_OFF]
    mov w10, #K18_NET_SMP_PRODUCT_VERSION
    str w10, [x9, #K18_NET_SMP_PRODUCT_VERSION_OFF]
    mov w10, #2
    str w10, [x9, #K18_NET_SMP_PRODUCT_WORKERS_OFF]
    mov x10, #0x77
    str x10, [x9, #K18_NET_SMP_PRODUCT_QGEN_OFF]
    mov w10, #1
    str w10, [x9, #K18_NET_SMP_PRODUCT_CLOSED_OFF]
    mov w10, #1
    str w10, [x9, #K18_NET_SMP_PRODUCT_SLOT0_OFF]
    mov w10, #2
    str w10, [x9, #K18_NET_SMP_PRODUCT_SLOT1_OFF]
    ldr x9, =k18_smp_dispatch_state
    mov w10, #1
    str w10, [x9, #K18_DISPATCH_INGRESS_CLOSED_OFF]
    mov x0, #0
    ret

reset_proofs:
    mov x9, #2
    ldr x10, =proof_polls
    str x9, [x10]
    ldr x10, =proof_dispatch
    str x9, [x10]
    ldr x10, =proof_pin
    str x9, [x10]
    ret

check_success:
    // Each external proof ran, and the route frame/token were fully cleared.
    mov x15, #1
    ldr x10, =proof_polls
    ldr x9, [x10]
    cmp x9, #0
    b.ne 3f
    ldr x10, =proof_dispatch
    ldr x9, [x10]
    cmp x9, #1
    b.ne 3f
    mov x15, #2
    ldr x10, =proof_pin
    ldr x9, [x10]
    cmp x9, #1
    b.ne 3f
    ldr x9, =k18_net_smp_product_pending_synack_len
    ldr x10, [x9]
    cbnz x10, 3f
    ldr x9, =k18_net_smp_product_route_frame
    ldr x10, [x9]
    cbnz x10, 3f
    ldr x9, =k18_net_client_table
    ldr x10, [x9, #K18_NET_CLIENT_H_GENERATION]
    cmp x10, #2
    b.ne 3f
    mov x15, #3
    add x9, x9, #K18_NET_CLIENT_ROWS
    mov x11, #2
4:  ldr x10, [x9, #K18_NET_CLIENT_R_SERVICE_STATE]
    adrp x12, k18_net_client0_service_state
    add x12, x12, :lo12:k18_net_client0_service_state
    ldr x13, =k18_net_client_table
    add x13, x13, #K18_NET_CLIENT_ROWS
    cmp x9, x13
    b.eq 6f
    adrp x12, k18_net_client1_service_state
    add x12, x12, :lo12:k18_net_client1_service_state
6:  cmp x10, x12
    b.ne 3f
    ldr w10, [x9, #K18_NET_CLIENT_R_STATUS]
    cbnz w10, 3f
    ldr x10, [x9, #K18_NET_CLIENT_R_GENERATION]
    cbz x10, 3f
    ldr x10, [x9, #K18_NET_CLIENT_R_SERVICE_STATE]
    ldr x12, [x10, #K18_NET_WORKER_ST_CONN]
    cbnz x12, 3f
    mov x15, #4
    ldr x10, [x9, #K18_NET_CLIENT_R_HTTPS_STATE]
    ldr x13, =k18_net_client0_https_state
    ldr x14, =k18_net_client_table
    add x14, x14, #K18_NET_CLIENT_ROWS + K18_NET_CLIENT_ROW_BYTES
    cmp x9, x14
    b.ne 7f
    ldr x13, =k18_net_client1_https_state
7:  cmp x10, x13
    b.ne 3f
    ldr x12, =HTTPS_TICK_HZ_VALUE
    ldr x12, [x10, x12]
    ldr x13, =0x1122334455667788
    cmp x12, x13
    b.ne 3f
    mov x15, #5
    ldr x12, =HTTPS_SITE_DESC
    add x10, x10, x12
    ldr x12, [x10, #K18_HTTP_SITE_BASE]
    ldr x13, =site_marker
    cmp x12, x13
    b.ne 3f
#if K18_IPV6_SERVICE
    ldr x10, [x9, #K18_NET_CLIENT_R_IPV6_CONTROL]
    cbz x10, 3f
#else
    ldr x10, [x9, #K18_NET_CLIENT_R_IPV6_CONTROL]
    cbnz x10, 3f
#endif
    mov x15, #6
    add x9, x9, #K18_NET_CLIENT_ROW_BYTES
    subs x11, x11, #1
    b.ne 4b
    ldr x9, =k18_net_service_ipv6_state
    ldr x10, [x9, #K18_NET_CLIENT_IPV6_PRIVATE_BYTES]
    ldr x11, =0xfeedbabe12345678
    cmp x10, x11
    b.ne 3f
    mov x15, #7
    mov x0, #0
    ret
3:  mov x0, x15
    ret

// Deterministic external proof seams. Each requires the exact values and
// returns the requested non-OK status to exercise fail-closed behavior.
.global k18_smp_worker_sched_pause_poll
k18_smp_worker_sched_pause_poll:
    cmp x1, #0x77
    b.ne proof_busy
    cmp x0, #1
    b.eq 5f
    cmp x0, #2
    b.ne proof_state
5:  ldr x10, =proof_polls
    ldr x9, [x10]
    cbz x9, proof_state
    subs x9, x9, #1
    str x9, [x10]
    mov x0, #K18_SMP_WORKER_PAUSE_OK
    ret
.global k18_smp_dispatch_validate_quiescent
k18_smp_dispatch_validate_quiescent:
    cmp x0, #0x77
    b.ne proof_state
    ldr x10, =proof_dispatch
    ldr x9, [x10]
    cbz x9, proof_busy
    subs x9, x9, #1
    str x9, [x10]
    mov x0, #K18_DISPATCH_OK
    ret
.global k18_net_smp_cpu0_retry_pin
k18_net_smp_cpu0_retry_pin:
    cmp x0, #0x77
    b.ne proof_state
    ldr x10, =proof_pin
    ldr x9, [x10]
    cbz x9, proof_busy
    subs x9, x9, #1
    str x9, [x10]
    mov x0, #K18_NET_SMP_BRIDGE_OK
    ret
proof_busy:
    mov x0, #1
    ret
proof_state:
    mov x0, #2
    ret

.section .rodata
pass_message: .asciz "NET_CLIENT_ABORT_MODEL_PASS\n"
msg_setup: .asciz "NET_CLIENT_ABORT_FAIL_SETUP\n"
msg_corrupt_status: .asciz "NET_CLIENT_ABORT_CORRUPT_ROW_WRONG_STATUS\n"
msg_corrupt_row_status: .asciz "NET_CLIENT_ABORT_PARTIAL_ROW_STATUS\n"
msg_corrupt_row_service: .asciz "NET_CLIENT_ABORT_PARTIAL_SERVICE_CONTEXT\n"
msg_corrupt_row_frame: .asciz "NET_CLIENT_ABORT_PARTIAL_STAGED_FRAME\n"
msg_corrupt_row_token: .asciz "NET_CLIENT_ABORT_PARTIAL_STAGED_TOKEN\n"
msg_first_status: .asciz "NET_CLIENT_ABORT_NONZERO_STATUS\n"
msg_repeat_status: .asciz "REPEAT_STATUS=0\n"
msg_repeat_dispatch: .asciz "REPEAT_FAIL_DISPATCH_PROOF\n"
msg_repeat_pin: .asciz "REPEAT_FAIL_BRIDGE_PROOF\n"
msg_repeat_lock: .asciz "REPEAT_FAIL_TABLE_LOCK\n"
msg_check_proofs: .asciz "NET_CLIENT_ABORT_CHECK_PROOFS\n"
msg_check_staging: .asciz "NET_CLIENT_ABORT_CHECK_STAGING\n"
msg_check_generation: .asciz "NET_CLIENT_ABORT_CHECK_GENERATION\n"
msg_check_service: .asciz "NET_CLIENT_ABORT_CHECK_SERVICE\n"
msg_check_https: .asciz "NET_CLIENT_ABORT_CHECK_HTTPS\n"
msg_check_ipv6: .asciz "NET_CLIENT_ABORT_CHECK_IPV6\n"
msg_check_shared_ipv6: .asciz "NET_CLIENT_ABORT_CHECK_SHARED_IPV6\n"
site_marker: .xword 0x4b31385349544531
local4: .byte 192,0,2,7
remote4: .byte 198,51,100,9
local6: .byte 0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,7
remote6: .byte 0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,9
exit_success: .word 0x20026
exit_failure: .word 0x20023

.section .bss,"aw",%nobits
.balign 16
stack: .zero 8192
stack_top:
.balign 8
proof_polls: .xword 0
proof_dispatch: .xword 0
proof_pin: .xword 0
.global k18_smp_state
k18_smp_state: .zero K18_SMP_STATE_BYTES
.global k18_net_smp_product_state
k18_net_smp_product_state: .zero K18_NET_SMP_PRODUCT_STATE_BYTES
.global k18_smp_dispatch_state
k18_smp_dispatch_state: .zero K18_DISPATCH_HEADER_BYTES
.global k18_net_smp_product_pending_synack_len
k18_net_smp_product_pending_synack_len: .zero K18_NET_SMP_SYNACK_BYTES
.global k18_net_smp_product_route_frame
k18_net_smp_product_route_frame: .zero K18_NET_SMP_PRODUCT_ROUTE_FRAME_BYTES
.global k18_smp_worker_sched_states
k18_smp_worker_sched_states: .zero (K18_SMP_WORKER_SCHED_COUNT*K18_SMP_WORKER_SCHED_BYTES)
.global k18_net_service_ipv6_state
k18_net_service_ipv6_state: .zero (K18_NET_CLIENT_IPV6_PRIVATE_BYTES + K18_IPV6_CONTROL_BYTES)
