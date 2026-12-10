// SPDX-License-Identifier: Apache-2.0
#include "net_client_abi.inc"
#include "net_ipv6_control_abi.inc"
#include "smp_worker_sched_abi.inc"

.equ PSCI_CPU_ON64, 0xc4000003

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    ldr     x9, =cpu0_stack_top
    mov     sp, x9
    ldr     x9, =worker_command
    stp     xzr, xzr, [x9]
    stp     xzr, xzr, [x9, #8]
    ldr     x9, =k18_https_product_state
    ldr     x10, =0x4c4547414359544c
    str     x10, [x9]
    bl      k18_net_client_table_init
    cbnz    x0, fail_init

    // Abandon a partially initialized SYN, then reuse its slot. Neither a
    // mismatched queue generation nor a stale reservation owns that slot.
    bl      reserve_first
    cbnz    x0, fail_reserve
    cbnz    x1, fail_reserve
    mov     x20, x2
    mov     x21, x5
    str     x20, [x21]
    mov     x0, #0
    mov     x1, x20
    mov     x2, #0x78
    bl      k18_net_client_cancel
    cmp     x0, #K18_NET_CLIENT_STALE
    b.ne    fail_reserve
    ldr     x9, [x21]
    cmp     x9, x20
    b.ne    fail_reserve
    mov     x0, #0
    mov     x1, x20
    mov     x2, #0x77
    bl      k18_net_client_cancel
    cbnz    x0, fail_reserve
    ldr     x9, [x21]
    cbnz    x9, fail_reserve
    bl      reserve_first
    cbnz    x0, fail_reserve
    cbnz    x1, fail_reserve
    cmp     x20, x2
    b.hs    fail_reserve
    ldr     x9, =client_generation
    str     x2, [x9]
    mov     x19, x2
    mov     x21, x5
    mov     x0, #0
    mov     x1, x20
    mov     x2, #0x77
    bl      k18_net_client_publish
    cmp     x0, #K18_NET_CLIENT_STALE
    b.ne    fail_reserve
    mov     x0, #0
    mov     x1, x19
    mov     x2, #0x78
    bl      k18_net_client_publish
    cmp     x0, #K18_NET_CLIENT_STALE
    b.ne    fail_reserve
    ldr     x9, =k18_net_client_table
    add     x9, x9, #K18_NET_CLIENT_ROWS
    add     x10, x9, #K18_NET_CLIENT_R_STATUS
    ldar    w10, [x10]
    cmp     w10, #K18_NET_CLIENT_ALLOCATING
    b.ne    fail_main_row_status

    ldr     x0, =PSCI_CPU_ON64
    mov     x1, #1
    ldr     x2, =secondary_entry
    mov     x3, xzr
    hvc     #0
    cbnz    x0, fail_cpu_on

    // Run the worker's context-acquire path while CPU0 still owns the row.
    mov     w9, #3
    ldr     x10, =worker_command
    stlr    w9, [x10]
    dsb     ishst
    sev
    bl      wait_worker_done
    ldr     x9, =worker_result
    ldr     w9, [x9]
    cmp     w9, #K18_NET_CLIENT_STALE
    b.ne    fail_reserve
    mov     w9, #443
    strh    w9, [x21, #K18_NET_WORKER_ST_LOCAL_PORT]
    mov     x0, #0
    mov     x1, x19
    mov     x2, #0x77
    bl      k18_net_client_publish
    cbnz    x0, fail_reserve
    bl      reserve_first
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.ne    fail_reserve

    // CPU1 pins the ACTIVE row and announces that mutable state is in use.
    mov     w9, #1
    ldr     x10, =worker_command
    stlr    w9, [x10]
    dsb     ishst
    sev
    bl      wait_worker_lease

    // Drain wins against future pins while the held lease remains usable.
    mov     x0, #0
    mov     x1, x19
    bl      k18_net_client_mark_draining
    cbnz    x0, fail_drain
    mov     x0, #0
    mov     x1, x19
    bl      k18_net_client_context_acquire
    cmp     x0, #K18_NET_CLIENT_STALE
    b.ne    fail_drain_gate
    ldr     x9, =k18_net_client_table
    ldr     w10, [x9, #(K18_NET_CLIENT_ROWS + K18_NET_CLIENT_R_LEASE_COUNT)]
    cmp     w10, #1
    b.ne    fail_held_count
    mov     x0, #0
    mov     x1, x19
    bl      k18_net_client_reap
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.ne    fail_reap_held

    // Let CPU1 mutate through its pinned pointer, then release that exact row.
    mov     w9, #1
    ldr     x10, =allow_worker_mutation
    stlr    w9, [x10]
    dsb     ishst
    sev
    bl      wait_worker_done
    ldr     x9, =k18_net_client0_service_state
    ldr     x10, [x9, #K18_NET_WORKER_ST_WINDOW_UPDATE_PENDING]
    ldr     x11, =0x51afe001
    cmp     x10, x11
    b.ne    fail_pinned_mutation
    ldr     x9, =k18_net_client_table
    ldr     w10, [x9, #(K18_NET_CLIENT_ROWS + K18_NET_CLIENT_R_LEASE_COUNT)]
    cbnz    w10, fail_release_count
    mov     x0, #0
    mov     x1, x19
    bl      k18_net_client_context_release
    cmp     x0, #K18_NET_CLIENT_STALE
    b.ne    fail_double_release
    mov     x0, #0
    mov     x1, x19
    ldr     x9, =k18_net_client0_service_state
    add     x9, x9, #K18_NET_WORKER_ST_CONN
    mov     w10, #K18_TCP_CONN_TIME_WAIT
    str     w10, [x9, #K18_TCP_CONN_ST_MODE]
    bl      k18_net_client_reap
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.ne    fail_reap_timewait

    // Reap only after TCP itself has transitioned through TIME_WAIT to
    // CLOSED. Caller-supplied legacy assertions cannot bypass that state.
    ldr     x9, =k18_net_client0_service_state
    add     x9, x9, #K18_NET_WORKER_ST_CONN
    mov     w10, #K18_TCP_CONN_CLOSED
    str     w10, [x9, #K18_TCP_CONN_ST_MODE]
    // A pending worker phase or terminal disposition also pins this tuple.
    ldr     x9, =k18_smp_worker_sched_states
    mov     w10, #1
    str     w10, [x9, #K18_SMP_WORKER_SCHED_ENABLED]
    add     x9, x9, #K18_SMP_WORKER_SCHED_RUNTIME
    ldr     x10, =K18_SMP_WORKER_MAGIC
    str     x10, [x9, #K18_SMP_WORKER_ST_MAGIC]
    mov     w10, #K18_SMP_WORKER_VERSION
    str     w10, [x9, #K18_SMP_WORKER_ST_VERSION]
    str     wzr, [x9, #K18_SMP_WORKER_ST_WORKER]
    mov     w10, #K18_SMP_WORKER_PHASE_TX_PENDING
    str     w10, [x9, #K18_SMP_WORKER_ST_PHASE]
    str     wzr, [x9, #K18_SMP_WORKER_ST_CLIENT]
    str     x19, [x9, #K18_SMP_WORKER_ST_CLIENT_GEN]
    mov     x0, #0
    mov     x1, x19
    bl      k18_net_client_reap
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.ne    fail_reap_pending
    ldr     x9, =k18_smp_worker_sched_states
    add     x9, x9, #K18_SMP_WORKER_SCHED_RUNTIME
    str     wzr, [x9, #K18_SMP_WORKER_ST_PHASE]
    mov     w10, #1
    str     w10, [x9, #K18_SMP_WORKER_ST_TERMINAL_MAP]
    str     x19, [x9, #K18_SMP_WORKER_ST_TERMINAL_GEN0]
    mov     x0, #0
    mov     x1, x19
    bl      k18_net_client_reap
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.ne    fail_reap_terminal
    ldr     x9, =k18_smp_worker_sched_states
    str     wzr, [x9, #K18_SMP_WORKER_SCHED_ENABLED]
    ldr     w10, [x9, #K18_SMP_WORKER_SCHED_ENABLED]
    cbnz    w10, fail_reap_enabled_clear

    // Seed mutable TLS/private IPv6 bytes and verify their secure scrub while
    // preserving the immutable site timing/configuration and shared IPv6 data.
    ldr     x9, =k18_net_client0_https_state
    ldr     x10, =0x76543210
    ldr     x11, =HTTPS_CONN
    add     x11, x9, x11
    str     x10, [x11]
    ldr     x10, =1000000
    ldr     x11, =HTTPS_TICK_HZ_VALUE
    add     x11, x9, x11
    str     x10, [x11]
    mov     w10, #0x5a
    ldr     x11, =HTTPS_SITE_DESC
    add     x11, x9, x11
    strb    w10, [x11]
    ldr     x9, =k18_net_service_ipv6_state
    mov     w10, #0x6a
    strb    w10, [x9]
    strb    w10, [x9, #K18_NET_CLIENT_IPV6_PRIVATE_BYTES]
    ldr     x9, =k18_net_client0_ipv6_private
    strb    w10, [x9]
    ldr     x9, =k18_net_client_table
    ldr     w10, [x9, #(K18_NET_CLIENT_ROWS + K18_NET_CLIENT_R_STATUS)]
    cmp     w10, #K18_NET_CLIENT_DRAINING
    b.ne    fail_reap_status
    ldr     w10, [x9, #(K18_NET_CLIENT_ROWS + K18_NET_CLIENT_R_LEASE_COUNT)]
    cbnz    w10, fail_reap_leases
    ldr     x9, =k18_net_client0_service_state
    add     x9, x9, #K18_NET_WORKER_ST_CONN + K18_TCP_CONN_ST_MODE
    ldr     w10, [x9]
    cbnz    w10, fail_reap_tcp
    ldr     x9, =k18_smp_worker_sched_states
    ldr     w10, [x9, #K18_SMP_WORKER_SCHED_ENABLED]
    cbnz    w10, fail_reap_enabled
    mov     x0, #0
    mov     x1, x19
    mov     x2, #1
    mov     x3, #1
    bl      k18_net_client_reap
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.eq    fail_reap_actual_busy
    cmp     x0, #K18_NET_CLIENT_STATE
    b.eq    fail_reap_actual_state
    cmp     x0, #K18_NET_CLIENT_STALE
    b.eq    fail_reap_actual_stale
    cbnz    x0, fail_reap
    ldr     x9, =k18_net_client_table
    ldr     w10, [x9, #K18_NET_CLIENT_ROWS + K18_NET_CLIENT_R_STATUS]
    cbnz    w10, fail_reap_not_free
    ldr     w10, [x9, #(K18_NET_CLIENT_ROWS + K18_NET_CLIENT_R_LEASE_COUNT)]
    cbnz    w10, fail_reap_not_wiped
    ldr     x0, =k18_net_client0_service_state
    mov     x1, #K18_NET_CLIENT_SERVICE_BYTES
    mov     x26, #1
    bl      assert_zero
    ldr     x0, =k18_net_client0_https_state
    ldr     x1, =HTTPS_TICK_HZ_VALUE
    mov     x26, #2
    bl      assert_zero
    ldr     x0, =k18_net_client0_https_state
    ldr     x9, =HTTPS_TICK_HZ_VALUE + 8
    add     x0, x0, x9
    mov     x1, #8
    mov     x26, #3
    bl      assert_zero
    ldr     x0, =k18_net_client0_https_state
    ldr     x9, =HTTPS_SITE_DESC + K18_HTTP_SITE_DESC_BYTES
    add     x0, x0, x9
    mov     x1, #8
    mov     x26, #4
    bl      assert_zero
    ldr     x0, =k18_net_client0_https_state
    ldr     x9, =HTTPS_SITE_DESC + K18_HTTP_SITE_DESC_BYTES + 8
    add     x0, x0, x9
    ldr     x1, =K18_NET_CLIENT_HTTPS_BYTES - HTTPS_SITE_DESC - K18_HTTP_SITE_DESC_BYTES - 8
    mov     x26, #5
    bl      assert_zero
    ldr     x9, =k18_net_client0_https_state
    ldr     x11, =HTTPS_TICK_HZ_VALUE
    add     x11, x9, x11
    ldr     x10, [x11]
    ldr     x12, =1000000
    cmp     x10, x12
    b.ne    fail_https_config
    ldr     x11, =HTTPS_SITE_DESC
    add     x11, x9, x11
    ldrb    w10, [x11]
    cmp     w10, #0x5a
    b.ne    fail_https_config
    ldr     x0, =k18_net_client0_ipv6_private
    mov     x1, #K18_NET_CLIENT_IPV6_PRIVATE_BYTES
    mov     x26, #6
    bl      assert_zero
    ldr     x9, =k18_net_service_ipv6_state
    ldrb    w10, [x9]
    cmp     w10, #0x6a
    b.ne    fail_ipv6_control
    ldr     x9, =k18_net_service_ipv6_state
    ldrb    w10, [x9, #K18_NET_CLIENT_IPV6_PRIVATE_BYTES]
    cmp     w10, #0x6a
    b.ne    fail_ipv6_control
    // Row-zero reap must preserve CPU0's independent legacy IPv6 TLS state.
    ldr     x9, =k18_https_product_state
    ldr     x10, [x9]
    ldr     x11, =0x4c4547414359544c
    cmp     x10, x11
    b.ne    fail_legacy_https_state

    // Reserve a third distinct tuple in the reclaimed slot with a new gen.
    mov     x0, #K18_NET_CLIENT_IPV4
    ldr     x1, =local4
    mov     x2, #443
    ldr     x3, =remote4c
    mov     x4, #50125
    mov     x5, #0
    mov     x6, #0x99
    bl      k18_net_client_acquire
    cbnz    x0, fail_third_reserve
    cbnz    x1, fail_third_slot
    cmp     x2, x19
    b.eq    fail_generation_reuse

    // Drain-before-pin on slot 1 must reject CPU1 without incrementing refs.
    mov     x0, #K18_NET_CLIENT_IPV4
    ldr     x1, =local4
    mov     x2, #443
    ldr     x3, =remote4b
    mov     x4, #50124
    mov     x5, #1
    mov     x6, #0x88
    bl      k18_net_client_acquire
    cbnz    x0, fail_second_reserve
    cmp     x1, #1
    b.ne    fail_second_slot
    ldr     x9, =client_generation2
    str     x2, [x9]
    mov     x19, x2
    ldr     x9, =k18_net_client_table
    mov     w10, #0x7fffffff
    str     w10, [x9, #(K18_NET_CLIENT_ROWS + K18_NET_CLIENT_ROW_BYTES + K18_NET_CLIENT_R_LEASE_COUNT)]
    mov     x0, #1
    mov     x1, x19
    bl      k18_net_client_context_acquire
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.ne    fail_lease_saturation
    ldr     x9, =k18_net_client_table
    ldr     w10, [x9, #(K18_NET_CLIENT_ROWS + K18_NET_CLIENT_ROW_BYTES + K18_NET_CLIENT_R_LEASE_COUNT)]
    mov     w11, #0x7fffffff
    cmp     w10, w11
    b.ne    fail_lease_saturation
    str     wzr, [x9, #(K18_NET_CLIENT_ROWS + K18_NET_CLIENT_ROW_BYTES + K18_NET_CLIENT_R_LEASE_COUNT)]
    mov     x0, #1
    mov     x1, x19
    bl      k18_net_client_mark_draining
    cbnz    x0, fail_second_drain
    mov     w9, #2
    ldr     x10, =worker_command
    stlr    w9, [x10]
    dsb     ishst
    sev
    bl      wait_worker_done
    ldr     x9, =worker_result
    ldr     w10, [x9]
    cmp     w10, #K18_NET_CLIENT_STALE
    b.ne    fail_second_pin
    ldr     x9, =k18_net_client_table
    ldr     w10, [x9, #(K18_NET_CLIENT_ROWS + K18_NET_CLIENT_ROW_BYTES + K18_NET_CLIENT_R_LEASE_COUNT)]
    cbnz    w10, fail_second_count

    ldr     x0, =pass_message
    bl      semihost_write0
    mov     x0, #0x18
    mov     x1, #0
    hlt     #0xf000

secondary_entry:
    msr     daifset, #15
    ldr     x9, =cpu1_stack_top
    mov     sp, x9
.Lsecondary_wait:
    wfe
    ldr     x9, =worker_command
    ldar    w10, [x9]
    cmp     w10, #1
    b.eq    .Lworker_acquire_first
    cmp     w10, #2
    b.eq    .Lworker_acquire_drained
    cmp     w10, #3
    b.eq    .Lworker_probe_reservation
    b       .Lsecondary_wait
.Lworker_probe_reservation:
    mov     x0, #0
    ldr     x9, =client_generation
    ldr     x1, [x9]
    bl      k18_net_client_context_acquire
    ldr     x9, =worker_result
    str     w0, [x9]
    mov     w10, #1
    ldr     x9, =worker_done
    stlr    w10, [x9]
    dsb     ishst
    sev
1:  ldr     x9, =worker_command
    ldar    w10, [x9]
    cmp     w10, #1
    b.eq    .Lworker_acquire_first
    wfe
    b       1b
.Lworker_acquire_first:
    ldr     x9, =client_generation
    ldr     x1, [x9]
    mov     x19, x1
    ldr     x9, =k18_net_client_table
    add     x9, x9, #K18_NET_CLIENT_ROWS
    add     x10, x9, #K18_NET_CLIENT_R_STATUS
    ldar    w10, [x10]
    cmp     w10, #K18_NET_CLIENT_ACTIVE
    b.eq    1f
    cbz     w10, fail_worker_row_free
    cmp     w10, #K18_NET_CLIENT_ALLOCATING
    b.eq    fail_worker_row_allocating
    cmp     w10, #K18_NET_CLIENT_DRAINING
    b.eq    fail_worker_row_draining
    cmp     w10, #K18_NET_CLIENT_REAPING
    b.eq    fail_worker_row_reaping
    b       fail_worker_row_status
1:
    ldr     x10, [x9, #K18_NET_CLIENT_R_GENERATION]
    cmp     x10, x19
    b.ne    fail_worker_row_generation
    mov     x0, #0
    bl      k18_net_client_context_acquire
    cmp     x0, #K18_NET_CLIENT_ARGUMENT
    b.eq    fail_worker_argument
    cmp     x0, #K18_NET_CLIENT_STATE
    b.eq    fail_worker_state
    cmp     x0, #K18_NET_CLIENT_STALE
    b.eq    fail_worker_stale
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.eq    fail_worker_busy
    cbnz    x0, fail_worker_acquire
    mov     x20, x1
    ldrh    w9, [x20, #K18_NET_WORKER_ST_LOCAL_PORT]
    cmp     w9, #443
    b.ne    fail_worker_acquire
    mov     x19, x0
    ldr     x9, =worker_lease_held
    mov     w10, #1
    stlr    w10, [x9]
    dsb     ishst
    sev
.Lworker_wait_mutation:
    wfe
    ldr     x9, =allow_worker_mutation
    ldar    w10, [x9]
    cbz     w10, .Lworker_wait_mutation
    ldr     x9, =0x51afe001
    str     x9, [x20, #K18_NET_WORKER_ST_WINDOW_UPDATE_PENDING]
    mov     x0, #0
    ldr     x9, =client_generation
    ldr     x1, [x9]
    bl      k18_net_client_context_release
    cbnz    x0, fail_worker_release
    ldr     x9, =worker_done
    mov     w10, #1
    stlr    w10, [x9]
    dsb     ishst
    sev
    b       .Lworker_wait_second
.Lworker_wait_second:
    wfe
    ldr     x9, =worker_command
    ldar    w10, [x9]
    cmp     w10, #2
    b.ne    .Lworker_wait_second
    b       .Lworker_acquire_drained
.Lworker_acquire_drained:
    ldr     x9, =client_generation2
    ldr     x1, [x9]
    mov     x0, #1
    bl      k18_net_client_context_acquire
    ldr     x9, =worker_result
    str     w0, [x9]
    ldr     x9, =worker_done
    mov     w10, #1
    stlr    w10, [x9]
    dsb     ishst
    sev
    b       .Lsecondary_wait

reserve_first:
    mov     x0, #K18_NET_CLIENT_IPV4
    ldr     x1, =local4
    mov     x2, #443
    ldr     x3, =remote4
    mov     x4, #50123
    mov     x5, #0
    mov     x6, #0x77
    b       k18_net_client_reserve

wait_worker_lease:
    ldr     x9, =worker_lease_held
1:  ldar    w10, [x9]
    cbnz    w10, 2f
    wfe
    b       1b
2:  ret
wait_worker_done:
    ldr     x9, =worker_done
1:  ldar    w10, [x9]
    cbnz    w10, 2f
    wfe
    b       1b
2:  str     wzr, [x9]
    ret

// x0=bytes,x1=length; fail if any byte survived the context wipe.
assert_zero:
    cbz     x1, 2f
1:  ldrb    w9, [x0], #1
    cbnz    w9, 3f
    subs    x1, x1, #1
    b.ne    1b
2:  ret
3:  cmp     x26, #1
    b.eq    fail_reap_service_wipe
    cmp     x26, #2
    b.eq    fail_reap_https_head
    cmp     x26, #3
    b.eq    fail_reap_https_tick_gap
    cmp     x26, #4
    b.eq    fail_reap_https_site_tail
    cmp     x26, #5
    b.eq    fail_reap_https_body
    cmp     x26, #6
    b.eq    fail_reap_ipv6_wipe
    b       fail_reap_not_wiped

semihost_write0:
    mov     x1, x0
    mov     x0, #4
    hlt     #0xf000
    ret

.macro FAIL text
    ldr     x0, =\text
    bl      semihost_write0
    mov     x0, #0x18
    mov     x1, #1
    hlt     #0xf000
.endm

fail_init:              FAIL msg_fail_init
fail_reserve:           FAIL msg_fail_reserve
fail_cpu_on:            FAIL msg_fail_cpu_on
fail_worker_acquire:    FAIL msg_fail_worker_acquire
fail_worker_argument:   FAIL msg_fail_worker_argument
fail_worker_state:      FAIL msg_fail_worker_state
fail_worker_stale:      FAIL msg_fail_worker_stale
fail_worker_busy:       FAIL msg_fail_worker_busy
fail_worker_row_status: FAIL msg_fail_worker_row_status
fail_worker_row_free:   FAIL msg_fail_worker_row_free
fail_worker_row_allocating: FAIL msg_fail_worker_row_allocating
fail_worker_row_draining: FAIL msg_fail_worker_row_draining
fail_worker_row_reaping: FAIL msg_fail_worker_row_reaping
fail_worker_row_generation: FAIL msg_fail_worker_row_generation
fail_worker_release:   FAIL msg_fail_worker_release
fail_drain:              FAIL msg_fail_drain
fail_drain_gate:         FAIL msg_fail_drain_gate
fail_held_count:         FAIL msg_fail_held_count
fail_pinned_mutation:    FAIL msg_fail_pinned_mutation
fail_release_count:      FAIL msg_fail_release_count
fail_double_release:     FAIL msg_fail_double_release
fail_reap:               FAIL msg_fail_reap
fail_reap_actual_busy:   FAIL msg_fail_reap_busy
fail_reap_actual_state:  FAIL msg_fail_reap_state
fail_reap_actual_stale:  FAIL msg_fail_reap_stale
fail_reap_status:       FAIL msg_fail_reap_status
fail_reap_leases:       FAIL msg_fail_reap_leases
fail_reap_tcp:          FAIL msg_fail_reap_tcp
fail_reap_enabled:      FAIL msg_fail_reap_enabled
fail_reap_enabled_clear: FAIL msg_fail_reap_enabled_clear
fail_reap_held:          FAIL msg_fail_reap_held
fail_reap_timewait:      FAIL msg_fail_reap_timewait
fail_reap_pending:       FAIL msg_fail_reap_pending
fail_reap_terminal:      FAIL msg_fail_reap_terminal
fail_https_config:       FAIL msg_fail_https_config
fail_ipv6_control:       FAIL msg_fail_ipv6_control
fail_reap_not_free:      FAIL msg_fail_reap_not_free
fail_reap_not_wiped:     FAIL msg_fail_reap_not_wiped
fail_reap_service_wipe:  FAIL msg_fail_reap_service_wipe
fail_reap_https_head:    FAIL msg_fail_reap_https_head
fail_reap_https_tick_gap: FAIL msg_fail_reap_https_tick_gap
fail_reap_https_site_tail: FAIL msg_fail_reap_https_site_tail
fail_reap_https_body:    FAIL msg_fail_reap_https_body
fail_reap_ipv6_wipe:     FAIL msg_fail_reap_ipv6_wipe
fail_third_reserve:      FAIL msg_fail_third_reserve
fail_third_slot:         FAIL msg_fail_third_slot
fail_generation_reuse:   FAIL msg_fail_generation_reuse
fail_second_reserve:     FAIL msg_fail_second_reserve
fail_second_slot:        FAIL msg_fail_second_slot
fail_second_drain:       FAIL msg_fail_second_drain
fail_second_pin:         FAIL msg_fail_second_pin
fail_second_count:      FAIL msg_fail_second_count
fail_main_row_status:   FAIL msg_fail_main_row_status
fail_lease_saturation:  FAIL msg_fail_lease_saturation
fail_legacy_https_state: FAIL msg_fail_legacy_https_state

.section .rodata
msg_fail_init: .asciz "NET_CLIENT_LEASE_FAIL_INIT\n"
msg_fail_reserve: .asciz "NET_CLIENT_LEASE_FAIL_RESERVE\n"
msg_fail_cpu_on: .asciz "NET_CLIENT_LEASE_FAIL_CPU_ON\n"
msg_fail_worker_acquire: .asciz "NET_CLIENT_LEASE_FAIL_WORKER_ACQUIRE\n"
msg_fail_worker_argument: .asciz "NET_CLIENT_LEASE_FAIL_WORKER_ARGUMENT\n"
msg_fail_worker_state: .asciz "NET_CLIENT_LEASE_FAIL_WORKER_STATE\n"
msg_fail_worker_stale: .asciz "NET_CLIENT_LEASE_FAIL_WORKER_STALE\n"
msg_fail_worker_busy: .asciz "NET_CLIENT_LEASE_FAIL_WORKER_BUSY\n"
msg_fail_worker_row_status: .asciz "NET_CLIENT_LEASE_FAIL_WORKER_ROW_STATUS\n"
msg_fail_worker_row_free: .asciz "NET_CLIENT_LEASE_FAIL_WORKER_ROW_FREE\n"
msg_fail_worker_row_allocating: .asciz "NET_CLIENT_LEASE_FAIL_WORKER_ROW_ALLOCATING\n"
msg_fail_worker_row_draining: .asciz "NET_CLIENT_LEASE_FAIL_WORKER_ROW_DRAINING\n"
msg_fail_worker_row_reaping: .asciz "NET_CLIENT_LEASE_FAIL_WORKER_ROW_REAPING\n"
msg_fail_worker_row_generation: .asciz "NET_CLIENT_LEASE_FAIL_WORKER_ROW_GENERATION\n"
msg_fail_worker_release: .asciz "NET_CLIENT_LEASE_FAIL_WORKER_RELEASE\n"
msg_fail_drain: .asciz "NET_CLIENT_LEASE_FAIL_DRAIN\n"
msg_fail_drain_gate: .asciz "NET_CLIENT_LEASE_FAIL_DRAIN_GATE\n"
msg_fail_held_count: .asciz "NET_CLIENT_LEASE_FAIL_HELD_COUNT\n"
msg_fail_pinned_mutation: .asciz "NET_CLIENT_LEASE_FAIL_PINNED_MUTATION\n"
msg_fail_release_count: .asciz "NET_CLIENT_LEASE_FAIL_RELEASE_COUNT\n"
msg_fail_double_release: .asciz "NET_CLIENT_LEASE_FAIL_DOUBLE_RELEASE\n"
msg_fail_reap: .asciz "NET_CLIENT_LEASE_FAIL_REAP\n"
msg_fail_reap_busy: .asciz "NET_CLIENT_LEASE_FAIL_REAP_ACTUAL_BUSY\n"
msg_fail_reap_state: .asciz "NET_CLIENT_LEASE_FAIL_REAP_ACTUAL_STATE\n"
msg_fail_reap_stale: .asciz "NET_CLIENT_LEASE_FAIL_REAP_ACTUAL_STALE\n"
msg_fail_reap_status: .asciz "NET_CLIENT_LEASE_FAIL_REAP_STATUS\n"
msg_fail_reap_leases: .asciz "NET_CLIENT_LEASE_FAIL_REAP_LEASES\n"
msg_fail_reap_tcp: .asciz "NET_CLIENT_LEASE_FAIL_REAP_TCP\n"
msg_fail_reap_enabled: .asciz "NET_CLIENT_LEASE_FAIL_REAP_ENABLED\n"
msg_fail_reap_enabled_clear: .asciz "NET_CLIENT_LEASE_FAIL_REAP_ENABLED_CLEAR\n"
msg_fail_reap_held: .asciz "NET_CLIENT_LEASE_FAIL_REAP_HELD\n"
msg_fail_reap_timewait: .asciz "NET_CLIENT_LEASE_FAIL_REAP_TIMEWAIT\n"
msg_fail_reap_pending: .asciz "NET_CLIENT_LEASE_FAIL_REAP_PENDING\n"
msg_fail_reap_terminal: .asciz "NET_CLIENT_LEASE_FAIL_REAP_TERMINAL\n"
msg_fail_https_config: .asciz "NET_CLIENT_LEASE_FAIL_HTTPS_CONFIG\n"
msg_fail_ipv6_control: .asciz "NET_CLIENT_LEASE_FAIL_IPV6_CONTROL\n"
msg_fail_reap_not_free: .asciz "NET_CLIENT_LEASE_FAIL_REAP_NOT_FREE\n"
msg_fail_reap_not_wiped: .asciz "NET_CLIENT_LEASE_FAIL_REAP_NOT_WIPED\n"
msg_fail_reap_service_wipe: .asciz "NET_CLIENT_LEASE_FAIL_REAP_SERVICE_WIPE\n"
msg_fail_reap_https_head: .asciz "NET_CLIENT_LEASE_FAIL_REAP_HTTPS_HEAD\n"
msg_fail_reap_https_tick_gap: .asciz "NET_CLIENT_LEASE_FAIL_REAP_HTTPS_TICK_GAP\n"
msg_fail_reap_https_site_tail: .asciz "NET_CLIENT_LEASE_FAIL_REAP_HTTPS_SITE_TAIL\n"
msg_fail_reap_https_body: .asciz "NET_CLIENT_LEASE_FAIL_REAP_HTTPS_BODY\n"
msg_fail_reap_ipv6_wipe: .asciz "NET_CLIENT_LEASE_FAIL_REAP_IPV6_WIPE\n"
msg_fail_third_reserve: .asciz "NET_CLIENT_LEASE_FAIL_THIRD_RESERVE\n"
msg_fail_third_slot: .asciz "NET_CLIENT_LEASE_FAIL_THIRD_SLOT\n"
msg_fail_generation_reuse: .asciz "NET_CLIENT_LEASE_FAIL_GENERATION_REUSE\n"
msg_fail_second_reserve: .asciz "NET_CLIENT_LEASE_FAIL_SECOND_RESERVE\n"
msg_fail_second_slot: .asciz "NET_CLIENT_LEASE_FAIL_SECOND_SLOT\n"
msg_fail_second_drain: .asciz "NET_CLIENT_LEASE_FAIL_SECOND_DRAIN\n"
msg_fail_second_pin: .asciz "NET_CLIENT_LEASE_FAIL_SECOND_PIN\n"
msg_fail_second_count: .asciz "NET_CLIENT_LEASE_FAIL_SECOND_COUNT\n"
msg_fail_main_row_status: .asciz "NET_CLIENT_LEASE_FAIL_MAIN_ROW_STATUS\n"
msg_fail_lease_saturation: .asciz "NET_CLIENT_LEASE_FAIL_SATURATION\n"
msg_fail_legacy_https_state: .asciz "NET_CLIENT_LEASE_FAIL_LEGACY_HTTPS_STATE\n"
pass_message: .asciz "NET_CLIENT_LEASE_MODEL_PASS\n"

.section .data
.balign 8
local4: .byte 192,0,2,7
remote4: .byte 198,51,100,9
remote4b: .byte 198,51,100,10
remote4c: .byte 198,51,100,11

.section .bss
.balign 64
.global k18_net_service_ipv6_state
k18_net_service_ipv6_state: .zero (K18_NET_CLIENT_IPV6_PRIVATE_BYTES + K18_IPV6_CONTROL_BYTES)
.balign K18_SMP_WORKER_SCHED_ALIGN
.global k18_smp_worker_sched_states
k18_smp_worker_sched_states: .zero (K18_SMP_WORKER_SCHED_COUNT*K18_SMP_WORKER_SCHED_BYTES)
.balign 8
.balign 16
.global k18_https_product_state
k18_https_product_state: .zero K18_NET_CLIENT_HTTPS_BYTES
client_generation: .xword 0
client_generation2: .xword 0
client_generation3: .xword 0
worker_command: .word 0
worker_lease_held: .word 0
allow_worker_mutation: .word 0
worker_done: .word 0
worker_result: .word 0
.balign 16
cpu0_stack: .space 16384
cpu0_stack_top:
cpu1_stack: .space 16384
cpu1_stack_top:
