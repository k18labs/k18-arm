// SPDX-License-Identifier: Apache-2.0
#include "net_client_abi.inc"
#include "net_ipv6_control_abi.inc"

.macro addr_offset dst, base, value
    ldr     x16, =\value
    add     \dst, \base, x16
.endm

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    ldr     x9, =stack_top
    mov     sp, x9
    ldr     x9, =stack
    ldr     x10, =0x8badf00ddeadbeef
    str     x10, [x9]

    // Dirty the manager-owned worker context so first acquire must wipe it.
    ldr     x9, =k18_net_client0_service_state
    ldr     x10, =0x4141414141414141
    mov     x11, #0
    mov     x12, #440
1:  str     x10, [x9, x11]
    add     x11, x11, #8
    subs    x12, x12, #1
    b.ne    1b
    ldr     x9, =k18_net_client0_https_state
    ldr     x10, =0x1122334455667788
    ldr     x11, =HTTPS_TICK_HZ_VALUE
    str     x10, [x9, x11]
    ldr     x10, =site_blob_sentinel
    ldr     x11, =HTTPS_SITE_DESC
    add     x11, x9, x11
    str     x10, [x11, #K18_HTTP_SITE_BASE]
    mov     x10, #0x1234
    str     x10, [x11, #K18_HTTP_SITE_LENGTH]
    ldr     x10, =0xa5a5a5a5a5a5a5a5
    addr_offset x11, x9, HTTPS_CONN
    str     x10, [x11]
    addr_offset x11, x9, HTTPS_STREAM
    str     x10, [x11]
    addr_offset x11, x9, HTTPS_REQUEST
    str     x10, [x11]

    bl      k18_net_client_table_init
    cbnz    x0, fail_table_init
    // Worker context lookup uses the fixed two-entry service-state stride.
    ldr     x9, =k18_net_client1_service_state
    ldr     x10, =k18_net_client0_service_state
    sub     x9, x9, x10
    ldr     x10, =K18_NET_CLIENT_SERVICE_BYTES
    cmp     x9, x10
    b.ne    fail_memory_slot0_pointer
    ldr     x9, =k18_net_client_table
    ldr     x10, [x9, #K18_NET_CLIENT_H_MAGIC]
    ldr     x11, =K18_NET_CLIENT_MAGIC
    cmp     x10, x11
    b.ne    fail_table_header
    ldr     w10, [x9, #K18_NET_CLIENT_H_COUNT]
    cmp     w10, #2
    b.ne    fail_table_header
#if K18_IPV6_SERVICE
    add     x10, x9, #K18_NET_CLIENT_ROWS
    ldr     x11, [x10, #K18_NET_CLIENT_R_IPV6_PRIVATE]
    ldr     x12, =k18_net_client0_ipv6_private
    cmp     x11, x12
    b.ne    fail_memory_slot0_pointer
    ldr     x11, [x10, #K18_NET_CLIENT_R_HTTPS_STATE]
    ldr     x12, =k18_net_client0_https_state
    cmp     x11, x12
    b.ne    fail_memory_slot0_pointer
    ldr     x12, =k18_https_product_state
    cmp     x11, x12
    b.eq    fail_memory_slot0_alias
    ldr     x12, =k18_net_service_ipv6_state
    cmp     x11, x12
    b.eq    fail_memory_slot0_alias
    ldr     x11, [x10, #K18_NET_CLIENT_R_IPV6_CONTROL]
    ldr     x12, =k18_net_service_ipv6_state
    add     x12, x12, #K18_NET_CLIENT_IPV6_PRIVATE_BYTES
    cmp     x11, x12
    b.ne    fail_memory_control_pointer
    // Row allocation must scrub its private area without overwriting CPU0's
    // DAD/ND scratch and device-owned IPv6 transmit bookkeeping.
    ldr     x11, =0x6a6a6a6a6a6a6a6a
    ldr     x13, =k18_net_service_ipv6_state
    str     x11, [x13]
    str     x11, [x13, #K18_NET_CLIENT_IPV6_PRIVATE_BYTES-8]
    str     x11, [x12]
#endif

    // A held metadata lock reaches the fixed retry bound and fails closed.
    mov     w10, #1
    str     w10, [x9, #K18_NET_CLIENT_H_LOCK]
    mov     x0, #K18_NET_CLIENT_IPV4
    ldr     x1, =local4
    mov     x2, #443
    ldr     x3, =remote4
    mov     x4, #50123
    mov     x5, #0
    mov     x6, #0x77
    bl      k18_net_client_acquire
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.ne    fail_lock_bound
    ldr     x9, =k18_net_client_table
    str     wzr, [x9, #K18_NET_CLIENT_H_LOCK]
    add     x10, x9, #K18_NET_CLIENT_ROWS
    ldr     w11, [x10, #K18_NET_CLIENT_R_STATUS]
    cbnz    w11, fail_lock_bound

    // IPv4 tuple reserves slot zero with the stable queue generation 0x77.
    mov     x0, #K18_NET_CLIENT_IPV4
    ldr     x1, =local4
    mov     x2, #443
    ldr     x3, =remote4
    mov     x4, #50123
    mov     x5, #0
    mov     x6, #0x77
    bl      k18_net_client_acquire
    cbnz    x0, fail_acquire4
    cbnz    x1, fail_acquire4
#if K18_IPV6_SERVICE
    ldr     x9, =k18_net_service_ipv6_state
    ldr     x10, =0x6a6a6a6a6a6a6a6a
    ldr     x11, [x9]
    cmp     x11, x10
    b.ne    fail_memory_scratch_first
    ldr     x11, [x9, #K18_NET_CLIENT_IPV6_PRIVATE_BYTES-8]
    cmp     x11, x10
    b.ne    fail_memory_scratch_last
    ldr     x9, =k18_net_client0_ipv6_private
    ldr     x10, [x9]
    cbnz    x10, fail_memory_private_scrub
#endif
    cmp     x2, #1
    b.ne    fail_generation
    cbnz    x3, fail_worker
    cmp     x4, #0x77
    b.ne    fail_queue_generation
    mov     x19, x2
    mov     x20, x4

    // Lookup is read-only, returns the current tuple owner, and detects a
    // generation captured before this tuple slot was reused.
    mov     x0, #K18_NET_CLIENT_IPV4
    ldr     x1, =local4
    mov     x2, #443
    ldr     x3, =remote4
    mov     x4, #50123
    mov     x5, x19
    bl      k18_net_client_lookup
    cbnz    x0, fail_lookup_hit
    cbnz    x1, fail_lookup_hit
    cmp     x2, x19
    b.ne    fail_lookup_hit
    cbnz    x3, fail_lookup_hit
    cmp     x4, x20
    b.ne    fail_lookup_hit
    mov     x0, #K18_NET_CLIENT_IPV4
    ldr     x1, =local4
    mov     x2, #443
    ldr     x3, =remote4
    mov     x4, #50123
    add     x5, x19, #1
    bl      k18_net_client_lookup
    cmp     x0, #K18_NET_CLIENT_STALE
    b.ne    fail_lookup_stale
    mov     x0, #K18_NET_CLIENT_IPV4
    ldr     x1, =local4
    mov     x2, #443
    ldr     x3, =remote4
    mov     x4, #50126
    mov     x5, xzr
    bl      k18_net_client_lookup
    cmp     x0, #K18_NET_CLIENT_NOT_FOUND
    b.ne    fail_lookup_miss
    ldr     x9, =k18_net_client_table
    add     x9, x9, #K18_NET_CLIENT_ROWS + K18_NET_CLIENT_ROW_BYTES
    ldr     w10, [x9, #K18_NET_CLIENT_R_STATUS]
    cbnz    w10, fail_lookup_miss

    // Repeating the tuple with another requested owner cannot move it.
    mov     x0, #K18_NET_CLIENT_IPV4
    ldr     x1, =local4
    mov     x2, #443
    ldr     x3, =remote4
    mov     x4, #50123
    mov     x5, #1
    mov     x6, #0x99
    bl      k18_net_client_acquire
    cbnz    x0, fail_duplicate
    cbnz    x1, fail_duplicate
    cmp     x2, x19
    b.ne    fail_duplicate
    cbnz    x3, fail_duplicate_worker
    cmp     x4, x20
    b.ne    fail_duplicate_queue

    // Slot zero owns an independent, fully wiped worker context.
    ldr     x9, =k18_net_client0_service_state
    ldr     x10, [x9, #K18_NET_WORKER_ST_CONN]
    cbnz    x10, fail_service_wipe
    ldr     x9, =k18_net_client0_https_state
    addr_offset x10, x9, HTTPS_CONN
    ldr     x11, [x10]
    cbnz    x11, fail_https_wipe
    addr_offset x10, x9, HTTPS_STREAM
    ldr     x11, [x10]
    cbnz    x11, fail_https_wipe
    addr_offset x10, x9, HTTPS_REQUEST
    ldr     x11, [x10]
    cbnz    x11, fail_https_wipe
    addr_offset x10, x9, HTTPS_TICK_HZ_VALUE
    ldr     x11, [x10]
    ldr     x12, =0x1122334455667788
    cmp     x11, x12
    b.ne    fail_config

    // A separate IPv6 tuple gets slot one, a distinct worker-local context,
    // the same shared RA/ND control state, and copied immutable site config.
    mov     x0, #K18_NET_CLIENT_IPV6
    ldr     x1, =local6
    mov     x2, #443
    ldr     x3, =remote6
    mov     x4, #50124
    mov     x5, #1
    mov     x6, #0x77
    bl      k18_net_client_acquire
    cbnz    x0, fail_acquire6
    cmp     x1, #1
    b.ne    fail_slot1
    cmp     x2, #2
    b.ne    fail_generation
    cmp     x3, #1
    b.ne    fail_worker
    cmp     x4, #0x77
    b.ne    fail_queue_generation
    mov     x21, x2

    mov     x0, #0
    mov     x1, x19
    bl      k18_net_client_context
    cbnz    x0, fail_context
    mov     x22, x1
    mov     x23, x2
    mov     x24, x3
    mov     x25, x4
    cmp     x5, #0
    b.ne    fail_worker
    cmp     x6, #0x77
    b.ne    fail_queue_generation
    mov     x0, #1
    mov     x1, x21
    bl      k18_net_client_context
    cbnz    x0, fail_context
    mov     x26, x1
    mov     x27, x2
    cmp     x1, x22
    b.eq    fail_context_alias
    cmp     x2, x23
    b.eq    fail_context_alias
    cmp     x3, x24
    b.eq    fail_context_alias
    cmp     x4, x25
    b.ne    fail_shared_control
    cmp     x5, #1
    b.ne    fail_worker
    cmp     x6, #0x77
    b.ne    fail_queue_generation

    // Slot one owns a separate worker context and inherits only immutable
    // HTTPS tick/site configuration.
    ldr     x9, =k18_net_client0_service_state
    ldr     x10, =k18_net_client1_service_state
    cmp     x9, x10
    b.eq    fail_context_alias
    ldr     x11, [x10, #K18_NET_WORKER_ST_CONN]
    cbnz    x11, fail_service_wipe
    ldr     x9, =k18_net_client0_https_state
    ldr     x10, =k18_net_client1_https_state
    ldr     x11, =HTTPS_SITE_DESC
    add     x12, x9, x11
    add     x13, x10, x11
    ldr     x12, [x12, #K18_HTTP_SITE_BASE]
    ldr     x13, [x13, #K18_HTTP_SITE_BASE]
    cmp     x12, x13
    b.ne    fail_config
    ldr     x11, =HTTPS_TICK_HZ_VALUE
    ldr     x12, [x9, x11]
    ldr     x13, [x10, x11]
    cmp     x12, x13
    b.ne    fail_config
    addr_offset x11, x10, HTTPS_CONN
    ldr     x12, [x11]
    cbnz    x12, fail_https_wipe
    addr_offset x11, x10, HTTPS_STREAM
    ldr     x12, [x11]
    cbnz    x12, fail_https_wipe
    // Mutating slot one's state leaves slot zero's state untouched.
    ldr     x10, =0x0ddc0ffeebadf00d
    str     x10, [x26, #K18_NET_WORKER_ST_CONN]
    addr_offset x11, x27, HTTPS_CONN
    str     x10, [x11]
    ldr     x10, [x22, #K18_NET_WORKER_ST_CONN]
    cbnz    x10, fail_context_alias
    addr_offset x11, x23, HTTPS_CONN
    ldr     x10, [x11]
    cbnz    x10, fail_context_alias

    // The tuple generation and stable worker queue generation are validated
    // independently on every completion.
    mov     x0, #0
    mov     x1, x19
    mov     x2, x20
    bl      k18_net_client_completion_valid
    cbnz    x0, fail_completion
    mov     x0, #0
    add     x1, x19, #1
    mov     x2, x20
    bl      k18_net_client_completion_valid
    cmp     x0, #K18_NET_CLIENT_STALE
    b.ne    fail_generation
    mov     x0, #0
    mov     x1, x19
    add     x2, x20, #1
    bl      k18_net_client_completion_valid
    cmp     x0, #K18_NET_CLIENT_STALE
    b.ne    fail_queue_generation

    // A different port is a distinct tuple, never an alias for the IPv4 row.
    mov     x0, #K18_NET_CLIENT_IPV4
    ldr     x1, =local4
    mov     x2, #443
    ldr     x3, =remote4
    mov     x4, #50125
    mov     x5, #0
    mov     x6, #0x77
    bl      k18_net_client_acquire
    cmp     x0, #K18_NET_CLIENT_CAPACITY
    b.ne    fail_tuple_mismatch

    // Draining rejects new ownership. A live TCP state prevents reap even
    // when callers claim external quiescence through legacy arguments.
    ldr     x9, =k18_net_client0_service_state
    mov     w10, #K18_TCP_CONN_ESTABLISHED
    str     w10, [x9, #(K18_NET_WORKER_ST_CONN + K18_TCP_CONN_ST_MODE)]
    mov     x0, #0
    mov     x1, x19
    bl      k18_net_client_mark_draining
    cbnz    x0, fail_drain
    mov     x0, #K18_NET_CLIENT_IPV4
    ldr     x1, =local4
    mov     x2, #443
    ldr     x3, =remote4
    mov     x4, #50123
    mov     x5, x19
    bl      k18_net_client_lookup
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.ne    fail_lookup_draining
    mov     x0, #K18_NET_CLIENT_IPV4
    ldr     x1, =local4
    mov     x2, #443
    ldr     x3, =remote4
    mov     x4, #50123
    mov     x5, #0
    mov     x6, #0x77
    bl      k18_net_client_acquire
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.ne    fail_drain
    mov     x0, #0
    mov     x1, x19
    mov     x2, #0
    mov     x3, #1
    bl      k18_net_client_reap
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.ne    fail_drain_gate
    mov     x0, #0
    mov     x1, x19
    mov     x2, #1
    mov     x3, #0
    bl      k18_net_client_reap
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.ne    fail_drain_gate

    // Seed mutable state and prove even x2=x3=1 cannot wipe or recycle a
    // context while the dispatcher has no verifiable quiescence API.
    ldr     x9, =k18_net_client0_service_state
    ldr     x10, =0xfeedfacecafebeef
    str     x10, [x9, #K18_NET_WORKER_ST_CONN]
    ldr     x9, =k18_net_client0_https_state
    mov     x10, #0x5a
    mov     x11, #0
    mov     x12, #15000
3:  str     x10, [x9, x11]
    add     x11, x11, #8
    subs    x12, x12, #1
    b.ne    3b
    // Restore preserved immutable fields after the deliberate dirty fill.
    ldr     x9, =k18_net_client0_https_state
    ldr     x10, =0x1122334455667788
    ldr     x11, =HTTPS_TICK_HZ_VALUE
    str     x10, [x9, x11]
    ldr     x10, =site_blob_sentinel
    ldr     x11, =HTTPS_SITE_DESC
    add     x11, x9, x11
    str     x10, [x11, #K18_HTTP_SITE_BASE]
    mov     x0, #0
    mov     x1, x19
    mov     x2, #1
    mov     x3, #1
    bl      k18_net_client_reap
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.ne    fail_reap
    mov     x0, #0
    add     x1, x19, #1
    mov     x2, #1
    mov     x3, #1
    bl      k18_net_client_reap
    cmp     x0, #K18_NET_CLIENT_STALE
    b.ne    fail_stale_reap
    ldr     x9, =k18_net_client_table
    add     x10, x9, #K18_NET_CLIENT_ROWS
    ldr     w11, [x10, #K18_NET_CLIENT_R_STATUS]
    cmp     w11, #K18_NET_CLIENT_DRAINING
    b.ne    fail_drain_gate
    ldr     x11, [x10, #K18_NET_CLIENT_R_GENERATION]
    cmp     x11, x19
    b.ne    fail_generation
    ldr     x9, =k18_net_client0_service_state
    ldr     x10, [x9, #K18_NET_WORKER_ST_CONN]
    ldr     x11, =0xfeedfacecafebeef
    cmp     x10, x11
    b.ne    fail_service_wipe
    ldr     x9, =k18_net_client0_https_state
    addr_offset x10, x9, HTTPS_CONN
    ldr     x11, [x10]
    mov     x12, #0x5a
    cmp     x11, x12
    b.ne    fail_https_preserve0_conn
    addr_offset x10, x9, HTTPS_STREAM
    ldr     x11, [x10]
    cmp     x11, x12
    b.ne    fail_https_preserve0_stream
    mov     x0, #0
    mov     x1, x19
    bl      k18_net_client_context
    cmp     x0, #K18_NET_CLIENT_STALE
    b.ne    fail_stale_context
    mov     x0, #0
    mov     x1, x19
    mov     x2, x20
    bl      k18_net_client_completion_valid
    cmp     x0, #K18_NET_CLIENT_STALE
    b.ne    fail_stale_completion

    mov     w10, #K18_TCP_CONN_ESTABLISHED
    str     w10, [x26, #(K18_NET_WORKER_ST_CONN + K18_TCP_CONN_ST_MODE)]
    mov     x0, #1
    mov     x1, x21
    bl      k18_net_client_mark_draining
    cbnz    x0, fail_drain
    mov     x0, #1
    mov     x1, x21
    mov     x2, #1
    mov     x3, #1
    bl      k18_net_client_reap
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.ne    fail_reap
    ldr     x10, [x26, #K18_NET_WORKER_ST_CONN]
    ldr     x11, =0x0ddc0ffeebadf00d
    cmp     x10, x11
    b.ne    fail_service_wipe
    addr_offset x11, x27, HTTPS_CONN
    ldr     x10, [x11]
    ldr     x12, =0x0ddc0ffeebadf00d
    cmp     x10, x12
    b.ne    fail_https_preserve1_conn
    ldr     x9, =k18_net_client_table
    add     x10, x9, #K18_NET_CLIENT_ROWS + K18_NET_CLIENT_ROW_BYTES
    ldr     w11, [x10, #K18_NET_CLIENT_R_STATUS]
    cmp     w11, #K18_NET_CLIENT_DRAINING
    b.ne    fail_drain_gate
    ldr     x11, [x10, #K18_NET_CLIENT_R_GENERATION]
    cmp     x11, x21
    b.ne    fail_generation

    // Neither live draining tuple can be reacquired while TCP is not CLOSED.
    mov     x0, #K18_NET_CLIENT_IPV4
    ldr     x1, =local4
    mov     x2, #443
    ldr     x3, =remote4
    mov     x4, #50123
    mov     x5, #1
    mov     x6, #0x77
    bl      k18_net_client_acquire
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.ne    fail_reuse

    // Mismatched caller pointers and invalid inputs fail closed without
    // publishing a row; both occupied draining rows keep capacity bounded.
    mov     x0, #5
    ldr     x1, =local4
    mov     x2, #443
    ldr     x3, =remote4
    mov     x4, #50123
    mov     x5, #0
    mov     x6, #0x77
    bl      k18_net_client_acquire
    cmp     x0, #K18_NET_CLIENT_ARGUMENT
    b.ne    fail_invalid
    mov     x0, #K18_NET_CLIENT_IPV4
    ldr     x1, =k18_net_client_table
    mov     x2, #443
    ldr     x3, =remote4
    mov     x4, #50123
    mov     x5, #0
    mov     x6, #0x77
    bl      k18_net_client_acquire
    cmp     x0, #K18_NET_CLIENT_ARGUMENT
    b.ne    fail_alias
    mov     x0, #K18_NET_CLIENT_IPV4
    ldr     x1, =local4
    mov     x2, #443
    ldr     x3, =remote4
    mov     x4, #50123
    mov     x5, #2
    mov     x6, #0x77
    bl      k18_net_client_acquire
    cmp     x0, #K18_NET_CLIENT_ARGUMENT
    b.ne    fail_invalid
    ldr     x9, =k18_net_client_table
    ldr     x10, [x9, #K18_NET_CLIENT_H_GENERATION]
    cmp     x10, x21
    b.ne    fail_generation
    mov     x0, #K18_NET_CLIENT_IPV6
    ldr     x1, =local6
    mov     x2, #444
    ldr     x3, =remote6
    mov     x4, #50125
    mov     x5, #0
    mov     x6, #0x77
    bl      k18_net_client_acquire
    cmp     x0, #K18_NET_CLIENT_CAPACITY
    b.ne    fail_full_table

    // Slot-one HTTPS follows the separate row-zero HTTPS allocation; its
    // TCP context remains on the worker's fixed service-state stride.
    ldr     x9, =k18_net_client1_https_state
    ldr     x10, =k18_net_client1_service_state
    sub     x11, x9, x10
    ldr     x12, =(K18_NET_CLIENT_SERVICE_BYTES + K18_NET_CLIENT_HTTPS_BYTES)
    cmp     x11, x12
    b.ne    fail_memory
    ldr     x9, =k18_net_client1_ipv6_private
    ldr     x10, =k18_net_client1_https_state
    sub     x11, x9, x10
    ldr     x12, =K18_NET_CLIENT_HTTPS_BYTES
    cmp     x11, x12
    b.ne    fail_memory
    ldr     x9, =stack
    ldr     x10, =0x8badf00ddeadbeef
    ldr     x11, [x9]
    cmp     x10, x11
    b.ne    fail_stack
    ldr     x9, =K18_NET_CLIENT_ADDED_BSS_BYTES
    ldr     x10, =490496
    cmp     x9, x10
    b.ne    fail_memory_total

    ldr     x0, =pass_message
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_success
    hlt     #0xf000
    wfe
    b       .-4

.macro FAIL label, text
\label:
    ldr     x0, =\text
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_failure
    hlt     #0xf000
    wfe
    b       .-4
.endm

FAIL fail_table_init, msg_table_init
FAIL fail_table_header, msg_table_header
FAIL fail_lock_bound, msg_lock_bound
FAIL fail_acquire4, msg_acquire4
FAIL fail_acquire6, msg_acquire6
FAIL fail_duplicate, msg_duplicate
FAIL fail_duplicate_worker, msg_duplicate_worker
FAIL fail_duplicate_queue, msg_duplicate_queue
FAIL fail_generation, msg_generation
FAIL fail_worker, msg_worker
FAIL fail_queue_generation, msg_queue_generation
FAIL fail_slot1, msg_slot1
FAIL fail_service_wipe, msg_service_wipe
FAIL fail_https_wipe, msg_https_wipe
FAIL fail_https_preserve0_conn, msg_https_preserve0_conn
FAIL fail_https_preserve0_stream, msg_https_preserve0_stream
FAIL fail_https_preserve1_conn, msg_https_preserve1_conn
FAIL fail_config, msg_config
FAIL fail_context, msg_context
FAIL fail_context_alias, msg_context_alias
FAIL fail_shared_control, msg_shared_control
FAIL fail_completion, msg_completion
FAIL fail_tuple_mismatch, msg_tuple_mismatch
FAIL fail_drain, msg_drain
FAIL fail_drain_gate, msg_drain_gate
FAIL fail_reap, msg_reap
FAIL fail_stale_reap, msg_stale_reap
FAIL fail_stale_context, msg_stale_context
FAIL fail_stale_completion, msg_stale_completion
FAIL fail_reuse, msg_reuse
FAIL fail_invalid, msg_invalid
FAIL fail_alias, msg_alias
FAIL fail_full_table, msg_full_table
FAIL fail_memory, msg_memory
FAIL fail_memory_slot0_pointer, msg_memory_slot0_pointer
FAIL fail_memory_slot0_alias, msg_memory_slot0_alias
FAIL fail_memory_control_pointer, msg_memory_control_pointer
FAIL fail_memory_scratch_first, msg_memory_scratch_first
FAIL fail_memory_scratch_last, msg_memory_scratch_last
FAIL fail_memory_total, msg_memory_total
FAIL fail_memory_private_scrub, msg_memory_private_scrub
FAIL fail_stack, msg_stack
FAIL fail_lookup_hit, msg_lookup_hit
FAIL fail_lookup_miss, msg_lookup_miss
FAIL fail_lookup_stale, msg_lookup_stale
FAIL fail_lookup_draining, msg_lookup_draining

semihost_write0:
    mov     x1, x0
    mov     x0, #4
    hlt     #0xf000
    ret

.section .rodata
pass_message: .asciz "NET_CLIENT_MODEL_PASS\n"
msg_table_init: .asciz "NET_CLIENT_FAIL_TABLE_INIT\n"
msg_table_header: .asciz "NET_CLIENT_FAIL_TABLE_HEADER\n"
msg_lock_bound: .asciz "NET_CLIENT_FAIL_LOCK_BOUND\n"
msg_acquire4: .asciz "NET_CLIENT_FAIL_ACQUIRE4\n"
msg_acquire6: .asciz "NET_CLIENT_FAIL_ACQUIRE6\n"
msg_duplicate: .asciz "NET_CLIENT_FAIL_DUPLICATE\n"
msg_duplicate_worker: .asciz "NET_CLIENT_FAIL_DUPLICATE_WORKER\n"
msg_duplicate_queue: .asciz "NET_CLIENT_FAIL_DUPLICATE_QUEUE\n"
msg_generation: .asciz "NET_CLIENT_FAIL_GENERATION\n"
msg_worker: .asciz "NET_CLIENT_FAIL_WORKER\n"
msg_queue_generation: .asciz "NET_CLIENT_FAIL_QUEUE_GENERATION\n"
msg_slot1: .asciz "NET_CLIENT_FAIL_SLOT1\n"
msg_service_wipe: .asciz "NET_CLIENT_FAIL_SERVICE_WIPE\n"
msg_https_wipe: .asciz "NET_CLIENT_FAIL_HTTPS_WIPE\n"
msg_https_preserve0_conn: .asciz "NET_CLIENT_FAIL_HTTPS_PRESERVE0_CONN\n"
msg_https_preserve0_stream: .asciz "NET_CLIENT_FAIL_HTTPS_PRESERVE0_STREAM\n"
msg_https_preserve1_conn: .asciz "NET_CLIENT_FAIL_HTTPS_PRESERVE1_CONN\n"
msg_config: .asciz "NET_CLIENT_FAIL_CONFIG\n"
msg_context: .asciz "NET_CLIENT_FAIL_CONTEXT\n"
msg_context_alias: .asciz "NET_CLIENT_FAIL_CONTEXT_ALIAS\n"
msg_shared_control: .asciz "NET_CLIENT_FAIL_SHARED_CONTROL\n"
msg_completion: .asciz "NET_CLIENT_FAIL_COMPLETION\n"
msg_tuple_mismatch: .asciz "NET_CLIENT_FAIL_TUPLE_MISMATCH\n"
msg_drain: .asciz "NET_CLIENT_FAIL_DRAIN\n"
msg_drain_gate: .asciz "NET_CLIENT_FAIL_DRAIN_GATE\n"
msg_reap: .asciz "NET_CLIENT_FAIL_REAP\n"
msg_stale_reap: .asciz "NET_CLIENT_FAIL_STALE_REAP\n"
msg_stale_context: .asciz "NET_CLIENT_FAIL_STALE_CONTEXT\n"
msg_stale_completion: .asciz "NET_CLIENT_FAIL_STALE_COMPLETION\n"
msg_reuse: .asciz "NET_CLIENT_FAIL_REUSE\n"
msg_invalid: .asciz "NET_CLIENT_FAIL_INVALID\n"
msg_alias: .asciz "NET_CLIENT_FAIL_ALIAS\n"
msg_full_table: .asciz "NET_CLIENT_FAIL_FULL_TABLE\n"
msg_memory: .asciz "NET_CLIENT_FAIL_MEMORY\n"
msg_memory_slot0_pointer: .asciz "NET_CLIENT_FAIL_MEMORY_SLOT0_POINTER\n"
msg_memory_slot0_alias: .asciz "NET_CLIENT_FAIL_MEMORY_SLOT0_ALIAS\n"
msg_memory_control_pointer: .asciz "NET_CLIENT_FAIL_MEMORY_CONTROL_POINTER\n"
msg_memory_scratch_first: .asciz "NET_CLIENT_FAIL_MEMORY_SCRATCH_FIRST\n"
msg_memory_scratch_last: .asciz "NET_CLIENT_FAIL_MEMORY_SCRATCH_LAST\n"
msg_memory_total: .asciz "NET_CLIENT_FAIL_MEMORY_TOTAL\n"
msg_memory_private_scrub: .asciz "NET_CLIENT_FAIL_MEMORY_PRIVATE_SCRUB\n"
msg_stack: .asciz "NET_CLIENT_FAIL_STACK\n"
msg_lookup_hit: .asciz "NET_CLIENT_FAIL_LOOKUP_HIT\n"
msg_lookup_miss: .asciz "NET_CLIENT_FAIL_LOOKUP_MISS\n"
msg_lookup_stale: .asciz "NET_CLIENT_FAIL_LOOKUP_STALE\n"
msg_lookup_draining: .asciz "NET_CLIENT_FAIL_LOOKUP_DRAINING\n"

.section .data
.balign 8
local4: .byte 192,0,2,7
remote4: .byte 198,51,100,9
local6: .byte 0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,7
remote6: .byte 0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,9
site_blob_sentinel: .xword 0x4b31385349544531
exit_success: .xword 0x20026,0
exit_failure: .xword 0x20026,1
.balign 16

.section .bss
.balign 64
.global k18_net_service_state
k18_net_service_state: .zero K18_NET_SERVICE_STATE_BYTES
.balign 64
.global k18_https_product_state
k18_https_product_state: .zero K18_HTTPS_STATE_BYTES
.balign 16
.global k18_net_service_ipv6_state
k18_net_service_ipv6_state: .zero (K18_NET_CLIENT_IPV6_PRIVATE_BYTES + K18_IPV6_CONTROL_BYTES)
.balign 16
stack: .space 16384
stack_top:
