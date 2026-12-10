// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
// Production, single-connection HTTPS static-site service.
#include "net_https_app_abi.inc"
#include "identity.inc"
#include "site.inc"
#if defined(K18_SMP_PRODUCT_CANDIDATE) || defined(K18_SMP_PRODUCT_ROUTE_CANDIDATE)
#include "net_smp_product_abi.inc"
#endif
#ifdef K18_SMP_PRODUCT_ROUTE_CANDIDATE
#include "net_smp_route_abi.inc"
#endif

.macro load_const reg, value
    movz    \reg, #((\value) & 0xffff)
    movk    \reg, #(((\value) >> 16) & 0xffff), lsl #16
.endm
.macro state_ld reg, base, offset
    load_const x16, \offset
    ldr     \reg, [\base, x16]
.endm
.macro state_st reg, base, offset
    load_const x16, \offset
    str     \reg, [\base, x16]
.endm

.section .text.net_https_app,"ax"
.balign 4
.global k18_https_after_dhcp
.type k18_https_after_dhcp,%function
k18_https_after_dhcp:
    adrp    x9, k18_https_product_state
    add     x9, x9, :lo12:k18_https_product_state
    adrp    x10, k18_net_service_state
    add     x10, x10, :lo12:k18_net_service_state
#if K18_IPV6_SERVICE
    adrp    x11, k18_net_service_ipv6_state
    add     x11, x11, :lo12:k18_net_service_ipv6_state
    add     x12, x11, #544
#else
    mov     x11, xzr
    mov     x12, xzr
#endif
    mov     x3, x12
    mov     x2, x11
    mov     x1, x10
    mov     x0, x9
    b       k18_https_after_dhcp_ctx
.size k18_https_after_dhcp, .-k18_https_after_dhcp

.global k18_https_after_dhcp_ctx
.type k18_https_after_dhcp_ctx,%function
k18_https_after_dhcp_ctx:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x21, x0
    mov     x22, x1
    mov     x23, x2
    mov     x24, x3
    bl      k18_rng_init
    cbnz    x0, .Lhttps_error_return
    bl      k18_clock_frequency
    cbz     x0, .Lhttps_error_return
    mov     x19, x0
    mov     x9, x21
    load_const x10, HTTPS_TICK_HZ_VALUE
    str     x19, [x9, x10]
    // Materialize the immutable site descriptor with PC-relative addresses;
    // the kernel image must contain no absolute pointer relocations.
    adrp    x10, k18_https_site_blob
    add     x10, x10, :lo12:k18_https_site_blob
    load_const x11, HTTPS_SITE_DESC
    add     x11, x9, x11
    str     x10, [x11, #K18_HTTP_SITE_BASE]
    load_const x12, SITE_LEN
    str     x12, [x11, #K18_HTTP_SITE_LENGTH]
    load_const x12, PT_MASK
    str     w12, [x11, #K18_HTTP_SITE_PT_MASK]
    load_const x12, RESPONSE_COUNT
    str     w12, [x11, #K18_HTTP_SITE_RESP_COUNT]
    load_const x12, AT_OFF
    str     w12, [x11, #K18_HTTP_SITE_AT_OFF]
    mov     w12, #A_400
    strh    w12, [x11, #K18_HTTP_SITE_A400]
    mov     w12, #A_404
    strh    w12, [x11, #K18_HTTP_SITE_A404]
    mov     w12, #A_405
    strh    w12, [x11, #K18_HTTP_SITE_A405]
    strh    wzr, [x11, #K18_HTTP_SITE_RESERVED]
    mov     x0, x22
    mov     x1, x23
    mov     x2, x24
    mov     x3, #K18_HTTPS_PORT
    mov     x4, x19
    bl      k18_net_service_init_ctx
    cbnz    x0, .Lhttps_error_return
    mov     x0, x21
    load_const x9, HTTPS_STREAM
    add     x0, x0, x9
    bl      k18_tls13_stream_init
    cbnz    x0, .Lhttps_error_return
#ifdef K18_SMP_PRODUCT_CANDIDATE
    // Candidate-only stage 1: initialize the bounded per-client state and
    // dispatcher, then wake eligible assigned workers. The singleton service
    // remains the only RX/rearm and TCP path until route/egress cutover passes.
    mov     x0, x19
    bl      k18_net_smp_product_init
    cmp     x0, #K18_NET_SMP_PRODUCT_OK
    b.eq    1f
    cmp     x0, #K18_NET_SMP_PRODUCT_NO_WORKERS
    b.ne    .Lhttps_error_return
1:
#endif
    adr     x1, .Lhttps_listening_marker
    mov     x2, #(.Lhttps_listening_end-.Lhttps_listening_marker)
    bl      write_qemu_line
    cbnz    x0, .Lhttps_error_return
.Lhttps_loop:
#ifdef K18_NET_RECOVERY_TEST
    // The test fixture writes this CPU0 mailbox through the local QEMU RSP.
    // Only the disposable recovery manifest contains the symbol or branch.
    adrp    x9, k18_net_recovery_test_request
    add     x9, x9, :lo12:k18_net_recovery_test_request
    ldar    w10, [x9]
    cmp     w10, #1
    b.ne    .Lhttps_no_test_recovery
    stlr    wzr, [x9]
    bl      .Lhttps_recover_runtime
    cbnz    x0, .Lhttps_error_return
    b       .Lhttps_loop
.Lhttps_no_test_recovery:
#endif
    bl      k18_clock_read
    mov     x20, x0
#ifdef K18_SMP_CLIENT_TIMER_POLL
    // The CPU0 HTTPS loop never sleeps; amortize worker timer wakeups to a
    // 100ms CNTVCT cadence while preserving the normal hot-path poll rate.
    mov     x0, x20
    mov     x1, x19
    bl      .Lhttps_smp_timer_tick
    cbnz    x0, .Lhttps_error_return
#endif
    mov     x0, x22
    mov     x1, x23
    mov     x2, x24
    mov     x3, x20
    bl      k18_net_service_step_ctx
    cmp     x0, #K18_NET_SERVICE_BUSY
    b.eq    .Lhttps_service_busy
    cbz     x0, .Lhttps_service_ok
#ifdef K18_SMP_PRODUCT_ROUTE_CANDIDATE
    cmp     x0, #K18_NET_SERVICE_RUNTIME
    b.ne    .Lhttps_error_return
    adrp    x9, k18_net_smp_product_state
    add     x9, x9, :lo12:k18_net_smp_product_state
    ldr     w10, [x9, #K18_NET_SMP_PRODUCT_WORKERS_OFF]
    cmp     w10, #2
    b.eq    .Lhttps_try_runtime_recovery
    // Preserve a specific runtime failure such as a DHCP NAK on products
    // without the two-worker recovery coordinator.
    adrp    x9, k18_net_runtime_state
    add     x9, x9, :lo12:k18_net_runtime_state
    ldr     w10, [x9, #K18_NETRT_ST_ERROR]
    cbz     w10, .Lhttps_error_return
    mov     w0, w10
    b       .Lhttps_error_return
.Lhttps_try_runtime_recovery:
    // Runtime errors caused by an earlier DHCP maintenance failure already
    // disabled the device and attempted reset. Recovery is only valid while
    // the live data path still owns a running, DRIVER_OK device.
    adrp    x9, k18_net_runtime_state
    add     x9, x9, :lo12:k18_net_runtime_state
    ldr     w10, [x9, #K18_NETRT_ST_STATUS]
    cmp     w10, #K18_NETRT_RUNNING
    b.eq    1f
    cmp     w10, #K18_NETRT_LEASE_BOUND
    b.ne    .Lhttps_error_return
1:  ldr     w10, [x9, #K18_NETRT_ST_DRIVER_OK]
    cmp     w10, #1
    b.ne    .Lhttps_error_return
    bl      .Lhttps_recover_runtime
    cbnz    x0, .Lhttps_error_return
    b       .Lhttps_loop
#else
    b       .Lhttps_error_return
#endif
.Lhttps_service_ok:

#ifdef K18_SMP_PRODUCT_ROUTE_CANDIDATE
    // Worker frames share the runtime's sole TX descriptor. Drain after every
    // control-plane turn, including BUSY, so an idle legacy service step
    // cannot starve a worker's pending response.
    mov     x0, x20
    bl      k18_net_smp_product_drain_tx
    cmp     x0, #K18_NET_SMP_PRODUCT_OK
    b.ne    .Lhttps_error_return
#endif
    b       .Lhttps_service_continue
.Lhttps_service_busy:
#ifdef K18_SMP_PRODUCT_ROUTE_CANDIDATE
    mov     x0, x20
    bl      k18_net_smp_product_drain_tx
    cmp     x0, #K18_NET_SMP_PRODUCT_OK
    b.ne    .Lhttps_error_return
#endif
    b       .Lhttps_poll_continue
.Lhttps_service_continue:

    // Service events are public snapshots. Start TLS only after the TCP
    // three-way handshake is established; idle listener time has no TLS timer.
    mov     x0, x22
    load_const x9, HTTPS_CONN_INFO
    add     x1, x21, x9
    bl      k18_net_service_connection_info_ctx
    cbnz    x0, .Lhttps_error_return
    load_const x9, HTTPS_CONN_INFO
    add     x10, x21, x9
    ldr     w11, [x10, #K18_NET_SERVICE_INFO_LIFECYCLE]
    cmp     w11, #K18_NET_SERVICE_LIFE_FAILED
    b.eq    .Lhttps_error_return
    cmp     w11, #K18_NET_SERVICE_LIFE_ENDED
    b.eq    .Lhttps_reset_peer
    cmp     w11, #K18_NET_SERVICE_LIFE_ACTIVE
    b.ne    .Lhttps_poll_continue
    ldr     x12, [x10, #K18_NET_SERVICE_INFO_GENERATION]
    ldr     x13, [x21, #HTTPS_GENERATION]
    cmp     x12, x13
    b.eq    .Lhttps_peer_ready
    // Checked physical-counter arithmetic, bounded by the platform clock ABI.
    mov     x14, #K18_HTTPS_HANDSHAKE_SEC
    mul     x14, x19, x14
    adds    x15, x20, x14
    b.cs    .Lhttps_close_peer
    str     x12, [x21, #HTTPS_GENERATION]
    mov     x0, x21
    load_const x9, HTTPS_CONN
    add     x0, x0, x9
    adrp    x1, k18_tls_ee_cert_flight
    add     x1, x1, :lo12:k18_tls_ee_cert_flight
    mov     x2, #K18_TLS_EE_CERT_FLIGHT_BYTES
    adrp    x3, k18_tls_p256_private_scalar_be
    add     x3, x3, :lo12:k18_tls_p256_private_scalar_be
    mov     x4, x15
    bl      k18_tls13_connection_init
    cbnz    x0, .Lhttps_close_peer
    mov     x9, #1
    str     x9, [x21, #HTTPS_TLS_ACTIVE]
    str     xzr, [x21, #HTTPS_REQUEST_LEN]
    str     xzr, [x21, #HTTPS_WIRE_LEN]
    str     xzr, [x21, #HTTPS_WIRE_OFF]
    state_st xzr, x21, HTTPS_RESP_PTR
    state_st xzr, x21, HTTPS_RESP_LEN
    state_st xzr, x21, HTTPS_RESP_OFF
    mov     x0, x21
    load_const x9, HTTPS_STREAM
    add     x0, x0, x9
    bl      k18_tls13_stream_init
    cbnz    x0, .Lhttps_close_peer
.Lhttps_peer_ready:
    ldr     x9, [x21, #HTTPS_TLS_ACTIVE]
    cmp     x9, #2
    b.eq    .Lhttps_retry_tcp_close
    cbz     x9, .Lhttps_poll_continue
    mov     x0, x21
    mov     x1, x20
    mov     x2, x22
    mov     x3, x23
    mov     x4, x24
    bl      .Lhttps_pump_tx
    cmp     x0, #1
    b.eq    .Lhttps_poll_continue
    cbnz    x0, .Lhttps_close_peer
    ldr     x9, [x21, #HTTPS_WIRE_LEN]
    cbnz    x9, .Lhttps_poll_continue
    mov     x0, x21
    load_const x9, HTTPS_CONN
    add     x0, x0, x9
    mov     x1, x20
    bl      k18_tls13_connection_tick
    cbnz    x0, .Lhttps_close_peer

    // Process any coalesced suffix before reusing the TCP receive buffer.
    ldr     x9, [x21, #HTTPS_RX_LEN]
    cbz     x9, .Lhttps_receive_new
    mov     x0, x21
    mov     x1, x20
    bl      .Lhttps_process_rx
    cmp     x0, #1
    b.eq    .Lhttps_poll_continue
    cbnz    x0, .Lhttps_close_peer
    b       .Lhttps_loop

    // Drain only into a distinct bounded receive buffer. The service copies
    // and wipes its application slot before returning.
.Lhttps_receive_new:
    mov     x0, x22
    load_const x9, HTTPS_RX_BUFFER
    add     x1, x21, x9
    mov     x2, #K18_HTTPS_RX_BYTES
    bl      k18_net_service_receive_ctx
    cmp     x0, #K18_NET_SERVICE_OK
    b.ne    .Lhttps_poll_continue
    str     x1, [x21, #HTTPS_RX_LEN]
    str     xzr, [x21, #HTTPS_RX_OFF]
    cbz     x1, .Lhttps_poll_continue
    mov     x0, x21
    mov     x1, x20
    bl      .Lhttps_process_rx
    cmp     x0, #1
    b.eq    .Lhttps_poll_continue
    cbnz    x0, .Lhttps_close_peer
    b       .Lhttps_loop

.Lhttps_reset_peer:
    mov     x0, x21
    bl      .Lhttps_zero_connection
    mov     x0, x21
    load_const x9, HTTPS_STREAM
    add     x0, x0, x9
    bl      k18_tls13_stream_init
    cbnz    x0, .Lhttps_error_return
    b       .Lhttps_poll_continue
.Lhttps_close_peer:
    mov     x0, x21
    bl      .Lhttps_zero_connection
    mov     x9, #2
    str     x9, [x21, #HTTPS_TLS_ACTIVE]
    mov     x0, x22
    mov     x1, x23
    mov     x2, x24
    mov     x3, x20
    bl      k18_net_service_close_ctx
    cmp     x0, #K18_NET_SERVICE_BUSY
    b.eq    .Lhttps_loop
    cmp     x0, #K18_NET_SERVICE_QUEUED
    b.eq    1f
    cbnz    x0, .Lhttps_error_return
1:  str     xzr, [x21, #HTTPS_TLS_ACTIVE]
    b       .Lhttps_loop
.Lhttps_retry_tcp_close:
    mov     x0, x22
    mov     x1, x23
    mov     x2, x24
    mov     x3, x20
    bl      k18_net_service_close_ctx
    cmp     x0, #K18_NET_SERVICE_BUSY
    b.eq    .Lhttps_poll_continue
    cmp     x0, #K18_NET_SERVICE_QUEUED
    b.eq    1f
    cbnz    x0, .Lhttps_error_return
1:  str     xzr, [x21, #HTTPS_TLS_ACTIVE]
    b       .Lhttps_poll_continue
.Lhttps_poll_continue:
    yield
    b       .Lhttps_loop
#ifdef K18_SMP_CLIENT_TIMER_POLL
.type .Lhttps_smp_timer_tick,%function
// x0=current ticks,x1=CNTFRQ. Periodically SEV sleeping workers and attempt
// safe reclamation of DRAINING rows. CNTVCT subtraction is modulo 2^64, so a
// normal counter wrap remains valid; a backwards/reset clock fails closed.
.Lhttps_smp_timer_tick:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    adrp    x21, .Lhttps_smp_last_fanout
    add     x21, x21, :lo12:.Lhttps_smp_last_fanout
    ldr     x9, [x21]
    cbz     x9, .Lhttps_smp_first_tick
    subs    x10, x19, x9
    b.mi    .Lhttps_smp_tick_error
    mov     x12, #10
    udiv    x11, x20, x12
    cbnz    x11, 1f
    mov     x11, #1
1:  cmp     x10, x11
    b.lo    .Lhttps_smp_tick_ok
.Lhttps_smp_first_tick:
    str     x19, [x21]
    sev
    // First tick also services any stale draining rows left by a prior turn.
    b       .Lhttps_smp_reap_scan
.Lhttps_smp_tick_due:
    str     x19, [x21]
    sev
.Lhttps_smp_reap_scan:
    adrp    x22, k18_net_client_table
    add     x22, x22, :lo12:k18_net_client_table
    ldr     x9, [x22, #K18_NET_CLIENT_H_MAGIC]
    ldr     x10, =K18_NET_CLIENT_MAGIC
    cmp     x9, x10
    b.ne    .Lhttps_smp_tick_error
    mov     x23, xzr
2:  cmp     x23, #K18_NET_CLIENT_MAX
    b.hs    .Lhttps_smp_tick_ok
    add     x24, x22, #K18_NET_CLIENT_ROWS
    add     x24, x24, x23, lsl #7
    add     x9, x24, #K18_NET_CLIENT_R_STATUS
    ldar    w9, [x9]
    cmp     w9, #K18_NET_CLIENT_DRAINING
    b.ne    3f
    ldr     x1, [x24, #K18_NET_CLIENT_R_GENERATION]
    cbz     x1, .Lhttps_smp_tick_error
    mov     x0, x23
    bl      k18_net_client_reap
    cmp     x0, #K18_NET_CLIENT_OK
    b.eq    3f
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.eq    3f
    cmp     x0, #K18_NET_CLIENT_STALE
    b.ne    .Lhttps_smp_tick_error
3:  add     x23, x23, #1
    b       2b
.Lhttps_smp_tick_ok:
    mov     x0, xzr
    b       .Lhttps_smp_tick_return
.Lhttps_smp_tick_error:
    mov     x0, #1
.Lhttps_smp_tick_return:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.size .Lhttps_smp_timer_tick, .-.Lhttps_smp_timer_tick
#endif
.Lhttps_error_return:
    // Terminal failures park the product after this callback. Clear the TLS
    // connection, stream, request and response scratch before returning.
    // Reset the DMA owner first; RX/TX pages remain device-owned until this
    // bounded quiesce attempt completes, even when the visible TX slot is idle.
    cbnz    x0, 1f
    mov     x0, #K18_NETRT_ERR_STATE
1:  bl      k18_net_runtime_quiesce
    mov     x0, x21
    // Peer reset can retain its generation and cursors. Terminal return also
    // discards these fields, including the pending wire action.
    stp     xzr, xzr, [x0, #HTTPS_RX_LEN]
    stp     xzr, xzr, [x0, #HTTPS_WIRE_LEN]
    str     xzr, [x0, #HTTPS_AFTER_WIRE]
    // Unlike a reusable peer reset, terminal failure drops the generation.
    str     xzr, [x0, #HTTPS_GENERATION]
    bl      .Lhttps_zero_connection
    adr     x1, .Lhttps_failure_marker
    mov     x2, #(.Lhttps_failure_end-.Lhttps_failure_marker)
    bl      write_qemu_line
    mov     x0, #1
.Lhttps_return:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.size k18_https_after_dhcp_ctx, .-k18_https_after_dhcp_ctx

#ifdef K18_SMP_PRODUCT_ROUTE_CANDIDATE
.type .Lhttps_recover_runtime,%function
.Lhttps_recover_runtime:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x25, x26, [sp, #16]
    adrp    x9, k18_net_smp_product_state
    add     x9, x9, :lo12:k18_net_smp_product_state
    ldr     x25, [x9, #K18_NET_SMP_PRODUCT_QGEN_OFF]
    cbz     x25, .Lhttps_recovery_error
    bl      k18_clock_read
    mov     x1, x0
    adrp    x0, k18_net_runtime_state
    add     x0, x0, :lo12:k18_net_runtime_state
    bl      k18_net_runtime_recover
    cbnz    x0, .Lhttps_recovery_error
    mov     x26, x1
    mov     x0, x21
    load_const x1, HTTPS_TICK_HZ_VALUE
    bl      .Lhttps_zero_recovery_prefix
    state_st x19, x21, HTTPS_TICK_HZ_VALUE
    mov     x0, x21
    load_const x9, HTTPS_STREAM
    add     x0, x0, x9
    bl      k18_tls13_stream_init
    cbnz    x0, .Lhttps_recovery_error
    mov     x0, x22
    mov     x1, x23
    mov     x2, x24
    mov     x3, #K18_HTTPS_PORT
    mov     x4, x19
    bl      k18_net_service_init_ctx
    cbnz    x0, .Lhttps_recovery_error
    adrp    x9, k18_net_smp_product_config
    add     x9, x9, :lo12:k18_net_smp_product_config
    adrp    x10, k18_net_service_state
    add     x10, x10, :lo12:k18_net_service_state
    ldr     w11, [x10, #K18_NET_SERVICE_ST_LOCAL_IP]
    str     w11, [x9, #K18_NET_SMP_ROUTE_CFG_IPV4]
    mov     x0, x25
    mov     x1, x26
    bl      k18_net_smp_product_resume
    cbnz    x0, .Lhttps_recovery_error
    adrp    x9, k18_net_runtime_state
    add     x9, x9, :lo12:k18_net_runtime_state
    str     wzr, [x9, #K18_NETRT_ST_QUIESCE_RESET_RESULT]
    str     wzr, [x9, #K18_NETRT_ST_QUIESCE_RESET_ATTEMPTED]
    str     wzr, [x9, #K18_NETRT_ST_RECOVERY_LOCKED]
    str     wzr, [x9, #K18_NETRT_ST_ERROR]
    mov     x0, xzr
    b       .Lhttps_recovery_return
.Lhttps_recovery_error:
    cbnz    x0, 1f
    mov     x0, #K18_NETRT_ERR_STATE
1:
.Lhttps_recovery_return:
    ldp     x25, x26, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.size .Lhttps_recover_runtime, .-.Lhttps_recover_runtime

.type .Lhttps_zero_recovery_prefix,%function
.Lhttps_zero_recovery_prefix:
    // Preserve tick frequency and immutable site descriptor at/after offset
    // 240000; clear all old TLS, stream, request, response, and cursor bytes.
    mov     x10, xzr
.Lhttps_recovery_zero_loop:
    cbz     x1, .Lhttps_recovery_zero_done
    stp     xzr, xzr, [x0], #16
    sub     x1, x1, #16
    add     x10, x10, #16
    b       .Lhttps_recovery_zero_loop
.Lhttps_recovery_zero_done:
    ret
#endif

.Lhttps_listening_marker:
    .ascii "K18 ARM HTTPS listening on port 443\r\n"
.Lhttps_listening_end:
.Lhttps_failure_marker:
    .ascii "K18 ARM HTTPS product failure\r\n"
.Lhttps_failure_end:
#ifdef K18_LIFECYCLE_DIAG
.Lhttps_life_peer_closed:
    .ascii "K18_LIFE_TLS_PEER_CLOSED\r\n"
.Lhttps_life_peer_closed_end:
#endif

// x0=HTTPS state,x1=now,x2=service,x3=private IPv6,x4=shared control.
// Return 0 when drained, 1 when pending.
.balign 4
.type .Lhttps_pump_tx,%function
.Lhttps_pump_tx:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x24, x2
    mov     x25, x3
    mov     x26, x4
    ldr     x21, [x19, #HTTPS_WIRE_LEN]
    ldr     x22, [x19, #HTTPS_WIRE_OFF]
    cmp     x22, x21
    b.hi    .Lhttps_tx_error
    cmp     x22, x21
    b.hs    .Lhttps_tx_complete
    sub     x9, x21, x22
    cmp     x9, #K18_NET_SERVICE_MAX_DATA
    b.ls    1f
    mov     x9, #K18_NET_SERVICE_MAX_DATA
1:
    mov     x23, x9
    mov     x0, x24
    mov     x1, x25
    mov     x2, x26
    mov     x3, x19
    mov     x10, #HTTPS_WIRE
    add     x3, x3, x10
    add     x3, x3, x22
    mov     x4, x23
    mov     x5, x20
    bl      k18_net_service_send_ctx
    cmp     x0, #K18_NET_SERVICE_BUSY
    b.eq    .Lhttps_tx_pending
    cmp     x0, #K18_NET_SERVICE_QUEUED
    b.eq    .Lhttps_tx_accepted
    cbnz    x0, .Lhttps_tx_error
.Lhttps_tx_accepted:
    add     x22, x22, x23
    str     x22, [x19, #HTTPS_WIRE_OFF]
    cmp     x22, x21
    b.lo    .Lhttps_tx_pending
.Lhttps_tx_complete:
    str     xzr, [x19, #HTTPS_WIRE_LEN]
    str     xzr, [x19, #HTTPS_WIRE_OFF]
    ldr     x9, [x19, #HTTPS_AFTER_WIRE]
    str     xzr, [x19, #HTTPS_AFTER_WIRE]
    cmp     x9, #HTTPS_AFTER_RESPONSE
    b.eq    .Lhttps_tx_seal_response
    cmp     x9, #HTTPS_AFTER_TCP_CLOSE
    b.eq    .Lhttps_tx_tcp_close
    mov     x0, xzr
    b       .Lhttps_tx_return
.Lhttps_tx_seal_response:
    mov     x0, x19
    mov     x1, x20
    bl      .Lhttps_seal_response
    cbnz    x0, .Lhttps_tx_error
    b       .Lhttps_tx_return
.Lhttps_tx_tcp_close:
    mov     x0, x24
    mov     x1, x25
    mov     x2, x26
    mov     x3, x20
    bl      k18_net_service_close_ctx
    cmp     x0, #K18_NET_SERVICE_BUSY
    b.eq    .Lhttps_tx_close_busy
    cmp     x0, #K18_NET_SERVICE_QUEUED
    b.eq    .Lhttps_tx_close_queued
    cbnz    x0, .Lhttps_tx_error
    str     xzr, [x19, #HTTPS_TLS_ACTIVE]
    mov     x0, #1
    b       .Lhttps_tx_return
.Lhttps_tx_close_queued:
    str     xzr, [x19, #HTTPS_TLS_ACTIVE]
    b       .Lhttps_tx_pending
.Lhttps_tx_close_busy:
    mov     x9, #HTTPS_AFTER_TCP_CLOSE
    str     x9, [x19, #HTTPS_AFTER_WIRE]
    b       .Lhttps_tx_pending
.Lhttps_tx_pending:
    mov     x0, #1
    b       .Lhttps_tx_return
.Lhttps_tx_error:
    mov     x0, #2
.Lhttps_tx_return:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret

// Process buffered TCP bytes using the shared bounded TLS record framer.
// x0=state base, x1=now; return 0 drained, 1 blocked by output, 2 fatal.
.balign 4
.type .Lhttps_process_rx,%function
.Lhttps_process_rx:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    str     x25, [sp, #64]
    mov     x19, x0
    mov     x20, x1
.Lhttps_rx_loop:
    ldr     x21, [x19, #HTTPS_RX_LEN]
    ldr     x22, [x19, #HTTPS_RX_OFF]
    cmp     x22, x21
    b.hs    .Lhttps_rx_drained
    mov     x0, x19
    load_const x9, HTTPS_STREAM
    add     x0, x0, x9
    load_const x9, HTTPS_RX_BUFFER
    add     x1, x19, x9
    add     x1, x1, x22
    sub     x2, x21, x22
    load_const x9, HTTPS_STREAM_RESULT
    add     x3, x19, x9
    bl      k18_tls13_stream_feed
    cmp     x0, #K18_TLS13_STREAM_READY
    b.hi    .Lhttps_rx_error
    load_const x9, HTTPS_STREAM_RESULT
    add     x9, x19, x9
    ldr     w10, [x9, #K18_TLS13_STREAM_RESULT_CONSUMED]
    add     x22, x22, x10
    str     x22, [x19, #HTTPS_RX_OFF]
    cbz     x0, .Lhttps_rx_drained
    ldr     w11, [x9, #K18_TLS13_STREAM_RESULT_LENGTH]
    ldr     x12, [x9, #K18_TLS13_STREAM_RESULT_RECORD]
    cbz     w11, .Lhttps_rx_error
    cbz     x12, .Lhttps_rx_error
    mov     x0, x19
    load_const x9, HTTPS_CONN
    add     x0, x0, x9
    mov     x1, x12
    mov     x2, x11
    mov     x9, #HTTPS_WIRE
    add     x3, x19, x9
    mov     x4, #CONN_MAX_OUTPUT
    mov     x5, x20
    bl      k18_tls13_connection_input
    mov     x23, x0
    mov     x24, x1
    mov     x25, x2
    load_const x9, HTTPS_STREAM
    add     x0, x19, x9
    bl      k18_tls13_stream_release
    cbnz    x0, .Lhttps_rx_error
    cmp     x23, #0
    b.eq    .Lhttps_rx_event
    cmp     x25, #CONN_FATAL_WIRE
    b.ne    .Lhttps_rx_error
    // Connection output may contain several TLS records in one flight; this
    // output span is CONN_MAX_OUTPUT bytes, not one stream record.
    mov     x17, #CONN_MAX_OUTPUT
    cmp     x24, x17
    b.hi    .Lhttps_rx_error
    str     x24, [x19, #HTTPS_WIRE_LEN]
    str     xzr, [x19, #HTTPS_WIRE_OFF]
    // Authentication/record failure emits a fatal TLS alert. Preserve that
    // distinct disposition so the worker closes only after the alert is ACKed.
    mov     x9, #HTTPS_AFTER_FATAL
    str     x9, [x19, #HTTPS_AFTER_WIRE]
    mov     x0, #1
    b       .Lhttps_rx_return
.Lhttps_rx_event:
    cmp     x25, #CONN_WIRE
    b.eq    .Lhttps_rx_save_wire
    cmp     x25, #CONN_DATA
    b.eq    .Lhttps_rx_appdata
    cmp     x25, #CONN_PEER_CLOSED
    b.eq    .Lhttps_rx_shutdown
    cmp     x25, #CONN_ESTABLISHED
    b.eq    .Lhttps_rx_established
    cmp     x25, #CONN_NONE
    b.eq    .Lhttps_rx_continue
    cmp     x25, #CONN_CLOSED
    b.eq    .Lhttps_rx_error
    b       .Lhttps_rx_error
.Lhttps_rx_save_wire:
    // A connection flight may exceed the maximum size of a single TLS record.
    mov     x17, #CONN_MAX_OUTPUT
    cmp     x24, x17
    b.hi    .Lhttps_rx_error
    str     x24, [x19, #HTTPS_WIRE_LEN]
    str     xzr, [x19, #HTTPS_WIRE_OFF]
    ldr     x9, [x19, #HTTPS_RX_OFF]
    ldr     x10, [x19, #HTTPS_RX_LEN]
    cmp     x9, x10
    b.hs    .Lhttps_rx_wire_no_suffix
    // Hold remaining TCP bytes until all generated handshake ciphertext drains.
    mov     x9, #HTTPS_AFTER_WIRE
    add     x9, x19, x9
    str     xzr, [x9]
    mov     x0, #1
    b       .Lhttps_rx_return
.Lhttps_rx_wire_no_suffix:
    str     xzr, [x19, #HTTPS_RX_LEN]
    str     xzr, [x19, #HTTPS_RX_OFF]
    mov     x0, #1
    b       .Lhttps_rx_return
.Lhttps_rx_appdata:
    cbz     x24, .Lhttps_rx_continue
    cmp     x24, #K18_HTTP_MAX_REQUEST
    b.hi    .Lhttps_rx_error
    ldr     x9, [x19, #HTTPS_REQUEST_LEN]
    adds    x10, x9, x24
    b.cs    .Lhttps_rx_error
    cmp     x10, #K18_HTTP_MAX_REQUEST
    b.hi    .Lhttps_rx_error
    mov     x11, #HTTPS_REQUEST
    add     x11, x19, x11
    // connection_input writes authenticated plaintext into its output span.
    // The same 65 KiB span is also large enough for a complete server flight.
    mov     x12, #HTTPS_WIRE
    add     x12, x19, x12
    mov     x13, xzr
.Lhttps_rx_append:
    cmp     x13, x24
    b.hs    .Lhttps_rx_append_done
    ldrb    w14, [x12, x13]
    strb    w14, [x11, x9]
    add     x13, x13, #1
    add     x9, x9, #1
    b       .Lhttps_rx_append
.Lhttps_rx_append_done:
    str     x10, [x19, #HTTPS_REQUEST_LEN]
    cmp     x10, #4
    b.lo    .Lhttps_rx_partial
    add     x11, x11, x10
    ldrb    w12, [x11, #-4]
    cmp     w12, #13
    b.ne    .Lhttps_rx_partial
    ldrb    w12, [x11, #-3]
    cmp     w12, #10
    b.ne    .Lhttps_rx_partial
    ldrb    w12, [x11, #-2]
    cmp     w12, #13
    b.ne    .Lhttps_rx_partial
    ldrb    w12, [x11, #-1]
    cmp     w12, #10
    b.ne    .Lhttps_rx_partial
    mov     x0, x19
    mov     x1, x20
    bl      .Lhttps_route_request
    cbnz    x0, .Lhttps_rx_error
    mov     x9, #HTTPS_RX_OFF
    add     x10, x19, x9
    ldr     x11, [x10]
    ldr     x12, [x19, #HTTPS_RX_LEN]
    cmp     x11, x12
    b.hs    .Lhttps_rx_drained
    mov     x0, #1
    b       .Lhttps_rx_return
.Lhttps_rx_partial:
    // Only the first fragment arms the request deadline.
    cmp     x10, x24
    b.ne    .Lhttps_rx_continue
    mov     x1, #K18_HTTPS_REQUEST_SEC
    b       .Lhttps_rx_set_deadline
.Lhttps_rx_established:
    // Client Finished is authenticated; move from handshake to idle timeout.
    mov     x1, #K18_HTTPS_IDLE_SEC
.Lhttps_rx_set_deadline:
    mov     x0, x19
    mov     x2, x20
    bl      .Lhttps_set_deadline
    cbnz    x0, .Lhttps_rx_error
    b       .Lhttps_rx_continue
.Lhttps_rx_shutdown:
#ifdef K18_LIFECYCLE_DIAG
    adr     x1, .Lhttps_life_peer_closed
    mov     x2, #(.Lhttps_life_peer_closed_end-.Lhttps_life_peer_closed)
    bl      write_qemu_line
#endif
    mov     x0, x19
    load_const x9, HTTPS_CONN
    add     x0, x0, x9
    mov     x9, #HTTPS_WIRE
    add     x1, x19, x9
    mov     x2, #K18_TLS13_STREAM_MAX_WIRE
    mov     x3, x20
    bl      k18_tls13_connection_shutdown
    cbnz    x0, .Lhttps_rx_error
    cmp     x2, #CONN_WIRE
    b.ne    .Lhttps_rx_error
    str     x1, [x19, #HTTPS_WIRE_LEN]
    str     xzr, [x19, #HTTPS_WIRE_OFF]
    mov     x9, #HTTPS_AFTER_TCP_CLOSE
    str     x9, [x19, #HTTPS_AFTER_WIRE]
    mov     x0, #1
    b       .Lhttps_rx_return
.Lhttps_rx_continue:
    ldr     x9, [x19, #HTTPS_RX_OFF]
    ldr     x10, [x19, #HTTPS_RX_LEN]
    cmp     x9, x10
    b.lo    .Lhttps_rx_loop
    b       .Lhttps_rx_drained
.Lhttps_rx_drained:
    str     xzr, [x19, #HTTPS_RX_LEN]
    str     xzr, [x19, #HTTPS_RX_OFF]
    mov     x0, xzr
    b       .Lhttps_rx_return
.Lhttps_rx_error:
    mov     x0, #2
.Lhttps_rx_return:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldr     x25, [sp, #64]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret

// Prepare caller-owned HTTPS storage, its immutable site descriptor, and stream.
// x0=16-byte-aligned state, x1=monotonic ticks per second -> x0=status.
.balign 4
.global k18_https_client_prepare_ctx
.type k18_https_client_prepare_ctx,%function
k18_https_client_prepare_ctx:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    cbz     x19, .Lclient_prepare_argument
    tst     x19, #15
    b.ne    .Lclient_prepare_argument
    cbz     x20, .Lclient_prepare_argument
    load_const x9, K18_HTTPS_STATE_BYTES
    adds    x21, x19, x9
    b.cs    .Lclient_prepare_argument
    // Do not clear any read-only bytes referenced by the service.
    adrp    x22, k18_https_site_blob
    add     x22, x22, :lo12:k18_https_site_blob
    load_const x10, SITE_LEN
    adds    x11, x22, x10
    b.cs    .Lclient_prepare_argument
    cmp     x19, x11
    b.hs    .Lclient_prepare_identity
    cmp     x21, x22
    b.hi    .Lclient_prepare_argument
.Lclient_prepare_identity:
    adrp    x22, k18_tls_ee_cert_flight
    add     x22, x22, :lo12:k18_tls_ee_cert_flight
    load_const x10, K18_TLS_EE_CERT_FLIGHT_BYTES
    adds    x11, x22, x10
    b.cs    .Lclient_prepare_argument
    cmp     x19, x11
    b.hs    .Lclient_prepare_key
    cmp     x21, x22
    b.hi    .Lclient_prepare_argument
.Lclient_prepare_key:
    adrp    x22, k18_tls_p256_private_scalar_be
    add     x22, x22, :lo12:k18_tls_p256_private_scalar_be
    add     x11, x22, #32
    cmp     x19, x11
    b.hs    .Lclient_prepare_clear
    cmp     x21, x22
    b.hi    .Lclient_prepare_argument
.Lclient_prepare_clear:
    mov     x9, x19
    load_const x10, (K18_HTTPS_STATE_BYTES/8)
1:  cbz     x10, 2f
    str     xzr, [x9], #8
    subs    x10, x10, #1
    b.ne    1b
2:  state_st x20, x19, HTTPS_TICK_HZ_VALUE
    adrp    x22, k18_https_site_blob
    add     x22, x22, :lo12:k18_https_site_blob
    load_const x9, HTTPS_SITE_DESC
    add     x9, x19, x9
    str     x22, [x9, #K18_HTTP_SITE_BASE]
    load_const x10, SITE_LEN
    str     x10, [x9, #K18_HTTP_SITE_LENGTH]
    load_const x10, PT_MASK
    str     w10, [x9, #K18_HTTP_SITE_PT_MASK]
    load_const x10, RESPONSE_COUNT
    str     w10, [x9, #K18_HTTP_SITE_RESP_COUNT]
    load_const x10, AT_OFF
    str     w10, [x9, #K18_HTTP_SITE_AT_OFF]
    mov     w10, #A_400
    strh    w10, [x9, #K18_HTTP_SITE_A400]
    mov     w10, #A_404
    strh    w10, [x9, #K18_HTTP_SITE_A404]
    mov     w10, #A_405
    strh    w10, [x9, #K18_HTTP_SITE_A405]
    strh    wzr, [x9, #K18_HTTP_SITE_RESERVED]
    mov     x0, x19
    load_const x9, HTTPS_STREAM
    add     x0, x0, x9
    bl      k18_tls13_stream_init
    b       .Lclient_prepare_return
.Lclient_prepare_argument:
    mov     x0, #K18_HTTPS_CLIENT_ARGUMENT
.Lclient_prepare_return:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.size k18_https_client_prepare_ctx, .-k18_https_client_prepare_ctx

// Start a fresh TLS connection after TCP establishment.
// x0=prepared state, x1=nonzero peer generation, x2=current tick -> status.
.balign 4
.global k18_https_client_start_ctx
.type k18_https_client_start_ctx,%function
k18_https_client_start_ctx:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    cbz     x19, .Lclient_start_argument
    tst     x19, #15
    b.ne    .Lclient_start_argument
    cbz     x20, .Lclient_start_argument
    load_const x9, K18_HTTPS_STATE_BYTES
    adds    x9, x19, x9
    b.cs    .Lclient_start_argument
    ldr     x9, [x19, #HTTPS_TLS_ACTIVE]
    cbnz    x9, .Lclient_start_state
    load_const x9, HTTPS_TICK_HZ_VALUE
    ldr     x22, [x19, x9]
    cbz     x22, .Lclient_start_state
    load_const x9, HTTPS_SITE_DESC
    add     x9, x19, x9
    ldr     x10, [x9, #K18_HTTP_SITE_BASE]
    adrp    x12, k18_https_site_blob
    add     x12, x12, :lo12:k18_https_site_blob
    cmp     x10, x12
    b.ne    .Lclient_start_state
    ldr     x10, [x9, #K18_HTTP_SITE_LENGTH]
    load_const x11, SITE_LEN
    cmp     x10, x11
    b.ne    .Lclient_start_state
    load_const x9, HTTPS_STREAM
    add     x9, x19, x9
    ldr     w10, [x9, #K18_TLS13_STREAM_MAGIC]
    // Client-slot reset intentionally wipes per-connection stream state.
    // Accept that empty state, while rejecting any nonzero invalid stream;
    // the initializer below creates a fresh stream for this generation.
    cbz     w10, .Lclient_start_stream_ready
    load_const x11, K18_TLS13_STREAM_MAGIC_VALUE
    cmp     w10, w11
    b.ne    .Lclient_start_state
.Lclient_start_stream_ready:
    mov     x23, #K18_HTTPS_HANDSHAKE_SEC
    umulh   x9, x22, x23
    cbnz    x9, .Lclient_start_argument
    mul     x23, x22, x23
    adds    x23, x21, x23
    b.cs    .Lclient_start_argument
    mov     x0, x19
    load_const x9, HTTPS_CONN
    add     x0, x0, x9
    adrp    x1, k18_tls_ee_cert_flight
    add     x1, x1, :lo12:k18_tls_ee_cert_flight
    load_const x2, K18_TLS_EE_CERT_FLIGHT_BYTES
    adrp    x3, k18_tls_p256_private_scalar_be
    add     x3, x3, :lo12:k18_tls_p256_private_scalar_be
    mov     x4, x23
    bl      k18_tls13_connection_init
    cbnz    x0, .Lclient_start_return
    mov     x0, x19
    load_const x9, HTTPS_STREAM
    add     x0, x0, x9
    bl      k18_tls13_stream_init
    cbnz    x0, .Lclient_start_return
    str     x20, [x19, #HTTPS_GENERATION]
    mov     x9, #1
    str     x9, [x19, #HTTPS_TLS_ACTIVE]
    str     xzr, [x19, #HTTPS_REQUEST_LEN]
    stp     xzr, xzr, [x19, #HTTPS_WIRE_LEN]
    state_st xzr, x19, HTTPS_RESP_PTR
    state_st xzr, x19, HTTPS_RESP_LEN
    state_st xzr, x19, HTTPS_RESP_OFF
    mov     x0, xzr
    b       .Lclient_start_return
.Lclient_start_argument:
    mov     x0, #K18_HTTPS_CLIENT_ARGUMENT
    b       .Lclient_start_return
.Lclient_start_state:
    mov     x0, #K18_HTTPS_CLIENT_STATE
.Lclient_start_return:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.size k18_https_client_start_ctx, .-k18_https_client_start_ctx

// Caller-owned HTTPS ingress seam; deliberately does not call product pump,
// service, runtime, DMA, or TCP output routines.
// x0=state, x1=copied bytes, x2=byte count, x3=monotonic tick.
// Returns status, pending wire length, wire pointer, and after-wire action.
.balign 4
.global k18_https_client_input_ctx
.type k18_https_client_input_ctx,%function
k18_https_client_input_ctx:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    cbz     x19, .Lhttps_client_null
    tst     x19, #15
    b.ne    .Lhttps_client_badarg
    cmp     x21, #K18_HTTPS_CLIENT_INPUT_MAX
    b.hi    .Lhttps_client_badarg
    cbz     x21, .Lhttps_client_input_ptr_ok
    cbz     x20, .Lhttps_client_badarg
    adds    x9, x20, x21
    b.cs    .Lhttps_client_badarg
    load_const x10, K18_HTTPS_STATE_BYTES
    adds    x10, x19, x10
    b.cs    .Lhttps_client_badarg
    cmp     x20, x10
    b.hs    .Lhttps_client_input_ptr_ok
    cmp     x9, x19
    b.hi    .Lhttps_client_badarg
.Lhttps_client_input_ptr_ok:
    ldr     x9, [x19, #HTTPS_TLS_ACTIVE]
    cmp     x9, #1
    b.ne    .Lhttps_client_badstate
    load_const x10, HTTPS_TICK_HZ_VALUE
    ldr     x9, [x19, x10]
    cbz     x9, .Lhttps_client_badstate
    load_const x10, HTTPS_SITE_DESC
    add     x10, x19, x10
    ldr     x11, [x10, #K18_HTTP_SITE_BASE]
    cbz     x11, .Lhttps_client_badstate
    ldr     x11, [x10, #K18_HTTP_SITE_LENGTH]
    cbz     x11, .Lhttps_client_badstate
    load_const x10, HTTPS_STREAM
    add     x10, x19, x10
    ldr     w11, [x10, #K18_TLS13_STREAM_MAGIC]
    load_const x12, K18_TLS13_STREAM_MAGIC_VALUE
    cmp     w11, w12
    b.ne    .Lhttps_client_badstate
    load_const x10, HTTPS_CONN
    add     x10, x19, x10
    ldr     w11, [x10, #C_STATE]
    cmp     w11, #C_EXPECT_HELLO
    b.lo    .Lhttps_client_badstate
    cmp     w11, #C_RETRY_CLOSED
    b.hi    .Lhttps_client_badstate
    ldr     x9, [x19, #HTTPS_WIRE_LEN]
    cbnz    x9, .Lhttps_client_busy
    ldr     x9, [x19, #HTTPS_WIRE_OFF]
    cbnz    x9, .Lhttps_client_badstate
    ldr     x9, [x19, #HTTPS_RX_LEN]
    ldr     x10, [x19, #HTTPS_RX_OFF]
    cmp     x10, x9
    b.hi    .Lhttps_client_badstate
    cmp     x9, #K18_HTTPS_CLIENT_INPUT_MAX
    b.hi    .Lhttps_client_badstate
    cbz     x21, .Lhttps_client_resume
    cmp     x10, x9
    b.ne    .Lhttps_client_busy
    // Copy first so the stream framer never retains the caller's buffer.
    load_const x9, HTTPS_RX_BUFFER
    add     x23, x19, x9
    mov     x24, xzr
.Lhttps_client_copy:
    cmp     x24, x21
    b.hs    .Lhttps_client_copy_done
    ldrb    w10, [x20, x24]
    strb    w10, [x23, x24]
    add     x24, x24, #1
    b       .Lhttps_client_copy
.Lhttps_client_copy_done:
    str     x21, [x19, #HTTPS_RX_LEN]
    str     xzr, [x19, #HTTPS_RX_OFF]
.Lhttps_client_resume:
    mov     x0, x19
    mov     x1, x22
    bl      .Lhttps_process_rx
    cmp     x0, #2
    b.eq    .Lhttps_client_fatal
    mov     x0, #K18_HTTPS_CLIENT_OK
    b       .Lhttps_client_return
.Lhttps_client_busy:
    mov     x0, #K18_HTTPS_CLIENT_BUSY
    b       .Lhttps_client_return
.Lhttps_client_badarg:
    mov     x0, #K18_HTTPS_CLIENT_ARGUMENT
    b       .Lhttps_client_return
.Lhttps_client_badstate:
    mov     x0, #K18_HTTPS_CLIENT_STATE
    b       .Lhttps_client_return
.Lhttps_client_fatal:
    mov     x0, #K18_HTTPS_CLIENT_FATAL
    b       .Lhttps_client_return
.Lhttps_client_null:
    mov     x0, #K18_HTTPS_CLIENT_ARGUMENT
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    b       .Lhttps_client_epilogue
.Lhttps_client_return:
    ldr     x1, [x19, #HTTPS_WIRE_LEN]
    ldr     x10, [x19, #HTTPS_WIRE_OFF]
    cmp     x10, x1
    csel    x1, x1, xzr, lo
    csel    x10, x10, xzr, lo
    sub     x1, x1, x10
    load_const x9, HTTPS_WIRE
    add     x2, x19, x9
    add     x2, x2, x10
    ldr     x3, [x19, #HTTPS_AFTER_WIRE]
.Lhttps_client_epilogue:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.size k18_https_client_input_ctx, .-k18_https_client_input_ctx

// Acknowledge bytes already copied into the caller's TCP queue. A partial
// acknowledgement preserves the remaining wire suffix; the final one resumes
// the next bounded response/input step.
.balign 4
.global k18_https_client_output_consume_ctx
.type k18_https_client_output_consume_ctx,%function
k18_https_client_output_consume_ctx:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x23, xzr
    cbz     x19, .Lhttps_consume_null
    tst     x19, #15
    b.ne    .Lhttps_consume_badarg
    load_const x9, K18_HTTPS_STATE_BYTES
    adds    x9, x19, x9
    b.cs    .Lhttps_consume_badarg
    ldr     x9, [x19, #HTTPS_WIRE_LEN]
    cbz     x9, .Lhttps_consume_badstate
    ldr     x10, [x19, #HTTPS_WIRE_OFF]
    cmp     x10, x9
    b.hs    .Lhttps_consume_badstate
    sub     x11, x9, x10
    cbz     x20, .Lhttps_consume_badarg
    cmp     x20, x11
    b.hi    .Lhttps_consume_badarg
    add     x10, x10, x20
    str     x10, [x19, #HTTPS_WIRE_OFF]
    cmp     x10, x9
    b.lo    .Lhttps_consume_ok
    str     xzr, [x19, #HTTPS_WIRE_LEN]
    str     xzr, [x19, #HTTPS_WIRE_OFF]
    ldr     x22, [x19, #HTTPS_AFTER_WIRE]
    str     xzr, [x19, #HTTPS_AFTER_WIRE]
    mov     x23, x22
    cmp     x22, #HTTPS_AFTER_RESPONSE
    b.eq    .Lhttps_consume_seal
    cmp     x22, #HTTPS_AFTER_NONE
    b.ne    .Lhttps_consume_ok
    // The prior wire may have held coalesced records behind it.
    ldr     x9, [x19, #HTTPS_RX_OFF]
    ldr     x10, [x19, #HTTPS_RX_LEN]
    cmp     x9, x10
    b.hs    .Lhttps_consume_ok
    mov     x0, x19
    mov     x1, x21
    bl      .Lhttps_process_rx
    cmp     x0, #2
    b.eq    .Lhttps_consume_fatal
    b       .Lhttps_consume_ok
.Lhttps_consume_seal:
    mov     x0, x19
    mov     x1, x21
    bl      .Lhttps_seal_response
    cbnz    x0, .Lhttps_consume_fatal
.Lhttps_consume_ok:
    mov     x0, #K18_HTTPS_CLIENT_OK
    b       .Lhttps_consume_return
.Lhttps_consume_badarg:
    mov     x0, #K18_HTTPS_CLIENT_ARGUMENT
    b       .Lhttps_consume_return
.Lhttps_consume_badstate:
    mov     x0, #K18_HTTPS_CLIENT_STATE
    b       .Lhttps_consume_return
.Lhttps_consume_fatal:
    mov     x0, #K18_HTTPS_CLIENT_FATAL
    b       .Lhttps_consume_return
.Lhttps_consume_null:
    mov     x0, #K18_HTTPS_CLIENT_ARGUMENT
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    b       .Lhttps_consume_epilogue
.Lhttps_consume_return:
    ldr     x1, [x19, #HTTPS_WIRE_LEN]
    ldr     x10, [x19, #HTTPS_WIRE_OFF]
    cmp     x10, x1
    csel    x1, x1, xzr, lo
    csel    x10, x10, xzr, lo
    sub     x1, x1, x10
    load_const x9, HTTPS_WIRE
    add     x2, x19, x9
    add     x2, x2, x10
    ldr     x3, [x19, #HTTPS_AFTER_WIRE]
    cmp     x3, #HTTPS_AFTER_NONE
    csel    x3, x3, x23, ne
.Lhttps_consume_epilogue:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.size k18_https_client_output_consume_ctx, .-k18_https_client_output_consume_ctx

// x0=HTTPS state, x1=timeout seconds, x2=current physical counter.
.type .Lhttps_set_deadline,%function
.Lhttps_set_deadline:
    state_ld x9, x0, HTTPS_TICK_HZ_VALUE
    mul     x9, x9, x1
    adds    x1, x2, x9
    b.cs    1f
    load_const x9, HTTPS_CONN
    add     x0, x0, x9
    b       k18_tls13_connection_set_deadline
1:  mov     x0, #1
    ret

// Route one exact bounded request and start a bounded response fragment.
.balign 4
.type .Lhttps_route_request,%function
.Lhttps_route_request:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x0, #HTTPS_REQUEST
    add     x0, x19, x0
    ldr     x1, [x19, #HTTPS_REQUEST_LEN]
    load_const x9, HTTPS_SITE_DESC
    add     x2, x19, x9
    load_const x9, HTTPS_HTTP_OUT
    add     x3, x19, x9
    bl      k18_http_route
    cbnz    x0, .Lhttps_route_error
    state_st x1, x19, HTTPS_RESP_PTR
    state_st x2, x19, HTTPS_RESP_LEN
    state_st xzr, x19, HTTPS_RESP_OFF
    str     xzr, [x19, #HTTPS_REQUEST_LEN]
    mov     x0, x19
    mov     x1, #K18_HTTPS_IDLE_SEC
    mov     x2, x20
    bl      .Lhttps_set_deadline
    cbnz    x0, .Lhttps_route_error
    mov     x0, x19
    mov     x1, x20
    bl      .Lhttps_seal_response
    cbnz    x0, .Lhttps_route_error
    mov     x0, xzr
    b       .Lhttps_route_return
.Lhttps_route_error:
    mov     x0, #1
.Lhttps_route_return:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

// Seal at most 8192 response bytes into one TLS application record.
.balign 4
.type .Lhttps_seal_response,%function
.Lhttps_seal_response:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    state_ld x21, x19, HTTPS_RESP_LEN
    state_ld x22, x19, HTTPS_RESP_OFF
    cmp     x22, x21
    b.hs    .Lhttps_seal_close
    sub     x9, x21, x22
    cmp     x9, #K18_HTTPS_RESPONSE_FRAGMENT
    b.ls    1f
    mov     x9, #K18_HTTPS_RESPONSE_FRAGMENT
1:
    mov     x10, #HTTPS_WIRE
    add     x3, x19, x10
    mov     x0, x19
    load_const x10, HTTPS_CONN
    add     x0, x0, x10
    state_ld x1, x19, HTTPS_RESP_PTR
    add     x1, x1, x22
    mov     x2, x9
    mov     x4, #CONN_MAX_OUTPUT
    mov     x5, x20
    bl      k18_tls13_connection_output
    cbnz    x0, .Lhttps_seal_error
    cmp     x2, #CONN_WIRE
    b.ne    .Lhttps_seal_error
    state_ld x9, x19, HTTPS_RESP_OFF
    // The just-sealed bytes are bounded by min(remaining, fragment).
    sub     x11, x21, x9
    cmp     x11, #K18_HTTPS_RESPONSE_FRAGMENT
    b.ls    2f
    mov     x11, #K18_HTTPS_RESPONSE_FRAGMENT
2:  add     x9, x9, x11
    state_st x9, x19, HTTPS_RESP_OFF
    str     x1, [x19, #HTTPS_WIRE_LEN]
    str     xzr, [x19, #HTTPS_WIRE_OFF]
    mov     x9, #HTTPS_AFTER_RESPONSE
    str     x9, [x19, #HTTPS_AFTER_WIRE]
    mov     x0, xzr
    b       .Lhttps_seal_return
.Lhttps_seal_close:
    load_const x9, HTTPS_HTTP_OUT
    add     x9, x19, x9
    ldr     w10, [x9, #K18_HTTP_OUT_FLAGS]
    tst     w10, #K18_HTTP_OUT_CLOSE
    b.ne    1f
    // Normal GET/HEAD responses keep TLS alive; error selections close.
    str     xzr, [x19, #HTTPS_REQUEST_LEN]
    state_st xzr, x19, HTTPS_RESP_PTR
    state_st xzr, x19, HTTPS_RESP_LEN
    state_st xzr, x19, HTTPS_RESP_OFF
    mov     x0, xzr
    b       .Lhttps_seal_return
1:
    mov     x0, x19
    load_const x10, HTTPS_CONN
    add     x0, x0, x10
    mov     x10, #HTTPS_WIRE
    add     x1, x19, x10
    mov     x2, #K18_TLS13_STREAM_MAX_WIRE
    mov     x3, x20
    bl      k18_tls13_connection_shutdown
    cbnz    x0, .Lhttps_seal_error
    cmp     x2, #CONN_WIRE
    b.ne    .Lhttps_seal_error
    str     x1, [x19, #HTTPS_WIRE_LEN]
    str     xzr, [x19, #HTTPS_WIRE_OFF]
    mov     x9, #HTTPS_AFTER_TCP_CLOSE
    str     x9, [x19, #HTTPS_AFTER_WIRE]
    mov     x0, xzr
    b       .Lhttps_seal_return
.Lhttps_seal_error:
    mov     x0, #1
.Lhttps_seal_return:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

.balign 4
.type .Lhttps_zero_connection,%function
.Lhttps_zero_connection:
    // Drop RX cursors and any pending wire action before another peer can
    // reuse the single connection slot. Preserve the peer generation at 40.
    stp     xzr, xzr, [x0, #HTTPS_RX_LEN]
    stp     xzr, xzr, [x0, #HTTPS_WIRE_LEN]
    str     xzr, [x0, #HTTPS_AFTER_WIRE]
    mov     x9, #48
    add     x0, x0, x9
    load_const x1, (HTTPS_TICK_HZ_VALUE-48)
.Lhttps_zero_loop:
    cbz     x1, .Lhttps_zero_done
    strb    wzr, [x0], #1
    sub     x1, x1, #1
    b       .Lhttps_zero_loop
.Lhttps_zero_done:
    // Keep the immutable validated counter frequency for later connections.
    ret

.section .bss.net_https_app,"aw",%nobits
.balign 16
#ifdef K18_SMP_CLIENT_TIMER_POLL
.Lhttps_smp_last_fanout:
    .zero 8
.balign 16
#endif
.balign 16
.global k18_https_product_state
k18_https_product_state:
    .zero K18_HTTPS_STATE_BYTES

.section .note.GNU-stack,"",%progbits
