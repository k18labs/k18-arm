// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
#include "net_service_abi.inc"
#include "net_runtime_abi.inc"
#include "net_dhcp_abi.inc"
#include "rng_abi.inc"
#include "net_l2_abi.inc"
#if defined(K18_SMP_PRODUCT_CANDIDATE) || defined(K18_SMP_PRODUCT_ROUTE_CANDIDATE)
#include "net_smp_product_abi.inc"
#endif
#if K18_IPV6_SERVICE
#include "net_ipv6_control_abi.inc"
#include "net_icmp6_abi.inc"
.macro svc6_state reg
    mov     \reg, x28
.endm
.equ SVC6_FAMILY, 0
.equ SVC6_TX_KIND, K18_NET_SERVICE_IPV6_TX_KIND
#endif

.section .text.net_service,"ax"
.balign 4

// Initialize the singleton listener after DHCP has bound an address.
// x0=local port, x1=tick Hz -> x0=K18_NET_SERVICE_*.
.global k18_net_service_init
.type k18_net_service_init,%function
k18_net_service_init:
    adrp    x9, k18_net_service_state
    add     x9, x9, :lo12:k18_net_service_state
#if K18_IPV6_SERVICE
    adrp    x10, k18_net_service_ipv6_state
    add     x10, x10, :lo12:k18_net_service_ipv6_state
    add     x11, x10, #544
#else
    mov     x10, xzr
    mov     x11, xzr
#endif
    mov     x3, x0
    mov     x4, x1
    mov     x0, x9
    mov     x1, x10
    mov     x2, x11
    b       k18_net_service_init_ctx
.size k18_net_service_init, .-k18_net_service_init

.global k18_net_service_init_ctx
.type k18_net_service_init_ctx,%function
k18_net_service_init_ctx:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x27, x28, [sp, #48]
    mov     x21, x0
    mov     x28, x1
    mov     x27, x2
    mov     x19, x3
    mov     x20, x4
#if K18_IPV6_SERVICE
    cbz     x28, .Lsvc_init_argument
    cbz     x27, .Lsvc_init_argument
#endif
    cbz     x21, .Lsvc_init_argument
    cmp     x19, #1
    b.lo    .Lsvc_init_argument
    mov     x9, #65535
    cmp     x19, x9
    b.hi    .Lsvc_init_argument
    cbz     x20, .Lsvc_init_argument
    ldr     x9, =K18_NETRT_MAX_TICK_HZ
    cmp     x20, x9
    b.hi    .Lsvc_init_argument
    adrp    x22, k18_net_runtime_state
    add     x22, x22, :lo12:k18_net_runtime_state
    ldr     x9, [x22, #K18_NETRT_ST_MAGIC]
    ldr     x10, =K18_NETRT_MAGIC
    cmp     x9, x10
    b.ne    .Lsvc_init_runtime
    ldr     w9, [x22, #K18_NETRT_ST_VERSION]
    cmp     w9, #K18_NETRT_VERSION
    b.ne    .Lsvc_init_runtime
    ldr     w9, [x22, #K18_NETRT_ST_STATUS]
    cmp     w9, #K18_NETRT_LEASE_BOUND
    b.ne    .Lsvc_init_runtime
    ldr     w9, [x22, #K18_NETRT_ST_TICK_HZ]
    cmp     w9, w20
    b.ne    .Lsvc_init_runtime
    // Validate the DHCP address and local MAC before copying either.
    add     x10, x22, #K18_NETRT_ST_LEASE + K18_DHCP_OUT_YIADDR
    ldrb    w9, [x10]
    cbz     w9, .Lsvc_init_runtime
    cmp     w9, #224
    b.hs    .Lsvc_init_runtime
    add     x10, x22, #K18_NETRT_ST_MAC
    ldrb    w9, [x10]
    tst     w9, #1
    b.ne    .Lsvc_init_runtime
    mov     x11, xzr
    mov     x12, xzr
.Lsvc_init_mac_check:
    ldrb    w13, [x10, x11]
    orr     x12, x12, x13
    add     x11, x11, #1
    cmp     x11, #6
    b.lo    .Lsvc_init_mac_check
    cbz     x12, .Lsvc_init_runtime
    // Reset all persistent service state, including pending application data.
    mov     x0, x21
    mov     x1, #K18_NET_SERVICE_STATE_BYTES
.Lsvc_init_clear:
    cbz     x1, .Lsvc_init_state
    stp     xzr, xzr, [x0], #16
    sub     x1, x1, #16
    b       .Lsvc_init_clear
.Lsvc_init_state:
    ldr     x9, =K18_NET_SERVICE_MAGIC
    str     x9, [x21, #K18_NET_SERVICE_ST_MAGIC]
    mov     w9, #K18_NET_SERVICE_VERSION
    str     w9, [x21, #K18_NET_SERVICE_ST_VERSION]
    strh    w19, [x21, #K18_NET_SERVICE_ST_PORT]
    mov     w9, #K18_NET_SERVICE_RX_WINDOW
    strh    w9, [x21, #K18_NET_SERVICE_ST_WINDOW]
    str     w20, [x21, #K18_NET_SERVICE_ST_TICK_HZ]
    add     x9, x21, #K18_NET_SERVICE_ST_LOCAL_MAC
    add     x10, x22, #K18_NETRT_ST_MAC
    mov     x11, #6
.Lsvc_init_copy_mac:
    cbz     x11, .Lsvc_init_copy_ip
    ldrb    w12, [x10], #1
    strb    w12, [x9], #1
    sub     x11, x11, #1
    b       .Lsvc_init_copy_mac
.Lsvc_init_copy_ip:
    add     x9, x21, #K18_NET_SERVICE_ST_LOCAL_IP
    add     x10, x22, #K18_NETRT_ST_LEASE + K18_DHCP_OUT_YIADDR
    mov     x11, #4
.Lsvc_init_copy_ip_loop:
    cbz     x11, .Lsvc_init_reset
    ldrb    w12, [x10], #1
    strb    w12, [x9], #1
    sub     x11, x11, #1
    b       .Lsvc_init_copy_ip_loop
.Lsvc_init_reset:
#if K18_IPV6_SERVICE
    mov     x0, x21
    bl      .Lsvc6_init
    cbnz    x0, .Lsvc_init_runtime
#endif
    mov     x0, x21
    bl      .Lsvc_reset_conn
    cbnz    x0, .Lsvc_init_return
    // DHCP consumed its ACK and left the sole RX page unposted.
    adrp    x0, k18_net_runtime_state
    add     x0, x0, :lo12:k18_net_runtime_state
    bl      k18_net_runtime_rx_rearm
    cbnz    x0, .Lsvc_init_rearm_failed
    mov     w9, #K18_NET_SERVICE_READY
    str     w9, [x21, #K18_NET_SERVICE_ST_STATUS]
    mov     x0, #K18_NET_SERVICE_OK
    b       .Lsvc_init_return
.Lsvc_init_rearm_failed:
    bl      k18_net_runtime_quiesce
    mov     w9, #K18_NET_SERVICE_FAILED
    str     w9, [x21, #K18_NET_SERVICE_ST_STATUS]
    mov     w9, #K18_NET_SERVICE_RUNTIME
    str     w9, [x21, #K18_NET_SERVICE_ST_ERROR]
    mov     x0, #K18_NET_SERVICE_RUNTIME
    b       .Lsvc_init_return
.Lsvc_init_argument:
    mov     x0, #K18_NET_SERVICE_ARGUMENT
    b       .Lsvc_init_return
.Lsvc_init_runtime:
    mov     x0, #K18_NET_SERVICE_RUNTIME
.Lsvc_init_return:
    ldp     x27, x28, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.size k18_net_service_init_ctx, .-k18_net_service_init_ctx

// Return a level-triggered public snapshot of the most recent connection.
// x0 points to a 24-byte, 8-byte-aligned writable record:
// generation, lifecycle, peer IPv4, peer port, reserved.
.global k18_net_service_connection_info
.type k18_net_service_connection_info,%function
k18_net_service_connection_info:
    adrp    x9, k18_net_service_state
    add     x9, x9, :lo12:k18_net_service_state
    mov     x1, x0
    mov     x0, x9
    b       k18_net_service_connection_info_ctx
.size k18_net_service_connection_info, .-k18_net_service_connection_info

.global k18_net_service_connection_info_ctx
.type k18_net_service_connection_info_ctx,%function
k18_net_service_connection_info_ctx:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x20, x0
    mov     x19, x1
    cbz     x19, .Lsvc_info_argument
    tst     x19, #7
    b.ne    .Lsvc_info_argument
    adds    x9, x19, #K18_NET_SERVICE_INFO_BYTES
    b.cs    .Lsvc_info_argument
    mov     x11, #K18_NET_SERVICE_STATE_BYTES
    adds    x10, x20, x11
    b.cs    .Lsvc_info_state
    cmp     x19, x10
    b.hs    .Lsvc_info_disjoint
    cmp     x20, x9
    b.lo    .Lsvc_info_argument
.Lsvc_info_disjoint:
    ldr     x10, [x20, #K18_NET_SERVICE_ST_MAGIC]
    ldr     x11, =K18_NET_SERVICE_MAGIC
    cmp     x10, x11
    b.ne    .Lsvc_info_state
    ldr     w10, [x20, #K18_NET_SERVICE_ST_VERSION]
    cmp     w10, #K18_NET_SERVICE_VERSION
    b.ne    .Lsvc_info_state
    ldr     w10, [x20, #K18_NET_SERVICE_ST_STATUS]
    cmp     w10, #K18_NET_SERVICE_READY
    b.eq    1f
    cmp     w10, #K18_NET_SERVICE_FAILED
    b.ne    .Lsvc_info_state
    mov     w11, #K18_NET_SERVICE_LIFE_FAILED
    b       2f
1:
    ldr     w11, [x20, #K18_NET_SERVICE_ST_LIFECYCLE]
2:
    ldr     x12, [x20, #K18_NET_SERVICE_ST_GENERATION]
    str     x12, [x19, #K18_NET_SERVICE_INFO_GENERATION]
    str     w11, [x19, #K18_NET_SERVICE_INFO_LIFECYCLE]
    ldr     w12, [x20, #K18_NET_SERVICE_ST_EVENT_IP]
    str     w12, [x19, #K18_NET_SERVICE_INFO_REMOTE_IP]
    ldrh    w12, [x20, #K18_NET_SERVICE_ST_EVENT_PORT]
    strh    w12, [x19, #K18_NET_SERVICE_INFO_REMOTE_PORT]
    strh    wzr, [x19, #K18_NET_SERVICE_INFO_REMOTE_PORT + 2]
    mov     x0, #K18_NET_SERVICE_OK
    b       .Lsvc_info_return
.Lsvc_info_argument:
    mov     x0, #K18_NET_SERVICE_ARGUMENT
    b       .Lsvc_info_return
.Lsvc_info_state:
    mov     x0, #K18_NET_SERVICE_STATE
.Lsvc_info_return:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.size k18_net_service_connection_info_ctx, .-k18_net_service_connection_info_ctx

// Refresh the passive-open state with a new unpredictable ISS and clear peer
// tuple metadata. x0=service singleton -> x0=service status.
.type .Lsvc_reset_conn,%function
.Lsvc_reset_conn:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    add     x20, x19, #K18_NET_SERVICE_ST_CONN_CFG
    stp     xzr, xzr, [x20]
    ldrh    w9, [x19, #K18_NET_SERVICE_ST_PORT]
    strh    w9, [x20, #K18_TCP_CONN_CFG_LOCAL_PORT]
    ldrh    w9, [x19, #K18_NET_SERVICE_ST_WINDOW]
    strh    w9, [x20, #K18_TCP_CONN_CFG_RX_WINDOW]
    ldr     w9, [x19, #K18_NET_SERVICE_ST_TICK_HZ]
    str     w9, [x20, #K18_TCP_CONN_CFG_TICK_HZ]
    add     x0, x20, #K18_TCP_CONN_CFG_ISS
    mov     x1, #4
    bl      k18_random_bytes
    cbnz    x0, .Lsvc_reset_entropy
    add     x0, x19, #K18_NET_SERVICE_ST_CONN
    mov     x1, x20
    bl      k18_tcp_conn_init
    cbnz    x0, .Lsvc_reset_tcp
    stp     xzr, xzr, [x19, #K18_NET_SERVICE_ST_REMOTE_MAC]
    stp     xzr, xzr, [x19, #K18_NET_SERVICE_ST_REMOTE_IP]
    strh    wzr, [x19, #K18_NET_SERVICE_ST_REMOTE_PORT]
#if K18_IPV6_SERVICE
    svc6_state x9
    strb    wzr, [x9, #SVC6_FAMILY]
#endif
    mov     x0, #K18_NET_SERVICE_OK
    b       .Lsvc_reset_return
.Lsvc_reset_entropy:
    mov     x0, #K18_NET_SERVICE_ENTROPY
    b       .Lsvc_reset_return
.Lsvc_reset_tcp:
    mov     x0, #K18_NET_SERVICE_TCP
.Lsvc_reset_return:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

// Build and submit the connection state's current SEND action.
// x0=service state -> x0=service status.
.type .Lsvc_emit_action,%function
.Lsvc_emit_action:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    add     x20, x19, #K18_NET_SERVICE_ST_CONN
    ldr     w9, [x20, #K18_TCP_CONN_ST_ACTION]
    cmp     w9, #K18_TCP_CONN_ACTION_SEND
    b.ne    .Lsvc_emit_none
    mov     x0, x19
    ldr     x1, [x19, #K18_NET_SERVICE_ST_NOW]
    bl      .Lsvc_check_lease
    cbnz    x0, .Lsvc_emit_return
#if K18_IPV6_SERVICE
    svc6_state x9
    ldrb    w9, [x9, #SVC6_FAMILY]
    cmp     w9, #6
    b.eq    .Lsvc_emit_tcp_arguments
#endif
    add     x21, x19, #K18_NET_SERVICE_ST_FRAME_ADDR
    stp     xzr, xzr, [x21]
    str     xzr, [x21, #16]
    add     x9, x19, #K18_NET_SERVICE_ST_LOCAL_MAC
    add     x10, x21, #K18_TCP_FRAME_ADDR_SRC_MAC
    mov     x11, #6
.Lsvc_emit_local_mac:
    cbz     x11, .Lsvc_emit_remote_mac_begin
    ldrb    w12, [x9], #1
    strb    w12, [x10], #1
    sub     x11, x11, #1
    b       .Lsvc_emit_local_mac
.Lsvc_emit_remote_mac_begin:
    add     x9, x19, #K18_NET_SERVICE_ST_REMOTE_MAC
    add     x10, x21, #K18_TCP_FRAME_ADDR_DST_MAC
    mov     x11, #6
.Lsvc_emit_remote_mac:
    cbz     x11, .Lsvc_emit_ip_begin
    ldrb    w12, [x9], #1
    strb    w12, [x10], #1
    sub     x11, x11, #1
    b       .Lsvc_emit_remote_mac
.Lsvc_emit_ip_begin:
    add     x9, x19, #K18_NET_SERVICE_ST_LOCAL_IP
    add     x10, x21, #K18_TCP_FRAME_ADDR_SRC_IP
    mov     x11, #4
.Lsvc_emit_local_ip:
    cbz     x11, .Lsvc_emit_remote_ip_begin
    ldrb    w12, [x9], #1
    strb    w12, [x10], #1
    sub     x11, x11, #1
    b       .Lsvc_emit_local_ip
.Lsvc_emit_remote_ip_begin:
    add     x9, x19, #K18_NET_SERVICE_ST_REMOTE_IP
    add     x10, x21, #K18_TCP_FRAME_ADDR_DST_IP
    mov     x11, #4
.Lsvc_emit_remote_ip:
    cbz     x11, .Lsvc_emit_addr_done
    ldrb    w12, [x9], #1
    strb    w12, [x10], #1
    sub     x11, x11, #1
    b       .Lsvc_emit_remote_ip
.Lsvc_emit_addr_done:
    mov     w9, #64
    strb    w9, [x21, #K18_TCP_FRAME_ADDR_TTL]

.Lsvc_emit_tcp_arguments:
    add     x22, x19, #K18_NET_SERVICE_ST_TCP_ARGS
    stp     xzr, xzr, [x22]
    str     xzr, [x22, #16]
    ldrh    w9, [x19, #K18_NET_SERVICE_ST_PORT]
    strh    w9, [x22, #K18_TCP_BUILD_SOURCE_PORT]
    ldrh    w9, [x19, #K18_NET_SERVICE_ST_REMOTE_PORT]
    strh    w9, [x22, #K18_TCP_BUILD_DEST_PORT]
    ldr     w9, [x20, #K18_TCP_CONN_ST_ACTION_SEQ]
    str     w9, [x22, #K18_TCP_BUILD_SEQUENCE]
    ldr     w9, [x20, #K18_TCP_CONN_ST_ACTION_ACK]
    str     w9, [x22, #K18_TCP_BUILD_ACK_NUMBER]
    ldrh    w9, [x20, #K18_TCP_CONN_ST_ACTION_FLAGS]
    strh    w9, [x22, #K18_TCP_BUILD_FLAGS]
    ldr     x9, [x19, #K18_NET_SERVICE_ST_RX_LEN]
    cbz     x9, .Lsvc_emit_window_open
    strh    wzr, [x22, #K18_TCP_BUILD_WINDOW]
    b       .Lsvc_emit_window_done
.Lsvc_emit_window_open:
    ldrh    w9, [x19, #K18_NET_SERVICE_ST_WINDOW]
    strh    w9, [x22, #K18_TCP_BUILD_WINDOW]
.Lsvc_emit_window_done:
    ldr     x2, [x20, #K18_TCP_CONN_ST_ACTION_DATA]
    ldr     x3, [x20, #K18_TCP_CONN_ST_ACTION_LEN]
    mov     x0, x21
    mov     x1, x22
    add     x4, x19, #K18_NET_SERVICE_ST_FRAME
    mov     x5, #K18_NET_SERVICE_FRAME_BYTES
    add     x6, x19, #K18_NET_SERVICE_ST_SEGMENT
    mov     x7, #K18_NET_SERVICE_SEG_BYTES
#if K18_IPV6_SERVICE
    svc6_state x9
    ldrb    w9, [x9, #SVC6_FAMILY]
    cmp     w9, #6
    b.ne    1f
    mov     x0, x19
    bl      .Lsvc6_build_tcp
    b       2f
1:
#endif
    bl      k18_net_tcp_frame4_build
2:
    cbnz    x0, .Lsvc_emit_tcp_error
    mov     x20, x1
    str     x20, [x19, #K18_NET_SERVICE_ST_TX_PENDING_LEN]
    ldr     x9, [x19, #K18_NET_SERVICE_ST_RX_LEN]
    cbnz    x9, .Lsvc_emit_keep_reopen_pending
    str     xzr, [x19, #K18_NET_SERVICE_ST_WINDOW_REOPEN_PENDING]
.Lsvc_emit_keep_reopen_pending:
    adrp    x0, k18_net_runtime_state
    add     x0, x0, :lo12:k18_net_runtime_state
    add     x1, x19, #K18_NET_SERVICE_ST_FRAME
    mov     x2, x20
    ldr     x3, [x19, #K18_NET_SERVICE_ST_NOW]
#if K18_IPV6_SERVICE
    mov     x4, x19
    bl      .Lsvc_submit_tcp
    cmp     x0, #K18_NETRT_TX_DEFERRED
    b.eq    .Lsvc_emit_ipv6_expired
#else
    bl      k18_net_runtime_tx_submit
#endif
    cmp     x0, #K18_NETRT_ERR_BUSY
    b.eq    .Lsvc_emit_busy
    cbnz    x0, .Lsvc_emit_runtime_error
    str     xzr, [x19, #K18_NET_SERVICE_ST_TX_PENDING_LEN]
    str     xzr, [x19, #K18_NET_SERVICE_ST_TX_PENDING_DEADLINE]
    mov     x0, #K18_NET_SERVICE_OK
    b       .Lsvc_emit_return
.Lsvc_emit_none:
    mov     x0, #K18_NET_SERVICE_OK
    b       .Lsvc_emit_return
.Lsvc_emit_busy:
    ldr     x9, [x19, #K18_NET_SERVICE_ST_TX_PENDING_DEADLINE]
    cbnz    x9, 1f
    ldr     x9, [x19, #K18_NET_SERVICE_ST_NOW]
    ldr     w10, [x19, #K18_NET_SERVICE_ST_TICK_HZ]
    mov     x11, #30
    madd    x9, x10, x11, x9
    str     x9, [x19, #K18_NET_SERVICE_ST_TX_PENDING_DEADLINE]
1:
    mov     x0, #K18_NET_SERVICE_BUSY
    b       .Lsvc_emit_return
.Lsvc_emit_tcp_error:
    mov     w9, #K18_NET_SERVICE_FAILED
    str     w9, [x19, #K18_NET_SERVICE_ST_STATUS]
    mov     w9, #K18_NET_SERVICE_TCP
    str     w9, [x19, #K18_NET_SERVICE_ST_ERROR]
    mov     x0, #K18_NET_SERVICE_TCP
    b       .Lsvc_emit_return
.Lsvc_emit_runtime_error:
#if K18_IPV6_SERVICE && (!defined(K18_SMP_PRODUCT_ROUTE_CANDIDATE) || !defined(K18_SMP_WORKER_ASSIGNMENT))
    bl      k18_net_runtime_quiesce
#endif
    mov     w9, #K18_NET_SERVICE_FAILED
    str     w9, [x19, #K18_NET_SERVICE_ST_STATUS]
    mov     w9, #K18_NET_SERVICE_RUNTIME
    str     w9, [x19, #K18_NET_SERVICE_ST_ERROR]
    mov     x0, #K18_NET_SERVICE_RUNTIME
    b       .Lsvc_emit_return
#if K18_IPV6_SERVICE
.Lsvc_emit_ipv6_expired:
    mov     x0, x19
    bl      .Lsvc6_end
#endif
.Lsvc_emit_return:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

// Queue an empty ACK without changing TCP sequence state. This is used for
// bounded zero-window responses and application-buffer window updates.
.type .Lsvc_queue_ack_action,%function
.Lsvc_queue_ack_action:
    add     x9, x0, #K18_NET_SERVICE_ST_CONN
    ldr     w10, [x9, #K18_TCP_CONN_ST_SND_NXT]
    str     w10, [x9, #K18_TCP_CONN_ST_ACTION_SEQ]
    ldr     w10, [x9, #K18_TCP_CONN_ST_RCV_NXT]
    str     w10, [x9, #K18_TCP_CONN_ST_ACTION_ACK]
    mov     w10, #K18_TCP_FLAG_ACK
    strh    w10, [x9, #K18_TCP_CONN_ST_ACTION_FLAGS]
    str     xzr, [x9, #K18_TCP_CONN_ST_ACTION_DATA]
    str     xzr, [x9, #K18_TCP_CONN_ST_ACTION_LEN]
    mov     w10, #K18_TCP_CONN_ACTION_SEND
    str     w10, [x9, #K18_TCP_CONN_ST_ACTION]
    mov     x0, #K18_NET_SERVICE_OK
    ret

// Poll one bounded action and consume at most one RX frame.
// x0=current ticks -> x0=K18_NET_SERVICE_*.
.global k18_net_service_step
.type k18_net_service_step,%function
k18_net_service_step:
    adrp    x9, k18_net_service_state
    add     x9, x9, :lo12:k18_net_service_state
#if K18_IPV6_SERVICE
    adrp    x10, k18_net_service_ipv6_state
    add     x10, x10, :lo12:k18_net_service_ipv6_state
    add     x11, x10, #544
#else
    mov     x10, xzr
    mov     x11, xzr
#endif
    mov     x3, x0
    mov     x0, x9
    mov     x1, x10
    mov     x2, x11
    b       k18_net_service_step_ctx
.size k18_net_service_step, .-k18_net_service_step

.global k18_net_service_step_ctx
.type k18_net_service_step_ctx,%function
k18_net_service_step_ctx:
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0
    mov     x28, x1
    mov     x27, x2
    mov     x20, x3
#if K18_IPV6_SERVICE
    cbz     x28, .Lsvc_step_state
    cbz     x27, .Lsvc_step_state
#endif
    ldr     x9, [x19, #K18_NET_SERVICE_ST_MAGIC]
    ldr     x10, =K18_NET_SERVICE_MAGIC
    cmp     x9, x10
    b.ne    .Lsvc_step_state
    ldr     w9, [x19, #K18_NET_SERVICE_ST_VERSION]
    cmp     w9, #K18_NET_SERVICE_VERSION
    b.ne    .Lsvc_step_state
    ldr     w9, [x19, #K18_NET_SERVICE_ST_STATUS]
    cmp     w9, #K18_NET_SERVICE_READY
    b.ne    .Lsvc_step_state
    str     x20, [x19, #K18_NET_SERVICE_ST_NOW]
    adrp    x0, k18_net_runtime_state
    add     x0, x0, :lo12:k18_net_runtime_state
    mov     x1, x20
    ldr     x2, [x19, #K18_NET_SERVICE_ST_TX_PENDING_LEN]
#if K18_IPV6_SERVICE
    svc6_state x9
    ldrb    w10, [x9, #SVC6_TX_KIND]
    orr     x2, x2, x10
#endif
    bl      k18_net_runtime_maintenance
    cbnz    x0, .Lsvc_step_runtime_error
#if K18_IPV6_SERVICE
    // A completed DAD transmit is recognized before any other transmission.
    mov     x0, x19
    bl      .Lsvc6_before_step
    cbnz    x0, .Lsvc_step_return
#endif
    // A built frame stays in service scratch until TX completes. Timers remain
    // active while pending; RX parsing pauses until this one response is sent.
    ldr     x9, [x19, #K18_NET_SERVICE_ST_TX_PENDING_LEN]
    cbnz    x9, .Lsvc_step_flush_pending
    b       .Lsvc_step_poll_timer
.Lsvc_step_flush_pending:
    // Keep TCP retransmit/close deadlines moving while TX is occupied. A SEND
    // action replaces the stale frame with the connection's current retry.
    add     x0, x19, #K18_NET_SERVICE_ST_CONN
    mov     x1, x20
    bl      k18_tcp_conn_poll
    cmp     x0, #K18_TCP_CONN_ERR_TIMEOUT
#if K18_IPV6_SERVICE
    b.ne    1f
    svc6_state x9
    ldrb    w9, [x9, #SVC6_FAMILY]
    cmp     w9, #6
    b.eq    .Lsvc_step_ipv6_expired
    b       .Lsvc_step_tcp_error
1:
#else
    b.eq    .Lsvc_step_tcp_error
#endif
    cbnz    x0, .Lsvc_step_tcp_error
    add     x21, x19, #K18_NET_SERVICE_ST_CONN
    ldr     w9, [x21, #K18_TCP_CONN_ST_ACTION]
    cmp     w9, #K18_TCP_CONN_ACTION_SEND
    b.eq    .Lsvc_step_pending_retransmit
    cmp     w9, #K18_TCP_CONN_ACTION_CLOSED
    b.eq    .Lsvc_step_tcp_error
    cmp     w9, #K18_TCP_CONN_ACTION_ERROR
    b.eq    .Lsvc_step_tcp_error
    ldr     x10, [x19, #K18_NET_SERVICE_ST_TX_PENDING_DEADLINE]
    subs    xzr, x20, x10
#if K18_IPV6_SERVICE
    b.lt    1f
    svc6_state x9
    ldrb    w9, [x9, #SVC6_FAMILY]
    cmp     w9, #6
    b.eq    .Lsvc_step_ipv6_expired
    b       .Lsvc_step_runtime_error
1:
#else
    b.ge    .Lsvc_step_runtime_error
#endif
    ldr     x22, [x19, #K18_NET_SERVICE_ST_TX_PENDING_LEN]
    adrp    x0, k18_net_runtime_state
    add     x0, x0, :lo12:k18_net_runtime_state
    add     x1, x19, #K18_NET_SERVICE_ST_FRAME
    mov     x2, x22
    mov     x3, x20
#if K18_IPV6_SERVICE
    mov     x4, x19
    bl      .Lsvc_submit_tcp
    cmp     x0, #K18_NETRT_TX_DEFERRED
    b.eq    .Lsvc_step_ipv6_expired
    cmp     x0, #K18_NETRT_ERR_BUSY
    b.ne    1f
    svc6_state x9
    ldrb    w9, [x9, #SVC6_FAMILY]
    cmp     w9, #6
    b.eq    .Lsvc_step_receive
1:
#else
    bl      k18_net_runtime_tx_submit
#endif
    cmp     x0, #K18_NETRT_ERR_BUSY
    b.eq    .Lsvc_step_busy
    cbnz    x0, .Lsvc_step_rearm_failed
    str     xzr, [x19, #K18_NET_SERVICE_ST_TX_PENDING_LEN]
    str     xzr, [x19, #K18_NET_SERVICE_ST_TX_PENDING_DEADLINE]
    b       .Lsvc_step_ok
.Lsvc_step_pending_retransmit:
    mov     x0, x19
    bl      .Lsvc_emit_action
    b       .Lsvc_step_return
.Lsvc_step_poll_timer:
    // Poll deadlines first. If retransmission is due, emit it and return so a
    // fresh input call cannot clear the connection model's pending action.
    add     x0, x19, #K18_NET_SERVICE_ST_CONN
    mov     x1, x20
    bl      k18_tcp_conn_poll
    cbz     x0, .Lsvc_step_poll_ok
    cmp     x0, #K18_TCP_CONN_ERR_TIMEOUT
    b.eq    .Lsvc_step_reset_then_rx
    b       .Lsvc_step_tcp_error
.Lsvc_step_poll_ok:
    add     x21, x19, #K18_NET_SERVICE_ST_CONN
    ldr     w9, [x21, #K18_TCP_CONN_ST_ACTION]
    cmp     w9, #K18_TCP_CONN_ACTION_SEND
    b.eq    .Lsvc_step_emit_timer
    cmp     w9, #K18_TCP_CONN_ACTION_CLOSED
    b.eq    .Lsvc_step_reset_then_rx
    cmp     w9, #K18_TCP_CONN_ACTION_ERROR
    b.eq    .Lsvc_step_reset_then_rx
    ldr     x9, [x19, #K18_NET_SERVICE_ST_WINDOW_REOPEN_PENDING]
    cbz     x9, .Lsvc_step_receive
    mov     x0, x19
    bl      .Lsvc_queue_ack_action
    mov     x0, x19
    bl      .Lsvc_emit_action
    str     xzr, [x19, #K18_NET_SERVICE_ST_WINDOW_REOPEN_PENDING]
    b       .Lsvc_step_return
.Lsvc_step_emit_timer:
    mov     x0, x19
    bl      .Lsvc_emit_action
    b       .Lsvc_step_return
.Lsvc_step_reset_then_rx:
    bl      .Lsvc_mark_ended
    mov     x0, x19
    bl      .Lsvc_reset_conn
    cbnz    x0, .Lsvc_step_entropy_error
.Lsvc_step_receive:
#ifdef K18_SMP_PRODUCT_ROUTE_CANDIDATE
    // A generated SYN-ACK stays in CPU-owned memory if the single TX slot is
    // busy. Flush it before borrowing another RX frame so the same SYN cannot
    // reserve a second client while its response is still pending.
    mov     x0, x20
    bl      k18_net_smp_product_flush_synack
    cmp     x0, #K18_NET_SMP_PRODUCT_BUSY
    b.eq    .Lsvc_step_busy
    cbnz    x0, .Lsvc_step_runtime_error
#endif
    adrp    x0, k18_net_runtime_state
    add     x0, x0, :lo12:k18_net_runtime_state
    add     x1, x19, #K18_NET_SERVICE_ST_RX_OUT
    bl      k18_net_runtime_rx_borrow
    cmp     x0, #K18_NETRT_RX_EMPTY
#if K18_IPV6_SERVICE
    b.eq    .Lsvc_step_ipv6_idle
#else
    b.eq    .Lsvc_step_ok
#endif
    cmp     x0, #K18_NETRT_ERR_PACKET
    b.eq    .Lsvc_step_rearm_drop
    cbnz    x0, .Lsvc_step_rearm_failed
    add     x21, x19, #K18_NET_SERVICE_ST_RX_OUT
    ldr     x22, [x21, #K18_NETRT_RX_OUT_PTR]
    ldr     x23, [x21, #K18_NETRT_RX_OUT_LEN]
    // Unsupported Ethernet types are dropped and rearmed.
    mov     x0, x22
    mov     x1, x23
    add     x2, x19, #K18_NET_SERVICE_ST_ETH
    bl      k18_net_eth_parse
    cbnz    x0, .Lsvc_step_rearm_drop
    // Source MAC must be nonzero unicast for ARP, TCP and DHCP.
    ldrh    w9, [x19, #(K18_NET_SERVICE_ST_ETH + K18_ETH_OUT_SRC)]
    tbnz    w9, #0, .Lsvc_step_rearm_drop
    ldr     w10, [x19, #(K18_NET_SERVICE_ST_ETH + K18_ETH_OUT_SRC + 2)]
    orr     w9, w9, w10
    cbz     w9, .Lsvc_step_rearm_drop
    ldrh    w9, [x19, #(K18_NET_SERVICE_ST_ETH + K18_ETH_OUT_TYPE)]
    mov     w10, #0x0806
    cmp     w9, w10
    b.eq    .Lsvc_step_arp
#if K18_IPV6_SERVICE
    mov     w10, #0x86dd
    cmp     w9, w10
    b.eq    .Lsvc_step_ipv6_input
#endif
    cmp     w9, #0x0800
    b.ne    .Lsvc_step_rearm_drop
    // The packet begins after Ethernet; all parsers receive bounded lengths.
    add     x0, x22, #K18_ETH_HEADER_BYTES
    sub     x1, x23, #K18_ETH_HEADER_BYTES
    add     x2, x19, #K18_NET_SERVICE_ST_IP
    bl      k18_net_ipv4_parse
    cbnz    x0, .Lsvc_step_rearm_drop
    ldrb    w9, [x19, #K18_NET_SERVICE_ST_IP + K18_NET_IP_OUT_SOURCE]
    cbz     w9, .Lsvc_step_rearm_drop
    cmp     w9, #127
    b.eq    .Lsvc_step_rearm_drop
    cmp     w9, #224
    b.hs    .Lsvc_step_rearm_drop

    // Match the local MAC for TCP. DHCP can also use Ethernet broadcast.
    ldr     w9, [x19, #(K18_NET_SERVICE_ST_ETH + K18_ETH_OUT_DST)]
    ldrh    w10, [x19, #(K18_NET_SERVICE_ST_ETH + K18_ETH_OUT_DST + 4)]
    ldr     w11, [x19, #K18_NET_SERVICE_ST_LOCAL_MAC]
    ldrh    w12, [x19, #K18_NET_SERVICE_ST_LOCAL_MAC + 4]
    cmp     w9, w11
    ccmp    w10, w12, #0, eq
    b.eq    .Lsvc_step_local_mac
    cmn     w9, #1
    mov     w11, #0xffff
    ccmp    w10, w11, #0, eq
    b.ne    .Lsvc_step_rearm_drop
    b       .Lsvc_step_dhcp
.Lsvc_step_local_mac:
    ldrb    w9, [x19, #K18_NET_SERVICE_ST_IP + K18_NET_IP_OUT_PROTOCOL]
    cmp     w9, #17
    b.eq    .Lsvc_step_dhcp
    cmp     w9, #6
    b.ne    .Lsvc_step_rearm_drop
#if K18_IPV6_SERVICE
    // A pending IPv6 TCP frame must survive an RX turn. DHCP and ARP
    // already branched to their control handlers.
    ldr     x10, [x19, #K18_NET_SERVICE_ST_TX_PENDING_LEN]
    cbnz    x10, .Lsvc_step_rearm_drop
#endif
    ldr     w9, [x19, #K18_NET_SERVICE_ST_IP + K18_NET_IP_OUT_DEST]
    ldr     w10, [x19, #K18_NET_SERVICE_ST_LOCAL_IP]
    cmp     w9, w10
    b.ne    .Lsvc_step_rearm_drop
    ldr     w9, [x19, #K18_NET_SERVICE_ST_IP + K18_NET_IP_OUT_SOURCE]
    cmp     w9, w10
    b.eq    .Lsvc_step_rearm_drop
    add     x0, x19, #K18_NET_SERVICE_ST_IP
    ldr     x1, [x0, #K18_NET_IP_OUT_PAYLOAD]
    add     x2, x19, #K18_NET_SERVICE_ST_TCP
    bl      k18_net_tcp_parse
    cbnz    x0, .Lsvc_step_rearm_drop
.Lsvc_step_valid_tcp:
    ldrh    w9, [x19, #K18_NET_SERVICE_ST_TCP + K18_TCP_OUT_DEST_PORT]
    ldrh    w10, [x19, #K18_NET_SERVICE_ST_PORT]
    cmp     w9, w10
    b.ne    .Lsvc_step_rearm_drop
#if defined(K18_SMP_PRODUCT_CANDIDATE) || defined(K18_SMP_PRODUCT_ROUTE_CANDIDATE)
    // Both listeners must stop before IPv6 or a no-worker IPv4 turn can
    // enter singleton TCP. ARP, DHCP and ND branch to their own handlers.
    adrp    x9, k18_net_smp_product_state
    add     x9, x9, :lo12:k18_net_smp_product_state
    ldr     w10, [x9, #K18_NET_SMP_PRODUCT_CLOSED_OFF]
    cbnz    w10, .Lsvc_step_rearm_drop
#endif
#ifdef K18_SMP_PRODUCT_ROUTE_CANDIDATE
    // Route only the bound IPv4 listener through the candidate table. The
    // singleton still validated local IP/MAC and TCP syntax, and retains sole
    // RX borrow/rearm ownership. IPv6 keeps the established legacy path.
    ldrb    w9, [x19, #K18_NET_SERVICE_ST_IP + K18_NET_IP_OUT_FAMILY]
    cmp     w9, #4
    b.ne    1f
    mov     x0, x22
    mov     x1, x23
    mov     x2, x20
    ldrh    w3, [x19, #K18_NET_SERVICE_ST_TCP + K18_TCP_OUT_SOURCE_PORT]
    and     w3, w3, #1
    adrp    x9, k18_net_smp_product_state
    add     x9, x9, :lo12:k18_net_smp_product_state
    ldr     w10, [x9, #K18_NET_SMP_PRODUCT_WORKERS_OFF]
    cmp     w10, #2
    csel    w3, w3, wzr, eq            // one worker must always be ID zero
    ldrh    w4, [x19, #K18_NET_SERVICE_ST_TCP + K18_TCP_OUT_FLAGS]
    ldr     x5, [x19, #K18_NET_SERVICE_ST_TCP + K18_TCP_OUT_PAYLOAD_LENGTH]
    bl      k18_net_smp_product_route_borrowed
    cmp     x0, #K18_NET_SMP_PRODUCT_NOT_USED
    b.eq    1f
    cmp     x0, #K18_NET_SMP_PRODUCT_OK
    b.eq    .Lsvc_step_rearm_drop
    b       .Lsvc_step_product_route_fatal
1:
#endif
    add     x21, x19, #K18_NET_SERVICE_ST_CONN
    ldr     w9, [x21, #K18_TCP_CONN_ST_MODE]
    cmp     w9, #K18_TCP_CONN_LISTEN
    b.ne    .Lsvc_step_check_peer
    // Only a bare SYN opens the one connection slot. Generate an unpredictable
    // ISN before touching connection state; entropy failure shuts down service.
    ldrh    w10, [x19, #K18_NET_SERVICE_ST_TCP + K18_TCP_OUT_FLAGS]
    cmp     w10, #K18_TCP_FLAG_SYN
    b.ne    .Lsvc_step_rearm_drop
    ldr     x10, [x19, #K18_NET_SERVICE_ST_TCP + K18_TCP_OUT_PAYLOAD_LENGTH]
    cbnz    x10, .Lsvc_step_rearm_drop
    mov     x0, x19
    bl      .Lsvc_reset_conn
    cbnz    x0, .Lsvc_step_syn_entropy_rearm
#if K18_IPV6_SERVICE
    ldrb    w9, [x19, #K18_NET_SERVICE_ST_IP + K18_NET_IP_OUT_FAMILY]
    svc6_state x10
    strb    w9, [x10, #SVC6_FAMILY]
    cmp     w9, #6
    b.eq    .Lsvc_step_save_peer6
#endif
    // Save the peer tuple while the packet view is still borrowed.
    add     x9, x19, #(K18_NET_SERVICE_ST_ETH + K18_ETH_OUT_SRC)
    add     x10, x19, #K18_NET_SERVICE_ST_REMOTE_MAC
    mov     x11, #6
.Lsvc_step_save_peer_mac:
    cbz     x11, .Lsvc_step_save_peer_ip
    ldrb    w12, [x9], #1
    strb    w12, [x10], #1
    sub     x11, x11, #1
    b       .Lsvc_step_save_peer_mac
.Lsvc_step_save_peer_ip:
    add     x9, x19, #K18_NET_SERVICE_ST_IP + K18_NET_IP_OUT_SOURCE
    add     x10, x19, #K18_NET_SERVICE_ST_REMOTE_IP
    mov     x11, #4
.Lsvc_step_save_peer_ip_loop:
    cbz     x11, .Lsvc_step_save_peer_port
    ldrb    w12, [x9], #1
    strb    w12, [x10], #1
    sub     x11, x11, #1
    b       .Lsvc_step_save_peer_ip_loop
.Lsvc_step_save_peer_port:
    ldrh    w9, [x19, #K18_NET_SERVICE_ST_TCP + K18_TCP_OUT_SOURCE_PORT]
    strh    w9, [x19, #K18_NET_SERVICE_ST_REMOTE_PORT]
    strh    w9, [x19, #K18_NET_SERVICE_ST_EVENT_PORT]
    ldr     w9, [x19, #K18_NET_SERVICE_ST_REMOTE_IP]
    str     w9, [x19, #K18_NET_SERVICE_ST_EVENT_IP]
    ldr     x9, [x19, #K18_NET_SERVICE_ST_GENERATION]
    adds    x9, x9, #1
    b.cs    .Lsvc_step_rx_runtime_error
    str     x9, [x19, #K18_NET_SERVICE_ST_GENERATION]
    mov     w9, #K18_NET_SERVICE_LIFE_CONNECTING
    str     w9, [x19, #K18_NET_SERVICE_ST_LIFECYCLE]
    b       .Lsvc_step_deliver_input
.Lsvc_step_check_peer:
    // An established tuple is immutable until its bounded close completes.
#if K18_IPV6_SERVICE
    svc6_state x9
    ldrb    w10, [x9, #SVC6_FAMILY]
    ldrb    w11, [x19, #K18_NET_SERVICE_ST_IP + K18_NET_IP_OUT_FAMILY]
    cmp     w10, w11
    b.ne    .Lsvc_step_rearm_drop
    cmp     w10, #6
    b.eq    .Lsvc_step_check_peer6
#endif
    add     x9, x19, #K18_NET_SERVICE_ST_IP + K18_NET_IP_OUT_SOURCE
    add     x10, x19, #K18_NET_SERVICE_ST_REMOTE_IP
    mov     x24, #0
.Lsvc_step_peer_ip:
    cmp     x24, #4
    b.hs    .Lsvc_step_peer_mac_start
    ldrb    w11, [x9, x24]
    ldrb    w12, [x10, x24]
    cmp     w11, w12
    b.ne    .Lsvc_step_rearm_drop
    add     x24, x24, #1
    b       .Lsvc_step_peer_ip
.Lsvc_step_peer_mac_start:
    add     x9, x19, #(K18_NET_SERVICE_ST_ETH + K18_ETH_OUT_SRC)
    add     x10, x19, #K18_NET_SERVICE_ST_REMOTE_MAC
    mov     x24, #0
.Lsvc_step_peer_mac:
    cmp     x24, #6
    b.hs    .Lsvc_step_peer_ports
    ldrb    w11, [x9, x24]
    ldrb    w12, [x10, x24]
    cmp     w11, w12
    b.ne    .Lsvc_step_rearm_drop
    add     x24, x24, #1
    b       .Lsvc_step_peer_mac
.Lsvc_step_peer_ports:
    ldrh    w9, [x19, #K18_NET_SERVICE_ST_TCP + K18_TCP_OUT_SOURCE_PORT]
    ldrh    w10, [x19, #K18_NET_SERVICE_ST_REMOTE_PORT]
    cmp     w9, w10
    b.ne    .Lsvc_step_rearm_drop
.Lsvc_step_deliver_input:
    // The app slot is the receive window. Preserve sequence state while full,
    // and answer the classic one-byte probe after the application drains it.
    ldr     x9, [x19, #K18_NET_SERVICE_ST_TCP + K18_TCP_OUT_PAYLOAD_LENGTH]
    cbz     x9, .Lsvc_step_deliver_tcp_input
    ldr     x10, [x19, #K18_NET_SERVICE_ST_RX_LEN]
    cbnz    x10, .Lsvc_step_window_ack_rearm
    cmp     x9, #1
    b.ne    .Lsvc_step_deliver_tcp_input
    ldr     w10, [x19, #K18_NET_SERVICE_ST_TCP + K18_TCP_OUT_SEQUENCE]
    ldr     w11, [x21, #K18_TCP_CONN_ST_RCV_NXT]
    sub     w11, w11, #1
    cmp     w10, w11
    b.eq    .Lsvc_step_window_ack_rearm
.Lsvc_step_deliver_tcp_input:
    add     x1, x19, #K18_NET_SERVICE_ST_TCP
    mov     x0, x21
    mov     x2, x20
    bl      k18_tcp_conn_input
    cbnz    x0, .Lsvc_step_rearm_drop
    ldr     w9, [x21, #K18_TCP_CONN_ST_MODE]
    cmp     w9, #K18_TCP_CONN_CLOSE_WAIT
    b.ne    .Lsvc_step_input_mode
    ldr     w10, [x19, #K18_NET_SERVICE_ST_LIFECYCLE]
    cmp     w10, #K18_NET_SERVICE_LIFE_CONNECTING
    b.ne    .Lsvc_step_input_mode
    // A FIN on the final handshake ACK never creates a usable TLS session.
    // Discard any coalesced payload and close the half-open slot with a
    // retransmission-bounded FIN instead of waiting forever in CLOSE_WAIT.
    str     xzr, [x19, #K18_NET_SERVICE_ST_RX_LEN]
    mov     x0, x21
    mov     x1, x20
    bl      k18_tcp_conn_close
    cbnz    x0, .Lsvc_step_rx_tcp_error
    ldr     w9, [x21, #K18_TCP_CONN_ST_MODE]
.Lsvc_step_input_mode:
    cmp     w9, #K18_TCP_CONN_ESTABLISHED
    b.ne    1f
    mov     w10, #K18_NET_SERVICE_LIFE_ACTIVE
    str     w10, [x19, #K18_NET_SERVICE_ST_LIFECYCLE]
1:
    ldr     x9, [x21, #K18_TCP_CONN_ST_DELIVER_LEN]
    cbz     x9, .Lsvc_step_have_delivery
    cmp     x9, #K18_NET_SERVICE_MAX_DATA
    b.hi    .Lsvc_step_rx_tcp_error
    ldr     x10, [x21, #K18_TCP_CONN_ST_DELIVER_DATA]
    cbz     x10, .Lsvc_step_rx_tcp_error
    mov     x11, xzr
    add     x12, x19, #K18_NET_SERVICE_ST_RX_DATA
.Lsvc_step_copy_delivery:
    cmp     x11, x9
    b.hs    .Lsvc_step_copy_delivery_done
    ldrb    w13, [x10, x11]
    strb    w13, [x12, x11]
    add     x11, x11, #1
    b       .Lsvc_step_copy_delivery
.Lsvc_step_copy_delivery_done:
    str     x9, [x19, #K18_NET_SERVICE_ST_RX_LEN]
.Lsvc_step_have_delivery:
    // End the borrowed lifetime before any response build or DMA submission.
    adrp    x0, k18_net_runtime_state
    add     x0, x0, :lo12:k18_net_runtime_state
    bl      k18_net_runtime_rx_rearm
    cbnz    x0, .Lsvc_step_rearm_failed
    ldr     w9, [x21, #K18_TCP_CONN_ST_ACTION]
    cmp     w9, #K18_TCP_CONN_ACTION_SEND
    b.eq    .Lsvc_step_emit_packet
    ldr     w9, [x21, #K18_TCP_CONN_ST_MODE]
    cmp     w9, #K18_TCP_CONN_CLOSED
    b.eq    .Lsvc_step_reset_after_close
    b       .Lsvc_step_ok
.Lsvc_step_emit_packet:
    mov     x0, x19
    bl      .Lsvc_emit_action
    cmp     x0, #K18_NET_SERVICE_BUSY
    b.eq    .Lsvc_step_return
    cbnz    x0, .Lsvc_step_return
    ldr     w9, [x21, #K18_TCP_CONN_ST_MODE]
    cmp     w9, #K18_TCP_CONN_CLOSED
    b.eq    .Lsvc_step_reset_after_close
    b       .Lsvc_step_ok
.Lsvc_step_reset_after_close:
    bl      .Lsvc_mark_ended
    mov     x0, x19
    bl      .Lsvc_reset_conn
    cbnz    x0, .Lsvc_step_entropy_error
    b       .Lsvc_step_ok
.Lsvc_step_arp:
    add     x0, x22, #K18_ETH_HEADER_BYTES
    sub     x1, x23, #K18_ETH_HEADER_BYTES
    add     x2, x19, #K18_NET_SERVICE_ST_ARP
    bl      k18_net_arp_parse
    cbnz    x0, .Lsvc_step_rearm_drop
    adrp    x0, k18_net_runtime_state
    add     x0, x0, :lo12:k18_net_runtime_state
    add     x1, x19, #K18_NET_SERVICE_ST_ARP
    add     x2, x19, #K18_NET_SERVICE_ST_ETH
    bl      k18_net_runtime_arp_input
    b       .Lsvc_step_rearm_drop
.Lsvc_step_dhcp:
    // Accept replies sent to our lease address or the limited broadcast.
    ldr     w9, [x19, #K18_NET_SERVICE_ST_IP + K18_NET_IP_OUT_DEST]
    ldr     w10, [x19, #K18_NET_SERVICE_ST_LOCAL_IP]
    cmp     w9, w10
    b.eq    .Lsvc_step_dhcp_source
    cmn     w9, #1
    b.ne    .Lsvc_step_rearm_drop
.Lsvc_step_dhcp_source:
    // A contiguous mask with at least two host bits has a broadcast address.
    // The lease check refreshed this mask at the beginning of the turn.
    adrp    x9, k18_net_runtime_state
    add     x9, x9, :lo12:k18_net_runtime_state
    ldr     w9, [x9, #K18_NETRT_ST_LEASE + K18_DHCP_OUT_SUBNET]
    mvn     w9, w9
    rev     w11, w9
    cmp     w11, #3
    b.lo    .Lsvc_step_dhcp_udp
    add     w12, w11, #1
    tst     w11, w12
    b.ne    .Lsvc_step_dhcp_udp
    orr     w9, w10, w9
    ldr     w11, [x19, #K18_NET_SERVICE_ST_IP + K18_NET_IP_OUT_SOURCE]
    cmp     w11, w9
    b.eq    .Lsvc_step_rearm_drop
.Lsvc_step_dhcp_udp:
    add     x0, x19, #K18_NET_SERVICE_ST_IP
    ldr     x1, [x0, #K18_NET_IP_OUT_PAYLOAD]
    add     x21, x19, #K18_NET_SERVICE_ST_UDP
    mov     x2, x21
    bl      k18_net_udp_parse
    cbnz    x0, .Lsvc_step_rearm_drop
    ldrh    w9, [x21, #K18_UDP_OUT_SOURCE_PORT]
    cmp     w9, #67
    b.ne    .Lsvc_step_rearm_drop
    ldrh    w9, [x21, #K18_UDP_OUT_DEST_PORT]
    cmp     w9, #68
    b.ne    .Lsvc_step_rearm_drop
    adrp    x0, k18_net_runtime_state
    add     x0, x0, :lo12:k18_net_runtime_state
    ldp     x1, x2, [x21, #K18_UDP_OUT_PAYLOAD]
    mov     x3, x20
    ldr     w4, [x19, #K18_NET_SERVICE_ST_IP + K18_NET_IP_OUT_SOURCE]
    bl      k18_net_runtime_dhcp_input
    mov     x26, x0
    adrp    x0, k18_net_runtime_state
    add     x0, x0, :lo12:k18_net_runtime_state
    bl      k18_net_runtime_rx_rearm
    // A terminal input survives even a failed notification. Rearm has had
    // its one attempt; quiesce the outstanding TX before returning failure.
    cmp     x26, #K18_NETRT_ERR_DHCP
    b.eq    .Lsvc_step_dhcp_lost
    cmp     x26, #K18_NETRT_ERR_TIMEOUT
    b.eq    .Lsvc_step_dhcp_lost
    cbnz    x0, .Lsvc_step_rearm_failed
    cmp     x26, #K18_NETRT_ERR_PACKET
    b.eq    .Lsvc_step_ok
    cbnz    x26, .Lsvc_step_runtime_error
    // Publish an accepted refresh after releasing RX.
    mov     x0, x19
    mov     x1, x20
    bl      .Lsvc_check_lease
    b       .Lsvc_step_return
.Lsvc_step_dhcp_lost:
    mov     x0, x26
    // A DHCP NAK/lease cutoff is a policy outcome, not a device recovery
    // trigger. Preserve its precise runtime reason and quiesce immediately.
    bl      k18_net_runtime_quiesce
    b       .Lsvc_step_runtime_error
.Lsvc_step_rearm_drop:
    // All parser/tuple/sequence drops still release a successfully borrowed
    // page, and the TCP state machine was not touched unless parsing succeeded.
    adrp    x0, k18_net_runtime_state
    add     x0, x0, :lo12:k18_net_runtime_state
    bl      k18_net_runtime_rx_rearm
    cbnz    x0, .Lsvc_step_rearm_failed
    b       .Lsvc_step_ok
#ifdef K18_SMP_PRODUCT_ROUTE_CANDIDATE
.Lsvc_step_product_route_fatal:
    // The active borrow must be retired even when the candidate manager
    // reports an invariant failure; then fail the service closed.
    adrp    x0, k18_net_runtime_state
    add     x0, x0, :lo12:k18_net_runtime_state
    bl      k18_net_runtime_rx_rearm
    cbnz    x0, .Lsvc_step_rearm_failed
    // A broken route invariant must not leave the shared DMA descriptor active
    // when the outer HTTPS callback wipes state and parks CPU0.
#if !defined(K18_SMP_WORKER_ASSIGNMENT)
    mov     x0, #K18_NETRT_ERR_STATE
    bl      k18_net_runtime_quiesce
#endif
    b       .Lsvc_step_runtime_error
#endif
.Lsvc_step_window_ack_rearm:
    adrp    x0, k18_net_runtime_state
    add     x0, x0, :lo12:k18_net_runtime_state
    bl      k18_net_runtime_rx_rearm
    cbnz    x0, .Lsvc_step_rearm_failed
    mov     x0, x19
    bl      .Lsvc_queue_ack_action
    mov     x0, x19
    bl      .Lsvc_emit_action
    str     xzr, [x19, #K18_NET_SERVICE_ST_WINDOW_REOPEN_PENDING]
    b       .Lsvc_step_return
.Lsvc_step_rx_runtime_error:
    mov     x26, #K18_NET_SERVICE_RUNTIME
    b       .Lsvc_step_rearm_error
.Lsvc_step_rx_tcp_error:
    mov     x26, #K18_NET_SERVICE_TCP
    b       .Lsvc_step_rearm_error
.Lsvc_step_syn_entropy_rearm:
    mov     x26, #K18_NET_SERVICE_ENTROPY
.Lsvc_step_rearm_error:
    // Retire the borrowed page before failing shut.
    adrp    x0, k18_net_runtime_state
    add     x0, x0, :lo12:k18_net_runtime_state
    bl      k18_net_runtime_rx_rearm
    cbnz    x0, .Lsvc_step_rearm_failed
    cmp     x26, #K18_NET_SERVICE_RUNTIME
    b.eq    .Lsvc_step_runtime_error
    cmp     x26, #K18_NET_SERVICE_TCP
    b.eq    .Lsvc_step_tcp_error
    b       .Lsvc_step_entropy_error
.Lsvc_step_tcp_error:
    mov     w9, #K18_NET_SERVICE_FAILED
    str     w9, [x19, #K18_NET_SERVICE_ST_STATUS]
    mov     w9, #K18_NET_SERVICE_TCP
    str     w9, [x19, #K18_NET_SERVICE_ST_ERROR]
    mov     x0, #K18_NET_SERVICE_TCP
    b       .Lsvc_step_return
.Lsvc_step_entropy_error:
    mov     w9, #K18_NET_SERVICE_FAILED
    str     w9, [x19, #K18_NET_SERVICE_ST_STATUS]
    mov     w9, #K18_NET_SERVICE_ENTROPY
    str     w9, [x19, #K18_NET_SERVICE_ST_ERROR]
    mov     x0, #K18_NET_SERVICE_ENTROPY
    b       .Lsvc_step_return
.Lsvc_step_rearm_failed:
    // Preserve the runtime reason. An unexpected borrow error must not
    // post RX. A failed rearm may already have published, so do not retry.
#if !defined(K18_SMP_PRODUCT_ROUTE_CANDIDATE) || !defined(K18_SMP_WORKER_ASSIGNMENT)
    bl      k18_net_runtime_quiesce
#endif
.Lsvc_step_runtime_error:
    mov     w9, #K18_NET_SERVICE_FAILED
    str     w9, [x19, #K18_NET_SERVICE_ST_STATUS]
    mov     w9, #K18_NET_SERVICE_RUNTIME
    str     w9, [x19, #K18_NET_SERVICE_ST_ERROR]
    mov     x0, #K18_NET_SERVICE_RUNTIME
    b       .Lsvc_step_return
.Lsvc_step_state:
    mov     x0, #K18_NET_SERVICE_STATE
    b       .Lsvc_step_return
.Lsvc_step_ok:
    mov     x0, #K18_NET_SERVICE_OK
    b       .Lsvc_step_return
.Lsvc_step_busy:
    mov     x0, #K18_NET_SERVICE_BUSY
.Lsvc_step_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.size k18_net_service_step_ctx, .-k18_net_service_step_ctx

#if K18_IPV6_SERVICE
#include "net_service_ipv6.inc"
#endif

// Queue data and submit the resulting action. BUSY retains the queued TCP
// bytes in conn state so the caller must not enqueue them a second time.
.global k18_net_service_send
.type k18_net_service_send,%function
k18_net_service_send:
    adrp    x9, k18_net_service_state
    add     x9, x9, :lo12:k18_net_service_state
#if K18_IPV6_SERVICE
    adrp    x10, k18_net_service_ipv6_state
    add     x10, x10, :lo12:k18_net_service_ipv6_state
    add     x11, x10, #544
#else
    mov     x10, xzr
    mov     x11, xzr
#endif
    mov     x5, x2
    mov     x4, x1
    mov     x3, x0
    mov     x0, x9
    mov     x1, x10
    mov     x2, x11
    b       k18_net_service_send_ctx
.size k18_net_service_send, .-k18_net_service_send

.global k18_net_service_send_ctx
.type k18_net_service_send_ctx,%function
k18_net_service_send_ctx:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x27, x28, [sp, #48]
    mov     x22, x0                  // service state
    mov     x28, x1                  // private IPv6 state
    mov     x27, x2                  // shared IPv6 control state
    mov     x19, x3                  // payload
    mov     x20, x4                  // payload bytes
    mov     x21, x5                  // current ticks
#if K18_IPV6_SERVICE
    cbz     x28, .Lsvc_send_argument
    cbz     x27, .Lsvc_send_argument
#endif
    cbz     x19, .Lsvc_send_argument
    cmp     x20, #1
    b.lo    .Lsvc_send_argument
    cmp     x20, #K18_NET_SERVICE_MAX_DATA
    b.hi    .Lsvc_send_argument
    adds    x9, x19, x20
    b.cs    .Lsvc_send_argument
    ldr     x9, [x22, #K18_NET_SERVICE_ST_MAGIC]
    ldr     x10, =K18_NET_SERVICE_MAGIC
    cmp     x9, x10
    b.ne    .Lsvc_send_state
    ldr     w9, [x22, #K18_NET_SERVICE_ST_VERSION]
    cmp     w9, #K18_NET_SERVICE_VERSION
    b.ne    .Lsvc_send_state
    ldr     w9, [x22, #K18_NET_SERVICE_ST_STATUS]
    cmp     w9, #K18_NET_SERVICE_READY
    b.ne    .Lsvc_send_state
    str     x21, [x22, #K18_NET_SERVICE_ST_NOW]
    mov     x0, x22
    mov     x1, x21
    bl      .Lsvc_check_lease
    cbnz    x0, .Lsvc_send_return
    ldr     x9, [x22, #K18_NET_SERVICE_ST_TX_PENDING_LEN]
    cbnz    x9, .Lsvc_send_busy
    add     x0, x22, #K18_NET_SERVICE_ST_CONN
    mov     x1, x19
    mov     x2, x20
    mov     x3, x21
    bl      k18_tcp_conn_queue
    cmp     x0, #K18_TCP_CONN_ERR_CAPACITY
    b.eq    .Lsvc_send_busy
    cbnz    x0, .Lsvc_send_tcp
    mov     x0, x22
    bl      .Lsvc_emit_action
    cmp     x0, #K18_NET_SERVICE_BUSY
    b.ne    .Lsvc_send_return
    mov     x0, #K18_NET_SERVICE_QUEUED
    b       .Lsvc_send_return
.Lsvc_send_tcp:
    mov     x0, #K18_NET_SERVICE_TCP
    b       .Lsvc_send_return
.Lsvc_send_argument:
    mov     x0, #K18_NET_SERVICE_ARGUMENT
    b       .Lsvc_send_return
.Lsvc_send_state:
    mov     x0, #K18_NET_SERVICE_STATE
    b       .Lsvc_send_return
.Lsvc_send_busy:
    mov     x0, #K18_NET_SERVICE_BUSY
    b       .Lsvc_send_return
.Lsvc_send_return:
    ldp     x27, x28, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.size k18_net_service_send_ctx, .-k18_net_service_send_ctx

// Active close: x0=ticks -> x0=service status.
.global k18_net_service_close
.type k18_net_service_close,%function
k18_net_service_close:
    adrp    x9, k18_net_service_state
    add     x9, x9, :lo12:k18_net_service_state
#if K18_IPV6_SERVICE
    adrp    x10, k18_net_service_ipv6_state
    add     x10, x10, :lo12:k18_net_service_ipv6_state
    add     x11, x10, #544
#else
    mov     x10, xzr
    mov     x11, xzr
#endif
    mov     x3, x0
    mov     x0, x9
    mov     x1, x10
    mov     x2, x11
    b       k18_net_service_close_ctx
.size k18_net_service_close, .-k18_net_service_close

.global k18_net_service_close_ctx
.type k18_net_service_close_ctx,%function
k18_net_service_close_ctx:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x27, x28, [sp, #32]
    mov     x19, x0
    mov     x28, x1
    mov     x27, x2
    mov     x20, x3
#if K18_IPV6_SERVICE
    cbz     x28, .Lsvc_close_state
    cbz     x27, .Lsvc_close_state
#endif
    ldr     x9, [x19, #K18_NET_SERVICE_ST_MAGIC]
    ldr     x10, =K18_NET_SERVICE_MAGIC
    cmp     x9, x10
    b.ne    .Lsvc_close_state
    ldr     w9, [x19, #K18_NET_SERVICE_ST_VERSION]
    cmp     w9, #K18_NET_SERVICE_VERSION
    b.ne    .Lsvc_close_state
    ldr     w9, [x19, #K18_NET_SERVICE_ST_STATUS]
    cmp     w9, #K18_NET_SERVICE_READY
    b.ne    .Lsvc_close_state
    str     x20, [x19, #K18_NET_SERVICE_ST_NOW]
    mov     x0, x19
    mov     x1, x20
    bl      .Lsvc_check_lease
    cbnz    x0, .Lsvc_close_return
    ldr     x9, [x19, #K18_NET_SERVICE_ST_TX_PENDING_LEN]
    cbnz    x9, .Lsvc_close_busy
    add     x0, x19, #K18_NET_SERVICE_ST_CONN
    mov     x1, x20
    bl      k18_tcp_conn_close
    cbnz    x0, .Lsvc_close_tcp
    mov     x0, x19
    bl      .Lsvc_emit_action
    cmp     x0, #K18_NET_SERVICE_BUSY
    b.ne    .Lsvc_close_return
    mov     x0, #K18_NET_SERVICE_QUEUED
    b       .Lsvc_close_return
.Lsvc_close_tcp:
    cmp     x0, #K18_TCP_CONN_ERR_CAPACITY
    b.eq    .Lsvc_close_busy
    mov     x0, #K18_NET_SERVICE_TCP
    b       .Lsvc_close_return
.Lsvc_close_state:
    mov     x0, #K18_NET_SERVICE_STATE
    b       .Lsvc_close_return
.Lsvc_close_busy:
    mov     x0, #K18_NET_SERVICE_BUSY
.Lsvc_close_return:
    ldp     x27, x28, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.size k18_net_service_close_ctx, .-k18_net_service_close_ctx

// Preserve the last accepted peer snapshot after resetting TCP internals.
.type .Lsvc_mark_ended,%function
.Lsvc_mark_ended:
    ldr     x9, [x19, #K18_NET_SERVICE_ST_GENERATION]
    cbz     x9, 1f
    mov     w10, #K18_NET_SERVICE_LIFE_ENDED
    str     w10, [x19, #K18_NET_SERVICE_ST_LIFECYCLE]
1:  ret

// Copy one pending application payload. Insufficient capacity preserves it.
// x0=output, x1=capacity -> x0=service status, x1=bytes copied.
.global k18_net_service_receive
.type k18_net_service_receive,%function
k18_net_service_receive:
    adrp    x9, k18_net_service_state
    add     x9, x9, :lo12:k18_net_service_state
    mov     x2, x1
    mov     x1, x0
    mov     x0, x9
    b       k18_net_service_receive_ctx
.size k18_net_service_receive, .-k18_net_service_receive

.global k18_net_service_receive_ctx
.type k18_net_service_receive_ctx,%function
k18_net_service_receive_ctx:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x21, x0
    mov     x19, x1
    mov     x20, x2
    ldr     x9, [x21, #K18_NET_SERVICE_ST_MAGIC]
    ldr     x10, =K18_NET_SERVICE_MAGIC
    cmp     x9, x10
    b.ne    .Lsvc_receive_state
    ldr     w9, [x21, #K18_NET_SERVICE_ST_VERSION]
    cmp     w9, #K18_NET_SERVICE_VERSION
    b.ne    .Lsvc_receive_state
    ldr     w9, [x21, #K18_NET_SERVICE_ST_STATUS]
    cmp     w9, #K18_NET_SERVICE_READY
    b.ne    .Lsvc_receive_state
    ldr     x22, [x21, #K18_NET_SERVICE_ST_RX_LEN]
    cbz     x22, .Lsvc_receive_empty
    cbz     x19, .Lsvc_receive_argument
    cmp     x20, x22
    b.lo    .Lsvc_receive_capacity
    adds    x9, x19, x22
    b.cs    .Lsvc_receive_argument
    mov     x10, #K18_NET_SERVICE_STATE_BYTES
    add     x10, x21, x10
    cmp     x19, x10
    b.hs    .Lsvc_receive_disjoint
    cmp     x9, x21
    b.hi    .Lsvc_receive_argument
.Lsvc_receive_disjoint:
    mov     x10, xzr
    add     x11, x21, #K18_NET_SERVICE_ST_RX_DATA
.Lsvc_receive_copy:
    cmp     x10, x22
    b.hs    .Lsvc_receive_done
    ldrb    w12, [x11, x10]
    strb    w12, [x19, x10]
    add     x10, x10, #1
    b       .Lsvc_receive_copy
.Lsvc_receive_done:
    add     x10, x21, #K18_NET_SERVICE_ST_RX_DATA
    mov     x11, xzr
.Lsvc_receive_wipe:
    cmp     x11, x22
    b.hs    .Lsvc_receive_clear_len
    strb    wzr, [x10, x11]
    add     x11, x11, #1
    b       .Lsvc_receive_wipe
.Lsvc_receive_clear_len:
    str     xzr, [x21, #K18_NET_SERVICE_ST_RX_LEN]
    mov     x9, #1
    str     x9, [x21, #K18_NET_SERVICE_ST_WINDOW_REOPEN_PENDING]
    mov     x0, #K18_NET_SERVICE_OK
    mov     x1, x22
    b       .Lsvc_receive_return
.Lsvc_receive_empty:
    mov     x0, #K18_NET_SERVICE_EMPTY
    mov     x1, xzr
    b       .Lsvc_receive_return
.Lsvc_receive_capacity:
    mov     x0, #K18_NET_SERVICE_CAPACITY
    mov     x1, x22
    b       .Lsvc_receive_return
.Lsvc_receive_argument:
    mov     x0, #K18_NET_SERVICE_ARGUMENT
    mov     x1, xzr
    b       .Lsvc_receive_return
.Lsvc_receive_state:
    mov     x0, #K18_NET_SERVICE_STATE
    mov     x1, xzr
.Lsvc_receive_return:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.size k18_net_service_receive_ctx, .-k18_net_service_receive_ctx

// Gate service operations against DHCP lease expiry. The runtime disables
// itself before returning an error, so stale-address TCP output is blocked.
// x0=service state, x1=monotonic ticks -> x0=service status.
.type .Lsvc_check_lease,%function
.Lsvc_check_lease:
    stp     x29, x30, [sp, #-32]!
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    adrp    x0, k18_net_runtime_state
    add     x0, x0, :lo12:k18_net_runtime_state
    mov     x1, x20
    bl      k18_net_runtime_lease_check
    cbz     x0, 1f
    mov     w9, #K18_NET_SERVICE_FAILED
    str     w9, [x19, #K18_NET_SERVICE_ST_STATUS]
    mov     w9, #K18_NET_SERVICE_RUNTIME
    str     w9, [x19, #K18_NET_SERVICE_ST_ERROR]
    mov     x0, #K18_NET_SERVICE_RUNTIME
    b       2f
1:  mov     x0, #K18_NET_SERVICE_OK
2:  ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.size .Lsvc_check_lease, .-.Lsvc_check_lease

.section .bss,"aw",%nobits
.balign 16
.global k18_net_service_state
k18_net_service_state:
    .zero K18_NET_SERVICE_STATE_BYTES

.section .note.GNU-stack,"",%progbits
