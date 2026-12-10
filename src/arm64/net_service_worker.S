// SPDX-License-Identifier: Apache-2.0
#include "net_service_worker_abi.inc"
#include "net_tcp_abi.inc"

.section .text.net_service_worker,"ax"
.balign 4

// Validate a caller-configured context and initialize only the TCP state.
.global k18_net_service_worker_init
.type k18_net_service_worker_init,%function
k18_net_service_worker_init:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    cbz     x19, .Lworker_init_argument
    tst     x19, #15
    b.ne    .Lworker_init_argument
    ldr     x9, [x19, #K18_NET_WORKER_ST_MAGIC]
    ldr     x10, =K18_NET_WORKER_MAGIC
    cmp     x9, x10
    b.ne    .Lworker_init_argument
    ldr     w9, [x19, #K18_NET_WORKER_ST_VERSION]
    cmp     w9, #K18_NET_WORKER_VERSION
    b.ne    .Lworker_init_argument
    ldrb    w9, [x19, #K18_NET_WORKER_ST_FAMILY]
    cmp     w9, #4
    b.eq    .Lworker_init_ipv4
#if K18_IPV6_SERVICE
    cmp     w9, #6
    b.ne    .Lworker_init_argument
    ldrh    w10, [x19, #K18_NET_WORKER_ST_MTU]
    cmp     w10, #1280
    b.lo    .Lworker_init_argument
    b       1f
#else
    b       .Lworker_init_argument
#endif
.Lworker_init_ipv4:
    ldrh    w10, [x19, #K18_NET_WORKER_ST_MTU]
    cmp     w10, #68
    b.lo    .Lworker_init_argument
    cmp     w10, #1500
    b.hi    .Lworker_init_argument
1:
    ldrh    w9, [x19, #K18_NET_WORKER_ST_LOCAL_PORT]
    cbz     w9, .Lworker_init_argument
    ldrh    w9, [x19, #K18_NET_WORKER_ST_PEER_PORT]
    cbz     w9, .Lworker_init_argument
    ldr     w9, [x19, #K18_NET_WORKER_ST_TICK_HZ]
    cbz     w9, .Lworker_init_argument
    ldr     x10, =K18_TCP_CONN_MAX_TICK_HZ
    cmp     x9, x10
    b.hi    .Lworker_init_argument
    // The local and peer Ethernet identities must be distinct nonzero unicast.
    add     x0, x19, #K18_NET_WORKER_ST_LOCAL_MAC
    mov     x1, #6
    bl      .Lworker_mac_valid
    cbnz    x0, .Lworker_init_argument
    add     x0, x19, #K18_NET_WORKER_ST_PEER_MAC
    mov     x1, #6
    bl      .Lworker_mac_valid
    cbnz    x0, .Lworker_init_argument
    add     x0, x19, #K18_NET_WORKER_ST_LOCAL_MAC
    add     x1, x19, #K18_NET_WORKER_ST_PEER_MAC
    mov     x2, #6
    bl      .Lworker_bytes_equal
    cbz     x0, .Lworker_init_argument
    add     x0, x19, #K18_NET_WORKER_ST_LOCAL_IP
    add     x1, x19, #K18_NET_WORKER_ST_PEER_IP
    ldrb    w9, [x19, #K18_NET_WORKER_ST_FAMILY]
#if K18_IPV6_SERVICE
    cmp     w9, #6
    mov     x2, #4
    mov     x10, #16
    csel    x2, x10, x2, eq
#else
    mov     x2, #4
#endif
    bl      .Lworker_bytes_equal
    cbz     x0, .Lworker_init_argument
    // A 16-byte TCP config lives in the first bytes of the args scratch.
    add     x20, x19, #K18_NET_WORKER_ST_TCP_ARGS
    stp     xzr, xzr, [x20]
    ldrh    w9, [x19, #K18_NET_WORKER_ST_LOCAL_PORT]
    strh    w9, [x20, #K18_TCP_CONN_CFG_LOCAL_PORT]
    mov     w9, #K18_NET_WORKER_RX_BYTES
    strh    w9, [x20, #K18_TCP_CONN_CFG_RX_WINDOW]
    ldr     w9, [x19, #K18_NET_WORKER_ST_ISS]
    str     w9, [x20, #K18_TCP_CONN_CFG_ISS]
    ldr     w9, [x19, #K18_NET_WORKER_ST_TICK_HZ]
    str     w9, [x20, #K18_TCP_CONN_CFG_TICK_HZ]
    add     x0, x19, #K18_NET_WORKER_ST_CONN
    mov     x1, x20
    bl      k18_tcp_conn_init
    cbnz    x0, .Lworker_init_tcp
    str     xzr, [x19, #K18_NET_WORKER_ST_RX_LEN]
    str     xzr, [x19, #K18_NET_WORKER_ST_WINDOW_UPDATE_PENDING]
    mov     x9, #K18_NET_WORKER_RX_BYTES
    add     x10, x19, #K18_NET_WORKER_ST_RX_DATA
2:
    stp     xzr, xzr, [x10], #16
    subs    x9, x9, #16
    b.ne    2b
    mov     w9, #K18_NET_WORKER_OK
    str     w9, [x19, #K18_NET_WORKER_ST_STATUS]
    mov     x0, xzr
    b       .Lworker_init_return
.Lworker_init_tcp:
    mov     x0, #K18_NET_WORKER_TCP
    b       .Lworker_init_return
.Lworker_init_argument:
    mov     x0, #K18_NET_WORKER_ARGUMENT
.Lworker_init_return:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.size k18_net_service_worker_init, .-k18_net_service_worker_init

// Application calls this after consuming ST_RX_DATA. It clears the exact
// bounded receive slot and invalidates the borrowed TCP delivery pointer. A
// pending ACK advertises the reopened window on the next poll.
.global k18_net_service_worker_rx_consume
.type k18_net_service_worker_rx_consume,%function
k18_net_service_worker_rx_consume:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    cbz     x19, .Lworker_consume_argument
    tst     x19, #15
    b.ne    .Lworker_consume_argument
    ldr     x9, [x19, #K18_NET_WORKER_ST_MAGIC]
    ldr     x10, =K18_NET_WORKER_MAGIC
    cmp     x9, x10
    b.ne    .Lworker_consume_state
    ldr     w9, [x19, #K18_NET_WORKER_ST_VERSION]
    cmp     w9, #K18_NET_WORKER_VERSION
    b.ne    .Lworker_consume_state
    ldr     w9, [x19, #K18_NET_WORKER_ST_STATUS]
    cmp     w9, #K18_NET_WORKER_OK
    b.ne    .Lworker_consume_state
    ldr     x9, [x19, #K18_NET_WORKER_ST_RX_LEN]
    cmp     x9, #K18_NET_WORKER_RX_BYTES
    b.hi    .Lworker_consume_state
    add     x20, x19, #K18_NET_WORKER_ST_RX_DATA
    mov     x9, #(K18_NET_WORKER_RX_BYTES / 16)
1:
    stp     xzr, xzr, [x20], #16
    subs    x9, x9, #1
    b.ne    1b
    str     xzr, [x19, #K18_NET_WORKER_ST_RX_LEN]
    // The ACK emitted for the delivered payload carried a zero window. Queue
    // an explicit window update so peers need not send new data to reopen it.
    mov     x9, #1
    str     x9, [x19, #K18_NET_WORKER_ST_WINDOW_UPDATE_PENDING]
    add     x20, x19, #K18_NET_WORKER_ST_CONN
    str     xzr, [x20, #K18_TCP_CONN_ST_DELIVER_DATA]
    str     xzr, [x20, #K18_TCP_CONN_ST_DELIVER_LEN]
    mov     x0, #K18_NET_WORKER_OK
    b       .Lworker_consume_return
.Lworker_consume_argument:
    mov     x0, #K18_NET_WORKER_ARGUMENT
    b       .Lworker_consume_return
.Lworker_consume_state:
    mov     x0, #K18_NET_WORKER_STATE
.Lworker_consume_return:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.size k18_net_service_worker_rx_consume, .-k18_net_service_worker_rx_consume

// Consume one copied Ethernet frame. All parsing, TCP state transitions, and
// frame construction are caller-memory operations; there is no DMA/runtime IO.
.global k18_net_service_worker_step
.type k18_net_service_worker_step,%function
k18_net_service_worker_step:
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                  // context
    mov     x20, x1                  // copied frame
    mov     x21, x2                  // bytes
    mov     x22, x3                  // current ticks
    mov     x23, x4                  // caller output
    mov     x24, x5                  // output capacity
    cbz     x19, .Lworker_step_argument
    tst     x19, #15
    b.ne    .Lworker_step_argument
    cbz     x20, .Lworker_step_argument
    // TCP parsers use aligned halfword reads at fixed Ethernet/IP offsets.
    tst     x20, #1
    b.ne    .Lworker_step_argument
    cbz     x23, .Lworker_step_argument
    tst     x23, #7
    b.ne    .Lworker_step_argument
    cmp     x21, #K18_NET_WORKER_MIN_FRAME
    b.lo    .Lworker_step_argument
    cmp     x21, #K18_NET_WORKER_MAX_FRAME
    b.hi    .Lworker_step_argument
    cmp     x24, #K18_NET_WORKER_MAX_FRAME
    b.lo    .Lworker_step_capacity
    adds    x9, x20, x21
    b.cs    .Lworker_step_argument
    adds    x10, x23, #K18_NET_WORKER_MAX_FRAME
    b.cs    .Lworker_step_argument
    adds    x11, x19, #K18_NET_WORKER_STATE_BYTES
    b.cs    .Lworker_step_argument
    // Input, output, and context are mutually disjoint. This also guarantees
    // parsed payload pointers remain read-only borrowed views during input().
    cmp     x20, x11
    b.hs    1f
    cmp     x19, x9
    b.lo    .Lworker_step_argument
1:
    cmp     x23, x11
    b.hs    2f
    cmp     x19, x10
    b.lo    .Lworker_step_argument
2:
    cmp     x20, x10
    b.hs    3f
    cmp     x23, x9
    b.lo    .Lworker_step_argument
3:
    ldr     x9, [x19, #K18_NET_WORKER_ST_MAGIC]
    ldr     x10, =K18_NET_WORKER_MAGIC
    cmp     x9, x10
    b.ne    .Lworker_step_state
    ldr     w9, [x19, #K18_NET_WORKER_ST_VERSION]
    cmp     w9, #K18_NET_WORKER_VERSION
    b.ne    .Lworker_step_state
    ldr     w9, [x19, #K18_NET_WORKER_ST_STATUS]
    cmp     w9, #K18_NET_WORKER_OK
    b.ne    .Lworker_step_state
    // Ethernet-II only, exact configured source and destination MACs.
    ldrh    w9, [x20, #12]
    ldrb    w10, [x19, #K18_NET_WORKER_ST_FAMILY]
    cmp     w10, #4
    b.eq    .Lworker_step_eth4
    mov     w10, #0xdd86
    cmp     w9, w10
    b.ne    .Lworker_step_drop
    b       .Lworker_step_mac
.Lworker_step_eth4:
    cmp     w9, #8
    b.ne    .Lworker_step_drop
.Lworker_step_mac:
    add     x0, x20, #6
    add     x1, x19, #K18_NET_WORKER_ST_PEER_MAC
    mov     x2, #6
    bl      .Lworker_bytes_equal
    cbnz    x0, .Lworker_step_drop
    mov     x0, x20
    add     x1, x19, #K18_NET_WORKER_ST_LOCAL_MAC
    mov     x2, #6
    bl      .Lworker_bytes_equal
    cbnz    x0, .Lworker_step_drop
    // Fixed-header parser rejects fragments, unsupported extension headers,
    // bad checksums, truncation, and malformed lengths before TCP sees bytes.
    add     x0, x20, #K18_ETH_HEADER_BYTES
    sub     x1, x21, #K18_ETH_HEADER_BYTES
    add     x2, x19, #K18_NET_WORKER_ST_IP_VIEW
    ldrb    w9, [x19, #K18_NET_WORKER_ST_FAMILY]
    cmp     w9, #6
    b.eq    .Lworker_step_ipv6
    bl      k18_net_ipv4_parse
    b       .Lworker_step_ip_parsed
.Lworker_step_ipv6:
    bl      k18_net_ipv6_parse
.Lworker_step_ip_parsed:
    cbnz    x0, .Lworker_step_drop
    add     x25, x19, #K18_NET_WORKER_ST_IP_VIEW
    ldrb    w9, [x25, #K18_NET_IP_OUT_FAMILY]
    ldrb    w10, [x19, #K18_NET_WORKER_ST_FAMILY]
    cmp     w9, w10
    b.ne    .Lworker_step_drop
    cmp     w10, #4
    b.eq    .Lworker_step_check_mtu
    cmp     w10, #6
    b.ne    .Lworker_step_drop
.Lworker_step_check_mtu:
    ldr     w9, [x25, #K18_NET_IP_OUT_TOTAL]
    ldrh    w10, [x19, #K18_NET_WORKER_ST_MTU]
    cmp     w9, w10
    b.hi    .Lworker_step_drop
.Lworker_step_mtu_ok:
    ldrb    w9, [x25, #K18_NET_IP_OUT_PROTOCOL]
    cmp     w9, #6
    b.ne    .Lworker_step_drop
    add     x0, x25, #K18_NET_IP_OUT_SOURCE
    add     x1, x19, #K18_NET_WORKER_ST_PEER_IP
    ldrb    w9, [x19, #K18_NET_WORKER_ST_FAMILY]
    cmp     w9, #6
    mov     x2, #4
    mov     x10, #16
    csel    x2, x10, x2, eq
    bl      .Lworker_bytes_equal
    cbnz    x0, .Lworker_step_drop
    add     x0, x25, #K18_NET_IP_OUT_DEST
    add     x1, x19, #K18_NET_WORKER_ST_LOCAL_IP
    ldrb    w9, [x19, #K18_NET_WORKER_ST_FAMILY]
    cmp     w9, #6
    mov     x2, #4
    mov     x10, #16
    csel    x2, x10, x2, eq
    bl      .Lworker_bytes_equal
    cbnz    x0, .Lworker_step_drop
    ldr     x1, [x25, #K18_NET_IP_OUT_PAYLOAD]
    add     x2, x19, #K18_NET_WORKER_ST_TCP_VIEW
    mov     x0, x25
    bl      k18_net_tcp_parse
    cbnz    x0, .Lworker_step_drop
    add     x26, x19, #K18_NET_WORKER_ST_TCP_VIEW
    ldrh    w9, [x26, #K18_TCP_OUT_SOURCE_PORT]
    ldrh    w10, [x19, #K18_NET_WORKER_ST_PEER_PORT]
    cmp     w9, w10
    b.ne    .Lworker_step_drop
    ldrh    w9, [x26, #K18_TCP_OUT_DEST_PORT]
    ldrh    w10, [x19, #K18_NET_WORKER_ST_LOCAL_PORT]
    cmp     w9, w10
    b.ne    .Lworker_step_drop
    // Do not acknowledge or advance TCP receive state for additional payload
    // while the application still owns an unread delivery. The peer can
    // retransmit after rx_consume reopens the advertised window.
    ldr     x9, [x19, #K18_NET_WORKER_ST_RX_LEN]
    cbz     x9, .Lworker_step_rx_available
    ldr     x10, [x26, #K18_TCP_OUT_PAYLOAD_LENGTH]
    cbnz    x10, .Lworker_step_drop
.Lworker_step_rx_available:
    // Any pre-existing payload can only be emitted as a retransmission.
    // Check its configured-MTU fit before TCP input changes ACK/state fields.
    add     x10, x19, #K18_NET_WORKER_ST_CONN
    ldr     w11, [x10, #K18_TCP_CONN_ST_TX_FLAGS]
    cbz     w11, .Lworker_step_mtu_preflight_done
    ldr     w11, [x10, #K18_TCP_CONN_ST_TX_LEN]
    uxtw    x11, w11
    ldrb    w12, [x19, #K18_NET_WORKER_ST_FAMILY]
    cmp     w12, #6
    mov     x12, #40
    mov     x13, #60
    csel    x12, x13, x12, eq
    add     x11, x11, x12
    ldrh    w12, [x19, #K18_NET_WORKER_ST_MTU]
    cmp     x11, x12
    b.hi    .Lworker_step_mtu_error
.Lworker_step_mtu_preflight_done:
    add     x0, x19, #K18_NET_WORKER_ST_CONN
    mov     x1, x26
    mov     x2, x22
    bl      k18_tcp_conn_input
    cbnz    x0, .Lworker_step_drop
    add     x25, x19, #K18_NET_WORKER_ST_CONN
    ldr     w9, [x25, #K18_TCP_CONN_ST_ACTION]
    cmp     w9, #K18_TCP_CONN_ACTION_SEND
    b.ne    .Lworker_step_no_output
    // Stabilize delivered bytes before the dispatcher releases the ingress
    // slab; the exposed pointer now remains within this client context.
    ldr     x9, [x25, #K18_TCP_CONN_ST_DELIVER_LEN]
    cbz     x9, .Lworker_step_build
    cmp     x9, #K18_NET_WORKER_RX_BYTES
    b.hi    .Lworker_step_tcp
    ldr     x10, [x25, #K18_TCP_CONN_ST_DELIVER_DATA]
    cbz     x10, .Lworker_step_tcp
    add     x11, x19, #K18_NET_WORKER_ST_RX_DATA
    mov     x12, xzr
4:
    cmp     x12, x9
    b.hs    5f
    ldrb    w13, [x10, x12]
    strb    w13, [x11, x12]
    add     x12, x12, #1
    b       4b
5:
    str     x9, [x19, #K18_NET_WORKER_ST_RX_LEN]
    str     x11, [x25, #K18_TCP_CONN_ST_DELIVER_DATA]
.Lworker_step_build:
    mov     x0, x19
    mov     x1, x23
    mov     x2, x24
    bl      .Lworker_emit_action
.Lworker_step_built:
    cmp     x0, #K18_NET_WORKER_MTU
    b.eq    .Lworker_step_return
    cbnz    x0, .Lworker_step_tcp
    mov     x1, x1
    mov     x0, #K18_NET_WORKER_OK
    b       .Lworker_step_return
.Lworker_step_no_output:
    mov     x0, #K18_NET_WORKER_OK
    mov     x1, xzr
    b       .Lworker_step_return
.Lworker_step_drop:
    mov     x0, #K18_NET_WORKER_DROP
    mov     x1, xzr
    b       .Lworker_step_return
.Lworker_step_mtu_error:
    mov     x0, #K18_NET_WORKER_MTU
    mov     x1, xzr
    b       .Lworker_step_return
.Lworker_step_capacity:
    mov     x0, #K18_NET_WORKER_CAPACITY
    mov     x1, xzr
    b       .Lworker_step_return
.Lworker_step_tcp:
    mov     x0, #K18_NET_WORKER_TCP
    mov     x1, xzr
    b       .Lworker_step_return
.Lworker_step_state:
    mov     x0, #K18_NET_WORKER_STATE
    mov     x1, xzr
    b       .Lworker_step_return
.Lworker_step_argument:
    mov     x0, #K18_NET_WORKER_ARGUMENT
    mov     x1, xzr
.Lworker_step_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.size k18_net_service_worker_step, .-k18_net_service_worker_step

// Build one already-published TCP action using only the per-client context.
// x0=worker state,x1=frame output,x2=capacity -> x0=status,x1=frame bytes.
.type .Lworker_emit_action,%function
.Lworker_emit_action:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    add     x22, x19, #K18_NET_WORKER_ST_CONN
    ldr     w9, [x22, #K18_TCP_CONN_ST_ACTION]
    cmp     w9, #K18_TCP_CONN_ACTION_SEND
    b.eq    .Lemit_send
    cmp     w9, #K18_TCP_CONN_ACTION_CLOSED
    b.eq    .Lemit_closed
    mov     x0, #K18_NET_WORKER_OK
    mov     x1, xzr
    b       .Lemit_return
.Lemit_send:
    ldr     x9, [x22, #K18_TCP_CONN_ST_ACTION_LEN]
    ldrb    w10, [x19, #K18_NET_WORKER_ST_FAMILY]
    cmp     w10, #6
    mov     x10, #40
    mov     x11, #60
    csel    x10, x11, x10, eq
    add     x9, x9, x10
    ldrh    w10, [x19, #K18_NET_WORKER_ST_MTU]
    cmp     x9, x10
    b.hi    .Lemit_mtu
    add     x23, x19, #K18_NET_WORKER_ST_TCP_ARGS
    add     x24, x19, #K18_NET_WORKER_ST_FRAME_ADDR
    stp     xzr, xzr, [x23]
    str     xzr, [x23, #16]
    stp     xzr, xzr, [x24]
    stp     xzr, xzr, [x24, #16]
    stp     xzr, xzr, [x24, #32]
    ldrh    w9, [x19, #K18_NET_WORKER_ST_LOCAL_PORT]
    strh    w9, [x23, #K18_TCP_BUILD_SOURCE_PORT]
    ldrh    w9, [x19, #K18_NET_WORKER_ST_PEER_PORT]
    strh    w9, [x23, #K18_TCP_BUILD_DEST_PORT]
    ldr     w9, [x22, #K18_TCP_CONN_ST_ACTION_SEQ]
    str     w9, [x23, #K18_TCP_BUILD_SEQUENCE]
    ldr     w9, [x22, #K18_TCP_CONN_ST_ACTION_ACK]
    str     w9, [x23, #K18_TCP_BUILD_ACK_NUMBER]
    ldrh    w9, [x22, #K18_TCP_CONN_ST_ACTION_FLAGS]
    strh    w9, [x23, #K18_TCP_BUILD_FLAGS]
    ldr     x9, [x19, #K18_NET_WORKER_ST_RX_LEN]
    cbnz    x9, .Lemit_zero_window
    mov     w9, #K18_NET_WORKER_RX_BYTES
    b       .Lemit_set_window
.Lemit_zero_window:
    mov     w9, wzr
.Lemit_set_window:
    strh    w9, [x23, #K18_TCP_BUILD_WINDOW]
    add     x9, x19, #K18_NET_WORKER_ST_LOCAL_MAC
    add     x10, x24, #K18_TCP_FRAME_ADDR_SRC_MAC
    mov     x11, #6
1:
    ldrb    w12, [x9], #1
    strb    w12, [x10], #1
    subs    x11, x11, #1
    b.ne    1b
    add     x9, x19, #K18_NET_WORKER_ST_PEER_MAC
    add     x10, x24, #K18_TCP_FRAME_ADDR_DST_MAC
    mov     x11, #6
2:
    ldrb    w12, [x9], #1
    strb    w12, [x10], #1
    subs    x11, x11, #1
    b.ne    2b
    ldrb    w9, [x19, #K18_NET_WORKER_ST_FAMILY]
#if K18_IPV6_SERVICE
    cmp     w9, #6
    b.eq    .Lemit_ipv6
#endif
    add     x9, x19, #K18_NET_WORKER_ST_LOCAL_IP
    add     x10, x24, #K18_TCP_FRAME_ADDR_SRC_IP
    mov     x11, #4
3:
    ldrb    w12, [x9], #1
    strb    w12, [x10], #1
    subs    x11, x11, #1
    b.ne    3b
    add     x9, x19, #K18_NET_WORKER_ST_PEER_IP
    add     x10, x24, #K18_TCP_FRAME_ADDR_DST_IP
    mov     x11, #4
4:
    ldrb    w12, [x9], #1
    strb    w12, [x10], #1
    subs    x11, x11, #1
    b.ne    4b
    mov     w9, #64
    strb    w9, [x24, #K18_TCP_FRAME_ADDR_TTL]
    mov     x0, x24
    mov     x1, x23
    ldr     x2, [x22, #K18_TCP_CONN_ST_ACTION_DATA]
    ldr     x3, [x22, #K18_TCP_CONN_ST_ACTION_LEN]
    mov     x4, x20
    mov     x5, x21
    add     x6, x19, #K18_NET_WORKER_ST_SEGMENT
    mov     x7, #K18_NET_WORKER_SEGMENT_BYTES
    bl      k18_net_tcp_frame4_build
    b       .Lemit_built
#if K18_IPV6_SERVICE
.Lemit_ipv6:
    add     x9, x19, #K18_NET_WORKER_ST_LOCAL_IP
    add     x10, x24, #K18_TCP_FRAME6_ADDR_SRC_IP
    mov     x11, #16
5:
    ldrb    w12, [x9], #1
    strb    w12, [x10], #1
    subs    x11, x11, #1
    b.ne    5b
    add     x9, x19, #K18_NET_WORKER_ST_PEER_IP
    add     x10, x24, #K18_TCP_FRAME6_ADDR_DST_IP
    mov     x11, #16
6:
    ldrb    w12, [x9], #1
    strb    w12, [x10], #1
    subs    x11, x11, #1
    b.ne    6b
    mov     w9, #64
    strb    w9, [x24, #K18_TCP_FRAME6_ADDR_HOP_LIMIT]
    ldrh    w9, [x19, #K18_NET_WORKER_ST_MTU]
    strh    w9, [x24, #K18_TCP_FRAME6_ADDR_MTU]
    mov     x0, x24
    mov     x1, x23
    ldr     x2, [x22, #K18_TCP_CONN_ST_ACTION_DATA]
    ldr     x3, [x22, #K18_TCP_CONN_ST_ACTION_LEN]
    mov     x4, x20
    mov     x5, x21
    add     x6, x19, #K18_NET_WORKER_ST_SEGMENT
    mov     x7, #K18_NET_WORKER_SEGMENT_BYTES
    bl      k18_net_tcp_frame6_build
#endif
.Lemit_built:
    cbnz    x0, .Lemit_tcp
    ldr     x9, [x19, #K18_NET_WORKER_ST_RX_LEN]
    cbnz    x9, 1f
    str     xzr, [x19, #K18_NET_WORKER_ST_WINDOW_UPDATE_PENDING]
1:
    mov     x0, #K18_NET_WORKER_OK
    b       .Lemit_return
.Lemit_closed:
    mov     x0, #K18_NET_WORKER_CLOSED
    mov     x1, xzr
    b       .Lemit_return
.Lemit_mtu:
    mov     x0, #K18_NET_WORKER_MTU
    mov     x1, xzr
    b       .Lemit_return
.Lemit_tcp:
    mov     x0, #K18_NET_WORKER_TCP
    mov     x1, xzr
.Lemit_return:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.size .Lworker_emit_action, .-.Lworker_emit_action

// Validate the shared worker/output spans before an API can mutate TCP state.
// x0=state,x1=output,x2=capacity -> x0=status.
.type .Lworker_validate_output,%function
.Lworker_validate_output:
    cbz     x0, .Lvalidate_argument
    tst     x0, #15
    b.ne    .Lvalidate_argument
    cbz     x1, .Lvalidate_argument
    tst     x1, #7
    b.ne    .Lvalidate_argument
    cmp     x2, #K18_NET_WORKER_MAX_FRAME
    b.lo    .Lvalidate_capacity
    adds    x9, x0, #K18_NET_WORKER_STATE_BYTES
    b.cs    .Lvalidate_argument
    adds    x10, x1, #K18_NET_WORKER_MAX_FRAME
    b.cs    .Lvalidate_argument
    cmp     x1, x9
    b.hs    1f
    cmp     x0, x10
    b.lo    .Lvalidate_argument
1:
    ldr     x9, [x0, #K18_NET_WORKER_ST_MAGIC]
    ldr     x10, =K18_NET_WORKER_MAGIC
    cmp     x9, x10
    b.ne    .Lvalidate_state
    ldr     w9, [x0, #K18_NET_WORKER_ST_VERSION]
    cmp     w9, #K18_NET_WORKER_VERSION
    b.ne    .Lvalidate_state
    ldr     w9, [x0, #K18_NET_WORKER_ST_STATUS]
    cmp     w9, #K18_NET_WORKER_OK
    b.ne    .Lvalidate_state
    mov     x0, #K18_NET_WORKER_OK
    ret
.Lvalidate_argument:
    mov     x0, #K18_NET_WORKER_ARGUMENT
    ret
.Lvalidate_capacity:
    mov     x0, #K18_NET_WORKER_CAPACITY
    ret
.Lvalidate_state:
    mov     x0, #K18_NET_WORKER_STATE
    ret
.size .Lworker_validate_output, .-.Lworker_validate_output

// Queue and build one outbound TLS/application segment.
.global k18_net_service_worker_queue_output
.type k18_net_service_worker_queue_output,%function
k18_net_service_worker_queue_output:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, x5
    cbz     x20, .Lqueue_output_argument
    cbz     x21, .Lqueue_output_argument
    cmp     x21, #K18_TCP_CONN_MAX_TX_BYTES
    b.hi    .Lqueue_output_argument
    adds    x9, x20, x21
    b.cs    .Lqueue_output_argument
    mov     x0, x19
    mov     x1, x23
    mov     x2, x24
    bl      .Lworker_validate_output
    cbz     x0, 1f
    mov     x1, xzr
    b       .Lqueue_output_return
1:
    adds    x9, x20, x21
    b.cs    .Lqueue_output_argument
    adds    x10, x19, #K18_NET_WORKER_STATE_BYTES
    b.cs    .Lqueue_output_argument
    cmp     x20, x10
    b.hs    1f
    cmp     x19, x9
    b.lo    .Lqueue_output_argument
1:
    add     x11, x23, #K18_NET_WORKER_MAX_FRAME
    cmp     x20, x11
    b.hs    2f
    cmp     x23, x9
    b.lo    .Lqueue_output_argument
2:
    // Reject the common outstanding-segment case before conn_queue's
    // per-call action reset, preserving both action and transmit state.
    add     x10, x19, #K18_NET_WORKER_ST_CONN
    ldr     w11, [x10, #K18_TCP_CONN_ST_TX_FLAGS]
    cbnz    w11, .Lqueue_output_busy
    ldrb    w10, [x19, #K18_NET_WORKER_ST_FAMILY]
    cmp     w10, #6
    mov     x10, #40
    mov     x11, #60
    csel    x10, x11, x10, eq
    add     x10, x21, x10
    ldrh    w11, [x19, #K18_NET_WORKER_ST_MTU]
    cmp     x10, x11
    b.hi    .Lqueue_output_mtu
    add     x0, x19, #K18_NET_WORKER_ST_CONN
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      k18_tcp_conn_queue
    cbz     x0, .Lqueue_output_emit
    cmp     x0, #K18_TCP_CONN_ERR_CAPACITY
    b.eq    .Lqueue_output_busy
    mov     x0, #K18_NET_WORKER_TCP
    mov     x1, xzr
    b       .Lqueue_output_return
.Lqueue_output_emit:
    mov     x0, x19
    mov     x1, x23
    mov     x2, x24
    bl      .Lworker_emit_action
    b       .Lqueue_output_return
.Lqueue_output_argument:
    mov     x0, #K18_NET_WORKER_ARGUMENT
    mov     x1, xzr
    b       .Lqueue_output_return
.Lqueue_output_busy:
    mov     x0, #K18_NET_WORKER_BUSY
    mov     x1, xzr
    b       .Lqueue_output_return
.Lqueue_output_mtu:
    mov     x0, #K18_NET_WORKER_MTU
    mov     x1, xzr
.Lqueue_output_return:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.size k18_net_service_worker_queue_output, .-k18_net_service_worker_queue_output

// Close an established connection only after the application confirms its
// final output is drained. An outstanding TCP segment or unread RX delivery
// returns BUSY without mutating the connection.
.global k18_net_service_worker_close
.type k18_net_service_worker_close,%function
k18_net_service_worker_close:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    bl      .Lworker_validate_output
    cbnz    x0, .Lworker_close_return
    ldr     x9, [x19, #K18_NET_WORKER_ST_RX_LEN]
    cbnz    x9, .Lworker_close_busy
    add     x23, x19, #K18_NET_WORKER_ST_CONN
    ldr     w9, [x23, #K18_TCP_CONN_ST_SND_UNA]
    ldr     w10, [x23, #K18_TCP_CONN_ST_SND_NXT]
    cmp     w9, w10
    b.ne    .Lworker_close_busy
    ldr     w9, [x23, #K18_TCP_CONN_ST_TX_FLAGS]
    cbnz    w9, .Lworker_close_busy
    mov     x0, x23
    mov     x1, x20
    bl      k18_tcp_conn_close
    cmp     x0, #K18_TCP_CONN_ERR_CAPACITY
    b.eq    .Lworker_close_busy
    cbnz    x0, .Lworker_close_tcp
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    bl      .Lworker_emit_action
    b       .Lworker_close_return
.Lworker_close_busy:
    mov     x0, #K18_NET_WORKER_BUSY
    mov     x1, xzr
    b       .Lworker_close_return
.Lworker_close_tcp:
    mov     x0, #K18_NET_WORKER_TCP
    mov     x1, xzr
.Lworker_close_return:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.size k18_net_service_worker_close, .-k18_net_service_worker_close

// Poll one connection for a bounded retransmission/timer action.
.global k18_net_service_worker_poll
.type k18_net_service_worker_poll,%function
k18_net_service_worker_poll:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    bl      .Lworker_validate_output
    cbz     x0, 1f
    mov     x1, xzr
    b       .Lpoll_return
1:
    add     x23, x19, #K18_NET_WORKER_ST_CONN
    ldr     w9, [x23, #K18_TCP_CONN_ST_TX_FLAGS]
    cbz     w9, .Lpoll_mtu_preflight_done
    ldr     w9, [x23, #K18_TCP_CONN_ST_TX_LEN]
    uxtw    x9, w9
    ldrb    w10, [x19, #K18_NET_WORKER_ST_FAMILY]
    cmp     w10, #6
    mov     x10, #40
    mov     x11, #60
    csel    x10, x11, x10, eq
    add     x9, x9, x10
    ldrh    w10, [x19, #K18_NET_WORKER_ST_MTU]
    cmp     x9, x10
    b.hi    .Lpoll_mtu
.Lpoll_mtu_preflight_done:
    add     x0, x19, #K18_NET_WORKER_ST_CONN
    mov     x1, x20
    bl      k18_tcp_conn_poll
    cbnz    x0, .Lpoll_tcp
    ldr     w9, [x23, #K18_TCP_CONN_ST_ACTION]
    cmp     w9, #K18_TCP_CONN_ACTION_CLOSED
    b.eq    .Lpoll_closed
    cmp     w9, #K18_TCP_CONN_ACTION_SEND
    b.ne    .Lpoll_empty
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    bl      .Lworker_emit_action
    b       .Lpoll_return
.Lpoll_empty:
    ldr     x9, [x19, #K18_NET_WORKER_ST_WINDOW_UPDATE_PENDING]
    cbz     x9, 1f
    // Emit a pure ACK with the current sequence numbers and reopened window.
    // The peer may be waiting at a zero window with no input to trigger an ACK.
    mov     w9, #K18_TCP_CONN_ACTION_SEND
    str     w9, [x23, #K18_TCP_CONN_ST_ACTION]
    mov     w9, #K18_TCP_FLAG_ACK
    str     w9, [x23, #K18_TCP_CONN_ST_ACTION_FLAGS]
    ldr     w9, [x23, #K18_TCP_CONN_ST_SND_NXT]
    str     w9, [x23, #K18_TCP_CONN_ST_ACTION_SEQ]
    ldr     w9, [x23, #K18_TCP_CONN_ST_RCV_NXT]
    str     w9, [x23, #K18_TCP_CONN_ST_ACTION_ACK]
    str     xzr, [x23, #K18_TCP_CONN_ST_ACTION_DATA]
    str     xzr, [x23, #K18_TCP_CONN_ST_ACTION_LEN]
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    bl      .Lworker_emit_action
    b       .Lpoll_return
1:
    mov     x0, #K18_NET_WORKER_OK
    mov     x1, xzr
    b       .Lpoll_return
.Lpoll_closed:
    mov     x0, #K18_NET_WORKER_CLOSED
    mov     x1, xzr
    b       .Lpoll_return
.Lpoll_tcp:
    mov     x0, #K18_NET_WORKER_TCP
    mov     x1, xzr
    b       .Lpoll_return
.Lpoll_mtu:
    mov     x0, #K18_NET_WORKER_MTU
    mov     x1, xzr
.Lpoll_return:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.size k18_net_service_worker_poll, .-k18_net_service_worker_poll

.type .Lworker_mac_valid,%function
.Lworker_mac_valid:
    ldrb    w9, [x0]
    tst     w9, #1
    b.ne    2f
    mov     x2, xzr
1:
    ldrb    w9, [x0], #1
    orr     x2, x2, x9
    subs    x1, x1, #1
    b.ne    1b
    cbz     x2, 2f
    mov     x0, xzr
    ret
2:
    mov     x0, #1
    ret

.type .Lworker_bytes_equal,%function
.Lworker_bytes_equal:
1:
    cbz     x2, 2f
    ldrb    w9, [x0], #1
    ldrb    w10, [x1], #1
    cmp     w9, w10
    b.ne    3f
    subs    x2, x2, #1
    b       1b
2:
    mov     x0, xzr
    ret
3:
    mov     x0, #1
    ret

.section .note.GNU-stack,"",%progbits
