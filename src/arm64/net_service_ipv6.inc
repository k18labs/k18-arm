// SPDX-License-Identifier: Apache-2.0
// Private dual-stack extension of the single-owner TCP service.
.equ SVC6_TX_DAD,           1
.equ SVC6_TX_CONTROL,       2
.equ SVC6_TX_TCP,           3
.equ SVC6_PEER_ADDRESS,     8
.equ SVC6_LOCAL_ADDRESS,   24
.equ SVC6_PEER_HOP,        40
.equ SVC6_PEER_ROUTER_MAC, 56
.equ SVC6_PATH_HOP,        64
.equ SVC6_PATH_ROUTER_MAC, 80
.equ SVC6_PATH_MAC,        88
.equ SVC6_PATH_CUTOFF,     96
.equ SVC6_SNAPSHOT,       104
.equ SVC6_FRAME_ADDR,     144
.equ SVC6_TX_CUTOFF,      192
.equ SVC6_TX_ADDRESS,     200
.equ SVC6_ICMP_OUT,      216
.equ SVC6_ND_VIEW,       296
.equ SVC6_ND_TARGET,     360
.equ SVC6_ND_MAC,        376
.equ SVC6_ND_PAYLOAD,    384
.equ SVC6_ND_FRAME,      416
.equ SVC6_TX_ROUTER,     512
.equ SVC6_TX_ROUTER_MAC, 528
.equ SVC6_CONTROL,       544
.equ SVC6_BYTES,         SVC6_CONTROL + K18_IPV6_CONTROL_BYTES

.macro svc6_runtime reg
    adrp    \reg, k18_net_runtime_state
    add     \reg, \reg, :lo12:k18_net_runtime_state
.endm

// x0 = IPv4-compatible service state.
.Lsvc6_init:
    svc6_state x9
    add     x10, x9, #SVC6_BYTES
1:
    stp     xzr, xzr, [x9], #16
    cmp     x9, x10
    b.lo    1b
    ldr     w1, [x0, #K18_NET_SERVICE_ST_TICK_HZ]
    add     x2, x0, #K18_NET_SERVICE_ST_LOCAL_MAC
    svc6_state x9
    add     x0, x9, #SVC6_CONTROL
    b       k18_net_ipv6_control_init

// Select the on-link next hop for x0=peer. Populate the scratch snapshot,
// next hop, pinned router MAC (zero on-link), and earliest address/route
// cutoff. x0 returns a runtime submit status, x1 the fresh counter sample.
.Lsvc6_path:
    stp     x19, x20, [sp, #-32]!
    stp     x21, x30, [sp, #16]
    mov     x19, x0
    svc6_state x20
    bl      k18_clock_read
    mov     x21, x0
    mov     x1, x0
    add     x0, x20, #SVC6_CONTROL
    add     x2, x20, #SVC6_SNAPSHOT
    bl      k18_net_ipv6_control_snapshot
    cmp     x0, #K18_IPV6_CONTROL_READY
    b.ne    .Lsvc6_path_deferred
    ldp     x9, x10, [x19]
    orr     x11, x9, x10
    cbz     x11, .Lsvc6_path_deferred
    and     w11, w9, #0xff
    cmp     w11, #0xff
    b.eq    .Lsvc6_path_deferred
    ldp     x11, x12, [x20, #SVC6_SNAPSHOT + K18_IPV6_SNAPSHOT_ADDRESS]
    cmp     x9, x11
    b.eq    .Lsvc6_path_same_prefix
    mov     w11, #0xc0ff
    and     w11, w9, w11
    mov     w12, #0x80fe                 // fe80::/10 is link-local.
    cmp     w11, w12
    b.eq    .Lsvc6_path_on_link
    // Only supported unicast prefixes use the selected default router.
    and     w11, w9, #0xe0
    cmp     w11, #0x20
    b.eq    .Lsvc6_path_router
    and     w11, w9, #0xfe
    cmp     w11, #0xfc
    b.ne    .Lsvc6_path_deferred
.Lsvc6_path_router:
    ldr     x11, [x20, #SVC6_SNAPSHOT + K18_IPV6_SNAPSHOT_FLAGS]
    tbz     x11, #1, .Lsvc6_path_deferred
    ldp     x9, x10, [x20, #SVC6_SNAPSHOT + K18_IPV6_SNAPSHOT_ROUTER]
    sub     x11, x2, x1
    cmp     x11, #0
    csel    x1, x2, x1, lt
    b       .Lsvc6_path_publish
.Lsvc6_path_same_prefix:
    cmp     x10, x12                     // Reject the local source.
    b.eq    .Lsvc6_path_deferred
    cbz     x10, .Lsvc6_path_deferred    // Subnet-router anycast.
.Lsvc6_path_on_link:
    mov     x3, xzr
.Lsvc6_path_publish:
    stp     x9, x10, [x20, #SVC6_PATH_HOP]
    str     x3, [x20, #SVC6_PATH_ROUTER_MAC]
    str     x1, [x20, #SVC6_PATH_CUTOFF]
    mov     x0, xzr
    b       .Lsvc6_path_return
.Lsvc6_path_deferred:
    mov     x0, #K18_NETRT_TX_DEFERRED
.Lsvc6_path_return:
    mov     x1, x21
    ldp     x21, x30, [sp, #16]
    ldp     x19, x20, [sp], #32
    ret

// Resolve the already selected next hop. Off-link data requires both a live
// neighbor entry and the exact pinned router MAC. Include reachability in
// the final publication deadline, so a stale cache entry never carries data.
.Lsvc6_lookup:
    stp     x19, x30, [sp, #-16]!
    svc6_state x19
    mov     x2, x1
    add     x0, x19, #SVC6_CONTROL
    add     x1, x19, #SVC6_PATH_HOP
    add     x3, x19, #SVC6_PATH_MAC
    bl      k18_net_ipv6_control_lookup
    cmp     x0, #K18_IPV6_CONTROL_READY
    b.ne    .Lsvc6_lookup_busy
    ldr     x9, [x19, #SVC6_PATH_ROUTER_MAC]
    cbz     x9, 1f
    ldr     x10, [x19, #SVC6_PATH_MAC]
    cmp     x9, x10
    b.ne    .Lsvc6_lookup_busy
1:
    ldr     x9, [x19, #SVC6_PATH_CUTOFF]
    sub     x10, x1, x9
    cmp     x10, #0
    csel    x9, x1, x9, lt
    str     x9, [x19, #SVC6_PATH_CUTOFF]
    mov     x0, xzr
    b       2f
.Lsvc6_lookup_busy:
    mov     x0, #K18_NETRT_ERR_BUSY
2:
    ldp     x19, x30, [sp], #16
    ret

// Check the saved connection source and next-hop identity using a fresh
// snapshot. Return the path status and clock sample as for .Lsvc6_path.
.Lsvc6_current_path:
    stp     x19, x30, [sp, #-16]!
    svc6_state x19
    add     x0, x19, #SVC6_PEER_ADDRESS
    bl      .Lsvc6_path
    cbnz    x0, 2f
    ldp     x9, x10, [x19, #SVC6_SNAPSHOT]
    ldp     x11, x12, [x19, #SVC6_LOCAL_ADDRESS]
    cmp     x9, x11
    ccmp    x10, x12, #0, eq
    b.ne    1f
    ldp     x9, x10, [x19, #SVC6_PATH_HOP]
    ldp     x11, x12, [x19, #SVC6_PEER_HOP]
    cmp     x9, x11
    ccmp    x10, x12, #0, eq
    ldr     x9, [x19, #SVC6_PATH_ROUTER_MAC]
    ldr     x10, [x19, #SVC6_PEER_ROUTER_MAC]
    ccmp    x9, x10, #0, eq
    b.eq    2f
1:
    mov     x0, #K18_NETRT_TX_DEFERRED
2:
    ldp     x19, x30, [sp], #16
    ret

// x0=service, x1-x7=TCP builder arguments. The submit wrapper sets the
// actual destination Ethernet address after checking reachability again.
.Lsvc6_build_tcp:
    svc6_state x9
    add     x10, x9, #SVC6_FRAME_ADDR
    ldr     w11, [x0, #K18_NET_SERVICE_ST_LOCAL_MAC]
    ldrh    w12, [x0, #K18_NET_SERVICE_ST_LOCAL_MAC + 4]
    str     w11, [x10]
    strh    w12, [x10, #4]
    ldr     w11, [x0, #K18_NET_SERVICE_ST_REMOTE_MAC]
    ldrh    w12, [x0, #K18_NET_SERVICE_ST_REMOTE_MAC + 4]
    strh    w11, [x10, #6]
    lsr     w11, w11, #16
    strh    w11, [x10, #8]
    strh    w12, [x10, #10]
    ldp     x11, x12, [x9, #SVC6_LOCAL_ADDRESS]
    str     w11, [x10, #K18_TCP_FRAME6_ADDR_SRC_IP]
    lsr     x11, x11, #32
    str     w11, [x10, #K18_TCP_FRAME6_ADDR_SRC_IP + 4]
    str     w12, [x10, #K18_TCP_FRAME6_ADDR_SRC_IP + 8]
    lsr     x12, x12, #32
    str     w12, [x10, #K18_TCP_FRAME6_ADDR_SRC_IP + 12]
    ldp     x11, x12, [x9, #SVC6_PEER_ADDRESS]
    str     w11, [x10, #K18_TCP_FRAME6_ADDR_DST_IP]
    lsr     x11, x11, #32
    str     w11, [x10, #K18_TCP_FRAME6_ADDR_DST_IP + 4]
    str     w12, [x10, #K18_TCP_FRAME6_ADDR_DST_IP + 8]
    lsr     x12, x12, #32
    str     w12, [x10, #K18_TCP_FRAME6_ADDR_DST_IP + 12]
    mov     w11, #64
    movk    w11, #1280, lsl #16
    str     w11, [x10, #K18_TCP_FRAME6_ADDR_HOP_LIMIT]
    mov     x0, x10
    b       k18_net_tcp_frame6_build

// Same arguments/statuses as runtime TX submit. A shared ring deadline
// covers any time spent copying and preparing the descriptor.
.Lsvc_submit_tcp:
    svc6_state x9
    ldrb    w10, [x9, #SVC6_TX_KIND]
    cbnz    w10, .Lsvc6_submit_busy
    ldrb    w10, [x9, #SVC6_FAMILY]
    cmp     w10, #6
    b.ne    k18_net_runtime_tx_submit
    stp     x19, x20, [sp, #-48]!
    stp     x21, x22, [sp, #16]
    str     x30, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    bl      .Lsvc6_current_path
    cbnz    x0, .Lsvc6_submit_return
    bl      .Lsvc6_lookup
    cbnz    x0, .Lsvc6_submit_return
    svc6_state x9
    ldr     w10, [x9, #SVC6_PATH_MAC]
    ldrh    w11, [x9, #SVC6_PATH_MAC + 4]
    adrp    x12, k18_net_service_state
    add     x12, x12, :lo12:k18_net_service_state
    ldr     w13, [x12, #K18_NET_SERVICE_ST_REMOTE_MAC]
    ldrh    w14, [x12, #K18_NET_SERVICE_ST_REMOTE_MAC + 4]
    cmp     w10, w13
    ccmp    w11, w14, #0, eq
    b.ne    .Lsvc6_submit_peer_changed
    str     w10, [x20]
    strh    w11, [x20, #4]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    add     x4, x9, #SVC6_PATH_CUTOFF
    bl      k18_net_runtime_tx_submit_before
    cbnz    x0, .Lsvc6_submit_return
    svc6_state x9
    mov     x0, #SVC6_TX_TCP
    add     x1, x9, #SVC6_LOCAL_ADDRESS
    bl      .Lsvc6_commit_authority
    b       .Lsvc6_submit_return
.Lsvc6_submit_peer_changed:
    mov     x0, #K18_NETRT_TX_DEFERRED
.Lsvc6_submit_return:
    ldr     x30, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #48
    ret
.Lsvc6_submit_busy:
    mov     x0, #K18_NETRT_ERR_BUSY
    ret

// Freeze the source (tentative target for DAD), optional router identity,
// and publication cutoff independently of parser and connection scratch.
// x0=TX kind, x1=address. Returns runtime OK.
.Lsvc6_commit_authority:
    svc6_state x9
    ldp     x10, x11, [x1]
    stp     x10, x11, [x9, #SVC6_TX_ADDRESS]
    ldr     x10, [x9, #SVC6_PATH_CUTOFF]
    str     x10, [x9, #SVC6_TX_CUTOFF]
    ldp     x10, x11, [x9, #SVC6_PATH_HOP]
    add     x12, x9, #SVC6_TX_ROUTER
    stp     x10, x11, [x12]
    ldr     x10, [x9, #SVC6_PATH_ROUTER_MAC]
    str     x10, [x9, #SVC6_TX_ROUTER_MAC]
    strb    w0, [x9, #SVC6_TX_KIND]
    mov     x0, xzr
    ret

// Dispose of a lost IPv6 peer while keeping the IPv4 listener usable.
.Lsvc6_end:
    stp     x19, x30, [sp, #-16]!
    mov     x19, x0
    bl      .Lsvc_mark_ended
    str     xzr, [x19, #K18_NET_SERVICE_ST_RX_LEN]
    str     xzr, [x19, #K18_NET_SERVICE_ST_TX_PENDING_LEN]
    str     xzr, [x19, #K18_NET_SERVICE_ST_TX_PENDING_DEADLINE]
    str     xzr, [x19, #K18_NET_SERVICE_ST_WINDOW_REOPEN_PENDING]
    add     x9, x19, #K18_NET_SERVICE_ST_RX_DATA
    add     x10, x9, #K18_NET_SERVICE_MAX_DATA
1:
    stp     xzr, xzr, [x9], #16
    cmp     x9, x10
    b.lo    1b
    mov     x0, x19
    bl      .Lsvc_reset_conn
    cbz     x0, 2f
    mov     w9, #K18_NET_SERVICE_FAILED
    str     w9, [x19, #K18_NET_SERVICE_ST_STATUS]
    str     w0, [x19, #K18_NET_SERVICE_ST_ERROR]
2:
    ldp     x19, x30, [sp], #16
    ret

.Lsvc_step_ipv6_expired:
    mov     x0, x19
    bl      .Lsvc6_end
    b       .Lsvc_step_return

// Observe the exact device-owned TX before DHCP or TCP may use the slot.
// Start the DAD wait only when its offered address is still tentative and
// the device's valid completion has returned the page to the service.
.Lsvc6_before_step:
    stp     x19, x20, [sp, #-48]!
    stp     x21, x22, [sp, #16]
    str     x30, [sp, #32]
    mov     x19, x0
    svc6_state x20
    ldrb    w21, [x20, #SVC6_TX_KIND]
    cbz     w21, .Lsvc6_check_peer_path
    svc6_runtime x0
    ldr     x1, [x19, #K18_NET_SERVICE_ST_NOW]
    bl      k18_net_runtime_tx_ready
    cmp     x0, #K18_NETRT_ERR_BUSY
    b.eq    .Lsvc6_tx_still_owned
    cbnz    x0, .Lsvc6_fault
    strb    wzr, [x20, #SVC6_TX_KIND]
    cmp     w21, #SVC6_TX_DAD
    b.ne    .Lsvc6_check_peer_path
    bl      k18_clock_read
    mov     x22, x0
    mov     x1, x0
    add     x0, x20, #SVC6_CONTROL
    bl      k18_net_ipv6_control_local
    cmp     x0, #K18_IPV6_CONTROL_PENDING
    b.ne    .Lsvc6_check_peer_path
    ldp     x9, x10, [x20, #SVC6_TX_ADDRESS]
    cmp     x9, x1
    ccmp    x10, x2, #0, eq
    b.ne    .Lsvc6_check_peer_path
    add     x0, x20, #SVC6_CONTROL
    mov     x1, x22
    bl      k18_net_ipv6_control_dad_sent
    b       .Lsvc6_check_peer_path
.Lsvc6_tx_still_owned:
    bl      k18_clock_read
    mov     x22, x0
    mov     x1, x0
    add     x0, x20, #SVC6_CONTROL
    bl      k18_net_ipv6_control_local
    cmp     w21, #SVC6_TX_DAD
    mov     w9, #K18_IPV6_CONTROL_PENDING
    mov     w10, #K18_IPV6_CONTROL_READY
    csel    w9, w9, w10, eq
    cmp     w0, w9
    b.ne    .Lsvc6_route_lost_owned
    ldp     x9, x10, [x20, #SVC6_TX_ADDRESS]
    cmp     x9, x1
    ccmp    x10, x2, #0, eq
    b.ne    .Lsvc6_route_lost_owned
    // Never extend a stalled descriptor beyond the original authorization
    // or one shortened by a later advertisement.
    ldr     x9, [x20, #SVC6_TX_CUTOFF]
    sub     x10, x3, x9
    cmp     x10, #0
    csel    x9, x3, x9, lt
    str     x9, [x20, #SVC6_TX_CUTOFF]
    ldr     x10, [x20, #SVC6_TX_ROUTER_MAC]
    cbz     x10, .Lsvc6_owned_deadline
    mov     x1, x22
    add     x0, x20, #SVC6_CONTROL
    add     x2, x20, #SVC6_SNAPSHOT
    bl      k18_net_ipv6_control_snapshot
    cmp     x0, #K18_IPV6_CONTROL_READY
    b.ne    .Lsvc6_route_lost_owned
    ldr     x10, [x20, #SVC6_SNAPSHOT + K18_IPV6_SNAPSHOT_FLAGS]
    tbz     x10, #1, .Lsvc6_route_lost_owned
    ldr     x10, [x20, #SVC6_TX_ROUTER_MAC]
    cmp     x3, x10
    b.ne    .Lsvc6_route_lost_owned
    add     x9, x20, #SVC6_TX_ROUTER
    ldp     x10, x11, [x9]
    ldp     x12, x13, [x20, #SVC6_SNAPSHOT + K18_IPV6_SNAPSHOT_ROUTER]
    cmp     x10, x12
    ccmp    x11, x13, #0, eq
    b.ne    .Lsvc6_route_lost_owned
    ldr     x9, [x20, #SVC6_TX_CUTOFF]
    sub     x10, x2, x9
    cmp     x10, #0
    csel    x9, x2, x9, lt
    str     x9, [x20, #SVC6_TX_CUTOFF]
.Lsvc6_owned_deadline:
    sub     x9, x22, x9
    tbz     x9, #63, .Lsvc6_route_lost_owned
.Lsvc6_check_peer_path:
    ldrb    w9, [x20, #SVC6_FAMILY]
    cmp     w9, #6
    b.ne    1f
    bl      .Lsvc6_current_path
    cbz     x0, 1f
    mov     x0, x19
    bl      .Lsvc6_end
    b       .Lsvc6_before_return
1:
    mov     x0, xzr
.Lsvc6_before_return:
    ldr     x30, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #48
    ret
.Lsvc6_route_lost_owned:
    mov     x0, #K18_NETRT_ERR_TIMEOUT
.Lsvc6_fault:
    bl      k18_net_runtime_quiesce
    mov     w9, #K18_NET_SERVICE_FAILED
    str     w9, [x19, #K18_NET_SERVICE_ST_STATUS]
    mov     w9, #K18_NET_SERVICE_RUNTIME
    str     w9, [x19, #K18_NET_SERVICE_ST_ERROR]
    mov     x0, #K18_NET_SERVICE_RUNTIME
    b       .Lsvc6_before_return

// RX dispatch runs with the same sole borrowed page as IPv4. The IPv6
// parser validates its fixed header before this code reads byte 7.
.Lsvc_step_ipv6_input:
    // Discard reflected local transmissions before interpreting ND or TCP.
    ldrh    w9, [x19, #K18_NET_SERVICE_ST_ETH + K18_ETH_OUT_SRC]
    ldrh    w10, [x19, #K18_NET_SERVICE_ST_ETH + K18_ETH_OUT_SRC + 2]
    ldrh    w11, [x19, #K18_NET_SERVICE_ST_ETH + K18_ETH_OUT_SRC + 4]
    ldr     w12, [x19, #K18_NET_SERVICE_ST_LOCAL_MAC]
    ldrh    w13, [x19, #K18_NET_SERVICE_ST_LOCAL_MAC + 4]
    orr     w9, w9, w10, lsl #16
    cmp     w9, w12
    ccmp    w11, w13, #0, eq
    b.eq    .Lsvc_step_rearm_drop
    add     x0, x22, #K18_ETH_HEADER_BYTES
    sub     x1, x23, #K18_ETH_HEADER_BYTES
    add     x2, x19, #K18_NET_SERVICE_ST_IP
    bl      k18_net_ipv6_parse
    cbnz    x0, .Lsvc_step_rearm_drop
    ldrb    w9, [x19, #K18_NET_SERVICE_ST_IP + K18_NET_IP_OUT_PROTOCOL]
    cmp     w9, #58
    b.eq    .Lsvc_step_ipv6_nd_input
    cmp     w9, #6
    b.ne    .Lsvc_step_rearm_drop
    ldr     x9, [x19, #K18_NET_SERVICE_ST_TX_PENDING_LEN]
    cbnz    x9, .Lsvc_step_rearm_drop
    bl      .Lsvc6_local_mac_matches
    cbnz    x0, .Lsvc_step_rearm_drop
    add     x0, x19, #K18_NET_SERVICE_ST_IP
    ldr     x1, [x0, #K18_NET_IP_OUT_PAYLOAD]
    add     x2, x19, #K18_NET_SERVICE_ST_TCP
    bl      k18_net_tcp_parse
    cbnz    x0, .Lsvc_step_rearm_drop
    ldrh    w9, [x19, #K18_NET_SERVICE_ST_TCP + K18_TCP_OUT_DEST_PORT]
    ldrh    w10, [x19, #K18_NET_SERVICE_ST_PORT]
    cmp     w9, w10
    b.ne    .Lsvc_step_rearm_drop
    add     x9, x19, #K18_NET_SERVICE_ST_CONN
    ldr     w9, [x9, #K18_TCP_CONN_ST_MODE]
    cmp     w9, #K18_TCP_CONN_LISTEN
    b.ne    1f
    ldrh    w9, [x19, #K18_NET_SERVICE_ST_TCP + K18_TCP_OUT_FLAGS]
    cmp     w9, #K18_TCP_FLAG_SYN
    b.ne    .Lsvc_step_rearm_drop
    ldr     x9, [x19, #K18_NET_SERVICE_ST_TCP + K18_TCP_OUT_PAYLOAD_LENGTH]
    cbnz    x9, .Lsvc_step_rearm_drop
    b       2f
1:
    svc6_state x9
    ldrb    w10, [x9, #SVC6_FAMILY]
    cmp     w10, #6
    b.ne    .Lsvc_step_rearm_drop
    // Reject a foreign connection before the cache lookup can allocate a
    // slot or start a neighbor probe.
    ldp     x10, x11, [x9, #SVC6_PEER_ADDRESS]
    add     x9, x19, #K18_NET_SERVICE_ST_IP
    ldp     x12, x13, [x9, #K18_NET_IP_OUT_SOURCE]
    cmp     x10, x12
    ccmp    x11, x13, #0, eq
    b.ne    .Lsvc_step_rearm_drop
    ldrh    w10, [x19, #K18_NET_SERVICE_ST_TCP + K18_TCP_OUT_SOURCE_PORT]
    ldrh    w11, [x19, #K18_NET_SERVICE_ST_REMOTE_PORT]
    cmp     w10, w11
    b.ne    .Lsvc_step_rearm_drop
2:
    add     x0, x19, #K18_NET_SERVICE_ST_IP + K18_NET_IP_OUT_SOURCE
    bl      .Lsvc6_path
    cbnz    x0, .Lsvc_step_rearm_drop
    svc6_state x24
    ldp     x9, x10, [x24, #SVC6_SNAPSHOT]
    add     x13, x19, #K18_NET_SERVICE_ST_IP
    ldp     x11, x12, [x13, #K18_NET_IP_OUT_DEST]
    cmp     x9, x11
    ccmp    x10, x12, #0, eq
    b.ne    .Lsvc_step_rearm_drop
    bl      .Lsvc6_lookup
    cbnz    x0, .Lsvc_step_rearm_drop
    ldr     w9, [x24, #SVC6_PATH_MAC]
    ldrh    w10, [x24, #SVC6_PATH_MAC + 4]
    ldrh    w11, [x19, #K18_NET_SERVICE_ST_ETH + K18_ETH_OUT_SRC]
    ldrh    w13, [x19, #K18_NET_SERVICE_ST_ETH + K18_ETH_OUT_SRC + 2]
    orr     w11, w11, w13, lsl #16
    ldrh    w12, [x19, #K18_NET_SERVICE_ST_ETH + K18_ETH_OUT_SRC + 4]
    cmp     w9, w11
    ccmp    w10, w12, #0, eq
    b.ne    .Lsvc_step_rearm_drop
    b       .Lsvc_step_valid_tcp

.Lsvc_step_save_peer6:
    // x10 is the IPv6 extension. Record both endpoint addresses and the
    // selected next hop for the lifetime of this connection.
    add     x13, x19, #K18_NET_SERVICE_ST_IP
    ldp     x11, x12, [x13, #K18_NET_IP_OUT_SOURCE]
    stp     x11, x12, [x10, #SVC6_PEER_ADDRESS]
    ldp     x11, x12, [x10, #SVC6_SNAPSHOT]
    stp     x11, x12, [x10, #SVC6_LOCAL_ADDRESS]
    ldp     x11, x12, [x10, #SVC6_PATH_HOP]
    stp     x11, x12, [x10, #SVC6_PEER_HOP]
    ldr     x11, [x10, #SVC6_PATH_ROUTER_MAC]
    str     x11, [x10, #SVC6_PEER_ROUTER_MAC]
    ldr     w11, [x10, #SVC6_PATH_MAC]
    ldrh    w12, [x10, #SVC6_PATH_MAC + 4]
    str     w11, [x19, #K18_NET_SERVICE_ST_REMOTE_MAC]
    strh    w12, [x19, #K18_NET_SERVICE_ST_REMOTE_MAC + 4]
    str     wzr, [x19, #K18_NET_SERVICE_ST_REMOTE_IP]
    b       .Lsvc_step_save_peer_port

.Lsvc_step_check_peer6:
    ldp     x10, x11, [x9, #SVC6_PEER_ADDRESS]
    add     x14, x19, #K18_NET_SERVICE_ST_IP
    ldp     x12, x13, [x14, #K18_NET_IP_OUT_SOURCE]
    cmp     x10, x12
    ccmp    x11, x13, #0, eq
    b.ne    .Lsvc_step_rearm_drop
    ldp     x10, x11, [x9, #SVC6_LOCAL_ADDRESS]
    ldp     x12, x13, [x14, #K18_NET_IP_OUT_DEST]
    cmp     x10, x12
    ccmp    x11, x13, #0, eq
    b.ne    .Lsvc_step_rearm_drop
    ldp     x10, x11, [x9, #SVC6_PEER_HOP]
    ldp     x12, x13, [x9, #SVC6_PATH_HOP]
    cmp     x10, x12
    ccmp    x11, x13, #0, eq
    ldr     x10, [x9, #SVC6_PEER_ROUTER_MAC]
    ldr     x11, [x9, #SVC6_PATH_ROUTER_MAC]
    ccmp    x10, x11, #0, eq
    b.ne    .Lsvc_step_rearm_drop
    ldr     w10, [x9, #SVC6_PATH_MAC]
    ldrh    w11, [x9, #SVC6_PATH_MAC + 4]
    ldr     w12, [x19, #K18_NET_SERVICE_ST_REMOTE_MAC]
    ldrh    w13, [x19, #K18_NET_SERVICE_ST_REMOTE_MAC + 4]
    cmp     w10, w12
    ccmp    w11, w13, #0, eq
    b.ne    .Lsvc_step_rearm_drop
    b       .Lsvc_step_peer_ports

.Lsvc6_local_mac_matches:
    ldr     w9, [x19, #K18_NET_SERVICE_ST_ETH + K18_ETH_OUT_DST]
    ldrh    w10, [x19, #K18_NET_SERVICE_ST_ETH + K18_ETH_OUT_DST + 4]
    ldr     w11, [x19, #K18_NET_SERVICE_ST_LOCAL_MAC]
    ldrh    w12, [x19, #K18_NET_SERVICE_ST_LOCAL_MAC + 4]
    cmp     w9, w11
    ccmp    w10, w12, #0, eq
    cset    x0, ne
    ret

.Lsvc_step_ipv6_nd_input:
    svc6_state x24
    add     x0, x19, #K18_NET_SERVICE_ST_IP
    ldr     x1, [x0, #K18_NET_IP_OUT_PAYLOAD]
    ldrb    w2, [x22, #K18_ETH_HEADER_BYTES + 7]
    add     x3, x24, #SVC6_ICMP_OUT
    bl      k18_net_icmp6_parse
    cbnz    x0, .Lsvc_step_rearm_drop
    bl      k18_clock_read
    mov     x25, x0
    mov     x1, x0
    add     x0, x24, #SVC6_CONTROL
    bl      k18_net_ipv6_control_local
    mov     x26, x0
    add     x13, x19, #K18_NET_SERVICE_ST_IP
    ldp     x9, x10, [x13, #K18_NET_IP_OUT_DEST]
    and     w11, w9, #0xff
    cmp     w11, #0xff
    b.eq    .Lsvc6_nd_multicast
    cmp     x26, #K18_IPV6_CONTROL_READY
    b.ne    .Lsvc_step_rearm_drop
    cmp     x9, x1
    ccmp    x10, x2, #0, eq
    b.ne    .Lsvc_step_rearm_drop
    bl      .Lsvc6_local_mac_matches
    cbnz    x0, .Lsvc_step_rearm_drop
    b       .Lsvc6_nd_apply
.Lsvc6_nd_multicast:
    // Validate both the IPv6 group and its Ethernet mapping. Only all-nodes
    // and the owned solicited-node group reach the control state.
    ldr     x11, =0x00000000000002ff
    cmp     x9, x11
    b.ne    .Lsvc_step_rearm_drop
    ldr     x11, =0x0100000000000000
    cmp     x10, x11
    b.eq    .Lsvc6_nd_l2_group
    cmp     x26, #K18_IPV6_CONTROL_READY
    ccmp    x26, #K18_IPV6_CONTROL_PENDING, #4, ne
    b.ne    .Lsvc_step_rearm_drop
    ldr     x11, =0x000000ff01000000
    and     x12, x2, #0xffffff0000000000
    orr     x11, x11, x12
    cmp     x10, x11
    b.ne    .Lsvc_step_rearm_drop
.Lsvc6_nd_l2_group:
    ldrh    w11, [x19, #K18_NET_SERVICE_ST_ETH + K18_ETH_OUT_DST]
    mov     w12, #0x3333
    cmp     w11, w12
    b.ne    .Lsvc_step_rearm_drop
    ldrh    w11, [x19, #K18_NET_SERVICE_ST_ETH + K18_ETH_OUT_DST + 2]
    ldrh    w13, [x19, #K18_NET_SERVICE_ST_ETH + K18_ETH_OUT_DST + 4]
    orr     w11, w11, w13, lsl #16
    lsr     x12, x10, #32
    cmp     w11, w12
    b.ne    .Lsvc_step_rearm_drop
.Lsvc6_nd_apply:
    add     x0, x24, #SVC6_CONTROL
    add     x1, x19, #K18_NET_SERVICE_ST_IP
    add     x2, x24, #SVC6_ICMP_OUT
    add     x3, x19, #K18_NET_SERVICE_ST_ETH + K18_ETH_OUT_SRC
    mov     x4, x25
    bl      k18_net_ipv6_control_input
    cmp     x0, #K18_IPV6_CONTROL_OK
    b.eq    .Lsvc6_nd_check_attempt
    cmp     x0, #K18_IPV6_CONTROL_CONFLICT
    b.ne    .Lsvc6_nd_maybe_reply
.Lsvc6_nd_check_attempt:
    ldrb    w9, [x24, #SVC6_TX_KIND]
    cmp     w9, #SVC6_TX_DAD
    b.ne    .Lsvc6_nd_maybe_reply
    add     x0, x24, #SVC6_CONTROL
    mov     x1, x25
    bl      k18_net_ipv6_control_local
    cmp     x0, #K18_IPV6_CONTROL_PENDING
    b.eq    .Lsvc6_nd_maybe_reply
    stp     xzr, xzr, [x24, #SVC6_TX_ADDRESS]
.Lsvc6_nd_maybe_reply:
    ldrb    w9, [x24, #SVC6_ICMP_OUT + K18_ICMP6_OUT_TYPE]
    cmp     w9, #135
    b.ne    .Lsvc6_nd_done
    cmp     x26, #K18_IPV6_CONTROL_READY
    b.ne    .Lsvc6_nd_done
    add     x0, x24, #SVC6_CONTROL
    mov     x1, x25
    bl      k18_net_ipv6_control_local
    cmp     x0, #K18_IPV6_CONTROL_READY
    b.ne    .Lsvc_step_rearm_drop
    ldp     x9, x10, [x24, #SVC6_ICMP_OUT + K18_ICMP6_OUT_TARGET]
    cmp     x9, x1
    ccmp    x10, x2, #0, eq
    b.ne    .Lsvc_step_rearm_drop
    stp     x1, x2, [x24, #SVC6_ND_VIEW + K18_NET_IP_OUT_SOURCE]
    stp     x1, x2, [x24, #SVC6_ND_TARGET]
    str     x3, [x24, #SVC6_PATH_CUTOFF]
    add     x13, x19, #K18_NET_SERVICE_ST_IP
    ldp     x9, x10, [x13, #K18_NET_IP_OUT_SOURCE]
    orr     x11, x9, x10
    cbz     x11, .Lsvc6_nd_defend_all
    // If supplied, SLLA must match the proven Ethernet source.
    ldrh    w11, [x19, #K18_NET_SERVICE_ST_ETH + K18_ETH_OUT_SRC]
    ldrh    w13, [x19, #K18_NET_SERVICE_ST_ETH + K18_ETH_OUT_SRC + 2]
    orr     w11, w11, w13, lsl #16
    ldrh    w12, [x19, #K18_NET_SERVICE_ST_ETH + K18_ETH_OUT_SRC + 4]
    ldrb    w13, [x24, #SVC6_ICMP_OUT + K18_ICMP6_OUT_OPTION_MASK]
    tbz     w13, #0, 1f
    ldr     w13, [x24, #SVC6_ICMP_OUT + K18_ICMP6_OUT_SLLA]
    ldrh    w14, [x24, #SVC6_ICMP_OUT + K18_ICMP6_OUT_SLLA + 4]
    cmp     w11, w13
    ccmp    w12, w14, #0, eq
    b.ne    .Lsvc_step_rearm_drop
1:
    mov     w26, #0x60000000         // Solicited and override.
    b       .Lsvc6_nd_reply
.Lsvc6_nd_defend_all:
    ldr     x9, =0x00000000000002ff
    ldr     x10, =0x0100000000000000
    mov     w11, #0x3333
    mov     w12, #0x0100
    mov     w26, #0x20000000         // Override, unsolicited.
.Lsvc6_nd_reply:
    stp     x9, x10, [x24, #SVC6_ND_VIEW + K18_NET_IP_OUT_DEST]
    str     w11, [x24, #SVC6_ND_MAC]
    strh    w12, [x24, #SVC6_ND_MAC + 4]
    svc6_runtime x0
    bl      k18_net_runtime_rx_rearm
    cbnz    x0, .Lsvc_step_rearm_failed
    mov     x21, #136
    b       .Lsvc6_nd_send_check
.Lsvc6_nd_done:
    // A received withdrawal can invalidate a frame still owned by the NIC.
    // Retire RX first, then recheck that TX before exposing the next app turn.
    svc6_runtime x0
    bl      k18_net_runtime_rx_rearm
    cbnz    x0, .Lsvc_step_rearm_failed
    mov     x0, x19
    bl      .Lsvc6_before_step
    b       .Lsvc_step_return

.Lsvc_step_ipv6_idle:
    // EMPTY is evidence that the single posted descriptor has no queued
    // conflict. Never advance DAD after merely consuming some other frame.
    svc6_state x24
    ldrb    w9, [x24, #SVC6_TX_KIND]
    cbnz    w9, .Lsvc_step_ok
    svc6_runtime x0
    mov     x1, x20
    bl      k18_net_runtime_tx_ready
    cmp     x0, #K18_NETRT_ERR_BUSY
    b.eq    .Lsvc_step_ok
    cbnz    x0, .Lsvc_step_rearm_failed
    bl      k18_clock_read
    mov     x25, x0
    mov     x1, x0
    add     x0, x24, #SVC6_CONTROL
    bl      k18_net_ipv6_control_step
    mov     x21, x0
    cmp     x21, #K18_IPV6_CONTROL_DAD
    ccmp    x21, #K18_IPV6_CONTROL_SOLICIT, #4, ne
    b.ne    .Lsvc_step_ok
    // Copy the transient pointers before a second control-layer call.
    ldp     x9, x10, [x1]
    stp     x9, x10, [x24, #SVC6_ND_TARGET]
    cbz     x2, .Lsvc6_multicast_ns
    ldr     w11, [x2]
    ldrh    w12, [x2, #4]
    b       .Lsvc6_ns_dest
.Lsvc6_multicast_ns:
    and     x10, x10, #0xffffff0000000000
    lsr     x11, x10, #32
    lsr     w12, w11, #16
    lsl     w11, w11, #16
    mov     w13, #0x3333
    movk    w13, #0xff, lsl #16
    orr     w11, w11, w13
    mov     x9, #0x02ff
    ldr     x13, =0x000000ff01000000
    orr     x10, x10, x13
.Lsvc6_ns_dest:
    stp     x9, x10, [x24, #SVC6_ND_VIEW + K18_NET_IP_OUT_DEST]
    str     w11, [x24, #SVC6_ND_MAC]
    strh    w12, [x24, #SVC6_ND_MAC + 4]
    add     x0, x24, #SVC6_CONTROL
    mov     x1, x25
    bl      k18_net_ipv6_control_local
    mov     x26, xzr
    cmp     x21, #K18_IPV6_CONTROL_DAD
    b.ne    .Lsvc6_solicit_active
    cmp     x0, #K18_IPV6_CONTROL_PENDING
    b.ne    .Lsvc_step_ok
    stp     xzr, xzr, [x24, #SVC6_ND_VIEW + K18_NET_IP_OUT_SOURCE]
    mov     x21, #SVC6_TX_DAD
    b       .Lsvc6_ns_submit
.Lsvc6_solicit_active:
    cmp     x0, #K18_IPV6_CONTROL_READY
    b.ne    .Lsvc_step_ok
    stp     x1, x2, [x24, #SVC6_ND_VIEW + K18_NET_IP_OUT_SOURCE]
    mov     x21, #SVC6_TX_CONTROL
.Lsvc6_ns_submit:
    str     x3, [x24, #SVC6_PATH_CUTOFF]
    mov     x23, x21
    mov     x21, #135
    b       .Lsvc6_nd_send
.Lsvc6_nd_send_check:
    ldrb    w9, [x24, #SVC6_TX_KIND]
    cbnz    w9, .Lsvc_step_ok
    ldr     x9, [x19, #K18_NET_SERVICE_ST_TX_PENDING_LEN]
    cbnz    x9, .Lsvc_step_ok
    svc6_runtime x0
    mov     x1, x20
    bl      k18_net_runtime_tx_ready
    cmp     x0, #K18_NETRT_ERR_BUSY
    b.eq    .Lsvc_step_ok
    cbnz    x0, .Lsvc_step_rearm_failed
    mov     x23, #SVC6_TX_CONTROL
.Lsvc6_nd_send:
    str     xzr, [x24, #SVC6_PATH_ROUTER_MAC]
    // An NS resolving the active default router also depends on that
    // router's address, pinned MAC, and lifetime, even though it is on-link.
    cmp     x21, #135
    b.ne    .Lsvc6_nd_build
    cmp     x23, #SVC6_TX_DAD
    b.eq    .Lsvc6_nd_build
    bl      k18_clock_read
    mov     x1, x0
    add     x0, x24, #SVC6_CONTROL
    add     x2, x24, #SVC6_SNAPSHOT
    bl      k18_net_ipv6_control_snapshot
    cmp     x0, #K18_IPV6_CONTROL_READY
    b.ne    .Lsvc_step_ok
    ldr     x9, [x24, #SVC6_SNAPSHOT + K18_IPV6_SNAPSHOT_FLAGS]
    tbz     x9, #1, .Lsvc6_nd_build
    ldp     x9, x10, [x24, #SVC6_ND_TARGET]
    ldp     x11, x12, [x24, #SVC6_SNAPSHOT + K18_IPV6_SNAPSHOT_ROUTER]
    cmp     x9, x11
    ccmp    x10, x12, #0, eq
    b.ne    .Lsvc6_nd_build
    ldr     x9, [x24, #SVC6_ND_MAC]
    tbnz    x9, #0, 1f             // A multicast probe has no cached MAC.
    cmp     x9, x3
    b.ne    .Lsvc_step_ok           // Let the old unicast probe age out.
1:
    stp     x11, x12, [x24, #SVC6_PATH_HOP]
    str     x3, [x24, #SVC6_PATH_ROUTER_MAC]
    ldr     x9, [x24, #SVC6_PATH_CUTOFF]
    sub     x10, x2, x9
    cmp     x10, #0
    csel    x9, x2, x9, lt
    str     x9, [x24, #SVC6_PATH_CUTOFF]
.Lsvc6_nd_build:
    add     x0, x24, #SVC6_ND_VIEW
    mov     w9, #0x3a06
    strh    w9, [x0]
    mov     x1, x21
    add     x2, x24, #SVC6_ND_TARGET
    add     x3, x19, #K18_NET_SERVICE_ST_LOCAL_MAC
    mov     x4, #6
    cmp     x23, #SVC6_TX_DAD
    csel    x3, xzr, x3, eq
    csel    x4, xzr, x4, eq
    add     x5, x24, #SVC6_ND_PAYLOAD
    mov     x6, #32
    mov     x7, x26
    bl      k18_net_icmp6_build
    cbnz    x0, .Lsvc_step_tcp_error
    mov     x25, x1
    add     x0, x24, #SVC6_ND_FRAME
    mov     x1, #96
    mov     w2, #0x86dd
    add     x3, x24, #SVC6_ND_MAC
    add     x4, x19, #K18_NET_SERVICE_ST_LOCAL_MAC
    bl      k18_net_eth_write
    cbnz    x0, .Lsvc_step_tcp_error
    add     x21, x24, #SVC6_ND_FRAME + K18_ETH_HEADER_BYTES
    mov     w9, #0x60
    strh    w9, [x21]
    strh    wzr, [x21, #2]
    rev16   w9, w25
    strh    w9, [x21, #4]
    mov     w9, #0xff3a
    strh    w9, [x21, #6]
    ldp     x9, x10, [x24, #SVC6_ND_VIEW + K18_NET_IP_OUT_SOURCE]
    ldp     x11, x12, [x24, #SVC6_ND_VIEW + K18_NET_IP_OUT_DEST]
    mov     x13, #8
1:
    strb    w9, [x21, #8]
    strb    w10, [x21, #16]
    strb    w11, [x21, #24]
    strb    w12, [x21, #32]
    lsr     x9, x9, #8
    lsr     x10, x10, #8
    lsr     x11, x11, #8
    lsr     x12, x12, #8
    add     x21, x21, #1
    subs    x13, x13, #1
    b.ne    1b
    add     x9, x24, #SVC6_ND_PAYLOAD
    add     x10, x24, #SVC6_ND_FRAME + 54
    mov     x11, x25
2:
    ldrb    w12, [x9], #1
    strb    w12, [x10], #1
    subs    x11, x11, #1
    b.ne    2b
    svc6_runtime x0
    add     x1, x24, #SVC6_ND_FRAME
    add     x2, x25, #54
    mov     x3, x20
    add     x4, x24, #SVC6_PATH_CUTOFF
    bl      k18_net_runtime_tx_submit_before
    cmp     x0, #K18_NETRT_TX_DEFERRED
    ccmp    x0, #K18_NETRT_ERR_BUSY, #4, ne
    b.eq    .Lsvc_step_ok
    cbnz    x0, .Lsvc_step_rearm_failed
    mov     x0, x23
    add     x1, x24, #SVC6_ND_VIEW + K18_NET_IP_OUT_SOURCE
    add     x9, x24, #SVC6_ND_TARGET
    cmp     x23, #SVC6_TX_DAD
    csel    x1, x9, x1, eq
    bl      .Lsvc6_commit_authority
    b       .Lsvc_step_ok

.pushsection .bss,"aw",%nobits
.balign 16
.Lsvc6_state:
    .zero SVC6_BYTES
.popsection
