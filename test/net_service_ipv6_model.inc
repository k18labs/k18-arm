// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
.macro service_call time
    mov     x0, #\time
    ldr     x9, =test_ipv6_clock
    str     x0, [x9]
    bl      k18_net_service_step
.endm

.macro service_tick time
    service_call \time
    cbnz    x0, .Ltest_ipv6_fail
.endm

.macro service_enqueue vector
    ldr     x9, =test_event_count
    ldr     w10, [x9]
    ldr     x11, =test_event_ptrs
    ldr     x12, =test6_\vector
    str     x12, [x11, x10, lsl #3]
    ldr     x11, =test_event_lens
    mov     x12, #test6_\vector\()_bytes
    str     x12, [x11, x10, lsl #3]
    add     w10, w10, #1
    str     w10, [x9]
.endm

.macro service_input vector, time
    service_enqueue \vector
    service_tick \time
.endm

.macro tx_count expected
    ldr     x9, =test_tx_count
    ldr     w10, [x9]
    cmp     w10, #\expected
    b.ne    .Ltest_ipv6_fail
.endm

.macro tx_complete
    ldr     x9, =test_tx_complete
    mov     w10, #1
    str     w10, [x9]
.endm

test_ipv6_service:
    bl      .Ltest6_init
    b       .Ltest6_initial
.Ltest6_init:
    str     x30, [sp, #-16]!
    ldr     x9, =test_lease_expired
    str     wzr, [x9]
    ldr     x9, =test_tx_count
    str     wzr, [x9]
    ldr     x9, =test_event_count
    str     wzr, [x9]
    ldr     x9, =test_event_index
    str     wzr, [x9]
    ldr     x9, =test_rearm_counts
    stp     wzr, wzr, [x9]
    ldr     x9, =test_tx_outstanding
    str     wzr, [x9]
    ldr     x9, =test_tx_complete
    str     wzr, [x9]
    ldr     x9, =test_model_quiesce
    str     xzr, [x9]
    mov     x0, #80
    mov     x1, #1000
    bl      k18_net_service_init
    cbnz    x0, .Ltest_ipv6_fail
    ldr     x30, [sp], #16
    ret
.Ltest6_initial:
    service_input bad_ra, 1
    service_input bad_ra_mac, 2
    service_tick 3
    tx_count 0
    service_input ra, 4
    // An outstanding descriptor prevents DAD from consuming the slot.
    ldr     x9, =test_tx_outstanding
    mov     w10, #1
    str     w10, [x9]
    service_tick 5
    tx_count 0
    tx_complete
    service_tick 6
    tx_count 1
    ldr     x9, =test_tx_frame
    ldrh    w10, [x9, #12]
    mov     w11, #0xdd86
    cmp     w10, w11
    b.ne    .Ltest_ipv6_fail
    ldr     w10, [x9]
    ldr     w11, =0x66ff3333
    cmp     w10, w11
    b.ne    .Ltest_ipv6_fail
    ldrh    w10, [x9, #4]
    mov     w11, #0x8877
    cmp     w10, w11
    b.ne    .Ltest_ipv6_fail
    ldrb    w10, [x9, #54]
    cmp     w10, #135
    b.ne    .Ltest_ipv6_fail
    mov     x10, #16
    add     x9, x9, #22
1:
    ldrb    w11, [x9], #1
    cbnz    w11, .Ltest_ipv6_fail
    subs    x10, x10, #1
    b.ne    1b
    // Even after a guest second, an uncompleted NS cannot activate SLAAC.
    service_input syn, 1100
    tx_count 1
    tx_complete
    service_tick 1101
    service_tick 2100
    service_input syn, 2101
    tx_count 1
    service_tick 2102
    service_input wrong_dest, 2103
    tx_count 1
    service_input ns, 2104
    tx_count 2
    ldr     x9, =test_tx_frame
    ldrb    w10, [x9, #54]
    cmp     w10, #136
    b.ne    .Ltest_ipv6_fail
    tx_complete
    // A valid SYN cannot learn a neighbor. Only the solicited NA confirms it.
    service_input syn, 2105
    service_tick 2106
    tx_count 3
    ldr     x9, =test_tx_frame
    ldrb    w10, [x9, #54]
    cmp     w10, #135
    b.ne    .Ltest_ipv6_fail
    tx_complete
    service_input na, 2107
#if defined(K18_SMP_PRODUCT_CANDIDATE) || defined(K18_SMP_PRODUCT_ROUTE_CANDIDATE)
    // With a confirmed neighbor both SYNs would open the singleton.
    ldr     x19, =k18_net_smp_product_state
    mov     w10, #1
    str     w10, [x19, #K18_NET_SMP_PRODUCT_CLOSED_OFF]
    service_input syn_ipv4, 2107
    tx_count 3
    service_input syn, 2107
    tx_count 3
    ldr     x0, =test_connection_info
    bl      k18_net_service_connection_info
    cbnz    x0, .Ltest_ipv6_fail
    ldr     x9, =test_connection_info
    ldr     w10, [x9, #K18_NET_SERVICE_INFO_LIFECYCLE]
    cmp     w10, #K18_NET_SERVICE_LIFE_IDLE
    b.ne    .Ltest_ipv6_fail
    str     wzr, [x19, #K18_NET_SMP_PRODUCT_CLOSED_OFF]
#endif
    service_input syn, 2108
    tx_count 4
    ldr     x9, =test_tx_frame
    ldrb    w10, [x9, #67]
    cmp     w10, #(K18_TCP_FLAG_SYN | K18_TCP_FLAG_ACK)
    b.ne    .Ltest_ipv6_fail
    tx_complete
    service_input ack_ipv4, 2109
    service_input ack_wrong_mac, 2110
    ldr     x0, =test_connection_info
    bl      k18_net_service_connection_info
    cbnz    x0, .Ltest_ipv6_fail
    ldr     x9, =test_connection_info
    ldr     w10, [x9, #K18_NET_SERVICE_INFO_LIFECYCLE]
    cmp     w10, #K18_NET_SERVICE_LIFE_CONNECTING
    b.ne    .Ltest_ipv6_fail
    service_input ack, 2111
    ldr     x0, =test_connection_info
    bl      k18_net_service_connection_info
    cbnz    x0, .Ltest_ipv6_fail
    ldr     x9, =test_connection_info
    ldr     w10, [x9, #K18_NET_SERVICE_INFO_LIFECYCLE]
    cmp     w10, #K18_NET_SERVICE_LIFE_ACTIVE
    b.ne    .Ltest_ipv6_fail
    // The address was learned at tick 4. The final one-tick advance reaches
    // its 20-second valid lifetime minus the one-second send margin.
    ldr     x9, =test_ipv6_clock
    mov     x2, #19003
    str     x2, [x9]
    ldr     x9, =test_ipv6_tx_clock_advance
    mov     x10, #1
    str     x10, [x9]
    ldr     x0, =test_send_payload
    mov     x1, #3
    bl      k18_net_service_send
    cbnz    x0, .Ltest_ipv6_fail
    tx_count 4
    ldr     x9, =test_ipv6_clock
    ldr     x10, [x9]
    mov     x11, #19004
    cmp     x10, x11
    b.ne    .Ltest_ipv6_fail
    service_input syn_ipv4, 19005
    tx_count 5
    ldr     x9, =test_tx_frame
    ldrh    w10, [x9, #12]
    cmp     w10, #8
    b.ne    .Ltest_ipv6_fail
    ldr     x9, =test_rearm_counts
    ldr     w10, [x9, #4]
    ldr     x9, =test_event_index
    ldr     w11, [x9]
    cmp     w10, w11
    b.ne    .Ltest_ipv6_fail

    bl      .Ltest6_init
    service_input ra, 4
    service_tick 5
    tx_count 1
    tx_complete
    service_tick 6
    // Another RX frame ahead of a DAD conflict cannot authorize promotion
    // when the timer expires. The sole borrower must reach an empty turn.
    service_enqueue wrong_dest
    service_enqueue dad
    service_tick 1006
    service_tick 1007
    service_tick 1008
    service_input ns, 1009
    tx_count 1

    bl      .Ltest6_init
    service_input ra, 4
    service_tick 5
    tx_count 1
    tx_complete
    service_tick 6
    service_tick 1006
    service_input offlink_syn, 1007
    service_tick 1008
    tx_count 2
    tx_complete
    // A different Ethernet identity cannot claim the selected router
    // address. It must not block the pinned identity's valid confirmation.
    service_input other_router_na, 1009
    service_input offlink_syn, 1010
    tx_count 2
    service_input router_na, 1011
    service_input offlink_syn, 1012
    tx_count 3
    ldr     x9, =test_tx_frame
    ldrb    w10, [x9, #5]
    cmp     w10, #2
    b.ne    .Ltest_ipv6_fail
    ldrb    w10, [x9, #67]
    cmp     w10, #(K18_TCP_FLAG_SYN | K18_TCP_FLAG_ACK)
    b.ne    .Ltest_ipv6_fail

    // A router-only lifetime change keeps this route ready until its new
    // cutoff. The uncompleted outbound IPv6 TCP then requires quiescence.
    ldr     x0, =msg_ipv6_shorten
    bl      semihost_write0
    service_input shorten, 1013
    service_call 2012
    cmp     x0, #K18_NET_SERVICE_BUSY
    ccmp    x0, #K18_NET_SERVICE_OK, #4, ne
    b.ne    .Ltest_ipv6_fail
    service_call 2013
    cmp     x0, #K18_NET_SERVICE_RUNTIME
    b.ne    .Ltest_ipv6_fail
    ldr     x9, =test_model_quiesce
    ldr     x10, [x9]
    cmp     x10, #K18_NETRT_ERR_TIMEOUT
    b.ne    .Ltest_ipv6_fail

    bl      .Ltest6_init
    ldr     x0, =msg_ipv6_withdrawal
    bl      semihost_write0
    service_input ra, 4
    service_tick 5
    tx_complete
    service_tick 6
    service_tick 1006
    service_input ns, 1007
    tx_count 2
    // Leave the control NA device-owned while its source address is revoked.
    service_enqueue withdraw
    service_call 1008
    cmp     x0, #K18_NET_SERVICE_RUNTIME
    b.ne    .Ltest_ipv6_fail
    ldr     x9, =test_model_quiesce
    ldr     x10, [x9]
    cmp     x10, #K18_NETRT_ERR_TIMEOUT
    b.ne    .Ltest_ipv6_fail
    tx_count 2

    bl      .Ltest6_init
    ldr     x0, =msg_ipv6_dhcp
    bl      semihost_write0
    service_input ra, 4
    service_tick 5
    tx_complete
    service_tick 6
    service_tick 1006
    service_input syn, 1007
    service_tick 1008
    tx_complete
    service_input na, 1009
    // A different frame owns the runtime's TX slot, so the SYN-ACK becomes
    // pending in service scratch and the DHCP receive path must stay open.
    ldr     x9, =test_tx_outstanding
    mov     w10, #1
    str     w10, [x9]
    service_enqueue syn
    service_call 1010
    cmp     x0, #K18_NET_SERVICE_BUSY
    b.ne    .Ltest_ipv6_fail
    ldr     x9, =k18_net_service_state
    ldr     x22, [x9, #K18_NET_SERVICE_ST_TX_PENDING_LEN]
    cmp     x22, #74
    b.ne    .Ltest_ipv6_fail
    service_input dhcp_ack, 1011
    ldr     x9, =k18_net_runtime_state
    ldr     w10, [x9, #K18_NETRT_ST_LEASE + K18_DHCP_OUT_LEASE]
    cmp     w10, #77
    b.ne    .Ltest_ipv6_fail
    ldr     x9, =k18_net_service_state
    ldr     x10, [x9, #K18_NET_SERVICE_ST_TX_PENDING_LEN]
    cmp     x10, x22
    b.ne    .Ltest_ipv6_fail
    tx_count 2
    service_enqueue dhcp_nak
    service_call 1012
    cmp     x0, #K18_NET_SERVICE_RUNTIME
    b.ne    .Ltest_ipv6_fail
    ldr     x9, =test_model_quiesce
    ldr     x10, [x9]
    cmp     x10, #K18_NETRT_ERR_DHCP
    b.ne    .Ltest_ipv6_fail
    tx_count 2

    ldr     x0, =msg_ipv6_pass
    bl      semihost_write0
    b       .Ltest_ipv6_done
.Ltest_ipv6_fail:
    ldr     x0, =msg_ipv6_fail
    bl      semihost_write0
    mov     x0, #1
    b       .Ltest_exit
