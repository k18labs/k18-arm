// SPDX-License-Identifier: Apache-2.0
#include "net_service_worker_abi.inc"

.section .text.start,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    ldr     x9, =test_stack_top
    mov     sp, x9
    ldr     x9, =worker_state
    ldr     x10, =K18_NET_WORKER_MAGIC
    str     x10, [x9, #K18_NET_WORKER_ST_MAGIC]
    mov     w10, #K18_NET_WORKER_VERSION
    str     w10, [x9, #K18_NET_WORKER_ST_VERSION]
    mov     w10, #4
    strb    w10, [x9, #K18_NET_WORKER_ST_FAMILY]
    mov     w10, #80
    strh    w10, [x9, #K18_NET_WORKER_ST_LOCAL_PORT]
    mov     w10, #54321
    strh    w10, [x9, #K18_NET_WORKER_ST_PEER_PORT]
    mov     w10, #1500
    strh    w10, [x9, #K18_NET_WORKER_ST_MTU]
    mov     w10, #1000
    str     w10, [x9, #K18_NET_WORKER_ST_TICK_HZ]
    ldr     w10, =0x11223344
    str     w10, [x9, #K18_NET_WORKER_ST_ISS]
    mov     w10, #2
    strb    w10, [x9, #K18_NET_WORKER_ST_LOCAL_MAC]
    mov     w10, #1
    strb    w10, [x9, #K18_NET_WORKER_ST_LOCAL_MAC + 5]
    mov     w10, #2
    strb    w10, [x9, #K18_NET_WORKER_ST_PEER_MAC]
    strb    w10, [x9, #K18_NET_WORKER_ST_PEER_MAC + 5]
    mov     w10, #192
    strb    w10, [x9, #K18_NET_WORKER_ST_LOCAL_IP]
    mov     w10, #0
    strb    w10, [x9, #K18_NET_WORKER_ST_LOCAL_IP + 1]
    mov     w10, #2
    strb    w10, [x9, #K18_NET_WORKER_ST_LOCAL_IP + 2]
    mov     w10, #1
    strb    w10, [x9, #K18_NET_WORKER_ST_LOCAL_IP + 3]
    mov     w10, #192
    strb    w10, [x9, #K18_NET_WORKER_ST_PEER_IP]
    mov     w10, #0
    strb    w10, [x9, #K18_NET_WORKER_ST_PEER_IP + 1]
    mov     w10, #2
    strb    w10, [x9, #K18_NET_WORKER_ST_PEER_IP + 2]
    mov     w10, #2
    strb    w10, [x9, #K18_NET_WORKER_ST_PEER_IP + 3]
    mov     x10, #1
    str     x10, [x9, #K18_NET_WORKER_ST_WINDOW_UPDATE_PENDING]
    mov     w10, #67
    strh    w10, [x9, #K18_NET_WORKER_ST_MTU]
    mov     x0, x9
    bl      k18_net_service_worker_init
    cmp     x0, #K18_NET_WORKER_ARGUMENT
    b.ne    fail_init_mtu4
    ldr     x9, =worker_state
    mov     w10, #1500
    strh    w10, [x9, #K18_NET_WORKER_ST_MTU]
    mov     x0, x9
    bl      k18_net_service_worker_init
    cbnz    x0, fail_init
    ldr     x9, =worker_state
    ldr     x10, [x9, #K18_NET_WORKER_ST_WINDOW_UPDATE_PENDING]
    cbnz    x10, fail_init

    // A caller buffer below the bounded output maximum is rejected before
    // the listener state can be changed.
    ldr     x0, =worker_state
    ldr     x1, =good_syn
    mov     x2, #54
    mov     x3, #99
    ldr     x4, =out_frame
    mov     x5, #53
    bl      k18_net_service_worker_step
    cmp     x0, #K18_NET_WORKER_CAPACITY
    b.ne    fail_capacity
    cbnz    x1, fail_capacity

    // Reject an unaligned borrowed frame before any halfword parser access.
    ldr     x0, =worker_state
    ldr     x1, =good_syn
    add     x1, x1, #1
    mov     x2, #54
    mov     x3, #99
    ldr     x4, =out_frame
    mov     x5, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_step
    cmp     x0, #K18_NET_WORKER_ARGUMENT
    b.ne    fail_capacity
    cbnz    x1, fail_capacity

    // A bad IPv4 checksum is dropped without changing the TCP listener.
    ldr     x0, =worker_state
    ldr     x1, =bad_syn
    mov     x2, #54
    mov     x3, #100
    ldr     x4, =out_frame
    mov     x5, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_step
    cmp     x0, #K18_NET_WORKER_DROP
    b.ne    fail_bad_packet
    cbnz    x1, fail_bad_packet
    ldr     x9, =worker_state
    ldr     w10, [x9, #K18_NET_WORKER_ST_CONN + K18_TCP_CONN_ST_MODE]
    cmp     w10, #K18_TCP_CONN_LISTEN
    b.ne    fail_bad_packet

    // Valid copied SYN yields exactly one bounded IPv4 SYN-ACK frame.
    ldr     x0, =worker_state
    ldr     x1, =good_syn
    mov     x2, #54
    mov     x3, #101
    ldr     x4, =out_frame
    mov     x5, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_step
    cbnz    x0, fail_syn
    cmp     x1, #54
    b.ne    fail_syn
    ldr     x9, =out_frame
    ldrb    w10, [x9, #34]
    cmp     w10, #0
    b.ne    fail_syn
    ldrb    w10, [x9, #35]
    cmp     w10, #80
    b.ne    fail_syn
    ldrb    w10, [x9, #36]
    cmp     w10, #0xd4
    b.ne    fail_syn
    ldrb    w10, [x9, #37]
    cmp     w10, #0x31
    b.ne    fail_syn
    ldrb    w10, [x9, #47]
    cmp     w10, #(K18_TCP_FLAG_SYN | K18_TCP_FLAG_ACK)
    b.ne    fail_syn

    // Finish handshake, deliver a bounded payload, consume and wipe it, then
    // verify an immediate ACK advertises the reopened window.
    ldr     x0, =worker_state
    ldr     x1, =good_ack
    mov     x2, #54
    mov     x3, #102
    ldr     x4, =out_frame
    mov     x5, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_step
    cbnz    x0, fail_ack
    cbnz    x1, fail_ack
    ldr     x0, =worker_state
    ldr     x1, =good_data
    mov     x2, #57
    mov     x3, #103
    ldr     x4, =out_frame
    mov     x5, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_step
    cbnz    x0, fail_delivery
    cmp     x1, #54
    b.ne    fail_delivery
    ldr     x9, =worker_state
    ldr     x10, [x9, #K18_NET_WORKER_ST_RX_LEN]
    cmp     x10, #3
    b.ne    fail_delivery
    add     x9, x9, #K18_NET_WORKER_ST_RX_DATA
    ldrb    w10, [x9]
    cmp     w10, #'a'
    b.ne    fail_delivery
    ldrb    w10, [x9, #1]
    cmp     w10, #'b'
    b.ne    fail_delivery
    ldrb    w10, [x9, #2]
    cmp     w10, #'c'
    b.ne    fail_delivery

    // A second in-sequence payload must neither overwrite the unread first
    // delivery nor advance RCV.NXT / emit an ACK before consume.
    ldr     x0, =worker_state
    ldr     x1, =good_data2
    mov     x2, #57
    mov     x3, #103
    ldr     x4, =out_frame
    mov     x5, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_step
    cmp     x0, #K18_NET_WORKER_DROP
    b.ne    fail_delivery
    cbnz    x1, fail_delivery
    ldr     x9, =worker_state
    ldr     x10, [x9, #K18_NET_WORKER_ST_RX_LEN]
    cmp     x10, #3
    b.ne    fail_delivery
    ldr     w10, [x9, #K18_NET_WORKER_ST_CONN + K18_TCP_CONN_ST_RCV_NXT]
    ldr     w11, =0x01020308
    cmp     w10, w11
    b.ne    fail_delivery
    add     x9, x9, #K18_NET_WORKER_ST_RX_DATA
    ldrb    w10, [x9]
    cmp     w10, #'a'
    b.ne    fail_delivery
    ldrb    w10, [x9, #1]
    cmp     w10, #'b'
    b.ne    fail_delivery
    ldrb    w10, [x9, #2]
    cmp     w10, #'c'
    b.ne    fail_delivery

    ldr     x0, =worker_state
    bl      k18_net_service_worker_rx_consume
    cbnz    x0, fail_consume
    ldr     x9, =worker_state
    ldr     x10, [x9, #K18_NET_WORKER_ST_RX_LEN]
    cbnz    x10, fail_consume
    add     x9, x9, #K18_NET_WORKER_ST_RX_DATA
    mov     x10, #K18_NET_WORKER_RX_BYTES
1:
    ldrb    w11, [x9], #1
    cbnz    w11, fail_consume
    subs    x10, x10, #1
    b.ne    1b
    ldr     x0, =worker_state
    mov     x1, #103
    ldr     x2, =out_frame
    mov     x3, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_poll
    cbnz    x0, fail_window_update
    cmp     x1, #54
    b.ne    fail_window_update
    ldr     x9, =out_frame
    ldrb    w10, [x9, #48]
    cmp     w10, #4
    b.ne    fail_window_update
    ldrb    w10, [x9, #49]
    cbnz    w10, fail_window_update
    ldr     x0, =worker_state
    ldr     x1, =good_data2
    mov     x2, #57
    mov     x3, #104
    ldr     x4, =out_frame
    mov     x5, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_step
    cbnz    x0, fail_retry_status
    cmp     x1, #54
    b.ne    fail_retry_len
    ldr     x9, =worker_state
    ldr     x10, [x9, #K18_NET_WORKER_ST_RX_LEN]
    cmp     x10, #3
    b.ne    fail_retry_rxlen
    add     x9, x9, #K18_NET_WORKER_ST_RX_DATA
    ldrb    w10, [x9]
    cmp     w10, #'X'
    b.ne    fail_retry_x
    ldrb    w10, [x9, #1]
    cmp     w10, #'Y'
    b.ne    fail_retry_y
    ldrb    w10, [x9, #2]
    cmp     w10, #'Z'
    b.ne    fail_retry_z
    ldr     x0, =worker_state
    bl      k18_net_service_worker_rx_consume
    cbnz    x0, fail_retry_consume

    // Rejected second attempt was retransmitted after consume. A duplicate of
    // that now-consumed segment elicits an ACK advertising full window.
    ldr     x0, =worker_state
    ldr     x1, =good_data2
    mov     x2, #57
    mov     x3, #105
    ldr     x4, =out_frame
    mov     x5, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_step
    cbnz    x0, fail_dup_status
    cmp     x1, #54
    b.ne    fail_dup_len
    ldr     x9, =out_frame
    ldrb    w10, [x9, #48]
    cmp     w10, #4
    b.ne    fail_dup_window_hi
    ldrb    w10, [x9, #49]
    cbnz    w10, fail_dup_window_lo

    // Short output capacity is rejected before queueing or advancing SND.NXT.
    ldr     x0, =worker_state
    ldr     x1, =tls_wire_bytes
    mov     x2, #3
    mov     x3, #106
    ldr     x4, =out_frame
    mov     x5, #53
    bl      k18_net_service_worker_queue_output
    cmp     x0, #K18_NET_WORKER_CAPACITY
    b.ne    fail_output_capacity
    cbnz    x1, fail_output_capacity
    ldr     x9, =worker_state
    ldr     w10, [x9, #K18_NET_WORKER_ST_CONN + K18_TCP_CONN_ST_SND_NXT]
    ldr     w11, =0x11223345
    cmp     w10, w11
    b.ne    fail_output_capacity
    ldr     w10, [x9, #K18_NET_WORKER_ST_CONN + K18_TCP_CONN_ST_TX_FLAGS]
    cbnz    w10, fail_output_capacity

    // Queue one TLS wire segment and verify its TCP frame and payload.
    ldr     x0, =worker_state
    ldr     x1, =tls_wire_bytes
    mov     x2, #3
    mov     x3, #106
    ldr     x4, =out_frame
    mov     x5, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_queue_output
    cbnz    x0, fail_output_queue
    cmp     x1, #57
    b.ne    fail_output_queue
    ldr     x9, =out_frame
    ldrb    w10, [x9, #47]
    cmp     w10, #(K18_TCP_FLAG_PSH | K18_TCP_FLAG_ACK)
    b.ne    fail_output_queue
    ldrb    w10, [x9, #38]
    cmp     w10, #0x11
    b.ne    fail_output_queue
    ldrb    w10, [x9, #41]
    cmp     w10, #0x45
    b.ne    fail_output_queue
    ldrb    w10, [x9, #54]
    cmp     w10, #'t'
    b.ne    fail_output_queue
    ldrb    w10, [x9, #55]
    cmp     w10, #'l'
    b.ne    fail_output_queue
    ldrb    w10, [x9, #56]
    cmp     w10, #'s'
    b.ne    fail_output_queue

    // An HTTPS close disposition cannot send FIN while its TLS TCP segment is
    // outstanding. Close returns BUSY without changing the range or flags.
    ldr     x0, =worker_state
    mov     x1, #107
    ldr     x2, =out_frame
    mov     x3, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_close
    cmp     x0, #K18_NET_WORKER_BUSY
    b.ne    fail_output_busy
    cbnz    x1, fail_output_busy
    ldr     x9, =worker_state
    ldr     w10, [x9, #K18_NET_WORKER_ST_CONN + K18_TCP_CONN_ST_SND_NXT]
    ldr     w11, =0x11223348
    cmp     w10, w11
    b.ne    fail_output_busy
    ldr     w10, [x9, #K18_NET_WORKER_ST_CONN + K18_TCP_CONN_ST_TX_FLAGS]
    cbz     w10, fail_output_busy

    // A second queue attempt is BUSY and leaves the outstanding segment intact.
    ldr     x0, =worker_state
    ldr     x1, =next_wire_byte
    mov     x2, #1
    mov     x3, #107
    ldr     x4, =out_frame
    mov     x5, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_queue_output
    cmp     x0, #K18_NET_WORKER_BUSY
    b.ne    fail_output_busy
    cbnz    x1, fail_output_busy
    ldr     x9, =worker_state
    ldr     w10, [x9, #K18_NET_WORKER_ST_CONN + K18_TCP_CONN_ST_SND_NXT]
    ldr     w11, =0x11223348
    cmp     w10, w11
    b.ne    fail_output_busy
    ldr     w10, [x9, #K18_NET_WORKER_ST_CONN + K18_TCP_CONN_ST_TX_LEN]
    cmp     w10, #3
    b.ne    fail_output_busy
    ldr     w10, [x9, #K18_NET_WORKER_ST_CONN + K18_TCP_CONN_ST_ACTION]
    cmp     w10, #K18_TCP_CONN_ACTION_SEND
    b.ne    fail_output_busy

    // Poll before expiry is empty; at expiry it reproduces the same segment.
    ldr     x0, =worker_state
    mov     x1, #355
    ldr     x2, =retry_frame
    mov     x3, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_poll
    cbnz    x0, fail_poll_empty
    cbnz    x1, fail_poll_empty
    ldr     x0, =worker_state
    mov     x1, #356
    ldr     x2, =retry_frame
    mov     x3, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_poll
    cbnz    x0, fail_poll_retransmit
    cmp     x1, #57
    b.ne    fail_poll_retransmit
    ldr     x9, =out_frame
    ldr     x10, =retry_frame
    mov     x11, #57
1:
    ldrb    w12, [x9], #1
    ldrb    w13, [x10], #1
    cmp     w12, w13
    b.ne    fail_poll_retransmit
    subs    x11, x11, #1
    b.ne    1b

    // The peer ACK clears the segment, allowing the next TLS byte to queue.
    ldr     x0, =worker_state
    ldr     x1, =good_tx_ack
    mov     x2, #54
    mov     x3, #357
    ldr     x4, =out_frame
    mov     x5, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_step
    cbnz    x0, fail_close_after_ack
    cbnz    x1, fail_close_after_ack
    ldr     x0, =worker_state
    ldr     x1, =next_wire_byte
    mov     x2, #1
    mov     x3, #358
    ldr     x4, =out_frame
    mov     x5, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_queue_output
    cbnz    x0, fail_output_ack
    cmp     x1, #55
    b.ne    fail_output_ack
    ldr     x9, =out_frame
    ldrb    w10, [x9, #41]
    cmp     w10, #0x48
    b.ne    fail_output_ack
    ldr     x0, =worker_state
    ldr     x1, =good_tx_ack2
    mov     x2, #54
    mov     x3, #359
    ldr     x4, =out_frame
    mov     x5, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_step
    cbnz    x0, fail_output_ack
    cbnz    x1, fail_output_ack
    ldr     x0, =worker_state
    mov     x1, #360
    ldr     x2, =out_frame
    mov     x3, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_close
    cbnz    x0, fail_close_after_ack
    cmp     x1, #54
    b.ne    fail_close_frame
    ldr     x9, =out_frame
    ldrb    w10, [x9, #47]
    cmp     w10, #17
    b.ne    fail_close_flags
    ldrb    w10, [x9, #38]
    cmp     w10, #0x11
    b.ne    fail_close_sequence
    ldrb    w10, [x9, #39]
    cmp     w10, #0x22
    b.ne    fail_close_sequence
    ldrb    w10, [x9, #40]
    cmp     w10, #0x33
    b.ne    fail_close_sequence
    ldrb    w10, [x9, #41]
    cmp     w10, #0x49
    b.ne    fail_close_sequence

    // A 68-byte IPv4 MTU accepts minimum headers but rejects oversized input
    // and output before any TCP sequence/state changes.
    ldr     x9, =worker_state
    mov     w10, #68
    strh    w10, [x9, #K18_NET_WORKER_ST_MTU]
    mov     x0, x9
    bl      k18_net_service_worker_init
    cbnz    x0, fail_init_mtu4
    ldr     x0, =worker_state
    ldr     x1, =oversize_syn4
    mov     x2, #83
    mov     x3, #400
    ldr     x4, =out_frame
    mov     x5, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_step
    cmp     x0, #K18_NET_WORKER_DROP
    b.ne    fail_input_mtu4
    ldr     x9, =worker_state
    ldr     w10, [x9, #K18_NET_WORKER_ST_CONN + K18_TCP_CONN_ST_MODE]
    cmp     w10, #K18_TCP_CONN_LISTEN
    b.ne    fail_input_mtu4
    ldr     x0, =worker_state
    ldr     x1, =oversize_wire_bytes
    mov     x2, #29
    mov     x3, #401
    ldr     x4, =out_frame
    mov     x5, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_queue_output
    cmp     x0, #K18_NET_WORKER_MTU
    b.ne    fail_output_mtu4
    cbnz    x1, fail_output_mtu4
    ldr     x9, =worker_state
    ldr     w10, [x9, #K18_NET_WORKER_ST_CONN + K18_TCP_CONN_ST_SND_NXT]
    ldr     w11, =0x11223344
    cmp     w10, w11
    b.ne    fail_output_mtu4
    ldr     x0, =worker_state
    ldr     x1, =good_syn
    mov     x2, #54
    mov     x3, #402
    ldr     x4, =out_frame
    mov     x5, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_step
    cbnz    x0, fail_input_mtu4
    cmp     x1, #54
    b.ne    fail_input_mtu4
    ldr     x9, =out_frame
    ldrb    w10, [x9, #16]
    cbnz    w10, fail_input_mtu4
    ldrb    w10, [x9, #17]
    cmp     w10, #40
    b.ne    fail_input_mtu4
    ldr     x0, =worker_state
    ldr     x1, =good_ack
    mov     x2, #54
    mov     x3, #403
    ldr     x4, =out_frame
    mov     x5, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_step
    cbnz    x0, fail_input_mtu4
    cbnz    x1, fail_input_mtu4
    ldr     x0, =worker_state
    ldr     x1, =small_wire_bytes
    mov     x2, #28
    mov     x3, #404
    ldr     x4, =out_frame
    mov     x5, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_queue_output
    cbnz    x0, fail_output_mtu4
    cmp     x1, #82
    b.ne    fail_output_mtu4
    ldr     x9, =out_frame
    ldrb    w10, [x9, #16]
    cbnz    w10, fail_output_mtu4
    ldrb    w10, [x9, #17]
    cmp     w10, #68
    b.ne    fail_output_mtu4
    ldr     x0, =worker_state
    mov     x1, #653
    ldr     x2, =retry_frame
    mov     x3, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_poll
    cbnz    x0, fail_output_mtu4
    cbnz    x1, fail_output_mtu4
    ldr     x0, =worker_state
    mov     x1, #654
    ldr     x2, =retry_frame
    mov     x3, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_poll
    cbnz    x0, fail_output_mtu4
    cmp     x1, #82
    b.ne    fail_output_mtu4
    ldr     x9, =out_frame
    ldr     x10, =retry_frame
    mov     x11, #82
2:
    ldrb    w12, [x9], #1
    ldrb    w13, [x10], #1
    cmp     w12, w13
    b.ne    fail_output_mtu4
    subs    x11, x11, #1
    b.ne    2b

    // The same context contract emits a valid IPv6 SYN-ACK when configured
    // with the dual-stack tuple and an explicit MTU.
    ldr     x9, =worker_state
    mov     w10, #6
    strb    w10, [x9, #K18_NET_WORKER_ST_FAMILY]
    mov     w10, #1280
    strh    w10, [x9, #K18_NET_WORKER_ST_MTU]
    add     x0, x9, #K18_NET_WORKER_ST_LOCAL_IP
    ldr     x1, =local_ip6_bytes
    mov     x2, #16
    bl      copy_bytes
    ldr     x9, =worker_state
    add     x0, x9, #K18_NET_WORKER_ST_PEER_IP
    ldr     x1, =peer_ip6_bytes
    mov     x2, #16
    bl      copy_bytes
    ldr     x0, =worker_state
    bl      k18_net_service_worker_init
    cbnz    x0, fail_init6
    ldr     x0, =worker_state
    ldr     x1, =oversize_syn6
    mov     x2, #1315
    mov     x3, #101
    ldr     x4, =out_frame
    mov     x5, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_step
    cmp     x0, #K18_NET_WORKER_DROP
    b.ne    fail_mtu
    ldr     x9, =worker_state
    ldr     w10, [x9, #K18_NET_WORKER_ST_CONN + K18_TCP_CONN_ST_MODE]
    cmp     w10, #K18_TCP_CONN_LISTEN
    b.ne    fail_mtu
    ldr     x0, =worker_state
    ldr     x1, =good_syn6
    mov     x2, #74
    mov     x3, #102
    ldr     x4, =out_frame
    mov     x5, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_step
    cbnz    x0, fail_syn6
    cmp     x1, #74
    b.ne    fail_syn6
    ldr     x9, =out_frame
    ldrb    w10, [x9, #12]
    cmp     w10, #0x86
    b.ne    fail_syn6
    ldrb    w10, [x9, #13]
    cmp     w10, #0xdd
    b.ne    fail_syn6
    ldrb    w10, [x9, #67]
    cmp     w10, #(K18_TCP_FLAG_SYN | K18_TCP_FLAG_ACK)
    b.ne    fail_syn6

    ldr     x0, =msg_pass
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_success
    hlt     #0xf000
1:  wfe
    b       1b

fail_init:
    ldr     x0, =msg_init
    b       fail
fail_init6:
    ldr     x0, =msg_init6
    b       fail
fail_init_mtu4:
    ldr     x0, =msg_init_mtu4
    b       fail
fail_input_mtu4:
    ldr     x0, =msg_input_mtu4
    b       fail
fail_output_mtu4:
    ldr     x0, =msg_output_mtu4
    b       fail
fail_bad_packet:
    ldr     x0, =msg_bad_packet
    b       fail
fail_syn:
    ldr     x0, =msg_syn
    b       fail
fail_syn6:
    ldr     x0, =msg_syn6
    b       fail
fail_ack:
    ldr     x0, =msg_ack
    b       fail
fail_delivery:
    ldr     x0, =msg_delivery
    b       fail
fail_consume:
    ldr     x0, =msg_consume
    b       fail
fail_window:
    ldr     x0, =msg_window
    b       fail
fail_window_update:
    ldr     x0, =msg_window_update
    b       fail
fail_retry_status:
    ldr     x0, =msg_retry_status
    b       fail
fail_retry_len:
    ldr     x0, =msg_retry_len
    b       fail
fail_retry_rxlen:
    ldr     x0, =msg_retry_rxlen
    b       fail
fail_retry_x:
    ldr     x0, =msg_retry_x
    b       fail
fail_retry_y:
    ldr     x0, =msg_retry_y
    b       fail
fail_retry_z:
    ldr     x0, =msg_retry_z
    b       fail
fail_retry_consume:
    ldr     x0, =msg_retry_consume
    b       fail
fail_dup_status:
    ldr     x0, =msg_dup_status
    b       fail
fail_dup_len:
    ldr     x0, =msg_dup_len
    b       fail
fail_dup_window_hi:
    ldr     x0, =msg_dup_window_hi
    b       fail
fail_dup_window_lo:
    ldr     x0, =msg_dup_window_lo
    b       fail
fail_output_capacity:
    ldr     x0, =msg_output_capacity
    b       fail
fail_output_queue:
    ldr     x0, =msg_output_queue
    b       fail
fail_output_busy:
    ldr     x0, =msg_output_busy
    b       fail
fail_poll_empty:
    ldr     x0, =msg_poll_empty
    b       fail
fail_poll_retransmit:
    ldr     x0, =msg_poll_retransmit
    b       fail
fail_output_ack:
    ldr     x0, =msg_output_ack
    b       fail
fail_close_after_ack:
    ldr     x0, =msg_close_after_ack
    b       fail
fail_close_frame:
    ldr     x0, =msg_close_frame
    b       fail
fail_close_flags:
    ldr     x0, =msg_close_flags
    b       fail
fail_close_sequence:
    ldr     x0, =msg_close_sequence
    b       fail
fail_mtu:
    ldr     x0, =msg_mtu
    b       fail
fail_capacity:
    ldr     x0, =msg_capacity
fail:
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_failure
    hlt     #0xf000
2:  wfe
    b       2b

semihost_write0:
    mov     x1, x0
    mov     x0, #4
    hlt     #0xf000
    ret

copy_bytes:
1:  cbz     x2, 2f
    ldrb    w9, [x1], #1
    strb    w9, [x0], #1
    subs    x2, x2, #1
    b.ne    1b
2:  ret

.section .rodata,"a"
#include "worker_vectors.inc"
local_ip6_bytes: .byte 0x20,0x01,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,1
peer_ip6_bytes: .byte 0x20,0x01,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,2
msg_pass: .asciz "NET_SERVICE_WORKER_MODEL_PASS\n"
msg_init: .asciz "NET_SERVICE_WORKER_MODEL_FAIL init\n"
msg_init6: .asciz "NET_SERVICE_WORKER_MODEL_FAIL init6\n"
msg_init_mtu4: .asciz "NET_SERVICE_WORKER_MODEL_FAIL init-mtu4\n"
msg_input_mtu4: .asciz "NET_SERVICE_WORKER_MODEL_FAIL input-mtu4\n"
msg_output_mtu4: .asciz "NET_SERVICE_WORKER_MODEL_FAIL output-mtu4\n"
msg_bad_packet: .asciz "NET_SERVICE_WORKER_MODEL_FAIL malformed\n"
msg_syn: .asciz "NET_SERVICE_WORKER_MODEL_FAIL syn\n"
msg_syn6: .asciz "NET_SERVICE_WORKER_MODEL_FAIL syn6\n"
msg_ack: .asciz "NET_SERVICE_WORKER_MODEL_FAIL ack\n"
msg_delivery: .asciz "NET_SERVICE_WORKER_MODEL_FAIL delivery\n"
msg_consume: .asciz "NET_SERVICE_WORKER_MODEL_FAIL consume\n"
msg_window: .asciz "NET_SERVICE_WORKER_MODEL_FAIL window\n"
msg_window_update: .asciz "NET_SERVICE_WORKER_MODEL_FAIL window-update\n"
msg_retry_status: .asciz "NET_SERVICE_WORKER_MODEL_FAIL retry-status\n"
msg_retry_len: .asciz "NET_SERVICE_WORKER_MODEL_FAIL retry-len\n"
msg_retry_rxlen: .asciz "NET_SERVICE_WORKER_MODEL_FAIL retry-rxlen\n"
msg_retry_x: .asciz "NET_SERVICE_WORKER_MODEL_FAIL retry-x\n"
msg_retry_y: .asciz "NET_SERVICE_WORKER_MODEL_FAIL retry-y\n"
msg_retry_z: .asciz "NET_SERVICE_WORKER_MODEL_FAIL retry-z\n"
msg_retry_consume: .asciz "NET_SERVICE_WORKER_MODEL_FAIL retry-consume\n"
msg_dup_status: .asciz "NET_SERVICE_WORKER_MODEL_FAIL dup-status\n"
msg_dup_len: .asciz "NET_SERVICE_WORKER_MODEL_FAIL dup-len\n"
msg_dup_window_hi: .asciz "NET_SERVICE_WORKER_MODEL_FAIL dup-window-hi\n"
msg_dup_window_lo: .asciz "NET_SERVICE_WORKER_MODEL_FAIL dup-window-lo\n"
msg_output_capacity: .asciz "NET_SERVICE_WORKER_MODEL_FAIL output-capacity\n"
msg_output_queue: .asciz "NET_SERVICE_WORKER_MODEL_FAIL output-queue\n"
msg_output_busy: .asciz "NET_SERVICE_WORKER_MODEL_FAIL output-busy\n"
msg_poll_empty: .asciz "NET_SERVICE_WORKER_MODEL_FAIL poll-empty\n"
msg_poll_retransmit: .asciz "NET_SERVICE_WORKER_MODEL_FAIL poll-retransmit\n"
msg_output_ack: .asciz "NET_SERVICE_WORKER_MODEL_FAIL output-ack\n"
msg_close_after_ack: .asciz "NET_SERVICE_WORKER_MODEL_FAIL close-after-ack\n"
msg_close_frame: .asciz "NET_SERVICE_WORKER_MODEL_FAIL close-frame\n"
msg_close_flags: .asciz "NET_SERVICE_WORKER_MODEL_FAIL close-flags\n"
msg_close_sequence: .asciz "NET_SERVICE_WORKER_MODEL_FAIL close-sequence\n"
msg_mtu: .asciz "NET_SERVICE_WORKER_MODEL_FAIL mtu\n"
msg_capacity: .asciz "NET_SERVICE_WORKER_MODEL_FAIL capacity\n"
tls_wire_bytes: .byte 't','l','s'
next_wire_byte: .byte 'n'
oversize_wire_bytes: .fill 29,1,0xaa
small_wire_bytes: .fill 28,1,0xbb
exit_success: .xword 0x20026, 0
exit_failure: .xword 0x20023, 1

.section .bss,"aw",%nobits
.balign 16
worker_state: .zero K18_NET_WORKER_STATE_BYTES
.balign 16
out_frame: .zero K18_NET_WORKER_MAX_FRAME
.balign 16
retry_frame: .zero K18_NET_WORKER_MAX_FRAME
.balign 16
test_stack: .zero 4096
test_stack_top:

.section .note.GNU-stack,"",%progbits
