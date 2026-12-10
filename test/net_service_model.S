// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
#include "net_service_abi.inc"
#include "net_l2_abi.inc"
#include "net_dhcp_abi.inc"
#if defined(K18_SMP_PRODUCT_CANDIDATE) || defined(K18_SMP_PRODUCT_ROUTE_CANDIDATE)
#include "net_smp_product_abi.inc"
// Isolate the listener's no-worker singleton fallback and flush dependency.
.section .bss,"aw",%nobits
.balign 8
.global k18_net_smp_product_state
k18_net_smp_product_state: .zero K18_NET_SMP_PRODUCT_STATE_BYTES
.text
.global k18_net_smp_product_route_borrowed
k18_net_smp_product_route_borrowed:
    mov     x0, #K18_NET_SMP_PRODUCT_NOT_USED
    ret
.global k18_net_smp_product_flush_synack
k18_net_smp_product_flush_synack:
    mov     x0, xzr
    ret
#endif

.section .text.start,"ax"
.global _start
_start:
    msr     daifset, #15
    adrp    x9, test_stack_top
    add     x9, x9, :lo12:test_stack_top
    mov     sp, x9
    // Strict fake DHCP-bound runtime state; only the public runtime APIs below
    // are exposed to the service model.
    adrp    x19, k18_net_runtime_state
    add     x19, x19, :lo12:k18_net_runtime_state
    ldr     x9, =K18_NETRT_MAGIC
    str     x9, [x19, #K18_NETRT_ST_MAGIC]
    mov     w9, #K18_NETRT_VERSION
    str     w9, [x19, #K18_NETRT_ST_VERSION]
    mov     w9, #K18_NETRT_LEASE_BOUND
    str     w9, [x19, #K18_NETRT_ST_STATUS]
    mov     w9, #1000
    str     w9, [x19, #K18_NETRT_ST_TICK_HZ]
    mov     w9, #2
    strb    w9, [x19, #K18_NETRT_ST_MAC]
    mov     w9, #1
    strb    w9, [x19, #K18_NETRT_ST_MAC + 5]
    mov     w9, #192
    strb    w9, [x19, #K18_NETRT_ST_LEASE + K18_DHCP_OUT_YIADDR]
    mov     w9, #0
    strb    w9, [x19, #K18_NETRT_ST_LEASE + K18_DHCP_OUT_YIADDR + 1]
    mov     w9, #2
    strb    w9, [x19, #K18_NETRT_ST_LEASE + K18_DHCP_OUT_YIADDR + 2]
    mov     w9, #1
    strb    w9, [x19, #K18_NETRT_ST_LEASE + K18_DHCP_OUT_YIADDR + 3]

    // Frame address tuple: client -> server.
    adrp    x20, test_frame_addr
    add     x20, x20, :lo12:test_frame_addr
    mov     w9, #2
    strb    w9, [x20, #K18_TCP_FRAME_ADDR_SRC_MAC]
    mov     w9, #2
    strb    w9, [x20, #K18_TCP_FRAME_ADDR_SRC_MAC + 5]
    mov     w9, #2
    strb    w9, [x20, #K18_TCP_FRAME_ADDR_DST_MAC]
    mov     w9, #1
    strb    w9, [x20, #K18_TCP_FRAME_ADDR_DST_MAC + 5]
    mov     w9, #192
    strb    w9, [x20, #K18_TCP_FRAME_ADDR_SRC_IP]
    mov     w9, #0
    strb    w9, [x20, #K18_TCP_FRAME_ADDR_SRC_IP + 1]
    mov     w9, #2
    strb    w9, [x20, #K18_TCP_FRAME_ADDR_SRC_IP + 2]
    mov     w9, #2
    strb    w9, [x20, #K18_TCP_FRAME_ADDR_SRC_IP + 3]
    mov     w9, #192
    strb    w9, [x20, #K18_TCP_FRAME_ADDR_DST_IP]
    mov     w9, #0
    strb    w9, [x20, #K18_TCP_FRAME_ADDR_DST_IP + 1]
    mov     w9, #2
    strb    w9, [x20, #K18_TCP_FRAME_ADDR_DST_IP + 2]
    mov     w9, #1
    strb    w9, [x20, #K18_TCP_FRAME_ADDR_DST_IP + 3]
    mov     w9, #64
    strb    w9, [x20, #K18_TCP_FRAME_ADDR_TTL]

    // Build the first bare SYN.
    adrp    x21, test_tcp_args
    add     x21, x21, :lo12:test_tcp_args
    mov     w9, #40000
    strh    w9, [x21, #K18_TCP_BUILD_SOURCE_PORT]
    mov     w9, #80
    strh    w9, [x21, #K18_TCP_BUILD_DEST_PORT]
    mov     w9, #1000
    str     w9, [x21, #K18_TCP_BUILD_SEQUENCE]
    mov     w9, #K18_TCP_FLAG_SYN
    strh    w9, [x21, #K18_TCP_BUILD_FLAGS]
    mov     w9, #4096
    strh    w9, [x21, #K18_TCP_BUILD_WINDOW]
    bl      .Lbuild_and_enqueue
    cbnz    x0, .Ltest_fail

    mov     x0, #80
    mov     x1, #1000
    bl      k18_net_service_init
    cbnz    x0, .Ltest_fail
    adrp    x0, k18_net_service_state
    add     x0, x0, :lo12:k18_net_service_state
    bl      k18_net_service_connection_info
    cmp     x0, #K18_NET_SERVICE_ARGUMENT
    b.ne    .Ltest_fail
    adrp    x0, test_connection_info
    add     x0, x0, :lo12:test_connection_info
    add     x0, x0, #1
    bl      k18_net_service_connection_info
    cmp     x0, #K18_NET_SERVICE_ARGUMENT
    b.ne    .Ltest_fail
    adrp    x0, test_connection_info
    add     x0, x0, :lo12:test_connection_info
    bl      k18_net_service_connection_info
    cbnz    x0, .Ltest_fail
    adrp    x9, test_connection_info
    add     x9, x9, :lo12:test_connection_info
    ldr     x10, [x9, #K18_NET_SERVICE_INFO_GENERATION]
    cbnz    x10, .Ltest_fail
    ldr     w10, [x9, #K18_NET_SERVICE_INFO_LIFECYCLE]
    cmp     w10, #K18_NET_SERVICE_LIFE_IDLE
    b.ne    .Ltest_fail
    mov     x0, #100
    bl      k18_net_service_step
    cbnz    x0, .Ltest_fail
    adrp    x0, test_connection_info
    add     x0, x0, :lo12:test_connection_info
    bl      k18_net_service_connection_info
    cbnz    x0, .Ltest_fail
    adrp    x9, test_connection_info
    add     x9, x9, :lo12:test_connection_info
    ldr     x10, [x9, #K18_NET_SERVICE_INFO_GENERATION]
    cmp     x10, #1
    b.ne    .Ltest_fail
    ldr     w10, [x9, #K18_NET_SERVICE_INFO_LIFECYCLE]
    cmp     w10, #K18_NET_SERVICE_LIFE_CONNECTING
    b.ne    .Ltest_fail
    ldr     w10, [x9, #K18_NET_SERVICE_INFO_REMOTE_IP]
    movz    w11, #0x00c0
    movk    w11, #0x0202, lsl #16
    cmp     w10, w11
    b.ne    .Ltest_fail
    ldrh    w10, [x9, #K18_NET_SERVICE_INFO_REMOTE_PORT]
    mov     w11, #40000
    cmp     w10, w11
    b.ne    .Ltest_fail
    adrp    x9, test_tx_count
    add     x9, x9, :lo12:test_tx_count
    ldr     w10, [x9]
    cmp     w10, #1
    b.ne    .Ltest_fail
    bl      .Lcheck_synack
    cbnz    x0, .Ltest_fail

    // No retransmit before the exact deadline; one retransmit at deadline.
    adrp    x19, k18_net_service_state
    add     x19, x19, :lo12:k18_net_service_state
    add     x20, x19, #K18_NET_SERVICE_ST_CONN
    ldr     x21, [x20, #K18_TCP_CONN_ST_DEADLINE]
    sub     x0, x21, #1
    bl      k18_net_service_step
    cbnz    x0, .Ltest_fail
    adrp    x9, test_tx_count
    add     x9, x9, :lo12:test_tx_count
    ldr     w10, [x9]
    cmp     w10, #1
    b.ne    .Ltest_fail
    mov     x0, x21
    bl      k18_net_service_step
    cmp     x0, #K18_NET_SERVICE_BUSY
    b.ne    .Ltest_fail
    adrp    x9, test_tx_count
    add     x9, x9, :lo12:test_tx_count
    ldr     w10, [x9]
    cmp     w10, #1
    b.ne    .Ltest_fail
    adrp    x9, test_tx_complete
    add     x9, x9, :lo12:test_tx_complete
    mov     w10, #1
    str     w10, [x9]
    add     x0, x21, #1
    bl      k18_net_service_step
    cbnz    x0, .Ltest_fail
    adrp    x9, test_tx_count
    add     x9, x9, :lo12:test_tx_count
    ldr     w10, [x9]
    cmp     w10, #2
    b.ne    .Ltest_fail

    // Complete passive handshake with the exact sequence and ACK.
    bl      .Lprepare_client_args
    mov     w9, #1001
    str     w9, [x21, #K18_TCP_BUILD_SEQUENCE]
    ldr     w9, =0x11223345
    str     w9, [x21, #K18_TCP_BUILD_ACK_NUMBER]
    mov     w9, #K18_TCP_FLAG_ACK
    strh    w9, [x21, #K18_TCP_BUILD_FLAGS]
    bl      .Lbuild_and_enqueue
    cbnz    x0, .Ltest_fail
    mov     x0, #351
    bl      k18_net_service_step
    cbnz    x0, .Ltest_fail
    ldr     w9, [x19, #K18_NET_SERVICE_ST_CONN + K18_TCP_CONN_ST_MODE]
    cmp     w9, #K18_TCP_CONN_ESTABLISHED
    b.ne    .Ltest_fail
    adrp    x0, test_connection_info
    add     x0, x0, :lo12:test_connection_info
    bl      k18_net_service_connection_info
    cbnz    x0, .Ltest_fail
    adrp    x9, test_connection_info
    add     x9, x9, :lo12:test_connection_info
    ldr     w10, [x9, #K18_NET_SERVICE_INFO_LIFECYCLE]
    cmp     w10, #K18_NET_SERVICE_LIFE_ACTIVE
    b.ne    .Ltest_fail

    // Delivery is copied into service-owned bytes before runtime rearm; TX is
    // only allowed once the borrowed-page flag has been cleared.
    bl      .Lprepare_client_args
    mov     w9, #1001
    str     w9, [x21, #K18_TCP_BUILD_SEQUENCE]
    ldr     w9, =0x11223345
    str     w9, [x21, #K18_TCP_BUILD_ACK_NUMBER]
    mov     w9, #(K18_TCP_FLAG_PSH | K18_TCP_FLAG_ACK)
    strh    w9, [x21, #K18_TCP_BUILD_FLAGS]
    mov     x9, #3
    adrp    x10, test_payload
    add     x10, x10, :lo12:test_payload
    adrp    x11, test_input_payload_ptr
    add     x11, x11, :lo12:test_input_payload_ptr
    str     x10, [x11]
    adrp    x11, test_input_payload_len
    add     x11, x11, :lo12:test_input_payload_len
    str     x9, [x11]
    adrp    x11, test_delivery_check
    add     x11, x11, :lo12:test_delivery_check
    mov     w12, #1
    str     w12, [x11]
    bl      .Lbuild_and_enqueue
    cbnz    x0, .Ltest_fail
    mov     x0, #352
    bl      k18_net_service_step
    cmp     x0, #K18_NET_SERVICE_BUSY
    b.ne    .Ltest_fail
    adrp    x9, test_tx_complete
    add     x9, x9, :lo12:test_tx_complete
    mov     w10, #1
    str     w10, [x9]
    mov     x0, #353
    bl      k18_net_service_step
    cbnz    x0, .Ltest_fail
    adrp    x9, test_delivery_ok
    add     x9, x9, :lo12:test_delivery_ok
    ldr     w10, [x9]
    cmp     w10, #1
    b.ne    .Ltest_fail
    adrp    x9, test_tx_count
    add     x9, x9, :lo12:test_tx_count
    ldr     w10, [x9]
    cmp     w10, #3
    b.ne    .Ltest_fail

    // An unrelated source address and a bad TCP checksum are ignored and
    // rearmed without advancing RCV.NXT or changing the live connection tuple.
    bl      .Lprepare_client_args
    mov     w9, #1004
    str     w9, [x21, #K18_TCP_BUILD_SEQUENCE]
    ldr     w9, =0x11223345
    str     w9, [x21, #K18_TCP_BUILD_ACK_NUMBER]
    mov     w9, #K18_TCP_FLAG_ACK
    strh    w9, [x21, #K18_TCP_BUILD_FLAGS]
    adrp    x10, test_frame_addr
    add     x10, x10, :lo12:test_frame_addr
    mov     w9, #99
    strb    w9, [x10, #K18_TCP_FRAME_ADDR_SRC_IP + 3]
    bl      .Lbuild_and_enqueue
    cbnz    x0, .Ltest_fail
    mov     x0, #354
    bl      k18_net_service_step
    cbnz    x0, .Ltest_fail
    adrp    x9, k18_net_service_state
    add     x9, x9, :lo12:k18_net_service_state
    ldr     w10, [x9, #K18_NET_SERVICE_ST_CONN + K18_TCP_CONN_ST_RCV_NXT]
    cmp     w10, #1004
    b.ne    .Ltest_fail
    adrp    x9, test_tx_count
    add     x9, x9, :lo12:test_tx_count
    ldr     w10, [x9]
    cmp     w10, #3
    b.ne    .Ltest_fail
    adrp    x10, test_frame_addr
    add     x10, x10, :lo12:test_frame_addr
    mov     w9, #2
    strb    w9, [x10, #K18_TCP_FRAME_ADDR_SRC_IP + 3]
    bl      .Lbuild_and_enqueue
    cbnz    x0, .Ltest_fail
    adrp    x10, test_input_frame
    add     x10, x10, :lo12:test_input_frame
    ldrb    w9, [x10, #50]
    eor     w9, w9, #1
    strb    w9, [x10, #50]
    mov     x0, #355
    bl      k18_net_service_step
    cbnz    x0, .Ltest_fail
    ldr     w10, [x19, #K18_NET_SERVICE_ST_CONN + K18_TCP_CONN_ST_RCV_NXT]
    cmp     w10, #1004
    b.ne    .Ltest_fail
    adrp    x9, test_tx_count
    add     x9, x9, :lo12:test_tx_count
    ldr     w10, [x9]
    cmp     w10, #3
    b.ne    .Ltest_fail

    // A second payload arriving before the app drains its one-slot buffer is
    // acknowledged with a zero window; RCV.NXT and the copied bytes stay put.
    bl      .Lprepare_client_args
    mov     w9, #1004
    str     w9, [x21, #K18_TCP_BUILD_SEQUENCE]
    ldr     w9, =0x11223345
    str     w9, [x21, #K18_TCP_BUILD_ACK_NUMBER]
    mov     w9, #(K18_TCP_FLAG_PSH | K18_TCP_FLAG_ACK)
    strh    w9, [x21, #K18_TCP_BUILD_FLAGS]
    adrp    x10, test_send_payload
    add     x10, x10, :lo12:test_send_payload
    adrp    x11, test_input_payload_ptr
    add     x11, x11, :lo12:test_input_payload_ptr
    str     x10, [x11]
    adrp    x11, test_input_payload_len
    add     x11, x11, :lo12:test_input_payload_len
    mov     x9, #1
    str     x9, [x11]
    bl      .Lbuild_and_enqueue
    cbnz    x0, .Ltest_fail
    mov     x0, #356
    bl      k18_net_service_step
    cmp     x0, #K18_NET_SERVICE_BUSY
    b.ne    .Ltest_fail
    ldr     w10, [x19, #K18_NET_SERVICE_ST_CONN + K18_TCP_CONN_ST_RCV_NXT]
    cmp     w10, #1004
    b.ne    .Ltest_fail
    ldr     x10, [x19, #K18_NET_SERVICE_ST_RX_LEN]
    cmp     x10, #3
    b.ne    .Ltest_fail
    add     x9, x19, #K18_NET_SERVICE_ST_FRAME
    ldrb    w10, [x9, #47]
    cmp     w10, #K18_TCP_FLAG_ACK
    b.ne    .Ltest_fail
    ldrh    w10, [x9, #48]
    cbnz    w10, .Ltest_fail
    adrp    x9, test_tx_complete
    add     x9, x9, :lo12:test_tx_complete
    mov     w10, #1
    str     w10, [x9]
    mov     x0, #357
    bl      k18_net_service_step
    cbnz    x0, .Ltest_fail
    adrp    x9, test_tx_frame
    add     x9, x9, :lo12:test_tx_frame
    ldrb    w10, [x9, #47]
    cmp     w10, #K18_TCP_FLAG_ACK
    b.ne    .Ltest_fail
    ldrh    w10, [x9, #48]
    cbnz    w10, .Ltest_fail

    // A too-small receive buffer preserves pending data, then the exact-sized
    // call copies and wipes the single delivery slot.
    adrp    x0, test_receive_output
    add     x0, x0, :lo12:test_receive_output
    mov     x1, #2
    bl      k18_net_service_receive
    cmp     x0, #K18_NET_SERVICE_CAPACITY
    b.ne    .Ltest_fail
    cmp     x1, #3
    b.ne    .Ltest_fail
    adrp    x0, test_receive_output
    add     x0, x0, :lo12:test_receive_output
    mov     x1, #3
    bl      k18_net_service_receive
    cbnz    x0, .Ltest_fail
    cmp     x1, #3
    b.ne    .Ltest_fail
    adrp    x9, test_receive_output
    add     x9, x9, :lo12:test_receive_output
    ldrb    w10, [x9]
    cmp     w10, #'a'
    b.ne    .Ltest_fail
    ldrb    w10, [x9, #1]
    cmp     w10, #'b'
    b.ne    .Ltest_fail
    ldrb    w10, [x9, #2]
    cmp     w10, #'c'
    b.ne    .Ltest_fail

    // Draining the buffer schedules a window update. It advertises all 1024
    // bytes again even when the preceding TX descriptor is still occupied.
    mov     x0, #358
    bl      k18_net_service_step
    cmp     x0, #K18_NET_SERVICE_BUSY
    b.ne    .Ltest_fail
    add     x9, x19, #K18_NET_SERVICE_ST_FRAME
    ldrb    w10, [x9, #47]
    cmp     w10, #K18_TCP_FLAG_ACK
    b.ne    .Ltest_fail
    ldrh    w10, [x9, #48]
    cmp     w10, #4
    b.ne    .Ltest_fail
    adrp    x9, test_tx_complete
    add     x9, x9, :lo12:test_tx_complete
    mov     w10, #1
    str     w10, [x9]
    mov     x0, #359
    bl      k18_net_service_step
    cbnz    x0, .Ltest_fail
    adrp    x9, test_tx_frame
    add     x9, x9, :lo12:test_tx_frame
    ldrb    w10, [x9, #47]
    cmp     w10, #K18_TCP_FLAG_ACK
    b.ne    .Ltest_fail
    ldrh    w10, [x9, #48]
    cmp     w10, #4
    b.ne    .Ltest_fail

    // A zero-window probe at RCV.NXT-1 receives an ACK with restored space,
    // while the probe byte itself is not delivered or counted in RCV.NXT.
    bl      .Lprepare_client_args
    mov     w9, #1003
    str     w9, [x21, #K18_TCP_BUILD_SEQUENCE]
    ldr     w9, =0x11223345
    str     w9, [x21, #K18_TCP_BUILD_ACK_NUMBER]
    mov     w9, #K18_TCP_FLAG_ACK
    strh    w9, [x21, #K18_TCP_BUILD_FLAGS]
    adrp    x10, test_send_payload
    add     x10, x10, :lo12:test_send_payload
    adrp    x11, test_input_payload_ptr
    add     x11, x11, :lo12:test_input_payload_ptr
    str     x10, [x11]
    adrp    x11, test_input_payload_len
    add     x11, x11, :lo12:test_input_payload_len
    mov     x9, #1
    str     x9, [x11]
    bl      .Lbuild_and_enqueue
    cbnz    x0, .Ltest_fail
    mov     x0, #360
    bl      k18_net_service_step
    cmp     x0, #K18_NET_SERVICE_BUSY
    b.ne    .Ltest_fail
    ldr     w10, [x19, #K18_NET_SERVICE_ST_CONN + K18_TCP_CONN_ST_RCV_NXT]
    cmp     w10, #1004
    b.ne    .Ltest_fail
    ldr     x10, [x19, #K18_NET_SERVICE_ST_RX_LEN]
    cbnz    x10, .Ltest_fail
    add     x9, x19, #K18_NET_SERVICE_ST_FRAME
    ldrh    w10, [x9, #48]
    cmp     w10, #4
    b.ne    .Ltest_fail
    adrp    x9, test_tx_complete
    add     x9, x9, :lo12:test_tx_complete
    mov     w10, #1
    str     w10, [x9]
    mov     x0, #361
    bl      k18_net_service_step
    cbnz    x0, .Ltest_fail
    adrp    x9, test_tx_frame
    add     x9, x9, :lo12:test_tx_frame
    ldrb    w10, [x9, #47]
    cmp     w10, #K18_TCP_FLAG_ACK
    b.ne    .Ltest_fail
    ldrh    w10, [x9, #48]
    cmp     w10, #4
    b.ne    .Ltest_fail

    // The public send API consumes data once even when the TX descriptor is
    // busy. After completion, verify the retained frame contains the bytes.
    adrp    x0, test_send_payload
    add     x0, x0, :lo12:test_send_payload
    mov     x1, #3
    mov     x2, #362
    bl      k18_net_service_send
    cmp     x0, #K18_NET_SERVICE_QUEUED
    b.ne    .Ltest_fail
    adrp    x9, test_tx_complete
    add     x9, x9, :lo12:test_tx_complete
    mov     w10, #1
    str     w10, [x9]
    mov     x0, #363
    bl      k18_net_service_step
    cbnz    x0, .Ltest_fail
    ldr     x9, =test_maintenance_pending
    ldr     x10, [x9]
    cmp     x10, #57                 // Exact pending application frame length.
    b.ne    .Ltest_fail
    adrp    x9, test_tx_len
    add     x9, x9, :lo12:test_tx_len
    ldr     x10, [x9]
    cmp     x10, #57
    b.ne    .Ltest_fail
    adrp    x9, test_tx_frame
    add     x9, x9, :lo12:test_tx_frame
    ldrb    w10, [x9, #47]
    cmp     w10, #(K18_TCP_FLAG_PSH | K18_TCP_FLAG_ACK)
    b.ne    .Ltest_fail
    ldrb    w10, [x9, #54]
    cmp     w10, #'x'
    b.ne    .Ltest_fail
    ldrb    w10, [x9, #55]
    cmp     w10, #'y'
    b.ne    .Ltest_fail
    ldrb    w10, [x9, #56]
    cmp     w10, #'z'
    b.ne    .Ltest_fail
    ldr     x0, =msg_pending_poll_pass
    bl      semihost_write0

    // A second TCP write before the peer ACKs the first is transient back
    // pressure. The bytes remain unaccepted and must be retried by the caller.
    adrp    x0, test_send_payload
    add     x0, x0, :lo12:test_send_payload
    mov     x1, #3
    mov     x2, #364
    bl      k18_net_service_send
    cmp     x0, #K18_NET_SERVICE_BUSY
    b.ne    .Ltest_fail
    adrp    x9, k18_net_service_state
    add     x9, x9, :lo12:k18_net_service_state
    ldr     x10, [x9, #K18_NET_SERVICE_ST_TX_PENDING_LEN]
    cbnz    x10, .Ltest_fail
    ldr     w10, [x9, #K18_NET_SERVICE_ST_CONN + K18_TCP_CONN_ST_TX_LEN]
    cmp     w10, #3
    b.ne    .Ltest_fail
    mov     x0, #365
    bl      k18_net_service_close
    cmp     x0, #K18_NET_SERVICE_BUSY
    b.ne    .Ltest_fail

    // FIN is acknowledged, application close emits FIN, and final ACK returns
    // the one connection slot to LISTEN for the next client.
    bl      .Lprepare_client_args
    mov     w9, #1004
    str     w9, [x21, #K18_TCP_BUILD_SEQUENCE]
    ldr     w9, =0x11223348
    str     w9, [x21, #K18_TCP_BUILD_ACK_NUMBER]
    mov     w9, #(K18_TCP_FLAG_FIN | K18_TCP_FLAG_ACK)
    strh    w9, [x21, #K18_TCP_BUILD_FLAGS]
    bl      .Lbuild_and_enqueue
    cbnz    x0, .Ltest_fail
    mov     x0, #364
    bl      k18_net_service_step
    cmp     x0, #K18_NET_SERVICE_BUSY
    b.ne    .Ltest_fail
    adrp    x9, test_tx_complete
    add     x9, x9, :lo12:test_tx_complete
    mov     w10, #1
    str     w10, [x9]
    mov     x0, #365
    bl      k18_net_service_step
    cbnz    x0, .Ltest_fail
    mov     x0, #366
    bl      k18_net_service_close
    cmp     x0, #K18_NET_SERVICE_QUEUED
    b.ne    .Ltest_fail
    adrp    x9, test_tx_complete
    add     x9, x9, :lo12:test_tx_complete
    mov     w10, #1
    str     w10, [x9]
    mov     x0, #367
    bl      k18_net_service_step
    cbnz    x0, .Ltest_fail
    bl      .Lprepare_client_args
    mov     w9, #1005
    str     w9, [x21, #K18_TCP_BUILD_SEQUENCE]
    ldr     w9, =0x11223349
    str     w9, [x21, #K18_TCP_BUILD_ACK_NUMBER]
    mov     w9, #K18_TCP_FLAG_ACK
    strh    w9, [x21, #K18_TCP_BUILD_FLAGS]
    bl      .Lbuild_and_enqueue
    cbnz    x0, .Ltest_fail
    mov     x0, #368
    bl      k18_net_service_step
    cbnz    x0, .Ltest_fail
    adrp    x9, k18_net_service_state
    add     x9, x9, :lo12:k18_net_service_state
    ldr     w10, [x9, #K18_NET_SERVICE_ST_CONN + K18_TCP_CONN_ST_MODE]
    cmp     w10, #K18_TCP_CONN_LISTEN
    b.ne    .Ltest_fail
    ldrh    w10, [x9, #K18_NET_SERVICE_ST_REMOTE_PORT]
    cbnz    w10, .Ltest_fail
    adrp    x0, test_connection_info
    add     x0, x0, :lo12:test_connection_info
    bl      k18_net_service_connection_info
    cbnz    x0, .Ltest_fail
    adrp    x9, test_connection_info
    add     x9, x9, :lo12:test_connection_info
    ldr     x10, [x9, #K18_NET_SERVICE_INFO_GENERATION]
    cmp     x10, #1
    b.ne    .Ltest_fail
    ldr     w10, [x9, #K18_NET_SERVICE_INFO_LIFECYCLE]
    cmp     w10, #K18_NET_SERVICE_LIFE_ENDED
    b.ne    .Ltest_fail
    ldrh    w10, [x9, #K18_NET_SERVICE_INFO_REMOTE_PORT]
    mov     w11, #40000
    cmp     w10, w11
    b.ne    .Ltest_fail

    // A second client opens the reused listener while the fake device keeps
    // its one TX descriptor forever. Retransmit deadlines must still advance,
    // then the connection must fail closed after its bounded retry budget.
    bl      .Lprepare_client_args
    mov     w9, #40000
    strh    w9, [x21, #K18_TCP_BUILD_SOURCE_PORT]
    mov     w9, #80
    strh    w9, [x21, #K18_TCP_BUILD_DEST_PORT]
    mov     w9, #2000
    str     w9, [x21, #K18_TCP_BUILD_SEQUENCE]
    mov     w9, #K18_TCP_FLAG_SYN
    strh    w9, [x21, #K18_TCP_BUILD_FLAGS]
    bl      .Lbuild_and_enqueue
    cbnz    x0, .Ltest_fail
    mov     x0, #400
    bl      k18_net_service_step
    cmp     x0, #K18_NET_SERVICE_BUSY
    b.ne    .Ltest_fail
    adrp    x0, test_connection_info
    add     x0, x0, :lo12:test_connection_info
    bl      k18_net_service_connection_info
    cbnz    x0, .Ltest_fail
    adrp    x9, test_connection_info
    add     x9, x9, :lo12:test_connection_info
    ldr     x10, [x9, #K18_NET_SERVICE_INFO_GENERATION]
    cmp     x10, #2
    b.ne    .Ltest_fail
    ldr     w10, [x9, #K18_NET_SERVICE_INFO_LIFECYCLE]
    cmp     w10, #K18_NET_SERVICE_LIFE_CONNECTING
    b.ne    .Ltest_fail
    mov     x23, #0
.Lstalled_tx_poll:
    adrp    x9, k18_net_service_state
    add     x9, x9, :lo12:k18_net_service_state
    add     x10, x9, #K18_NET_SERVICE_ST_CONN
    ldr     x0, [x10, #K18_TCP_CONN_ST_DEADLINE]
    bl      k18_net_service_step
    cmp     x0, #K18_NET_SERVICE_TCP
    b.eq    .Lstalled_tx_closed
    cmp     x0, #K18_NET_SERVICE_BUSY
    b.ne    .Ltest_fail
    add     x23, x23, #1
    cmp     x23, #8
    b.lo    .Lstalled_tx_poll
    b       .Ltest_fail
.Lstalled_tx_closed:
    adrp    x9, k18_net_service_state
    add     x9, x9, :lo12:k18_net_service_state
    ldr     w10, [x9, #K18_NET_SERVICE_ST_STATUS]
    cmp     w10, #K18_NET_SERVICE_FAILED
    b.ne    .Ltest_fail
    ldr     w10, [x9, #K18_NET_SERVICE_ST_ERROR]
    cmp     w10, #K18_NET_SERVICE_TCP
    b.ne    .Ltest_fail
    adrp    x0, test_connection_info
    add     x0, x0, :lo12:test_connection_info
    bl      k18_net_service_connection_info
    cbnz    x0, .Ltest_fail
    adrp    x9, test_connection_info
    add     x9, x9, :lo12:test_connection_info
    ldr     w10, [x9, #K18_NET_SERVICE_INFO_LIFECYCLE]
    cmp     w10, #K18_NET_SERVICE_LIFE_FAILED
    b.ne    .Ltest_fail

    // An expired lease blocks timer work and pending TX before submission.
    mov     x0, #80
    mov     x1, #1000
    bl      k18_net_service_init
    cbnz    x0, .Ltest_fail
    adrp    x9, test_lease_expired
    add     x9, x9, :lo12:test_lease_expired
    mov     w10, #1
    str     w10, [x9]
    adrp    x19, k18_net_service_state
    add     x19, x19, :lo12:k18_net_service_state
    mov     x10, #64
    str     x10, [x19, #K18_NET_SERVICE_ST_TX_PENDING_LEN]
    adrp    x9, test_tx_count
    add     x9, x9, :lo12:test_tx_count
    ldr     w20, [x9]
    mov     x0, #500
    bl      k18_net_service_step
    cmp     x0, #K18_NET_SERVICE_RUNTIME
    b.ne    .Llease_test_fail
    ldr     w10, [x19, #K18_NET_SERVICE_ST_STATUS]
    cmp     w10, #K18_NET_SERVICE_FAILED
    b.ne    .Llease_test_fail
    adrp    x9, test_tx_count
    add     x9, x9, :lo12:test_tx_count
    ldr     w10, [x9]
    cmp     w10, w20
    b.ne    .Llease_test_fail

    // New application writes and close requests are also rejected before
    // they can alter TCP state once lease validation fails.
    mov     x0, #80
    mov     x1, #1000
    bl      k18_net_service_init
    cbnz    x0, .Llease_test_fail
    adrp    x0, test_send_payload
    add     x0, x0, :lo12:test_send_payload
    mov     x1, #3
    mov     x2, #501
    bl      k18_net_service_send
    cmp     x0, #K18_NET_SERVICE_RUNTIME
    b.ne    .Llease_test_fail
    mov     x0, #80
    mov     x1, #1000
    bl      k18_net_service_init
    cbnz    x0, .Llease_test_fail
    mov     x0, #502
    bl      k18_net_service_close
    cmp     x0, #K18_NET_SERVICE_RUNTIME
    b.ne    .Llease_test_fail

    ldr     x9, =test_rearm_counts
    ldp     w10, w11, [x9]
    cmp     w10, #4                 // One initial rearm per service init.
    b.ne    .Ltest_fail
    ldr     x9, =test_event_index
    ldr     w9, [x9]
    cmp     w11, w9                 // Exactly one rearm per borrowed packet.
    b.ne    .Ltest_fail
    bl      .Ltest_connecting_fin_reuse
    cbnz    x0, .Ltest_fail
#if K18_IPV6_SERVICE
    b       test_ipv6_service
.Ltest_ipv6_done:
#endif
    ldr     x0, =msg_pass
    bl      semihost_write0
    mov     x0, xzr
    b       .Ltest_exit
.Ltest_fail:
    ldr     x0, =msg_fail
    bl      semihost_write0
    mov     x0, #1
    b       .Ltest_exit
.Llease_test_fail:
    ldr     x0, =msg_fail_lease
    bl      semihost_write0
    mov     x0, #1
    b       .Ltest_exit
#if K18_IPV6_SERVICE
#include "net_service_ipv6_model.inc"
#endif
.Ltest_exit:
    cbnz    x0, .Ltest_exit_failure
    mov     x0, #0x20
    ldr     x1, =exit_success
    hlt     #0xf000
    b       .Ltest_exit
.Ltest_exit_failure:
    mov     x0, #0x20
    ldr     x1, =exit_failure
    hlt     #0xf000
    b       .Ltest_exit

// Build an Ethernet/IPv4/TCP input frame from current tuple/args/payload and
// append its view to the fake runtime's one-way RX event list.
.Lbuild_and_enqueue:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    adrp    x19, test_frame_addr
    add     x19, x19, :lo12:test_frame_addr
    adrp    x20, test_tcp_args
    add     x20, x20, :lo12:test_tcp_args
    adrp    x9, test_input_payload_ptr
    add     x9, x9, :lo12:test_input_payload_ptr
    ldr     x2, [x9]
    adrp    x9, test_input_payload_len
    add     x9, x9, :lo12:test_input_payload_len
    ldr     x3, [x9]
    adrp    x4, test_input_frame
    add     x4, x4, :lo12:test_input_frame
    mov     x0, x19
    mov     x1, x20
    mov     x5, #K18_NET_SERVICE_FRAME_BYTES
    adrp    x6, test_input_segment
    add     x6, x6, :lo12:test_input_segment
    mov     x7, #K18_NET_SERVICE_SEG_BYTES
    bl      k18_net_tcp_frame4_build
    cbnz    x0, .Lbuild_return
    adrp    x9, test_input_frame_len
    add     x9, x9, :lo12:test_input_frame_len
    str     x1, [x9]
    adrp    x9, test_event_count
    add     x9, x9, :lo12:test_event_count
    ldr     w10, [x9]
    cmp     w10, #16
    b.hs    .Lbuild_error
    adrp    x9, test_input_frame
    add     x9, x9, :lo12:test_input_frame
    adrp    x11, test_event_ptrs
    add     x11, x11, :lo12:test_event_ptrs
    str     x9, [x11, x10, lsl #3]
    adrp    x11, test_input_frame_len
    add     x11, x11, :lo12:test_input_frame_len
    ldr     x12, [x11]
    adrp    x11, test_event_lens
    add     x11, x11, :lo12:test_event_lens
    str     x12, [x11, x10, lsl #3]
    add     w10, w10, #1
    adrp    x9, test_event_count
    add     x9, x9, :lo12:test_event_count
    str     w10, [x9]
    mov     x0, xzr
    b       .Lbuild_return
.Lbuild_error:
    mov     x0, #1
.Lbuild_return:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

// A peer may combine the final handshake ACK with FIN. The one-slot service
// must actively close that half-open application session and accept another
// client after the peer ACKs the server FIN.
.Ltest_connecting_fin_reuse:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    adrp    x9, test_event_count
    add     x9, x9, :lo12:test_event_count
    stp     wzr, wzr, [x9]
    adrp    x9, test_tx_outstanding
    add     x9, x9, :lo12:test_tx_outstanding
    str     wzr, [x9]
    adrp    x9, test_tx_complete
    add     x9, x9, :lo12:test_tx_complete
    str     wzr, [x9]
    adrp    x9, test_borrow_active
    add     x9, x9, :lo12:test_borrow_active
    str     wzr, [x9]
    adrp    x9, test_lease_expired
    add     x9, x9, :lo12:test_lease_expired
    str     wzr, [x9]
    mov     x0, #80
    mov     x1, #1000
    bl      k18_net_service_init
    cbnz    x0, .Learly_fin_fail_init

    // Open the listener and transmit SYN-ACK for the first client.
    bl      .Lprepare_client_args
    mov     w9, #1000
    str     w9, [x21, #K18_TCP_BUILD_SEQUENCE]
    mov     w9, #K18_TCP_FLAG_SYN
    strh    w9, [x21, #K18_TCP_BUILD_FLAGS]
    bl      .Lbuild_and_enqueue
    cbnz    x0, .Learly_fin_fail_syn_build
    mov     x0, #100
    bl      k18_net_service_step
    cbnz    x0, .Learly_fin_fail_syn_step

    // Complete the handshake and close the peer's send side in one segment.
    adrp    x9, test_tx_complete
    add     x9, x9, :lo12:test_tx_complete
    mov     w10, #1
    str     w10, [x9]
    bl      .Lprepare_client_args
    mov     w9, #1001
    str     w9, [x21, #K18_TCP_BUILD_SEQUENCE]
    ldr     w9, =0x11223345
    str     w9, [x21, #K18_TCP_BUILD_ACK_NUMBER]
    mov     w9, #(K18_TCP_FLAG_FIN | K18_TCP_FLAG_ACK)
    strh    w9, [x21, #K18_TCP_BUILD_FLAGS]
    // The final handshake ACK may also carry data. It must not escape the
    // rejected connection's half-open lifecycle through the service RX slot.
    adrp    x10, test_payload
    add     x10, x10, :lo12:test_payload
    adrp    x11, test_input_payload_ptr
    add     x11, x11, :lo12:test_input_payload_ptr
    str     x10, [x11]
    adrp    x11, test_input_payload_len
    add     x11, x11, :lo12:test_input_payload_len
    mov     x9, #3
    str     x9, [x11]
    bl      .Lbuild_and_enqueue
    cbnz    x0, .Learly_fin_fail_fin_build
    adrp    x9, test_input_frame_len
    add     x9, x9, :lo12:test_input_frame_len
    ldr     x9, [x9]
    cmp     x9, #57
    b.ne    .Learly_fin_fail_fin_build
    mov     x0, #101
    bl      k18_net_service_step
    cbnz    x0, .Learly_fin_fail_fin_step
    adrp    x19, k18_net_service_state
    add     x19, x19, :lo12:k18_net_service_state
    add     x20, x19, #K18_NET_SERVICE_ST_CONN
    ldr     w9, [x20, #K18_TCP_CONN_ST_MODE]
    cmp     w9, #K18_TCP_CONN_LAST_ACK
    b.ne    .Learly_fin_fail_mode
    ldr     w9, [x19, #K18_NET_SERVICE_ST_LIFECYCLE]
    cmp     w9, #K18_NET_SERVICE_LIFE_CONNECTING
    b.ne    .Learly_fin_fail_lifecycle
    // k18_tcp_conn_close starts a fresh operation and clears its borrowed
    // delivery view before the service's common receive-copy path.
    ldr     x9, [x20, #K18_TCP_CONN_ST_DELIVER_LEN]
    cbnz    x9, .Learly_fin_fail_delivery
    ldr     x9, [x19, #K18_NET_SERVICE_ST_RX_LEN]
    cbnz    x9, .Learly_fin_fail_rx_slot

    // A valid final ACK retires the rejected session and reopens the listener.
    adrp    x9, test_tx_complete
    add     x9, x9, :lo12:test_tx_complete
    mov     w10, #1
    str     w10, [x9]
    bl      .Lprepare_client_args
    mov     w9, #1005
    str     w9, [x21, #K18_TCP_BUILD_SEQUENCE]
    ldr     w9, =0x11223346
    str     w9, [x21, #K18_TCP_BUILD_ACK_NUMBER]
    mov     w9, #K18_TCP_FLAG_ACK
    strh    w9, [x21, #K18_TCP_BUILD_FLAGS]
    bl      .Lbuild_and_enqueue
    cbnz    x0, .Learly_fin_fail_ack_build
    mov     x0, #102
    bl      k18_net_service_step
    cbnz    x0, .Learly_fin_fail_ack_step
    ldr     w9, [x20, #K18_TCP_CONN_ST_MODE]
    cmp     w9, #K18_TCP_CONN_LISTEN
    b.ne    .Learly_fin_fail_listen
    ldr     w9, [x19, #K18_NET_SERVICE_ST_LIFECYCLE]
    cmp     w9, #K18_NET_SERVICE_LIFE_ENDED
    b.ne    .Learly_fin_fail_ended

    // A distinct new SYN is accepted after the bounded close.
    bl      .Lprepare_client_args
    mov     w9, #40001
    strh    w9, [x21, #K18_TCP_BUILD_SOURCE_PORT]
    mov     w9, #2000
    str     w9, [x21, #K18_TCP_BUILD_SEQUENCE]
    mov     w9, #K18_TCP_FLAG_SYN
    strh    w9, [x21, #K18_TCP_BUILD_FLAGS]
    bl      .Lbuild_and_enqueue
    cbnz    x0, .Learly_fin_fail_new_build
    mov     x0, #103
    bl      k18_net_service_step
    cbnz    x0, .Learly_fin_fail_new_step
    ldr     x9, [x19, #K18_NET_SERVICE_ST_GENERATION]
    cmp     x9, #2
    b.ne    .Learly_fin_fail_generation
    ldr     w9, [x19, #K18_NET_SERVICE_ST_LIFECYCLE]
    cmp     w9, #K18_NET_SERVICE_LIFE_CONNECTING
    b.ne    .Learly_fin_fail_new_lifecycle
    ldr     x9, [x19, #K18_NET_SERVICE_ST_RX_LEN]
    cbnz    x9, .Learly_fin_fail_new_rx_slot
    // The next peer's application receive call must not observe the rejected
    // peer's ACK+FIN payload.
    adrp    x0, test_receive_output
    add     x0, x0, :lo12:test_receive_output
    mov     x1, #K18_NET_SERVICE_MAX_DATA
    bl      k18_net_service_receive
    cmp     x0, #K18_NET_SERVICE_EMPTY
    b.ne    .Learly_fin_fail_new_rx_slot
    cbnz    x1, .Learly_fin_fail_new_rx_slot
    ldr     w9, [x20, #K18_TCP_CONN_ST_MODE]
    cmp     w9, #K18_TCP_CONN_SYN_RECEIVED
    b.ne    .Learly_fin_fail_new_mode
    ldr     x0, =msg_early_fin_pass
    bl      semihost_write0
    mov     x0, xzr
    b       .Learly_fin_return
.Learly_fin_fail:
    mov     x0, #1
.Learly_fin_fail_init:
    ldr     x0, =msg_early_fin_init_fail
    b       .Learly_fin_print_fail
.Learly_fin_fail_syn_build:
    ldr     x0, =msg_early_fin_syn_build_fail
    b       .Learly_fin_print_fail
.Learly_fin_fail_syn_step:
    ldr     x0, =msg_early_fin_syn_step_fail
    b       .Learly_fin_print_fail
.Learly_fin_fail_fin_build:
    ldr     x0, =msg_early_fin_fin_build_fail
    b       .Learly_fin_print_fail
.Learly_fin_fail_fin_step:
    ldr     x0, =msg_early_fin_fin_step_fail
    b       .Learly_fin_print_fail
.Learly_fin_fail_mode:
    ldr     x0, =msg_early_fin_mode_fail
    b       .Learly_fin_print_fail
.Learly_fin_fail_lifecycle:
    ldr     x0, =msg_early_fin_lifecycle_fail
    b       .Learly_fin_print_fail
.Learly_fin_fail_delivery:
    ldr     x0, =msg_early_fin_delivery_fail
    b       .Learly_fin_print_fail
.Learly_fin_fail_rx_slot:
    ldr     x0, =msg_early_fin_rx_slot_fail
    b       .Learly_fin_print_fail
.Learly_fin_fail_ack_build:
    ldr     x0, =msg_early_fin_ack_build_fail
    b       .Learly_fin_print_fail
.Learly_fin_fail_ack_step:
    ldr     x0, =msg_early_fin_ack_step_fail
    b       .Learly_fin_print_fail
.Learly_fin_fail_listen:
    ldr     x0, =msg_early_fin_listen_fail
    b       .Learly_fin_print_fail
.Learly_fin_fail_ended:
    ldr     x0, =msg_early_fin_ended_fail
    b       .Learly_fin_print_fail
.Learly_fin_fail_new_build:
    ldr     x0, =msg_early_fin_new_build_fail
    b       .Learly_fin_print_fail
.Learly_fin_fail_new_step:
    ldr     x0, =msg_early_fin_new_step_fail
    b       .Learly_fin_print_fail
.Learly_fin_fail_generation:
    ldr     x0, =msg_early_fin_generation_fail
    b       .Learly_fin_print_fail
.Learly_fin_fail_new_lifecycle:
    ldr     x0, =msg_early_fin_new_lifecycle_fail
    b       .Learly_fin_print_fail
.Learly_fin_fail_new_rx_slot:
    ldr     x0, =msg_early_fin_new_rx_slot_fail
    b       .Learly_fin_print_fail
.Learly_fin_fail_new_mode:
    ldr     x0, =msg_early_fin_new_mode_fail
.Learly_fin_print_fail:
    bl      semihost_write0
    mov     x0, #1
.Learly_fin_return:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

.Lprepare_client_args:
    adrp    x21, test_tcp_args
    add     x21, x21, :lo12:test_tcp_args
    stp     xzr, xzr, [x21]
    str     xzr, [x21, #16]
    mov     w9, #40000
    strh    w9, [x21, #K18_TCP_BUILD_SOURCE_PORT]
    mov     w9, #80
    strh    w9, [x21, #K18_TCP_BUILD_DEST_PORT]
    mov     w9, #4096
    strh    w9, [x21, #K18_TCP_BUILD_WINDOW]
    adrp    x9, test_input_payload_ptr
    add     x9, x9, :lo12:test_input_payload_ptr
    str     xzr, [x9]
    adrp    x9, test_input_payload_len
    add     x9, x9, :lo12:test_input_payload_len
    str     xzr, [x9]
    ret

.Lcheck_synack:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    adrp    x19, test_tx_frame
    add     x19, x19, :lo12:test_tx_frame
    ldrb    w9, [x19, #0]
    cmp     w9, #2
    b.ne    .Lsynack_fail
    ldrb    w9, [x19, #5]
    cmp     w9, #2
    b.ne    .Lsynack_fail
    ldrb    w9, [x19, #6]
    cmp     w9, #2
    b.ne    .Lsynack_fail
    ldrb    w9, [x19, #11]
    cmp     w9, #1
    b.ne    .Lsynack_fail
    ldrb    w9, [x19, #34]
    cbnz    w9, .Lsynack_fail
    ldrb    w9, [x19, #35]
    cmp     w9, #80
    b.ne    .Lsynack_fail
    ldrb    w9, [x19, #36]
    cmp     w9, #0x9c
    b.ne    .Lsynack_fail
    ldrb    w9, [x19, #37]
    cmp     w9, #0x40
    b.ne    .Lsynack_fail
    ldrb    w9, [x19, #47]
    cmp     w9, #(K18_TCP_FLAG_SYN | K18_TCP_FLAG_ACK)
    b.ne    .Lsynack_fail
    add     x0, x19, #K18_ETH_HEADER_BYTES
    adrp    x9, test_tx_len
    add     x9, x9, :lo12:test_tx_len
    ldr     x1, [x9]
    sub     x1, x1, #K18_ETH_HEADER_BYTES
    adrp    x2, test_parse_ip
    add     x2, x2, :lo12:test_parse_ip
    bl      k18_net_ipv4_parse
    cbnz    x0, .Lsynack_fail
    adrp    x0, test_parse_ip
    add     x0, x0, :lo12:test_parse_ip
    ldr     x1, [x0, #K18_NET_IP_OUT_PAYLOAD]
    adrp    x2, test_parse_tcp
    add     x2, x2, :lo12:test_parse_tcp
    bl      k18_net_tcp_parse
    cbnz    x0, .Lsynack_fail
    adrp    x9, test_parse_tcp
    add     x9, x9, :lo12:test_parse_tcp
    ldrh    w10, [x9, #K18_TCP_OUT_FLAGS]
    cmp     w10, #(K18_TCP_FLAG_SYN | K18_TCP_FLAG_ACK)
    b.ne    .Lsynack_fail
    mov     x0, xzr
    b       .Lsynack_return
.Lsynack_fail:
    mov     x0, #1
.Lsynack_return:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

// Public runtime stubs enforce one borrowed page and copy TX input immediately.
.section .text.model,"ax"
semihost_write0:
    mov     x1, x0
    mov     x0, #4
    hlt     #0xf000
    ret

.global k18_random_bytes
k18_random_bytes:
    cbz     x0, .Lrandom_error
#if K18_IPV6_SERVICE
    cmp     x1, #8
    b.ne    1f
    ldr     x9, =0x8877665544332211
    str     x9, [x0]
    mov     x0, xzr
    ret
1:
#endif
    cmp     x1, #4
    b.ne    .Lrandom_error
    ldr     w9, =0x11223344
    str     w9, [x0]
    mov     x0, #0
    ret
.Lrandom_error:
    mov     x0, #1
    ret

.global k18_net_runtime_rx_borrow
k18_net_runtime_rx_borrow:
    cbz     x1, .Lruntime_error
    ldr     x9, =test_borrow_active
    ldr     w10, [x9]
    cbnz    w10, .Lruntime_error
    adrp    x9, test_event_index
    add     x9, x9, :lo12:test_event_index
    ldr     w10, [x9]
    adrp    x11, test_event_count
    add     x11, x11, :lo12:test_event_count
    ldr     w12, [x11]
    cmp     w10, w12
    b.hs    .Lruntime_empty
    adrp    x11, test_event_ptrs
    add     x11, x11, :lo12:test_event_ptrs
    ldr     x12, [x11, x10, lsl #3]
    adrp    x11, test_event_lens
    add     x11, x11, :lo12:test_event_lens
    ldr     x13, [x11, x10, lsl #3]
    stp     x12, x13, [x1]
    add     w10, w10, #1
    str     w10, [x9]
    adrp    x9, test_borrow_active
    add     x9, x9, :lo12:test_borrow_active
    mov     w10, #1
    str     w10, [x9]
    mov     x0, #K18_NETRT_OK
    ret
.Lruntime_empty:
    stp     xzr, xzr, [x1]
    mov     x0, #K18_NETRT_RX_EMPTY
    ret
.Lruntime_error:
    mov     x0, #K18_NETRT_ERR_ARGUMENT
    ret

.global k18_net_runtime_rx_rearm
k18_net_runtime_rx_rearm:
    adrp    x9, test_delivery_check
    add     x9, x9, :lo12:test_delivery_check
    ldr     w10, [x9]
    cbz     w10, 1f
    adrp    x11, k18_net_service_state
    add     x11, x11, :lo12:k18_net_service_state
    ldr     x12, [x11, #K18_NET_SERVICE_ST_RX_LEN]
    cmp     x12, #3
    b.ne    .Lruntime_error
    ldrb    w12, [x11, #K18_NET_SERVICE_ST_RX_DATA]
    cmp     w12, #'a'
    b.ne    .Lruntime_error
    ldrb    w12, [x11, #K18_NET_SERVICE_ST_RX_DATA + 1]
    cmp     w12, #'b'
    b.ne    .Lruntime_error
    ldrb    w12, [x11, #K18_NET_SERVICE_ST_RX_DATA + 2]
    cmp     w12, #'c'
    b.ne    .Lruntime_error
    str     wzr, [x9]
    adrp    x9, test_delivery_ok
    add     x9, x9, :lo12:test_delivery_ok
    mov     w10, #1
    str     w10, [x9]
1:
    adrp    x9, test_borrow_active
    add     x9, x9, :lo12:test_borrow_active
    ldr     w10, [x9]
    str     wzr, [x9]
    ldr     x9, =test_rearm_counts
    add     x9, x9, x10, lsl #2
    ldr     w10, [x9]
    add     w10, w10, #1
    str     w10, [x9]
    mov     x0, #K18_NETRT_OK
    ret

.global k18_net_runtime_lease_check
k18_net_runtime_lease_check:
    adrp    x9, test_lease_expired
    add     x9, x9, :lo12:test_lease_expired
    ldr     w10, [x9]
    cbz     w10, 1f
    mov     x0, #K18_NETRT_ERR_TIMEOUT
    ret
1:  mov     x0, #K18_NETRT_OK
    ret

// This isolated model supplies TCP traffic only. The integrated DMA model
// links the real runtime DHCP input and verifies consumed and dropped replies.
.global k18_net_runtime_quiesce
k18_net_runtime_quiesce:
#if K18_IPV6_SERVICE
    ldr     x9, =test_model_quiesce
    str     x0, [x9]
#endif
    // Terminal DHCP inputs are exercised with real DMA in net_runtime_model.
    ret
.global k18_net_runtime_dhcp_input
k18_net_runtime_dhcp_input:
#if K18_IPV6_SERVICE
    cmp     x2, #256
    b.ne    .Lruntime_error
    ldrb    w9, [x1, #242]          // DHCP message type in the controlled vector.
    cmp     w9, #6
    b.ne    1f
    mov     x0, #K18_NETRT_ERR_DHCP
    ret
1:
    cmp     w9, #5
    b.ne    .Lruntime_error
    mov     w9, #77
    str     w9, [x0, #K18_NETRT_ST_LEASE + K18_DHCP_OUT_LEASE]
    mov     x0, xzr
    ret
#endif
    b       .Lruntime_error

.global k18_net_runtime_tx_submit
#if K18_IPV6_SERVICE
.global k18_clock_read
k18_clock_read:
    ldr     x9, =test_ipv6_clock
    ldr     x0, [x9]
    ret

.global k18_net_runtime_tx_ready
k18_net_runtime_tx_ready:
    ldr     x9, =test_tx_outstanding
    ldr     w10, [x9]
    cbz     w10, 1f
    ldr     x11, =test_tx_complete
    ldr     w10, [x11]
    cbz     w10, .Lruntime_busy
    str     wzr, [x9]
    str     wzr, [x11]
1:
    mov     x0, xzr
    ret

.global k18_net_runtime_tx_submit_before
k18_net_runtime_tx_submit_before:
    ldr     x9, =test_ipv6_clock
    ldr     x10, =test_ipv6_tx_clock_advance
    ldr     x11, [x10]
    str     xzr, [x10]
    ldr     x10, [x9]
    add     x10, x10, x11
    str     x10, [x9]
    mov     x9, x10
    ldr     x10, [x4]
    sub     x9, x9, x10
    tbnz    x9, #63, k18_net_runtime_tx_submit
    mov     x0, #K18_NETRT_TX_DEFERRED
    ret
#endif
k18_net_runtime_tx_submit:
    adrp    x9, test_borrow_active
    add     x9, x9, :lo12:test_borrow_active
    ldr     w10, [x9]
    cbnz    w10, .Lruntime_error
    adrp    x9, test_tx_outstanding
    add     x9, x9, :lo12:test_tx_outstanding
    ldr     w10, [x9]
    cbz     w10, 1f
    adrp    x11, test_tx_complete
    add     x11, x11, :lo12:test_tx_complete
    ldr     w12, [x11]
    cbz     w12, .Lruntime_busy
    str     wzr, [x9]
    str     wzr, [x11]
1:
    cbz     x1, .Lruntime_error
    cmp     x2, #K18_TCP_FRAME_HEADER_BYTES
    b.lo    .Lruntime_error
    cmp     x2, #K18_NET_SERVICE_FRAME_BYTES
    b.hi    .Lruntime_error
    adrp    x9, test_tx_count
    add     x9, x9, :lo12:test_tx_count
    ldr     w10, [x9]
    add     w10, w10, #1
    str     w10, [x9]
    adrp    x11, test_tx_len
    add     x11, x11, :lo12:test_tx_len
    str     x2, [x11]
    adrp    x11, test_tx_frame
    add     x11, x11, :lo12:test_tx_frame
    mov     x12, xzr
.Lruntime_tx_copy:
    cmp     x12, x2
    b.hs    .Lruntime_tx_done
    ldrb    w13, [x1, x12]
    strb    w13, [x11, x12]
    add     x12, x12, #1
    b       .Lruntime_tx_copy
.Lruntime_tx_done:
    adrp    x9, test_tx_outstanding
    add     x9, x9, :lo12:test_tx_outstanding
    mov     w10, #1
    str     w10, [x9]
    mov     x0, #K18_NETRT_OK
    ret
.global k18_net_runtime_maintenance
k18_net_runtime_maintenance:
    ldr     x9, =test_maintenance_pending
    str     x2, [x9]
    b       k18_net_runtime_lease_check
.global k18_net_runtime_arp_input
k18_net_runtime_arp_input:
    ret
.Lruntime_busy:
    mov     x0, #K18_NETRT_ERR_BUSY
    ret

.section .bss,"aw",%nobits
.balign 16
.global k18_net_runtime_state
k18_net_runtime_state: .zero K18_NETRT_STATE_BYTES
test_frame_addr: .zero K18_TCP_FRAME_ADDR_BYTES
test_tcp_args: .zero K18_TCP_BUILD_ARGS_BYTES
test_input_payload_ptr: .zero 8
test_input_payload_len: .zero 8
test_input_frame_len: .zero 8
test_input_frame: .zero K18_NET_SERVICE_FRAME_BYTES
test_input_segment: .zero K18_NET_SERVICE_SEG_BYTES
.balign 8
test_event_count: .zero 4
test_event_index: .zero 4
test_event_ptrs: .zero 128
test_event_lens: .zero 128
test_borrow_active: .zero 4
test_rearm_counts: .zero 8
test_tx_complete: .zero 4
.balign 8
test_connection_info: .zero K18_NET_SERVICE_INFO_BYTES
test_tx_outstanding: .zero 4
test_delivery_check: .zero 4
test_delivery_ok: .zero 4
test_tx_count: .zero 4
test_tx_len: .zero 8
test_lease_expired: .zero 4
.balign 8
test_maintenance_pending: .zero 8
test_tx_frame: .zero K18_NET_SERVICE_FRAME_BYTES
test_receive_output: .zero 8
.balign 8
test_parse_ip: .zero K18_NET_IP_OUT_BYTES
test_parse_tcp: .zero K18_TCP_OUT_BYTES
test_stack: .zero 4096
test_stack_top:
#if K18_IPV6_SERVICE
.section .rodata,"a"
#include "service_ipv6_vectors.inc"
msg_ipv6_pass: .asciz "NET_SERVICE_MODEL_IPV6_PASS\n"
msg_ipv6_fail: .asciz "NET_SERVICE_MODEL_IPV6_FAIL\n"
msg_ipv6_shorten: .asciz "NET_SERVICE_MODEL_IPV6_SHORTEN\n"
msg_ipv6_withdrawal: .asciz "NET_SERVICE_MODEL_IPV6_WITHDRAWAL\n"
msg_ipv6_dhcp: .asciz "NET_SERVICE_MODEL_IPV6_DHCP\n"
.bss
.balign 8
test_ipv6_clock: .zero 8
test_ipv6_tx_clock_advance: .zero 8
test_model_quiesce: .zero 8
#endif
.section .rodata,"a"
test_payload: .ascii "abc"
test_send_payload: .ascii "xyz"
msg_pass: .asciz "NET_SERVICE_MODEL_PASS\n"
msg_early_fin_pass: .asciz "NET_SERVICE_MODEL_EARLY_FIN_REUSE_PASS\n"
msg_early_fin_init_fail: .asciz "NET_SERVICE_MODEL_EARLY_FIN_INIT_FAIL\n"
msg_early_fin_syn_build_fail: .asciz "NET_SERVICE_MODEL_EARLY_FIN_SYN_BUILD_FAIL\n"
msg_early_fin_syn_step_fail: .asciz "NET_SERVICE_MODEL_EARLY_FIN_SYN_STEP_FAIL\n"
msg_early_fin_fin_build_fail: .asciz "NET_SERVICE_MODEL_EARLY_FIN_FIN_BUILD_FAIL\n"
msg_early_fin_fin_step_fail: .asciz "NET_SERVICE_MODEL_EARLY_FIN_FIN_STEP_FAIL\n"
msg_early_fin_mode_fail: .asciz "NET_SERVICE_MODEL_EARLY_FIN_MODE_FAIL\n"
msg_early_fin_lifecycle_fail: .asciz "NET_SERVICE_MODEL_EARLY_FIN_LIFECYCLE_FAIL\n"
msg_early_fin_delivery_fail: .asciz "NET_SERVICE_MODEL_EARLY_FIN_DELIVERY_FAIL\n"
msg_early_fin_rx_slot_fail: .asciz "NET_SERVICE_MODEL_EARLY_FIN_RX_SLOT_FAIL\n"
msg_early_fin_ack_build_fail: .asciz "NET_SERVICE_MODEL_EARLY_FIN_ACK_BUILD_FAIL\n"
msg_early_fin_ack_step_fail: .asciz "NET_SERVICE_MODEL_EARLY_FIN_ACK_STEP_FAIL\n"
msg_early_fin_listen_fail: .asciz "NET_SERVICE_MODEL_EARLY_FIN_LISTEN_FAIL\n"
msg_early_fin_ended_fail: .asciz "NET_SERVICE_MODEL_EARLY_FIN_ENDED_FAIL\n"
msg_early_fin_new_build_fail: .asciz "NET_SERVICE_MODEL_EARLY_FIN_NEW_BUILD_FAIL\n"
msg_early_fin_new_step_fail: .asciz "NET_SERVICE_MODEL_EARLY_FIN_NEW_STEP_FAIL\n"
msg_early_fin_generation_fail: .asciz "NET_SERVICE_MODEL_EARLY_FIN_GENERATION_FAIL\n"
msg_early_fin_new_lifecycle_fail: .asciz "NET_SERVICE_MODEL_EARLY_FIN_NEW_LIFECYCLE_FAIL\n"
msg_early_fin_new_rx_slot_fail: .asciz "NET_SERVICE_MODEL_EARLY_FIN_NEW_RX_SLOT_FAIL\n"
msg_early_fin_new_mode_fail: .asciz "NET_SERVICE_MODEL_EARLY_FIN_NEW_MODE_FAIL\n"
msg_pending_poll_pass: .asciz "NET_SERVICE_MODEL_PENDING_DHCP_POLL_PASS\n"
msg_fail: .asciz "NET_SERVICE_MODEL_FAIL\n"
msg_fail_lease: .asciz "NET_SERVICE_MODEL_LEASE_FAIL\n"
exit_success: .xword 0x20026, 0
exit_failure: .xword 0x20023, 1

.section .note.GNU-stack,"",%progbits
