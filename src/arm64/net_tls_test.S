// SPDX-License-Identifier: Apache-2.0
// Test-only TLS setup after the network runtime obtains a DHCP lease.
#include "tls13_connection.inc"
#include "net_tls_test_abi.inc"
#ifndef K18_TLS_ADAPTER_MODEL
#include "identity.inc"
#endif

.equ K18_TLS_TEST_PORT, 18443
.equ K18_TLS_TEST_TIMEOUT_SECONDS, 30

#ifndef K18_TLS_ADAPTER_MODEL
.section .text.net_tls_test,"ax"
.balign 4
.global k18_tls_tcp_test_after_dhcp
.type k18_tls_tcp_test_after_dhcp,%function
k18_tls_tcp_test_after_dhcp:
    stp     x19, x30, [sp, #-16]!
    bl      k18_rng_init
    cbnz    x0, .Ltls_test_rng_failed
    bl      k18_clock_frequency
    cbz     x0, .Ltls_test_clock_failed
    mov     x19, x0
    mov     x1, x0
    mov     x0, #K18_TLS_TEST_PORT
    bl      k18_net_service_init
    cbnz    x0, .Ltls_test_done

    // The validated clock frequency is at most 10 GHz. Reject a wrapping deadline.
    bl      k18_clock_read
    mov     x9, #K18_TLS_TEST_TIMEOUT_SECONDS
    mul     x9, x19, x9
    adds    x4, x0, x9
    b.cs    .Ltls_test_clock_failed
    adrp    x0, .Ltls_test_connection
    add     x0, x0, :lo12:.Ltls_test_connection
    adrp    x1, k18_tls_ee_cert_flight
    add     x1, x1, :lo12:k18_tls_ee_cert_flight
    mov     x2, #K18_TLS_EE_CERT_FLIGHT_BYTES
    adrp    x3, k18_tls_p256_private_scalar_be
    add     x3, x3, :lo12:k18_tls_p256_private_scalar_be
    bl      k18_tls13_connection_init
    cbnz    x0, .Ltls_test_done
    adrp    x0, .Ltls_test_adapter_state
    add     x0, x0, :lo12:.Ltls_test_adapter_state
    movz    x9, #(K18_TLS_ADAPTER_STREAM & 0xffff)
    movk    x9, #((K18_TLS_ADAPTER_STREAM >> 16) & 0xffff), lsl #16
    add     x0, x0, x9
    bl      k18_tls13_stream_init
    cbnz    x0, .Ltls_test_done
    adr     x1, .Ltls_test_listening_marker
    mov     x2, #(.Ltls_test_listening_end-.Ltls_test_listening_marker)
    bl      write_qemu_line
    cbnz    x0, .Ltls_test_done
.Ltls_test_service_loop:
    bl      k18_clock_read
    mov     x19, x0
    bl      k18_tls_tcp_adapter_tx_pump
    cmp     x0, #K18_TLS_ADAPTER_ERROR
    b.eq    .Ltls_test_done
    cmp     x0, #K18_TLS_ADAPTER_CLOSED
    b.eq    .Ltls_test_done
    cmp     x0, #K18_TLS_ADAPTER_BUSY
    b.eq    .Ltls_test_service_wait
    // A complete TLS record can leave later coalesced records in the copied
    // TCP chunk. Resume that exact suffix only after TX drains; don't overwrite
    // it with a new service receive.
    adrp    x9, .Ltls_test_adapter_state
    add     x9, x9, :lo12:.Ltls_test_adapter_state
    ldr     x10, [x9, #K18_TLS_ADAPTER_RX_LEN]
    cbz     x10, .Ltls_test_no_pending_rx
    adrp    x0, .Ltls_test_connection
    add     x0, x0, :lo12:.Ltls_test_connection
    mov     x1, x19
    bl      k18_tls_tcp_adapter_rx_pump
    cmp     x0, #K18_TLS_ADAPTER_ERROR
    b.eq    .Ltls_test_done
    cmp     x0, #K18_TLS_ADAPTER_BUSY
    b.eq    .Ltls_test_service_wait
.Ltls_test_no_pending_rx:
    adrp    x0, .Ltls_test_connection
    add     x0, x0, :lo12:.Ltls_test_connection
    mov     x1, x19
    bl      k18_tls13_connection_tick
    cbnz    x0, .Ltls_test_done
    mov     x0, x19
    bl      k18_net_service_step
    cbnz    x0, .Ltls_test_done
    adrp    x0, .Ltls_test_adapter_state
    add     x0, x0, :lo12:.Ltls_test_adapter_state
    add     x0, x0, #K18_TLS_ADAPTER_RX_BUFFER
    mov     x1, #K18_TLS_ADAPTER_RX_MAX
    bl      k18_net_service_receive
    cmp     x0, #K18_NET_SERVICE_OK
    b.ne    .Ltls_test_service_wait
    adrp    x9, .Ltls_test_adapter_state
    add     x9, x9, :lo12:.Ltls_test_adapter_state
    str     x1, [x9, #K18_TLS_ADAPTER_RX_LEN]
    cbz     x1, .Ltls_test_done
    cmp     x1, #K18_TLS_ADAPTER_RX_MAX
    b.hi    .Ltls_test_done
    str     xzr, [x9, #K18_TLS_ADAPTER_RX_OFFSET]
    adrp    x0, .Ltls_test_connection
    add     x0, x0, :lo12:.Ltls_test_connection
    mov     x1, x19
    bl      k18_tls_tcp_adapter_rx_pump
    cmp     x0, #K18_TLS_ADAPTER_ERROR
    b.eq    .Ltls_test_done
.Ltls_test_service_wait:
    // The driver is polled and no timer/virtio IRQ is enabled here. WFE could
    // sleep forever and skip both TCP progress and the TLS absolute deadline.
    yield
    b       .Ltls_test_service_loop

.Ltls_test_rng_failed:
    mov     x19, x0
    adr     x1, .Ltls_test_rng_marker
    mov     x2, #(.Ltls_test_rng_marker_end-.Ltls_test_rng_marker)
    bl      write_qemu_line
    mov     x0, x19
    b       .Ltls_test_done
.Ltls_test_clock_failed:
    mov     x0, #1
.Ltls_test_done:
    ldp     x19, x30, [sp], #16
    ret
.size k18_tls_tcp_test_after_dhcp, .-k18_tls_tcp_test_after_dhcp

.Ltls_test_rng_marker:
    .ascii "K18 ARM TLS test RNG init failed\r\n"
.Ltls_test_rng_marker_end:
.Ltls_test_listening_marker:
    .ascii "K18 ARM TLS test listening\r\n"
.Ltls_test_listening_end:
#endif

.section .text.net_tls_test_adapter,"ax"
.balign 4
// Process the current bounded RX chunk. rx_offset is advanced only by the
// stream framer's exact consumed count; a coalesced suffix stays in the buffer.
.global k18_tls_tcp_adapter_rx_pump
.type k18_tls_tcp_adapter_rx_pump,%function
k18_tls_tcp_adapter_rx_pump:
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    str     x27, [sp, #80]
    mov     x19, x0
    mov     x27, x1
    adrp    x20, .Ltls_test_adapter_state
    add     x20, x20, :lo12:.Ltls_test_adapter_state
    ldr     x9, [x20, #K18_TLS_ADAPTER_TX_LEN]
    cbnz    x9, .Ladapter_rx_busy
    ldr     x21, [x20, #K18_TLS_ADAPTER_RX_LEN]
    ldr     x22, [x20, #K18_TLS_ADAPTER_RX_OFFSET]
    cmp     x21, #K18_TLS_ADAPTER_RX_MAX
    b.hi    .Ladapter_rx_error
    cmp     x22, x21
    b.hi    .Ladapter_rx_error
.Ladapter_rx_loop:
    cmp     x22, x21
    b.hs    .Ladapter_rx_drained
    movz    x9, #(K18_TLS_ADAPTER_STREAM & 0xffff)
    movk    x9, #((K18_TLS_ADAPTER_STREAM >> 16) & 0xffff), lsl #16
    add     x0, x20, x9
    add     x1, x20, #K18_TLS_ADAPTER_RX_BUFFER
    add     x1, x1, x22
    sub     x2, x21, x22
    movz    x9, #(K18_TLS_ADAPTER_RESULT & 0xffff)
    movk    x9, #((K18_TLS_ADAPTER_RESULT >> 16) & 0xffff), lsl #16
    add     x3, x20, x9
    bl      k18_tls13_stream_feed
    str     x0, [x20, #40]
    cmp     x0, #K18_TLS13_STREAM_READY
    b.hi    .Ladapter_rx_stream_error
    movz    x9, #(K18_TLS_ADAPTER_RESULT & 0xffff)
    movk    x9, #((K18_TLS_ADAPTER_RESULT >> 16) & 0xffff), lsl #16
    add     x9, x20, x9
    ldr     w9, [x9, #K18_TLS13_STREAM_RESULT_CONSUMED]
    sub     x10, x21, x22
    cmp     x9, x10
    b.hi    .Ladapter_rx_error
    str     w9, [x20, #48]
    cbz     w9, .Ladapter_rx_consumed_zero
    add     x22, x22, x9
    str     x22, [x20, #K18_TLS_ADAPTER_RX_OFFSET]
    cmp     x0, #K18_TLS13_STREAM_INCOMPLETE
    b.eq    .Ladapter_rx_loop
    movz    x9, #(K18_TLS_ADAPTER_RESULT & 0xffff)
    movk    x9, #((K18_TLS_ADAPTER_RESULT >> 16) & 0xffff), lsl #16
    add     x9, x20, x9
    ldr     w23, [x9, #K18_TLS13_STREAM_RESULT_LENGTH]
    ldr     x24, [x9, #K18_TLS13_STREAM_RESULT_RECORD]
    cbz     w23, .Ladapter_rx_error
    cbz     x24, .Ladapter_rx_error
    adrp    x0, .Ltls_test_connection
    add     x0, x0, :lo12:.Ltls_test_connection
    mov     x1, x24
    mov     x2, x23
    add     x3, x20, #K18_TLS_ADAPTER_TX_BUFFER
    mov     x4, #K18_TLS_ADAPTER_TX_MAX
    mov     x5, x27
    bl      k18_tls13_connection_input
    cbz     x0, 1f
    str     x0, [x20, #40]
    b       .Ladapter_rx_error
1:
    mov     x25, x1
    mov     x26, x2
    movz    x9, #(K18_TLS_ADAPTER_STREAM & 0xffff)
    movk    x9, #((K18_TLS_ADAPTER_STREAM >> 16) & 0xffff), lsl #16
    add     x0, x20, x9
    bl      k18_tls13_stream_release
    cbz     x0, 2f
    str     x0, [x20, #40]
    b       .Ladapter_rx_error
2:
    cmp     x26, #CONN_NONE
    b.eq    .Ladapter_rx_loop
    cmp     x26, #CONN_ESTABLISHED
    b.eq    .Ladapter_rx_loop
    cmp     x26, #CONN_WIRE
    b.eq    .Ladapter_rx_save_output
    cmp     x26, #CONN_DATA
    b.eq    .Ladapter_rx_http
    cmp     x26, #CONN_PEER_CLOSED
    b.eq    .Ladapter_rx_peer_closed
    cmp     x26, #CONN_CLOSED
    b.eq    .Ladapter_rx_error
    str     x26, [x20, #40]
    b       .Ladapter_rx_error
.Ladapter_rx_http:
    // The test endpoint accepts only one exact bounded request shape.
    mov     x9, #(.Ltls_test_get_end-.Ltls_test_get_prefix)
    cmp     x25, x9
    b.ne    .Ladapter_rx_http_bad
    add     x9, x20, #K18_TLS_ADAPTER_TX_BUFFER
    adr     x10, .Ltls_test_get_prefix
    mov     x11, #(.Ltls_test_get_end-.Ltls_test_get_prefix-1)
.Ladapter_http_compare:
    ldrb    w12, [x9, x11]
    ldrb    w13, [x10, x11]
    cmp     w12, w13
    b.ne    .Ladapter_rx_http_bad
    subs    x11, x11, #1
    b.pl    .Ladapter_http_compare
    mov     x0, x19
    adr     x1, .Ltls_test_http_response
    mov     x2, #(.Ltls_test_http_response_end-.Ltls_test_http_response)
    add     x3, x20, #K18_TLS_ADAPTER_TX_BUFFER
    mov     x4, #K18_TLS_ADAPTER_TX_MAX
    mov     x5, x27
    bl      k18_tls13_connection_output
    cbnz    x0, .Ladapter_rx_error
    mov     x25, x1
    mov     x9, #1
    str     x9, [x20, #K18_TLS_ADAPTER_TX_CLOSE]
.Ladapter_rx_save_output:
    cmp     x25, #K18_TLS_ADAPTER_TX_MAX
    b.hi    .Ladapter_rx_error
    str     x25, [x20, #K18_TLS_ADAPTER_TX_LEN]
    str     xzr, [x20, #K18_TLS_ADAPTER_TX_OFFSET]
    mov     x0, #K18_TLS_ADAPTER_BUSY
    b       .Ladapter_rx_return
.Ladapter_rx_peer_closed:
    mov     x0, x19
    add     x1, x20, #K18_TLS_ADAPTER_TX_BUFFER
    mov     x2, #K18_TLS_ADAPTER_TX_MAX
    mov     x3, x27
    bl      k18_tls13_connection_shutdown
    cbnz    x0, .Ladapter_rx_error
    mov     x25, x1
    cmp     x2, #CONN_WIRE
    b.ne    .Ladapter_rx_error
    mov     x9, #2
    str     x9, [x20, #K18_TLS_ADAPTER_TX_CLOSE]
    b       .Ladapter_rx_save_output
.Ladapter_rx_consumed_zero:
    cmp     x0, #K18_TLS13_STREAM_INCOMPLETE
    b.eq    .Ladapter_rx_drained
    b       .Ladapter_rx_error
.Ladapter_rx_stream_error:
    str     x0, [x20, #40]
    b       .Ladapter_rx_error
.Ladapter_rx_http_bad:
    b       .Ladapter_rx_error
.Ladapter_rx_drained:
    str     xzr, [x20, #K18_TLS_ADAPTER_RX_LEN]
    str     xzr, [x20, #K18_TLS_ADAPTER_RX_OFFSET]
    mov     x0, #K18_TLS_ADAPTER_OK
    b       .Ladapter_rx_return
.Ladapter_rx_busy:
    mov     x0, #K18_TLS_ADAPTER_BUSY
    b       .Ladapter_rx_return
.Ladapter_rx_error:
    mov     x0, #K18_TLS_ADAPTER_ERROR
.Ladapter_rx_return:
    ldr     x27, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.size k18_tls_tcp_adapter_rx_pump, .-k18_tls_tcp_adapter_rx_pump

// Send at most one 1 KiB slice, waiting for completion before submitting the
// next. BUSY never advances the cursor because the service did not accept it.
.balign 4
.global k18_tls_tcp_adapter_tx_pump
.type k18_tls_tcp_adapter_tx_pump,%function
k18_tls_tcp_adapter_tx_pump:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    adrp    x20, k18_net_service_state
    add     x20, x20, :lo12:k18_net_service_state
    adrp    x21, .Ltls_test_adapter_state
    add     x21, x21, :lo12:.Ltls_test_adapter_state
    ldr     x22, [x21, #K18_TLS_ADAPTER_TX_LEN]
    ldr     x23, [x21, #K18_TLS_ADAPTER_TX_OFFSET]
    cmp     x22, #K18_TLS_ADAPTER_TX_MAX
    b.hi    .Ladapter_tx_error
    cmp     x23, x22
    b.hi    .Ladapter_tx_error
    ldr     x9, [x20, #K18_NET_SERVICE_ST_TX_PENDING_LEN]
    cbnz    x9, .Ladapter_tx_service_step
    cmp     x23, x22
    b.hs    .Ladapter_tx_ready
.Ladapter_tx_service_step:
    mov     x0, x19
    bl      k18_net_service_step
    cmp     x0, #K18_NET_SERVICE_BUSY
    b.eq    .Ladapter_tx_busy
    cbnz    x0, .Ladapter_tx_error
    ldr     x9, [x20, #K18_NET_SERVICE_ST_TX_PENDING_LEN]
    cbnz    x9, .Ladapter_tx_busy
.Ladapter_tx_ready:
    cmp     x23, x22
    b.hs    .Ladapter_tx_done
    sub     x24, x22, x23
    cmp     x24, #K18_NET_SERVICE_MAX_DATA
    b.ls    1f
    mov     x24, #K18_NET_SERVICE_MAX_DATA
1:  add     x0, x21, #K18_TLS_ADAPTER_TX_BUFFER
    add     x0, x0, x23
    mov     x1, x24
    mov     x2, x19
    bl      k18_net_service_send
    cmp     x0, #K18_NET_SERVICE_QUEUED
    b.eq    .Ladapter_tx_accepted
    cmp     x0, #K18_NET_SERVICE_OK
    b.eq    .Ladapter_tx_accepted
    cmp     x0, #K18_NET_SERVICE_BUSY
    b.eq    .Ladapter_tx_busy
    b       .Ladapter_tx_error
.Ladapter_tx_accepted:
    add     x23, x23, x24
    str     x23, [x21, #K18_TLS_ADAPTER_TX_OFFSET]
.Ladapter_tx_busy:
    mov     x0, #K18_TLS_ADAPTER_BUSY
    b       .Ladapter_tx_return
.Ladapter_tx_done:
    str     xzr, [x21, #K18_TLS_ADAPTER_TX_LEN]
    str     xzr, [x21, #K18_TLS_ADAPTER_TX_OFFSET]
    ldr     x9, [x21, #K18_TLS_ADAPTER_TX_CLOSE]
    cbz     x9, .Ladapter_tx_ok
    cmp     x9, #3
    b.eq    .Ladapter_tx_closed
    cmp     x9, #1
    b.eq    .Ladapter_tx_send_shutdown
    b       .Ladapter_tx_tcp_close
.Ladapter_tx_send_shutdown:
    str     xzr, [x21, #K18_TLS_ADAPTER_TX_CLOSE]
    adrp    x0, .Ltls_test_connection
    add     x0, x0, :lo12:.Ltls_test_connection
    add     x1, x21, #K18_TLS_ADAPTER_TX_BUFFER
    mov     x2, #K18_TLS_ADAPTER_TX_MAX
    mov     x3, x19
    bl      k18_tls13_connection_shutdown
    cbnz    x0, .Ladapter_tx_error
    cmp     x2, #CONN_WIRE
    b.ne    .Ladapter_tx_error
    cmp     x1, #K18_TLS_ADAPTER_TX_MAX
    b.hi    .Ladapter_tx_error
    mov     x9, #2
    str     x9, [x21, #K18_TLS_ADAPTER_TX_CLOSE]
    str     x1, [x21, #K18_TLS_ADAPTER_TX_LEN]
    mov     x0, #K18_TLS_ADAPTER_BUSY
    b       .Ladapter_tx_return
.Ladapter_tx_tcp_close:
    mov     x0, x19
    bl      k18_net_service_close
    cmp     x0, #K18_NET_SERVICE_QUEUED
    b.eq    .Ladapter_tx_tcp_close_pending
    cmp     x0, #K18_NET_SERVICE_OK
    b.eq    .Ladapter_tx_tcp_close_done
    cmp     x0, #K18_NET_SERVICE_BUSY
    b.eq    .Ladapter_tx_busy
    b       .Ladapter_tx_error
.Ladapter_tx_tcp_close_pending:
    mov     x9, #3
    str     x9, [x21, #K18_TLS_ADAPTER_TX_CLOSE]
    b       .Ladapter_tx_busy
.Ladapter_tx_tcp_close_done:
    mov     x9, #3
    str     x9, [x21, #K18_TLS_ADAPTER_TX_CLOSE]
.Ladapter_tx_closed:
    mov     x0, #K18_TLS_ADAPTER_CLOSED
    b       .Ladapter_tx_return
.Ladapter_tx_ok:
    mov     x0, #K18_TLS_ADAPTER_OK
    b       .Ladapter_tx_return
.Ladapter_tx_error:
    mov     x0, #K18_TLS_ADAPTER_ERROR
.Ladapter_tx_return:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.size k18_tls_tcp_adapter_tx_pump, .-k18_tls_tcp_adapter_tx_pump

.Ltls_test_get_prefix:
    .ascii "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
.Ltls_test_get_end:
.Ltls_test_http_response:
    .ascii "HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\nK18 ARM OK!\n"
.Ltls_test_http_response_end:

.section .bss.net_tls_test,"aw",%nobits
.balign 16
.global k18_tls_test_connection
.Ltls_test_connection:
k18_tls_test_connection:
    .skip CONN_BYTES
.balign 16
.global k18_tls_test_adapter_state
.Ltls_test_adapter_state:
k18_tls_test_adapter_state:
    .zero K18_TLS_ADAPTER_STATE_BYTES
