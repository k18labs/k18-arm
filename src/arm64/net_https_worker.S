// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
// Bounded HTTPS application processing over one client-owned TCP worker.
#include "net_https_worker_abi.inc"

.macro load_const reg, value
    movz    \reg, #((\value) & 0xffff)
    movk    \reg, #(((\value) >> 16) & 0xffff), lsl #16
.endm

.section .text.net_https_worker,"ax"
.balign 4

.global k18_net_https_worker_step
.type k18_net_https_worker_step,%function
k18_net_https_worker_step:
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    str     xzr, [sp, #96]
    mov     x19, x0                 // per-client TCP worker state
    mov     x20, x1                 // per-client HTTPS state
    mov     x21, x2                 // copied frame, or null for poll
    mov     x22, x3                 // frame bytes
    mov     x23, x4                 // current ticks
    mov     x24, x5                 // client generation
    mov     x25, x6                 // caller frame output
    mov     x26, x7                 // output capacity
    mov     x27, xzr                // frame bytes produced this call
    mov     x28, xzr                // HTTPS after-wire disposition

    cbz     x19, .Lhttps_worker_argument
    tst     x19, #15
    b.ne    .Lhttps_worker_argument
    cbz     x20, .Lhttps_worker_argument
    tst     x20, #15
    b.ne    .Lhttps_worker_argument
    cbz     x24, .Lhttps_worker_argument
    cbz     x25, .Lhttps_worker_argument
    tst     x25, #7
    b.ne    .Lhttps_worker_argument
    cmp     x26, #K18_NET_WORKER_MAX_FRAME
    b.lo    .Lhttps_worker_argument
    cbz     x21, .Lhttps_worker_poll_arg
    tst     x21, #1
    b.ne    .Lhttps_worker_argument
    cmp     x22, #K18_NET_WORKER_MIN_FRAME
    b.lo    .Lhttps_worker_argument
    cmp     x22, #K18_NET_WORKER_MAX_FRAME
    b.hi    .Lhttps_worker_argument
    b       .Lhttps_worker_spans
.Lhttps_worker_poll_arg:
    cbnz    x22, .Lhttps_worker_argument

.Lhttps_worker_spans:
    // The TCP context, TLS context, input frame, and output frame are
    // disjoint. Reject aliasing before either state machine can mutate.
    adds    x9, x19, #K18_NET_WORKER_STATE_BYTES
    b.cs    .Lhttps_worker_argument
    load_const x10, K18_HTTPS_STATE_BYTES
    adds    x10, x20, x10
    b.cs    .Lhttps_worker_argument
    cmp     x19, x10
    b.hs    1f
    cmp     x20, x9
    b.lo    .Lhttps_worker_argument
1:  adds    x11, x25, #K18_NET_WORKER_MAX_FRAME
    b.cs    .Lhttps_worker_argument
    cmp     x25, x9
    b.hs    2f
    cmp     x19, x11
    b.lo    .Lhttps_worker_argument
2:  cmp     x25, x10
    b.hs    3f
    cmp     x20, x11
    b.lo    .Lhttps_worker_argument
3:  cbz     x21, 5f
    adds    x12, x21, x22
    b.cs    .Lhttps_worker_argument
    cmp     x21, x9
    b.hs    4f
    cmp     x19, x12
    b.lo    .Lhttps_worker_argument
4:  cmp     x21, x10
    b.hs    5f
    cmp     x20, x12
    b.lo    .Lhttps_worker_argument
5:
    load_const x9, HTTPS_TICK_HZ_VALUE
    ldr     x9, [x20, x9]
    cbz     x9, .Lhttps_worker_state
    ldr     x9, [x20, #HTTPS_TLS_ACTIVE]
    cbz     x9, .Lhttps_worker_tls_inactive
    cmp     x9, #1
    b.ne    .Lhttps_worker_state
    ldr     x9, [x20, #HTTPS_GENERATION]
    cmp     x9, x24
    b.ne    .Lhttps_worker_state
.Lhttps_worker_tls_inactive:

    // First process a frame or one timer poll. TCP output is provisional:
    // an available TLS record may replace the pure ACK with data that also
    // acknowledges the received TLS bytes.
    cbz     x21, .Lhttps_worker_do_poll
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    mov     x4, x25
    mov     x5, x26
    bl      k18_net_service_worker_step
    cmp     x0, #K18_NET_WORKER_OK
    b.eq    .Lhttps_worker_tcp_ok
    cmp     x0, #K18_NET_WORKER_DROP
    b.eq    .Lhttps_worker_tcp_drop
    cmp     x0, #K18_NET_WORKER_CLOSED
    b.eq    .Lhttps_worker_tcp_closed
    cmp     x0, #K18_NET_WORKER_BUSY
    b.eq    .Lhttps_worker_busy
    b       .Lhttps_worker_tcp_error
.Lhttps_worker_tcp_ok:
    mov     x27, x1
    b       .Lhttps_worker_output_pending
.Lhttps_worker_tcp_drop:
    mov     x27, xzr
    b       .Lhttps_worker_output_pending
.Lhttps_worker_tcp_closed:
    mov     x27, xzr
    b       .Lhttps_worker_output_pending

.Lhttps_worker_do_poll:
    mov     x0, x19
    mov     x1, x23
    mov     x2, x25
    mov     x3, x26
    bl      k18_net_service_worker_poll
    cmp     x0, #K18_NET_WORKER_OK
    b.eq    .Lhttps_worker_poll_ok
    cmp     x0, #K18_NET_WORKER_BUSY
    b.eq    .Lhttps_worker_busy
    cmp     x0, #K18_NET_WORKER_CLOSED
    b.eq    .Lhttps_worker_poll_closed
    b       .Lhttps_worker_tcp_error
.Lhttps_worker_poll_ok:
    mov     x27, x1
    cbnz    x27, .Lhttps_worker_return_ok
    b       .Lhttps_worker_output_pending
.Lhttps_worker_poll_closed:
    mov     x27, xzr
    b       .Lhttps_worker_output_pending

.Lhttps_worker_output_pending:
    // Send any already-pending TLS bytes before accepting another app record.
    // queue_output copies the bytes into per-client TCP state; only then may
    // output_consume advance the TLS wire cursor.
    mov     x0, x20
    ldr     x9, [x20, #HTTPS_WIRE_LEN]
    ldr     x10, [x20, #HTTPS_WIRE_OFF]
    cmp     x10, x9
    b.lo    .Lhttps_worker_send_wire
    b       .Lhttps_worker_feed_rx

.Lhttps_worker_send_wire:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    mov     x3, x25
    mov     x4, x26
    bl      .Lhttps_worker_send_wire_call
    cmp     x0, #K18_HTTPS_WORKER_BUSY
    b.eq    .Lhttps_worker_send_busy
    cbnz    x0, .Lhttps_worker_return
    mov     x27, x1
    mov     x28, x2
    // One Ethernet frame per call. If more TLS bytes remain, the caller polls
    // this same client again before taking additional work for it.
    cbnz    x27, .Lhttps_worker_return_ok

.Lhttps_worker_feed_rx:
    // Preserve delivered TCP bytes until TLS input accepts its copy. A BUSY
    // TLS cursor leaves RX_LEN intact so the worker will advertise zero window
    // and accept the peer retransmission only after this record is consumed.
    ldr     x9, [x19, #K18_NET_WORKER_ST_RX_LEN]
    cbz     x9, .Lhttps_worker_return_ok
    cmp     x9, #K18_HTTPS_CLIENT_INPUT_MAX
    b.hi    .Lhttps_worker_state
    ldr     x10, [x20, #HTTPS_TLS_ACTIVE]
    cbnz    x10, .Lhttps_worker_tls_started
    mov     x0, x20
    mov     x1, x24
    mov     x2, x23
    bl      k18_https_client_start_ctx
    cbnz    x0, .Lhttps_worker_tls_error
.Lhttps_worker_tls_started:
    mov     x0, x20
    add     x1, x19, #K18_NET_WORKER_ST_RX_DATA
    ldr     x2, [x19, #K18_NET_WORKER_ST_RX_LEN]
    mov     x3, x23
    bl      k18_https_client_input_ctx
    cmp     x0, #K18_HTTPS_CLIENT_BUSY
    b.eq    .Lhttps_worker_send_busy
    // Fatal TLS input can still publish an authenticated protocol alert. Keep
    // that bounded wire in the HTTPS state and transport it before surfacing
    // AFTER_FATAL to the caller. Authentication failures publish no alert.
    cmp     x0, #K18_HTTPS_CLIENT_FATAL
    b.eq    .Lhttps_worker_tls_fatal_wire
    cbnz    x0, .Lhttps_worker_tls_error
    b       .Lhttps_worker_tls_input_accepted
.Lhttps_worker_tls_fatal_wire:
    ldr     x9, [x20, #HTTPS_WIRE_LEN]
    cbz     x9, .Lhttps_worker_tls_error
    // Remember that the pending encrypted record is an alert. This flag stays
    // set if TCP queueing is backpressured and is consumed only after the last
    // alert byte has been copied into the TCP send queue.
    mov     x9, #1
    load_const x10, HTTPS_WORKER_FATAL_PENDING
    str     x9, [x20, x10]
.Lhttps_worker_tls_input_accepted:
    // input_ctx has copied the delivery into its bounded stream buffer.
    mov     x0, x19
    bl      k18_net_service_worker_rx_consume
    cbnz    x0, .Lhttps_worker_state
    ldr     x9, [x20, #HTTPS_WIRE_LEN]
    ldr     x10, [x20, #HTTPS_WIRE_OFF]
    cmp     x10, x9
    b.lo    .Lhttps_worker_send_wire_input
    // With no TLS reply to piggyback on, poll emits the pending TCP window
    // update ACK created by rx_consume.
    b       .Lhttps_worker_do_poll
.Lhttps_worker_send_wire_input:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    mov     x3, x25
    mov     x4, x26
    bl      .Lhttps_worker_send_wire_call
    cmp     x0, #K18_HTTPS_WORKER_BUSY
    b.eq    .Lhttps_worker_send_busy
    cbnz    x0, .Lhttps_worker_return
    mov     x27, x1
    mov     x28, x2
    cbnz    x27, .Lhttps_worker_return_ok
    b       .Lhttps_worker_return_ok

.Lhttps_worker_send_busy:
    // Return any pure TCP ACK already built for this frame. The TLS wire and
    // any unaccepted TCP delivery remain in their caller-owned contexts.
    cbnz    x27, .Lhttps_worker_return_ok
    mov     x0, #K18_HTTPS_WORKER_BUSY
    b       .Lhttps_worker_return
.Lhttps_worker_tls_error:
    mov     x0, #K18_HTTPS_WORKER_TLS
    b       .Lhttps_worker_return
.Lhttps_worker_tcp_error:
    mov     x0, #K18_HTTPS_WORKER_TCP
    b       .Lhttps_worker_return
.Lhttps_worker_argument:
    mov     x0, #K18_HTTPS_WORKER_ARGUMENT
    b       .Lhttps_worker_return
.Lhttps_worker_state:
    mov     x0, #K18_HTTPS_WORKER_STATE
    b       .Lhttps_worker_return
.Lhttps_worker_busy:
    mov     x0, #K18_HTTPS_WORKER_BUSY
    b       .Lhttps_worker_return
.Lhttps_worker_return_ok:
    mov     x0, #K18_HTTPS_WORKER_OK
.Lhttps_worker_return:
    mov     x1, x27
    mov     x2, x28
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.size k18_net_https_worker_step, .-k18_net_https_worker_step

// Attempt to queue at most one bounded TLS wire fragment into TCP.
// x0=TCP ctx,x1=HTTPS ctx,x2=now,x3=frame,x4=capacity
// -> x0=wrapper status,x1=frame bytes,x2=after-wire disposition.
.type .Lhttps_worker_send_wire_call,%function
.Lhttps_worker_send_wire_call:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    str     x25, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    ldr     x9, [x20, #HTTPS_WIRE_LEN]
    ldr     x10, [x20, #HTTPS_WIRE_OFF]
    cmp     x10, x9
    b.hs    .Lhttps_worker_wire_empty
    sub     x24, x9, x10
    cmp     x24, #K18_TCP_CONN_MAX_TX_BYTES
    b.ls    1f
    mov     x24, #K18_TCP_CONN_MAX_TX_BYTES
1:  load_const x11, HTTPS_WIRE
    add     x1, x20, x11
    add     x1, x1, x10
    mov     x2, x24
    mov     x3, x21
    mov     x4, x22
    mov     x5, x23
    mov     x0, x19
    bl      k18_net_service_worker_queue_output
    cmp     x0, #K18_NET_WORKER_BUSY
    b.eq    .Lhttps_worker_wire_busy
    cbnz    x0, .Lhttps_worker_wire_tcp_error
    cbz     x1, .Lhttps_worker_wire_state
    mov     x25, x1
    mov     x0, x20
    mov     x1, x24
    mov     x2, x21
    bl      k18_https_client_output_consume_ctx
    cbnz    x0, .Lhttps_worker_wire_tls_error
    mov     x22, x3
    load_const x10, HTTPS_WORKER_FATAL_PENDING
    ldr     x9, [x20, x10]
    cbz     x9, .Lhttps_worker_wire_disposition_ready
    mov     x22, #HTTPS_AFTER_FATAL
    str     xzr, [x20, x10]
.Lhttps_worker_wire_disposition_ready:
    mov     x0, #K18_HTTPS_WORKER_OK
    mov     x1, x25
    mov     x2, x22
    b       .Lhttps_worker_wire_return
.Lhttps_worker_wire_empty:
    mov     x0, #K18_HTTPS_WORKER_OK
    mov     x1, xzr
    mov     x2, xzr
    b       .Lhttps_worker_wire_return
.Lhttps_worker_wire_busy:
    mov     x0, #K18_HTTPS_WORKER_BUSY
    mov     x1, xzr
    mov     x2, xzr
    b       .Lhttps_worker_wire_return
.Lhttps_worker_wire_tcp_error:
    mov     x0, #K18_HTTPS_WORKER_TCP
    mov     x1, xzr
    mov     x2, xzr
    b       .Lhttps_worker_wire_return
.Lhttps_worker_wire_tls_error:
    mov     x0, #K18_HTTPS_WORKER_TLS
    mov     x1, xzr
    mov     x2, xzr
    b       .Lhttps_worker_wire_return
.Lhttps_worker_wire_state:
    mov     x0, #K18_HTTPS_WORKER_STATE
    mov     x1, xzr
    mov     x2, xzr
.Lhttps_worker_wire_return:
    ldr     x25, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.size .Lhttps_worker_send_wire_call, .-.Lhttps_worker_send_wire_call

.section .note.GNU-stack,"",%progbits
