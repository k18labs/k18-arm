// SPDX-License-Identifier: Apache-2.0
#include "net_tcp_conn_abi.inc"

.equ K18_TCP_CONN_MAGIC,   0x54435043
.equ K18_TCP_CONN_VERSION, 1

.section .text,"ax"
.balign 4

// x0=state, x1=config -> x0=K18_TCP_CONN_ERR_*
.global k18_tcp_conn_init
.type k18_tcp_conn_init,%function
k18_tcp_conn_init:
    cbz     x0, .Linit_argument
    cbz     x1, .Linit_argument
    tst     x0, #7
    b.ne    .Linit_argument
    tst     x1, #7
    b.ne    .Linit_argument
    ldrh    w9, [x1, #K18_TCP_CONN_CFG_LOCAL_PORT]
    cbz     w9, .Linit_argument
    ldrh    w10, [x1, #K18_TCP_CONN_CFG_RX_WINDOW]
    cbz     w10, .Linit_argument
    cmp     w10, #K18_TCP_CONN_MAX_RX_WINDOW
    b.hi    .Linit_argument
    ldr     w11, [x1, #K18_TCP_CONN_CFG_TICK_HZ]
    cbz     w11, .Linit_argument
    ldr     w12, =K18_TCP_CONN_MAX_TICK_HZ
    cmp     w11, w12
    b.hi    .Linit_argument
    ldr     w12, [x1, #K18_TCP_CONN_CFG_RESERVED]
    cbnz    w12, .Linit_argument
    ldr     w13, [x1, #K18_TCP_CONN_CFG_ISS]
    // Config and state records must not alias.
    adds    x14, x0, #K18_TCP_CONN_STATE_BYTES
    b.cs    .Linit_argument
    adds    x15, x1, #K18_TCP_CONN_CONFIG_BYTES
    b.cs    .Linit_argument
    cmp     x0, x15
    b.hs    .Linit_clear
    cmp     x1, x14
    b.lo    .Linit_argument
.Linit_clear:
    mov     x9, x0
    mov     x10, #0
    mov     x11, #K18_TCP_CONN_STATE_BYTES
.Linit_zero_loop:
    cmp     x10, x11
    b.hs    .Linit_zero_done
    strb    wzr, [x9, x10]
    add     x10, x10, #1
    b       .Linit_zero_loop
.Linit_zero_done:
    ldr     w10, =K18_TCP_CONN_MAGIC
    str     w10, [x0, #K18_TCP_CONN_ST_MAGIC]
    mov     w10, #K18_TCP_CONN_VERSION
    str     w10, [x0, #K18_TCP_CONN_ST_VERSION]
    mov     w10, #K18_TCP_CONN_LISTEN
    str     w10, [x0, #K18_TCP_CONN_ST_MODE]
    ldrh    w9, [x1, #K18_TCP_CONN_CFG_LOCAL_PORT]
    strh    w9, [x0, #K18_TCP_CONN_ST_LOCAL_PORT]
    ldrh    w9, [x1, #K18_TCP_CONN_CFG_RX_WINDOW]
    strh    w9, [x0, #K18_TCP_CONN_ST_RX_WINDOW]
    ldr     w11, [x1, #K18_TCP_CONN_CFG_TICK_HZ]
    ldr     w12, [x1, #K18_TCP_CONN_CFG_ISS]
    str     w12, [x0, #K18_TCP_CONN_ST_ISS]
    str     w12, [x0, #K18_TCP_CONN_ST_SND_UNA]
    str     w12, [x0, #K18_TCP_CONN_ST_SND_NXT]
    str     w11, [x0, #K18_TCP_CONN_ST_TICK_HZ]
    // Initial RTO is 250 ms, rounded up to one tick.
    add     w11, w11, #3
    lsr     w11, w11, #2
    cmp     w11, #1
    mov     w12, #1
    csel    w11, w11, w12, hs
    str     w11, [x0, #K18_TCP_CONN_ST_RTO]
    mov     x0, #K18_TCP_CONN_ERR_OK
    ret
.Linit_argument:
    mov     x0, #K18_TCP_CONN_ERR_ARGUMENT
    ret

// Call entry validator. x0=state -> x0=error, or x0=0.
.type .Lvalidate_state,%function
.Lvalidate_state:
    cbz     x0, .Lstate_bad
    tst     x0, #7
    b.ne    .Lstate_bad
    ldr     w9, [x0, #K18_TCP_CONN_ST_MAGIC]
    ldr     w10, =K18_TCP_CONN_MAGIC
    cmp     w9, w10
    b.ne    .Lstate_bad
    ldr     w9, [x0, #K18_TCP_CONN_ST_VERSION]
    cmp     w9, #K18_TCP_CONN_VERSION
    b.ne    .Lstate_bad
    ldr     w9, [x0, #K18_TCP_CONN_ST_MODE]
    cmp     w9, #K18_TCP_CONN_TIME_WAIT
    b.hi    .Lstate_bad
    ldrh    w10, [x0, #K18_TCP_CONN_ST_LOCAL_PORT]
    cbz     w10, .Lstate_bad
    ldrh    w10, [x0, #K18_TCP_CONN_ST_RX_WINDOW]
    cbz     w10, .Lstate_bad
    cmp     w10, #K18_TCP_CONN_MAX_RX_WINDOW
    b.hi    .Lstate_bad
    ldr     w10, [x0, #K18_TCP_CONN_ST_TICK_HZ]
    cbz     w10, .Lstate_bad
    ldr     w12, =K18_TCP_CONN_MAX_TICK_HZ
    cmp     w10, w12
    b.hi    .Lstate_bad
    ldr     w10, [x0, #K18_TCP_CONN_ST_RTO]
    cbz     w10, .Lstate_bad
    ldr     w10, [x0, #K18_TCP_CONN_ST_RETRIES]
    cmp     w10, #K18_TCP_CONN_MAX_RETRIES
    b.hi    .Lstate_bad
    ldr     w10, [x0, #K18_TCP_CONN_ST_TX_LEN]
    cmp     w10, #K18_TCP_CONN_MAX_TX_BYTES
    b.hi    .Lstate_bad
    ldr     w11, [x0, #K18_TCP_CONN_ST_TX_FLAGS]
    cbz     w11, .Lstate_tx_empty
    cmp     w11, #(K18_TCP_FLAG_SYN | K18_TCP_FLAG_ACK)
    b.eq    .Lstate_tx_syn
    cmp     w11, #(K18_TCP_FLAG_PSH | K18_TCP_FLAG_ACK)
    b.eq    .Lstate_tx_data
    cmp     w11, #(K18_TCP_FLAG_FIN | K18_TCP_FLAG_ACK)
    b.eq    .Lstate_tx_fin
    b       .Lstate_bad
.Lstate_tx_empty:
    cbnz    w10, .Lstate_bad
    b       .Lstate_tx_mode
.Lstate_tx_syn:
    cbnz    w10, .Lstate_bad
    b       .Lstate_tx_mode
.Lstate_tx_fin:
    cbnz    w10, .Lstate_bad
    b       .Lstate_tx_mode
.Lstate_tx_data:
    cbz     w10, .Lstate_bad
.Lstate_tx_mode:
    cbz     w11, .Lstate_no_pending
    // A single outstanding segment must exactly span snd_una..snd_nxt.
    // This also protects retransmission from corrupted sequence/length fields.
    ldr     w9, [x0, #K18_TCP_CONN_ST_SND_UNA]
    ldr     w12, [x0, #K18_TCP_CONN_ST_TX_SEQ]
    cmp     w9, w12
    b.ne    .Lstate_bad
    ldr     w13, [x0, #K18_TCP_CONN_ST_TX_LEN]
    cmp     w11, #(K18_TCP_FLAG_SYN | K18_TCP_FLAG_ACK)
    b.eq    .Lstate_tx_one_sequence
    cmp     w11, #(K18_TCP_FLAG_FIN | K18_TCP_FLAG_ACK)
    b.eq    .Lstate_tx_one_sequence
    b       .Lstate_tx_end_sequence
.Lstate_tx_one_sequence:
    add     w13, w13, #1
.Lstate_tx_end_sequence:
    add     w12, w12, w13
    ldr     w9, [x0, #K18_TCP_CONN_ST_SND_NXT]
    cmp     w9, w12
    b.ne    .Lstate_bad
.Lstate_tx_sequence_ok:
    ldr     w9, [x0, #K18_TCP_CONN_ST_MODE]
    cbz     w9, .Lstate_require_empty
    cmp     w9, #K18_TCP_CONN_LISTEN
    b.eq    .Lstate_require_empty
    ldrh    w10, [x0, #K18_TCP_CONN_ST_REMOTE_PORT]
    cbz     w10, .Lstate_bad
    cmp     w9, #K18_TCP_CONN_SYN_RECEIVED
    b.ne    .Lstate_not_syn_received
    cmp     w11, #(K18_TCP_FLAG_SYN | K18_TCP_FLAG_ACK)
    b.ne    .Lstate_bad
    b       .Lstate_ok
.Lstate_not_syn_received:
    cmp     w9, #K18_TCP_CONN_LAST_ACK
    b.eq    .Lstate_require_fin
    cmp     w9, #K18_TCP_CONN_FIN_WAIT_1
    b.eq    .Lstate_require_fin
    cmp     w9, #K18_TCP_CONN_CLOSING
    b.eq    .Lstate_require_fin
    cmp     w9, #K18_TCP_CONN_FIN_WAIT_2
    b.eq    .Lstate_bad
    cmp     w9, #K18_TCP_CONN_TIME_WAIT
    b.eq    .Lstate_bad
    cmp     w9, #K18_TCP_CONN_ESTABLISHED
    b.eq    .Lstate_connected
    cmp     w9, #K18_TCP_CONN_CLOSE_WAIT
    b.ne    .Lstate_bad
.Lstate_connected:
    cmp     w11, #0
    b.eq    .Lstate_ok
    cmp     w11, #(K18_TCP_FLAG_PSH | K18_TCP_FLAG_ACK)
    b.ne    .Lstate_bad
    b       .Lstate_ok
.Lstate_require_fin:
    cmp     w11, #(K18_TCP_FLAG_FIN | K18_TCP_FLAG_ACK)
    b.ne    .Lstate_bad
    b       .Lstate_ok
.Lstate_require_empty:
    cbnz    w11, .Lstate_bad
.Lstate_no_pending:
    cmp     w9, #K18_TCP_CONN_CLOSED
    b.eq    .Lstate_ok
    cmp     w9, #K18_TCP_CONN_LISTEN
    b.eq    .Lstate_empty_sequence
    cmp     w9, #K18_TCP_CONN_ESTABLISHED
    b.eq    .Lstate_empty_sequence
    cmp     w9, #K18_TCP_CONN_CLOSE_WAIT
    b.eq    .Lstate_empty_sequence
    cmp     w9, #K18_TCP_CONN_FIN_WAIT_2
    b.eq    .Lstate_empty_sequence
    cmp     w9, #K18_TCP_CONN_TIME_WAIT
    b.ne    .Lstate_bad
.Lstate_empty_sequence:
    ldr     w10, [x0, #K18_TCP_CONN_ST_SND_UNA]
    ldr     w12, [x0, #K18_TCP_CONN_ST_SND_NXT]
    cmp     w10, w12
    b.ne    .Lstate_bad
.Lstate_ok:
    mov     x0, #K18_TCP_CONN_ERR_OK
    ret
.Lstate_bad:
    mov     x0, #K18_TCP_CONN_ERR_STATE
    ret

.type .Lbegin_call,%function
.Lbegin_call:
    str     wzr, [x0, #K18_TCP_CONN_ST_ACTION]
    str     wzr, [x0, #K18_TCP_CONN_ST_ACTION_FLAGS]
    str     wzr, [x0, #K18_TCP_CONN_ST_ACTION_SEQ]
    str     wzr, [x0, #K18_TCP_CONN_ST_ACTION_ACK]
    str     xzr, [x0, #K18_TCP_CONN_ST_ACTION_DATA]
    str     xzr, [x0, #K18_TCP_CONN_ST_ACTION_LEN]
    str     xzr, [x0, #K18_TCP_CONN_ST_DELIVER_DATA]
    str     xzr, [x0, #K18_TCP_CONN_ST_DELIVER_LEN]
    ret

.type .Lemit_ack,%function
.Lemit_ack:
    mov     w9, #K18_TCP_CONN_ACTION_SEND
    str     w9, [x0, #K18_TCP_CONN_ST_ACTION]
    mov     w9, #K18_TCP_FLAG_ACK
    str     w9, [x0, #K18_TCP_CONN_ST_ACTION_FLAGS]
    ldr     w9, [x0, #K18_TCP_CONN_ST_SND_NXT]
    str     w9, [x0, #K18_TCP_CONN_ST_ACTION_SEQ]
    ldr     w9, [x0, #K18_TCP_CONN_ST_RCV_NXT]
    str     w9, [x0, #K18_TCP_CONN_ST_ACTION_ACK]
    ret

.type .Lemit_pending,%function
.Lemit_pending:
    mov     w9, #K18_TCP_CONN_ACTION_SEND
    str     w9, [x0, #K18_TCP_CONN_ST_ACTION]
    ldr     w9, [x0, #K18_TCP_CONN_ST_TX_FLAGS]
    str     w9, [x0, #K18_TCP_CONN_ST_ACTION_FLAGS]
    ldr     w9, [x0, #K18_TCP_CONN_ST_TX_SEQ]
    str     w9, [x0, #K18_TCP_CONN_ST_ACTION_SEQ]
    ldr     w9, [x0, #K18_TCP_CONN_ST_TX_ACK]
    str     w9, [x0, #K18_TCP_CONN_ST_ACTION_ACK]
    ldr     w10, [x0, #K18_TCP_CONN_ST_TX_LEN]
    cbz     w10, .Lemit_pending_empty
    add     x11, x0, #K18_TCP_CONN_ST_TX_BUFFER
    str     x11, [x0, #K18_TCP_CONN_ST_ACTION_DATA]
    str     x10, [x0, #K18_TCP_CONN_ST_ACTION_LEN]
    ret
.Lemit_pending_empty:
    str     xzr, [x0, #K18_TCP_CONN_ST_ACTION_DATA]
    str     xzr, [x0, #K18_TCP_CONN_ST_ACTION_LEN]
    ret

.type .Lstart_timer,%function
// x0=state, x1=current ticks. RTO ticks is always nonzero.
.Lstart_timer:
    ldr     w9, [x0, #K18_TCP_CONN_ST_RTO]
    ldr     x10, [x0, #K18_TCP_CONN_ST_DEADLINE]
    // Caller passes current ticks in x1; store now+RTO modulo 64 bits.
    uxtw    x9, w9
    add     x10, x1, x9
    str     x10, [x0, #K18_TCP_CONN_ST_DEADLINE]
    ret

.type .Lstart_timewait,%function
// x0=state, x1=current ticks. TIME_WAIT is a bounded 120-second hold.
.Lstart_timewait:
    ldr     w9, [x0, #K18_TCP_CONN_ST_TICK_HZ]
    uxtw    x9, w9
    mov     x10, #K18_TCP_CONN_TIME_WAIT_SECS
    mul     x9, x9, x10
    add     x10, x1, x9
    str     x10, [x0, #K18_TCP_CONN_ST_DEADLINE]
    ret

.type .Lstart_finwait2_timer,%function
// x0=state, x1=current ticks. Bound the otherwise peer-controlled half-close.
.Lstart_finwait2_timer:
    ldr     w9, [x0, #K18_TCP_CONN_ST_TICK_HZ]
    uxtw    x9, w9
    mov     x10, #K18_TCP_CONN_FIN_WAIT_2_SECS
    mul     x9, x9, x10
    add     x10, x1, x9
    str     x10, [x0, #K18_TCP_CONN_ST_DEADLINE]
    ret

// x0=state, x1=validated parser output, x2=current ticks -> x0=error.
.global k18_tcp_conn_input
.type k18_tcp_conn_input,%function
k18_tcp_conn_input:
    stp     x29, x30, [sp, #-96]!
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      .Lvalidate_state
    cbnz    x0, .Linput_return
    cbz     x20, .Linput_argument
    tst     x20, #7
    b.ne    .Linput_argument
    adds    x9, x20, #K18_TCP_OUT_BYTES
    b.cs    .Linput_argument
    adds    x10, x19, #K18_TCP_CONN_STATE_BYTES
    b.cs    .Linput_argument
    cmp     x19, x9
    b.hs    .Linput_record_disjoint
    cmp     x20, x10
    b.lo    .Linput_argument
.Linput_record_disjoint:
    mov     x0, x19
    bl      .Lbegin_call
    ldrh    w9, [x20, #K18_TCP_OUT_HEADER_BYTES]
    cmp     w9, #K18_TCP_MIN_HEADER
    b.lo    .Linput_argument
    cmp     w9, #K18_TCP_MAX_HEADER
    b.hi    .Linput_argument
    tst     w9, #3
    b.ne    .Linput_argument
    ldrh    w9, [x20, #K18_TCP_OUT_SOURCE_PORT]
    cbz     w9, .Linput_argument
    ldrh    w10, [x20, #K18_TCP_OUT_DEST_PORT]
    ldrh    w11, [x19, #K18_TCP_CONN_ST_LOCAL_PORT]
    cmp     w10, w11
    b.ne    .Linput_sequence
    ldrh    w11, [x19, #K18_TCP_CONN_ST_REMOTE_PORT]
    ldr     w12, [x19, #K18_TCP_CONN_ST_MODE]
    cmp     w12, #K18_TCP_CONN_LISTEN
    b.eq    .Linput_remote_ok
    cmp     w9, w11
    b.ne    .Linput_sequence
.Linput_remote_ok:
    ldrh    w22, [x20, #K18_TCP_OUT_FLAGS]
    // This model accepts only the basic passive-open flags.
    mov     w9, #(K18_TCP_FLAG_FIN | K18_TCP_FLAG_SYN | K18_TCP_FLAG_RST | K18_TCP_FLAG_PSH | K18_TCP_FLAG_ACK)
    bic     w9, w22, w9
    cbnz    w9, .Linput_sequence
    ldr     x23, [x20, #K18_TCP_OUT_PAYLOAD]
    ldr     x24, [x20, #K18_TCP_OUT_PAYLOAD_LENGTH]
    mov     x9, #K18_TCP_MAX_BYTES
    cmp     x24, x9
    b.hi    .Linput_argument
    cbz     x24, .Linput_payload_ok
    cbz     x23, .Linput_argument
    adds    x9, x23, x24
    b.cs    .Linput_argument
    adds    x10, x19, #K18_TCP_CONN_STATE_BYTES
    b.cs    .Linput_argument
    cmp     x19, x9
    b.hs    .Linput_payload_ok
    cmp     x23, x10
    b.lo    .Linput_argument
.Linput_payload_ok:
    ldr     w25, [x20, #K18_TCP_OUT_SEQUENCE]
    ldr     w26, [x20, #K18_TCP_OUT_ACK_NUMBER]
    ldr     w9, [x19, #K18_TCP_CONN_ST_MODE]
    cmp     w9, #K18_TCP_CONN_CLOSED
    b.eq    .Linput_closed
    // RST is accepted only at the exact next receive sequence once connected.
    tbz     w22, #2, .Linput_not_rst
    cmp     w9, #K18_TCP_CONN_LISTEN
    b.eq    .Linput_sequence
    cmp     w22, #K18_TCP_FLAG_RST
    b.eq    .Linput_rst_flags_ok
    mov     w10, #(K18_TCP_FLAG_RST | K18_TCP_FLAG_ACK)
    cmp     w22, w10
    b.ne    .Linput_sequence
.Linput_rst_flags_ok:
    cbnz    x24, .Linput_sequence
    ldr     w10, [x19, #K18_TCP_CONN_ST_RCV_NXT]
    cmp     w25, w10
    b.ne    .Linput_sequence
    mov     w10, #K18_TCP_CONN_CLOSED
    str     w10, [x19, #K18_TCP_CONN_ST_MODE]
    str     wzr, [x19, #K18_TCP_CONN_ST_TX_FLAGS]
    str     wzr, [x19, #K18_TCP_CONN_ST_TX_LEN]
    mov     w10, #K18_TCP_CONN_ACTION_CLOSED
    str     w10, [x19, #K18_TCP_CONN_ST_ACTION]
    mov     x0, #K18_TCP_CONN_ERR_OK
    b       .Linput_return
.Linput_not_rst:
    cmp     w9, #K18_TCP_CONN_LISTEN
    b.ne    .Linput_not_listen
    // Listener accepts a bare SYN only, with no data or unsupported controls.
    cmp     w22, #K18_TCP_FLAG_SYN
    b.ne    .Linput_sequence
    cbnz    x24, .Linput_sequence
    ldrh    w10, [x20, #K18_TCP_OUT_SOURCE_PORT]
    strh    w10, [x19, #K18_TCP_CONN_ST_REMOTE_PORT]
    ldr     w10, [x19, #K18_TCP_CONN_ST_ISS]
    str     w10, [x19, #K18_TCP_CONN_ST_TX_SEQ]
    add     w11, w10, #1
    str     w11, [x19, #K18_TCP_CONN_ST_SND_NXT]
    str     w10, [x19, #K18_TCP_CONN_ST_SND_UNA]
    add     w11, w25, #1
    str     w11, [x19, #K18_TCP_CONN_ST_RCV_NXT]
    mov     w11, #(K18_TCP_FLAG_SYN | K18_TCP_FLAG_ACK)
    str     w11, [x19, #K18_TCP_CONN_ST_TX_FLAGS]
    str     wzr, [x19, #K18_TCP_CONN_ST_TX_LEN]
    str     w11, [x19, #K18_TCP_CONN_ST_TX_ACK]
    // TX ACK uses the receive next sequence, not the flag word.
    ldr     w12, [x19, #K18_TCP_CONN_ST_RCV_NXT]
    str     w12, [x19, #K18_TCP_CONN_ST_TX_ACK]
    mov     w12, #K18_TCP_CONN_SYN_RECEIVED
    str     w12, [x19, #K18_TCP_CONN_ST_MODE]
    str     wzr, [x19, #K18_TCP_CONN_ST_RETRIES]
    mov     x0, x19
    mov     x1, x21
    bl      .Lstart_timer
    mov     x0, x19
    bl      .Lemit_pending
    mov     x0, #K18_TCP_CONN_ERR_OK
    b       .Linput_return
.Linput_not_listen:
    // A duplicate SYN from the same peer is answered with the saved SYN-ACK.
    cmp     w9, #K18_TCP_CONN_SYN_RECEIVED
    b.ne    .Linput_ack_check
    cmp     w22, #K18_TCP_FLAG_SYN
    b.ne    .Linput_ack_check
    ldr     w10, [x19, #K18_TCP_CONN_ST_RCV_NXT]
    sub     w10, w10, #1
    cmp     w25, w10
    b.ne    .Linput_sequence
    mov     x0, x19
    bl      .Lemit_pending
    mov     x0, #K18_TCP_CONN_ERR_OK
    b       .Linput_return
.Linput_ack_check:
    tbz     w22, #4, .Linput_sequence
    ldr     w10, [x19, #K18_TCP_CONN_ST_SND_NXT]
    cmp     w26, w10
    b.eq    .Linput_ack_complete
    ldr     w12, [x19, #K18_TCP_CONN_ST_MODE]
    cmp     w12, #K18_TCP_CONN_SYN_RECEIVED
    b.eq    .Linput_sequence
    ldr     w10, [x19, #K18_TCP_CONN_ST_SND_UNA]
    cmp     w26, w10
    b.ne    .Linput_sequence
    // A duplicate ACK at snd_una is harmless and can accompany peer FIN.
    b       .Linput_after_ack
.Linput_ack_complete:
    ldr     w11, [x19, #K18_TCP_CONN_ST_TX_FLAGS]
    cbz     w11, .Linput_ack_no_pending
    str     wzr, [x19, #K18_TCP_CONN_ST_TX_FLAGS]
    str     wzr, [x19, #K18_TCP_CONN_ST_TX_LEN]
    str     w10, [x19, #K18_TCP_CONN_ST_SND_UNA]
    str     wzr, [x19, #K18_TCP_CONN_ST_RETRIES]
    ldr     w12, [x19, #K18_TCP_CONN_ST_MODE]
    cmp     w12, #K18_TCP_CONN_SYN_RECEIVED
    b.ne    .Linput_ack_last
    mov     w12, #K18_TCP_CONN_ESTABLISHED
    str     w12, [x19, #K18_TCP_CONN_ST_MODE]
    b       .Linput_after_ack
.Linput_ack_last:
    cmp     w12, #K18_TCP_CONN_LAST_ACK
    b.ne    .Linput_ack_active_close
    mov     w12, #K18_TCP_CONN_CLOSED
    str     w12, [x19, #K18_TCP_CONN_ST_MODE]
    mov     w12, #K18_TCP_CONN_ACTION_CLOSED
    str     w12, [x19, #K18_TCP_CONN_ST_ACTION]
    mov     x0, #K18_TCP_CONN_ERR_OK
    b       .Linput_return
.Linput_ack_active_close:
    cmp     w12, #K18_TCP_CONN_FIN_WAIT_1
    b.ne    .Linput_ack_simultaneous
    mov     w12, #K18_TCP_CONN_FIN_WAIT_2
    str     w12, [x19, #K18_TCP_CONN_ST_MODE]
    mov     x0, x19
    mov     x1, x21
    bl      .Lstart_finwait2_timer
    b       .Linput_after_ack
.Linput_ack_simultaneous:
    cmp     w12, #K18_TCP_CONN_CLOSING
    b.ne    .Linput_after_ack
    mov     w12, #K18_TCP_CONN_TIME_WAIT
    str     w12, [x19, #K18_TCP_CONN_ST_MODE]
    mov     x0, x19
    mov     x1, x21
    bl      .Lstart_timewait
    b       .Linput_after_ack
.Linput_ack_no_pending:
    // A pure ACK must acknowledge exactly snd_nxt, never move the window.
    ldr     w10, [x19, #K18_TCP_CONN_ST_SND_NXT]
    cmp     w26, w10
    b.ne    .Linput_sequence
.Linput_after_ack:
    ldr     w9, [x19, #K18_TCP_CONN_ST_MODE]
    cmp     w9, #K18_TCP_CONN_CLOSED
    b.eq    .Linput_closed
    // A SYN is never valid after the passive handshake has started.
    tbz     w22, #1, .Linput_syn_ok
    b       .Linput_sequence
.Linput_syn_ok:
    // Exact next sequence is required. Fully repeated data/FIN only elicits ACK.
    ldr     w10, [x19, #K18_TCP_CONN_ST_RCV_NXT]
    cmp     w25, w10
    b.eq    .Linput_sequence_ok
    subs    w11, w25, w10
    b.ge    .Linput_sequence
    add     w12, w25, w24
    tbz     w22, #0, .Linput_duplicate_end
    add     w12, w12, #1
.Linput_duplicate_end:
    cmp     w12, w10
    b.ne    .Linput_sequence
    mov     x0, x19
    bl      .Lemit_ack
    ldr     w10, [x19, #K18_TCP_CONN_ST_MODE]
    cmp     w10, #K18_TCP_CONN_TIME_WAIT
    b.ne    .Linput_duplicate_done
    mov     x0, x19
    mov     x1, x21
    bl      .Lstart_timewait
.Linput_duplicate_done:
    mov     x0, #K18_TCP_CONN_ERR_OK
    b       .Linput_return
.Linput_sequence_ok:
    // No payload or FIN may arrive once the peer half-close is recorded.
    ldr     w9, [x19, #K18_TCP_CONN_ST_MODE]
    cmp     w9, #K18_TCP_CONN_CLOSE_WAIT
    b.eq    .Linput_sequence
    cmp     w9, #K18_TCP_CONN_CLOSING
    b.eq    .Linput_after_fin_check
    cmp     w9, #K18_TCP_CONN_TIME_WAIT
    b.ne    .Linput_after_fin_check
.Linput_after_fin_check:
    cmp     w9, #K18_TCP_CONN_CLOSING
    b.eq    .Linput_reject_after_fin
    cmp     w9, #K18_TCP_CONN_TIME_WAIT
    b.eq    .Linput_reject_after_fin
    b       .Linput_receive_data
.Linput_reject_after_fin:
    cbnz    x24, .Linput_sequence
    tbz     w22, #0, .Linput_receive_data
    b       .Linput_sequence
.Linput_receive_data:
    cmp     x24, #0
    b.eq    .Linput_window_ok
    ldrh    w10, [x19, #K18_TCP_CONN_ST_RX_WINDOW]
    cmp     x24, x10
    b.hi    .Linput_sequence
.Linput_window_ok:
    // Publish immediate zero-copy delivery only after all checks pass.
    cbz     x24, .Linput_no_data
    str     x23, [x19, #K18_TCP_CONN_ST_DELIVER_DATA]
    str     x24, [x19, #K18_TCP_CONN_ST_DELIVER_LEN]
    ldr     w10, [x19, #K18_TCP_CONN_ST_RCV_NXT]
    add     w10, w10, w24
    str     w10, [x19, #K18_TCP_CONN_ST_RCV_NXT]
.Linput_no_data:
    tbz     w22, #0, .Linput_ack_needed
    ldr     w10, [x19, #K18_TCP_CONN_ST_RCV_NXT]
    add     w10, w10, #1
    str     w10, [x19, #K18_TCP_CONN_ST_RCV_NXT]
    ldr     w11, [x19, #K18_TCP_CONN_ST_MODE]
    cmp     w11, #K18_TCP_CONN_ESTABLISHED
    b.ne    .Linput_fin_active_close
    mov     w11, #K18_TCP_CONN_CLOSE_WAIT
    str     w11, [x19, #K18_TCP_CONN_ST_MODE]
    b       .Linput_ack_needed
.Linput_fin_active_close:
    cmp     w11, #K18_TCP_CONN_FIN_WAIT_1
    b.ne    .Linput_fin_wait_two
    mov     w11, #K18_TCP_CONN_CLOSING
    str     w11, [x19, #K18_TCP_CONN_ST_MODE]
    b       .Linput_ack_needed
.Linput_fin_wait_two:
    cmp     w11, #K18_TCP_CONN_FIN_WAIT_2
    b.ne    .Linput_sequence
    mov     w11, #K18_TCP_CONN_TIME_WAIT
    str     w11, [x19, #K18_TCP_CONN_ST_MODE]
    mov     x0, x19
    mov     x1, x21
    bl      .Lstart_timewait
.Linput_ack_needed:
    cbnz    x24, .Linput_send_ack
    tbz     w22, #0, .Linput_success
.Linput_send_ack:
    mov     x0, x19
    bl      .Lemit_ack
.Linput_success:
    mov     x0, #K18_TCP_CONN_ERR_OK
    b       .Linput_return
.Linput_argument:
    mov     x0, #K18_TCP_CONN_ERR_ARGUMENT
    b       .Linput_return
.Linput_sequence:
    mov     x0, #K18_TCP_CONN_ERR_SEQUENCE
    b       .Linput_return
.Linput_closed:
    mov     x0, #K18_TCP_CONN_ERR_CLOSED
.Linput_return:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret

// x0=state, x1=borrowed payload, x2=length, x3=current ticks.
.global k18_tcp_conn_queue
.type k18_tcp_conn_queue,%function
k18_tcp_conn_queue:
    stp     x29, x30, [sp, #-64]!
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    bl      .Lvalidate_state
    cbnz    x0, .Lqueue_return
    mov     x0, x19
    bl      .Lbegin_call
    cbz     x21, .Lqueue_argument
    cmp     x21, #K18_TCP_CONN_MAX_TX_BYTES
    b.hi    .Lqueue_capacity
    cbz     x20, .Lqueue_argument
    adds    x9, x20, x21
    b.cs    .Lqueue_argument
    adds    x10, x19, #K18_TCP_CONN_STATE_BYTES
    b.cs    .Lqueue_argument
    cmp     x19, x9
    b.hs    .Lqueue_source_disjoint
    cmp     x20, x10
    b.lo    .Lqueue_argument
.Lqueue_source_disjoint:
    ldr     w9, [x19, #K18_TCP_CONN_ST_MODE]
    cmp     w9, #K18_TCP_CONN_ESTABLISHED
    b.eq    .Lqueue_mode_ok
    cmp     w9, #K18_TCP_CONN_CLOSE_WAIT
    b.ne    .Lqueue_state
.Lqueue_mode_ok:
    ldr     w9, [x19, #K18_TCP_CONN_ST_TX_FLAGS]
    cbnz    w9, .Lqueue_capacity
    mov     x10, #0
    add     x11, x19, #K18_TCP_CONN_ST_TX_BUFFER
.Lqueue_copy:
    cmp     x10, x21
    b.hs    .Lqueue_copied
    ldrb    w12, [x20, x10]
    strb    w12, [x11, x10]
    add     x10, x10, #1
    b       .Lqueue_copy
.Lqueue_copied:
    ldr     w9, [x19, #K18_TCP_CONN_ST_SND_NXT]
    str     w9, [x19, #K18_TCP_CONN_ST_TX_SEQ]
    str     w9, [x19, #K18_TCP_CONN_ST_ACTION_SEQ]
    add     w10, w9, w21
    str     w10, [x19, #K18_TCP_CONN_ST_SND_NXT]
    mov     w10, #(K18_TCP_FLAG_PSH | K18_TCP_FLAG_ACK)
    str     w10, [x19, #K18_TCP_CONN_ST_TX_FLAGS]
    str     w10, [x19, #K18_TCP_CONN_ST_ACTION_FLAGS]
    str     w21, [x19, #K18_TCP_CONN_ST_TX_LEN]
    ldr     w11, [x19, #K18_TCP_CONN_ST_RCV_NXT]
    str     w11, [x19, #K18_TCP_CONN_ST_TX_ACK]
    str     w11, [x19, #K18_TCP_CONN_ST_ACTION_ACK]
    add     x11, x19, #K18_TCP_CONN_ST_TX_BUFFER
    str     x11, [x19, #K18_TCP_CONN_ST_ACTION_DATA]
    str     x21, [x19, #K18_TCP_CONN_ST_ACTION_LEN]
    str     wzr, [x19, #K18_TCP_CONN_ST_RETRIES]
    mov     x0, x19
    mov     x1, x22
    bl      .Lstart_timer
    mov     w9, #K18_TCP_CONN_ACTION_SEND
    str     w9, [x19, #K18_TCP_CONN_ST_ACTION]
    mov     x0, #K18_TCP_CONN_ERR_OK
    b       .Lqueue_return
.Lqueue_argument:
    mov     x0, #K18_TCP_CONN_ERR_ARGUMENT
    b       .Lqueue_return
.Lqueue_capacity:
    mov     x0, #K18_TCP_CONN_ERR_CAPACITY
    b       .Lqueue_return
.Lqueue_state:
    mov     x0, #K18_TCP_CONN_ERR_STATE
.Lqueue_return:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

// x0=state, x1=current ticks. Queue a zero-payload FIN|ACK.
.global k18_tcp_conn_close
.type k18_tcp_conn_close,%function
k18_tcp_conn_close:
    stp     x29, x30, [sp, #-48]!
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      .Lvalidate_state
    cbnz    x0, .Lclose_return
    mov     x0, x19
    bl      .Lbegin_call
    ldr     w9, [x19, #K18_TCP_CONN_ST_MODE]
    cmp     w9, #K18_TCP_CONN_ESTABLISHED
    b.eq    .Lclose_active
    cmp     w9, #K18_TCP_CONN_CLOSE_WAIT
    b.ne    .Lclose_state
    ldr     w9, [x19, #K18_TCP_CONN_ST_TX_FLAGS]
    cbnz    w9, .Lclose_capacity
    ldr     w9, [x19, #K18_TCP_CONN_ST_SND_NXT]
    str     w9, [x19, #K18_TCP_CONN_ST_TX_SEQ]
    add     w10, w9, #1
    str     w10, [x19, #K18_TCP_CONN_ST_SND_NXT]
    ldr     w11, [x19, #K18_TCP_CONN_ST_RCV_NXT]
    str     w11, [x19, #K18_TCP_CONN_ST_TX_ACK]
    mov     w12, #(K18_TCP_FLAG_FIN | K18_TCP_FLAG_ACK)
    str     w12, [x19, #K18_TCP_CONN_ST_TX_FLAGS]
    str     wzr, [x19, #K18_TCP_CONN_ST_TX_LEN]
    mov     w12, #K18_TCP_CONN_LAST_ACK
    str     w12, [x19, #K18_TCP_CONN_ST_MODE]
    b       .Lclose_start_timer
.Lclose_active:
    ldr     w9, [x19, #K18_TCP_CONN_ST_TX_FLAGS]
    cbnz    w9, .Lclose_capacity
    ldr     w9, [x19, #K18_TCP_CONN_ST_SND_NXT]
    str     w9, [x19, #K18_TCP_CONN_ST_TX_SEQ]
    add     w10, w9, #1
    str     w10, [x19, #K18_TCP_CONN_ST_SND_NXT]
    ldr     w11, [x19, #K18_TCP_CONN_ST_RCV_NXT]
    str     w11, [x19, #K18_TCP_CONN_ST_TX_ACK]
    mov     w12, #(K18_TCP_FLAG_FIN | K18_TCP_FLAG_ACK)
    str     w12, [x19, #K18_TCP_CONN_ST_TX_FLAGS]
    str     wzr, [x19, #K18_TCP_CONN_ST_TX_LEN]
    mov     w12, #K18_TCP_CONN_FIN_WAIT_1
    str     w12, [x19, #K18_TCP_CONN_ST_MODE]
    b       .Lclose_start_timer
.Lclose_start_timer:
    str     wzr, [x19, #K18_TCP_CONN_ST_RETRIES]
    mov     x0, x19
    mov     x1, x20
    bl      .Lstart_timer
    mov     x0, x19
    bl      .Lemit_pending
    mov     x0, #K18_TCP_CONN_ERR_OK
    b       .Lclose_return
.Lclose_state:
    mov     x0, #K18_TCP_CONN_ERR_STATE
    b       .Lclose_return
.Lclose_capacity:
    mov     x0, #K18_TCP_CONN_ERR_CAPACITY
.Lclose_return:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

// x0=state, x1=current ticks -> x0=error. Retransmits are bounded to four.
.global k18_tcp_conn_poll
.type k18_tcp_conn_poll,%function
k18_tcp_conn_poll:
    stp     x29, x30, [sp, #-48]!
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      .Lvalidate_state
    cbnz    x0, .Lpoll_return
    mov     x0, x19
    bl      .Lbegin_call
    ldr     w9, [x19, #K18_TCP_CONN_ST_MODE]
    cmp     w9, #K18_TCP_CONN_TIME_WAIT
    b.eq    .Lpoll_timewait
    cmp     w9, #K18_TCP_CONN_FIN_WAIT_2
    b.eq    .Lpoll_finwait2
    ldr     w9, [x19, #K18_TCP_CONN_ST_TX_FLAGS]
    cbz     w9, .Lpoll_ok
    ldr     x10, [x19, #K18_TCP_CONN_ST_DEADLINE]
    subs    x11, x20, x10
    tbnz    x11, #63, .Lpoll_ok
    ldr     w12, [x19, #K18_TCP_CONN_ST_RETRIES]
    cmp     w12, #K18_TCP_CONN_MAX_RETRIES
    b.hs    .Lpoll_timeout
    add     w12, w12, #1
    str     w12, [x19, #K18_TCP_CONN_ST_RETRIES]
    mov     x0, x19
    mov     x1, x20
    bl      .Lstart_timer
    mov     x0, x19
    bl      .Lemit_pending
.Lpoll_ok:
    mov     x0, #K18_TCP_CONN_ERR_OK
    b       .Lpoll_return
.Lpoll_timewait:
    ldr     x10, [x19, #K18_TCP_CONN_ST_DEADLINE]
    subs    x11, x20, x10
    tbnz    x11, #63, .Lpoll_ok
    mov     w9, #K18_TCP_CONN_CLOSED
    str     w9, [x19, #K18_TCP_CONN_ST_MODE]
    mov     w9, #K18_TCP_CONN_ACTION_CLOSED
    str     w9, [x19, #K18_TCP_CONN_ST_ACTION]
    mov     x0, #K18_TCP_CONN_ERR_OK
    b       .Lpoll_return
.Lpoll_finwait2:
    ldr     x10, [x19, #K18_TCP_CONN_ST_DEADLINE]
    subs    x11, x20, x10
    tbnz    x11, #63, .Lpoll_ok
    mov     w9, #K18_TCP_CONN_CLOSED
    str     w9, [x19, #K18_TCP_CONN_ST_MODE]
    mov     w9, #K18_TCP_CONN_ERR_TIMEOUT
    str     w9, [x19, #K18_TCP_CONN_ST_ERROR]
    mov     w9, #K18_TCP_CONN_ACTION_ERROR
    str     w9, [x19, #K18_TCP_CONN_ST_ACTION]
    mov     x0, #K18_TCP_CONN_ERR_TIMEOUT
    b       .Lpoll_return
.Lpoll_timeout:
    mov     w9, #K18_TCP_CONN_CLOSED
    str     w9, [x19, #K18_TCP_CONN_ST_MODE]
    str     wzr, [x19, #K18_TCP_CONN_ST_TX_FLAGS]
    str     wzr, [x19, #K18_TCP_CONN_ST_TX_LEN]
    mov     w9, #K18_TCP_CONN_ERR_TIMEOUT
    str     w9, [x19, #K18_TCP_CONN_ST_ERROR]
    mov     w9, #K18_TCP_CONN_ACTION_ERROR
    str     w9, [x19, #K18_TCP_CONN_ST_ACTION]
    mov     x0, #K18_TCP_CONN_ERR_TIMEOUT
.Lpoll_return:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
