// SPDX-License-Identifier: Apache-2.0
#include "net_tcp_conn_abi.inc"

.macro CHECK reg, value, name
    str     xzr, [sp]
    str     \reg, [sp]
    ldr     x14, [sp]
    ldr     x13, =\value
    cmp     x14, x13
    b.ne    fail_\name
.endm
.macro CHECK_STATE value, name
    ldr     x9, =state
    ldr     w10, [x9, #K18_TCP_CONN_ST_MODE]
    CHECK   w10, \value, \name
.endm
.macro CHECK_ACTION value, name
    ldr     x9, =state
    ldr     w10, [x9, #K18_TCP_CONN_ST_ACTION]
    CHECK   w10, \value, \name
.endm
.macro CHECK_ACTION_FIELD offset, value, name
    ldr     x9, =state
    ldr     w10, [x9, #\offset]
    CHECK   w10, \value, \name
.endm
.macro SET_PACKET seq, ack, flags, payload, length
    ldr     x9, =packet
    ldr     w10, =\seq
    str     w10, [x9, #K18_TCP_OUT_SEQUENCE]
    ldr     w10, =\ack
    str     w10, [x9, #K18_TCP_OUT_ACK_NUMBER]
    mov     w10, #\flags
    strh    w10, [x9, #K18_TCP_OUT_FLAGS]
    ldr     x10, =\payload
    str     x10, [x9, #K18_TCP_OUT_PAYLOAD]
    mov     x10, #\length
    str     x10, [x9, #K18_TCP_OUT_PAYLOAD_LENGTH]
.endm
.macro INPUT ticks, expected, name
    ldr     x0, =state
    ldr     x1, =packet
    mov     x2, #\ticks
    bl      k18_tcp_conn_input
    CHECK   x0, \expected, \name
.endm
.macro FAIL name
fail_\name:
    ldr     x0, =msg_\name
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_failure
    hlt     #0xf000
2:  wfe
    b       2b
.endm
.macro MESSAGE name
msg_\name: .asciz "NET_TCP_CONN_MODEL_FAIL \name\n"
.endm

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    ldr     x9, =stack_top
    mov     sp, x9

    // Invalid listener bounds fail closed and do not initialize the state.
    ldr     x0, =state
    ldr     x1, =bad_config
    bl      k18_tcp_conn_init
    CHECK   x0, K18_TCP_CONN_ERR_ARGUMENT, bad_config

    ldr     x0, =state
    ldr     x1, =config
    bl      k18_tcp_conn_init
    CHECK   x0, K18_TCP_CONN_ERR_OK, init
    ldr     x9, =state
    ldr     w10, [x9, #K18_TCP_CONN_ST_MODE]
    CHECK   w10, K18_TCP_CONN_LISTEN, init_mode
    ldr     w10, [x9, #K18_TCP_CONN_ST_SND_NXT]
    ldr     w11, =0xfffffffe
    cmp     w10, w11
    b.ne    fail_init_iss

    // A SYN carrying ACK is not accepted by the passive listener.
    SET_PACKET 100, 0, (K18_TCP_FLAG_SYN | K18_TCP_FLAG_ACK), 0, 0
    INPUT 0, K18_TCP_CONN_ERR_SEQUENCE, bad_syn_ack
    CHECK_STATE K18_TCP_CONN_LISTEN, bad_syn_mode

    // Bare SYN creates one stable SYN-ACK, with wrap-safe next sequence values.
    SET_PACKET 0xfffffffe, 0, K18_TCP_FLAG_SYN, 0, 0
    INPUT 0, K18_TCP_CONN_ERR_OK, syn
    CHECK_STATE K18_TCP_CONN_SYN_RECEIVED, syn_mode
    CHECK_ACTION K18_TCP_CONN_ACTION_SEND, syn_action
    CHECK_ACTION_FIELD K18_TCP_CONN_ST_ACTION_FLAGS, (K18_TCP_FLAG_SYN | K18_TCP_FLAG_ACK), syn_flags
    CHECK_ACTION_FIELD K18_TCP_CONN_ST_ACTION_SEQ, 0xfffffffe, syn_seq
    CHECK_ACTION_FIELD K18_TCP_CONN_ST_ACTION_ACK, 0xffffffff, syn_ack

    // Exact retransmitted SYN repeats the saved SYN-ACK without changing state.
    SET_PACKET 0xfffffffe, 0, K18_TCP_FLAG_SYN, 0, 0
    INPUT 5, K18_TCP_CONN_ERR_OK, duplicate_syn
    CHECK_ACTION K18_TCP_CONN_ACTION_SEND, duplicate_syn_action
    CHECK_STATE K18_TCP_CONN_SYN_RECEIVED, duplicate_syn_mode

    // A forged ACK cannot finish the handshake.
    SET_PACKET 0xffffffff, 0x100, K18_TCP_FLAG_ACK, 0, 0
    INPUT 6, K18_TCP_CONN_ERR_SEQUENCE, bad_ack
    CHECK_STATE K18_TCP_CONN_SYN_RECEIVED, bad_ack_mode

    // Correct final ACK establishes; next receive sequence is intentionally at wrap.
    SET_PACKET 0xffffffff, 0xffffffff, K18_TCP_FLAG_ACK, 0, 0
    INPUT 7, K18_TCP_CONN_ERR_OK, final_ack
    CHECK_STATE K18_TCP_CONN_ESTABLISHED, established

    // In-order data is delivered once and advances rcv_nxt across 32-bit wrap.
    SET_PACKET 0xffffffff, 0xffffffff, (K18_TCP_FLAG_ACK | K18_TCP_FLAG_PSH), data_abc, 3
    INPUT 8, K18_TCP_CONN_ERR_OK, data
    CHECK_ACTION K18_TCP_CONN_ACTION_SEND, data_ack_action
    CHECK_ACTION_FIELD K18_TCP_CONN_ST_ACTION_ACK, 2, data_ack_number
    ldr     x9, =state
    ldr     x10, [x9, #K18_TCP_CONN_ST_DELIVER_DATA]
    ldr     x11, =data_abc
    cmp     x10, x11
    b.ne    fail_delivery_pointer
    ldr     x10, [x9, #K18_TCP_CONN_ST_DELIVER_LEN]
    CHECK   x10, 3, delivery_length
    ldr     w10, [x9, #K18_TCP_CONN_ST_RCV_NXT]
    CHECK   w10, 2, data_wrap

    // The same complete segment is ACKed again but never delivered twice.
    SET_PACKET 0xffffffff, 0xffffffff, (K18_TCP_FLAG_ACK | K18_TCP_FLAG_PSH), data_abc, 3
    INPUT 9, K18_TCP_CONN_ERR_OK, duplicate_data
    ldr     x9, =state
    ldr     x10, [x9, #K18_TCP_CONN_ST_DELIVER_LEN]
    CHECK   x10, 0, duplicate_delivery
    CHECK_ACTION_FIELD K18_TCP_CONN_ST_ACTION_ACK, 2, duplicate_ack_number

    // A forward gap and a segment larger than the configured receive window fail.
    SET_PACKET 3, 0xffffffff, K18_TCP_FLAG_ACK, data_abc, 1
    INPUT 10, K18_TCP_CONN_ERR_SEQUENCE, gap
    SET_PACKET 2, 0xffffffff, K18_TCP_FLAG_ACK, data_abc, 5
    INPUT 11, K18_TCP_CONN_ERR_SEQUENCE, rx_overflow

    // Queueing copies its source; one unacknowledged segment applies backpressure.
    ldr     x0, =state
    ldr     x1, =data_xyz
    mov     x2, #3
    mov     x3, #12
    bl      k18_tcp_conn_queue
    CHECK   x0, K18_TCP_CONN_ERR_OK, queue_data
    ldr     x9, =data_xyz
    strb    wzr, [x9]
    ldr     x9, =state
    ldr     x10, [x9, #K18_TCP_CONN_ST_ACTION_DATA]
    ldr     x11, =K18_TCP_CONN_ST_TX_BUFFER
    add     x11, x9, x11
    cmp     x10, x11
    b.ne    fail_queue_pointer
    ldrb    w10, [x10]
    CHECK   w10, 120, queue_copy
    ldr     x0, =state
    ldr     x1, =data_abc
    mov     x2, #1
    mov     x3, #13
    bl      k18_tcp_conn_queue
    CHECK   x0, K18_TCP_CONN_ERR_CAPACITY, tx_backpressure

    // ACK of the copied segment frees its single TX slot.
    SET_PACKET 2, 2, K18_TCP_FLAG_ACK, 0, 0
    INPUT 14, K18_TCP_CONN_ERR_OK, ack_data
    ldr     x9, =state
    ldr     w10, [x9, #K18_TCP_CONN_ST_TX_FLAGS]
    CHECK   w10, 0, tx_slot_freed

    // Queue and close, with peer FIN first moving through CLOSE_WAIT.
    SET_PACKET 2, 2, (K18_TCP_FLAG_ACK | K18_TCP_FLAG_FIN), 0, 0
    INPUT 15, K18_TCP_CONN_ERR_OK, peer_fin
    CHECK_STATE K18_TCP_CONN_CLOSE_WAIT, close_wait
    ldr     x0, =state
    mov     x1, #16
    bl      k18_tcp_conn_close
    CHECK   x0, K18_TCP_CONN_ERR_OK, local_fin
    CHECK_STATE K18_TCP_CONN_LAST_ACK, last_ack
    SET_PACKET 3, 3, K18_TCP_FLAG_ACK, 0, 0
    INPUT 17, K18_TCP_CONN_ERR_OK, last_ack_reply
    CHECK_STATE K18_TCP_CONN_CLOSED, closed_after_fin

    // Active close passes FIN_WAIT_1 -> FIN_WAIT_2 -> TIME_WAIT -> CLOSED.
    ldr     x0, =state
    ldr     x1, =config
    bl      k18_tcp_conn_init
    SET_PACKET 100, 0, K18_TCP_FLAG_SYN, 0, 0
    INPUT 0, K18_TCP_CONN_ERR_OK, active_syn
    SET_PACKET 101, 0xffffffff, K18_TCP_FLAG_ACK, 0, 0
    INPUT 1, K18_TCP_CONN_ERR_OK, active_handshake
    SET_PACKET 101, 0xffffffff, K18_TCP_FLAG_ACK, 0, 1
    INPUT 2, K18_TCP_CONN_ERR_ARGUMENT, null_payload
    CHECK_STATE K18_TCP_CONN_ESTABLISHED, null_payload_state
    ldr     x0, =state
    mov     x1, #20
    bl      k18_tcp_conn_close
    CHECK   x0, K18_TCP_CONN_ERR_OK, active_close
    CHECK_STATE K18_TCP_CONN_FIN_WAIT_1, active_fin_wait1
    CHECK_ACTION_FIELD K18_TCP_CONN_ST_ACTION_FLAGS, (K18_TCP_FLAG_FIN | K18_TCP_FLAG_ACK), active_fin_flags
    SET_PACKET 101, 0, K18_TCP_FLAG_ACK, 0, 0
    INPUT 21, K18_TCP_CONN_ERR_OK, active_fin_ack
    CHECK_STATE K18_TCP_CONN_FIN_WAIT_2, active_fin_wait2
    SET_PACKET 101, 0, (K18_TCP_FLAG_ACK | K18_TCP_FLAG_PSH), data_abc, 3
    INPUT 25, K18_TCP_CONN_ERR_OK, fin_wait2_data
    CHECK_STATE K18_TCP_CONN_FIN_WAIT_2, fin_wait2_data_mode
    ldr     x9, =state
    ldr     x10, [x9, #K18_TCP_CONN_ST_DELIVER_LEN]
    CHECK   x10, 3, fin_wait2_delivery
    SET_PACKET 104, 0, (K18_TCP_FLAG_ACK | K18_TCP_FLAG_FIN), 0, 0
    INPUT 30, K18_TCP_CONN_ERR_OK, active_peer_fin
    CHECK_STATE K18_TCP_CONN_TIME_WAIT, active_time_wait
    ldr     x0, =state
    ldr     x1, =120029
    bl      k18_tcp_conn_poll
    CHECK   x0, K18_TCP_CONN_ERR_OK, before_timewait_expiry
    CHECK_STATE K18_TCP_CONN_TIME_WAIT, before_timewait_mode
    ldr     x0, =state
    ldr     x1, =120030
    bl      k18_tcp_conn_poll
    CHECK_STATE K18_TCP_CONN_CLOSED, timewait_expiry

    // FIN_WAIT_2 cannot pin the single connection when the peer never FINs.
    ldr     x0, =state
    ldr     x1, =config
    bl      k18_tcp_conn_init
    SET_PACKET 400, 0, K18_TCP_FLAG_SYN, 0, 0
    INPUT 0, K18_TCP_CONN_ERR_OK, finwait2_timeout_syn
    SET_PACKET 401, 0xffffffff, K18_TCP_FLAG_ACK, 0, 0
    INPUT 1, K18_TCP_CONN_ERR_OK, finwait2_timeout_handshake
    ldr     x0, =state
    mov     x1, #20
    bl      k18_tcp_conn_close
    CHECK   x0, K18_TCP_CONN_ERR_OK, finwait2_timeout_close
    SET_PACKET 401, 0, K18_TCP_FLAG_ACK, 0, 0
    INPUT 21, K18_TCP_CONN_ERR_OK, finwait2_timeout_ack
    CHECK_STATE K18_TCP_CONN_FIN_WAIT_2, finwait2_timeout_state
    ldr     x0, =state
    ldr     x1, =120020
    bl      k18_tcp_conn_poll
    CHECK   x0, K18_TCP_CONN_ERR_OK, finwait2_before_deadline
    CHECK_STATE K18_TCP_CONN_FIN_WAIT_2, finwait2_before_state
    ldr     x0, =state
    ldr     x1, =120021
    bl      k18_tcp_conn_poll
    CHECK   x0, K18_TCP_CONN_ERR_TIMEOUT, finwait2_timeout
    CHECK_STATE K18_TCP_CONN_CLOSED, finwait2_timeout_closed
    CHECK_ACTION K18_TCP_CONN_ACTION_ERROR, finwait2_timeout_action

    // Simultaneous close uses CLOSING until our FIN is acknowledged.
    ldr     x0, =state
    ldr     x1, =config
    bl      k18_tcp_conn_init
    SET_PACKET 200, 0, K18_TCP_FLAG_SYN, 0, 0
    INPUT 0, K18_TCP_CONN_ERR_OK, simultaneous_syn
    SET_PACKET 201, 0xffffffff, K18_TCP_FLAG_ACK, 0, 0
    INPUT 1, K18_TCP_CONN_ERR_OK, simultaneous_handshake
    ldr     x0, =state
    mov     x1, #10
    bl      k18_tcp_conn_close
    CHECK   x0, K18_TCP_CONN_ERR_OK, simultaneous_close
    SET_PACKET 201, 0xffffffff, (K18_TCP_FLAG_ACK | K18_TCP_FLAG_FIN), 0, 0
    INPUT 11, K18_TCP_CONN_ERR_OK, simultaneous_peer_fin
    CHECK_STATE K18_TCP_CONN_CLOSING, simultaneous_closing
    CHECK_ACTION_FIELD K18_TCP_CONN_ST_ACTION_FLAGS, K18_TCP_FLAG_ACK, simultaneous_ack
    SET_PACKET 202, 0, K18_TCP_FLAG_ACK, 0, 0
    INPUT 12, K18_TCP_CONN_ERR_OK, simultaneous_our_fin_ack
    CHECK_STATE K18_TCP_CONN_TIME_WAIT, simultaneous_time_wait
    SET_PACKET 201, 0, (K18_TCP_FLAG_ACK | K18_TCP_FLAG_FIN), 0, 0
    INPUT 13, K18_TCP_CONN_ERR_OK, timewait_duplicate_fin
    CHECK_ACTION K18_TCP_CONN_ACTION_SEND, timewait_duplicate_ack
    ldr     x0, =state
    ldr     x1, =120013
    bl      k18_tcp_conn_poll
    CHECK_STATE K18_TCP_CONN_CLOSED, simultaneous_timewait_expiry

    // Re-initialize near sequence wrap and verify RST closes only on exact seq.
    ldr     x0, =state
    ldr     x1, =config
    bl      k18_tcp_conn_init
    CHECK   x0, K18_TCP_CONN_ERR_OK, reinit_rst
    SET_PACKET 0xfffffffe, 0, K18_TCP_FLAG_SYN, 0, 0
    INPUT 0, K18_TCP_CONN_ERR_OK, rst_syn
    SET_PACKET 0xffffffff, 0xffffffff, K18_TCP_FLAG_ACK, 0, 0
    INPUT 1, K18_TCP_CONN_ERR_OK, rst_handshake
    SET_PACKET 0xffffffff, 0xffffffff, (K18_TCP_FLAG_RST | K18_TCP_FLAG_SYN), 0, 0
    INPUT 2, K18_TCP_CONN_ERR_SEQUENCE, rst_bad_flags
    CHECK_STATE K18_TCP_CONN_ESTABLISHED, rst_bad_flags_state
    SET_PACKET 0xffffffff, 0xffffffff, K18_TCP_FLAG_RST, 0, 0
    INPUT 2, K18_TCP_CONN_ERR_OK, rst_exact
    CHECK_STATE K18_TCP_CONN_CLOSED, rst_closed

    // Timeout polling retransmits exactly four times, then fails closed.
    ldr     x0, =state
    ldr     x1, =config
    bl      k18_tcp_conn_init
    SET_PACKET 44, 0, K18_TCP_FLAG_SYN, 0, 0
    INPUT 0, K18_TCP_CONN_ERR_OK, timer_syn
    ldr     x0, =state
    mov     x1, #249
    bl      k18_tcp_conn_poll
    CHECK   x0, K18_TCP_CONN_ERR_OK, before_deadline
    ldr     x9, =state
    ldr     w10, [x9, #K18_TCP_CONN_ST_ACTION]
    CHECK   w10, K18_TCP_CONN_ACTION_NONE, no_early_retry
    ldr     x0, =state
    mov     x1, #250
    bl      k18_tcp_conn_poll
    CHECK   x0, K18_TCP_CONN_ERR_OK, retry_one
    CHECK_ACTION K18_TCP_CONN_ACTION_SEND, retry_one_action
    ldr     x0, =state
    mov     x1, #500
    bl      k18_tcp_conn_poll
    CHECK_ACTION K18_TCP_CONN_ACTION_SEND, retry_two_action
    ldr     x0, =state
    mov     x1, #750
    bl      k18_tcp_conn_poll
    CHECK_ACTION K18_TCP_CONN_ACTION_SEND, retry_three_action
    ldr     x0, =state
    mov     x1, #1000
    bl      k18_tcp_conn_poll
    CHECK_ACTION K18_TCP_CONN_ACTION_SEND, retry_four_action
    ldr     x0, =state
    mov     x1, #1250
    bl      k18_tcp_conn_poll
    CHECK   x0, K18_TCP_CONN_ERR_TIMEOUT, timeout_exhausted
    CHECK_STATE K18_TCP_CONN_CLOSED, timeout_closed
    ldr     x9, =state
    ldr     w10, [x9, #K18_TCP_CONN_ST_ACTION]
    CHECK   w10, K18_TCP_CONN_ACTION_ERROR, timeout_action

    // Corrupted version and out-of-range queue size are rejected.
    ldr     x0, =state
    ldr     x1, =config
    bl      k18_tcp_conn_init
    ldr     x9, =state
    str     wzr, [x9, #K18_TCP_CONN_ST_VERSION]
    mov     x1, #0
    mov     x2, #1
    mov     x3, #1
    mov     x0, x9
    bl      k18_tcp_conn_queue
    CHECK   x0, K18_TCP_CONN_ERR_STATE, malformed_state
    ldr     x0, =state
    ldr     x1, =config
    bl      k18_tcp_conn_init
    ldr     x0, =state
    ldr     x1, =data_abc
    mov     x2, #(K18_TCP_CONN_MAX_TX_BYTES + 1)
    mov     x3, #0
    bl      k18_tcp_conn_queue
    CHECK   x0, K18_TCP_CONN_ERR_CAPACITY, tx_capacity

    // The queued source cannot alias the state record.
    ldr     x0, =state
    ldr     x1, =state
    mov     x2, #1
    mov     x3, #0
    bl      k18_tcp_conn_queue
    CHECK   x0, K18_TCP_CONN_ERR_ARGUMENT, queue_state_alias

    // Corrupt internal lengths and timer configuration are rejected before use.
    ldr     x0, =state
    ldr     x1, =config
    bl      k18_tcp_conn_init
    SET_PACKET 10, 0, K18_TCP_FLAG_SYN, 0, 0
    INPUT 0, K18_TCP_CONN_ERR_OK, corrupt_syn
    SET_PACKET 11, 0xffffffff, K18_TCP_FLAG_ACK, 0, 0
    INPUT 1, K18_TCP_CONN_ERR_OK, corrupt_handshake
    ldr     x9, =state
    mov     w10, #(K18_TCP_FLAG_PSH | K18_TCP_FLAG_ACK)
    str     w10, [x9, #K18_TCP_CONN_ST_TX_FLAGS]
    mov     w10, #(K18_TCP_CONN_MAX_TX_BYTES + 1)
    str     w10, [x9, #K18_TCP_CONN_ST_TX_LEN]
    mov     x0, x9
    mov     x1, #2
    bl      k18_tcp_conn_poll
    CHECK   x0, K18_TCP_CONN_ERR_STATE, corrupt_tx_length
    ldr     x9, =state
    mov     w10, #1
    str     w10, [x9, #K18_TCP_CONN_ST_TX_LEN]
    ldr     w10, =0xffffffff
    str     w10, [x9, #K18_TCP_CONN_ST_TX_SEQ]
    mov     x0, x9
    mov     x1, #2
    bl      k18_tcp_conn_poll
    CHECK   x0, K18_TCP_CONN_ERR_STATE, corrupt_tx_span
    ldr     x9, =state
    str     wzr, [x9, #K18_TCP_CONN_ST_TX_FLAGS]
    str     wzr, [x9, #K18_TCP_CONN_ST_TX_LEN]
    ldr     w10, =K18_TCP_CONN_MAX_TICK_HZ
    add     w10, w10, #1
    str     w10, [x9, #K18_TCP_CONN_ST_TICK_HZ]
    mov     x0, x9
    mov     x1, #2
    bl      k18_tcp_conn_poll
    CHECK   x0, K18_TCP_CONN_ERR_STATE, corrupt_tick_rate

    ldr     x0, =msg_pass
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_success
    hlt     #0xf000
1:  wfe
    b       1b

semihost_write0:
    mov     x1, x0
    mov     x0, #4
    hlt     #0xf000
    ret

FAIL bad_config
FAIL init
FAIL init_mode
FAIL init_iss
FAIL bad_syn_ack
FAIL bad_syn_mode
FAIL syn
FAIL syn_mode
FAIL syn_action
FAIL syn_flags
FAIL syn_seq
FAIL syn_ack
FAIL duplicate_syn
FAIL duplicate_syn_action
FAIL duplicate_syn_mode
FAIL bad_ack
FAIL bad_ack_mode
FAIL final_ack
FAIL established
FAIL data
FAIL data_ack_action
FAIL data_ack_number
FAIL delivery_pointer
FAIL delivery_length
FAIL data_wrap
FAIL duplicate_data
FAIL duplicate_delivery
FAIL duplicate_ack_number
FAIL gap
FAIL rx_overflow
FAIL queue_data
FAIL queue_pointer
FAIL queue_copy
FAIL tx_backpressure
FAIL ack_data
FAIL tx_slot_freed
FAIL peer_fin
FAIL close_wait
FAIL local_fin
FAIL last_ack
FAIL last_ack_reply
FAIL closed_after_fin
FAIL reinit_rst
FAIL rst_syn
FAIL rst_handshake
FAIL rst_exact
FAIL rst_closed
FAIL timer_syn
FAIL before_deadline
FAIL no_early_retry
FAIL retry_one
FAIL retry_one_action
FAIL retry_two_action
FAIL retry_three_action
FAIL retry_four_action
FAIL timeout_exhausted
FAIL timeout_closed
FAIL timeout_action
FAIL malformed_state
FAIL tx_capacity
FAIL corrupt_syn
FAIL corrupt_handshake
FAIL corrupt_tx_length
FAIL corrupt_tick_rate
FAIL queue_state_alias
FAIL corrupt_tx_span
FAIL rst_bad_flags
FAIL rst_bad_flags_state
FAIL null_payload
FAIL null_payload_state
FAIL active_syn
FAIL active_handshake
FAIL active_close
FAIL active_fin_wait1
FAIL active_fin_flags
FAIL active_fin_ack
FAIL active_fin_wait2
FAIL fin_wait2_data
FAIL fin_wait2_data_mode
FAIL fin_wait2_delivery
FAIL active_peer_fin
FAIL active_time_wait
FAIL before_timewait_expiry
FAIL before_timewait_mode
FAIL timewait_expiry
FAIL simultaneous_syn
FAIL simultaneous_handshake
FAIL simultaneous_close
FAIL simultaneous_peer_fin
FAIL simultaneous_closing
FAIL simultaneous_ack
FAIL simultaneous_our_fin_ack
FAIL simultaneous_time_wait
FAIL timewait_duplicate_fin
FAIL timewait_duplicate_ack
FAIL simultaneous_timewait_expiry
FAIL finwait2_timeout_syn
FAIL finwait2_timeout_handshake
FAIL finwait2_timeout_close
FAIL finwait2_timeout_ack
FAIL finwait2_timeout_state
FAIL finwait2_before_deadline
FAIL finwait2_before_state
FAIL finwait2_timeout
FAIL finwait2_timeout_closed
FAIL finwait2_timeout_action

.section .rodata,"a"
msg_pass: .asciz "NET_TCP_CONN_MODEL_PASS\n"
MESSAGE bad_config
MESSAGE init
MESSAGE init_mode
MESSAGE init_iss
MESSAGE bad_syn_ack
MESSAGE bad_syn_mode
MESSAGE syn
MESSAGE syn_mode
MESSAGE syn_action
MESSAGE syn_flags
MESSAGE syn_seq
MESSAGE syn_ack
MESSAGE duplicate_syn
MESSAGE duplicate_syn_action
MESSAGE duplicate_syn_mode
MESSAGE bad_ack
MESSAGE bad_ack_mode
MESSAGE final_ack
MESSAGE established
MESSAGE data
MESSAGE data_ack_action
MESSAGE data_ack_number
MESSAGE delivery_pointer
MESSAGE delivery_length
MESSAGE data_wrap
MESSAGE duplicate_data
MESSAGE duplicate_delivery
MESSAGE duplicate_ack_number
MESSAGE gap
MESSAGE rx_overflow
MESSAGE queue_data
MESSAGE queue_pointer
MESSAGE queue_copy
MESSAGE tx_backpressure
MESSAGE ack_data
MESSAGE tx_slot_freed
MESSAGE peer_fin
MESSAGE close_wait
MESSAGE local_fin
MESSAGE last_ack
MESSAGE last_ack_reply
MESSAGE closed_after_fin
MESSAGE reinit_rst
MESSAGE rst_syn
MESSAGE rst_handshake
MESSAGE rst_exact
MESSAGE rst_closed
MESSAGE timer_syn
MESSAGE before_deadline
MESSAGE no_early_retry
MESSAGE retry_one
MESSAGE retry_one_action
MESSAGE retry_two_action
MESSAGE retry_three_action
MESSAGE retry_four_action
MESSAGE timeout_exhausted
MESSAGE timeout_closed
MESSAGE timeout_action
MESSAGE malformed_state
MESSAGE tx_capacity
MESSAGE corrupt_syn
MESSAGE corrupt_handshake
MESSAGE corrupt_tx_length
MESSAGE corrupt_tick_rate
MESSAGE queue_state_alias
MESSAGE corrupt_tx_span
MESSAGE rst_bad_flags
MESSAGE rst_bad_flags_state
MESSAGE null_payload
MESSAGE null_payload_state
MESSAGE active_syn
MESSAGE active_handshake
MESSAGE active_close
MESSAGE active_fin_wait1
MESSAGE active_fin_flags
MESSAGE active_fin_ack
MESSAGE active_fin_wait2
MESSAGE fin_wait2_data
MESSAGE fin_wait2_data_mode
MESSAGE fin_wait2_delivery
MESSAGE active_peer_fin
MESSAGE active_time_wait
MESSAGE before_timewait_expiry
MESSAGE before_timewait_mode
MESSAGE timewait_expiry
MESSAGE simultaneous_syn
MESSAGE simultaneous_handshake
MESSAGE simultaneous_close
MESSAGE simultaneous_peer_fin
MESSAGE simultaneous_closing
MESSAGE simultaneous_ack
MESSAGE simultaneous_our_fin_ack
MESSAGE simultaneous_time_wait
MESSAGE timewait_duplicate_fin
MESSAGE timewait_duplicate_ack
MESSAGE simultaneous_timewait_expiry
MESSAGE finwait2_timeout_syn
MESSAGE finwait2_timeout_handshake
MESSAGE finwait2_timeout_close
MESSAGE finwait2_timeout_ack
MESSAGE finwait2_timeout_state
MESSAGE finwait2_before_deadline
MESSAGE finwait2_before_state
MESSAGE finwait2_timeout
MESSAGE finwait2_timeout_closed
MESSAGE finwait2_timeout_action
exit_success: .xword 0x20026, 0
exit_failure: .xword 0x20026, 1

.section .data,"aw"
.balign 8
state: .zero K18_TCP_CONN_STATE_BYTES
config:
    .hword 8080
    .hword 4
    .word 0xfffffffe
    .word 1000
    .word 0
    .zero 8
bad_config:
    .hword 8080
    .hword (K18_TCP_CONN_MAX_RX_WINDOW + 1)
    .word 7
    .word 1000
    .word 0
    .zero 8
.balign 8
packet:
    .hword 1234
    .hword 8080
    .hword 20
    .hword 0
    .hword 0
    .hword 0
    .word 0
    .word 0
    .hword 1024
    .hword 0
    .quad 0
    .quad 0
data_abc: .ascii "abc"
data_xyz: .ascii "xyz"

.section .bss,"aw",%nobits
.balign 16
stack: .skip 4096
stack_top:
