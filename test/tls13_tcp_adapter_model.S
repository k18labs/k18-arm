// SPDX-License-Identifier: Apache-2.0
#include "net_tls_test_abi.inc"

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    adrp    x9, adapter_test_stack_top
    add     x9, x9, :lo12:adapter_test_stack_top
    mov     sp, x9
    bl      k18_tls_tcp_adapter_model
    mov     x0, #4
    adr     x1, pass_message
    hlt     #0xf000
    mov     x0, #0x18
    adr     x1, exit_ok
    hlt     #0xf000
    b       .

.global k18_tls_tcp_adapter_model
.type k18_tls_tcp_adapter_model,%function
k18_tls_tcp_adapter_model:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    // Real stream framer, partial header followed by the remainder.
    adrp    x0, k18_tls_test_adapter_state
    add     x0, x0, :lo12:k18_tls_test_adapter_state
    movz    x9, #(K18_TLS_ADAPTER_STREAM & 0xffff)
    movk    x9, #((K18_TLS_ADAPTER_STREAM >> 16) & 0xffff), lsl #16
    add     x0, x0, x9
    bl      k18_tls13_stream_init
    cbnz    x0, fail_stream_init
    adrp    x9, k18_tls_test_adapter_state
    add     x9, x9, :lo12:k18_tls_test_adapter_state
    mov     w10, #23
    strb    w10, [x9, #K18_TLS_ADAPTER_RX_BUFFER]
    mov     w10, #3
    strb    w10, [x9, #K18_TLS_ADAPTER_RX_BUFFER+1]
    mov     x10, #2
    str     x10, [x9, #K18_TLS_ADAPTER_RX_LEN]
    mov     x0, #10
    mov     x1, #10
    bl      k18_tls_tcp_adapter_rx_pump
    cbnz    x0, fail_split_header
    adrp    x9, k18_tls_test_adapter_state
    add     x9, x9, :lo12:k18_tls_test_adapter_state
    ldr     x10, [x9, #K18_TLS_ADAPTER_RX_LEN]
    cbnz    x10, fail_split_header
    movz    x11, #(K18_TLS_ADAPTER_STREAM & 0xffff)
    movk    x11, #((K18_TLS_ADAPTER_STREAM >> 16) & 0xffff), lsl #16
    add     x11, x9, x11
    ldr     x10, [x11, #K18_TLS13_STREAM_USED]
    cmp     x10, #2
    b.ne    fail_split_header

    // Finish the split record body; the one-byte record is dispatched once.
    adrp    x9, k18_tls_test_adapter_state
    add     x9, x9, :lo12:k18_tls_test_adapter_state
    mov     w10, #3
    strb    w10, [x9, #K18_TLS_ADAPTER_RX_BUFFER]
    strb    wzr, [x9, #K18_TLS_ADAPTER_RX_BUFFER+1]
    mov     w10, #1
    strb    w10, [x9, #K18_TLS_ADAPTER_RX_BUFFER+2]
    mov     w10, #0x41
    strb    w10, [x9, #K18_TLS_ADAPTER_RX_BUFFER+3]
    mov     x10, #4
    str     x10, [x9, #K18_TLS_ADAPTER_RX_LEN]
    mov     x0, #11
    mov     x1, #11
    bl      k18_tls_tcp_adapter_rx_pump
    cbnz    x0, fail_split_body
    adrp    x9, connection_input_count
    add     x9, x9, :lo12:connection_input_count
    ldr     x10, [x9]
    cmp     x10, #1
    b.ne    fail_split_body

    // Two records in one copied TCP chunk are consumed in order exactly once.
    adrp    x9, k18_tls_test_adapter_state
    add     x9, x9, :lo12:k18_tls_test_adapter_state
    mov     w10, #23
    strb    w10, [x9, #K18_TLS_ADAPTER_RX_BUFFER]
    mov     w10, #3
    strb    w10, [x9, #K18_TLS_ADAPTER_RX_BUFFER+1]
    strb    w10, [x9, #K18_TLS_ADAPTER_RX_BUFFER+2]
    strb    wzr, [x9, #K18_TLS_ADAPTER_RX_BUFFER+3]
    mov     w10, #1
    strb    w10, [x9, #K18_TLS_ADAPTER_RX_BUFFER+4]
    mov     w10, #0x41
    strb    w10, [x9, #K18_TLS_ADAPTER_RX_BUFFER+5]
    mov     w10, #23
    strb    w10, [x9, #K18_TLS_ADAPTER_RX_BUFFER+6]
    mov     w10, #3
    strb    w10, [x9, #K18_TLS_ADAPTER_RX_BUFFER+7]
    strb    w10, [x9, #K18_TLS_ADAPTER_RX_BUFFER+8]
    strb    wzr, [x9, #K18_TLS_ADAPTER_RX_BUFFER+9]
    mov     w10, #1
    strb    w10, [x9, #K18_TLS_ADAPTER_RX_BUFFER+10]
    mov     w10, #0x41
    strb    w10, [x9, #K18_TLS_ADAPTER_RX_BUFFER+11]
    mov     x10, #12
    str     x10, [x9, #K18_TLS_ADAPTER_RX_LEN]
    mov     x0, #12
    mov     x1, #12
    bl      k18_tls_tcp_adapter_rx_pump
    cbz     x0, 1f
    adrp    x9, k18_tls_test_adapter_state
    add     x9, x9, :lo12:k18_tls_test_adapter_state
    ldr     x10, [x9, #K18_TLS_ADAPTER_RX_OFFSET]
    cbz     x10, 2f
    cmp     x10, #6
    b.eq    fail_coalesced_six
    cmp     x10, #12
    b.eq    fail_coalesced_twelve
    b       fail_coalesced_status
2:  ldr     x10, [x9, #40]
    cmp     x10, #K18_TLS13_STREAM_ERR_FORMAT
    b.eq    fail_coalesced_format
    cmp     x10, #K18_TLS13_STREAM_ERR_STATE
    b.eq    fail_coalesced_state
    cbz     x10, 3f
    cmp     x10, #K18_TLS13_STREAM_READY
    b.eq    fail_coalesced_ready
3:  ldr     x10, [x9, #48]
    cbz     x10, fail_coalesced_consumed_zero
    cmp     x10, #6
    b.eq    fail_coalesced_zero
    cmp     x10, #12
    b.eq    fail_coalesced_consumed_12
    b       fail_coalesced_consumed
    b       fail_coalesced_zero
1:
    adrp    x9, connection_input_count
    add     x9, x9, :lo12:connection_input_count
    ldr     x10, [x9]
    cmp     x10, #3
    b.ne    fail_coalesced
    adrp    x9, k18_tls_test_adapter_state
    add     x9, x9, :lo12:k18_tls_test_adapter_state
    ldr     x10, [x9, #K18_TLS_ADAPTER_RX_OFFSET]
    cbnz    x10, fail_coalesced

    // First record creates a 2048-byte output; second remains as an RX suffix.
    // A forced BUSY is not accepted and must not advance tx_offset.
    mov     w10, #23
    strb    w10, [x9, #K18_TLS_ADAPTER_RX_BUFFER]
    mov     w10, #3
    strb    w10, [x9, #K18_TLS_ADAPTER_RX_BUFFER+1]
    strb    w10, [x9, #K18_TLS_ADAPTER_RX_BUFFER+2]
    strb    wzr, [x9, #K18_TLS_ADAPTER_RX_BUFFER+3]
    mov     w10, #1
    strb    w10, [x9, #K18_TLS_ADAPTER_RX_BUFFER+4]
    mov     w10, #0x42
    strb    w10, [x9, #K18_TLS_ADAPTER_RX_BUFFER+5]
    mov     w10, #23
    strb    w10, [x9, #K18_TLS_ADAPTER_RX_BUFFER+6]
    mov     w10, #3
    strb    w10, [x9, #K18_TLS_ADAPTER_RX_BUFFER+7]
    strb    w10, [x9, #K18_TLS_ADAPTER_RX_BUFFER+8]
    strb    wzr, [x9, #K18_TLS_ADAPTER_RX_BUFFER+9]
    mov     w10, #1
    strb    w10, [x9, #K18_TLS_ADAPTER_RX_BUFFER+10]
    mov     w10, #0x41
    strb    w10, [x9, #K18_TLS_ADAPTER_RX_BUFFER+11]
    mov     x10, #12
    str     x10, [x9, #K18_TLS_ADAPTER_RX_LEN]
    mov     x0, #13
    mov     x1, #13
    bl      k18_tls_tcp_adapter_rx_pump
    cmp     x0, #K18_TLS_ADAPTER_BUSY
    b.ne    fail_suffix
    adrp    x9, k18_tls_test_adapter_state
    add     x9, x9, :lo12:k18_tls_test_adapter_state
    ldr     x10, [x9, #K18_TLS_ADAPTER_RX_OFFSET]
    cmp     x10, #6
    b.ne    fail_suffix
    ldr     x10, [x9, #K18_TLS_ADAPTER_TX_LEN]
    cmp     x10, #2048
    b.ne    fail_suffix
    mov     x10, #1
    adrp    x11, force_busy
    add     x11, x11, :lo12:force_busy
    str     x10, [x11]
    mov     x0, #14
    bl      k18_tls_tcp_adapter_tx_pump
    cmp     x0, #K18_TLS_ADAPTER_BUSY
    b.ne    fail_busy_cursor
    adrp    x9, k18_tls_test_adapter_state
    add     x9, x9, :lo12:k18_tls_test_adapter_state
    ldr     x10, [x9, #K18_TLS_ADAPTER_TX_OFFSET]
    cbnz    x10, fail_busy_cursor
    adrp    x11, force_busy
    add     x11, x11, :lo12:force_busy
    ldr     x10, [x11]
    cbnz    x10, fail_busy_cursor

    // Two QUEUED slices are each completed by service_step before the next.
    mov     x0, #15
    bl      k18_tls_tcp_adapter_tx_pump
    cmp     x0, #K18_TLS_ADAPTER_BUSY
    b.ne    fail_first_slice
    adrp    x9, k18_tls_test_adapter_state
    add     x9, x9, :lo12:k18_tls_test_adapter_state
    ldr     x10, [x9, #K18_TLS_ADAPTER_TX_OFFSET]
    cmp     x10, #1024
    b.ne    fail_first_slice
    adrp    x9, k18_net_service_state
    add     x9, x9, :lo12:k18_net_service_state
    ldr     x10, [x9, #K18_NET_SERVICE_ST_TX_PENDING_LEN]
    cmp     x10, #1024
    b.ne    fail_first_slice
    adrp    x9, sync_send
    add     x9, x9, :lo12:sync_send
    mov     x10, #1
    str     x10, [x9]
    mov     x0, #16
    bl      k18_tls_tcp_adapter_tx_pump
    cmp     x0, #K18_TLS_ADAPTER_BUSY
    b.ne    fail_second_status
    adrp    x9, k18_tls_test_adapter_state
    add     x9, x9, :lo12:k18_tls_test_adapter_state
    ldr     x10, [x9, #K18_TLS_ADAPTER_TX_OFFSET]
    cmp     x10, #2048
    b.ne    fail_second_offset
    mov     x0, #17
    bl      k18_tls_tcp_adapter_tx_pump
    cbnz    x0, fail_tx_complete
    adrp    x9, sent_length
    add     x9, x9, :lo12:sent_length
    ldr     x10, [x9]
    cmp     x10, #2048
    b.ne    fail_tx_complete
    adrp    x9, k18_net_service_state
    add     x9, x9, :lo12:k18_net_service_state
    ldr     x10, [x9, #K18_NET_SERVICE_ST_TX_PENDING_LEN]
    cbnz    x10, fail_sync_send_pending

    // Resume the exact unconsumed suffix after output drains.
    adrp    x9, k18_tls_test_adapter_state
    add     x9, x9, :lo12:k18_tls_test_adapter_state
    mov     x0, #18
    mov     x1, #18
    bl      k18_tls_tcp_adapter_rx_pump
    cbnz    x0, fail_suffix_resume
    adrp    x9, connection_input_count
    add     x9, x9, :lo12:connection_input_count
    ldr     x10, [x9]
    cmp     x10, #5
    b.ne    fail_suffix_resume
    adrp    x9, k18_tls_test_adapter_state
    add     x9, x9, :lo12:k18_tls_test_adapter_state
    ldr     x10, [x9, #K18_TLS_ADAPTER_RX_LEN]
    cbnz    x10, fail_suffix_resume

    // A synchronous TCP close completes immediately; a queued close retains
    // state until service_step observes completion.
    adrp    x9, k18_tls_test_adapter_state
    add     x9, x9, :lo12:k18_tls_test_adapter_state
    mov     x10, #2
    str     x10, [x9, #K18_TLS_ADAPTER_TX_CLOSE]
    adrp    x11, sync_close
    add     x11, x11, :lo12:sync_close
    mov     x10, #1
    str     x10, [x11]
    mov     x0, #19
    bl      k18_tls_tcp_adapter_tx_pump
    cmp     x0, #K18_TLS_ADAPTER_CLOSED
    b.ne    fail_sync_close
    adrp    x9, k18_tls_test_adapter_state
    add     x9, x9, :lo12:k18_tls_test_adapter_state
    ldr     x10, [x9, #K18_TLS_ADAPTER_TX_CLOSE]
    cmp     x10, #3
    b.ne    fail_sync_close

    mov     x10, #2
    str     x10, [x9, #K18_TLS_ADAPTER_TX_CLOSE]
    adrp    x11, sync_close
    add     x11, x11, :lo12:sync_close
    str     xzr, [x11]
    mov     x0, #20
    bl      k18_tls_tcp_adapter_tx_pump
    cmp     x0, #K18_TLS_ADAPTER_BUSY
    b.ne    fail_queued_close
    adrp    x9, k18_tls_test_adapter_state
    add     x9, x9, :lo12:k18_tls_test_adapter_state
    ldr     x10, [x9, #K18_TLS_ADAPTER_TX_CLOSE]
    cmp     x10, #3
    b.ne    fail_queued_close
    mov     x0, #21
    bl      k18_tls_tcp_adapter_tx_pump
    cmp     x0, #K18_TLS_ADAPTER_CLOSED
    b.ne    fail_queued_close
    ldp     x29, x30, [sp], #16
    ret

fail_stream_init: adr x1, msg_init; b fail
fail_split_header: adr x1, msg_header; b fail
fail_split_body: adr x1, msg_body; b fail
fail_coalesced: adr x1, msg_coalesced; b fail
fail_coalesced_status: adr x1, msg_coalesced_status; b fail
fail_coalesced_six: adr x1, msg_coalesced_six; b fail
fail_coalesced_twelve: adr x1, msg_coalesced_twelve; b fail
fail_coalesced_zero: adr x1, msg_coalesced_zero; b fail
fail_coalesced_format: adr x1, msg_coalesced_format; b fail
fail_coalesced_state: adr x1, msg_coalesced_state; b fail
fail_coalesced_ready: adr x1, msg_coalesced_ready; b fail
fail_coalesced_consumed: adr x1, msg_coalesced_consumed; b fail
fail_coalesced_consumed_zero: adr x1, msg_coalesced_consumed_zero; b fail
fail_coalesced_consumed_12: adr x1, msg_coalesced_consumed_12; b fail
fail_suffix: adr x1, msg_suffix; b fail
fail_busy_cursor: adr x1, msg_busy_cursor; b fail
fail_first_slice: adr x1, msg_first; b fail
fail_second_slice: adr x1, msg_second; b fail
fail_second_status: adr x1, msg_second_status; b fail
fail_second_offset: adr x1, msg_second_offset; b fail
fail_second_zero: adr x1, msg_second_zero; b fail
fail_second_1024: adr x1, msg_second_1024; b fail
fail_second_1024_pending0: adr x1, msg_second_1024_pending0; b fail
fail_second_1024_pending1024: adr x1, msg_second_1024_pending1024; b fail
fail_tx_complete: adr x1, msg_complete; b fail
fail_sync_send_pending: adr x1, msg_sync_send_pending; b fail
fail_sync_close: adr x1, msg_sync_close; b fail
fail_queued_close: adr x1, msg_queued_close; b fail
fail_suffix_resume: adr x1, msg_resume; b fail
fail:
    mov     x0, #4
    hlt     #0xf000
    mov     x0, #0x18
    adr     x1, exit_fail
    hlt     #0xf000
    b       .

// Connection stub dispatches record content markers and creates a >1 KiB flight.
.global k18_tls13_connection_input
k18_tls13_connection_input:
    stp     x19, x20, [sp, #-32]!
    str     xzr, [sp, #16]
    mov     x19, x1
    mov     x20, x3
    adrp    x9, connection_input_count
    add     x9, x9, :lo12:connection_input_count
    ldr     x10, [x9]
    add     x10, x10, #1
    str     x10, [x9]
    ldrb    w11, [x19, #5]
    cmp     w11, #0x42
    b.eq    .Lmodel_wire
    mov     x0, #0
    mov     x1, #0
    mov     x2, #CONN_NONE
    b       .Lmodel_input_return
.Lmodel_wire:
    mov     x12, xzr
.Lmodel_fill:
    cmp     x12, #2048
    b.hs    .Lmodel_filled
    and     w13, w12, #255
    strb    w13, [x20, x12]
    add     x12, x12, #1
    b       .Lmodel_fill
.Lmodel_filled:
    mov     x0, #0
    mov     x1, #2048
    mov     x2, #CONN_WIRE
.Lmodel_input_return:
    ldp     x19, x20, [sp], #32
    ret

.global k18_tls13_connection_output
k18_tls13_connection_output:
    mov     x0, #1
    ret
.global k18_tls13_connection_shutdown
k18_tls13_connection_shutdown:
    mov     x0, #1
    ret
.global k18_tls13_connection_tick
k18_tls13_connection_tick:
    mov     x0, #0
    ret

.global k18_net_service_send
k18_net_service_send:
    stp     x19, x20, [sp, #-32]!
    mov     x19, x0
    mov     x20, x1
    adrp    x9, force_busy
    add     x9, x9, :lo12:force_busy
    ldr     x10, [x9]
    cbz     x10, .Lmodel_send_can_queue
    str     xzr, [x9]
    mov     x0, #K18_NET_SERVICE_BUSY
    b       .Lmodel_send_return
.Lmodel_send_can_queue:
    adrp    x9, k18_net_service_state
    add     x9, x9, :lo12:k18_net_service_state
    ldr     x10, [x9, #K18_NET_SERVICE_ST_TX_PENDING_LEN]
    cbnz    x10, .Lmodel_send_busy
    adrp    x11, sent_length
    add     x11, x11, :lo12:sent_length
    ldr     x12, [x11]
    adrp    x13, sent_capture
    add     x13, x13, :lo12:sent_capture
    mov     x14, xzr
.Lmodel_send_copy:
    cmp     x14, x20
    b.hs    .Lmodel_send_saved
    ldrb    w15, [x19, x14]
    strb    w15, [x13, x12]
    add     x14, x14, #1
    add     x12, x12, #1
    b       .Lmodel_send_copy
.Lmodel_send_saved:
    str     x12, [x11]
    adrp    x9, sync_send
    add     x9, x9, :lo12:sync_send
    ldr     x10, [x9]
    cbnz    x10, .Lmodel_send_sync
    adrp    x9, k18_net_service_state
    add     x9, x9, :lo12:k18_net_service_state
    str     x20, [x9, #K18_NET_SERVICE_ST_TX_PENDING_LEN]
    mov     x0, #K18_NET_SERVICE_QUEUED
    b       .Lmodel_send_return
.Lmodel_send_sync:
    mov     x0, #K18_NET_SERVICE_OK
    b       .Lmodel_send_return
.Lmodel_send_busy:
    mov     x0, #K18_NET_SERVICE_BUSY
.Lmodel_send_return:
    ldp     x19, x20, [sp], #32
    ret

.global k18_net_service_step
k18_net_service_step:
    adrp    x9, k18_net_service_state
    add     x9, x9, :lo12:k18_net_service_state
    str     xzr, [x9, #K18_NET_SERVICE_ST_TX_PENDING_LEN]
    mov     x0, #K18_NET_SERVICE_OK
    ret
.global k18_net_service_close
k18_net_service_close:
    adrp    x9, sync_close
    add     x9, x9, :lo12:sync_close
    ldr     x10, [x9]
    cbz     x10, .Lmodel_close_queued
    mov     x0, #K18_NET_SERVICE_OK
    ret
.Lmodel_close_queued:
    adrp    x9, k18_net_service_state
    add     x9, x9, :lo12:k18_net_service_state
    mov     x10, #1
    str     x10, [x9, #K18_NET_SERVICE_ST_TX_PENDING_LEN]
    mov     x0, #K18_NET_SERVICE_QUEUED
    ret

.section .rodata,"a"
pass_message: .asciz "TLS13_TCP_ADAPTER_MODEL_PASS"
msg_init: .asciz "TLS13_TCP_ADAPTER_FAIL_INIT"
msg_header: .asciz "TLS13_TCP_ADAPTER_FAIL_HEADER"
msg_body: .asciz "TLS13_TCP_ADAPTER_FAIL_BODY"
msg_coalesced: .asciz "TLS13_TCP_ADAPTER_FAIL_COALESCED"
msg_coalesced_status: .asciz "TLS13_TCP_ADAPTER_FAIL_COALESCED_STATUS"
msg_coalesced_six: .asciz "TLS13_TCP_ADAPTER_FAIL_COALESCED_OFFSET_6"
msg_coalesced_twelve: .asciz "TLS13_TCP_ADAPTER_FAIL_COALESCED_OFFSET_12"
msg_coalesced_zero: .asciz "TLS13_TCP_ADAPTER_FAIL_COALESCED_OFFSET_0"
msg_coalesced_format: .asciz "TLS13_TCP_ADAPTER_FAIL_COALESCED_FORMAT"
msg_coalesced_state: .asciz "TLS13_TCP_ADAPTER_FAIL_COALESCED_STATE"
msg_coalesced_ready: .asciz "TLS13_TCP_ADAPTER_FAIL_COALESCED_READY"
msg_coalesced_consumed: .asciz "TLS13_TCP_ADAPTER_FAIL_COALESCED_CONSUMED"
msg_coalesced_consumed_zero: .asciz "TLS13_TCP_ADAPTER_FAIL_COALESCED_CONSUMED_ZERO"
msg_coalesced_consumed_12: .asciz "TLS13_TCP_ADAPTER_FAIL_COALESCED_CONSUMED_12"
msg_suffix: .asciz "TLS13_TCP_ADAPTER_FAIL_SUFFIX"
msg_busy_cursor: .asciz "TLS13_TCP_ADAPTER_FAIL_BUSY_CURSOR"
msg_first: .asciz "TLS13_TCP_ADAPTER_FAIL_FIRST_SLICE"
msg_second: .asciz "TLS13_TCP_ADAPTER_FAIL_SECOND_SLICE"
msg_second_status: .asciz "TLS13_TCP_ADAPTER_FAIL_SECOND_STATUS"
msg_second_offset: .asciz "TLS13_TCP_ADAPTER_FAIL_SECOND_OFFSET"
msg_second_zero: .asciz "TLS13_TCP_ADAPTER_FAIL_SECOND_ZERO"
msg_second_1024: .asciz "TLS13_TCP_ADAPTER_FAIL_SECOND_1024"
msg_second_1024_pending0: .asciz "TLS13_TCP_ADAPTER_FAIL_SECOND_1024_PENDING0"
msg_second_1024_pending1024: .asciz "TLS13_TCP_ADAPTER_FAIL_SECOND_1024_PENDING1024"
msg_complete: .asciz "TLS13_TCP_ADAPTER_FAIL_COMPLETE"
msg_sync_send_pending: .asciz "TLS13_TCP_ADAPTER_FAIL_SYNC_SEND_PENDING"
msg_sync_close: .asciz "TLS13_TCP_ADAPTER_FAIL_SYNC_CLOSE"
msg_queued_close: .asciz "TLS13_TCP_ADAPTER_FAIL_QUEUED_CLOSE"
msg_resume: .asciz "TLS13_TCP_ADAPTER_FAIL_RESUME"
exit_ok: .xword 0x20026,0
exit_fail: .xword 0x20026,1

.section .bss,"aw",%nobits
.balign 8
.global connection_input_count
connection_input_count: .zero 8
.global force_busy
force_busy: .zero 8
.global sync_send
sync_send: .zero 8
.global sync_close
sync_close: .zero 8
.global sent_length
sent_length: .zero 8
.balign 16
sent_capture: .zero 4096
.balign 16
.global k18_net_service_state
k18_net_service_state: .zero K18_NET_SERVICE_STATE_BYTES
.balign 16
adapter_test_stack: .zero 8192
adapter_test_stack_top:
.section .note.GNU-stack,"",%progbits
