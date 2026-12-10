// SPDX-License-Identifier: Apache-2.0
// Exercise the production HTTPS callback with real service, DHCP, rings and
// stream state. The UART listening event changes the modeled device or clock.
.pushsection .text.model,"ax"
.Lsame_bytes:
1:  ldrb    w9, [x0], #1
    ldrb    w10, [x1], #1
    cmp     w9, w10
    b.ne    2f
    subs    x2, x2, #1
    b.ne    1b
    mov     x0, #0
    ret
2:  mov     x0, #1
    ret

.Lseed_https_state:
    ldr     x9, =k18_https_product_state
    ldr     x10, =HTTPS_TICK_HZ_VALUE
    ldr     x11, =0xa5a5a5a5a5a5a5a5
1:  subs    x10, x10, #8
    str     x11, [x9, x10]
    b.ne    1b
    mov     x10, #7
    str     x10, [x9, #HTTPS_GENERATION]
    mov     x10, #1
    str     x10, [x9, #HTTPS_TLS_ACTIVE]
    mov     x10, #(test_http_request_end - test_http_request)
    str     x10, [x9, #HTTPS_REQUEST_LEN]
    ldr     x11, =test_http_request
    add     x12, x9, #HTTPS_REQUEST
1:  subs    x10, x10, #1
    ldrb    w13, [x11, x10]
    strb    w13, [x12, x10]
    b.ne    1b
    ldr     x10, =HTTPS_RESP_PTR
    add     x10, x9, x10
    ldr     x11, =test_http_response
    mov     x12, #(test_http_response_end - test_http_response)
    stp     x11, x12, [x10]
    mov     x11, #4
    str     x11, [x10, #HTTPS_RESP_OFF - HTTPS_RESP_PTR]
    ldr     x10, =HTTPS_CONN
    add     x10, x9, x10
    mov     w11, #C_ACTIVE
    str     w11, [x10, #C_STATE]
    mov     x11, #11
    str     x11, [x10, #C_APP_RX + K18_TLS13_AEAD_SEQ]
    mov     x11, #12
    str     x11, [x10, #C_APP_TX + K18_TLS13_AEAD_SEQ]
    ldr     x10, =HTTPS_TICK_HZ_VALUE
    mov     x11, #1000
    str     x11, [x9, x10]
    ldr     x10, =K18_HTTPS_STATE_BYTES
    ldr     x11, =test_https_snapshot
2:  subs    x10, x10, #8
    ldr     x12, [x9, x10]
    str     x12, [x11, x10]
    b.ne    2b
    ret

.equ LOSS_IDLE_EXPIRY, 0
.equ LOSS_PENDING_EXPIRY, 1
.equ LOSS_STALE_EXPIRY, 2
.equ LOSS_NAK, 3
.equ LOSS_LATE_ACK, 4
.equ LOSS_ACK_AT_COMMIT, 5
.equ LOSS_RX_ERROR, 6
.equ LOSS_RX_ERROR_RESET_TIMEOUT, 7
.equ LOSS_BORROW_QUEUE, 8
.equ LOSS_BORROW_DMA, 9
.equ LOSS_BORROW_BUSY, 10
.equ LOSS_LISTEN_MARKER, 11
.equ LOSS_NOTIFY_FAILURE, 16

.Lassert_https_wiped:
    ldr     x9, =k18_https_product_state
    ldr     x10, =HTTPS_TICK_HZ_VALUE
    ldr     x11, [x9, x10]
    cmp     x11, #1000
    b.ne    2f
1:  subs    x10, x10, #8
    ldr     x11, [x9, x10]
    cbnz    x11, 2f
    cbnz    x10, 1b
    // Terminal failure clears this generation; reusable peer reset preserves it.
    ldr     x10, [x9, #HTTPS_GENERATION]
    cbnz    x10, 2f
    ldr     x0, =k18_https_product_state + HTTPS_SITE_DESC
    ldr     x1, =test_https_snapshot + HTTPS_SITE_DESC
    mov     x2, #K18_HTTP_SITE_DESC_BYTES
    b       .Lsame_bytes
2:  mov     x0, #1
    ret

test_https_lease_loss:
    stp     x19, x20, [sp, #-64]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    str     x30, [sp, #48]
    ldr     x19, =k18_net_runtime_state
    ldr     x20, =test_loss_case
    ldr     x24, =loss_scenarios
.Lloss_case:
    ldrb    w21, [x24], #1
    and     w9, w21, #LOSS_NOTIFY_FAILURE
    str     w9, [x20, #8]
    bic     w21, w21, #LOSS_NOTIFY_FAILURE
    stp     w21, wzr, [x20]         // UART marker count starts at zero.
    ldr     x9, =test_clock_sample
    mov     x10, #1
    str     x10, [x9]
    ldr     x9, =test_clock_script
    str     wzr, [x9]
    ldr     x9, =k18_vmio_hw_model_reset_stuck
    str     wzr, [x9]
    bl      .Lreset_queues_and_init
    cbnz    x0, .Lloss_setup_failed
    bl      .Lset_test_lease
    mov     w9, #K18_NETRT_LEASE_BOUND
    str     w9, [x19, #K18_NETRT_ST_STATUS]
    mov     w9, #1000
    str     w9, [x19, #K18_NETRT_ST_TICK_HZ]
    mov     x0, x19
    mov     x1, #1
    bl      k18_net_runtime_lease_check
    cbnz    x0, .Lloss_setup_failed
    // The initial Discover remains device-owned except in the no-TX cases.
    cmp     w21, #LOSS_IDLE_EXPIRY
    ccmp    w21, #LOSS_LISTEN_MARKER, #4, ne
    b.ne    1f
    ldr     x9, [x19, #K18_NETRT_ST_DMA_RECORDS + 40]
    ldr     x9, [x9, #K18_DMA_REC_BASE]
    stp     wzr, wzr, [x9, #4]
    mov     w10, #1
    strh    w10, [x9, #2]
    mov     x0, x19
    mov     x1, #1
    mov     x2, #0
    bl      k18_net_runtime_maintenance
    cbnz    x0, .Lloss_setup_failed
1:  ldr     x0, =net_test_tx_frame
    mov     x1, #14
    bl      .Lmaintenance_post_rx
    mov     x0, x19
    ldr     x1, =net_rx_result
    bl      k18_net_runtime_rx_borrow
    cbnz    x0, .Lloss_setup_failed
    ldrh    w22, [x19, #K18_NETRT_ST_TX_QUEUE + K18_VMIO_Q_NEXT_AVAIL]
    ldrh    w23, [x19, #K18_NETRT_ST_RX_QUEUE + K18_VMIO_Q_NEXT_AVAIL]
    add     w23, w23, #1             // Service init rearms acquisition's ACK.
    cmp     w21, #LOSS_NAK
    b.lo    1f
    cmp     w21, #LOSS_BORROW_QUEUE
    cinc    w23, w23, lo             // Rearm only after a confirmed completion.
1:
    ldr     x9, =test_reset_calls
    str     wzr, [x9]
    ldr     x9, =k18_vmio_hw_model_notify_count
    ldr     w9, [x9]
    str     w9, [sp, #56]
    bl      k18_https_after_dhcp
    cmp     x0, #1
    b.ne    .Lloss_wipe_failed
    ldr     w9, [x20, #4]
    cmp     w9, #2
    b.ne    .Lloss_wipe_failed
    bl      .Lassert_https_wiped
    cbnz    x0, .Lloss_wipe_failed
    ldr     w9, [x20, #8]
    cbz     w9, 1f
    // Acquisition rearm notified before listening. Each failed service rearm
    // published one descriptor, but the failed status check suppressed MMIO.
    ldr     x9, =k18_vmio_hw_model_notify_count
    ldr     w9, [x9]
    ldr     w10, [sp, #56]
    add     w10, w10, #1
    cmp     w9, w10
    b.ne    .Lloss_notify_failed
    ldr     x9, [x19, #K18_NETRT_ST_DMA_RECORDS + 8]
    ldr     x9, [x9, #K18_DMA_REC_BASE]
    ldrh    w9, [x9, #2]
    cmp     w9, w23
    b.ne    .Lloss_notify_failed
    ldr     x9, =test_reset_calls
    ldr     w9, [x9]
    cmp     w9, #1
    b.ne    .Lloss_reset_failed
    ldr     x9, =test_reset_timeout
    ldr     x9, [x9]
    cmp     x9, #100                 // The fixture clock runs at 1000 Hz.
    b.ne    .Lloss_notify_failed
1:
    ldr     w9, [x19, #K18_NETRT_ST_STATUS]
    cmp     w9, #K18_NETRT_DISABLED
    b.ne    .Lloss_state_failed
    ldr     x9, =k18_net_service_state
    ldr     w10, [x9, #K18_NET_SERVICE_ST_STATUS]
    // The listening marker can fail before the first service turn.
    cmp     w21, #LOSS_LISTEN_MARKER
    mov     w11, #K18_NET_SERVICE_READY
    mov     w12, #K18_NET_SERVICE_FAILED
    csel    w11, w11, w12, eq
    cmp     w10, w11
    b.ne    .Lloss_state_failed
    cmp     w21, #LOSS_STALE_EXPIRY
    b.ne    1f
    ldr     x10, [x9, #K18_NET_SERVICE_ST_NOW]
    cmp     x10, #1                  // Failed in the first, stale caller turn.
    b.ne    .Lloss_stale_failed
1:
    ldr     x10, [x19, #K18_NETRT_ST_LEASE_CUTOFF]
    cbnz    x10, .Lloss_state_failed
    cmp     w21, #LOSS_RX_ERROR
    b.lo    2f
    ldr     w9, [x19, #K18_NETRT_ST_ERROR]
    mov     w10, #K18_NETRT_ERR_QUEUE
    mov     w11, #K18_NETRT_ERR_DMA
    cmp     w21, #LOSS_BORROW_DMA
    csel    w10, w11, w10, eq
    mov     w11, #K18_NETRT_ERR_BUSY
    cmp     w21, #LOSS_BORROW_BUSY
    csel    w10, w11, w10, eq
    mov     w11, #K18_NETRT_ERR_STATE
    cmp     w21, #LOSS_LISTEN_MARKER
    csel    w10, w11, w10, eq
    cmp     w9, w10
    b.ne    .Lloss_state_failed
    ldr     w9, [x19, #K18_NETRT_ST_DHCP_CLIENT + K18_DHCPC_ST_MODE]
    cmp     w9, #K18_DHCPC_BOUND
    b.ne    .Lloss_state_failed
    b       5f
2:
    cmp     w21, #LOSS_LATE_ACK
    b.lo    1f
    ldr     w11, [x20, #8]
    cbnz    w11, 6f                // Earlier transport failure wins over cutoff.
    ldr     w9, [x19, #K18_NETRT_ST_ERROR]
    cmp     w9, #K18_NETRT_ERR_TIMEOUT
    b.ne    .Lloss_state_failed
    // The old lease is still one second short of expiry. Neither early nor
    // final cutoff rejection may install the staged ACK into the client.
    add     x0, x19, #K18_NETRT_ST_DHCP_CLIENT
    ldr     x1, =test_old_client
    mov     x2, #K18_DHCPC_STATE_BYTES
    bl      .Lsame_bytes
    cbnz    x0, .Lloss_state_failed
    b       1f
6:  ldr     w9, [x19, #K18_NETRT_ST_ERROR]
    cmp     w9, #K18_NETRT_ERR_QUEUE
    b.ne    .Lloss_state_failed
1:  cmp     w21, #LOSS_NAK
    b.ne    5f
    ldr     w11, [x20, #8]
    cbnz    w11, 6f                // Earlier transport failure wins over NAK.
    ldr     w9, [x19, #K18_NETRT_ST_ERROR]
    cmp     w9, #K18_NETRT_ERR_DHCP
    b.ne    .Lloss_state_failed
    ldr     w9, [x19, #K18_NETRT_ST_DHCP_CLIENT + K18_DHCPC_ST_MODE]
    cmp     w9, #K18_DHCPC_FAILED
    b.ne    .Lloss_state_failed
    b       5f
6:  ldr     w9, [x19, #K18_NETRT_ST_ERROR]
    cmp     w9, #K18_NETRT_ERR_QUEUE
    b.ne    .Lloss_state_failed
    ldr     w9, [x19, #K18_NETRT_ST_DHCP_CLIENT + K18_DHCPC_ST_MODE]
    cmp     w9, #K18_DHCPC_FAILED
    b.ne    .Lloss_state_failed
5:
    mov     x10, #K18_DHCP_OUT_BYTES
    add     x11, x19, #K18_NETRT_ST_LEASE
3:  subs    x10, x10, #8
    ldr     x12, [x11, x10]
    cbnz    x12, .Lloss_state_failed
    cbnz    x10, 3b
    ldrh    w9, [x19, #K18_NETRT_ST_RX_QUEUE + K18_VMIO_Q_NEXT_AVAIL]
    cmp     w9, w23
    b.ne    .Lloss_state_failed
    ldr     x9, [x19, #K18_NETRT_ST_RX_BORROW_ACTIVE]
    ldr     x10, [x19, #K18_NETRT_ST_RX_BORROW_PTR]
    ldr     x11, [x19, #K18_NETRT_ST_RX_BORROW_LEN]
    orr     x9, x9, x10
    orr     x9, x9, x11
    cmp     w21, #LOSS_BORROW_BUSY
    cset    w10, eq                 // Preserve the existing borrow indicator.
    cmp     x9, x10
    b.ne    .Lloss_state_failed
    ldrh    w9, [x19, #K18_NETRT_ST_RX_QUEUE + K18_VMIO_Q_OUTSTANDING]
    cmp     w9, #1
    b.ne    .Lloss_state_failed
    ldr     x9, [x19, #K18_NETRT_ST_RX_QUEUE + K18_VMIO_Q_OWNERS]
    ldrb    w9, [x9]
    cmp     w9, #1
    b.ne    .Lloss_state_failed
    ldr     x9, [x19, #K18_NETRT_ST_DMA_RECORDS + 48]
    ldr     w9, [x9, #K18_DMA_REC_OWNER]
    cmp     w9, #K18_DMA_OWNER_DEVICE_WRITE
    b.ne    .Lloss_state_failed
    ldr     w9, [x19, #K18_NETRT_ST_QUIESCE_RESET_ATTEMPTED]
    cmp     w9, #1                 // RX remains device-owned in every case.
    b.ne    .Lloss_reset_failed
    ldr     x9, =test_reset_calls
    ldr     w9, [x9]
    cmp     w9, #1
    b.ne    .Lloss_reset_failed
    ldr     x9, =test_reset_timeout
    ldr     x9, [x9]
    cmp     x9, #100
    b.ne    .Lloss_reset_failed
2:
    ldr     w9, [x20, #8]
    cbz     w9, 1f
    // Re-entering terminal cleanup preserves its reset result.
    ldr     w10, [x19, #K18_NETRT_ST_QUIESCE_RESET_RESULT]
    str     w10, [sp, #60]
    ldr     w0, [x19, #K18_NETRT_ST_ERROR]
    bl      k18_net_runtime_quiesce
    ldr     w9, [x19, #K18_NETRT_ST_QUIESCE_RESET_RESULT]
    ldr     w10, [sp, #60]
    cmp     w9, w10
    b.ne    .Lloss_reset_failed
    ldr     x9, =test_reset_calls
    ldr     w9, [x9]
    cmp     w9, #1
    b.ne    .Lloss_notify_failed
1:
    ldr     w9, [x19, #K18_NETRT_ST_QUIESCE_RESET_RESULT]
    mov     w10, #K18_VMIO_ERR_TIMEOUT
    cmp     w21, #LOSS_STALE_EXPIRY
    b.eq    1f
    cmp     w21, #LOSS_RX_ERROR_RESET_TIMEOUT
    b.eq    1f
    cmp     w21, #LOSS_BORROW_BUSY
    b.eq    1f
    ldr     w11, [x20, #8]
    cmp     w21, #LOSS_LATE_ACK
    ccmp    w11, #LOSS_NOTIFY_FAILURE, #0, eq
1:
    csel    w10, w10, wzr, eq
    cmp     w9, w10
    b.ne    .Lloss_reset_failed
    cmp     w21, #LOSS_IDLE_EXPIRY
    ccmp    w21, #LOSS_LISTEN_MARKER, #4, ne
    b.eq    4f
    bl      .Lassert_pending_tx_preserved
    cbnz    x0, .Lloss_reset_failed
4:  mov     x0, #1
    bl      k18_net_service_step
    cmp     w21, #LOSS_LISTEN_MARKER
    mov     w9, #K18_NET_SERVICE_RUNTIME
    mov     w10, #K18_NET_SERVICE_STATE
    csel    w9, w9, w10, eq
    cmp     w0, w9
    b.ne    .Lloss_output_failed
    ldr     x0, =net_test_tx_frame
    mov     x1, #1
    mov     x2, #1
    bl      k18_net_service_send
    cmp     x0, #K18_NET_SERVICE_STATE
    b.ne    .Lloss_output_failed
    mov     x0, x19
    mov     x1, #1
    mov     x2, #0
    bl      k18_net_runtime_maintenance
    cmp     x0, #K18_NETRT_ERR_STATE
    b.ne    .Lloss_output_failed
    ldrh    w9, [x19, #K18_NETRT_ST_TX_QUEUE + K18_VMIO_Q_NEXT_AVAIL]
    cmp     w9, w22
    b.ne    .Lloss_output_failed
    ldr     x9, =loss_scenarios_end
    cmp     x24, x9
    b.lo    .Lloss_case
    mov     x0, #0
    b       .Lloss_return
.Lloss_setup_failed:  ldr x0, =loss_setup_msg; b .Lloss_return
.Lloss_wipe_failed:   ldr x0, =loss_wipe_msg; b .Lloss_return
.Lloss_state_failed:  ldr x0, =loss_state_msg; b .Lloss_return
.Lloss_reset_failed:  ldr x0, =loss_reset_msg; b .Lloss_return
.Lloss_notify_failed: ldr x0, =loss_notify_msg; b .Lloss_return
.Lloss_stale_failed:  ldr x0, =loss_stale_msg; b .Lloss_return
.Lloss_output_failed: ldr x0, =loss_output_msg
.Lloss_return:
    ldr     x30, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #64
    ret

.global write_qemu_line
write_qemu_line:
    ldr     x9, =test_loss_case
    ldr     w10, [x9, #4]
    add     w10, w10, #1
    str     w10, [x9, #4]
    cmp     w10, #1
    b.ne    .Lloss_failure_marker
    stp     x19, x30, [sp, #-16]!
    bl      .Lseed_https_state
    ldr     x9, =test_loss_case
    ldr     w10, [x9]
    ldr     x19, =k18_net_runtime_state
    cmp     w10, #LOSS_LISTEN_MARKER
    b.eq    .Lloss_reject_listen_marker
    cmp     w10, #LOSS_NAK
    b.hs    .Lloss_post_packet
    ldr     x9, =k18_net_service_state
    mov     x11, #54
    str     x11, [x9, #K18_NET_SERVICE_ST_TX_PENDING_LEN]
    ldr     x11, =3700000
    str     x11, [x9, #K18_NET_SERVICE_ST_TX_PENDING_DEADLINE]
    ldr     x9, =test_clock_sample
    ldr     x11, =3600000
    str     x11, [x9]
    cmp     w10, #LOSS_PENDING_EXPIRY
    b.ne    1f
    // The ready service has a pending TCP frame and device-owned TX. Its
    // first flush returns BUSY; only the following turn actually expires.
    ldr     x9, =test_clock_script
    mov     w10, #3
    stp     w10, wzr, [x9]
    mov     x12, #1
    stp     x12, x11, [x9, #8]
    b       .Lloss_uart_injected
1:
    cmp     w10, #LOSS_STALE_EXPIRY
    b.ne    .Lloss_uart_injected
    ldr     x9, =k18_vmio_hw_model_reset_stuck
    mov     w10, #1
    str     w10, [x9]
    ldr     x9, =test_clock_script
    stp     w10, wzr, [x9]
    mov     x12, #1                  // Callback's turn timestamp is stale.
    stp     x12, x11, [x9, #8]
    b       .Lloss_uart_injected
.Lloss_post_packet:
    cmp     w10, #LOSS_BORROW_QUEUE
    b.hs    .Lloss_post_bad_borrow
    ldr     x9, =test_loss_case
    ldr     w9, [x9, #8]
    cbz     w9, 1f
    ldr     x9, =fake_mmio
    ldr     w11, [x9, #K18_VMIO_REG_STATUS]
    orr     w11, w11, #K18_VMIO_STATUS_NEEDS_RESET
    str     w11, [x9, #K18_VMIO_REG_STATUS]
    ldr     x9, =k18_vmio_hw_model_reset_stuck
    cmp     w10, #LOSS_LATE_ACK
    ccmp    w10, #LOSS_RX_ERROR_RESET_TIMEOUT, #4, ne
    cset    w11, eq
    str     w11, [x9]
1:
    cmp     w10, #LOSS_RX_ERROR
    b.hs    .Lloss_post_ordinary_frame
    add     x9, x19, #K18_NETRT_ST_DHCP_CLIENT
    mov     w11, #K18_DHCPC_RENEWING
    str     w11, [x9, #K18_DHCPC_ST_MODE]
    ldr     w11, =0x12345678
    str     w11, [x9, #K18_DHCPC_ST_XID]
    ldr     w11, [x19, #K18_NETRT_ST_MAC]
    ldrh    w12, [x19, #K18_NETRT_ST_MAC + 4]
    str     w11, [x9, #K18_DHCPC_ST_MAC]
    strh    w12, [x9, #K18_DHCPC_ST_MAC + 4]
    mov     w11, #1
    str     w11, [x9, #K18_DHCPC_ST_REQUEST_SENT]
    ldr     x11, =1900000
    str     x11, [x9, #K18_DHCPC_ST_REQUEST_AT]
    ldr     x12, =2000000
    str     x12, [x9, #K18_DHCPC_ST_RETRY_AT]
    ldr     x12, =test_old_client
    mov     x13, #K18_DHCPC_STATE_BYTES
1:  subs    x13, x13, #8
    ldr     x14, [x9, x13]
    str     x14, [x12, x13]
    b.ne    1b
    ldr     x9, =test_clock_sample
    str     x11, [x9]
    ldr     x0, =lease_nak
    ldr     x1, =lease_nak_bytes
    cmp     w10, #LOSS_NAK
    b.eq    .Lloss_rx_ready
    ldr     x9, =test_clock_script
    cmp     w10, #LOSS_ACK_AT_COMMIT
    mov     w10, #2                  // Turn and maintenance precede cutoff.
    cinc    w10, w10, eq             // Optionally cross during client validation.
    stp     w10, wzr, [x9]
    ldr     x11, =3598999
    ldr     x12, =3599000            // Exact old cutoff, before actual expiry.
    stp     x11, x12, [x9, #8]
    ldr     x0, =late_ack
    ldr     x1, =late_ack_bytes
    b       .Lloss_rx_ready
.Lloss_post_ordinary_frame:
    ldr     x0, =net_test_tx_frame
    mov     x1, #14
.Lloss_rx_ready:
    bl      .Lmaintenance_post_rx
    b       .Lloss_uart_injected
.Lloss_post_bad_borrow:
    cmp     w10, #LOSS_BORROW_BUSY
    b.ne    1f
    mov     x11, #1
    str     x11, [x19, #K18_NETRT_ST_RX_BORROW_ACTIVE]
    ldr     x9, =k18_vmio_hw_model_reset_stuck
    str     w11, [x9]
    b       .Lloss_uart_injected
1:
    ldr     x0, =net_test_tx_frame
    mov     x1, #14
    bl      .Lmaintenance_post_rx
    ldr     x9, =test_loss_case
    ldr     w10, [x9]
    ldr     x9, [x19, #K18_NETRT_ST_DMA_RECORDS + 16]
    cmp     w10, #LOSS_BORROW_DMA
    b.ne    2f
    str     wzr, [x9, #K18_DMA_REC_OWNER]   // Refuse the used-ring acquire.
    b       .Lloss_uart_injected
2:
    ldr     x9, [x9, #K18_DMA_REC_BASE]
    ldrh    w10, [x19, #K18_NETRT_ST_RX_QUEUE + K18_VMIO_Q_LAST_USED]
    and     w10, w10, #7
    add     x9, x9, w10, uxtw #3
    mov     w10, #8                       // Invalid descriptor ID for the ring.
    str     w10, [x9, #4]
.Lloss_uart_injected:
    ldp     x19, x30, [sp], #16
.Lloss_uart_done:
    mov     x0, #0
    ret
.Lloss_reject_listen_marker:
    ldp     x19, x30, [sp], #16
    mov     x0, #K18_NETRT_ERR_STATE
    ret
.Lloss_failure_marker:
    stp     x29, x30, [sp, #-16]!
    cmp     x2, #(loss_failure_line_end - loss_failure_line)
    b.ne    .Lloss_wrong_marker
    mov     x0, x1
    ldr     x1, =loss_failure_line
    bl      .Lsame_bytes
    cbnz    x0, .Lloss_wrong_marker
    bl      .Lassert_https_wiped
    cbnz    x0, 1f
    // The error marker must follow the reset attempt, not precede it.
    ldr     x9, =test_reset_calls
    ldr     w9, [x9]
    cmp     w9, #1
    cset    w0, ne
1:
    ldp     x29, x30, [sp], #16
    cbz     x0, .Lloss_uart_done
    ldr     x0, =loss_wipe_msg
    b       test_fail
.Lloss_wrong_marker:
    ldr     x0, =loss_marker_msg
    b       test_fail

.global k18_clock_frequency
k18_clock_frequency:
    mov     x0, #1000
    ret

// Count actual invocations and execute the production bounded device reset.
.global __wrap_k18_virtio_mmio_reset
__wrap_k18_virtio_mmio_reset:
    ldr     x9, =test_reset_calls
    ldr     w10, [x9]
    add     w10, w10, #1
    str     w10, [x9]
    ldr     x9, =test_reset_timeout
    str     x1, [x9]
    b       __real_k18_virtio_mmio_reset
.global k18_rng_init
k18_rng_init:
    mov     x0, #0
    ret

// These entry points must never run during a terminal service turn.
.global k18_tls13_connection_init, k18_tls13_connection_input, k18_tls13_connection_output
.global k18_tls13_connection_tick, k18_tls13_connection_set_deadline
.global k18_tls13_connection_shutdown, k18_http_route
k18_tls13_connection_init:
k18_tls13_connection_input:
k18_tls13_connection_output:
k18_tls13_connection_tick:
k18_tls13_connection_set_deadline:
k18_tls13_connection_shutdown:
k18_http_route:
    ldr     x0, =loss_output_msg
    b       test_fail
.popsection
.pushsection .rodata,"a"
loss_scenarios:
    .byte LOSS_IDLE_EXPIRY, LOSS_PENDING_EXPIRY, LOSS_STALE_EXPIRY
    .byte LOSS_NAK, LOSS_LATE_ACK, LOSS_ACK_AT_COMMIT
    .byte (LOSS_NAK | LOSS_NOTIFY_FAILURE), (LOSS_LATE_ACK | LOSS_NOTIFY_FAILURE)
    .byte (LOSS_RX_ERROR | LOSS_NOTIFY_FAILURE), (LOSS_RX_ERROR_RESET_TIMEOUT | LOSS_NOTIFY_FAILURE)
    .byte LOSS_BORROW_QUEUE, LOSS_BORROW_DMA, LOSS_BORROW_BUSY, LOSS_LISTEN_MARKER
loss_scenarios_end:
test_http_request: .ascii "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
test_http_request_end:
test_http_response: .ascii "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
test_http_response_end:
loss_setup_msg:  .asciz "HTTPS_LOSS_SETUP_FAIL\n"
loss_wipe_msg:   .asciz "HTTPS_LOSS_STATE_NOT_WIPED\n"
loss_state_msg:  .asciz "HTTPS_LOSS_LEASE_OR_RX_STILL_ACTIVE\n"
loss_reset_msg:  .asciz "HTTPS_LOSS_TX_RESET_OR_OWNERSHIP_FAIL\n"
loss_notify_msg: .asciz "HTTPS_LOSS_RX_NOTIFY_PUBLICATION_OR_RESET_FAIL\n"
loss_stale_msg:  .asciz "HTTPS_LOSS_STALE_TURN_CONTINUED\n"
loss_extra_turn_msg: .asciz "HTTPS_LOSS_REPOLLED_FAILED_SERVICE\n"
loss_late_ack_msg: .asciz "HTTPS_LOSS_LATE_ACK_KEPT_CALLBACK_RUNNING\n"
loss_output_msg: .asciz "HTTPS_LOSS_STALE_OUTPUT\n"
loss_marker_msg: .asciz "HTTPS_LOSS_MISSING_TERMINAL_MARKER\n"
loss_failure_line: .ascii "K18 ARM HTTPS product failure\r\n"
loss_failure_line_end:
.global k18_https_site_blob, k18_tls_ee_cert_flight, k18_tls_p256_private_scalar_be
k18_https_site_blob:
k18_tls_ee_cert_flight:
k18_tls_p256_private_scalar_be: .byte 0
.popsection
.pushsection .data,"aw"
.balign 8
test_expected_lease:
    .byte 5,2,0,0, 192,0,2,1, 192,0,2,2, 255,255,255,128
    .byte 192,0,2,126, 192,0,2,16, 192,0,2,17
    .word 7200
.popsection
.pushsection .bss,"aw",%nobits
.balign 8
test_loss_case: .zero 12
test_reset_calls: .zero 4
test_reset_timeout: .zero 8
test_service_snapshot: .zero K18_NET_SERVICE_STATE_BYTES
test_old_client: .zero K18_DHCPC_STATE_BYTES
test_https_snapshot: .zero K18_HTTPS_STATE_BYTES
.popsection
