// SPDX-License-Identifier: Apache-2.0
// Test-only TCP echo loop. This file is linked only by tcp-echo-test.json.
#include "net_service_abi.inc"
#include "net_dhcp_abi.inc"
#include "virtio_mmio_abi.inc"
#include "dma_abi.inc"

.section .text.net_echo_test,"ax"
.balign 4

// Called only after the product DHCP runtime reaches LEASE_BOUND.
.global k18_tcp_echo_test_after_dhcp
.type k18_tcp_echo_test_after_dhcp,%function
k18_tcp_echo_test_after_dhcp:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    bl      k18_clock_frequency
    cbz     x0, .Lecho_failure
    mov     x20, x0
    mov     x0, #18080
    mov     x1, x20
    bl      k18_net_service_init
    cbnz    x0, .Lecho_init_failure
    adr     x1, .Lecho_ready_marker
    mov     x2, #(.Lecho_ready_end-.Lecho_ready_marker)
    bl      write_qemu_line
    cbnz    x0, .Lecho_failure

.Lecho_loop:
    adrp    x9, k18_tcp_echo_post_rx_pending
    add     x9, x9, :lo12:k18_tcp_echo_post_rx_pending
    ldr     w10, [x9]
    cbz     w10, .Lecho_step_start
    str     wzr, [x9]
    adrp    x9, k18_tcp_echo_post_rx_step_active
    add     x9, x9, :lo12:k18_tcp_echo_post_rx_step_active
    mov     w10, #1
    str     w10, [x9]
    adr     x1, .Lecho_step_before_marker
    mov     x2, #(.Lecho_step_before_end-.Lecho_step_before_marker)
    bl      write_qemu_line
    cbnz    x0, .Lecho_uart_failure
.Lecho_step_start:
    bl      k18_clock_read
    mov     x21, x0
    mov     x0, x21
    bl      k18_net_service_step
    cbnz    x0, .Lecho_step_failure
    adrp    x9, k18_tcp_echo_post_rx_step_active
    add     x9, x9, :lo12:k18_tcp_echo_post_rx_step_active
    ldr     w10, [x9]
    cbz     w10, .Lecho_step_returned_done
    str     wzr, [x9]
    adr     x1, .Lecho_step_after_marker
    mov     x2, #(.Lecho_step_after_end-.Lecho_step_after_marker)
    bl      write_qemu_line
    cbnz    x0, .Lecho_uart_failure
.Lecho_step_returned_done:
    // Echo adapter owns the passive close: once CLOSE_WAIT has no pending
    // copied payload, send FIN so the peer can ACK LAST_ACK and free the slot.
    adrp    x9, k18_net_service_state
    add     x9, x9, :lo12:k18_net_service_state
    ldr     w10, [x9, #K18_NET_SERVICE_ST_CONN + K18_TCP_CONN_ST_MODE]
    cmp     w10, #K18_TCP_CONN_CLOSE_WAIT
    b.eq    .Lecho_check_close_wait
    cmp     w10, #K18_TCP_CONN_CLOSE_WAIT
    b.hs    .Lecho_close_mode_done
    adrp    x11, k18_tcp_echo_close_latched
    add     x11, x11, :lo12:k18_tcp_echo_close_latched
    str     wzr, [x11]
    b       .Lecho_close_mode_done
.Lecho_check_close_wait:
    ldr     x11, [x9, #K18_NET_SERVICE_ST_RX_LEN]
    cbnz    x11, .Lecho_close_mode_done
    adrp    x11, k18_tcp_echo_pending
    add     x11, x11, :lo12:k18_tcp_echo_pending
    ldr     x12, [x11]
    cbnz    x12, .Lecho_close_mode_done
    adrp    x11, k18_tcp_echo_close_latched
    add     x11, x11, :lo12:k18_tcp_echo_close_latched
    ldr     w12, [x11]
    cbnz    w12, .Lecho_close_mode_done
    mov     x0, x21
    bl      k18_net_service_close
    cmp     x0, #K18_NET_SERVICE_BUSY
    b.eq    .Lecho_loop
    cmp     x0, #K18_NET_SERVICE_QUEUED
    b.eq    .Lecho_latch_close
    cbnz    x0, .Lecho_failure
.Lecho_latch_close:
    adrp    x11, k18_tcp_echo_close_latched
    add     x11, x11, :lo12:k18_tcp_echo_close_latched
    mov     w12, #1
    str     w12, [x11]
    b       .Lecho_loop
.Lecho_close_mode_done:
    adrp    x9, k18_tcp_echo_pending
    add     x9, x9, :lo12:k18_tcp_echo_pending
    ldr     x10, [x9]
    cbnz    x10, .Lecho_pending_send

    adr     x0, k18_tcp_echo_buffer
    mov     x1, #K18_NET_SERVICE_MAX_DATA
    bl      k18_net_service_receive
    cmp     x0, #K18_NET_SERVICE_EMPTY
    b.eq    .Lecho_loop
    cbnz    x0, .Lecho_failure
    cbz     x1, .Lecho_loop
    adrp    x9, k18_tcp_echo_pending
    add     x9, x9, :lo12:k18_tcp_echo_pending
    str     x1, [x9]
    adr     x1, .Lecho_rx_marker
    mov     x2, #(.Lecho_rx_end-.Lecho_rx_marker)
    bl      write_qemu_line
    cbnz    x0, .Lecho_rx_write_failed
    adr     x1, .Lecho_rx_write_ok_marker
    mov     x2, #(.Lecho_rx_write_ok_end-.Lecho_rx_write_ok_marker)
    bl      write_qemu_line
    cbnz    x0, .Lecho_uart_failure
    adrp    x9, k18_tcp_echo_post_rx_pending
    add     x9, x9, :lo12:k18_tcp_echo_post_rx_pending
    mov     w10, #1
    str     w10, [x9]
    b       .Lecho_loop

.Lecho_pending_send:
    bl      k18_clock_read
    mov     x2, x0
    adrp    x9, k18_tcp_echo_pending
    add     x9, x9, :lo12:k18_tcp_echo_pending
    ldr     x1, [x9]
    adr     x0, k18_tcp_echo_buffer
    bl      k18_net_service_send
    cmp     x0, #K18_NET_SERVICE_BUSY
    b.eq    .Lecho_send_busy
    cmp     x0, #K18_NET_SERVICE_QUEUED
    b.eq    .Lecho_send_queued
    cbnz    x0, .Lecho_send_failed
.Lecho_send_accepted:
    adr     x1, .Lecho_send_accepted_marker
    mov     x2, #(.Lecho_send_accepted_end-.Lecho_send_accepted_marker)
    bl      write_qemu_line
    cbnz    x0, .Lecho_failure
    b       .Lecho_clear_pending
.Lecho_send_queued:
    adr     x1, .Lecho_send_queued_marker
    mov     x2, #(.Lecho_send_queued_end-.Lecho_send_queued_marker)
    bl      write_qemu_line
    cbnz    x0, .Lecho_failure
    b       .Lecho_clear_pending
.Lecho_send_busy:
    adrp    x9, k18_tcp_echo_busy_reported
    add     x9, x9, :lo12:k18_tcp_echo_busy_reported
    ldr     w10, [x9]
    cbnz    w10, .Lecho_loop
    mov     w10, #1
    str     w10, [x9]
    adr     x1, .Lecho_send_busy_marker
    mov     x2, #(.Lecho_send_busy_end-.Lecho_send_busy_marker)
    bl      write_qemu_line
    cbnz    x0, .Lecho_failure
    b       .Lecho_loop
.Lecho_send_failed:
    adr     x1, .Lecho_send_failed_marker
    mov     x2, #(.Lecho_send_failed_end-.Lecho_send_failed_marker)
    bl      write_qemu_line
    b       .Lecho_failure
.Lecho_clear_pending:
    adrp    x9, k18_tcp_echo_pending
    add     x9, x9, :lo12:k18_tcp_echo_pending
    str     xzr, [x9]
    adrp    x9, k18_tcp_echo_busy_reported
    add     x9, x9, :lo12:k18_tcp_echo_busy_reported
    str     wzr, [x9]
    b       .Lecho_loop

.Lecho_failure:
    adr     x1, .Lecho_failed_marker
    mov     x2, #(.Lecho_failed_end-.Lecho_failed_marker)
    bl      write_qemu_line
.Lecho_park:
    wfe
    b       .Lecho_park
.Lecho_init_failure:
    cmp     x0, #K18_NET_SERVICE_RUNTIME
    b.ne    .Lecho_init_other
    adrp    x9, k18_net_runtime_state
    add     x9, x9, :lo12:k18_net_runtime_state
    ldr     x10, [x9, #K18_NETRT_ST_MAGIC]
    ldr     x11, =K18_NETRT_MAGIC
    cmp     x10, x11
    b.ne    .Lecho_init_magic
    ldr     w10, [x9, #K18_NETRT_ST_VERSION]
    cmp     w10, #K18_NETRT_VERSION
    b.ne    .Lecho_init_version
    ldr     w10, [x9, #K18_NETRT_ST_STATUS]
    cmp     w10, #K18_NETRT_LEASE_BOUND
    b.ne    .Lecho_init_status
    ldr     w10, [x9, #K18_NETRT_ST_TICK_HZ]
    cmp     w10, w20
    b.ne    .Lecho_init_clock
    add     x10, x9, #K18_NETRT_ST_LEASE + K18_DHCP_OUT_YIADDR
    ldrb    w11, [x10]
    cbz     w11, .Lecho_init_address
    cmp     w11, #224
    b.hs    .Lecho_init_address
    add     x10, x9, #K18_NETRT_ST_MAC
    ldrb    w11, [x10]
    tst     w11, #1
    b.ne    .Lecho_init_mac
    mov     x11, xzr
    mov     w12, wzr
.Lecho_init_mac_loop:
    ldrb    w13, [x10, x11]
    orr     w12, w12, w13
    add     x11, x11, #1
    cmp     x11, #6
    b.lo    .Lecho_init_mac_loop
    cbz     w12, .Lecho_init_mac
    add     x10, x9, #K18_NETRT_ST_RX_QUEUE
    ldrh    w11, [x10, #K18_VMIO_Q_OUTSTANDING]
    cbnz    w11, .Lecho_init_rx_queue
    add     x10, x9, #K18_NETRT_ST_DMA_RECORDS
    ldr     x10, [x10, #48]
    ldr     w11, [x10, #K18_DMA_REC_OWNER]
    cbnz    w11, .Lecho_init_rx_dma
    ldr     x11, [x9, #K18_NETRT_ST_RX_BORROW_ACTIVE]
    cbz     x11, .Lecho_init_rearm
    cmp     x11, #1
    b.ne    .Lecho_init_rx_borrow_bad
    ldr     x11, [x9, #K18_NETRT_ST_RX_BORROW_PTR]
    add     x10, x9, #K18_NETRT_ST_DMA_RECORDS
    ldr     x10, [x10, #48]
    ldr     x10, [x10, #K18_DMA_REC_BASE]
    add     x10, x10, #12
    cmp     x11, x10
    b.ne    .Lecho_init_rx_pointer
    ldr     x11, [x9, #K18_NETRT_ST_RX_BORROW_LEN]
    cmp     x11, #14
    b.lo    .Lecho_init_rx_length
    cmp     x11, #K18_NETRT_MAX_FRAME_BYTES
    b.hi    .Lecho_init_rx_length
    b       .Lecho_init_rx_borrow
    b       .Lecho_init_rearm
.Lecho_init_other:
    adr     x1, .Lecho_init_other_marker
    mov     x2, #(.Lecho_init_other_end-.Lecho_init_other_marker)
    b       .Lecho_init_report
.Lecho_init_magic:
    adr     x1, .Lecho_init_magic_marker
    mov     x2, #(.Lecho_init_magic_end-.Lecho_init_magic_marker)
    b       .Lecho_init_report
.Lecho_init_version:
    adr     x1, .Lecho_init_version_marker
    mov     x2, #(.Lecho_init_version_end-.Lecho_init_version_marker)
    b       .Lecho_init_report
.Lecho_init_status:
    adr     x1, .Lecho_init_status_marker
    mov     x2, #(.Lecho_init_status_end-.Lecho_init_status_marker)
    b       .Lecho_init_report
.Lecho_init_clock:
    adr     x1, .Lecho_init_clock_marker
    mov     x2, #(.Lecho_init_clock_end-.Lecho_init_clock_marker)
    b       .Lecho_init_report
.Lecho_init_address:
    adr     x1, .Lecho_init_address_marker
    mov     x2, #(.Lecho_init_address_end-.Lecho_init_address_marker)
    b       .Lecho_init_report
.Lecho_init_mac:
    adr     x1, .Lecho_init_mac_marker
    mov     x2, #(.Lecho_init_mac_end-.Lecho_init_mac_marker)
    b       .Lecho_init_report
.Lecho_init_rx_queue:
    adr     x1, .Lecho_init_rx_queue_marker
    mov     x2, #(.Lecho_init_rx_queue_end-.Lecho_init_rx_queue_marker)
    b       .Lecho_init_report
.Lecho_init_rx_dma:
    adr     x1, .Lecho_init_rx_dma_marker
    mov     x2, #(.Lecho_init_rx_dma_end-.Lecho_init_rx_dma_marker)
    b       .Lecho_init_report
.Lecho_init_rx_borrow:
    adr     x1, .Lecho_init_rx_borrow_marker
    mov     x2, #(.Lecho_init_rx_borrow_end-.Lecho_init_rx_borrow_marker)
    b       .Lecho_init_report
.Lecho_init_rx_borrow_bad:
    adr     x1, .Lecho_init_rx_borrow_bad_marker
    mov     x2, #(.Lecho_init_rx_borrow_bad_end-.Lecho_init_rx_borrow_bad_marker)
    b       .Lecho_init_report
.Lecho_init_rx_pointer:
    adr     x1, .Lecho_init_rx_pointer_marker
    mov     x2, #(.Lecho_init_rx_pointer_end-.Lecho_init_rx_pointer_marker)
    b       .Lecho_init_report
.Lecho_init_rx_length:
    adr     x1, .Lecho_init_rx_length_marker
    mov     x2, #(.Lecho_init_rx_length_end-.Lecho_init_rx_length_marker)
    b       .Lecho_init_report
.Lecho_init_rearm:
    adr     x1, .Lecho_init_rearm_marker
    mov     x2, #(.Lecho_init_rearm_end-.Lecho_init_rearm_marker)
    b       .Lecho_init_report
.Lecho_init_entropy:
    adr     x1, .Lecho_init_entropy_marker
    mov     x2, #(.Lecho_init_entropy_end-.Lecho_init_entropy_marker)
    b       .Lecho_init_report
.Lecho_init_runtime:
    adr     x1, .Lecho_init_runtime_marker
    mov     x2, #(.Lecho_init_runtime_end-.Lecho_init_runtime_marker)
    b       .Lecho_init_report
.Lecho_init_tcp:
    adr     x1, .Lecho_init_tcp_marker
    mov     x2, #(.Lecho_init_tcp_end-.Lecho_init_tcp_marker)
.Lecho_init_report:
    bl      write_qemu_line
    b       .Lecho_park_init
.Lecho_park_init:
    wfe
    b       .Lecho_park_init
.Lecho_step_failure:
    adr     x1, .Lecho_step_failed_marker
    mov     x2, #(.Lecho_step_failed_end-.Lecho_step_failed_marker)
    bl      write_qemu_line
.Lecho_park_step:
    wfe
    b       .Lecho_park_step
.Lecho_rx_write_failed:
    adr     x1, .Lecho_rx_write_failed_marker
    mov     x2, #(.Lecho_rx_write_failed_end-.Lecho_rx_write_failed_marker)
    bl      write_qemu_line
    b       .Lecho_failure
.Lecho_uart_failure:
    adr     x1, .Lecho_uart_failed_marker
    mov     x2, #(.Lecho_uart_failed_end-.Lecho_uart_failed_marker)
    bl      write_qemu_line
    b       .Lecho_failure
.size k18_tcp_echo_test_after_dhcp, .-k18_tcp_echo_test_after_dhcp

// Deliberately predictable bytes, confined to the QEMU-only echo image. The
// production manifest links the RNDR-backed CTR_DRBG implementation instead.
.global k18_random_bytes
.type k18_random_bytes,%function
k18_random_bytes:
    cbz     x0, .Lecho_rng_error
    cmp     x1, #1
    b.lo    .Lecho_rng_error
    cmp     x1, #64
    b.hi    .Lecho_rng_error
    adrp    x9, k18_tcp_echo_rng_counter
    add     x9, x9, :lo12:k18_tcp_echo_rng_counter
    ldr     w10, [x9]
    movz    w11, #0x79b9
    movk    w11, #0x9e37, lsl #16
    add     w10, w10, w11
    str     w10, [x9]
    mov     x12, xzr
.Lecho_rng_fill:
    cmp     x12, x1
    b.hs    .Lecho_rng_success
    eor     w13, w10, w10, lsr #13
    eor     w13, w13, w13, lsl #17
    eor     w10, w13, w13, lsr #5
    strb    w10, [x0, x12]
    add     x12, x12, #1
    b       .Lecho_rng_fill
.Lecho_rng_success:
    mov     x0, xzr
    ret
.Lecho_rng_error:
    mov     x0, #1
    ret
.size k18_random_bytes, .-k18_random_bytes

.section .rodata,"a"
.Lecho_ready_marker:
    .ascii "K18 ARM test TCP echo ready\r\n"
.Lecho_ready_end:
.Lecho_failed_marker:
    .ascii "K18 ARM test TCP echo failed\r\n"
.Lecho_failed_end:
.Lecho_init_failed_marker:
    .ascii "K18 ARM test TCP echo failed at init\r\n"
.Lecho_init_failed_end:
.Lecho_init_other_marker:
    .ascii "K18 ARM test TCP echo failed at init other\r\n"
.Lecho_init_other_end:
.Lecho_init_magic_marker:
    .ascii "K18 ARM test TCP echo failed at init runtime magic\r\n"
.Lecho_init_magic_end:
.Lecho_init_version_marker:
    .ascii "K18 ARM test TCP echo failed at init runtime version\r\n"
.Lecho_init_version_end:
.Lecho_init_status_marker:
    .ascii "K18 ARM test TCP echo failed at init runtime status\r\n"
.Lecho_init_status_end:
.Lecho_init_clock_marker:
    .ascii "K18 ARM test TCP echo failed at init runtime clock\r\n"
.Lecho_init_clock_end:
.Lecho_init_address_marker:
    .ascii "K18 ARM test TCP echo failed at init runtime address\r\n"
.Lecho_init_address_end:
.Lecho_init_mac_marker:
    .ascii "K18 ARM test TCP echo failed at init runtime MAC\r\n"
.Lecho_init_mac_end:
.Lecho_init_rearm_marker:
    .ascii "K18 ARM test TCP echo failed at init runtime RX rearm\r\n"
.Lecho_init_rearm_end:
.Lecho_init_rx_queue_marker:
    .ascii "K18 ARM test TCP echo failed at init RX queue busy\r\n"
.Lecho_init_rx_queue_end:
.Lecho_init_rx_dma_marker:
    .ascii "K18 ARM test TCP echo failed at init RX DMA not CPU-owned\r\n"
.Lecho_init_rx_dma_end:
.Lecho_init_rx_borrow_marker:
    .ascii "K18 ARM test TCP echo failed at init RX already borrowed\r\n"
.Lecho_init_rx_borrow_end:
.Lecho_init_rx_borrow_bad_marker:
    .ascii "K18 ARM test TCP echo failed at init RX borrow state\r\n"
.Lecho_init_rx_borrow_bad_end:
.Lecho_init_rx_pointer_marker:
    .ascii "K18 ARM test TCP echo failed at init RX borrow pointer\r\n"
.Lecho_init_rx_pointer_end:
.Lecho_init_rx_length_marker:
    .ascii "K18 ARM test TCP echo failed at init RX borrow length\r\n"
.Lecho_init_rx_length_end:
.Lecho_init_entropy_marker:
    .ascii "K18 ARM test TCP echo failed at init entropy\r\n"
.Lecho_init_entropy_end:
.Lecho_init_runtime_marker:
    .ascii "K18 ARM test TCP echo failed at init runtime\r\n"
.Lecho_init_runtime_end:
.Lecho_init_tcp_marker:
    .ascii "K18 ARM test TCP echo failed at init tcp\r\n"
.Lecho_init_tcp_end:
.Lecho_step_failed_marker:
    .ascii "K18 ARM test TCP echo failed at service step\r\n"
.Lecho_step_failed_end:
.Lecho_rx_marker:
    .ascii "K18 ARM test TCP echo RX payload received\r\n"
.Lecho_rx_end:
.Lecho_send_busy_marker:
    .ascii "K18 ARM test TCP echo SEND busy\r\n"
.Lecho_send_busy_end:
.Lecho_send_queued_marker:
    .ascii "K18 ARM test TCP echo SEND queued\r\n"
.Lecho_send_queued_end:
.Lecho_send_accepted_marker:
    .ascii "K18 ARM test TCP echo SEND accepted\r\n"
.Lecho_send_accepted_end:
.Lecho_send_failed_marker:
    .ascii "K18 ARM test TCP echo SEND failed\r\n"
.Lecho_send_failed_end:
.Lecho_rx_write_ok_marker:
    .ascii "K18 ARM test TCP echo RX marker write returned ok\r\n"
.Lecho_rx_write_ok_end:
.Lecho_rx_write_failed_marker:
    .ascii "K18 ARM test TCP echo RX marker write returned nonzero\r\n"
.Lecho_rx_write_failed_end:
.Lecho_step_before_marker:
    .ascii "K18 ARM test TCP echo NEXT step entered\r\n"
.Lecho_step_before_end:
.Lecho_step_after_marker:
    .ascii "K18 ARM test TCP echo NEXT step returned ok\r\n"
.Lecho_step_after_end:
.Lecho_uart_failed_marker:
    .ascii "K18 ARM test TCP echo UART marker write failed\r\n"
.Lecho_uart_failed_end:

.section .bss,"aw",%nobits
.balign 8
.global k18_tcp_echo_pending
k18_tcp_echo_pending:
    .zero 8
.balign 8
.global k18_tcp_echo_busy_reported
k18_tcp_echo_busy_reported:
    .zero 4
.balign 8
.global k18_tcp_echo_post_rx_pending
k18_tcp_echo_post_rx_pending:
    .zero 4
.balign 8
.global k18_tcp_echo_post_rx_step_active
k18_tcp_echo_post_rx_step_active:
    .zero 4
.balign 8
.global k18_tcp_echo_close_latched
k18_tcp_echo_close_latched:
    .zero 4
.balign 8
.global k18_tcp_echo_rng_counter
k18_tcp_echo_rng_counter:
    .zero 4
.balign 16
.global k18_tcp_echo_buffer
k18_tcp_echo_buffer:
    .zero K18_NET_SERVICE_MAX_DATA

.section .note.GNU-stack,"",%progbits
