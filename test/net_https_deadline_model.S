// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
// Exercise the HTTPS request assembler at its authenticated input boundary.
#include "../src/arm64/net_https_app.S"

.section .text.test_stubs,"ax"
.global k18_net_runtime_quiesce
k18_net_runtime_quiesce:
    ret

.section .text.start,"ax"
.global _start
_start:
    ldr     x9, =model_stack_top
    mov     sp, x9
    ldr     x19, =k18_https_product_state
    ldr     x9, =HTTPS_TICK_HZ_VALUE
    mov     x10, #1000
    str     x10, [x19, x9]

    // Peer reset must discard every RX/TLS framing cursor while preserving
    // the generation and validated clock frequency.
    mov     x10, #7
    str     x10, [x19, #HTTPS_RX_LEN]
    mov     x10, #2
    str     x10, [x19, #HTTPS_RX_OFF]
    mov     x10, #9
    str     x10, [x19, #HTTPS_WIRE_LEN]
    mov     x10, #3
    str     x10, [x19, #HTTPS_WIRE_OFF]
    mov     x10, #4
    str     x10, [x19, #HTTPS_AFTER_WIRE]
    mov     x10, #0x1234
    str     x10, [x19, #HTTPS_GENERATION]
    mov     x10, #1
    str     x10, [x19, #HTTPS_TLS_ACTIVE]
    mov     x10, #8
    str     x10, [x19, #HTTPS_REQUEST_LEN]
    mov     x0, x19
    bl      .Lhttps_zero_connection
    ldp     x10, x11, [x19, #HTTPS_RX_LEN]
    orr     x10, x10, x11
    ldp     x11, x12, [x19, #HTTPS_WIRE_LEN]
    orr     x10, x10, x11
    orr     x10, x10, x12
    ldr     x11, [x19, #HTTPS_AFTER_WIRE]
    orr     x10, x10, x11
    ldr     x11, [x19, #HTTPS_GENERATION]
    mov     x12, #0x1234
    cmp     x11, x12
    b.ne    .Lfail_generation
    ldr     x12, =HTTPS_TICK_HZ_VALUE
    ldr     x11, [x19, x12]
    cmp     x11, #1000
    b.ne    .Lfail_tick
    cbnz    x10, .Lfail_cursor
    ldr     x11, [x19, #HTTPS_TLS_ACTIVE]
    cbnz    x11, .Lfail_tls
    ldr     x11, [x19, #HTTPS_REQUEST_LEN]
    cbnz    x11, .Lfail_request

    ldr     x0, =model_fragment_1
    mov     x1, #6
    mov     x2, #100
    bl      .Lfragment
    cbnz    x0, .Lfail
    ldr     x9, [x19, #HTTPS_REQUEST_LEN]
    cmp     x9, #6
    b.ne    .Lfail
    ldr     x9, =model_deadline
    ldr     x20, [x9]
    cbz     x20, .Lfail

    ldr     x0, =model_fragment_2
    mov     x1, #8
    mov     x2, #200
    bl      .Lfragment
    cbnz    x0, .Lfail
    ldr     x9, [x19, #HTTPS_REQUEST_LEN]
    cmp     x9, #14
    b.ne    .Lfail
    ldr     x9, =model_deadline
    ldr     x9, [x9]
    cmp     x9, x20
    b.ne    .Lfail
    mov     x9, #30100
    cmp     x20, x9
    b.ne    .Lfail

    ldr     x0, =model_fragment_3
    mov     x1, #(model_fragment_3_end-model_fragment_3)
    mov     x2, #300
    bl      .Lfragment
    cbnz    x0, .Lfail
    ldr     x9, [x19, #HTTPS_REQUEST_LEN]
    cbnz    x9, .Lfail
    ldr     x9, [x19, #HTTPS_WIRE_LEN]
    cmp     x9, #1
    b.ne    .Lfail
    ldr     x9, =model_deadline
    ldr     x9, [x9]
    ldr     x10, =120300
    cmp     x9, x10
    b.ne    .Lfail
    ldr     x1, =model_pass
    ldr     x21, =model_exit_success
    b       .Lexit
.Lfail:
    ldr     x1, =model_fail
    ldr     x21, =model_exit_failure
    b       .Lexit
.Lfail_generation:
    ldr     x1, =model_generation_fail
    ldr     x21, =model_exit_failure
    b       .Lexit
.Lfail_tick:
    ldr     x1, =model_tick_fail
    ldr     x21, =model_exit_failure
    b       .Lexit
.Lfail_cursor:
    ldr     x1, =model_cursor_fail
    ldr     x21, =model_exit_failure
    b       .Lexit
.Lfail_tls:
    ldr     x1, =model_tls_fail
    ldr     x21, =model_exit_failure
    b       .Lexit
.Lfail_request:
    ldr     x1, =model_request_fail
    ldr     x21, =model_exit_failure
.Lexit:
    mov     x0, #4
    hlt     #0xf000
    mov     x0, #0x20
    mov     x1, x21
    hlt     #0xf000
    b       .

.Lfragment:
    str     x1, [x19, #HTTPS_RX_LEN]
    str     xzr, [x19, #HTTPS_RX_OFF]
    ldr     x9, =HTTPS_RX_BUFFER
    add     x9, x19, x9
    mov     x10, x1
1:  ldrb    w11, [x0], #1
    strb    w11, [x9], #1
    subs    x10, x10, #1
    b.ne    1b
    mov     x0, x19
    mov     x1, x2
    b       .Lhttps_process_rx

// The real assembler sees the same data events it gets after decryption.
k18_tls13_stream_feed:
    stp     w2, w2, [x3]
    str     x1, [x3, #K18_TLS13_STREAM_RESULT_RECORD]
    mov     x0, #K18_TLS13_STREAM_READY
    ret
k18_tls13_connection_input:
    mov     x9, x2
1:  ldrb    w10, [x1], #1
    strb    w10, [x3], #1
    subs    x9, x9, #1
    b.ne    1b
    mov     x1, x2
    mov     x2, #CONN_DATA
k18_tls13_stream_release:
    mov     x0, xzr
    ret
k18_tls13_connection_set_deadline:
    cmp     x1, x2
    b.ls    .Lfail
    ldr     x9, =model_deadline
    str     x1, [x9]
    mov     x0, xzr
    ret
k18_http_route:
    cmp     x1, #35
    b.ne    .Lfail
    ldr     x1, =model_response
    mov     x2, #1
    mov     x0, xzr
    ret
k18_tls13_connection_output:
    ldr     x9, =model_response
    cmp     x1, x9
    b.ne    .Lfail
    cmp     x2, #1
    b.ne    .Lfail
    mov     x0, xzr
    mov     x1, #1
    mov     x2, #CONN_WIRE
    ret

// Fail if the model unexpectedly enters a different boundary.
.global k18_net_service_init_ctx
.global k18_net_service_step_ctx
.global k18_net_service_connection_info_ctx
.global k18_net_service_receive_ctx
.global k18_net_service_send_ctx
.global k18_net_service_close_ctx
k18_rng_init:
k18_clock_frequency:
k18_clock_read:
k18_net_service_init:
k18_net_service_init_ctx:
k18_net_service_step:
k18_net_service_step_ctx:
k18_net_service_connection_info:
k18_net_service_connection_info_ctx:
k18_net_service_receive:
k18_net_service_receive_ctx:
k18_net_service_send:
k18_net_service_send_ctx:
k18_net_service_close:
k18_net_service_close_ctx:
k18_tls13_stream_init:
k18_tls13_connection_init:
k18_tls13_connection_tick:
k18_tls13_connection_shutdown:
write_qemu_line:
    b       .Lfail

.section .bss,"aw",%nobits
.balign 16
.global k18_net_service_state
k18_net_service_state: .zero K18_NET_SERVICE_STATE_BYTES

.section .rodata,"a"
model_fragment_1: .ascii "GET / "
model_fragment_2: .ascii "HTTP/1.1"
model_fragment_3: .ascii "\r\nHost: localhost\r\n\r\n"
model_fragment_3_end:
model_response: .byte 0
model_pass: .asciz "HTTPS_REQUEST_DEADLINE_PASS\n"
model_fail: .asciz "HTTPS_REQUEST_DEADLINE_FAIL\n"
model_generation_fail: .asciz "HTTPS_PEER_RESET_GENERATION_FAIL\n"
model_tick_fail: .asciz "HTTPS_PEER_RESET_TICK_FAIL\n"
model_cursor_fail: .asciz "HTTPS_PEER_RESET_CURSOR_FIELDS_FAIL\n"
model_tls_fail: .asciz "HTTPS_PEER_RESET_TLS_FAIL\n"
model_request_fail: .asciz "HTTPS_PEER_RESET_REQUEST_FAIL\n"
.balign 8
model_exit_success: .xword 0x20026, 0
model_exit_failure: .xword 0x20026, 1
k18_tls_ee_cert_flight:
k18_tls_p256_private_scalar_be:
k18_https_site_blob:

.bss
.balign 16
model_deadline: .zero 8
.balign 16
model_stack: .zero 4096
model_stack_top:
