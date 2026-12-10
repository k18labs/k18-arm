// SPDX-License-Identifier: Apache-2.0
// Interleave two caller-owned TCP/TLS workers through a complete HTTPS request.
#include "net_https_worker_abi.inc"

.section .text.test_stubs,"ax"
.global k18_net_runtime_quiesce
k18_net_runtime_quiesce:
    ret

.macro STEP_A frame, length, tick
    ldr     x0, =worker_a
    ldr     x1, =https_a
    ldr     x2, =\frame
    ldr     x3, =\length
    mov     x4, #\tick
    mov     x5, #1
    ldr     x6, =out_a
    mov     x7, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_https_worker_step
    cbnz    x0, fail_step_a
.endm
.macro STEP_B frame, length, tick
    ldr     x0, =worker_b
    ldr     x1, =https_b
    ldr     x2, =\frame
    ldr     x3, =\length
    mov     x4, #\tick
    mov     w9, #\tick
    ldr     x10, =last_step_tick
    str     w9, [x10]
    mov     x5, #2
    ldr     x6, =out_b
    mov     x7, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_https_worker_step
    ldr     x9, =last_step_status
    str     w0, [x9]
    cbnz    x0, fail_step_b
.endm
.macro ASSERT_FLIGHT_A offset, total
    mov     x9, #\offset
    cmp     x1, #54
    b.ls    fail_flight_len
    sub     x10, x1, #54
    cmp     x10, #1024
    b.hi    fail_flight_len
    add     x11, x9, x10
    ldr     x12, =\total
    cmp     x11, x12
    b.hi    fail_flight_len
    cmp     x0, #K18_HTTPS_WORKER_OK
    b.ne    fail_flight_len
    ldr     x13, =out_a
    add     x0, x13, #54
    adr     x1, direct_flight
    add     x1, x1, x9
    mov     x2, x10
    bl      compare_bytes
.endm
.macro ASSERT_FLIGHT_B offset, total
    mov     x9, #\offset
    cmp     x1, #54
    b.ls    fail_flight_len
    sub     x10, x1, #54
    cmp     x10, #1024
    b.hi    fail_flight_len
    add     x11, x9, x10
    ldr     x12, =\total
    cmp     x11, x12
    b.hi    fail_flight_len
    cmp     x0, #K18_HTTPS_WORKER_OK
    b.ne    fail_flight_len
    ldr     x13, =out_b
    add     x0, x13, #54
    adr     x1, direct_flight
    add     x1, x1, x9
    mov     x2, x10
    bl      compare_bytes
.endm
.macro ASSERT_RESPONSE_A
    cmp     x1, #54
    b.ls    fail_response_len
    sub     x10, x1, #54
    ldr     x11, =direct_api_http_response_len
    cmp     x10, x11
    b.ne    fail_response_len
    ldr     x9, =out_a
    add     x0, x9, #54
    adr     x1, direct_api_http_response
    mov     x2, x10
    bl      compare_bytes
.endm
.macro ASSERT_RESPONSE_B
    cmp     x1, #54
    b.ls    fail_response_len
    sub     x10, x1, #54
    ldr     x11, =direct_api_http_response_len
    cmp     x10, x11
    b.ne    fail_response_len
    ldr     x9, =out_b
    add     x0, x9, #54
    adr     x1, direct_api_http_response
    mov     x2, x10
    bl      compare_bytes
.endm

.section .text.start,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    ldr     x9, =test_stack_top
    mov     sp, x9
    ldr     x0, =worker_a
    mov     x1, #54321
    ldr     x2, =0x11223344
    bl      init_worker
    cbnz    x0, fail_worker_init
    ldr     x0, =worker_b
    mov     x1, #54322
    ldr     x2, =0x55667788
    bl      init_worker
    cbnz    x0, fail_worker_init
    ldr     x0, =https_a
    mov     x1, #1
    bl      k18_https_client_prepare_ctx
    cbnz    x0, fail_https_init
    ldr     x0, =https_b
    mov     x1, #1
    bl      k18_https_client_prepare_ctx
    cbnz    x0, fail_https_init
    ldr     x9, =test_stack
    ldr     x10, =0x4b3138535441434b
    str     x10, [x9]
    ldr     x9, =https_a
    ldr     x10, =HTTPS_TICK_HZ_VALUE
    ldr     x11, [x9, x10]
    cbz     x11, fail_https_init
    ldr     x9, =https_b
    ldr     x11, [x9, x10]
    cbz     x11, fail_https_init

    // Open two independent TCP connections before interleaving TLS.
    STEP_A syn_a, syn_a_len, 10
    cmp     x1, #54
    b.ne    fail_syn
    STEP_B syn_b, syn_b_len, 10
    cmp     x1, #54
    b.ne    fail_syn
    STEP_A ack_a, ack_a_len, 11
    cbnz    x1, fail_tcp_ack
    STEP_B ack_b, ack_b_len, 11
    cbnz    x1, fail_tcp_ack

    // Each ClientHello produces the first 1024-byte (or shorter) TLS flight
    // segment. Verify exact TLS bytes, not merely the frame/status marker.
    STEP_A frame_ch_a, frame_ch_a_len, 20
    ASSERT_FLIGHT_A 0, direct_flight_len
    ldr     x9, =test_stack
    ldr     x10, [x9]
    ldr     x11, =0x4b3138535441434b
    cmp     x10, x11
    b.ne    fail_stack_guard
    ldr     x9, =https_a
    ldr     x10, =HTTPS_TICK_HZ_VALUE
    ldr     x11, [x9, x10]
    cmp     x11, #1
    b.ne    fail_https_context_guard
    ldr     x9, =https_b
    ldr     x11, [x9, x10]
    cmp     x11, #1
    b.ne    fail_https_context_guard
    STEP_B frame_ch_b, frame_ch_b_len, 20
    ASSERT_FLIGHT_B 0, direct_flight_len

    // Interleave all remaining server-flight segments, acknowledging the
    // previous TCP segment before each worker queues the next TLS suffix.
#include "flight_steps.inc"

    // Finish both handshakes, then leave A with only half an HTTP request
    // while B completes and receives its encrypted response.
    STEP_A finished_a, finished_a_len, 30
    cmp     x1, #54
    b.ne    fail_finished
    STEP_B finished_b, finished_b_len, 30
    cmp     x1, #54
    b.ne    fail_finished
    STEP_A http_a_a, http_a_a_len, 31
    cmp     x1, #54
    b.ne    fail_http_partial
    STEP_B http_a_b, http_a_b_len, 31
    cmp     x1, #54
    b.ne    fail_http_partial
    STEP_B http_b_b, http_b_b_len, 32
    ASSERT_RESPONSE_B
    STEP_A http_b_a, http_b_a_len, 32
    ASSERT_RESPONSE_A

    // A peer close_notify schedules a server close_notify. Its disposition is
    // surfaced only after those TLS bytes enter TCP, and FIN stays blocked
    // until the peer acknowledges the alert segment.
    STEP_A close_a, close_a_len, 33
    cmp     x1, #78
    b.ne    fail_close_wire
    cmp     x2, #HTTPS_AFTER_TCP_CLOSE
    b.ne    fail_close_disposition
    ldr     x0, =worker_a
    mov     x1, #33
    ldr     x2, =out_a
    mov     x3, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_close
    cmp     x0, #K18_NET_WORKER_BUSY
    b.ne    fail_premature_fin
    cbnz    x1, fail_premature_fin
    STEP_A ack_close_a, ack_close_a_len, 34
    ldr     x0, =worker_a
    mov     x1, #34
    ldr     x2, =out_a
    mov     x3, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_close
    cbnz    x0, fail_fin_after_ack
    cmp     x1, #54
    b.ne    fail_fin_after_ack
    ldr     x10, =out_a
    ldrb    w9, [x10, #47]
    cmp     w9, #0x11
    b.ne    fail_fin_after_ack

    // A post-handshake handshake record is an authenticated protocol error;
    // its fatal alert also drains before the bounded TCP close emits FIN.
    STEP_B unexpected_b, unexpected_b_len, 33
    cmp     x1, #78
    b.ne    fail_fatal_wire
    cmp     x2, #HTTPS_AFTER_FATAL
    b.ne    fail_fatal_disposition_detail
    ldr     x0, =worker_b
    mov     x1, #33
    ldr     x2, =out_b
    mov     x3, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_close
    cmp     x0, #K18_NET_WORKER_BUSY
    b.ne    fail_premature_fin
    cbnz    x1, fail_premature_fin
    STEP_B ack_alert_b, ack_alert_b_len, 34
    ldr     x0, =worker_b
    mov     x1, #34
    ldr     x2, =out_b
    mov     x3, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_close
    cbnz    x0, fail_fin_after_ack
    cmp     x1, #54
    b.ne    fail_fin_after_ack
    ldr     x10, =out_b
    ldrb    w9, [x10, #47]
    cmp     w9, #0x11
    b.ne    fail_fin_after_ack

    ldr     x0, =msg_pass
    b       finish

init_worker:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    ldr     x9, =K18_NET_WORKER_MAGIC
    str     x9, [x19, #K18_NET_WORKER_ST_MAGIC]
    mov     w9, #K18_NET_WORKER_VERSION
    str     w9, [x19, #K18_NET_WORKER_ST_VERSION]
    mov     w9, #4
    strb    w9, [x19, #K18_NET_WORKER_ST_FAMILY]
    mov     w9, #443
    strh    w9, [x19, #K18_NET_WORKER_ST_LOCAL_PORT]
    strh    w20, [x19, #K18_NET_WORKER_ST_PEER_PORT]
    mov     w9, #1500
    strh    w9, [x19, #K18_NET_WORKER_ST_MTU]
    mov     w9, #1
    str     w9, [x19, #K18_NET_WORKER_ST_TICK_HZ]
    str     w21, [x19, #K18_NET_WORKER_ST_ISS]
    mov     w9, #2
    strb    w9, [x19, #K18_NET_WORKER_ST_LOCAL_MAC]
    mov     w9, #1
    strb    w9, [x19, #K18_NET_WORKER_ST_LOCAL_MAC + 5]
    mov     w9, #2
    strb    w9, [x19, #K18_NET_WORKER_ST_PEER_MAC]
    strb    w9, [x19, #K18_NET_WORKER_ST_PEER_MAC + 5]
    mov     w9, #192
    strb    w9, [x19, #K18_NET_WORKER_ST_LOCAL_IP]
    strb    w9, [x19, #K18_NET_WORKER_ST_PEER_IP]
    mov     w9, #2
    strb    w9, [x19, #K18_NET_WORKER_ST_LOCAL_IP + 2]
    strb    w9, [x19, #K18_NET_WORKER_ST_PEER_IP + 2]
    mov     w9, #1
    strb    w9, [x19, #K18_NET_WORKER_ST_LOCAL_IP + 3]
    mov     w9, #2
    strb    w9, [x19, #K18_NET_WORKER_ST_PEER_IP + 3]
    mov     x0, x19
    bl      k18_net_service_worker_init
    ldp     x19, x20, [sp, #16]
    ldr     x21, [sp, #32]
    ldp     x29, x30, [sp], #48
    ret

// Caller macros keep two clients' TCP/TLS state disjoint at every turn.
compare_bytes:
    mov     x9, xzr
1:  cmp     x9, x2
    b.hs    2f
    ldrb    w10, [x0, x9]
    ldrb    w11, [x1, x9]
    cmp     w10, w11
    b.ne    fail_compare
    add     x9, x9, #1
    b       1b
2:  ret

// Test-only entropy and signer. TLS records remain production implementation.
.global k18_random_bytes
k18_random_bytes:
    cmp     x1, #64
    b.ne    fail_tls
    mov     x9, xzr
1:  strb    w9, [x0, x9]
    add     x9, x9, #1
    cmp     x9, #64
    b.lo    1b
    mov     x0, xzr
    ret
.global __wrap_k18_p256_sign_hash
__wrap_k18_p256_sign_hash:
    adr     x9, direct_sign_raw
    mov     x10, #64
1:  ldrb    w11, [x9], #1
    strb    w11, [x2], #1
    subs    x10, x10, #1
    b.ne    1b
    mov     x0, xzr
    ret

// Product loop is not entered in this test; fail if accidentally called.
.global k18_rng_init, k18_clock_frequency, k18_clock_read
.global k18_net_service_init_ctx, k18_net_service_step_ctx
.global k18_net_service_connection_info_ctx, k18_net_service_receive_ctx
.global k18_net_service_send_ctx, k18_net_service_close_ctx
.global k18_net_service_init, k18_net_service_step
.global k18_net_service_connection_info, k18_net_service_receive
.global k18_net_service_send, k18_net_service_close, write_qemu_line
k18_rng_init:
k18_clock_frequency:
k18_clock_read:
k18_net_service_init_ctx:
k18_net_service_step_ctx:
k18_net_service_connection_info_ctx:
k18_net_service_receive_ctx:
k18_net_service_send_ctx:
k18_net_service_close_ctx:
k18_net_service_init:
k18_net_service_step:
k18_net_service_connection_info:
k18_net_service_receive:
k18_net_service_send:
k18_net_service_close:
write_qemu_line:
    b       fail_unexpected

fail_worker_init: ldr x0, =msg_worker_init; b finish_bad
fail_https_init: ldr x0, =msg_https_init; b finish_bad
fail_syn: ldr x0, =msg_syn; b finish_bad
fail_tcp_ack: ldr x0, =msg_ack; b finish_bad
fail_finished: ldr x0, =msg_finished; b finish_bad
fail_http_partial: ldr x0, =msg_http_partial; b finish_bad
fail_close_wire: ldr x0, =msg_close_wire; b finish_bad
fail_close_disposition: ldr x0, =msg_close_disposition; b finish_bad
fail_fatal_wire: ldr x0, =msg_fatal_wire; b finish_bad
fail_fatal_disposition: ldr x0, =msg_fatal_disposition; b finish_bad
fail_fatal_disposition_detail:
    cmp     x2, #HTTPS_AFTER_TCP_CLOSE
    b.eq    fail_fatal_disposition_close
    ldr     x0, =msg_fatal_disposition_none
    b       finish_bad
fail_fatal_disposition_close:
    ldr     x0, =msg_fatal_disposition_close
    b       finish_bad
fail_premature_fin: ldr x0, =msg_premature_fin; b finish_bad
fail_fin_after_ack: ldr x0, =msg_fin_after_ack; b finish_bad
fail_output_alias: ldr x0, =msg_output_alias; b finish_bad
fail_stack_guard: ldr x0, =msg_stack_guard; b finish_bad
fail_https_context_guard: ldr x0, =msg_https_context_guard; b finish_bad
fail_step_a: ldr x0, =msg_step_a; b finish_bad
fail_step_b:
    ldr     x9, =last_step_tick
    ldr     w9, [x9]
    cmp     w9, #10
    b.eq    fail_step_b_syn
    cmp     w9, #11
    b.eq    fail_step_b_ack
    cmp     w9, #20
    b.eq    fail_step_b_hello
    cmp     w9, #21
    b.eq    fail_step_b_flight
    cmp     w9, #30
    b.eq    fail_step_b_finished
    cmp     w9, #31
    b.eq    fail_step_b_http_first
    b       fail_step_b_http_second
fail_step_b_syn: ldr x0, =msg_step_b_syn; b finish_bad
fail_step_b_ack: ldr x0, =msg_step_b_ack; b finish_bad
fail_step_b_hello:
    ldr     x9, =last_step_status
    ldr     w9, [x9]
    cmp     w9, #K18_HTTPS_WORKER_BUSY
    b.eq    fail_step_b_hello_busy
    cmp     w9, #K18_HTTPS_WORKER_TCP
    b.eq    fail_step_b_hello_tcp
    cmp     w9, #K18_HTTPS_WORKER_TLS
    b.eq    fail_step_b_hello_tls
    b       fail_step_b_hello_state
fail_step_b_hello_busy: ldr x0, =msg_step_b_hello_busy; b finish_bad
fail_step_b_hello_tcp: ldr x0, =msg_step_b_hello_tcp; b finish_bad
fail_step_b_hello_tls: ldr x0, =msg_step_b_hello_tls; b finish_bad
fail_step_b_hello_state: ldr x0, =msg_step_b_hello_state; b finish_bad
fail_step_b_flight: ldr x0, =msg_step_b_flight; b finish_bad
fail_step_b_finished: ldr x0, =msg_step_b_finished; b finish_bad
fail_step_b_http_first: ldr x0, =msg_step_b_http_first; b finish_bad
fail_step_b_http_second: ldr x0, =msg_step_b_http_second; b finish_bad
fail_flight_len: ldr x0, =msg_flight_len; b finish_bad
fail_response_len: ldr x0, =msg_response_len; b finish_bad
fail_compare: ldr x0, =msg_compare; b finish_bad
fail_tls: ldr x0, =msg_tls; b finish_bad
fail_unexpected: ldr x0, =msg_unexpected; b finish_bad
finish_bad:
    mov     w20, #1
    b       finish
finish:
    mov     x1, x0
    mov     x0, #4
    hlt     #0xf000
    mov     x0, #0x20
    ldr     x1, =exit_success
    cbz     w20, 1f
    ldr     x1, =exit_failure
1:  hlt     #0xf000
    b       .

.section .rodata,"a"
#include "conn_vectors.inc"
#include "https_tcp_vectors.inc"
#include "worker_vectors.inc"
msg_pass: .asciz "HTTPS_WORKER_MODEL_PASS\n"
msg_worker_init: .asciz "HTTPS_WORKER_MODEL_FAIL worker-init\n"
msg_https_init: .asciz "HTTPS_WORKER_MODEL_FAIL https-init\n"
msg_syn: .asciz "HTTPS_WORKER_MODEL_FAIL syn\n"
msg_ack: .asciz "HTTPS_WORKER_MODEL_FAIL tcp-ack\n"
msg_finished: .asciz "HTTPS_WORKER_MODEL_FAIL finished\n"
msg_http_partial: .asciz "HTTPS_WORKER_MODEL_FAIL http-partial\n"
msg_close_wire: .asciz "HTTPS_WORKER_MODEL_FAIL close-wire\n"
msg_close_disposition: .asciz "HTTPS_WORKER_MODEL_FAIL close-disposition\n"
msg_fatal_wire: .asciz "HTTPS_WORKER_MODEL_FAIL fatal-wire\n"
msg_fatal_disposition: .asciz "HTTPS_WORKER_MODEL_FAIL fatal-disposition\n"
msg_fatal_disposition_none: .asciz "HTTPS_WORKER_MODEL_FAIL fatal-disposition-none\n"
msg_fatal_disposition_close: .asciz "HTTPS_WORKER_MODEL_FAIL fatal-disposition-close\n"
msg_premature_fin: .asciz "HTTPS_WORKER_MODEL_FAIL premature-fin\n"
msg_fin_after_ack: .asciz "HTTPS_WORKER_MODEL_FAIL fin-after-ack\n"
msg_output_alias: .asciz "HTTPS_WORKER_MODEL_FAIL output-alias\n"
msg_stack_guard: .asciz "HTTPS_WORKER_MODEL_FAIL stack-guard\n"
msg_https_context_guard: .asciz "HTTPS_WORKER_MODEL_FAIL https-context-guard\n"
msg_step_a: .asciz "HTTPS_WORKER_MODEL_FAIL step-a\n"
msg_step_b_syn: .asciz "HTTPS_WORKER_MODEL_FAIL step-b-syn\n"
msg_step_b_ack: .asciz "HTTPS_WORKER_MODEL_FAIL step-b-ack\n"
msg_step_b_hello_busy: .asciz "HTTPS_WORKER_MODEL_FAIL step-b-hello-busy\n"
msg_step_b_hello_tcp: .asciz "HTTPS_WORKER_MODEL_FAIL step-b-hello-tcp\n"
msg_step_b_hello_tls: .asciz "HTTPS_WORKER_MODEL_FAIL step-b-hello-tls\n"
msg_step_b_hello_state: .asciz "HTTPS_WORKER_MODEL_FAIL step-b-hello-state\n"
msg_step_b_flight: .asciz "HTTPS_WORKER_MODEL_FAIL step-b-flight\n"
msg_step_b_finished: .asciz "HTTPS_WORKER_MODEL_FAIL step-b-finished\n"
msg_step_b_http_first: .asciz "HTTPS_WORKER_MODEL_FAIL step-b-http-first\n"
msg_step_b_http_second: .asciz "HTTPS_WORKER_MODEL_FAIL step-b-http-second\n"
msg_flight_len: .asciz "HTTPS_WORKER_MODEL_FAIL flight-length\n"
msg_response_len: .asciz "HTTPS_WORKER_MODEL_FAIL response-length\n"
msg_compare: .asciz "HTTPS_WORKER_MODEL_FAIL bytes\n"
msg_tls: .asciz "HTTPS_WORKER_MODEL_FAIL tls\n"
msg_unexpected: .asciz "HTTPS_WORKER_MODEL_FAIL unexpected-product-call\n"
exit_success: .xword 0x20026, 0
exit_failure: .xword 0x20023, 1

.section .bss,"aw",%nobits
.balign 16
worker_a: .zero K18_NET_WORKER_STATE_BYTES
.balign 16
worker_b: .zero K18_NET_WORKER_STATE_BYTES
.balign 16
https_a: .zero K18_HTTPS_STATE_BYTES
.balign 16
https_b: .zero K18_HTTPS_STATE_BYTES
.balign 16
out_a: .zero K18_NET_WORKER_MAX_FRAME
.balign 16
out_b: .zero K18_NET_WORKER_MAX_FRAME
.balign 16
.global k18_net_service_state
k18_net_service_state: .zero K18_NET_SERVICE_STATE_BYTES
.balign 16
k18_net_service_ipv6_state: .zero 4096
.balign 16
k18_net_runtime_state: .zero 4096
.balign 16
test_stack: .zero 65536
test_stack_top:
.balign 8
last_step_tick: .word 0
last_step_status: .word 0

.section .note.GNU-stack,"",%progbits
