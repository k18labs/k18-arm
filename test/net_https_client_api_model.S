// SPDX-License-Identifier: Apache-2.0
// Model caller-owned HTTPS state with real TLS parsing and a fixed test signer.
#include "../src/arm64/net_https_app.S"

.section .text.test_stubs,"ax"
.global k18_net_runtime_quiesce
k18_net_runtime_quiesce:
    ret

.section .rodata,"a"
#include "conn_vectors.inc"

.section .text.start,"ax"
.global _start
_start:
    msr     daifset, #15
    mov     w20, wzr
    ldr     x9, =direct_flight_len
    mov     x10, #K18_TLS13_STREAM_MAX_WIRE
    cmp     x9, x10
    b.hi    1f
    ldr     x0, =msg_vector
    b       finish_bad
1:
    ldr     x9, =client_stack_top
    mov     sp, x9
    ldr     x0, =state_a
    mov     x1, #1
    mov     x2, #100
    bl      init_client
    cbnz    x0, fail_init
    ldr     x9, =state_a
    load_const x10, HTTPS_SITE_DESC
    add     x11, x9, x10
    ldr     x12, [x11, #K18_HTTP_SITE_BASE]
    adr     x13, k18_https_site_blob
    cmp     x12, x13
    b.ne    fail_prepare_desc
    ldr     x12, [x11, #K18_HTTP_SITE_LENGTH]
    load_const x13, SITE_LEN
    cmp     x12, x13
    b.ne    fail_prepare_desc
    load_const x10, HTTPS_STREAM
    add     x11, x9, x10
    ldr     w12, [x11, #K18_TLS13_STREAM_MAGIC]
    load_const x13, K18_TLS13_STREAM_MAGIC_VALUE
    cmp     w12, w13
    b.ne    fail_prepare_desc
    ldr     x0, =state_b
    mov     x1, #2
    mov     x2, #100
    bl      init_client
    cbnz    x0, fail_init
    ldr     x9, =state_a
    load_const x10, HTTPS_STREAM
    add     x11, x9, x10
    ldr     x12, =state_b
    add     x13, x12, x10
    cmp     x11, x13
    b.eq    fail_context_alias
    load_const x10, HTTPS_CONN
    add     x11, x9, x10
    add     x13, x12, x10
    cmp     x11, x13
    b.eq    fail_context_alias

    // Feed A's ClientHello in two TCP-sized fragments.
    ldr     x0, =state_a
    ldr     x1, =ch
    mov     x2, #3
    mov     x3, #100
    bl      k18_https_client_input_ctx
    cbnz    x0, fail_fragment
    cbnz    x1, fail_fragment
    ldr     x0, =state_a
    ldr     x1, =ch+3
    ldr     x2, =ch_len
    sub     x2, x2, #3
    mov     x3, #101
    bl      k18_https_client_input_ctx
    cbz     x0, 2f
    ldr     x0, =msg_hello_status
    b       finish_bad
2:
    ldr     x9, =direct_flight_len
    cmp     x1, x9
    b.ne    fail_hello_length
    ldr     x0, =state_a
    ldr     x1, =ch
    mov     x2, #1
    mov     x3, #102
    bl      k18_https_client_input_ctx
    cmp     x0, #K18_HTTPS_CLIENT_BUSY
    b.ne    fail_backpressure
    ldr     x0, =state_a
    mov     x1, #1
    mov     x2, #102
    bl      k18_https_client_output_consume_ctx
    cbnz    x0, fail_ack
    cbz     x1, fail_ack
    // Invalid over-ack must not advance the retained output cursor.
    ldr     x9, =state_a
    ldr     x10, [x9, #HTTPS_WIRE_OFF]
    mov     x0, x9
    ldr     x11, [x9, #HTTPS_WIRE_LEN]
    sub     x1, x11, x10
    add     x1, x1, #1
    mov     x2, #102
    bl      k18_https_client_output_consume_ctx
    cmp     x0, #K18_HTTPS_CLIENT_ARGUMENT
    b.ne    fail_ack
    ldr     x9, =state_a
    ldr     x10, [x9, #HTTPS_WIRE_OFF]
    cmp     x10, #1
    b.ne    fail_ack
    // Drain the remaining bytes and compare with independently generated TLS.
    ldr     x9, =state_a
    ldr     x10, [x9, #HTTPS_WIRE_LEN]
    ldr     x11, [x9, #HTTPS_WIRE_OFF]
    sub     x1, x10, x11
    mov     x0, x9
    mov     x2, #103
    bl      k18_https_client_output_consume_ctx
    cbnz    x0, fail_ack
    ldr     x9, =state_a
    ldr     x10, [x9, #HTTPS_WIRE_LEN]
    cbnz    x10, fail_ack
    ldr     x0, =state_a
    load_const x9, HTTPS_WIRE
    add     x0, x0, x9
    ldr     x1, =direct_flight
    ldr     x2, =direct_flight_len
    bl      compare_bytes

    // B has independent TLS state and produces its own valid TLS flight.
    ldr     x0, =state_b
    ldr     x1, =ch
    ldr     x2, =ch_len
    mov     x3, #100
    bl      k18_https_client_input_ctx
    cbz     x0, 8f
    ldr     x0, =msg_client_b_status
    b       finish_bad
8:
    ldr     x9, =direct_flight_len
    cmp     x1, x9
    b.ne    fail_client_b_len
    ldr     x0, =state_b
    load_const x9, HTTPS_WIRE
    add     x0, x0, x9
    ldr     x1, =direct_flight
    ldr     x2, =direct_flight_len
    bl      compare_bytes
    ldr     x0, =state_b
    ldr     x9, [x0, #HTTPS_WIRE_LEN]
    ldr     x10, [x0, #HTTPS_WIRE_OFF]
    sub     x1, x9, x10
    mov     x2, #101
    bl      k18_https_client_output_consume_ctx
    cbz     x0, 9f
    ldr     x0, =msg_client_b_ack
    b       finish_bad
9:
    // Complete TLS independently, then exercise app data and the real router.
    ldr     x0, =state_a
    ldr     x1, =direct_finished
    ldr     x2, =direct_finished_len
    mov     x3, #104
    bl      k18_https_client_input_ctx
    cbnz    x0, fail_finished_a
    cbnz    x1, fail_finished_a
    ldr     x0, =state_b
    ldr     x1, =direct_finished
    ldr     x2, =direct_finished_len
    mov     x3, #104
    bl      k18_https_client_input_ctx
    cbnz    x0, fail_finished_b
    cbnz    x1, fail_finished_b
    ldr     x9, =state_a
    load_const x10, HTTPS_CONN
    add     x9, x9, x10
    ldr     w10, [x9, #C_STATE]
    cmp     w10, #C_ACTIVE
    b.ne    fail_finished_a
    ldr     x11, =state_b
    load_const x12, HTTPS_CONN
    add     x11, x11, x12
    ldr     w12, [x11, #C_STATE]
    cmp     w12, #C_ACTIVE
    b.ne    fail_finished_b
    cmp     x9, x11
    b.ne    14f
    ldr     x0, =msg_same_ptr
    b       finish_bad
14:
    ldr     x0, =state_a
    ldr     x1, =direct_api_http_a
    ldr     x2, =direct_api_http_a_len
    mov     x3, #105
    bl      k18_https_client_input_ctx
    cbnz    x0, fail_http_a
    cbnz    x1, fail_http_a
    ldr     x9, =state_a
    ldr     x10, [x9, #HTTPS_REQUEST_LEN]
    ldr     x11, =api_http_plain_request_len
    lsr     x11, x11, #1
    cmp     x10, x11
    b.eq    15f
    ldr     x0, =msg_http_partial
    b       finish_bad
15:
    ldr     x0, =state_a
    ldr     x1, =direct_api_http_b
    ldr     x2, =direct_api_http_b_len
    mov     x3, #106
    bl      k18_https_client_input_ctx
    cbnz    x0, fail_http_a
    ldr     x9, =direct_api_http_response_len
    cmp     x1, x9
    b.eq    16f
    ldr     x0, =msg_http_response_len
    b       finish_bad
16:
    ldr     x9, =state_a
    load_const x10, HTTPS_WIRE
    add     x0, x9, x10
    ldr     x1, =direct_api_http_response
    ldr     x2, =direct_api_http_response_len
    bl      compare_bytes
    ldr     x0, =state_a
    mov     x1, #7
    mov     x2, #107
    bl      k18_https_client_output_consume_ctx
    cbnz    x0, fail_http_a
    ldr     x9, =direct_api_http_response_len
    sub     x9, x9, #7
    cmp     x1, x9
    b.eq    17f
    ldr     x0, =msg_http_response_len
    b       finish_bad
17:
    // Process B while A still owns an unconsumed response suffix.
    ldr     x0, =state_b
    ldr     x1, =direct_api_http_a
    ldr     x2, =direct_api_http_a_len
    mov     x3, #105
    bl      k18_https_client_input_ctx
    cbnz    x0, fail_http_b
    ldr     x0, =state_b
    ldr     x1, =direct_api_http_b
    ldr     x2, =direct_api_http_b_len
    mov     x3, #106
    bl      k18_https_client_input_ctx
    cbnz    x0, fail_http_b
    ldr     x9, =direct_api_http_response_len
    cmp     x1, x9
    b.eq    18f
    ldr     x0, =msg_http_response_len
    b       finish_bad
18:
    ldr     x9, =state_b
    load_const x10, HTTPS_WIRE
    add     x0, x9, x10
    ldr     x1, =direct_api_http_response
    ldr     x2, =direct_api_http_response_len
    bl      compare_bytes
    ldr     x0, =state_a
    ldr     x1, =direct_api_http_response_len
    sub     x1, x1, #7
    mov     x2, #108
    bl      k18_https_client_output_consume_ctx
    cbnz    x0, fail_http_a
    cbnz    x1, fail_http_a
    ldr     x0, =state_b
    ldr     x1, =direct_api_http_response_len
    mov     x2, #108
    bl      k18_https_client_output_consume_ctx
    cbnz    x0, fail_http_b
    cbnz    x1, fail_http_b

    ldr     x0, =msg_pass
    b       finish
fail_init:
    ldr     x0, =msg_init
    b       finish_bad
fail_prepare_desc:
    ldr     x0, =msg_prepare_desc
    b       finish_bad
fail_context_alias:
    ldr     x0, =msg_context_alias
    b       finish_bad
fail_fragment:
    ldr     x0, =msg_fragment
    b       finish_bad
fail_hello_length:
    ldr     x0, =msg_hello_length
    b       finish_bad
fail_backpressure:
    ldr     x0, =msg_backpressure
    b       finish_bad
fail_ack:
    ldr     x0, =msg_ack
    b       finish_bad
fail_client_b:
    ldr     x0, =msg_client_b
    b       finish_bad
fail_client_b_len:
    ldr     x0, =msg_client_b_length
    b       finish_bad
fail_finished_a:
    ldr     x0, =msg_finished_a
    b       finish_bad
fail_finished_b:
    ldr     x0, =msg_finished_b
    b       finish_bad
fail_http_a:
    ldr     x0, =msg_http_a
    b       finish_bad
fail_http_b:
    ldr     x0, =msg_http_b
    b       finish_bad
fail_hello_status:
    ldr     x0, =msg_hello_status
    b       finish_bad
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

init_client:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x1, #1000
    bl      k18_https_client_prepare_ctx
    cbnz    x0, .Lclient_init_done
    cmp     x20, #2
    b.ne    1f
    mov     x0, x19
    mov     x1, x20
    mov     x2, #-1
    bl      k18_https_client_start_ctx
    cmp     x0, #K18_HTTPS_CLIENT_ARGUMENT
    b.eq    1f
    mov     x0, #1
    b       .Lclient_init_done
1:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      k18_https_client_start_ctx
.Lclient_init_done:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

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
fail_compare:
    ldr     x0, =msg_compare
    b       finish_bad


// Deterministic entropy for this isolated model only.
.global k18_random_bytes
k18_random_bytes:
    cmp     x1, #64
    b.ne    .Lrng_bad
    mov     x9, xzr
1:  strb    w9, [x0, x9]
    add     x9, x9, #1
    cmp     x9, #64
    b.lo    1b
    mov     x0, xzr
    ret
.Lrng_bad:
    mov     x0, #1
    ret

// For the exact generated test ClientHello, return host-verified raw r||s.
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

// Product-only imports must remain unreachable in this byte API model.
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
    b       fail_client_b

.section .rodata,"a"
msg_pass: .asciz "HTTPS_CLIENT_API_PASS\n"
msg_init: .asciz "HTTPS_CLIENT_API_FAIL_INIT\n"
msg_prepare_desc: .asciz "HTTPS_CLIENT_API_FAIL_PREPARE_DESC\n"
msg_context_alias: .asciz "HTTPS_CLIENT_API_FAIL_CONTEXT_ALIAS\n"
msg_fragment: .asciz "HTTPS_CLIENT_API_FAIL_FRAGMENT\n"
msg_hello_status: .asciz "HTTPS_CLIENT_API_FAIL_HELLO_STATUS\n"
msg_hello_length: .asciz "HTTPS_CLIENT_API_FAIL_HELLO_LENGTH\n"
msg_vector: .asciz "HTTPS_CLIENT_API_FAIL_VECTOR_TOO_SMALL\n"
msg_backpressure: .asciz "HTTPS_CLIENT_API_FAIL_BACKPRESSURE\n"
msg_ack: .asciz "HTTPS_CLIENT_API_FAIL_ACK\n"
msg_client_b: .asciz "HTTPS_CLIENT_API_FAIL_CLIENT_B\n"
msg_client_b_status: .asciz "HTTPS_CLIENT_API_FAIL_CLIENT_B_STATUS\n"
msg_client_b_length: .asciz "HTTPS_CLIENT_API_FAIL_CLIENT_B_LENGTH\n"
msg_client_b_ack: .asciz "HTTPS_CLIENT_API_FAIL_CLIENT_B_ACK\n"
msg_compare: .asciz "HTTPS_CLIENT_API_FAIL_WIRE_COMPARE\n"
msg_a_wire_not_empty: .asciz "HTTPS_CLIENT_API_FAIL_A_WIRE\n"
msg_a_state: .asciz "HTTPS_CLIENT_API_FAIL_A_STATE\n"
msg_b_state: .asciz "HTTPS_CLIENT_API_FAIL_B_STATE\n"
msg_same_ptr: .asciz "HTTPS_CLIENT_API_FAIL_ALIAS\n"
msg_finished_a: .asciz "HTTPS_CLIENT_API_FAIL_FINISHED_A\n"
msg_finished_b: .asciz "HTTPS_CLIENT_API_FAIL_FINISHED_B\n"
msg_http_a: .asciz "HTTPS_CLIENT_API_FAIL_HTTP_A\n"
msg_http_b: .asciz "HTTPS_CLIENT_API_FAIL_HTTP_B\n"
msg_http_partial: .asciz "HTTPS_CLIENT_API_FAIL_HTTP_PARTIAL\n"
msg_http_response_len: .asciz "HTTPS_CLIENT_API_FAIL_HTTP_RESPONSE_LENGTH\n"
.balign 8
exit_success: .xword 0x20026, 0
exit_failure: .xword 0x20026, 1
.balign 16
.section .bss,"aw",%nobits
.balign 16
.global k18_net_service_state
k18_net_service_state: .skip K18_NET_SERVICE_STATE_BYTES
.balign 16
state_a: .skip K18_HTTPS_STATE_BYTES
.balign 16
state_b: .skip K18_HTTPS_STATE_BYTES
.balign 16
test_stack_guard: .skip (CONN_STACK+8192)
.balign 16
client_stack: .skip CONN_STACK
client_stack_top:
