// SPDX-License-Identifier: Apache-2.0
#include "tls13_connection.inc"
#include "tls13_server_abi.inc"
#include "tls13_schedule_abi.inc"
#include "tls13_application_keys_abi.inc"
#include "tls13_flight.inc"
#include "tls13_record_aead_abi.inc"
.if CONN_STACK < K18_TLS13_AEAD_STACK+96
.error "TLS connection stack must include the nested record operation"
.endif

.section .text.tls13_connection,"ax"
.balign 4
.macro apart a, end_a, b, end_b, fail
    cmp     \a, \end_b
    b.hs    1f
    cmp     \b, \end_a
    b.lo    \fail
1:
.endm
// Do this before touching the caller's context or the nested stack reservation.
.macro check_ctx
    cbz     x0, .Largument
    tst     x0, #15
    b.ne    .Largument
    adds    x12, x0, #CONN_BYTES
    b.cs    .Largument
    mov     x13, sp
    subs    x14, x13, #CONN_STACK
    b.lo    .Largument
    apart   x0, x12, x14, x13, .Largument
.endm
.macro span ptr, count, end
    mov     \end, \ptr
    cbz     \count, 2f
    cbz     \ptr, .Largument
    adds    \end, \ptr, \count
    b.cs    .Largument
    apart   \ptr, \end, x0, x12, .Largument
    apart   \ptr, \end, x14, x13, .Largument
2:
.endm
.macro save
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
.endm
.macro api name
    .global k18_tls13_connection_\name
    .type k18_tls13_connection_\name,%function
k18_tls13_connection_\name:
.endm

api init
    check_ctx
    cmp     x2, #20
    b.lo    .Largument
    mov     x9, #(49152+34)
    cmp     x2, x9
    b.hi    .Largument
    cbz     x4, .Largument
    mov     x7, #32
    span    x1, x2, x10
    span    x3, x7, x11
    apart   x1, x10, x3, x11, .Largument
    save
    mov     x19, x0
    mov     x25, xzr
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x1, #CONN_BYTES
    bl      .Lzero
    stp     x20, x21, [x19, #C_ID]
    str     x22, [x19, #C_SCALAR]
    str     x23, [x19, #C_DEADLINE]
    add     x0, x19, #C_TRACE
    add     x1, x19, #C_TRACE_BUF
    mov     x2, #K18_TLS13_TRANSCRIPT_MAX
    bl      k18_tls13_transcript_init
    cbnz    x0, .Lfatal_crypto
    mov     w9, #C_EXPECT_HELLO
    str     w9, [x19, #C_STATE]
    b       .Lnone

api close
    check_ctx
    save
    mov     x19, x0
    b       .Lclosed

api tick
    check_ctx
    save
    mov     x19, x0
    mov     x25, xzr
    ldr     w9, [x19, #C_STATE]
    cbz     w9, .Ldead
    ldr     x9, [x19, #C_DEADLINE]
    cmp     x1, x9
    b.hs    .Ltimeout
    b       .Lnone

// Replace the exclusive absolute deadline without changing the connection
// epoch. A caller cannot revive an already-expired context.
api set_deadline
    check_ctx
    save
    mov     x19, x0
    mov     x20, x1                 // new absolute deadline
    mov     x21, x2                 // current monotonic tick
    ldr     w9, [x19, #C_STATE]
    cbz     w9, .Ldeadline_state
    cmp     w9, #C_RETRY_CLOSED
    b.hi    .Ldeadline_state
    ldr     x10, [x19, #C_DEADLINE]
    cmp     x21, x10
    b.hs    .Ltimeout
    cmp     x20, x21
    b.ls    .Ldeadline_argument
    str     x20, [x19, #C_DEADLINE]
    b       .Lnone
.Ldeadline_argument:
    mov     x0, #CONN_ARGUMENT
    mov     x1, #0
    mov     x2, #0
    b       .Lreturn
.Ldeadline_state:
    mov     x0, #CONN_STATE
    mov     x1, #0
    mov     x2, #0
    b       .Lreturn

api shutdown
    mov     x5, x3
    mov     x4, x2
    mov     x3, x1
    adr     x1, .Lclose_notify
    mov     x2, #2
    mov     w6, #2
    b       .Lio
api output
    mov     w6, #1
    b       .Lio
api input
    mov     w6, #0
.Lio:
    check_ctx
    span    x1, x2, x10
    span    x3, x4, x11
    cbz     x2, 1f
    cbz     x4, 1f
    apart   x1, x10, x3, x11, .Largument
1:  ldr     x7, [x0, #C_ID]
    cbz     x7, 3f
    ldr     x8, [x0, #C_ID_LEN]
    add     x8, x7, x8
    ldr     x15, [x0, #C_SCALAR]
    add     x16, x15, #32
    cbz     x2, 2f
    apart   x1, x10, x7, x8, .Largument
    apart   x1, x10, x15, x16, .Largument
2:  cbz     x4, 3f
    apart   x3, x11, x7, x8, .Largument
    apart   x3, x11, x15, x16, .Largument
3:  save
    mov     x19, x0
    mov     x25, xzr
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    ldr     w24, [x19, #C_STATE]
    cbz     w24, .Ldead
    ldr     x9, [x19, #C_DEADLINE]
    cmp     x5, x9
    b.hs    .Ltimeout
    cbz     w6, .Lreceive
    cmp     w24, #C_RETRY_CLOSED
    b.eq    .Lretry_shutdown
    cmp     w24, #C_ACTIVE
    b.eq    .Lcan_send
    cmp     w24, #C_PEER_CLOSED
    b.eq    .Lcan_send
    cmp     w24, #C_PREAUTH_CLOSED
    ccmp    w6, #2, #0, eq
    b.ne    .Lfatal_state
.Lcan_send:
    add     x0, x19, #C_APP_TX
    mov     w25, w6
    mov     x5, #23
    cmp     w25, #2
    b.ne    4f
    mov     x5, #21
4:
    mov     x6, #0
    bl      k18_tls13_record_seal
    cbnz    x0, .Lrecord_failure
    cmp     w25, #2
    b.ne    5f
    mov     x25, x1
.Lfinish_shutdown:
    mov     x0, x19
    mov     x1, #CONN_BYTES
    bl      .Lzero
    mov     x0, #0
    mov     x1, x25
5:
    mov     x2, #CONN_WIRE
    b       .Lreturn

.Lretry_shutdown:
    cmp     w6, #2
    b.ne    .Lfatal_state
    cmp     x23, #7
    b.lo    .Lfatal_limit
    mov     x0, x22
    adr     x1, .Lplaintext_close_notify
    mov     x2, #7
    bl      .Lcopy
    mov     x25, #7
    b       .Lfinish_shutdown

.Lreceive:
    // RFC 9846 section 6.1 discards subsequent records after peer closure.
    cmp     w24, #C_PEER_CLOSED
    b.hs    .Lnone
    cmp     w24, #C_ACTIVE
    b.eq    .Lprotected
    ldr     x9, [x19, #C_RECORDS]
    cmp     x9, #CONN_MAX_HANDSHAKE_RECORDS
    b.hs    .Lfatal_limit
    add     x9, x9, #1
    str     x9, [x19, #C_RECORDS]
    cmp     x21, #5
    b.lo    .Lfatal_protocol
    ldrb    w9, [x20]
    cmp     w9, #20
    b.ne    .Lhandshake_record
    // Compatibility CCS is permitted after a complete first ClientHello.
    cmp     w24, #C_EXPECT_HELLO
    b.eq    .Lfatal_protocol
    cmp     x21, #6
    b.ne    .Lfatal_protocol
    ldrb    w9, [x20, #3]
    ldrb    w10, [x20, #4]
    ldrb    w11, [x20, #5]
    cbnz    w9, .Lfatal_protocol
    cmp     w10, #1
    ccmp    w11, #1, #0, eq
    b.ne    .Lfatal_protocol
    b       .Lnone
.Lhandshake_record:
    cmp     w24, #C_EXPECT_FIN
    b.eq    .Lprotected
    cmp     w9, #21
    b.eq    .Lretry_alert
    ldr     w10, [x19, #C_CANCELED]
    cbnz    w10, .Lfatal_protocol
    cmp     w9, #22
    b.ne    .Lfatal_protocol
    // RFC 9846 section 5.1 requires ignoring the plaintext legacy version.
    ldrb    w9, [x20, #3]
    ldrb    w10, [x20, #4]
    orr     w9, w10, w9, lsl #8
    cbz     w9, .Lfatal_protocol
    cmp     w9, #16384
    b.hi    .Lfatal_limit
    sub     x21, x21, #5
    cmp     x21, x9
    b.ne    .Lfatal_protocol
    add     x20, x20, #5
    add     x26, x19, #C_WORK
    ldr     x25, [x19, #C_USED]
    add     x27, x25, x21
    mov     x9, #(K18_TLS13_MAX_CLIENT_HELLO+4)
    cmp     x27, x9
    b.hi    .Lfatal_limit
    add     x0, x26, x25
    mov     x1, x20
    mov     x2, x21
    bl      .Lcopy
    str     x27, [x19, #C_USED]
    cmp     x27, #4
    b.lo    .Lnone
    ldr     w10, [x26]
    rev     w10, w10
    lsr     w11, w10, #24
    cmp     w11, #1
    b.ne    .Lfatal_protocol
    and     w10, w10, #0xffffff
    cmp     w10, #K18_TLS13_MAX_CLIENT_HELLO
    b.hi    .Lfatal_limit
    add     w10, w10, #4
    cmp     x27, x10
    b.lo    .Lnone
    b.ne    .Lfatal_protocol
    str     xzr, [x19, #C_USED]
    mov     x0, x26
    mov     x1, x27
    add     x2, x19, #C_VIEW
    bl      k18_tls13_client_hello_parse
    cmp     x0, #K18_TLS13_RETRY
    b.hi    .Lfatal_protocol
    mov     x25, x0
    cbz     x25, 1f
    cmp     w24, #C_EXPECT_HELLO
    b.ne    .Lfatal_protocol
1:  bl      .Lcheck_extensions
    cbnz    x0, .Lfatal_protocol
    add     x0, x19, #C_TRACE
    mov     x1, x26
    mov     x2, x27
    bl      k18_tls13_transcript_append
    cbnz    x0, .Lfatal_limit
    cbz     x25, .Lserver_hello

    add     x0, x19, #C_TRACE
    bl      k18_tls13_transcript_hrr
    cbnz    x0, .Lfatal_crypto
    // Fixed HRR prefix and extensions surround the echoed legacy session ID.
    add     x28, x19, #C_HELLO
    mov     x0, x28
    adr     x1, .Lretry_prefix
    mov     x2, #38
    bl      .Lcopy
    ldr     w25, [x19, #(C_VIEW+K18_TLS13_VIEW_SESSION_LEN)]
    add     w9, w25, #52
    strb    w9, [x28, #3]
    strb    w25, [x28, #38]
    add     x0, x28, #39
    ldr     x1, [x19, #(C_VIEW+K18_TLS13_VIEW_SESSION_PTR)]
    mov     x2, x25
    bl      .Lcopy
    adr     x1, .Lretry_tail
    mov     x2, #17
    bl      .Lcopy
    add     x27, x25, #56
    add     x0, x19, #C_TRACE
    mov     x1, x28
    mov     x2, x27
    bl      k18_tls13_transcript_append
    cbnz    x0, .Lfatal_limit
    // HRR must leave the transcript live. Use the independent work buffer.
    mov     x0, x26
    bl      .Lframe_hello
    sub     x25, x0, x26
    mov     w9, #C_EXPECT_RETRY
    str     w9, [x19, #C_STATE]
    b       .Lpublish_wire

.Lserver_hello:
    add     x0, x19, #C_RANDOM
    mov     x1, #64                 // independent server_random and private scalar
    bl      k18_random_bytes
    cbnz    x0, .Lfatal_crypto
    add     x0, x19, #C_PUBLIC
    add     x1, x19, #C_PRIVATE
    adr     x2, .Lbasepoint
    bl      k18_x25519
    cbnz    x0, .Lfatal_crypto
    add     x0, x19, #C_SHARED
    add     x1, x19, #C_PRIVATE
    ldr     x2, [x19, #(C_VIEW+K18_TLS13_VIEW_SHARE_PTR)]
    bl      k18_x25519
    cbnz    x0, .Lfatal_crypto
    add     x28, x19, #C_HELLO
    add     x0, x19, #C_VIEW
    add     x1, x19, #C_RANDOM
    add     x2, x19, #C_PUBLIC
    mov     x3, x28
    mov     x4, #K18_TLS13_SERVER_HELLO_MAX_BYTES
    bl      k18_tls13_server_hello_build
    cbnz    x0, .Lfatal_crypto
    mov     x27, x1
    add     x0, x19, #C_TRACE
    mov     x1, x28
    mov     x2, x27
    bl      k18_tls13_transcript_append
    cbnz    x0, .Lfatal_limit
    bl      .Lhash_trace
    cbnz    x0, .Lfatal_crypto
    add     x0, x19, #C_SCHED
    mov     x1, #K18_TLS13_SCHED_BYTES
    add     x2, x19, #C_SHARED
    mov     x3, #32
    add     x4, x19, #C_DIGEST
    mov     x5, #32
    bl      k18_tls13_handshake_keys
    cbnz    x0, .Lfatal_crypto
    add     x0, x19, #C_HS_RX
    add     x1, x19, #(C_SCHED+K18_TLS13_SCHED_CLIENT_KEY)
    add     x2, x19, #(C_SCHED+K18_TLS13_SCHED_CLIENT_IV)
    bl      .Linstall
    add     x0, x19, #C_HS_TX
    add     x1, x19, #(C_SCHED+K18_TLS13_SCHED_SERVER_KEY)
    add     x2, x19, #(C_SCHED+K18_TLS13_SCHED_SERVER_IV)
    bl      .Linstall
    add     x0, x19, #C_FIN_KEY
    add     x1, x19, #(C_SCHED+K18_TLS13_SCHED_CLIENT_FINISHED)
    mov     x2, #32
    bl      .Lcopy
    add     x0, x19, #C_REQUEST
    add     x9, x19, #C_TRACE_BUF
    mov     x10, #K18_TLS13_TRANSCRIPT_MAX
    stp     x9, x10, [x0, #FLIGHT_TRANSCRIPT]
    mov     x10, #C_WORK_CAP
    stp     x26, x10, [x0, #FLIGHT_OUTPUT]
    ldp     x9, x10, [x19, #C_ID]
    stp     x9, x10, [x0, #FLIGHT_IDENTITY]
    ldr     x9, [x19, #C_SCALAR]
    mov     x10, #32
    stp     x9, x10, [x0, #FLIGHT_SCALAR]
    add     x9, x19, #(C_SCHED+K18_TLS13_SCHED_SERVER_FINISHED)
    stp     x9, x10, [x0, #FLIGHT_FINISHED_KEY]
    ldr     x9, [x19, #(C_TRACE+K18_TLS13_TRANSCRIPT_USED)]
    str     x9, [x0, #FLIGHT_TRANSCRIPT_LEN]
    bl      k18_tls13_server_flight
    cbnz    x0, .Lfatal_crypto
    mov     x25, x1                 // unsealed flight remaining
    ldr     x9, [x19, #(C_REQUEST+FLIGHT_TRANSCRIPT_LEN)]
    str     x9, [x19, #(C_TRACE+K18_TLS13_TRANSCRIPT_USED)]
    bl      .Lhash_trace
    cbnz    x0, .Lfatal_crypto
    add     x0, x19, #C_APP
    mov     x1, #K18_TLS13_APP_BYTES
    add     x2, x19, #(C_SCHED+K18_TLS13_SCHED_HANDSHAKE)
    mov     x3, #32
    add     x4, x19, #C_DIGEST
    mov     x5, #32
    bl      k18_tls13_application_keys
    cbnz    x0, .Lfatal_crypto
    add     x0, x19, #C_APP_RX
    add     x1, x19, #(C_APP+K18_TLS13_APP_CLIENT_KEY)
    add     x2, x19, #(C_APP+K18_TLS13_APP_CLIENT_IV)
    bl      .Linstall
    add     x0, x19, #C_APP_TX
    add     x1, x19, #(C_APP+K18_TLS13_APP_SERVER_KEY)
    add     x2, x19, #(C_APP+K18_TLS13_APP_SERVER_IV)
    bl      .Linstall
    // The final digest suffices until client Finished. Stage all wire bytes in
    // the retired transcript backing, so even late seal failures publish none.
    add     x0, x19, #C_TRACE_BUF
    bl      .Lframe_hello
    mov     x28, x0
.Lseal_fragment:
    mov     x9, #(K18_TLS13_AEAD_MAX_INNER-1)
    cmp     x25, x9
    csel    x27, x25, x9, lo
    add     x0, x19, #C_HS_TX
    mov     x1, x26
    mov     x2, x27
    mov     x3, x28
    add     x4, x19, #C_WORK
    sub     x4, x4, x28
    mov     x5, #22
    mov     x6, #0
    bl      k18_tls13_record_seal
    cbnz    x0, .Lrecord_failure
    add     x28, x28, x1
    add     x26, x26, x27
    subs    x25, x25, x27
    b.ne    .Lseal_fragment
    add     x26, x19, #C_TRACE_BUF
    sub     x25, x28, x26
    mov     w9, #C_EXPECT_FIN
    str     w9, [x19, #C_STATE]
.Lpublish_wire:
    cmp     x23, x25
    b.lo    .Lfatal_limit
    mov     x0, x22
    mov     x1, x26
    mov     x2, x25
    bl      .Lcopy
    ldr     w9, [x19, #C_STATE]
    cmp     w9, #C_EXPECT_FIN
    b.ne    1f
    // Keep the handshake write context until client Finished so a later
    // authenticated fatal alert can use the correct traffic epoch. It is
    // cleared when the connection enters ACTIVE.
    add     x0, x19, #C_ID
    mov     x1, #(C_HS_TX-C_ID)
    bl      .Lzero
    add     x0, x19, #(C_HS_TX+K18_TLS13_AEAD_CTX_BYTES)
    ldr     x1, =(CONN_BYTES-C_HS_TX-K18_TLS13_AEAD_CTX_BYTES)
    bl      .Lzero
1:  mov     x1, x25
    mov     x2, #CONN_WIRE
    mov     x0, #0
    b       .Lreturn

.Lretry_alert:
    // Neither endpoint has installed traffic keys after HRR. One alert is
    // exactly two plaintext bytes, never interleaved with a fragmented CH2.
    cmp     w24, #C_EXPECT_RETRY
    b.ne    .Lfatal_protocol
    ldr     x9, [x19, #C_USED]
    cbnz    x9, .Lfatal_protocol
    cmp     x21, #7
    b.ne    .Lfatal_protocol
    ldrb    w9, [x20, #3]
    cbnz    w9, .Lfatal_protocol
    ldrb    w9, [x20, #4]
    cmp     w9, #2
    b.ne    .Lfatal_protocol
    ldrb    w9, [x20, #6]          // Alert severity is implicit in description.
    cbz     w9, .Lretry_peer_closed
    cmp     w9, #90
    b.ne    .Lfatal_protocol
    ldr     w10, [x19, #C_CANCELED]
    cbnz    w10, .Lfatal_protocol
    mov     w9, #1
    str     w9, [x19, #C_CANCELED]
    b       .Lnone
.Lretry_peer_closed:
    add     x0, x19, #C_APP_RX      // Retain only the deadline and write state.
    ldr     x1, =(CONN_BYTES-C_APP_RX)
    bl      .Lzero
    mov     x9, #C_RETRY_CLOSED
    str     x9, [x19, #C_STATE]
    mov     x2, #CONN_PEER_CLOSED
    b       .Lsuccess

.Lprotected:
    add     x0, x19, #C_HS_RX
    cmp     w24, #C_ACTIVE
    b.ne    1f
    add     x0, x19, #C_APP_RX
1:  mov     x1, x20
    mov     x2, x21
    add     x26, x19, #C_TRACE_BUF  // authenticated content stays private until type checks
    mov     x3, x26
    mov     x4, #K18_TLS13_AEAD_MAX_CONTENT
    str     wzr, [x19, #C_HAD_SHARE_EXT] // per-record alert marker, now ClientHello parsing is over
    bl      k18_tls13_record_open
    cbnz    x0, .Lrecord_failure
    mov     w9, #1                  // authenticated record; a later Finished failure can alert
    str     w9, [x19, #C_HAD_SHARE_EXT]
    mov     x25, x1
    cmp     w2, #21
    b.ne    .Lprotected_content
    ldrb    w9, [x26, #1]
    cbz     w9, .Lpeer_closed
    cmp     w9, #90                 // user_canceled must be followed by close_notify
    b.ne    .Lfatal_protocol
    mov     w9, #1
    str     w9, [x19, #C_CANCELED]
    strh    wzr, [x26]              // authenticated alert is exactly two bytes
    b       .Lnone
.Lpeer_closed:
    // Retire the peer's epoch and handshake scratch. Keep only the server
    // write context and deadline, including its current write sequence.
    add     x0, x19, #C_APP_RX
    mov     x1, #K18_TLS13_AEAD_CTX_BYTES
    bl      .Lzero
    add     x0, x19, #C_HS_RX
    ldr     x1, =(CONN_BYTES-C_HS_RX)
    bl      .Lzero
    cmp     w24, #C_ACTIVE
    mov     w9, #C_PEER_CLOSED
    mov     w10, #C_PREAUTH_CLOSED
    csel    w9, w9, w10, eq
    str     x9, [x19, #C_STATE]
    mov     x2, #CONN_PEER_CLOSED
    b       .Lsuccess
.Lprotected_content:
    ldr     w9, [x19, #C_CANCELED]
    cbnz    w9, .Lfatal_protocol
    cmp     w24, #C_ACTIVE
    b.eq    .Lapplication
    cmp     w2, #22
    b.ne    .Lfatal_protocol
    ldr     x27, [x19, #C_USED]
    add     x28, x27, x25
    cmp     x28, #36
    b.hi    .Lfatal_protocol
    add     x24, x19, #C_WORK
    add     x0, x24, x27
    mov     x1, x26
    mov     x2, x25
    bl      .Lcopy
    mov     x0, x26
    mov     x1, #K18_TLS13_AEAD_MAX_CONTENT
    bl      .Lzero
    str     x28, [x19, #C_USED]
    cmp     x28, #4
    b.lo    .Lnone
    ldr     w9, [x24]
    ldr     w10, =0x20000014
    cmp     w9, w10
    b.ne    .Lfatal_protocol
    cmp     x28, #36
    b.lo    .Lnone
    add     x0, x24, #4
    mov     x1, #32
    add     x2, x19, #C_FIN_KEY
    mov     x3, #32
    add     x4, x19, #C_DIGEST
    mov     x5, #32
    bl      k18_tls13_verify_client_finished
    cbnz    x0, .Lfatal_crypto
    add     x0, x19, #C_HS_RX
    ldr     x1, =(CONN_BYTES-C_HS_RX)
    bl      .Lzero
    mov     w9, #C_ACTIVE
    str     w9, [x19, #C_STATE]
    mov     x0, #0
    mov     x1, #0
    mov     x2, #CONN_ESTABLISHED
    b       .Lreturn

.Lapplication:
    cmp     w2, #23
    b.ne    .Lfatal_protocol
    cmp     x25, x23
    b.hi    .Lfatal_limit
    mov     x0, x22
    mov     x1, x26
    mov     x2, x25
    bl      .Lcopy
    mov     x0, x26
    mov     x1, #K18_TLS13_AEAD_MAX_CONTENT
    bl      .Lzero
    mov     x1, x25
    mov     x0, #0
    mov     x2, #CONN_DATA
    b       .Lreturn

// The parser has already proven every vector span. Compare retry-invariant
// bytes (RFC 9846 section 4.2.2). The only mutable extensions in this no-PSK,
// no-cookie profile are key_share and padding. Keep the relative order of all
// other extensions and the exact fixed fields, including random and session ID.
.Lcheck_extensions:
    mov     x17, x30
    ldr     x5, [x19, #(C_VIEW+K18_TLS13_VIEW_SESSION_PTR)]
    ldr     w6, [x19, #(C_VIEW+K18_TLS13_VIEW_SESSION_LEN)]
    add     x5, x5, x6
    ldrb    w6, [x5], #1
    ldrb    w7, [x5], #1
    orr     w6, w7, w6, lsl #8
    add     x5, x5, x6
    add     x5, x5, #2               // validated one null compression method
    add     x0, x19, #C_RETRY_CANON
    add     x1, x26, #4
    sub     x2, x5, x1
    bl      .Lcopy
    add     x5, x5, #2
    add     x6, x26, x27
.Lext:
    cmp     x5, x6
    b.eq    .Lext_done
    ldrb    w7, [x5]
    ldrb    w8, [x5, #1]
    orr     w7, w8, w7, lsl #8
    ldrb    w8, [x5, #2]
    ldrb    w9, [x5, #3]
    orr     w8, w9, w8, lsl #8
    add     x10, x5, #4
    add     x11, x10, x8
    cmp     w7, #44                 // unsolicited cookie
    b.eq    .Lext_bad
    cmp     w7, #21
    b.ne    .Lext_share
.Lpadding:
    cmp     x10, x11
    b.eq    .Lnext_ext
    ldrb    w9, [x10], #1
    cbz     w9, .Lpadding
    b       .Lext_bad
.Lext_share:
    cmp     w7, #51
    b.ne    .Lsave_ext
    cmp     w24, #C_EXPECT_RETRY
    b.ne    .Lremember_share
    cmp     w8, #38                 // exactly one requested 32-byte share
    b.ne    .Lext_bad
    b       .Lshare_marker
.Lremember_share:
    mov     w9, #1
    strb    w9, [x19, #C_HAD_SHARE_EXT]
.Lshare_marker:
    // Section 4.2.2 permits replacing the list of shares. Preserve the
    // extension's location relative to other non-padding extensions.
    strb    wzr, [x0], #1
    strb    w7, [x0], #1
    strb    wzr, [x0], #1
    strb    wzr, [x0], #1
    b       .Lnext_ext
.Lsave_ext:
    mov     x1, x5
    sub     x2, x11, x5
    bl      .Lcopy
.Lnext_ext:
    mov     x5, x11
    b       .Lext
.Lext_bad:
    mov     x0, #1
    ret     x17
.Lext_done:
    // A direct handshake needs no retry digest.
    cbnz    x25, .Lretry_digest
    cmp     w24, #C_EXPECT_RETRY
    b.ne    .Lext_ok
.Lretry_digest:
    str     x17, [sp, #-16]!
    add     x1, x19, #C_RETRY_CANON
    sub     x2, x0, x1
    add     x0, x19, #C_DIGEST
    bl      arm_sha256_digest
    ldr     x17, [sp], #16
    cbnz    x0, .Lext_bad
    add     x9, x19, #C_DIGEST
    add     x10, x19, #C_RETRY_HASH
    mov     x11, #4
.Ldigest_word:
    ldr     x12, [x9], #8
    cbz     x25, .Lcompare_word
    str     x12, [x10], #8
    b       .Lnext_word
.Lcompare_word:
    ldr     x13, [x10], #8
    cmp     x12, x13
    b.ne    .Lext_bad
.Lnext_word:
    subs    x11, x11, #1
    b.ne    .Ldigest_word
.Lext_ok:
    mov     x0, #0
    ret     x17

// Frame HRR or regular ServerHello, optionally followed by a compatibility
// CCS immediately after the first server message when the session ID is set.
.Lframe_hello:
    mov     x15, x30
    mov     w9, #22
    strb    w9, [x0], #1
    mov     w9, #3
    strb    w9, [x0], #1
    strb    w9, [x0], #1
    lsr     w9, w27, #8
    strb    w9, [x0], #1
    strb    w27, [x0], #1
    mov     x1, x28
    mov     x2, x27
    bl      .Lcopy
    cmp     w24, #C_EXPECT_HELLO
    b.ne    1f
    ldr     w9, [x19, #(C_VIEW+K18_TLS13_VIEW_SESSION_LEN)]
    cbz     w9, 1f
    adr     x1, .Lccs
    mov     x2, #6
    bl      .Lcopy
1:  ret     x15

.Lhash_trace:
    add     x0, x19, #C_TRACE
    add     x1, x19, #C_DIGEST
    mov     x2, #32
    b       k18_tls13_transcript_hash

// Some schedule fields are only byte aligned. Copy key/IV bytewise.
.Linstall:
    mov     x15, x30
    mov     x10, x0
    mov     x11, x2
    mov     x2, #16
    bl      .Lcopy
    mov     x1, x11
    mov     x2, #12
    bl      .Lcopy
    str     wzr, [x10, #28]
    mov     x9, #CONN_RECORD_LIMIT
    stp     xzr, x9, [x10, #K18_TLS13_AEAD_SEQ]
    ret     x15
.Lcopy:
    cbz     x2, 2f
1:  ldrb    w9, [x1], #1
    strb    w9, [x0], #1
    subs    x2, x2, #1
    b.ne    1b
2:  mov     w9, wzr
    ret
// Internal ranges are 16-byte aligned and have a multiple-of-16 size.
.Lzero:
    stp     xzr, xzr, [x0], #16
    subs    x1, x1, #16
    b.ne    .Lzero
    ret

.Lrecord_failure:
    cmp     x0, #K18_TLS13_AEAD_SEQUENCE
    b.eq    .Lfatal_limit
    cmp     x0, #K18_TLS13_AEAD_CAPACITY
    b.eq    .Lfatal_limit
    cmp     x0, #K18_TLS13_AEAD_AUTH
    b.eq    .Lfatal_crypto
    cmp     x0, #K18_TLS13_AEAD_CRYPTO
    b.eq    .Lfatal_crypto
.Lfatal_protocol:
    mov     x20, #CONN_PROTOCOL
    mov     w9, #10                  // unexpected_message
    str     w9, [x19, #C_HAD_SHARE_EXT]
    b       .Lfail
.Lfatal_crypto:
    mov     x20, #CONN_CRYPTO
    ldr     w9, [x19, #C_HAD_SHARE_EXT]
    cmp     w9, #1
    b.ne    .Lfatal_crypto_no_alert
    ldr     w10, [x19, #C_STATE]
    cmp     w10, #C_EXPECT_FIN
    b.eq    .Lfatal_crypto_decrypt_alert
    cmp     w10, #C_ACTIVE
    b.eq    .Lfatal_crypto_decrypt_alert
.Lfatal_crypto_no_alert:
    str     wzr, [x19, #C_HAD_SHARE_EXT]
    b       .Lfail
.Lfatal_crypto_decrypt_alert:
    mov     w9, #51                 // decrypt_error after authenticated input
    str     w9, [x19, #C_HAD_SHARE_EXT]
    b       .Lfail
.Ltimeout:
    mov     x20, #CONN_TIMEOUT
    str     wzr, [x19, #C_HAD_SHARE_EXT]
    b       .Lfail
.Lfatal_limit:
    mov     x20, #CONN_LIMIT
    mov     w9, #80                  // internal_error for bounded implementation limits
    str     w9, [x19, #C_HAD_SHARE_EXT]
    b       .Lfail
.Lfatal_state:
    mov     x20, #CONN_STATE
    str     wzr, [x19, #C_HAD_SHARE_EXT]
.Lfail:
    // Only mapped protocol/limit errors and authenticated Finished failures
    // set the alert marker. Never answer a failed AEAD
    // check: that would let unauthenticated input cause a response. Emit the
    // alert under the current write epoch when keys exist, otherwise plaintext.
    ldr     w25, [x19, #C_HAD_SHARE_EXT]
    cbz     w25, 2f
    ldr     w9, [x19, #C_STATE]
    cmp     w9, #C_ACTIVE
    b.eq    .Lfatal_app_alert
    cmp     w9, #C_EXPECT_FIN
    b.eq    .Lfatal_hs_alert
    cmp     w23, #7
    b.lo    2f
    mov     x0, x22
    adr     x1, .Lfatal_plain_prefix
    mov     x2, #5
    bl      .Lcopy
    strb    w25, [x22, #6]
    mov     x25, #7
    b       1f
.Lfatal_hs_alert:
    add     x0, x19, #C_HS_TX
    b       .Lseal_fatal_alert
.Lfatal_app_alert:
    add     x0, x19, #C_APP_TX
.Lseal_fatal_alert:
    add     x1, x19, #C_WORK
    mov     w9, #2
    strb    w9, [x1]
    strb    w25, [x1, #1]
    mov     x2, #2
    mov     x3, x22
    mov     x4, x23
    mov     x5, #21
    mov     x6, #0
    bl      k18_tls13_record_seal
    cbnz    x0, 2f
    mov     x25, x1
1:
    mov     x0, x19
    mov     x1, #CONN_BYTES
    bl      .Lzero
    mov     x0, x20
    mov     x1, x25
    cbz     x25, 3f
    mov     x2, #CONN_FATAL_WIRE
    b       .Lreturn
2:  mov     x0, x19
    mov     x1, #CONN_BYTES
    bl      .Lzero
    mov     x0, x20
    mov     x1, #0
3:  mov     x2, #0
    b       .Lreturn
.Lclosed:
    mov     x0, x19
    mov     x1, #CONN_BYTES
    bl      .Lzero
    mov     x2, #CONN_CLOSED
    b       .Lsuccess
.Lnone:
    mov     x2, #CONN_NONE
.Lsuccess:
    mov     x0, #0
    mov     x1, #0
    b       .Lreturn
.Ldead:
    mov     x0, #CONN_STATE
    mov     x1, #0
    mov     x2, #0
.Lreturn:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Largument:
    mov     x0, #CONN_ARGUMENT
    mov     x1, #0
    mov     x2, #0
    ret

.section .rodata,"a"
.Lretry_prefix:
    .byte 2,0,0,0,3,3
    .byte 0xcf,0x21,0xad,0x74,0xe5,0x9a,0x61,0x11
    .byte 0xbe,0x1d,0x8c,0x02,0x1e,0x65,0xb8,0x91
    .byte 0xc2,0xa2,0x11,0x16,0x7a,0xbb,0x8c,0x5e
    .byte 0x07,0x9e,0x09,0xe2,0xc8,0xa8,0x33,0x9c
.Lretry_tail:
    .byte 0x13,1,0,0,12,0,43,0,2,3,4,0,51,0,2,0,29
.Lccs:
    .byte 20,3,3,0,1,1
.Lplaintext_close_notify:
    .byte 21,3,3,0,2
.Lclose_notify:
    .byte 1,0
.Lfatal_plain_prefix:
    .byte 21,3,3,0,2
.Lbasepoint:
    .byte 9
    .space 31
.section .note.GNU-stack,"",%progbits
