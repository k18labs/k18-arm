#include "net_dhcp_client_abi.inc"

.macro REJECT_BAD_IP offset, octet
    ldr x9,=reply
    mov w10,#\octet
    strb w10,[x9,#\offset]
    ldr x0,=state
    ldr x1,=reply
    mov x2,#264
    mov x3,#-11
    bl k18_dhcp_client_input
    cmp x0,#K18_DHCPC_PACKET
    b.ne fail_bad_ip
.endm

.macro REJECT_BAD_BOUND_W offset, value
    ldr x9,=state
    ldr w24,[x9,#\offset]
    ldr w10,=\value
    str w10,[x9,#\offset]
    ldr x0,=state
    mov x1,#-7
    ldr x2,=lease_out
    bl k18_dhcp_client_lease
    cmp x0,#K18_DHCPC_STATE
    b.ne fail_bound_mutation
    ldr x9,=lease_out
    ldr x10,[x9]
    cbnz x10,fail_bound_mutation
    ldr x10,[x9,#24]
    cbnz x10,fail_bound_mutation
    ldr x9,=state
    str w24,[x9,#\offset]
.endm

.macro REJECT_BAD_BOUND_B offset, value
    ldr x9,=state
    ldrb w24,[x9,#\offset]
    mov w10,#\value
    strb w10,[x9,#\offset]
    ldr x0,=state
    mov x1,#-7
    ldr x2,=lease_out
    bl k18_dhcp_client_lease
    cmp x0,#K18_DHCPC_STATE
    b.ne fail_bound_mutation
    ldr x9,=lease_out
    ldr x10,[x9]
    cbnz x10,fail_bound_mutation
    ldr x10,[x9,#24]
    cbnz x10,fail_bound_mutation
    ldr x9,=state
    strb w24,[x9,#\offset]
.endm

.macro REJECT_BAD_BOUND_ADDRS state_offset, lease_offset, wire_word
    ldr x9,=state
    ldr w24,[x9,#\state_offset]
    ldr w25,[x9,#\lease_offset]
    ldr w10,=\wire_word
    str w10,[x9,#\state_offset]
    str w10,[x9,#\lease_offset]
    ldr x0,=state
    mov x1,#-7
    ldr x2,=lease_out
    bl k18_dhcp_client_lease
    cmp x0,#K18_DHCPC_STATE
    b.ne fail_bound_mutation
    ldr x9,=lease_out
    ldr x10,[x9]
    cbnz x10,fail_bound_mutation
    ldr x10,[x9,#24]
    cbnz x10,fail_bound_mutation
    ldr x9,=state
    str w24,[x9,#\state_offset]
    str w25,[x9,#\lease_offset]
.endm

.macro REJECT_BAD_BOUND_X offset
    ldr x9,=state
    ldr x24,[x9,#\offset]
    add x10,x24,#1
    str x10,[x9,#\offset]
    ldr x0,=state
    mov x1,#-7
    ldr x2,=lease_out
    bl k18_dhcp_client_lease
    cmp x0,#K18_DHCPC_STATE
    b.ne fail_bound_mutation
    ldr x9,=lease_out
    ldr x10,[x9]
    cbnz x10,fail_bound_mutation
    ldr x10,[x9,#24]
    cbnz x10,fail_bound_mutation
    ldr x9,=state
    str x24,[x9,#\offset]
.endm

.macro REJECT_SHIFTED_BOUND_CLOCK
    ldr x9,=state
    ldr x14,=saved_state
    mov x12,#0
1:  ldr x11,[x9,x12]
    str x11,[x14,x12]
    add x12,x12,#8
    cmp x12,#K18_DHCPC_STATE_BYTES
    b.lo 1b
    ldr x10,=1000000
    ldr x11,[x9,#K18_DHCPC_ST_LEASE_START]
    add x11,x11,x10
    str x11,[x9,#K18_DHCPC_ST_LEASE_START]
    ldr x11,[x9,#K18_DHCPC_ST_DEADLINE]
    add x11,x11,x10
    str x11,[x9,#K18_DHCPC_ST_DEADLINE]
    ldr x0,=state
    mov x1,#-7
    ldr x2,=lease_out
    bl k18_dhcp_client_lease
    cmp x0,#K18_DHCPC_STATE
    b.ne fail_bound_mutation
    ldr x9,=lease_out
    ldr x10,[x9]
    cbnz x10,fail_bound_mutation
    ldr x10,[x9,#24]
    cbnz x10,fail_bound_mutation
    ldr x9,=state
    ldr x14,=saved_state
    mov x12,#0
2:  ldr x11,[x14,x12]
    str x11,[x9,x12]
    add x12,x12,#8
    cmp x12,#K18_DHCPC_STATE_BYTES
    b.lo 2b
.endm

.macro CHECK_BOUND_OK failure
    ldr x0,=state
    mov x1,#-7
    ldr x2,=lease_out
    bl k18_dhcp_client_lease
    cbnz x0,\failure
.endm

.macro POLL_DHCP time, result, failure, capacity=300
    ldr x0,=state
    ldr x1,=\time
    ldr x2,=tx
    mov x3,#\capacity
    bl k18_dhcp_client_next_tx
    cmp x0,#\result
    b.ne \failure
.endm

.macro INPUT_DHCP time, result, failure, length=268
    ldr x0,=state
    ldr x1,=reply
    mov x2,#\length
    ldr x3,=\time
    bl k18_dhcp_client_input
    cmp x0,#\result
    b.ne \failure
.endm

.macro REJECT_BAD_OFFER
    INPUT_DHCP -11,K18_DHCPC_PACKET,fail_offer_lease
    ldr x9,=state
    ldr w10,[x9,#K18_DHCPC_ST_MODE]
    cmp w10,#K18_DHCPC_SELECTING
    b.ne fail_offer_lease
    ldr x10,[x9,#K18_DHCPC_ST_DEADLINE]
    cmp x10,#84
    b.ne fail_offer_lease
.endm

.macro BOUND_REPLY message, server
    mov x0,#\message
    mov x1,#\server
    bl make_reply
    ldr x9,=tx
    ldr w10,[x9,#4]
    ldr x9,=reply
    str w10,[x9,#4]
.if \message == K18_DHCP_MSG_NAK
    str wzr,[x9,#16]
    mov w10,#255
    strb w10,[x9,#249]
.endif
.endm

.macro REJECT_REPLY_CLIENT_OPTION time, offset, code, length, value, failure
    ldr x9,=reply
    mov w10,#\code
    strb w10,[x9,#\offset]
    mov w10,#\length
    strb w10,[x9,#(\offset+1)]
    .set option_byte, 0
    .rept \length
    mov w10,#((\value >> (8 * option_byte)) & 255)
    strb w10,[x9,#(\offset+2+option_byte)]
    .set option_byte, option_byte + 1
    .endr
    mov w10,#255
    strb w10,[x9,#(\offset+2+\length)]
    INPUT_DHCP \time,K18_DHCPC_PACKET,\failure
.endm

.macro REJECT_REPLY_CLIENT_OPTIONS time, offset, failure
    REJECT_REPLY_CLIENT_OPTION \time,\offset,50,4,0x0700000a,\failure
    REJECT_REPLY_CLIENT_OPTION \time,\offset,55,1,1,\failure
    REJECT_REPLY_CLIENT_OPTION \time,\offset,57,2,0x4002,\failure
    ldr x9,=reply
    mov w10,#255
    strb w10,[x9,#\offset]
.endm

.macro REJECT_NAK_ADDRESS offset
    BOUND_REPLY K18_DHCP_MSG_NAK,1
    mov w10,#10
    strb w10,[x9,#\offset]
    INPUT_DHCP 179991,K18_DHCPC_PACKET,fail_nak_address
.endm

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr daifset,#15
    ldr x9,=stack_top
    mov sp,x9
    ldr x0,=state
    ldr x1,=config
    bl k18_dhcp_client_init
    cbnz x0,fail_init

    // Start just before u64 wrap. The DISCOVER deadline wraps to 84 ticks.
    ldr x0,=state
    mov x1,#-16
    ldr x2,=tx
    mov x3,#300
    bl k18_dhcp_client_start
    cbnz x0,fail_start
    cmp x1,#K18_DHCP_DISCOVER_BYTES
    b.ne fail_discover_len
    ldr x9,=tx
    ldrb w10,[x9,#242]
    cmp w10,#K18_DHCP_MSG_DISCOVER
    b.ne fail_discover

    // An OFFER arriving after the wrapped deadline must be ignored.
    mov x0,#K18_DHCP_MSG_OFFER
    mov x1,#1
    bl make_reply
    ldr x0,=reply
    mov x1,#264
    ldr w2,=0x12345678
    ldr x3,=config
    add x3,x3,#K18_DHCPC_CFG_MAC
    ldr x4,=parse_out
    bl k18_net_dhcp4_parse
    cbnz x0,fail_parse_offer
    ldr x0,=state
    ldr x1,=reply
    mov x2,#264
    mov x3,#100
    bl k18_dhcp_client_input
    cmp x0,#K18_DHCPC_PACKET
    b.ne fail_stale
    ldr x9,=state
    ldr w10,[x9,#K18_DHCPC_ST_MODE]
    cmp w10,#K18_DHCPC_SELECTING
    b.ne fail_stale

    // Reject invalid/reserved address classes in both yiaddr and server-id.
    mov x0,#K18_DHCP_MSG_OFFER
    mov x1,#1
    bl make_reply
    REJECT_BAD_IP 16,0
    REJECT_BAD_IP 16,127
    REJECT_BAD_IP 16,224
    REJECT_BAD_IP 16,240
    REJECT_BAD_IP 16,255
    ldr x9,=reply
    mov w10,#10
    strb w10,[x9,#16]
    REJECT_BAD_IP 245,0
    REJECT_BAD_IP 245,127
    REJECT_BAD_IP 245,224
    REJECT_BAD_IP 245,240
    REJECT_BAD_IP 245,255

    // A missing, zero, or out-of-range lease must not select this offer.
    mov x0,#K18_DHCP_MSG_OFFER
    mov x1,#1
    bl make_reply
    mov w10,#255
    strb w10,[x9,#249]
    REJECT_BAD_OFFER
    mov x0,#K18_DHCP_MSG_OFFER
    mov x1,#1
    bl make_reply
    strh wzr,[x9,#252]
    strb wzr,[x9,#254]
    REJECT_BAD_OFFER
    mov x0,#K18_DHCP_MSG_OFFER
    mov x1,#1
    bl make_reply
    mov w10,#2
    strb w10,[x9,#251]
    REJECT_BAD_OFFER
    mov x0,#K18_DHCP_MSG_OFFER
    mov x1,#1
    bl make_reply
    mov w0,#240
    mov w1,#120
    bl set_reply_timers
    REJECT_BAD_OFFER

    // A valid OFFER before that same wrapped deadline transitions to REQUEST.
    mov x0,#K18_DHCP_MSG_OFFER
    mov x1,#1
    bl make_reply
    REJECT_REPLY_CLIENT_OPTIONS -11,255,fail_offer_option
    ldr x0,=state
    ldr x1,=reply
    mov x2,#264
    mov x3,#-11
    bl k18_dhcp_client_input
    cmp x0,#K18_DHCPC_STATE
    b.eq fail_offer_state
    cmp x0,#K18_DHCPC_PACKET
    b.eq fail_offer_packet
    cbnz x0,fail_offer

    // Attempt one is still pending, so its sent flag cannot be set yet.
    mov x0,#K18_DHCP_MSG_ACK
    mov x1,#1
    bl make_reply
    ldr x9,=state
    mov w10,#1
    str w10,[x9,#K18_DHCPC_ST_REQUEST_SENT]
    mov x10,#-11
    str x10,[x9,#K18_DHCPC_ST_REQUEST_AT]
    INPUT_DHCP -10,K18_DHCPC_STATE,fail_first_request
    ldr x9,=state
    str wzr,[x9,#K18_DHCPC_ST_REQUEST_SENT]
    str xzr,[x9,#K18_DHCPC_ST_REQUEST_AT]

    ldr x0,=state
    mov x1,#-10
    ldr x2,=tx
    mov x3,#300
    bl k18_dhcp_client_next_tx
    cbnz x0,fail_request_emit
    cmp x1,#K18_DHCP_REQUEST_BYTES
    b.ne fail_request_len
    ldr x9,=tx
    ldrb w10,[x9,#242]
    cmp w10,#K18_DHCP_MSG_REQUEST
    b.ne fail_request_type
    ldrb w10,[x9,#245]
    cmp w10,#10
    b.ne fail_request_fields
    ldrb w10,[x9,#248]
    cmp w10,#7
    b.ne fail_request_fields
    ldrb w10,[x9,#254]
    cmp w10,#1
    b.ne fail_request_fields

    // ACK from a different server must not bind the offered address.
    mov x0,#K18_DHCP_MSG_ACK
    mov x1,#2
    bl make_reply
    ldr x0,=state
    ldr x1,=reply
    mov x2,#264
    mov x3,#-8
    bl k18_dhcp_client_input
    cmp x0,#K18_DHCPC_PACKET
    b.ne fail_wrong_server
    ldr x9,=state
    ldr w10,[x9,#K18_DHCPC_ST_MODE]
    cmp w10,#K18_DHCPC_REQUESTING
    b.ne fail_wrong_server

    // Matching ACK publishes only its validated lease fields.
    mov x0,#K18_DHCP_MSG_ACK
    mov x1,#1
    bl make_reply
    REJECT_REPLY_CLIENT_OPTIONS -8,255,fail_ack_option
    ldr x0,=state
    ldr x1,=reply
    mov x2,#264
    mov x3,#-8
    bl k18_dhcp_client_input
    cbnz x0,fail_ack

    // Baseline BOUND record must be retrievable before mutation vectors.
    ldr x0,=state
    mov x1,#-7
    ldr x2,=lease_out
    bl k18_dhcp_client_lease
    cbnz x0,fail_lease_pre

    // Mutating any BOUND cross-field invariant must reject and clear output.
    REJECT_BAD_BOUND_W K18_DHCPC_ST_PENDING,1
    REJECT_BAD_BOUND_W K18_DHCPC_ST_ATTEMPTS,1
    REJECT_BAD_BOUND_B K18_DHCPC_ST_LEASE+K18_DHCP_OUT_MESSAGE,K18_DHCP_MSG_OFFER
    REJECT_BAD_BOUND_B K18_DHCPC_ST_LEASE+K18_DHCP_OUT_DNS_COUNT,3
    CHECK_BOUND_OK fail_after_bound_core
    REJECT_BAD_BOUND_W K18_DHCPC_ST_LEASE+K18_DHCP_OUT_LEASE,0
    REJECT_BAD_BOUND_W K18_DHCPC_ST_LEASE+K18_DHCP_OUT_LEASE,31536001
    CHECK_BOUND_OK fail_after_bound_lease
    REJECT_BAD_BOUND_W K18_DHCPC_ST_OFFER_IP,0
    REJECT_BAD_BOUND_W K18_DHCPC_ST_SERVER,0
    REJECT_BAD_BOUND_ADDRS K18_DHCPC_ST_OFFER_IP,K18_DHCPC_ST_LEASE+K18_DHCP_OUT_YIADDR,0x07000000
    REJECT_BAD_BOUND_ADDRS K18_DHCPC_ST_OFFER_IP,K18_DHCPC_ST_LEASE+K18_DHCP_OUT_YIADDR,0x0700007f
    REJECT_BAD_BOUND_ADDRS K18_DHCPC_ST_OFFER_IP,K18_DHCPC_ST_LEASE+K18_DHCP_OUT_YIADDR,0x070000e0
    REJECT_BAD_BOUND_ADDRS K18_DHCPC_ST_OFFER_IP,K18_DHCPC_ST_LEASE+K18_DHCP_OUT_YIADDR,0x070000f0
    REJECT_BAD_BOUND_ADDRS K18_DHCPC_ST_OFFER_IP,K18_DHCPC_ST_LEASE+K18_DHCP_OUT_YIADDR,0x070000ff
    REJECT_BAD_BOUND_ADDRS K18_DHCPC_ST_SERVER,K18_DHCPC_ST_LEASE+K18_DHCP_OUT_SERVER,0x01000000
    REJECT_BAD_BOUND_ADDRS K18_DHCPC_ST_SERVER,K18_DHCPC_ST_LEASE+K18_DHCP_OUT_SERVER,0x0100007f
    REJECT_BAD_BOUND_ADDRS K18_DHCPC_ST_SERVER,K18_DHCPC_ST_LEASE+K18_DHCP_OUT_SERVER,0x010000e0
    REJECT_BAD_BOUND_ADDRS K18_DHCPC_ST_SERVER,K18_DHCPC_ST_LEASE+K18_DHCP_OUT_SERVER,0x010000f0
    REJECT_BAD_BOUND_ADDRS K18_DHCPC_ST_SERVER,K18_DHCPC_ST_LEASE+K18_DHCP_OUT_SERVER,0x010000ff
    CHECK_BOUND_OK fail_after_bound_addrs
    REJECT_BAD_BOUND_X K18_DHCPC_ST_DEADLINE
    REJECT_BAD_BOUND_X K18_DHCPC_ST_LEASE_START
    REJECT_SHIFTED_BOUND_CLOCK
    CHECK_BOUND_OK fail_after_bound_clock

    ldr x0,=state
    mov x1,#-7
    ldr x2,=lease_out
    bl k18_dhcp_client_lease
    cbnz x0,fail_lease
    ldr x9,=lease_out
    ldrb w10,[x9,#K18_DHCP_OUT_MESSAGE]
    cmp w10,#K18_DHCP_MSG_ACK
    b.ne fail_lease_fields
    ldr w10,[x9,#K18_DHCP_OUT_LEASE]
    cmp w10,#3600
    b.ne fail_lease_fields
    ldrb w10,[x9,#K18_DHCP_OUT_YIADDR+3]
    cmp w10,#7
    b.ne fail_lease_fields

    // Bound state remains quiet before expiry.
    ldr x0,=state
    mov x1,#-7
    ldr x2,=tx
    mov x3,#300
    bl k18_dhcp_client_next_tx
    cmp x0,#K18_DHCPC_EMPTY
    b.ne fail_bound_poll

    // The REQUEST was sent at tick -10, so default T1 is at tick 179990.
    POLL_DHCP 179989,K18_DHCPC_EMPTY,fail_default_t1
    POLL_DHCP 179990,K18_DHCPC_CAPACITY,fail_default_t1,258
    POLL_DHCP 179990,K18_DHCPC_OK,fail_default_t1
    cmp x1,#259
    b.ne fail_renew_wire
    ldr w9,=0x0100000a
    cmp w2,w9
    b.ne fail_renew_wire
    ldr x9,=tx
    ldr w10,[x9,#12]
    ldr w11,=0x0700000a
    cmp w10,w11
    b.ne fail_renew_wire
    ldrb w10,[x9,#10]
    cbnz w10,fail_renew_wire
    ldrb w10,[x9,#242]
    cmp w10,#K18_DHCP_MSG_REQUEST
    b.ne fail_renew_wire
    ldrb w10,[x9,#243]
    cmp w10,#61
    b.ne fail_renew_wire
    ldr w27,[x9,#4]
    ldr w10,=0x78563412
    cmp w27,w10
    b.eq fail_renew_wire

    // Exact transaction and original server must match in RENEWING.
    mov x0,#K18_DHCP_MSG_ACK
    mov x1,#1
    bl make_reply
    INPUT_DHCP 179991,K18_DHCPC_PACKET,fail_renew_ack
    BOUND_REPLY K18_DHCP_MSG_ACK,2
    INPUT_DHCP 179991,K18_DHCPC_PACKET,fail_renew_ack
    ldr x9,=state
    ldp x23,x24,[x9,#K18_DHCPC_ST_LEASE]
    ldp x25,x26,[x9,#K18_DHCPC_ST_LEASE+16]
    BOUND_REPLY K18_DHCP_MSG_NAK,2
    INPUT_DHCP 179991,K18_DHCPC_PACKET,fail_renew_nak
    REJECT_NAK_ADDRESS 12             // ciaddr
    REJECT_NAK_ADDRESS 16             // yiaddr
    REJECT_NAK_ADDRESS 20             // siaddr
    BOUND_REPLY K18_DHCP_MSG_NAK,1
    REJECT_REPLY_CLIENT_OPTIONS 179991,249,fail_nak_option
    BOUND_REPLY K18_DHCP_MSG_NAK,1
    ldr x9,=reply
    mov w10,#51
    strb w10,[x9,#249]
    str wzr,[x9,#252]
    mov w10,#255
    strb w10,[x9,#255]                // forbidden lease option with value zero
    INPUT_DHCP 179991,K18_DHCPC_PACKET,fail_renew_nak
    BOUND_REPLY K18_DHCP_MSG_NAK,1
    mov x0,#249
    bl append_reply_client_id
    ldr x9,=reply
    strb wzr,[x9,#257]
    INPUT_DHCP 179991,K18_DHCPC_PACKET,fail_renew_nak
    ldr x0,=state
    ldr x1,=179991
    ldr x2,=lease_out
    bl k18_dhcp_client_lease
    cbnz x0,fail_renew_nak
    ldr x9,=lease_out
    ldp x10,x11,[x9]
    ldp x12,x13,[x9,#16]
    cmp x10,x23
    ccmp x11,x24,#0,eq
    ccmp x12,x25,#0,eq
    ccmp x13,x26,#0,eq
    b.ne fail_renew_nak
    // A corrupt retry deadline must fail before emitting any payload.
    ldr x9,=state
    ldr x28,[x9,#K18_DHCPC_ST_RETRY_AT]
    ldr x10,=314991
    str x10,[x9,#K18_DHCPC_ST_RETRY_AT]
    POLL_DHCP 179991,K18_DHCPC_STATE,fail_lease_phase_corrupt
    orr x10,x1,x2
    cbnz x10,fail_lease_phase_corrupt
    ldr x9,=state
    str x28,[x9,#K18_DHCPC_ST_RETRY_AT]

    // Retry halfway to T2 and preserve the XID for that exchange.
    POLL_DHCP 247489,K18_DHCPC_EMPTY,fail_renew_retry
    POLL_DHCP 247490,K18_DHCPC_OK,fail_renew_retry
    ldr x9,=tx
    ldr w10,[x9,#4]
    cmp w10,w27
    b.ne fail_renew_retry

    // An old response at T2 cannot extend the lease even before the next poll.
    BOUND_REPLY K18_DHCP_MSG_ACK,1
    INPUT_DHCP 314990,K18_DHCPC_PACKET,fail_rebind
    POLL_DHCP 314990,K18_DHCPC_OK,fail_rebind
    cmn w2,#1
    b.ne fail_rebind
    ldr x9,=tx
    ldr w10,[x9,#4]
    cmp w10,w27
    b.eq fail_rebind
    ldr w10,[x9,#12]
    ldr w11,=0x0700000a
    cmp w10,w11
    b.ne fail_rebind
    ldrb w10,[x9,#243]
    cmp w10,#61
    b.ne fail_rebind
    BOUND_REPLY K18_DHCP_MSG_ACK,2
    ldr x9,=reply
    strb wzr,[x9,#245]
    INPUT_DHCP 314991,K18_DHCPC_PACKET,fail_rebind
    BOUND_REPLY K18_DHCP_MSG_ACK,2
    ldr x9,=reply
    strb wzr,[x9,#19]
    INPUT_DHCP 314991,K18_DHCPC_PACKET,fail_rebind

    // A valid alternate server may rebind and specify new lease timers.
    BOUND_REPLY K18_DHCP_MSG_ACK,2
    mov w0,#120
    mov w1,#120
    bl set_reply_timers
    INPUT_DHCP 314991,K18_DHCPC_PACKET,fail_explicit_timers
    mov w0,#120
    mov w1,#3600
    bl set_reply_timers
    INPUT_DHCP 314991,K18_DHCPC_PACKET,fail_explicit_timers
    mov w0,#120
    mov w1,#240
    bl set_reply_timers
    INPUT_DHCP 314991,K18_DHCPC_OK,fail_explicit_timers
    POLL_DHCP 326989,K18_DHCPC_EMPTY,fail_explicit_timers
    POLL_DHCP 326990,K18_DHCPC_OK,fail_explicit_timers
    ldr w9,=0x0200000a
    cmp w2,w9
    b.ne fail_explicit_timers
    POLL_DHCP 332990,K18_DHCPC_OK,fail_explicit_timers
    POLL_DHCP 338989,K18_DHCPC_EMPTY,fail_explicit_timers
    POLL_DHCP 338990,K18_DHCPC_OK,fail_explicit_timers
    cmn w2,#1
    b.ne fail_explicit_timers
    ldr x9,=tx
    ldr w27,[x9,#4]
    POLL_DHCP 506989,K18_DHCPC_EMPTY,fail_rebind_retry
    POLL_DHCP 506990,K18_DHCPC_OK,fail_rebind_retry
    cmn w2,#1
    b.ne fail_rebind_retry
    ldr x9,=tx
    ldr w10,[x9,#4]
    cmp w10,w27
    b.ne fail_rebind_retry

    // The active lease still expires at the original rebind send plus 3600s.
    ldr x0,=state
    ldr x1,=674989
    ldr x2,=lease_out
    bl k18_dhcp_client_lease
    cbnz x0,fail_lease
    ldr x0,=state
    ldr x1,=674990
    ldr x2,=lease_out
    bl k18_dhcp_client_lease
    cmp x0,#K18_DHCPC_TIMEOUT
    b.ne fail_expiry
    ldr x9,=lease_out
    ldr x10,[x9]
    cbnz x10,fail_expiry_clear

    // Corrupt state is rejected and lease output is cleared.
    ldr x9,=state
    str wzr,[x9,#K18_DHCPC_ST_MAGIC]
    ldr x0,=state
    ldr x1,=674991
    ldr x2,=lease_out
    bl k18_dhcp_client_lease
    cmp x0,#K18_DHCPC_STATE
    b.ne fail_corrupt
    ldr x9,=lease_out
    ldr x10,[x9]
    cbnz x10,fail_corrupt_clear
    ldr x10,[x9,#24]
    cbnz x10,fail_corrupt_clear

    // A valid renewal ACK may update T1 alone. T2 still defaults to 7/8.
    bl acquire_lease
    POLL_DHCP 181002,K18_DHCPC_OK,fail_renew_success
    BOUND_REPLY K18_DHCP_MSG_ACK,1
    mov w0,#120
    mov w1,#240
    bl set_reply_timers
    ldr x9,=reply
    mov w10,#58
    strb w10,[x9,#261]
    INPUT_DHCP 181003,K18_DHCPC_PACKET,fail_explicit_timers  // duplicate T1
    ldr x9,=reply
    mov w10,#255
    strb w10,[x9,#261]
    INPUT_DHCP 181005,K18_DHCPC_OK,fail_renew_success
    POLL_DHCP 193001,K18_DHCPC_EMPTY,fail_renew_success
    POLL_DHCP 193002,K18_DHCPC_CAPACITY,fail_renew_success,258
    BOUND_REPLY K18_DHCP_MSG_ACK,1
    ldr x10,=state
    ldr w10,[x10,#K18_DHCPC_ST_XID]
    rev w10,w10
    str w10,[x9,#4]
    INPUT_DHCP 193002,K18_DHCPC_PACKET,fail_renew_success // pending send
    POLL_DHCP 193002,K18_DHCPC_OK,fail_renew_success
    BOUND_REPLY K18_DHCP_MSG_NAK,1
    mov x0,#249
    bl append_reply_client_id
    INPUT_DHCP 193003,K18_DHCPC_RESTART,fail_nak_restart
    ldr x1,=193003
    bl check_no_lease

    // Restart after the NAK, then reject a delayed ACK from the old exchange.
    ldr x9,=tx
    ldr w27,[x9,#4]
    ldr x0,=state
    ldr x1,=193004
    ldr x2,=tx
    mov x3,#300
    bl k18_dhcp_client_start
    cbnz x0,fail_restart_xid
    BOUND_REPLY K18_DHCP_MSG_OFFER,1
    INPUT_DHCP 193005,K18_DHCPC_OK,fail_restart_xid
    POLL_DHCP 193006,K18_DHCPC_OK,fail_restart_xid
    BOUND_REPLY K18_DHCP_MSG_ACK,1
    str w27,[x9,#4]
    INPUT_DHCP 193007,K18_DHCPC_PACKET,fail_restart_xid

    // With no polls at T1, go directly to REBINDING at T2.
    bl acquire_lease
    POLL_DHCP 316002,K18_DHCPC_OK,fail_rebind
    cmn w2,#1
    b.ne fail_rebind
    BOUND_REPLY K18_DHCP_MSG_NAK,2
    INPUT_DHCP 316003,K18_DHCPC_RESTART,fail_nak_restart
    ldr x1,=316003
    bl check_no_lease

    // Polling exactly at expiry sends nothing and clears the lease.
    bl acquire_lease
    POLL_DHCP 316002,K18_DHCPC_OK,fail_rebind
    POLL_DHCP 361002,K18_DHCPC_TIMEOUT,fail_expiry
    orr x10,x1,x2
    cbnz x10,fail_expiry_clear
    ldr x1,=361002
    bl check_no_lease

    // Corrupting the state to claim a phase prematurely must fail closed.
    bl acquire_lease
    ldr x9,=state
    mov w10,#K18_DHCPC_REBINDING
    str w10,[x9,#K18_DHCPC_ST_MODE]
    POLL_DHCP 1004,K18_DHCPC_STATE,fail_lease_phase_corrupt

    // Fresh client: immediate send, exponential retries, then hard timeout.
    ldr x0,=state
    ldr x1,=config
    bl k18_dhcp_client_init
    cbnz x0,fail_init
    ldr x0,=state
    mov x1,#100
    ldr x2,=tx
    mov x3,#300
    bl k18_dhcp_client_start
    cbnz x0,fail_start
    ldr x0,=state
    mov x1,#199
    ldr x2,=tx
    mov x3,#300
    bl k18_dhcp_client_next_tx
    cmp x0,#K18_DHCPC_EMPTY
    b.ne fail_timer_early
    ldr x0,=state
    mov x1,#200
    ldr x2,=tx
    mov x3,#300
    bl k18_dhcp_client_next_tx
    cbnz x0,fail_retry2
    ldr x0,=state
    mov x1,#399
    ldr x2,=tx
    mov x3,#300
    bl k18_dhcp_client_next_tx
    cmp x0,#K18_DHCPC_EMPTY
    b.ne fail_timer_early
    ldr x0,=state
    mov x1,#400
    ldr x2,=tx
    mov x3,#300
    bl k18_dhcp_client_next_tx
    cbnz x0,fail_retry3
    ldr x0,=state
    mov x1,#800
    ldr x2,=tx
    mov x3,#300
    bl k18_dhcp_client_next_tx
    cbnz x0,fail_retry4
    ldr x0,=state
    mov x1,#1600
    ldr x2,=tx
    mov x3,#300
    bl k18_dhcp_client_next_tx
    cbnz x0,fail_retry5
    ldr x0,=state
    mov x1,#2400
    ldr x2,=tx
    mov x3,#300
    bl k18_dhcp_client_next_tx
    cmp x0,#K18_DHCPC_TIMEOUT
    b.ne fail_timeout

    // Mutated caller-owned state must not create an out-of-bounds attempt.
    ldr x9,=state
    mov w10,#6
    str w10,[x9,#K18_DHCPC_ST_ATTEMPTS]
    ldr x0,=state
    mov x1,#2401
    ldr x2,=tx
    mov x3,#300
    bl k18_dhcp_client_next_tx
    cmp x0,#K18_DHCPC_STATE
    b.ne fail_corrupt_state
    cmp x1,#0
    b.ne fail_corrupt_state

    ldr x0,=pass_msg
    bl semihost_write0
    mov x0,#0x20
    ldr x1,=exit_success
    hlt #0xf000
1:  wfe
    b 1b

// Initialize a lease using ordinary DISCOVER/OFFER/REQUEST/ACK traffic.
acquire_lease:
    stp x29,x30,[sp,#-16]!
    ldr x0,=state
    ldr x1,=config
    bl k18_dhcp_client_init
    cbnz x0,fail_init
    ldr x0,=state
    mov x1,#1000
    ldr x2,=tx
    mov x3,#300
    bl k18_dhcp_client_start
    cbnz x0,fail_start
    mov x0,#K18_DHCP_MSG_OFFER
    mov x1,#1
    bl make_reply
    INPUT_DHCP 1001,K18_DHCPC_OK,fail_offer
    POLL_DHCP 1002,K18_DHCPC_OK,fail_request_emit
    mov x0,#K18_DHCP_MSG_ACK
    mov x1,#1
    bl make_reply
    INPUT_DHCP 1003,K18_DHCPC_OK,fail_ack
    ldp x29,x30,[sp],#16
    ret

check_no_lease:
    stp x29,x30,[sp,#-16]!
    ldr x0,=state
    ldr x2,=lease_out
    bl k18_dhcp_client_lease
    cmp x0,#K18_DHCPC_STATE
    b.ne fail_lease_cutoff
    ldr x9,=lease_out
    ldp x10,x11,[x9]
    orr x10,x10,x11
    ldp x11,x12,[x9,#16]
    orr x10,x10,x11
    orr x10,x10,x12
    cbnz x10,fail_lease_cutoff
    ldr x9,=state
    ldp x10,x11,[x9,#K18_DHCPC_ST_LEASE]
    ldp x12,x13,[x9,#K18_DHCPC_ST_LEASE+16]
    orr x10,x10,x11
    orr x12,x12,x13
    orr x10,x10,x12
    cbnz x10,fail_lease_cutoff
    ldp x29,x30,[sp],#16
    ret

// make_reply(x0=message type, x1=server last octet)
make_reply:
    stp x19,x20,[sp,#-32]!
    mov x19,x0
    mov x20,x1
    ldr x9,=reply
    mov x10,#0
    mov x11,#268
1:  strb wzr,[x9,x10]
    add x10,x10,#1
    cmp x10,x11
    b.lo 1b
    mov w10,#2
    strb w10,[x9]
    mov w10,#1
    strb w10,[x9,#1]
    mov w10,#6
    strb w10,[x9,#2]
    mov w10,#0x12
    strb w10,[x9,#4]
    mov w10,#0x34
    strb w10,[x9,#5]
    mov w10,#0x56
    strb w10,[x9,#6]
    mov w10,#0x78
    strb w10,[x9,#7]
    mov w10,#10
    strb w10,[x9,#16]
    mov w10,#7
    strb w10,[x9,#19]
    ldr x11,=config
    add x11,x11,#K18_DHCPC_CFG_MAC
    mov x12,#0
2:  ldrb w13,[x11,x12]
    strb w13,[x9,#28]
    add x9,x9,#1
    add x12,x12,#1
    cmp x12,#6
    b.lo 2b
    // Restore reply base and cookie.
    sub x9,x9,#6
    mov w10,#99
    strb w10,[x9,#236]
    mov w10,#130
    strb w10,[x9,#237]
    mov w10,#83
    strb w10,[x9,#238]
    mov w10,#99
    strb w10,[x9,#239]
    mov w10,#53
    strb w10,[x9,#240]
    mov w10,#1
    strb w10,[x9,#241]
    strb w19,[x9,#242]
    mov w10,#54
    strb w10,[x9,#243]
    mov w10,#4
    strb w10,[x9,#244]
    mov w10,#10
    strb w10,[x9,#245]
    strb w20,[x9,#248]
    mov w10,#51
    strb w10,[x9,#249]
    mov w10,#4
    strb w10,[x9,#250]
    mov w10,#0x0e
    strb w10,[x9,#253]
    mov w10,#0x10
    strb w10,[x9,#254]
    mov w10,#255
    strb w10,[x9,#255]
    ldp x19,x20,[sp],#32
    ret

// set_reply_timers(w0=T1 seconds, w1=T2 seconds).
set_reply_timers:
    ldr x9,=reply
    mov w10,#58
    strb w10,[x9,#255]
    mov w10,#4
    strb w10,[x9,#256]
    add x9,x9,#256
    lsr w11,w0,#24
    strb w11,[x9,#1]
    lsr w11,w0,#16
    strb w11,[x9,#2]
    lsr w11,w0,#8
    strb w11,[x9,#3]
    strb w0,[x9,#4]
    mov w10,#59
    strb w10,[x9,#5]
    mov w10,#4
    strb w10,[x9,#6]
    lsr w11,w1,#24
    strb w11,[x9,#7]
    lsr w11,w1,#16
    strb w11,[x9,#8]
    lsr w11,w1,#8
    strb w11,[x9,#9]
    strb w1,[x9,#10]
    mov w10,#255
    strb w10,[x9,#11]
    ret

// append_reply_client_id(x0=option offset).
append_reply_client_id:
    ldr x9,=reply
    add x9,x9,x0
    mov w10,#61
    strb w10,[x9],#1
    mov w10,#7
    strb w10,[x9],#1
    mov w10,#1
    strb w10,[x9],#1
    ldr x11,=config
    add x11,x11,#K18_DHCPC_CFG_MAC
    mov x12,#6
1:  ldrb w10,[x11],#1
    strb w10,[x9],#1
    subs x12,x12,#1
    b.ne 1b
    mov w10,#255
    strb w10,[x9]
    ret

semihost_write0:
    mov x1,x0
    mov x0,#4
    hlt #0xf000
    ret
fail_init: ldr x0,=m_init; b fail
fail_start: ldr x0,=m_start; b fail
fail_discover_len: ldr x0,=m_discover_len; b fail
fail_discover: ldr x0,=m_discover; b fail
fail_stale: ldr x0,=m_stale; b fail
fail_offer: ldr x0,=m_offer; b fail
fail_offer_state: ldr x0,=m_offer_state; b fail
fail_offer_packet: ldr x0,=m_offer_packet; b fail
fail_offer_lease: ldr x0,=m_offer_lease; b fail
fail_offer_option: ldr x0,=m_offer_option; b fail
fail_parse_offer: ldr x0,=m_parse_offer; b fail
fail_request_emit: ldr x0,=m_request_emit; b fail
fail_request_type: ldr x0,=m_request_type; b fail
fail_request_fields: ldr x0,=m_request_fields; b fail
fail_request_len: ldr x0,=m_request_len; b fail
fail_wrong_server: ldr x0,=m_wrong_server; b fail
fail_ack: ldr x0,=m_ack; b fail
fail_ack_option: ldr x0,=m_ack_option; b fail
fail_first_request: ldr x0,=m_first_request; b fail
fail_lease: ldr x0,=m_lease; b fail
fail_lease_pre: ldr x0,=m_lease_pre; b fail
fail_lease_fields: ldr x0,=m_lease_fields; b fail
fail_bound_poll: ldr x0,=m_bound_poll; b fail
fail_default_t1: ldr x0,=m_default_t1; b fail
fail_renew_wire: ldr x0,=m_renew_wire; b fail
fail_renew_ack: ldr x0,=m_renew_ack; b fail
fail_renew_nak: ldr x0,=m_renew_nak; b fail
fail_nak_address: ldr x0,=m_nak_address; b fail
fail_nak_option: ldr x0,=m_nak_option; b fail
fail_nak_restart: ldr x0,=m_nak_restart; b fail
fail_renew_retry: ldr x0,=m_renew_retry; b fail
fail_renew_success: ldr x0,=m_renew_success; b fail
fail_lease_cutoff: ldr x0,=m_lease_cutoff; b fail
fail_lease_phase_corrupt: ldr x0,=m_lease_phase_corrupt; b fail
fail_rebind: ldr x0,=m_rebind; b fail
fail_rebind_retry: ldr x0,=m_rebind_retry; b fail
fail_restart_xid: ldr x0,=m_restart_xid; b fail
fail_explicit_timers: ldr x0,=m_explicit_timers; b fail
fail_expiry: ldr x0,=m_expiry; b fail
fail_expiry_clear: ldr x0,=m_expiry_clear; b fail
fail_corrupt: ldr x0,=m_corrupt; b fail
fail_corrupt_clear: ldr x0,=m_corrupt_clear; b fail
fail_timer_early: ldr x0,=m_timer_early; b fail
fail_retry2: ldr x0,=m_retry2; b fail
fail_retry3: ldr x0,=m_retry3; b fail
fail_retry4: ldr x0,=m_retry4; b fail
fail_retry5: ldr x0,=m_retry5; b fail
fail_timeout: ldr x0,=m_timeout; b fail
fail_corrupt_state: ldr x0,=m_corrupt_state; b fail
fail_bad_ip: ldr x0,=m_bad_ip; b fail
fail_bound_mutation: ldr x0,=m_bound_mutation; b fail
fail_after_bound_core: ldr x0,=m_after_bound_core; b fail
fail_after_bound_lease: ldr x0,=m_after_bound_lease; b fail
fail_after_bound_addrs: ldr x0,=m_after_bound_addrs; b fail
fail_after_bound_clock: ldr x0,=m_after_bound_clock; b fail
fail:
    bl semihost_write0
    mov x0,#0x20
    ldr x1,=exit_failure
    hlt #0xf000
2:  wfe
    b 2b

.section .rodata
pass_msg: .asciz "NET_DHCP_CLIENT_MODEL_PASS\n"
m_init: .asciz "NET_DHCPC_FAIL_INIT\n"
m_start: .asciz "NET_DHCPC_FAIL_START\n"
m_discover_len: .asciz "NET_DHCPC_FAIL_DISCOVER_LEN\n"
m_discover: .asciz "NET_DHCPC_FAIL_DISCOVER\n"
m_stale: .asciz "NET_DHCPC_FAIL_STALE\n"
m_offer: .asciz "NET_DHCPC_FAIL_OFFER\n"
m_offer_state: .asciz "NET_DHCPC_FAIL_OFFER_STATE\n"
m_offer_packet: .asciz "NET_DHCPC_FAIL_OFFER_PACKET\n"
m_offer_lease: .asciz "NET_DHCPC_FAIL_OFFER_LEASE\n"
m_offer_option: .asciz "NET_DHCPC_FAIL_OFFER_OPTION\n"
m_parse_offer: .asciz "NET_DHCPC_FAIL_PARSE_OFFER\n"
m_request_emit: .asciz "NET_DHCPC_FAIL_REQUEST_EMIT\n"
m_request_type: .asciz "NET_DHCPC_FAIL_REQUEST_TYPE\n"
m_request_fields: .asciz "NET_DHCPC_FAIL_REQUEST_FIELDS\n"
m_request_len: .asciz "NET_DHCPC_FAIL_REQUEST_LEN\n"
m_wrong_server: .asciz "NET_DHCPC_FAIL_WRONG_SERVER\n"
m_ack: .asciz "NET_DHCPC_FAIL_ACK\n"
m_ack_option: .asciz "NET_DHCPC_FAIL_ACK_OPTION\n"
m_first_request: .asciz "NET_DHCPC_FAIL_FIRST_REQUEST\n"
m_lease: .asciz "NET_DHCPC_FAIL_LEASE\n"
m_lease_pre: .asciz "NET_DHCPC_FAIL_LEASE_PRE\n"
m_lease_fields: .asciz "NET_DHCPC_FAIL_LEASE_FIELDS\n"
m_bound_poll: .asciz "NET_DHCPC_FAIL_BOUND_POLL\n"
m_default_t1: .asciz "NET_DHCPC_FAIL_DEFAULT_T1\n"
m_renew_wire: .asciz "NET_DHCPC_FAIL_RENEW_WIRE\n"
m_renew_ack: .asciz "NET_DHCPC_FAIL_RENEW_ACK\n"
m_renew_nak: .asciz "NET_DHCPC_FAIL_RENEW_NAK\n"
m_nak_address: .asciz "NET_DHCPC_FAIL_NAK_ADDRESS\n"
m_nak_option: .asciz "NET_DHCPC_FAIL_NAK_OPTION\n"
m_nak_restart: .asciz "NET_DHCPC_FAIL_NAK_RESTART\n"
m_renew_retry: .asciz "NET_DHCPC_FAIL_RENEW_RETRY\n"
m_renew_success: .asciz "NET_DHCPC_FAIL_RENEW_SUCCESS\n"
m_lease_cutoff: .asciz "NET_DHCPC_FAIL_LEASE_CUTOFF\n"
m_lease_phase_corrupt: .asciz "NET_DHCPC_FAIL_LEASE_PHASE_CORRUPT\n"
m_rebind: .asciz "NET_DHCPC_FAIL_REBIND\n"
m_rebind_retry: .asciz "NET_DHCPC_FAIL_REBIND_RETRY\n"
m_restart_xid: .asciz "NET_DHCPC_FAIL_RESTART_XID\n"
m_explicit_timers: .asciz "NET_DHCPC_FAIL_EXPLICIT_TIMERS\n"
m_expiry: .asciz "NET_DHCPC_FAIL_EXPIRY\n"
m_expiry_clear: .asciz "NET_DHCPC_FAIL_EXPIRY_CLEAR\n"
m_corrupt: .asciz "NET_DHCPC_FAIL_CORRUPT\n"
m_corrupt_clear: .asciz "NET_DHCPC_FAIL_CLEAR\n"
m_timer_early: .asciz "NET_DHCPC_FAIL_TIMER_EARLY\n"
m_retry2: .asciz "NET_DHCPC_FAIL_RETRY2\n"
m_retry3: .asciz "NET_DHCPC_FAIL_RETRY3\n"
m_retry4: .asciz "NET_DHCPC_FAIL_RETRY4\n"
m_retry5: .asciz "NET_DHCPC_FAIL_RETRY5\n"
m_timeout: .asciz "NET_DHCPC_FAIL_TIMEOUT\n"
m_corrupt_state: .asciz "NET_DHCPC_FAIL_CORRUPT_STATE\n"
m_bad_ip: .asciz "NET_DHCPC_FAIL_BAD_IP\n"
m_bound_mutation: .asciz "NET_DHCPC_FAIL_BOUND_MUTATION\n"
m_after_bound_core: .asciz "NET_DHCPC_FAIL_AFTER_BOUND_CORE\n"
m_after_bound_lease: .asciz "NET_DHCPC_FAIL_AFTER_BOUND_LEASE\n"
m_after_bound_addrs: .asciz "NET_DHCPC_FAIL_AFTER_BOUND_ADDRS\n"
m_after_bound_clock: .asciz "NET_DHCPC_FAIL_AFTER_BOUND_CLOCK\n"
.balign 8
exit_success: .xword 0x20026,0
exit_failure: .xword 0x20026,1

.section .data
.balign 8
config:
    .word 0x12345678
    .byte 0x02,0x00,0x00,0x00,0x00,0x01
    .hword 0
    .word 100
.balign 8
state: .space K18_DHCPC_STATE_BYTES
saved_state: .space K18_DHCPC_STATE_BYTES
tx: .space 300
reply: .space 268
.balign 8
lease_out: .space K18_DHCP_OUT_BYTES
.balign 8
parse_out: .space K18_DHCP_OUT_BYTES
.bss
.balign 16
stack: .space 4096
stack_top:
