#include "net_dhcp_abi.inc"

.macro CHECK_BYTE base, offset, value, failure
    ldr     x9, =\base
    ldrb    w10, [x9, #\offset]
    cmp     w10, #\value
    b.ne    \failure
.endm

.macro CHECK_STATUS call, expected, failure
    bl      \call
    cmp     x0, #\expected
    b.ne    \failure
.endm

.macro SET_LABEL_BYTE label, value
    ldr     x16, =\label
    mov     w17, #\value
    strb    w17, [x16]
.endm

.macro REJECT_CLIENT_OPTION parser, packet, end, code, length, value
    SET_LABEL_BYTE \end + 0, \code
    SET_LABEL_BYTE \end + 1, \length
    ldr     x16, =\end + 2
    .set option_byte, 0
    .rept \length
    mov     w17, #((\value >> (8 * option_byte)) & 255)
    strb    w17, [x16, #option_byte]
    .set option_byte, option_byte + 1
    .endr
    SET_LABEL_BYTE \end + 2 + \length, 255
    ldr     x0, =\packet
    ldr     x1, =(\end - \packet + 3 + \length)
    ldr     x2, =0x12345678
    ldr     x3, =client_mac
    ldr     x4, =dhcp_output
    CHECK_STATUS \parser, K18_DHCP_ERR_OPTION, fail_client_option
.endm

.macro REJECT_CLIENT_OPTIONS packet, end
    .irp parser, k18_net_dhcp4_parse, k18_net_dhcp4_parse_timed
    REJECT_CLIENT_OPTION \parser, \packet, \end, 50, 4, 0x6401a8c0
    REJECT_CLIENT_OPTION \parser, \packet, \end, 55, 1, 1
    REJECT_CLIENT_OPTION \parser, \packet, \end, 57, 2, 0x4002
    .endr
.endm

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    adrp    x9, test_stack_top
    add     x9, x9, :lo12:test_stack_top
    mov     sp, x9

    // A well-formed OFFER with PAD and every supported address option.
    ldr     x0, =offer_packet
    mov     x1, #(offer_packet_end - offer_packet)
    ldr     x2, =0x12345678
    ldr     x3, =client_mac
    ldr     x4, =dhcp_output
    bl      k18_net_dhcp4_parse
    cbnz    x0, fail_offer
    CHECK_BYTE dhcp_output, K18_DHCP_OUT_MESSAGE, 2, fail_offer_fields
    CHECK_BYTE dhcp_output, K18_DHCP_OUT_DNS_COUNT, 2, fail_offer_fields
    CHECK_BYTE dhcp_output, K18_DHCP_OUT_YIADDR + 0, 192, fail_offer_fields
    CHECK_BYTE dhcp_output, K18_DHCP_OUT_YIADDR + 1, 168, fail_offer_fields
    CHECK_BYTE dhcp_output, K18_DHCP_OUT_YIADDR + 2, 1, fail_offer_fields
    CHECK_BYTE dhcp_output, K18_DHCP_OUT_YIADDR + 3, 100, fail_offer_fields
    CHECK_BYTE dhcp_output, K18_DHCP_OUT_SERVER + 3, 1, fail_offer_fields
    CHECK_BYTE dhcp_output, K18_DHCP_OUT_SUBNET + 0, 255, fail_offer_fields
    CHECK_BYTE dhcp_output, K18_DHCP_OUT_SUBNET + 3, 0, fail_offer_fields
    CHECK_BYTE dhcp_output, K18_DHCP_OUT_ROUTER + 3, 1, fail_offer_fields
    CHECK_BYTE dhcp_output, K18_DHCP_OUT_DNS0 + 0, 1, fail_offer_fields
    CHECK_BYTE dhcp_output, K18_DHCP_OUT_DNS0 + 3, 1, fail_offer_fields
    CHECK_BYTE dhcp_output, K18_DHCP_OUT_DNS1 + 0, 8, fail_offer_fields
    CHECK_BYTE dhcp_output, K18_DHCP_OUT_DNS1 + 3, 8, fail_offer_fields
    ldr     x9, =dhcp_output
    ldr     w10, [x9, #K18_DHCP_OUT_LEASE]
    cmp     w10, #3600
    b.ne    fail_offer_fields

    // A timed result includes relay address and deterministic trailing padding.
    ldr     x9, =offer_packet + 24
    ldr     w10, =0xfe0200c0
    str     w10, [x9]
    ldr     x9, =dhcp_output
    mov     x10, #-1
    str     x10, [x9, #40]
    ldr     x0, =offer_packet
    mov     x1, #(offer_packet_end - offer_packet)
    ldr     x2, =0x12345678
    ldr     x3, =client_mac
    ldr     x4, =dhcp_output
    bl      k18_net_dhcp4_parse_timed
    cbnz    x0, fail_timed_relay
    ldr     x9, =dhcp_output
    ldr     x10, [x9, #40]
    ldr     w11, =0xfe0200c0
    cmp     x10, x11
    b.ne    fail_timed_relay
    ldr     x9, =offer_packet + 24
    str     wzr, [x9]

    // An option failure after staging leaves all 48 caller bytes untouched.
    ldr     x9, =dhcp_output
    ldr     x10, =0xa5a5a5a5a5a5a5a5
    stp     x10, x10, [x9]
    stp     x10, x10, [x9, #16]
    stp     x10, x10, [x9, #32]
    ldr     x0, =offer_packet
    mov     x1, #(xoption_end - 1 - offer_packet)
    ldr     x2, =0x12345678
    ldr     x3, =client_mac
    ldr     x4, =dhcp_output
    CHECK_STATUS k18_net_dhcp4_parse_timed, K18_DHCP_ERR_OPTION, fail_timed_transaction
    ldr     x9, =dhcp_output
    ldr     x10, =0xa5a5a5a5a5a5a5a5
    mov     x11, #0
1:  ldr     x12, [x9, x11]
    cmp     x12, x10
    b.ne    fail_timed_transaction
    add     x11, x11, #8
    cmp     x11, #48
    b.lo    1b

    // ACK and NAK message types are accepted; parser state is reset per call.
    mov     w9, #5
    ldr     x10, =xoffer_msg_type
    strb    w9, [x10]
    ldr     x0, =offer_packet
    mov     x1, #(offer_packet_end - offer_packet)
    ldr     x2, =0x12345678
    ldr     x3, =client_mac
    ldr     x4, =dhcp_output
    bl      k18_net_dhcp4_parse
    cbnz    x0, fail_ack
    mov     w9, #6
    ldr     x10, =xoffer_msg_type
    strb    w9, [x10]
    ldr     x0, =offer_packet
    mov     x1, #(offer_packet_end - offer_packet)
    ldr     x2, =0x12345678
    ldr     x3, =client_mac
    ldr     x4, =dhcp_output
    bl      k18_net_dhcp4_parse
    cbnz    x0, fail_nak
    mov     w9, #2
    ldr     x10, =xoffer_msg_type
    strb    w9, [x10]

    // Client-only options are forbidden in OFFER, ACK, and NAK.
    REJECT_CLIENT_OPTIONS offer_packet, xoption_end - 1
    SET_LABEL_BYTE xoffer_msg_type, K18_DHCP_MSG_ACK
    REJECT_CLIENT_OPTIONS offer_packet, xoption_end - 1
    REJECT_CLIENT_OPTIONS nak_packet, nak_end
    SET_LABEL_BYTE xoffer_msg_type, K18_DHCP_MSG_OFFER
    SET_LABEL_BYTE xoption_end - 1, 255

    // XID, chaddr, and cookie mismatches must reject the reply.
    ldr     x9, =offer_packet
    ldrb    w10, [x9, #7]
    eor     w10, w10, #1
    strb    w10, [x9, #7]
    ldr     x0, =offer_packet
    mov     x1, #(offer_packet_end - offer_packet)
    ldr     x2, =0x12345678
    ldr     x3, =client_mac
    ldr     x4, =dhcp_output
    bl      k18_net_dhcp4_parse
    cmp     x0, #K18_DHCP_ERR_CLIENT
    b.ne    fail_xid
    ldr     x9, =offer_packet
    ldrb    w10, [x9, #7]
    eor     w10, w10, #1
    strb    w10, [x9, #7]
    ldr     x9, =offer_packet
    ldrb    w10, [x9, #28]
    eor     w10, w10, #1
    strb    w10, [x9, #28]
    ldr     x0, =offer_packet
    mov     x1, #(offer_packet_end - offer_packet)
    ldr     x2, =0x12345678
    ldr     x3, =client_mac
    ldr     x4, =dhcp_output
    bl      k18_net_dhcp4_parse
    cmp     x0, #K18_DHCP_ERR_CLIENT
    b.ne    fail_chaddr
    ldr     x9, =offer_packet
    ldrb    w10, [x9, #28]
    eor     w10, w10, #1
    strb    w10, [x9, #28]
    ldr     x9, =offer_packet
    ldrb    w10, [x9, #236]
    eor     w10, w10, #1
    strb    w10, [x9, #236]
    ldr     x0, =offer_packet
    mov     x1, #(offer_packet_end - offer_packet)
    ldr     x2, =0x12345678
    ldr     x3, =client_mac
    ldr     x4, =dhcp_output
    bl      k18_net_dhcp4_parse
    cmp     x0, #K18_DHCP_ERR_FORMAT
    b.ne    fail_cookie
    ldr     x9, =offer_packet
    ldrb    w10, [x9, #236]
    eor     w10, w10, #1
    strb    w10, [x9, #236]

    // Missing END, overlong option, duplicate message type, overload, bad known
    // option length, and unknown option skipping.
    ldr     x0, =offer_packet
    mov     x1, #(offer_packet_end - offer_packet - 1)
    ldr     x2, =0x12345678
    ldr     x3, =client_mac
    ldr     x4, =dhcp_output
    bl      k18_net_dhcp4_parse
    cmp     x0, #K18_DHCP_ERR_OPTION
    b.ne    fail_missing_end
    ldr     x9, =offer_packet
    mov     w10, #250
    ldr     x9, =xoption_lease_length
    strb    w10, [x9]
    ldr     x0, =offer_packet
    mov     x1, #(offer_packet_end - offer_packet)
    ldr     x2, =0x12345678
    ldr     x3, =client_mac
    ldr     x4, =dhcp_output
    bl      k18_net_dhcp4_parse
    cmp     x0, #K18_DHCP_ERR_OPTION
    b.ne    fail_option_overrun
    mov     w10, #4
    ldr     x9, =xoption_lease_length
    strb    w10, [x9]
    SET_LABEL_BYTE offer_packet_end - 1, 53
    SET_LABEL_BYTE xoption_end + 0, 1
    SET_LABEL_BYTE xoption_end + 1, 2
    SET_LABEL_BYTE xoption_end + 2, 255
    ldr     x0, =offer_packet
    mov     x1, #(offer_packet_end - offer_packet + 3)
    ldr     x2, =0x12345678
    ldr     x3, =client_mac
    ldr     x4, =dhcp_output
    bl      k18_net_dhcp4_parse
    cmp     x0, #K18_DHCP_ERR_OPTION
    b.ne    fail_duplicate
    SET_LABEL_BYTE offer_packet_end - 1, 52
    SET_LABEL_BYTE xoption_end + 0, 1
    SET_LABEL_BYTE xoption_end + 1, 1
    SET_LABEL_BYTE xoption_end + 2, 255
    ldr     x0, =offer_packet
    mov     x1, #(offer_packet_end - offer_packet + 3)
    ldr     x2, =0x12345678
    ldr     x3, =client_mac
    ldr     x4, =dhcp_output
    bl      k18_net_dhcp4_parse
    cmp     x0, #K18_DHCP_ERR_OPTION
    b.ne    fail_overload
    SET_LABEL_BYTE offer_packet_end - 1, 1
    SET_LABEL_BYTE xoption_end + 0, 1
    SET_LABEL_BYTE xoption_end + 1, 3
    SET_LABEL_BYTE xoption_end + 2, 255
    ldr     x0, =offer_packet
    mov     x1, #(offer_packet_end - offer_packet + 3)
    ldr     x2, =0x12345678
    ldr     x3, =client_mac
    ldr     x4, =dhcp_output
    bl      k18_net_dhcp4_parse
    cmp     x0, #K18_DHCP_ERR_OPTION
    b.ne    fail_known_length
    SET_LABEL_BYTE offer_packet_end - 1, 222
    SET_LABEL_BYTE xoption_end + 0, 2
    SET_LABEL_BYTE xoption_end + 1, 0
    SET_LABEL_BYTE xoption_end + 2, 0
    SET_LABEL_BYTE xoption_end + 3, 255
    ldr     x0, =offer_packet
    mov     x1, #(offer_packet_end - offer_packet + 4)
    ldr     x2, =0x12345678
    ldr     x3, =client_mac
    ldr     x4, =dhcp_output
    bl      k18_net_dhcp4_parse
    cbnz    x0, fail_unknown
    // Restore the original END following the original lease option.
    SET_LABEL_BYTE offer_packet_end - 1, 255

    // Reject packet/output overlap and pointer arithmetic wrap without access.
    ldr     x0, =offer_packet
    mov     x1, #(offer_packet_end - offer_packet)
    ldr     x2, =0x12345678
    ldr     x3, =client_mac
    mov     x4, x0
    bl      k18_net_dhcp4_parse
    cmp     x0, #K18_DHCP_ERR_ARGUMENT
    b.ne    fail_overlap
    mov     x0, #-16
    mov     x1, #240
    ldr     x2, =0x12345678
    ldr     x3, =client_mac
    ldr     x4, =dhcp_output
    bl      k18_net_dhcp4_parse
    cmp     x0, #K18_DHCP_ERR_ARGUMENT
    b.ne    fail_wrap
    ldr     x0, =offer_packet
    mov     x1, #(offer_packet_end - offer_packet)
    ldr     x2, =0x12345678
    mov     x3, #-4
    ldr     x4, =dhcp_output
    bl      k18_net_dhcp4_parse
    cmp     x0, #K18_DHCP_ERR_ARGUMENT
    b.ne    fail_mac_wrap
    ldr     x0, =offer_packet
    mov     x1, #1501
    ldr     x2, =0x12345678
    ldr     x3, =client_mac
    ldr     x4, =dhcp_output
    bl      k18_net_dhcp4_parse
    cmp     x0, #K18_DHCP_ERR_LENGTH
    b.ne    fail_max_length

    // More than the fixed option budget fails even when all options are PAD.
    ldr     x10, =offer_packet
    add     x10, x10, #240
    mov     x9, #0
.Lfill_pad_options:
    strb    wzr, [x10, x9]
    add     x9, x9, #1
    cmp     x9, #129
    b.lo    .Lfill_pad_options
    mov     w11, #255
    strb    w11, [x10, x9]
    ldr     x0, =offer_packet
    mov     x1, #370
    ldr     x2, =0x12345678
    ldr     x3, =client_mac
    ldr     x4, =dhcp_output
    bl      k18_net_dhcp4_parse
    cmp     x0, #K18_DHCP_ERR_OPTION
    b.ne    fail_option_count

    // Build a valid DISCOVER and check header, client ID, parameter list and end.
    ldr     x0, =build_buffer
    mov     x1, #K18_DHCP_DISCOVER_BYTES
    mov     x2, #K18_DHCP_MSG_DISCOVER
    ldr     x3, =0x12345678
    ldr     x4, =client_mac
    mov     x5, xzr
    mov     x6, xzr
    bl      k18_net_dhcp4_build
    cbnz    x0, fail_build_discover
    cmp     x1, #K18_DHCP_DISCOVER_BYTES
    b.ne    fail_build_discover
    ldr     x9, =build_buffer
    ldrb    w10, [x9]
    cmp     w10, #1
    b.ne    fail_build_discover
    ldrb    w10, [x9, #28]
    cmp     w10, #2
    b.ne    fail_build_discover
    ldrb    w10, [x9, #240]
    cmp     w10, #53
    b.ne    fail_build_discover
    ldrb    w10, [x9, #242]
    cmp     w10, #K18_DHCP_MSG_DISCOVER
    b.ne    fail_build_discover
    ldrb    w10, [x9, #246]
    cmp     w10, #2
    b.ne    fail_build_discover
    ldrb    w10, [x9, #259 - 1]
    cmp     w10, #255
    b.ne    fail_build_discover

    // Source MAC aliases the builder output and must be snapshotted.
    ldr     x9, =build_alias
    ldr     x10, =client_mac
    mov     x11, #0
.Lseed_build_alias:
    ldrb    w12, [x10, x11]
    strb    w12, [x9, x11]
    add     x11, x11, #1
    cmp     x11, #6
    b.lo    .Lseed_build_alias
    ldr     x0, =build_alias
    mov     x1, #K18_DHCP_DISCOVER_BYTES
    mov     x2, #K18_DHCP_MSG_DISCOVER
    ldr     x3, =0x12345678
    ldr     x4, =build_alias
    mov     x5, xzr
    mov     x6, xzr
    bl      k18_net_dhcp4_build
    cbnz    x0, fail_build_alias
    ldr     x9, =build_alias
    add     x10, x9, #28
    ldr     x11, =client_mac
    mov     x12, #0
.Lcheck_build_alias:
    ldrb    w13, [x10, x12]
    ldrb    w14, [x11, x12]
    cmp     w13, w14
    b.ne    fail_build_alias
    ldr     x15, =build_alias
    add     x15, x15, #246                 // client-id MAC bytes
    ldrb    w13, [x15, x12]
    cmp     w13, w14
    b.ne    fail_build_alias
    add     x12, x12, #1
    cmp     x12, #6
    b.lo    .Lcheck_build_alias

    // Invalid output/MAC pointer spans are rejected before touching memory.
    mov     x0, #-8
    mov     x1, #K18_DHCP_DISCOVER_BYTES
    mov     x2, #K18_DHCP_MSG_DISCOVER
    ldr     x3, =0x12345678
    ldr     x4, =client_mac
    mov     x5, xzr
    mov     x6, xzr
    bl      k18_net_dhcp4_build
    cmp     x0, #K18_DHCP_ERR_ARGUMENT
    b.ne    fail_build_wrap
    ldr     x0, =build_buffer
    mov     x1, #K18_DHCP_DISCOVER_BYTES
    mov     x2, #K18_DHCP_MSG_DISCOVER
    ldr     x3, =0x12345678
    mov     x4, #-4
    mov     x5, xzr
    mov     x6, xzr
    bl      k18_net_dhcp4_build
    cmp     x0, #K18_DHCP_ERR_ARGUMENT
    b.ne    fail_build_mac_wrap
    ldr     x0, =build_buffer
    mov     x1, #K18_DHCP_DISCOVER_BYTES
    mov     x2, #99
    ldr     x3, =0x12345678
    ldr     x4, =client_mac
    mov     x5, xzr
    mov     x6, xzr
    bl      k18_net_dhcp4_build
    cmp     x0, #K18_DHCP_ERR_FORMAT
    b.ne    fail_build_type

    // Build REQUEST and verify requested address/server-id and capacity failure.
    ldr     x0, =build_buffer
    mov     x1, #K18_DHCP_REQUEST_BYTES
    mov     x2, #K18_DHCP_MSG_REQUEST
    ldr     x3, =0x12345678
    ldr     x4, =client_mac
    ldr     x5, =requested_ip
    ldr     x6, =server_id
    bl      k18_net_dhcp4_build
    cbnz    x0, fail_build_request
    cmp     x1, #K18_DHCP_REQUEST_BYTES
    b.ne    fail_build_request
    ldr     x9, =build_buffer
    ldrb    w10, [x9, #240]
    cmp     w10, #53
    b.ne    fail_build_request
    ldrb    w10, [x9, #(240 + 3)]
    cmp     w10, #50
    b.ne    fail_build_request
    ldrb    w10, [x9, #(240 + 9)]
    cmp     w10, #54
    b.ne    fail_build_request
    CHECK_BYTE build_buffer, 242, K18_DHCP_MSG_REQUEST, fail_build_request
    CHECK_BYTE build_buffer, 245, 192, fail_build_request
    CHECK_BYTE build_buffer, 246, 168, fail_build_request
    CHECK_BYTE build_buffer, 247, 1, fail_build_request
    CHECK_BYTE build_buffer, 248, 100, fail_build_request
    CHECK_BYTE build_buffer, 251, 192, fail_build_request
    CHECK_BYTE build_buffer, 252, 168, fail_build_request
    CHECK_BYTE build_buffer, 253, 1, fail_build_request
    CHECK_BYTE build_buffer, 254, 1, fail_build_request
    ldrb    w10, [x9, #(K18_DHCP_REQUEST_BYTES - 1)]
    cmp     w10, #255
    b.ne    fail_build_request
    ldr     x0, =build_buffer
    mov     x1, #(K18_DHCP_REQUEST_BYTES - 1)
    mov     x2, #K18_DHCP_MSG_REQUEST
    ldr     x3, =0x12345678
    ldr     x4, =client_mac
    ldr     x5, =requested_ip
    ldr     x6, =server_id
    bl      k18_net_dhcp4_build
    cmp     x0, #K18_DHCP_ERR_CAPACITY
    b.ne    fail_build_capacity

    ldr     x0, =msg_pass
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_success
    hlt     #0xf000
1:  wfe
    b       1b

fail_offer:             ldr x0, =msg_offer; b test_fail
fail_offer_fields:      ldr x0, =msg_offer_fields; b test_fail
fail_timed_relay:       ldr x0, =msg_timed_relay; b test_fail
fail_timed_transaction: ldr x0, =msg_timed_transaction; b test_fail
fail_ack:                ldr x0, =msg_ack; b test_fail
fail_nak:                ldr x0, =msg_nak; b test_fail
fail_client_option:      ldr x0, =msg_client_option; b test_fail
fail_xid:                ldr x0, =msg_xid; b test_fail
fail_chaddr:             ldr x0, =msg_chaddr; b test_fail
fail_cookie:             ldr x0, =msg_cookie; b test_fail
fail_missing_end:        ldr x0, =msg_missing_end; b test_fail
fail_option_overrun:     ldr x0, =msg_option_overrun; b test_fail
fail_option_count:       ldr x0, =msg_option_count; b test_fail
fail_duplicate:          ldr x0, =msg_duplicate; b test_fail
fail_overload:           ldr x0, =msg_overload; b test_fail
fail_known_length:       ldr x0, =msg_known_length; b test_fail
fail_unknown:            ldr x0, =msg_unknown; b test_fail
fail_overlap:            ldr x0, =msg_overlap; b test_fail
fail_wrap:               ldr x0, =msg_wrap; b test_fail
fail_mac_wrap:           ldr x0, =msg_mac_wrap; b test_fail
fail_max_length:         ldr x0, =msg_max_length; b test_fail
fail_build_discover:     ldr x0, =msg_build_discover; b test_fail
fail_build_request:      ldr x0, =msg_build_request; b test_fail
fail_build_capacity:     ldr x0, =msg_build_capacity; b test_fail
fail_build_alias:        ldr x0, =msg_build_alias; b test_fail
fail_build_wrap:         ldr x0, =msg_build_wrap; b test_fail
fail_build_mac_wrap:     ldr x0, =msg_build_mac_wrap; b test_fail
fail_build_type:         ldr x0, =msg_build_type; b test_fail
test_fail:
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_failure
    hlt     #0xf000
2:  wfe
    b       2b

semihost_write0:
    mov     x1, x0
    mov     x0, #0x04
    hlt     #0xf000
    ret

.section .rodata,"a"
msg_pass:               .asciz "NET_DHCP_MODEL_PASS\n"
msg_offer:              .asciz "NET_DHCP_FAIL_OFFER\n"
msg_offer_fields:       .asciz "NET_DHCP_FAIL_OFFER_FIELDS\n"
msg_timed_relay:        .asciz "NET_DHCP_FAIL_TIMED_RELAY\n"
msg_timed_transaction:  .asciz "NET_DHCP_FAIL_TIMED_TRANSACTION\n"
msg_ack:                .asciz "NET_DHCP_FAIL_ACK\n"
msg_nak:                .asciz "NET_DHCP_FAIL_NAK\n"
msg_client_option:      .asciz "NET_DHCP_FAIL_CLIENT_OPTION\n"
msg_xid:                .asciz "NET_DHCP_FAIL_XID\n"
msg_chaddr:             .asciz "NET_DHCP_FAIL_CHADDR\n"
msg_cookie:             .asciz "NET_DHCP_FAIL_COOKIE\n"
msg_missing_end:        .asciz "NET_DHCP_FAIL_MISSING_END\n"
msg_option_overrun:     .asciz "NET_DHCP_FAIL_OPTION_OVERRUN\n"
msg_option_count:       .asciz "NET_DHCP_FAIL_OPTION_COUNT\n"
msg_duplicate:          .asciz "NET_DHCP_FAIL_DUPLICATE\n"
msg_overload:           .asciz "NET_DHCP_FAIL_OVERLOAD\n"
msg_known_length:       .asciz "NET_DHCP_FAIL_KNOWN_LENGTH\n"
msg_unknown:            .asciz "NET_DHCP_FAIL_UNKNOWN\n"
msg_overlap:            .asciz "NET_DHCP_FAIL_OVERLAP\n"
msg_wrap:               .asciz "NET_DHCP_FAIL_WRAP\n"
msg_mac_wrap:           .asciz "NET_DHCP_FAIL_MAC_WRAP\n"
msg_max_length:         .asciz "NET_DHCP_FAIL_MAX_LENGTH\n"
msg_build_discover:     .asciz "NET_DHCP_FAIL_BUILD_DISCOVER\n"
msg_build_request:      .asciz "NET_DHCP_FAIL_BUILD_REQUEST\n"
msg_build_capacity:     .asciz "NET_DHCP_FAIL_BUILD_CAPACITY\n"
msg_build_alias:        .asciz "NET_DHCP_FAIL_BUILD_ALIAS\n"
msg_build_wrap:         .asciz "NET_DHCP_FAIL_BUILD_WRAP\n"
msg_build_mac_wrap:     .asciz "NET_DHCP_FAIL_BUILD_MAC_WRAP\n"
msg_build_type:         .asciz "NET_DHCP_FAIL_BUILD_TYPE\n"
.balign 8
exit_success: .xword 0x20026, 0
exit_failure: .xword 0x20023, 1

.section .data,"aw"
.balign 8
client_mac: .byte 0x02,0x11,0x22,0x33,0x44,0x55
requested_ip: .byte 192,168,1,100
server_id: .byte 192,168,1,1
.balign 4
offer_packet:
    .byte 2,1,6,0, 0x12,0x34,0x56,0x78
    .zero 8
    .byte 192,168,1,100
    .zero 8
    .byte 0x02,0x11,0x22,0x33,0x44,0x55
    .zero 202
    .byte 99,130,83,99
    .byte 0 // PAD
    .byte 53,1
xoffer_msg_type: .byte 2
    .byte 54,4,192,168,1,1
    .byte 1,4,255,255,255,0
    .byte 3,4,192,168,1,1
    .byte 6,8,1,1,1,1,8,8,8,8
    .byte 51,4
xoption_lease: .byte 0,0,14,16
xoption_lease_length = xoption_lease - 1
    .byte 255
xoption_end:
offer_packet_end:
.space 256, 0
nak_packet:
    .byte 2,1,6,0, 0x12,0x34,0x56,0x78
    .zero 20
    .byte 0x02,0x11,0x22,0x33,0x44,0x55
    .zero 202
    .byte 99,130,83,99
    .byte 53,1,K18_DHCP_MSG_NAK
    .byte 54,4,192,168,1,1
nak_end:
    .byte 255
    .space 6, 0
.balign 8
dhcp_output: .space 48
build_buffer: .space K18_DHCP_REQUEST_BYTES + 8
build_alias: .space K18_DHCP_DISCOVER_BYTES

.section .bss,"aw",%nobits
.balign 16
.skip 8192
test_stack_top:
