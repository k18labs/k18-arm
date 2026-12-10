// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
#include "net_dhcp_abi.inc"

.equ K18_DHCP_BUILD_BOUND_REQUEST, 256 // internal selector, not a wire type

.section .text.net_dhcp,"ax"
.balign 4

// x0=bounded BOOTP/DHCP reply, x1=actual bytes, x2=host xid,
// x3=expected MAC, x4=aligned output. No payload reads use wide loads.
.global k18_net_dhcp4_parse
.type k18_net_dhcp4_parse,%function
k18_net_dhcp4_parse:
    mov     x8, #K18_DHCP_OUT_BYTES
    b       .Lparse_reply
.size k18_net_dhcp4_parse, .-k18_net_dhcp4_parse

.global k18_net_dhcp4_parse_timed
.type k18_net_dhcp4_parse_timed,%function
k18_net_dhcp4_parse_timed:
    mov     x8, #K18_DHCP_TIMED_OUT_BYTES
.Lparse_reply:
    cbz     x0, .Lparse_argument
    cbz     x3, .Lparse_argument
    cbz     x4, .Lparse_argument
    tst     x4, #3
    b.ne    .Lparse_argument
    cmp     x1, #K18_DHCP_BOOTP_BYTES
    b.lo    .Lparse_length
    cmp     x1, #K18_DHCP_MAX_BYTES
    b.hi    .Lparse_length
    adds    x9, x0, x1
    b.cs    .Lparse_argument
    adds    x10, x4, x8
    b.cs    .Lparse_argument
    cmp     x0, x10
    b.hs    .Lparse_disjoint
    cmp     x4, x9
    b.lo    .Lparse_argument
.Lparse_disjoint:
    adds    x9, x3, #6
    b.cs    .Lparse_argument

    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                         // packet
    mov     x20, x8                         // output record size
    uxtw    x21, w2                         // expected xid
    mov     x22, x3                         // expected MAC pointer
    mov     x23, x4                         // output
    add     x24, x19, #K18_DHCP_BOOTP_BYTES // option cursor
    add     x25, x19, x1                    // packet end
    mov     x26, xzr                        // option count
    mov     w27, wzr                        // seen-option flags
    add     x28, sp, #96                    // private result record

    // Validate BOOTP reply identity and the DHCP cookie before parsing options.
    ldrb    w9, [x19, #0]
    cmp     w9, #2
    b.ne    .Lparse_client_saved
    ldrb    w9, [x19, #1]
    cmp     w9, #1
    b.ne    .Lparse_client_saved
    ldrb    w9, [x19, #2]
    cmp     w9, #6
    b.ne    .Lparse_client_saved
    ldrb    w9, [x19, #4]
    ldrb    w10, [x19, #5]
    ldrb    w11, [x19, #6]
    ldrb    w12, [x19, #7]
    orr     w9, w10, w9, lsl #8
    orr     w9, w11, w9, lsl #8
    orr     w9, w12, w9, lsl #8
    cmp     w9, w21
    b.ne    .Lparse_client_saved
    add     x10, sp, #144
    mov     x16, #0
.Lparse_mac_copy:
    ldrb    w9, [x22, x16]
    strb    w9, [x10, x16]
    add     x16, x16, #1
    cmp     x16, #6
    b.lo    .Lparse_mac_copy
    mov     x16, #0
.Lparse_mac_compare:
    add     x10, x19, #28
    ldrb    w9, [x10, x16]
    add     x10, sp, #144
    ldrb    w10, [x10, x16]
    cmp     w9, w10
    b.ne    .Lparse_client_saved
    add     x16, x16, #1
    cmp     x16, #6
    b.lo    .Lparse_mac_compare
    ldrb    w9, [x19, #236]
    cmp     w9, #99
    b.ne    .Lparse_bad_saved
    ldrb    w9, [x19, #237]
    cmp     w9, #130
    b.ne    .Lparse_bad_saved
    ldrb    w9, [x19, #238]
    cmp     w9, #83
    b.ne    .Lparse_bad_saved
    ldrb    w9, [x19, #239]
    cmp     w9, #99
    b.ne    .Lparse_bad_saved

    // Stage output privately so malformed options never publish partial state.
    stp     xzr, xzr, [x28]
    stp     xzr, xzr, [x28, #16]
    stp     xzr, xzr, [x28, #32]
    add     x11, x19, #16
    mov     x15, #K18_DHCP_OUT_YIADDR
    bl      .Lparse_copy4
    add     x11, x19, #24
    mov     x15, #K18_DHCP_OUT_GIADDR
    bl      .Lparse_copy4

.Lparse_option_loop:
    cmp     x24, x25
    b.hs    .Lparse_option_error
    add     x26, x26, #1
    cmp     x26, #K18_DHCP_MAX_OPTIONS
    b.hi    .Lparse_option_error
    ldrb    w13, [x24]
    add     x24, x24, #1
    cmp     w13, #255
    b.eq    .Lparse_options_done
    cbz     w13, .Lparse_option_loop // DHCP PAD
    cmp     x24, x25
    b.hs    .Lparse_option_error
    ldrb    w14, [x24]
    add     x11, x24, #1
    adds    x12, x11, x14
    b.cs    .Lparse_option_error
    cmp     x12, x25
    b.hi    .Lparse_option_error
    mov     x24, x12                        // next TLV, after validation

    // These client options are forbidden in every server reply (RFC 2131).
    cmp     w13, #50                         // requested IP address
    b.eq    .Lparse_option_error
    cmp     w13, #55                         // parameter request list
    b.eq    .Lparse_option_error
    cmp     w13, #57                         // maximum message size
    b.eq    .Lparse_option_error
    cmp     w13, #52                         // option overload unsupported
    b.eq    .Lparse_option_error
    cmp     w13, #53
    b.eq    .Lparse_msg_type
    cmp     w13, #54
    b.eq    .Lparse_server
    cmp     w13, #56                         // message
    b.eq    .Lparse_option_loop
    cmp     w13, #60                         // vendor class identifier
    b.eq    .Lparse_option_loop
    cmp     w13, #61
    b.eq    .Lparse_client_id
    orr     w27, w27, #256                    // forbidden in NAK, even if zero
    cmp     w13, #1
    b.eq    .Lparse_subnet
    cmp     w13, #3
    b.eq    .Lparse_router
    cmp     w13, #6
    b.eq    .Lparse_dns
    cmp     w13, #51
    b.eq    .Lparse_lease
    cmp     w13, #58
    b.eq    .Lparse_t1
    cmp     w13, #59
    b.eq    .Lparse_t2
    b       .Lparse_option_loop              // unknown, well-formed TLV

.Lparse_msg_type:
    cmp     w14, #1
    b.ne    .Lparse_option_error
    tbnz    w27, #0, .Lparse_option_error
    ldrb    w9, [x11]
    cmp     w9, #K18_DHCP_MSG_OFFER
    b.eq    .Lparse_msg_type_ok
    cmp     w9, #K18_DHCP_MSG_ACK
    b.eq    .Lparse_msg_type_ok
    cmp     w9, #K18_DHCP_MSG_NAK
    b.ne    .Lparse_option_error
.Lparse_msg_type_ok:
    strb    w9, [x28, #K18_DHCP_OUT_MESSAGE]
    orr     w27, w27, #1
    b       .Lparse_option_loop

.Lparse_server:
    cmp     w14, #4
    b.ne    .Lparse_option_error
    tbnz    w27, #1, .Lparse_option_error
    mov     x15, #K18_DHCP_OUT_SERVER
    mov     w16, #4
    orr     w27, w27, #2
    bl      .Lparse_copy4
    b       .Lparse_option_loop

.Lparse_client_id:
    // The client sends Ethernet type + MAC in option 61. An echoed identifier
    // must match it (RFC 6842). The legacy entry point only decodes syntax.
    cmp     x20, #K18_DHCP_TIMED_OUT_BYTES
    b.ne    .Lparse_option_loop
    cmp     w14, #7
    b.ne    .Lparse_option_error
    tbnz    w27, #9, .Lparse_option_error
    orr     w27, w27, #512
    ldrb    w9, [x11], #1
    cmp     w9, #1
    b.ne    .Lparse_client_saved
    add     x10, sp, #144
    mov     x16, #0
.Lparse_client_id_compare:
    ldrb    w9, [x11, x16]
    ldrb    w12, [x10, x16]
    cmp     w9, w12
    b.ne    .Lparse_client_saved
    add     x16, x16, #1
    cmp     x16, #6
    b.lo    .Lparse_client_id_compare
    b       .Lparse_option_loop

.Lparse_subnet:
    cmp     w14, #4
    b.ne    .Lparse_option_error
    tbnz    w27, #2, .Lparse_option_error
    mov     x15, #K18_DHCP_OUT_SUBNET
    mov     w16, #4
    orr     w27, w27, #4
    bl      .Lparse_copy4
    b       .Lparse_option_loop

.Lparse_router:
    cmp     w14, #4
    b.lo    .Lparse_option_error
    tst     w14, #3
    b.ne    .Lparse_option_error
    tbnz    w27, #3, .Lparse_option_error
    mov     x15, #K18_DHCP_OUT_ROUTER
    mov     w16, #4
    orr     w27, w27, #8
    bl      .Lparse_copy4
    b       .Lparse_option_loop

.Lparse_dns:
    cmp     w14, #4
    b.lo    .Lparse_option_error
    tst     w14, #3
    b.ne    .Lparse_option_error
    cmp     w14, #32
    b.hi    .Lparse_option_error
    tbnz    w27, #4, .Lparse_option_error
    lsr     w9, w14, #2
    cmp     w9, #2
    mov     w10, #2
    csel    w9, w9, w10, lo
    strb    w9, [x28, #K18_DHCP_OUT_DNS_COUNT]
    orr     w27, w27, #16
    mov     x15, #K18_DHCP_OUT_DNS0
    mov     w16, #4
    bl      .Lparse_copy4
    cmp     w14, #8
    b.lo    .Lparse_option_loop
    add     x11, x11, #4
    mov     x15, #K18_DHCP_OUT_DNS1
    mov     w16, #4
    bl      .Lparse_copy4
    b       .Lparse_option_loop

.Lparse_lease:
    mov     x15, #K18_DHCP_OUT_LEASE
    mov     w17, #32
    b       .Lparse_seconds
.Lparse_t1:
    mov     x15, #K18_DHCP_OUT_T1
    mov     w17, #64
    b       .Lparse_seconds
.Lparse_t2:
    mov     x15, #K18_DHCP_OUT_T2
    mov     w17, #128
.Lparse_seconds:
    cmp     w14, #4
    b.ne    .Lparse_option_error
    tst     w27, w17
    b.ne    .Lparse_option_error
    orr     w27, w27, w17
    ldrb    w9, [x11]
    ldrb    w10, [x11, #1]
    ldrb    w16, [x11, #2]
    ldrb    w17, [x11, #3]
    orr     w9, w10, w9, lsl #8
    orr     w9, w16, w9, lsl #8
    orr     w9, w17, w9, lsl #8
    cbnz    w9, .Lparse_store_seconds
    cmp     x15, #K18_DHCP_OUT_LEASE
    b.ne    .Lparse_option_error
.Lparse_store_seconds:
    str     w9, [x28, x15]
    b       .Lparse_option_loop

.Lparse_copy4:
    mov     x17, #0
.Lparse_copy4_loop:
    cmp     x17, #4
    b.hs    .Lparse_copy4_done
    ldrb    w9, [x11, x17]
    add     x10, x28, x15
    strb    w9, [x10, x17]
    add     x17, x17, #1
    b       .Lparse_copy4_loop
.Lparse_copy4_done:
    ret

.Lparse_options_done:
    and     w9, w27, #3
    cmp     w9, #3                             // msg type + server-id required
    b.ne    .Lparse_option_error
    cmp     x20, #K18_DHCP_TIMED_OUT_BYTES
    b.ne    .Lparse_publish_begin
    ldrb    w9, [x28, #K18_DHCP_OUT_MESSAGE]
    cmp     w9, #K18_DHCP_MSG_NAK
    b.ne    .Lparse_publish_begin
    tbnz    w27, #8, .Lparse_option_error
    // NAK requires zero ciaddr, yiaddr, and siaddr. giaddr may identify a relay.
    add     x11, x19, #12
    add     x12, x19, #24
.Lparse_nak_addresses:
    ldrb    w9, [x11], #1
    cbnz    w9, .Lparse_bad_saved
    cmp     x11, x12
    b.lo    .Lparse_nak_addresses
.Lparse_publish_begin:
    mov     x16, #0
.Lparse_publish:
    ldrb    w9, [x28, x16]
    strb    w9, [x23, x16]
    add     x16, x16, #1
    cmp     x16, x20
    b.lo    .Lparse_publish
    mov     x0, #K18_DHCP_ERR_OK
    b       .Lparse_return
.Lparse_client_saved:
    mov     w26, #K18_DHCP_ERR_CLIENT
    b       .Lparse_saved_error
.Lparse_bad_saved:
    mov     w26, #K18_DHCP_ERR_FORMAT
    b       .Lparse_saved_error
.Lparse_option_error:
    mov     w26, #K18_DHCP_ERR_OPTION
.Lparse_saved_error:
    mov     w0, w26
.Lparse_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
.Lparse_argument:
    mov     x0, #K18_DHCP_ERR_ARGUMENT
    ret
.Lparse_length:
    mov     x0, #K18_DHCP_ERR_LENGTH
    ret
.size k18_net_dhcp4_parse_timed, .-k18_net_dhcp4_parse_timed

.global k18_net_dhcp4_build_bound_request
.type k18_net_dhcp4_build_bound_request,%function
k18_net_dhcp4_build_bound_request:
    mov     x5, x4
    mov     x4, x3
    mov     x3, x2
    mov     x2, #K18_DHCP_BUILD_BOUND_REQUEST
    b       .Lbuild_bound_entry
.size k18_net_dhcp4_build_bound_request, .-k18_net_dhcp4_build_bound_request

// x0=buffer, x1=capacity, x2=DISCOVER|REQUEST, x3=xid,
// x4=client MAC, x5=requested IPv4 (REQUEST), x6=server IPv4 (REQUEST).
// MAC and address fields are snapshotted before the destination is cleared.
.global k18_net_dhcp4_build
.type k18_net_dhcp4_build,%function
k18_net_dhcp4_build:
    cbz     x0, .Lbuild_argument
    cbz     x4, .Lbuild_argument
    cmp     x2, #K18_DHCP_MSG_DISCOVER
    b.eq    .Lbuild_discover_size
    cmp     x2, #K18_DHCP_MSG_REQUEST
    b.eq    .Lbuild_request_size
    b       .Lbuild_format
.Lbuild_discover_size:
    mov     x8, #K18_DHCP_DISCOVER_BYTES
    b       .Lbuild_sizes_ready
.Lbuild_request_size:
    cbz     x5, .Lbuild_argument
    cbz     x6, .Lbuild_argument
    mov     x8, #K18_DHCP_REQUEST_BYTES
    b       .Lbuild_sizes_ready
.Lbuild_bound_entry:
    cbz     x0, .Lbuild_argument
    cbz     x4, .Lbuild_argument
    cbz     x5, .Lbuild_argument
    mov     x8, #K18_DHCP_BOUND_REQUEST_BYTES
.Lbuild_sizes_ready:
    cmp     x1, x8
    b.lo    .Lbuild_capacity
    adds    x9, x0, x8
    b.cs    .Lbuild_argument
    adds    x9, x4, #6
    b.cs    .Lbuild_argument
    cmp     x2, #K18_DHCP_MSG_DISCOVER
    b.eq    .Lbuild_spans_valid
    adds    x9, x5, #4
    b.cs    .Lbuild_argument
    cmp     x2, #K18_DHCP_BUILD_BOUND_REQUEST
    b.eq    .Lbuild_spans_valid
    adds    x9, x6, #4
    b.cs    .Lbuild_argument

.Lbuild_spans_valid:
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    uxtw    x22, w3
    mov     x23, x4
    mov     x24, x5
    mov     x25, x6
    mov     x26, x8
    // Snapshot all caller-owned input bytes before clearing an aliased output.
    mov     x27, #0
.Lbuild_mac_copy:
    ldrb    w9, [x23, x27]
    add     x10, sp, #96
    strb    w9, [x10, x27]
    add     x27, x27, #1
    cmp     x27, #6
    b.lo    .Lbuild_mac_copy
    cmp     x21, #K18_DHCP_MSG_DISCOVER
    b.eq    .Lbuild_zero
    mov     x27, #0
.Lbuild_ip_copy:
    ldrb    w9, [x24, x27]
    add     x10, sp, #104
    strb    w9, [x10, x27]
    cmp     x21, #K18_DHCP_BUILD_BOUND_REQUEST
    b.eq    .Lbuild_ip_next
    ldrb    w9, [x25, x27]
    add     x10, sp, #108
    strb    w9, [x10, x27]
.Lbuild_ip_next:
    add     x27, x27, #1
    cmp     x27, #4
    b.lo    .Lbuild_ip_copy

.Lbuild_zero:
    mov     x27, #0
.Lbuild_zero_loop:
    strb    wzr, [x19, x27]
    add     x27, x27, #1
    cmp     x27, x26
    b.lo    .Lbuild_zero_loop
    mov     w9, #1
    strb    w9, [x19, #0]                   // BOOTREQUEST
    strb    w9, [x19, #1]                   // Ethernet
    mov     w9, #6
    strb    w9, [x19, #2]
    lsr     w9, w22, #24
    strb    w9, [x19, #4]
    lsr     w9, w22, #16
    strb    w9, [x19, #5]
    lsr     w9, w22, #8
    strb    w9, [x19, #6]
    strb    w22, [x19, #7]
    cmp     x21, #K18_DHCP_BUILD_BOUND_REQUEST
    b.eq    .Lbuild_ciaddr
    mov     w9, #0x80
    strb    w9, [x19, #10]                  // broadcast flag
    b       .Lbuild_hardware
.Lbuild_ciaddr:
    ldrb    w9, [sp, #104]
    strb    w9, [x19, #12]                  // leased address, wire byte order
    ldrb    w9, [sp, #105]
    strb    w9, [x19, #13]
    ldrb    w9, [sp, #106]
    strb    w9, [x19, #14]
    ldrb    w9, [sp, #107]
    strb    w9, [x19, #15]
.Lbuild_hardware:
    mov     x27, #0
.Lbuild_chaddr:
    add     x10, sp, #96
    ldrb    w9, [x10, x27]
    add     x10, x19, #28
    strb    w9, [x10, x27]
    add     x27, x27, #1
    cmp     x27, #6
    b.lo    .Lbuild_chaddr
    mov     w9, #99
    strb    w9, [x19, #236]
    mov     w9, #130
    strb    w9, [x19, #237]
    mov     w9, #83
    strb    w9, [x19, #238]
    mov     w9, #99
    strb    w9, [x19, #239]
    add     x28, x19, #K18_DHCP_BOOTP_BYTES
    mov     w9, #53
    strb    w9, [x28], #1
    mov     w9, #1
    strb    w9, [x28], #1
    mov     w9, #K18_DHCP_MSG_DISCOVER
    cmp     x21, #K18_DHCP_MSG_DISCOVER
    b.eq    .Lbuild_msg_ready
    mov     w9, #K18_DHCP_MSG_REQUEST
.Lbuild_msg_ready:
    strb    w9, [x28], #1
    cmp     x21, #K18_DHCP_MSG_REQUEST
    b.ne    .Lbuild_clientid
    mov     w9, #50
    strb    w9, [x28], #1
    mov     w9, #4
    strb    w9, [x28], #1
    mov     x27, #0
.Lbuild_reqip:
    add     x10, sp, #104
    ldrb    w9, [x10, x27]
    strb    w9, [x28], #1
    add     x27, x27, #1
    cmp     x27, #4
    b.lo    .Lbuild_reqip
    mov     w9, #54
    strb    w9, [x28], #1
    mov     w9, #4
    strb    w9, [x28], #1
    mov     x27, #0
.Lbuild_serverid:
    add     x10, sp, #108
    ldrb    w9, [x10, x27]
    strb    w9, [x28], #1
    add     x27, x27, #1
    cmp     x27, #4
    b.lo    .Lbuild_serverid
.Lbuild_clientid:
    mov     w9, #61
    strb    w9, [x28], #1
    mov     w9, #7
    strb    w9, [x28], #1
    mov     w9, #1
    strb    w9, [x28], #1             // Ethernet client identifier type
    mov     x27, #0
.Lbuild_client_mac:
    add     x10, sp, #96
    ldrb    w9, [x10, x27]
    strb    w9, [x28], #1
    add     x27, x27, #1
    cmp     x27, #6
    b.lo    .Lbuild_client_mac
    mov     w9, #55
    strb    w9, [x28], #1
    mov     w9, #4
    strb    w9, [x28], #1
    mov     w9, #1
    strb    w9, [x28], #1
    mov     w9, #3
    strb    w9, [x28], #1
    mov     w9, #6
    strb    w9, [x28], #1
    mov     w9, #51
    strb    w9, [x28], #1
    mov     w9, #255
    strb    w9, [x28]
    mov     x0, #K18_DHCP_ERR_OK
    mov     x1, x26
    b       .Lbuild_return
.Lbuild_capacity:
    mov     x0, #K18_DHCP_ERR_CAPACITY
    mov     x1, xzr
    ret
.Lbuild_format:
    mov     x0, #K18_DHCP_ERR_FORMAT
    mov     x1, xzr
    ret
.Lbuild_argument:
    mov     x0, #K18_DHCP_ERR_ARGUMENT
    mov     x1, xzr
    ret
.Lbuild_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret

.size k18_net_dhcp4_build, .-k18_net_dhcp4_build
