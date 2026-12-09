// SPDX-License-Identifier: Apache-2.0
#include "net_icmp6_abi.inc"
.section .text.net_icmp6,"ax"
.balign 4

// Packet storage may be unaligned even when the IP view is aligned.
.macro .Li6_read_be32 value,tmp,packet,offset
    ldrb \value,[\packet,#\offset]
    ldrb \tmp,[\packet,#(\offset+1)]
    lsl \value,\value,#24
    orr \value,\value,\tmp,lsl #16
    ldrb \tmp,[\packet,#(\offset+2)]
    orr \value,\value,\tmp,lsl #8
    ldrb \tmp,[\packet,#(\offset+3)]
    orr \value,\value,\tmp
.endm

// x0 validated IPv6 view, x1 ICMPv6 bytes (unaligned is allowed), x2 hop-limit,
// x3 disjoint 80-byte output aligned to 8 bytes.
.global k18_net_icmp6_parse
.type k18_net_icmp6_parse,%function
k18_net_icmp6_parse:
    stp x19,x20,[sp,#-96]!
    stp x21,x22,[sp,#16]
    stp x23,x24,[sp,#32]
    stp x25,x26,[sp,#48]
    stp x27,x28,[sp,#64]
    stp x29,x30,[sp,#80]
    mov x19,x0; mov x20,x1; mov x21,x2; mov x22,x3
    cbz x19,.Li6_arg
    cbz x20,.Li6_arg
    cbz x22,.Li6_arg
    tst x19,#7
    b.ne .Li6_arg
    tst x22,#7
    b.ne .Li6_arg
    adds x9,x19,#K18_NET_IP_OUT_BYTES
    b.cs .Li6_arg
    adds x10,x22,#K18_ICMP6_OUT_BYTES
    b.cs .Li6_arg
    cmp x22,x9
    b.hs .Li6_viewok
    cmp x19,x10
    b.lo .Li6_arg
.Li6_viewok:
    ldrb w9,[x19,#K18_NET_IP_OUT_FAMILY]
    cmp w9,#6
    b.ne .Li6_unsupported
    ldrb w9,[x19,#K18_NET_IP_OUT_PROTOCOL]
    cmp w9,#58
    b.ne .Li6_unsupported
    cmp x21,#255
    b.ne .Li6_format
    ldr x23,[x19,#K18_NET_IP_OUT_LENGTH]
    cmp x23,#8
    b.lo .Li6_length
    mov x9,#K18_ICMP6_MAX_BYTES
    cmp x23,x9
    b.hi .Li6_length
    ldr x24,[x19,#K18_NET_IP_OUT_PAYLOAD]
    cmp x24,x20
    b.ne .Li6_arg
    adds x9,x20,x23
    b.cs .Li6_arg
    // Prove the output does not overlap the wire span before publishing to it.
    adds x10,x22,#K18_ICMP6_OUT_BYTES
    b.cs .Li6_arg
    cmp x22,x9
    b.hs .Li6_packet_disjoint
    cmp x20,x10
    b.lo .Li6_arg
.Li6_packet_disjoint:
    mov x0,x19; mov x1,x20; mov x2,x23; mov x3,#58
    bl k18_net_transport_checksum
    cbnz x1,.Li6_arg
    cbnz x0,.Li6_checksum
    ldrb w9,[x20]
    cmp w9,#133
    b.eq .Li6_rs
    cmp w9,#134
    b.eq .Li6_ra
    cmp w9,#135
    b.eq .Li6_ns
    cmp w9,#136
    b.eq .Li6_na
    b .Li6_unsupported
.Li6_rs:
    cmp x23,#8
    b.lo .Li6_length
    ldrb w9,[x20,#1]
    cbnz w9,.Li6_format
    ldrb w9,[x20,#4]
    ldrb w10,[x20,#5]
    orr w9,w9,w10
    ldrb w10,[x20,#6]
    orr w9,w9,w10
    ldrb w10,[x20,#7]
    orr w9,w9,w10
    cbnz w9,.Li6_format
    // A sourced RS must use a link-local source. An unspecified source is
    // permitted only when sent to ff02::2 (all routers).
    ldr x9,[x19,#K18_NET_IP_OUT_SOURCE]
    ldr x10,[x19,#K18_NET_IP_OUT_SOURCE+8]
    orr x11,x9,x10
    cbnz x11,.Li6_rs_linklocal
    ldrb w9,[x19,#K18_NET_IP_OUT_DEST]
    cmp w9,#0xff
    b.ne .Li6_format
    ldrb w9,[x19,#K18_NET_IP_OUT_DEST+1]
    cmp w9,#2
    b.ne .Li6_format
    add x11,x19,#K18_NET_IP_OUT_DEST
    mov x10,#2
.Li6_rs_allrouters_tail:
    cmp x10,#15
    b.hs .Li6_rs_allrouters_last
    ldrb w9,[x11,x10]
    cbnz w9,.Li6_format
    add x10,x10,#1
    b .Li6_rs_allrouters_tail
.Li6_rs_allrouters_last:
    ldrb w9,[x19,#K18_NET_IP_OUT_DEST+15]
    cmp w9,#2
    b.ne .Li6_format
    b .Li6_rs_rules_done
.Li6_rs_linklocal:
    ldrb w9,[x19,#K18_NET_IP_OUT_SOURCE]
    cmp w9,#0xfe
    b.ne .Li6_format
    ldrb w9,[x19,#K18_NET_IP_OUT_SOURCE+1]
    and w9,w9,#0xc0
    cmp w9,#0x80
    b.ne .Li6_format
    // Link-local RS may use unicast destinations, but multicast RS is only
    // valid for the all-routers group ff02::2.
    ldrb w9,[x19,#K18_NET_IP_OUT_DEST]
    cmp w9,#0xff
    b.ne .Li6_rs_rules_done
    ldrb w9,[x19,#K18_NET_IP_OUT_DEST+1]
    cmp w9,#2
    b.ne .Li6_format
    add x11,x19,#K18_NET_IP_OUT_DEST
    mov x10,#2
.Li6_rs_linklocal_tail:
    cmp x10,#15
    b.hs .Li6_rs_linklocal_last
    ldrb w9,[x11,x10]
    cbnz w9,.Li6_format
    add x10,x10,#1
    b .Li6_rs_linklocal_tail
.Li6_rs_linklocal_last:
    ldrb w9,[x19,#K18_NET_IP_OUT_DEST+15]
    cmp w9,#2
    b.ne .Li6_format
.Li6_rs_rules_done:
    mov x25,#8
    b .Li6_source_rules_rs
.Li6_ra:
    cmp x23,#16
    b.lo .Li6_length
    ldrb w9,[x20,#1]
    cbnz w9,.Li6_format
    ldrb w9,[x19,#K18_NET_IP_OUT_SOURCE]
    cmp w9,#0xfe
    b.ne .Li6_format
    ldrb w9,[x19,#K18_NET_IP_OUT_SOURCE+1]
    and w9,w9,#0xc0
    cmp w9,#0x80
    b.ne .Li6_format
    // A multicast RA must go to ff02::1. Unicast delivery must have a
    // specified destination; the caller checks that address is local.
    ldp x9,x10,[x19,#K18_NET_IP_OUT_DEST]
    orr x11,x9,x10
    cbz x11,.Li6_format
    ldrb w11,[x19,#K18_NET_IP_OUT_DEST]
    cmp w11,#0xff
    b.ne .Li6_ra_dest_ok
    cmp x9,#0x2ff
    b.ne .Li6_format
    ror x10,x10,#56
    cmp x10,#1
    b.ne .Li6_format
.Li6_ra_dest_ok:
    mov x25,#16
    b .Li6_options
.Li6_ns:
    cmp x23,#24
    b.lo .Li6_length
    ldrb w9,[x20,#1]
    cbnz w9,.Li6_format
    ldrb w9,[x20,#4]
    ldrb w10,[x20,#5]
    orr w9,w9,w10
    ldrb w10,[x20,#6]
    orr w9,w9,w10
    ldrb w10,[x20,#7]
    orr w9,w9,w10
    cbnz w9,.Li6_format
    // IPv6 multicast source addresses are never valid NS sources.
    ldrb w9,[x19,#K18_NET_IP_OUT_SOURCE]
    cmp w9,#0xff
    b.eq .Li6_format
    add x9,x20,#8
    ldrb w10,[x9]
    cmp w10,#0xff
    b.eq .Li6_format
    // If the destination is multicast it must be this target's solicited-node
    // address. Otherwise accept only unicast delivery directly to the target.
    ldrb w10,[x19,#K18_NET_IP_OUT_DEST]
    cmp w10,#0xff
    b.eq .Li6_ns_solicited
    add x10,x20,#8
    add x11,x19,#K18_NET_IP_OUT_DEST
    mov x12,xzr
.Li6_ns_unicast_loop:
    ldrb w13,[x10,x12]
    ldrb w14,[x11,x12]
    cmp w13,w14
    b.ne .Li6_format
    add x12,x12,#1
    cmp x12,#16
    b.lo .Li6_ns_unicast_loop
    // An unspecified NS source cannot be used for a unicast solicitation.
    ldr x9,[x19,#K18_NET_IP_OUT_SOURCE]
    ldr x10,[x19,#K18_NET_IP_OUT_SOURCE+8]
    orr x9,x9,x10
    cbz x9,.Li6_format
    b .Li6_ns_rules_done
.Li6_ns_solicited:
    ldrb w9,[x19,#K18_NET_IP_OUT_DEST+1]
    cmp w9,#2
    b.ne .Li6_format
    mov x10,#2
.Li6_ns_zero_loop:
    cmp x10,#11
    b.hs .Li6_ns_marker
    add x15,x19,#K18_NET_IP_OUT_DEST
    ldrb w9,[x15,x10]
    cbnz w9,.Li6_format
    add x10,x10,#1
    b .Li6_ns_zero_loop
.Li6_ns_marker:
    ldrb w9,[x19,#K18_NET_IP_OUT_DEST+11]
    cmp w9,#1
    b.ne .Li6_format
    ldrb w9,[x19,#K18_NET_IP_OUT_DEST+12]
    cmp w9,#0xff
    b.ne .Li6_format
    mov x10,#0
    add x11,x19,#K18_NET_IP_OUT_DEST+13
    add x12,x20,#21
.Li6_ns_suffix_loop:
    ldrb w13,[x11,x10]
    ldrb w14,[x12,x10]
    cmp w13,w14
    b.ne .Li6_format
    add x10,x10,#1
    cmp x10,#3
    b.lo .Li6_ns_suffix_loop
    b .Li6_ns_rules_done
.Li6_ns_rules_done:
    mov x25,#24
    b .Li6_source_rules_ns
.Li6_na:
    cmp x23,#24
    b.lo .Li6_length
    ldrb w9,[x19,#K18_NET_IP_OUT_SOURCE]
    cmp w9,#0xff
    b.eq .Li6_format
    ldrb w9,[x20,#1]
    cbnz w9,.Li6_format
    ldrb w9,[x20,#4]
    and w10,w9,#0x1f
    cbnz w10,.Li6_format
    ldrb w10,[x20,#5]
    ldrb w11,[x20,#6]
    orr w10,w10,w11
    ldrb w11,[x20,#7]
    orr w10,w10,w11
    cbnz w10,.Li6_format
    add x10,x20,#8
    ldrb w11,[x10]
    cmp w11,#0xff
    b.eq .Li6_format
    // Solicited flag (bit 30) is forbidden for multicast destination.
    tbz w9,#6,.Li6_na_flags_ok
    ldrb w10,[x19,#K18_NET_IP_OUT_DEST]
    cmp w10,#0xff
    b.eq .Li6_format
.Li6_na_flags_ok:
    ldr x9,[x19,#K18_NET_IP_OUT_SOURCE]
    ldr x10,[x19,#K18_NET_IP_OUT_SOURCE+8]
    orr x9,x9,x10
    cbz x9,.Li6_format
    // Solicited NA requires a specified unicast destination. Unsolicited NA
    // is sent to the link-local all-nodes group ff02::1.
    ldrb w9,[x20,#4]
    tbnz w9,#6,.Li6_na_solicited_dest
    ldrb w9,[x19,#K18_NET_IP_OUT_DEST]
    cmp w9,#0xff
    b.ne .Li6_format
    ldrb w9,[x19,#K18_NET_IP_OUT_DEST+1]
    cmp w9,#2
    b.ne .Li6_format
    add x11,x19,#K18_NET_IP_OUT_DEST
    mov x10,#2
.Li6_na_allnodes_zero:
    cmp x10,#15
    b.hs .Li6_na_allnodes_last
    ldrb w9,[x11,x10]
    cbnz w9,.Li6_format
    add x10,x10,#1
    b .Li6_na_allnodes_zero
.Li6_na_allnodes_last:
    ldrb w9,[x19,#K18_NET_IP_OUT_DEST+15]
    cmp w9,#1
    b.ne .Li6_format
    b .Li6_na_dest_ok
.Li6_na_solicited_dest:
    ldrb w9,[x19,#K18_NET_IP_OUT_DEST]
    cmp w9,#0xff
    b.eq .Li6_format
    add x11,x19,#K18_NET_IP_OUT_DEST
    mov x10,xzr
.Li6_na_unicast_zero:
    ldrb w9,[x11,x10]
    cbnz w9,.Li6_na_dest_ok
    add x10,x10,#1
    cmp x10,#16
    b.lo .Li6_na_unicast_zero
    b .Li6_format
.Li6_na_dest_ok:
    mov x25,#24
    b .Li6_options
.Li6_source_rules_rs:
    // RS source may be unspecified; otherwise no additional source restriction.
    b .Li6_options
.Li6_source_rules_ns:
    // Unspecified NS source cannot carry an SLLA option (checked after scan).
    b .Li6_options
.Li6_options:
    ldrb w24,[x20]
    mov w26,wzr
    // Save validated option pointers. Publish no fields before the final
    // option and source checks pass. SLLA and TLLA cannot coexist.
    mov x21,xzr
    mov x29,xzr
    mov x27,x20
    add x27,x27,x25
    sub x28,x23,x25
.Li6_opt_loop:
    cbz x28,.Li6_opt_done
    cmp x28,#2
    b.lo .Li6_length
    ldrb w9,[x27,#1]
    cbz w9,.Li6_format
    lsl x10,x9,#3
    cmp x10,x28
    b.hi .Li6_length
    ldrb w11,[x27]
    cmp w11,#1
    b.eq .Li6_opt_ll
    cmp w11,#2
    b.eq .Li6_opt_ll
    cmp w11,#3
    b.eq .Li6_opt_prefix
    cmp w24,#134
    b.ne .Li6_opt_next
    cmp w11,#5
    b.ne .Li6_opt_next
    // Validate the fixed MTU option size. The product uses its local MTU.
    cmp w9,#1
    b.ne .Li6_format
    b .Li6_opt_next
.Li6_opt_ll:
    cmp w9,#1
    b.ne .Li6_format
    cmp w11,#1
    b.eq .Li6_slla
    // TLLA is only meaningful on NA; other message types reject it.
    ldrb w12,[x20]
    cmp w12,#136
    b.ne .Li6_format
    tbz w26,#1,.Li6_tlla
    b .Li6_format
.Li6_slla:
    cmp w24,#136
    b.eq .Li6_format
    tbz w26,#0,.Li6_store_slla
    b .Li6_format
.Li6_store_slla:
    orr w26,w26,#1
    mov x21,x27
    b .Li6_opt_next
.Li6_tlla:
    orr w26,w26,#2
    mov x21,x27
    b .Li6_opt_next
.Li6_opt_prefix:
    cmp w24,#134
    b.ne .Li6_format
    cmp w9,#4
    b.ne .Li6_format
    ldrb w12,[x27,#2]
    cmp w12,#128
    b.hi .Li6_format
    .Li6_read_be32 w12,w14,x27,4
    .Li6_read_be32 w13,w14,x27,8
    cmp w13,w12
    b.hi .Li6_format
    tbz w26,#2,.Li6_store_prefix
    b .Li6_format
.Li6_store_prefix:
    orr w26,w26,#4
    mov x29,x27
.Li6_opt_next:
    add x27,x27,x10
    sub x28,x28,x10
    b .Li6_opt_loop
.Li6_opt_done:
    // NS from :: must not include SLLA.
    cmp w24,#135
    b.eq .Li6_unspecified_rule
    cmp w24,#133
    b.ne .Li6_publish
.Li6_unspecified_rule:
    ldr x9,[x19,#K18_NET_IP_OUT_SOURCE]
    ldr x10,[x19,#K18_NET_IP_OUT_SOURCE+8]
    orr x9,x9,x10
    cbnz x9,.Li6_publish
    tbz w26,#0,.Li6_publish
    b .Li6_format
.Li6_publish:
    mov x9,#K18_ICMP6_OUT_BYTES
    mov x10,x22
.Li6_clear_out:
    str xzr,[x10],#8
    subs x9,x9,#8
    b.ne .Li6_clear_out
    cbz x21,.Li6_publish_header
    add x12,x22,#K18_ICMP6_OUT_SLLA
    add x13,x22,#K18_ICMP6_OUT_TLLA
    tst w26,#K18_ICMP6_OPT_SLLA
    csel x12,x12,x13,ne
    add x13,x21,#2
    mov x14,xzr
.Li6_copy_ll_loop:
    ldrb w15,[x13,x14]
    strb w15,[x12,x14]
    add x14,x14,#1
    cmp x14,#6
    b.lo .Li6_copy_ll_loop
.Li6_publish_header:
    strb w24,[x22,#K18_ICMP6_OUT_TYPE]
    ldrb w10,[x20,#1]
    strb w10,[x22,#K18_ICMP6_OUT_CODE]
    .Li6_read_be32 w10,w11,x20,4
    str w10,[x22,#K18_ICMP6_OUT_FLAGS]
    cmp w24,#134
    b.eq .Li6_publish_ra
    cmp w24,#135
    b.eq .Li6_target
    cmp w24,#136
    b.ne .Li6_done_publish
.Li6_target:
    add x10,x20,#8
    add x13,x22,#K18_ICMP6_OUT_TARGET
    mov x11,xzr
.Li6_copy_target_loop:
    ldrb w12,[x10,x11]
    strb w12,[x13,x11]
    add x11,x11,#1
    cmp x11,#16
    b.lo .Li6_copy_target_loop
    b .Li6_done_publish
.Li6_publish_ra:
    lsr w11,w10,#24
    strb w11,[x22,#K18_ICMP6_OUT_RA_HOP_LIMIT]
    lsr w11,w10,#16
    strb w11,[x22,#K18_ICMP6_OUT_RA_FLAGS]
    strh w10,[x22,#K18_ICMP6_OUT_ROUTER_LIFETIME]
    .Li6_read_be32 w10,w11,x20,8
    str w10,[x22,#K18_ICMP6_OUT_RA_REACHABLE]
    .Li6_read_be32 w10,w11,x20,12
    str w10,[x22,#K18_ICMP6_OUT_RA_RETRANS]
    cbz x29,.Li6_done_publish
    ldrb w10,[x29,#2]
    strb w10,[x22,#K18_ICMP6_OUT_PREFIX_LEN]
    ldrb w10,[x29,#3]
    strb w10,[x22,#K18_ICMP6_OUT_PREFIX_FLAGS]
    .Li6_read_be32 w10,w11,x29,4
    str w10,[x22,#K18_ICMP6_OUT_PREFIX_VALID]
    .Li6_read_be32 w10,w11,x29,8
    str w10,[x22,#K18_ICMP6_OUT_PREFIX_PREFERRED]
    add x12,x29,#16
    add x13,x22,#K18_ICMP6_OUT_PREFIX
    mov x14,xzr
.Li6_copy_prefix_loop:
    ldrb w15,[x12,x14]
    strb w15,[x13,x14]
    add x14,x14,#1
    cmp x14,#16
    b.lo .Li6_copy_prefix_loop
.Li6_done_publish:
    strb w26,[x22,#K18_ICMP6_OUT_OPTION_MASK]
    mov x0,#K18_ICMP6_OK
    b .Li6_return
.Li6_arg: mov x0,#K18_ICMP6_ARGUMENT; b .Li6_return
.Li6_length: mov x0,#K18_ICMP6_LENGTH; b .Li6_return
.Li6_format: mov x0,#K18_ICMP6_FORMAT; b .Li6_return
.Li6_checksum: mov x0,#K18_ICMP6_CHECKSUM; b .Li6_return
.Li6_unsupported: mov x0,#K18_ICMP6_UNSUPPORTED
.Li6_return:
    ldp x29,x30,[sp,#80]
    ldp x27,x28,[sp,#64]
    ldp x25,x26,[sp,#48]
    ldp x23,x24,[sp,#32]
    ldp x21,x22,[sp,#16]
    ldp x19,x20,[sp],#96
    ret

// Build an RS, NS, or NA into a bounded caller buffer. The input tuple is the
// same 64-byte validated IP view ABI; output is disjoint and 4-byte aligned.
// Optional link-layer address is a six-byte span checked before any write.
.global k18_net_icmp6_build
.type k18_net_icmp6_build,%function
k18_net_icmp6_build:
    stp x19,x20,[sp,#-112]!
    stp x21,x22,[sp,#16]
    stp x23,x24,[sp,#32]
    stp x25,x26,[sp,#48]
    stp x27,x28,[sp,#64]
    stp x29,x30,[sp,#80]
    str xzr,[sp,#96]
    mov x19,x0; mov x20,x1; mov x21,x2; mov x22,x3
    mov x23,x4; mov x24,x5; mov x25,x6; mov x26,x7
    cbz x19,.Lib_arg
    cbz x24,.Lib_arg
    tst x19,#7
    b.ne .Lib_arg
    tst x24,#3
    b.ne .Lib_arg
    adds x9,x19,#K18_NET_IP_OUT_BYTES
    b.cs .Lib_arg
    ldrb w9,[x19,#K18_NET_IP_OUT_FAMILY]
    cmp w9,#6
    b.ne .Lib_unsupported
    ldrb w9,[x19,#K18_NET_IP_OUT_PROTOCOL]
    cmp w9,#58
    b.ne .Lib_unsupported
    cmp x20,#133
    b.eq .Lib_type_ok
    cmp x20,#135
    b.eq .Lib_type_ok
    cmp x20,#136
    b.ne .Lib_unsupported
.Lib_type_ok:
    cmp x23,#0
    b.eq .Lib_no_ll
    cmp x23,#6
    b.ne .Lib_arg
    cbz x22,.Lib_arg
    adds x10,x22,#6
    b.cs .Lib_arg
    b .Lib_ll_ok
.Lib_no_ll:
    cbnz x22,.Lib_arg
.Lib_ll_ok:
    mov x27,#8
    cmp x20,#133
    b.eq .Lib_size_ready
    mov x27,#24
.Lib_size_ready:
    cbz x23,.Lib_total_ready
    add x27,x27,#8
.Lib_total_ready:
    cmp x25,x27
    b.lo .Lib_capacity
    adds x9,x24,x27
    b.cs .Lib_arg
    mov x28,x9
    // Reject overlap with the six-byte link-layer input before any write.
    cbz x23,.Lib_ll_disjoint
    cmp x24,x10
    b.hs .Lib_ll_disjoint
    cmp x22,x28
    b.lo .Lib_arg
.Lib_ll_disjoint:
    // Output may not alias the tuple, target, or optional link-layer input.
    adds x10,x19,#K18_NET_IP_OUT_BYTES
    b.cs .Lib_arg
    cmp x24,x10
    b.hs .Lib_disjoint_target
    cmp x19,x9
    b.lo .Lib_arg
.Lib_disjoint_target:
    cmp x20,#133
    b.eq .Lib_endpoint_rules
    cbz x21,.Lib_arg
    adds x10,x21,#16
    b.cs .Lib_arg
    cmp x24,x10
    b.hs .Lib_target_nonmulti
    cmp x21,x9
    b.lo .Lib_arg
.Lib_target_nonmulti:
    ldrb w10,[x21]
    cmp w10,#0xff
    b.eq .Lib_format
    b .Lib_endpoint_rules
.Lib_endpoint_rules:
    cmp x20,#133
    b.eq .Lib_rs_source
    // NS and NA cannot originate at a multicast IPv6 address.
    ldrb w9,[x19,#K18_NET_IP_OUT_SOURCE]
    cmp w9,#0xff
    b.eq .Lib_format
    cmp x20,#135
    b.eq .Lib_ns_destination
    // NA cannot originate at ::.
    ldr x9,[x19,#K18_NET_IP_OUT_SOURCE]
    ldr x10,[x19,#K18_NET_IP_OUT_SOURCE+8]
    orr x9,x9,x10
    cbz x9,.Lib_format
    b .Lib_check_na_flags
.Lib_rs_source:
    ldr x9,[x19,#K18_NET_IP_OUT_SOURCE]
    ldr x10,[x19,#K18_NET_IP_OUT_SOURCE+8]
    orr x11,x9,x10
    cbz x11,.Lib_rs_unspecified
    ldrb w9,[x19,#K18_NET_IP_OUT_SOURCE]
    cmp w9,#0xff
    b.eq .Lib_format
    cmp w9,#0xfe
    b.ne .Lib_format
    ldrb w9,[x19,#K18_NET_IP_OUT_SOURCE+1]
    and w9,w9,#0xc0
    cmp w9,#0x80
    b.ne .Lib_format
    // Link-local RS may be unicast; multicast must be ff02::2.
    ldrb w9,[x19,#K18_NET_IP_OUT_DEST]
    cmp w9,#0xff
    b.ne .Lib_source_rules
    b .Lib_rs_allrouters
.Lib_rs_unspecified:
    b .Lib_rs_allrouters
.Lib_rs_allrouters:
    ldrb w9,[x19,#K18_NET_IP_OUT_DEST]
    cmp w9,#0xff
    b.ne .Lib_format
    ldrb w9,[x19,#K18_NET_IP_OUT_DEST+1]
    cmp w9,#2
    b.ne .Lib_format
    add x11,x19,#K18_NET_IP_OUT_DEST
    mov x10,#2
.Lib_rs_tail:
    cmp x10,#15
    b.hs .Lib_rs_last
    ldrb w9,[x11,x10]
    cbnz w9,.Lib_format
    add x10,x10,#1
    b .Lib_rs_tail
.Lib_rs_last:
    ldrb w9,[x19,#K18_NET_IP_OUT_DEST+15]
    cmp w9,#2
    b.ne .Lib_format
    b .Lib_source_rules
.Lib_ns_destination:
    // Destination is either the target unicast address or its solicited-node
    // multicast address. An unspecified source requires the latter.
    ldr x9,[x19,#K18_NET_IP_OUT_SOURCE]
    ldr x10,[x19,#K18_NET_IP_OUT_SOURCE+8]
    orr x11,x9,x10
    ldrb w9,[x19,#K18_NET_IP_OUT_DEST]
    cmp w9,#0xff
    b.eq .Lib_ns_solicited
    cbz x11,.Lib_format
    add x10,x19,#K18_NET_IP_OUT_DEST
    mov x11,xzr
.Lib_ns_unicast_loop:
    ldrb w12,[x10,x11]
    ldrb w13,[x21,x11]
    cmp w12,w13
    b.ne .Lib_format
    add x11,x11,#1
    cmp x11,#16
    b.lo .Lib_ns_unicast_loop
    b .Lib_source_rules
.Lib_ns_solicited:
    ldrb w9,[x19,#K18_NET_IP_OUT_DEST+1]
    cmp w9,#2
    b.ne .Lib_format
    mov x10,#2
.Lib_ns_zero_loop:
    cmp x10,#11
    b.hs .Lib_ns_marker
    add x11,x19,#K18_NET_IP_OUT_DEST
    ldrb w9,[x11,x10]
    cbnz w9,.Lib_format
    add x10,x10,#1
    b .Lib_ns_zero_loop
.Lib_ns_marker:
    ldrb w9,[x19,#K18_NET_IP_OUT_DEST+11]
    cmp w9,#1
    b.ne .Lib_format
    ldrb w9,[x19,#K18_NET_IP_OUT_DEST+12]
    cmp w9,#0xff
    b.ne .Lib_format
    mov x10,#0
    add x11,x19,#K18_NET_IP_OUT_DEST+13
.Lib_ns_suffix_loop:
    ldrb w12,[x11,x10]
    add x13,x21,#13
    ldrb w13,[x13,x10]
    cmp w12,w13
    b.ne .Lib_format
    add x10,x10,#1
    cmp x10,#3
    b.lo .Lib_ns_suffix_loop
    b .Lib_check_na_flags
.Lib_check_na_flags:
    cmp x20,#136
    b.ne .Lib_source_rules
    mov x10,#0x1fffffff
    tst x26,x10
    b.ne .Lib_format
    tbz x26,#30,.Lib_na_allnodes
    ldrb w10,[x19,#K18_NET_IP_OUT_DEST]
    cmp w10,#0xff
    b.eq .Lib_format
    add x11,x19,#K18_NET_IP_OUT_DEST
    mov x10,xzr
.Lib_na_solicited_zero:
    ldrb w9,[x11,x10]
    cbnz w9,.Lib_source_rules
    add x10,x10,#1
    cmp x10,#16
    b.lo .Lib_na_solicited_zero
    b .Lib_format
.Lib_na_allnodes:
    ldrb w10,[x19,#K18_NET_IP_OUT_DEST]
    cmp w10,#0xff
    b.ne .Lib_format
    ldrb w10,[x19,#K18_NET_IP_OUT_DEST+1]
    cmp w10,#2
    b.ne .Lib_format
    add x11,x19,#K18_NET_IP_OUT_DEST
    mov x10,#2
.Lib_na_allnodes_zero:
    cmp x10,#15
    b.hs .Lib_na_allnodes_last
    ldrb w9,[x11,x10]
    cbnz w9,.Lib_format
    add x10,x10,#1
    b .Lib_na_allnodes_zero
.Lib_na_allnodes_last:
    ldrb w10,[x19,#K18_NET_IP_OUT_DEST+15]
    cmp w10,#1
    b.ne .Lib_format
.Lib_source_rules:
    // RS and NS sourced from :: cannot carry SLLA.
    cbz x23,.Lib_make
    cmp x20,#136
    b.eq .Lib_make
    ldr x10,[x19,#K18_NET_IP_OUT_SOURCE]
    ldr x11,[x19,#K18_NET_IP_OUT_SOURCE+8]
    orr x10,x10,x11
    cbnz x10,.Lib_make
    b .Lib_format
.Lib_make:
    mov x10,x24
    strb w20,[x10]
    strb wzr,[x10,#1]
    strb wzr,[x10,#2]
    strb wzr,[x10,#3]
    str wzr,[x10,#4]
    cmp x20,#133
    b.eq .Lib_options
    add x10,x10,#8
    mov x11,xzr
.Lib_target_copy:
    ldrb w12,[x21,x11]
    strb w12,[x10,x11]
    add x11,x11,#1
    cmp x11,#16
    b.lo .Lib_target_copy
    cmp x20,#136
    b.ne .Lib_options
    // NA flags are carried in network bit order in the 32-bit field.
    lsr w11,w26,#24
    strb w11,[x24,#4]
    lsr w11,w26,#16
    strb w11,[x24,#5]
    lsr w11,w26,#8
    strb w11,[x24,#6]
    strb w26,[x24,#7]
.Lib_options:
    cbz x23,.Lib_checksum_build
    cmp x20,#133
    b.eq .Lib_format
    sub x10,x27,#8
    add x10,x24,x10
    mov w11,#1
    cmp x20,#136
    b.ne .Lib_opt_header
    mov w11,#2
.Lib_opt_header:
    strb w11,[x10]
    mov w11,#1
    strb w11,[x10,#1]
    add x13,x10,#2
    mov x11,xzr
.Lib_ll_copy:
    ldrb w12,[x22,x11]
    strb w12,[x13,x11]
    add x11,x11,#1
    cmp x11,#6
    b.lo .Lib_ll_copy
.Lib_checksum_build:
    mov x0,x19
    mov x1,x24
    mov x2,x27
    mov x3,#58
    bl k18_net_transport_checksum
    cbnz x1,.Lib_arg
    lsr w9,w0,#8
    strb w9,[x24,#2]
    strb w0,[x24,#3]
    mov x0,#K18_ICMP6_OK
    mov x1,x27
    b .Lib_return
.Lib_arg: mov x0,#K18_ICMP6_ARGUMENT; mov x1,xzr; b .Lib_return
.Lib_capacity: mov x0,#K18_ICMP6_CAPACITY; mov x1,xzr; b .Lib_return
.Lib_format: mov x0,#K18_ICMP6_FORMAT; mov x1,xzr; b .Lib_return
.Lib_unsupported: mov x0,#K18_ICMP6_UNSUPPORTED; mov x1,xzr
.Lib_return:
    ldp x29,x30,[sp,#80]
    ldp x27,x28,[sp,#64]
    ldp x25,x26,[sp,#48]
    ldp x23,x24,[sp,#32]
    ldp x21,x22,[sp,#16]
    ldp x19,x20,[sp],#112
    ret
