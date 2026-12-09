// SPDX-License-Identifier: Apache-2.0
#include "net_icmp6_abi.inc"
.section .text.boot,"ax"
.global _start
_start:
    msr daifset,#15
    ldr x9,=stack_top
    mov sp,x9
    // Build a Router Solicitation with no link-layer option and parse it back.
    ldr x0,=ip_view
    mov x1,#133
    mov x2,xzr
    mov x3,xzr
    mov x4,xzr
    ldr x5,=packet
    mov x6,#64
    mov x7,xzr
    bl k18_net_icmp6_build
    cmp x0,#K18_ICMP6_ARGUMENT
    b.eq fail_build_arg
    cmp x0,#K18_ICMP6_CAPACITY
    b.eq fail_build_capacity
    cmp x0,#K18_ICMP6_UNSUPPORTED
    b.eq fail_build_unsupported
    cmp x0,#K18_ICMP6_FORMAT
    b.eq fail_build_format
    cmp x0,#K18_ICMP6_CHECKSUM
    b.eq fail_build_checksum
    cmp x0,#K18_ICMP6_LENGTH
    b.eq fail_build_length
    cbnz x0,fail_build_rs
    cmp x1,#8
    b.ne fail_build_size
    ldr x9,=packet
    ldrb w10,[x9]
    cmp w10,#133
    b.ne fail_build_bytes
    ldrb w10,[x9,#2]
    cmp w10,#0xc2
    b.ne fail_build_bytes
    ldrb w10,[x9,#3]
    cmp w10,#0x0d
    b.ne fail_build_bytes
    // An output span overlapping the packet must be rejected before clear.
    ldr x0,=ip_view
    ldr x1,=packet
    mov x2,#255
    mov x3,x1
    bl k18_net_icmp6_parse
    cmp x0,#K18_ICMP6_ARGUMENT
    b.ne fail_overlap
    ldr x9,=packet
    ldrb w10,[x9]
    cmp w10,#133
    b.ne fail_overlap
    // A misaligned parser output pointer is rejected before writes.
    ldr x0,=ip_view
    ldr x1,=packet
    mov x2,#255
    ldr x3,=parsed
    add x3,x3,#1
    bl k18_net_icmp6_parse
    cmp x0,#K18_ICMP6_ARGUMENT
    b.ne fail_output_align
    // Copy the wire bytes to an odd address and parse from that unaligned span.
    ldr x9,=packet
    add x10,x9,#1
    mov x11,#8
.Lcopy_unaligned_packet:
    subs x11,x11,#1
    ldrb w12,[x9,x11]
    strb w12,[x10,x11]
    cbnz x11,.Lcopy_unaligned_packet
    ldr x13,=ip_view
    str x10,[x13,#K18_NET_IP_OUT_PAYLOAD]
    ldr x0,=m_build_rs_ok
    bl semihost_write0
    ldr x0,=ip_view
    ldr x1,=packet
    add x1,x1,#1
    mov x2,#255
    ldr x3,=parsed
    bl k18_net_icmp6_parse
    cmp x0,#K18_ICMP6_CHECKSUM
    b.eq fail_parse_checksum
    cmp x0,#K18_ICMP6_ARGUMENT
    b.eq fail_parse_argument
    cbnz x0,fail_parse_rs
    ldr x0,=m_parse_rs_ok
    bl semihost_write0
    ldr x9,=parsed
    ldrb w10,[x9,#K18_ICMP6_OUT_TYPE]
    cmp w10,#133
    b.ne fail_fields
    ldrb w10,[x9,#K18_ICMP6_OUT_OPTION_MASK]
    cbnz w10,fail_fields
    // Zero hop limit is rejected before parsing or output publication.
    ldr x0,=ip_view
    ldr x10,=packet
    str x10,[x0,#K18_NET_IP_OUT_PAYLOAD]
    ldr x1,=packet
    mov x2,#0
    ldr x3,=parsed
    bl k18_net_icmp6_parse
    cmp x0,#K18_ICMP6_FORMAT
    b.ne fail_hop
    // Unspecified-source RS is valid only for ff02::2.
    ldr x10,=ip_view
    stp xzr,xzr,[x10,#K18_NET_IP_OUT_SOURCE]
    ldr x11,=all_routers
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_DEST]
    ldr x0,=ip_view
    mov x1,#133
    mov x2,xzr
    mov x3,xzr
    mov x4,xzr
    ldr x5,=packet
    mov x6,#64
    mov x7,xzr
    bl k18_net_icmp6_build
    cbnz x0,fail_rs_unspec_build
    ldr x0,=ip_view
    ldr x1,=packet
    mov x2,#255
    ldr x3,=parsed
    bl k18_net_icmp6_parse
    cbnz x0,fail_rs_unspec_parse
    // Builder rejects an unspecified-source RS sent to unicast.
    ldr x10,=ip_view
    ldr x11,=target
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_DEST]
    ldr x0,=ip_view
    mov x1,#133
    mov x2,xzr
    mov x3,xzr
    mov x4,xzr
    ldr x5,=packet
    mov x6,#64
    mov x7,xzr
    bl k18_net_icmp6_build
    cmp x0,#K18_ICMP6_FORMAT
    b.ne fail_rs_endpoint_build
    // The parser independently rejects that tuple when checksum-valid bytes
    // were produced for the allowed all-routers destination first.
    ldr x10,=ip_view
    ldr x11,=all_routers
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_DEST]
    ldr x0,=ip_view
    mov x1,#133
    mov x2,xzr
    mov x3,xzr
    mov x4,xzr
    ldr x5,=packet
    mov x6,#64
    mov x7,xzr
    bl k18_net_icmp6_build
    cbnz x0,fail_rs_unicast_build
    ldr x10,=ip_view
    ldr x11,=target
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_DEST]
    mov x0,x10
    ldr x1,=packet
    mov x2,#8
    bl rechecksum
    cbnz x0,fail_rs_rechecksum
    ldr x0,=ip_view
    ldr x1,=packet
    mov x2,#255
    ldr x3,=parsed
    bl k18_net_icmp6_parse
    cmp x0,#K18_ICMP6_FORMAT
    b.ne fail_rs_unicast_parse
    // Link-local RS permits unicast, but multicast must be exactly ff02::2.
    ldr x10,=ip_view
    ldr x11,=linklocal_source
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_SOURCE]
    ldr x11,=wrong_multicast
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_DEST]
    ldr x0,=ip_view
    mov x1,#133
    mov x2,xzr
    mov x3,xzr
    mov x4,xzr
    ldr x5,=packet
    mov x6,#64
    mov x7,xzr
    bl k18_net_icmp6_build
    cmp x0,#K18_ICMP6_FORMAT
    b.ne fail_rs_endpoint_build
    // Produce a valid unicast RS, mutate its destination to ff02::1, then
    // recompute the checksum so the parser's endpoint rule is exercised.
    ldr x10,=ip_view
    ldr x11,=target
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_DEST]
    ldr x0,=ip_view
    mov x1,#133
    mov x2,xzr
    mov x3,xzr
    mov x4,xzr
    ldr x5,=packet
    mov x6,#64
    mov x7,xzr
    bl k18_net_icmp6_build
    cbnz x0,fail_rs_wrong_mcast_build
    ldr x10,=ip_view
    ldr x11,=wrong_multicast
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_DEST]
    ldr x0,=ip_view
    ldr x1,=packet
    mov x2,#8
    bl rechecksum
    cbnz x0,fail_rs_wrong_mcast_rechecksum
    ldr x0,=ip_view
    ldr x1,=packet
    mov x2,#255
    ldr x3,=parsed
    bl k18_net_icmp6_parse
    cmp x0,#K18_ICMP6_FORMAT
    b.ne fail_rs_wrong_mcast_parse
    // A global source is not valid for RS.
    ldr x10,=ip_view
    ldr x11,=global_source
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_SOURCE]
    ldr x11,=linklocal_destination
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_DEST]
    ldr x0,=ip_view
    mov x1,#133
    mov x2,xzr
    mov x3,xzr
    mov x4,xzr
    ldr x5,=packet
    mov x6,#64
    mov x7,xzr
    bl k18_net_icmp6_build
    cmp x0,#K18_ICMP6_FORMAT
    b.ne fail_rs_endpoint_build
    // Parser rejects a checksummed global-source RS independently.
    ldr x10,=ip_view
    ldr x11,=linklocal_source
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_SOURCE]
    ldr x0,=ip_view
    mov x1,#133
    mov x2,xzr
    mov x3,xzr
    mov x4,xzr
    ldr x5,=packet
    mov x6,#64
    mov x7,xzr
    bl k18_net_icmp6_build
    cbnz x0,fail_rs_semantics
    ldr x10,=ip_view
    ldr x11,=global_source
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_SOURCE]
    mov x0,x10
    ldr x1,=packet
    mov x2,#8
    bl rechecksum
    cbnz x0,fail_rs_rechecksum
    ldr x0,=ip_view
    ldr x1,=packet
    mov x2,#255
    ldr x3,=parsed
    bl k18_net_icmp6_parse
    cmp x0,#K18_ICMP6_FORMAT
    b.ne fail_rs_semantics
    // Restore link-local source and a unicast target destination.
    ldr x10,=ip_view
    ldr x11,=linklocal_source
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_SOURCE]
    ldr x11,=target
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_DEST]
    // Reject a wrapping six-byte LLA pointer without touching output.
    ldr x0,=ip_view
    mov x1,#135
    ldr x2,=target
    mov x3,#-4
    mov x4,#6
    ldr x5,=packet
    mov x6,#64
    mov x7,xzr
    bl k18_net_icmp6_build
    cmp x0,#K18_ICMP6_ARGUMENT
    b.ne fail_ll_wrap
    // Builder rejects an output pointer that cannot hold aligned word stores.
    ldr x0,=ip_view
    mov x1,#133
    mov x2,xzr
    mov x3,xzr
    mov x4,xzr
    ldr x5,=packet
    add x5,x5,#1
    mov x6,#64
    mov x7,xzr
    bl k18_net_icmp6_build
    cmp x0,#K18_ICMP6_ARGUMENT
    b.ne fail_output_align
    // Reject output overlapping the link-layer source before any write.
    ldr x0,=ip_view
    mov x1,#135
    ldr x2,=target
    ldr x3,=lladdr
    mov x4,#6
    ldr x5,=lladdr
    mov x6,#64
    mov x7,xzr
    bl k18_net_icmp6_build
    cmp x0,#K18_ICMP6_ARGUMENT
    b.ne fail_ll_alias
    ldr x10,=lladdr
    ldr x11,[x10]
    ldr x12,=lladdr_expected
    ldr x12,[x12]
    cmp x11,x12
    b.ne fail_ll_alias
    // Unspecified NS source requires a matching solicited-node destination.
    ldr x10,=ip_view
    stp xzr,xzr,[x10,#K18_NET_IP_OUT_SOURCE]
    ldr x11,=target
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_DEST]
    ldr x0,=ip_view
    mov x1,#135
    ldr x2,=target
    mov x3,xzr
    mov x4,xzr
    ldr x5,=packet
    mov x6,#64
    mov x7,xzr
    bl k18_net_icmp6_build
    cmp x0,#K18_ICMP6_FORMAT
    b.ne fail_ns_endpoint_build
    // Restore :: source after exercising builder rejection.
    ldr x10,=ip_view
    stp xzr,xzr,[x10,#K18_NET_IP_OUT_SOURCE]
    // Unspecified-source unicast must be rejected by parser; build a valid
    // link-local NS first, then change the tuple and recompute the checksum.
    ldr x10,=ip_view
    ldr x11,=linklocal_source
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_SOURCE]
    ldr x0,=ip_view
    mov x1,#135
    ldr x2,=target
    mov x3,xzr
    mov x4,xzr
    ldr x5,=packet
    mov x6,#64
    mov x7,xzr
    bl k18_net_icmp6_build
    cbnz x0,fail_ns_linklocal_build
    ldr x10,=ip_view
    stp xzr,xzr,[x10,#K18_NET_IP_OUT_SOURCE]
    mov x0,x10
    ldr x1,=packet
    mov x2,#24
    bl rechecksum
    cbnz x0,fail_na_source_rechecksum
    ldr x0,=ip_view
    mov x11,#24
    str x11,[x0,#K18_NET_IP_OUT_LENGTH]
    mov w11,#64
    str w11,[x0,#K18_NET_IP_OUT_TOTAL]
    ldr x1,=packet
    mov x2,#255
    ldr x3,=parsed
    bl k18_net_icmp6_parse
    cmp x0,#K18_ICMP6_FORMAT
    b.ne fail_ns_unspec_unicast
    ldr x10,=ip_view
    mov x11,#24
    str x11,[x10,#K18_NET_IP_OUT_LENGTH]
    mov w11,#64
    str w11,[x10,#K18_NET_IP_OUT_TOTAL]
    ldr x0,=ip_view
    ldr x1,=packet
    mov x2,#255
    ldr x3,=parsed
    bl k18_net_icmp6_parse
    cmp x0,#K18_ICMP6_FORMAT
    b.ne fail_ns_unspec_unicast
    // Matching solicited-node destination is accepted for :: source.
    ldr x10,=ip_view
    ldr x11,=solicited_destination
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_DEST]
    ldr x0,=ip_view
    mov x1,#135
    ldr x2,=target
    mov x3,xzr
    mov x4,xzr
    ldr x5,=packet
    mov x6,#64
    mov x7,xzr
    bl k18_net_icmp6_build
    cbnz x0,fail_ns_solicited_build
    ldr x0,=ip_view
    ldr x1,=packet
    mov x2,#255
    ldr x3,=parsed
    bl k18_net_icmp6_parse
    cbnz x0,fail_ns_solicited
    // Wrong solicited-node suffix is rejected after checksum recomputation.
    ldr x10,=ip_view
    ldr x11,=solicited_wrong
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_DEST]
    mov x0,x10
    ldr x1,=packet
    mov x2,#24
    bl rechecksum
    cbnz x0,fail_na_dest_rechecksum
    ldr x0,=ip_view
    ldr x1,=packet
    mov x2,#255
    ldr x3,=parsed
    bl k18_net_icmp6_parse
    cmp x0,#K18_ICMP6_FORMAT
    b.ne fail_ns_suffix
    // NA must not originate from the unspecified address.
    ldr x10,=ip_view
    ldr x11,=target
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_DEST]
    ldr x0,=ip_view
    mov x1,#136
    ldr x2,=target
    mov x3,xzr
    mov x4,xzr
    ldr x5,=packet
    mov x6,#64
    mov x7,xzr
    bl k18_net_icmp6_build
    cmp x0,#K18_ICMP6_FORMAT
    b.ne fail_na_endpoint_build
    // Parser rejects ::-source NA independently of the builder check.
    ldr x10,=ip_view
    ldr x11,=linklocal_source
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_SOURCE]
    ldr x0,=ip_view
    mov x1,#136
    ldr x2,=target
    mov x3,xzr
    mov x4,xzr
    ldr x5,=packet
    mov x6,#64
    mov x7,#0x40000000
    bl k18_net_icmp6_build
    cbnz x0,fail_na_endpoint_build
    ldr x10,=ip_view
    stp xzr,xzr,[x10,#K18_NET_IP_OUT_SOURCE]
    mov x0,x10
    ldr x1,=packet
    mov x2,#24
    bl rechecksum
    cbnz x0,fail_na_source_rechecksum
    ldr x10,=ip_view
    mov x11,#24
    str x11,[x10,#K18_NET_IP_OUT_LENGTH]
    mov w11,#64
    str w11,[x10,#K18_NET_IP_OUT_TOTAL]
    ldr x0,=ip_view
    ldr x1,=packet
    mov x2,#255
    ldr x3,=parsed
    bl k18_net_icmp6_parse
    cmp x0,#K18_ICMP6_FORMAT
    b.ne fail_na_source
    ldr x10,=ip_view
    ldr x11,=linklocal_source
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_SOURCE]
    ldr x11,=target
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_DEST]
    // A checksummed NS with a multicast source must be rejected.
    ldr x0,=ip_view
    mov x1,#135
    ldr x2,=target
    mov x3,xzr
    mov x4,xzr
    ldr x5,=packet
    mov x6,#64
    mov x7,xzr
    bl k18_net_icmp6_build
    cbnz x0,fail_ns_source_build
    ldr x10,=ip_view
    ldr x11,=multicast_source
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_SOURCE]
    mov x0,x10
    ldr x1,=packet
    mov x2,#24
    bl rechecksum
    cbnz x0,fail_ns_source_rechecksum
    ldr x0,=ip_view
    mov x11,#24
    str x11,[x0,#K18_NET_IP_OUT_LENGTH]
    mov w11,#64
    str w11,[x0,#K18_NET_IP_OUT_TOTAL]
    ldr x1,=packet
    mov x2,#255
    ldr x3,=parsed
    bl k18_net_icmp6_parse
    cmp x0,#K18_ICMP6_FORMAT
    b.ne fail_ns_multicast_source
    // Builder rejects multicast NS/NA sources before writing output.
    ldr x10,=ip_view
    ldr x11,=target
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_DEST]
    ldr x0,=ip_view
    mov x1,#135
    ldr x2,=target
    mov x3,xzr
    mov x4,xzr
    ldr x5,=packet
    mov x6,#64
    mov x7,xzr
    bl k18_net_icmp6_build
    cmp x0,#K18_ICMP6_FORMAT
    b.ne fail_ns_endpoint_build
    ldr x0,=ip_view
    mov x1,#136
    ldr x2,=target
    mov x3,xzr
    mov x4,xzr
    ldr x5,=packet
    mov x6,#64
    mov x7,xzr
    bl k18_net_icmp6_build
    cmp x0,#K18_ICMP6_FORMAT
    b.ne fail_na_endpoint_build
    // Solicited NA uses specified unicast destination and the solicited flag.
    ldr x10,=ip_view
    ldr x11,=linklocal_source
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_SOURCE]
    ldr x11,=target
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_DEST]
    ldr x0,=ip_view
    mov x1,#136
    ldr x2,=target
    mov x3,xzr
    mov x4,xzr
    ldr x5,=packet
    mov x6,#64
    mov x7,#0x40000000
    bl k18_net_icmp6_build
    cbnz x0,fail_na_solicited_build
    ldr x10,=ip_view
    mov x11,#24
    str x11,[x10,#K18_NET_IP_OUT_LENGTH]
    mov w11,#64
    str w11,[x10,#K18_NET_IP_OUT_TOTAL]
    ldr x0,=ip_view
    ldr x1,=packet
    mov x2,#255
    ldr x3,=parsed
    bl k18_net_icmp6_parse
    cbnz x0,fail_na_solicited_parse
    // Solicited NA to :: is rejected by builder and parser.
    ldr x10,=ip_view
    stp xzr,xzr,[x10,#K18_NET_IP_OUT_DEST]
    ldr x0,=ip_view
    mov x1,#136
    ldr x2,=target
    mov x3,xzr
    mov x4,xzr
    ldr x5,=packet
    mov x6,#64
    mov x7,#0x40000000
    bl k18_net_icmp6_build
    cmp x0,#K18_ICMP6_FORMAT
    b.ne fail_na_endpoint_build
    ldr x0,=ip_view
    ldr x1,=packet
    mov x2,#24
    bl rechecksum
    cbnz x0,fail_na_source_rechecksum
    ldr x0,=ip_view
    ldr x1,=packet
    mov x2,#255
    ldr x3,=parsed
    bl k18_net_icmp6_parse
    cmp x0,#K18_ICMP6_FORMAT
    b.ne fail_na_solicited_dest
    // Restore destination and source; unspecified-source NA is invalid.
    ldr x10,=ip_view
    ldr x11,=target
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_DEST]
    stp xzr,xzr,[x10,#K18_NET_IP_OUT_SOURCE]
    mov x0,x10
    ldr x1,=packet
    mov x2,#24
    bl rechecksum
    cbnz x0,fail_ns_semantics
    ldr x0,=ip_view
    ldr x1,=packet
    mov x2,#255
    ldr x3,=parsed
    bl k18_net_icmp6_parse
    cmp x0,#K18_ICMP6_FORMAT
    b.ne fail_na_source
    // Unsolicited NA must go to ff02::1; unicast and other multicast fail.
    ldr x10,=ip_view
    ldr x11,=linklocal_source
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_SOURCE]
    ldr x11,=target
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_DEST]
    ldr x0,=ip_view
    mov x1,#136
    ldr x2,=target
    mov x3,xzr
    mov x4,xzr
    ldr x5,=packet
    mov x6,#64
    mov x7,xzr
    bl k18_net_icmp6_build
    cmp x0,#K18_ICMP6_FORMAT
    b.ne fail_na_endpoint_build
    ldr x10,=ip_view
    ldr x11,=all_routers
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_DEST]
    ldr x0,=ip_view
    mov x1,#136
    ldr x2,=target
    mov x3,xzr
    mov x4,xzr
    ldr x5,=packet
    mov x6,#64
    mov x7,xzr
    bl k18_net_icmp6_build
    cmp x0,#K18_ICMP6_FORMAT
    b.ne fail_na_endpoint_build
    // Valid unsolicited NA to ff02::1 parses successfully.
    ldr x10,=ip_view
    ldr x11,=wrong_multicast
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_DEST]
    ldr x0,=ip_view
    mov x1,#136
    ldr x2,=target
    mov x3,xzr
    mov x4,xzr
    ldr x5,=packet
    mov x6,#64
    mov x7,xzr
    bl k18_net_icmp6_build
    cbnz x0,fail_na_unsolicited_build
    ldr x10,=ip_view
    mov x11,#24
    str x11,[x10,#K18_NET_IP_OUT_LENGTH]
    mov w11,#64
    str w11,[x10,#K18_NET_IP_OUT_TOTAL]
    ldr x0,=ip_view
    ldr x1,=packet
    mov x2,#255
    ldr x3,=parsed
    bl k18_net_icmp6_parse
    cbnz x0,fail_na_unsolicited_parse
    // Parser rejects checksum-valid unsolicited NA to unicast or ff02::2.
    ldr x10,=ip_view
    ldr x11,=target
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_DEST]
    mov x0,x10
    ldr x1,=packet
    mov x2,#24
    bl rechecksum
    cbnz x0,fail_ns_semantics
    ldr x0,=ip_view
    ldr x1,=packet
    mov x2,#255
    ldr x3,=parsed
    bl k18_net_icmp6_parse
    cmp x0,#K18_ICMP6_FORMAT
    b.ne fail_na_unicast_dest
    ldr x10,=ip_view
    ldr x11,=all_routers
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_DEST]
    mov x0,x10
    ldr x1,=packet
    mov x2,#24
    bl rechecksum
    cbnz x0,fail_ns_semantics
    ldr x0,=ip_view
    ldr x1,=packet
    mov x2,#255
    ldr x3,=parsed
    bl k18_net_icmp6_parse
    cmp x0,#K18_ICMP6_FORMAT
    b.ne fail_na_wrong_multicast
    // Multicast source is invalid for NA as well.
    ldr x10,=ip_view
    ldr x11,=wrong_multicast
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_DEST]
    ldr x11,=linklocal_source
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_SOURCE]
    ldr x0,=ip_view
    mov x1,#136
    ldr x2,=target
    mov x3,xzr
    mov x4,xzr
    ldr x5,=packet
    mov x6,#64
    mov x7,xzr
    bl k18_net_icmp6_build
    cbnz x0,fail_na_unsolicited_build
    ldr x10,=ip_view
    ldr x11,=multicast_source
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_SOURCE]
    mov x0,x10
    ldr x1,=packet
    mov x2,#24
    bl rechecksum
    cbnz x0,fail_ns_semantics
    ldr x0,=ip_view
    ldr x1,=packet
    mov x2,#255
    ldr x3,=parsed
    bl k18_net_icmp6_parse
    cmp x0,#K18_ICMP6_FORMAT
    b.ne fail_na_multicast_source
    ldr x10,=ip_view
    ldr x11,=linklocal_source
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_SOURCE]
    ldr x11,=target
    ldp x12,x13,[x11]
    stp x12,x13,[x10,#K18_NET_IP_OUT_DEST]
    // A valid NS with SLLA option exercises bounded option parsing.
    ldr x0,=ip_view
    mov x1,#135
    ldr x2,=target
    ldr x3,=lladdr
    mov x4,#6
    ldr x5,=packet
    mov x6,#64
    mov x7,xzr
    bl k18_net_icmp6_build
    cbnz x0,fail_build_ns
    cmp x1,#32
    b.ne fail_build_ns
    ldr x10,=ip_view
    str x1,[x10,#K18_NET_IP_OUT_LENGTH]
    add x9,x1,#40
    str w9,[x10,#K18_NET_IP_OUT_TOTAL]
    ldr x0,=ip_view
    ldr x1,=packet
    mov x2,#255
    ldr x3,=parsed
    bl k18_net_icmp6_parse
    cbnz x0,fail_parse_ns
    ldr x9,=parsed
    ldrb w10,[x9,#K18_ICMP6_OUT_OPTION_MASK]
    cmp w10,#K18_ICMP6_OPT_SLLA
    b.ne fail_fields
    ldr x10,=lladdr
    ldr x11,=parsed+K18_ICMP6_OUT_SLLA
    ldr x12,[x10]
    ldr x13,[x11]
    cmp x12,x13
    b.ne fail_fields
    ldr x19,=ra_vectors
    ldr x20,=ra_vectors_end
.Lra_vector:
    ldr x21,[x19,#16]
    ldp w22,w2,[x19,#24]
    ldr w23,[x19,#32]
    ldr x0,=ip_view
    ldr x1,[x19]
    str x1,[x0,#K18_NET_IP_OUT_PAYLOAD]
    str x22,[x0,#K18_NET_IP_OUT_LENGTH]
    add w9,w22,#40
    str w9,[x0,#K18_NET_IP_OUT_TOTAL]
    ldp x9,x10,[x19,#40]
    stp x9,x10,[x0,#K18_NET_IP_OUT_SOURCE]
    ldp x9,x10,[x19,#56]
    stp x9,x10,[x0,#K18_NET_IP_OUT_DEST]
    ldr x3,=ra_parsed
    mov x9,#0
    mov w10,#0xa5
.Lra_fill:
    strb w10,[x3,x9]
    add x9,x9,#1
    cmp x9,#80
    b.lo .Lra_fill
    bl k18_net_icmp6_parse
    cmp w0,w23
    b.ne .Lra_fail
    mov x9,#0
    ldr x10,=ra_parsed
.Lra_compare:
    ldrb w11,[x10,x9]
    ldrb w12,[x21,x9]
    cmp w11,w12
    b.ne .Lra_fail
    add x9,x9,#1
    cmp x9,#80
    b.lo .Lra_compare
    add x19,x19,#72
    cmp x19,x20
    b.lo .Lra_vector
    ldr x0,=pass_msg
    bl semihost_write0
    mov x0,#0x20
    ldr x1,=exit_success
    hlt #0xf000
1:  wfe
    b 1b
.Lra_fail: ldr x0,[x19,#8]; b fail
fail_build_rs: ldr x0,=m_build_rs; b fail
fail_build_arg: ldr x0,=m_build_arg; b fail
fail_build_capacity: ldr x0,=m_build_capacity; b fail
fail_build_unsupported: ldr x0,=m_build_unsupported; b fail
fail_build_format: ldr x0,=m_build_format; b fail
fail_build_checksum: ldr x0,=m_build_checksum; b fail
fail_build_size: ldr x0,=m_build_size; b fail
fail_build_bytes: ldr x0,=m_build_bytes; b fail
fail_overlap: ldr x0,=m_overlap; b fail
fail_ll_wrap: ldr x0,=m_ll_wrap; b fail
fail_ll_alias: ldr x0,=m_ll_alias; b fail
fail_output_align: ldr x0,=m_output_align; b fail
fail_rs_semantics: ldr x0,=m_rs_semantics; b fail
fail_rs_unicast_build: ldr x0,=m_rs_unicast_build; b fail
fail_rs_rechecksum: ldr x0,=m_rs_rechecksum; b fail
fail_rs_unicast_parse: ldr x0,=m_rs_unicast_parse; b fail
fail_rs_wrong_mcast_build: ldr x0,=m_rs_wrong_mcast_build; b fail
fail_rs_wrong_mcast_rechecksum: ldr x0,=m_rs_wrong_mcast_rechecksum; b fail
fail_rs_wrong_mcast_parse: ldr x0,=m_rs_wrong_mcast_parse; b fail
fail_rs_unspec_build: ldr x0,=m_rs_unspec_build; b fail
fail_rs_unspec_parse: ldr x0,=m_rs_unspec_parse; b fail
fail_ns_semantics: ldr x0,=m_ns_semantics; b fail
fail_ns_linklocal_build: ldr x0,=m_ns_linklocal_build; b fail
fail_ns_solicited_build: ldr x0,=m_ns_solicited_build; b fail
fail_ns_unspec_unicast: ldr x0,=m_ns_unspec_unicast; b fail
fail_ns_solicited: ldr x0,=m_ns_solicited; b fail
fail_ns_suffix: ldr x0,=m_ns_suffix; b fail
fail_na_source: ldr x0,=m_na_source; b fail
fail_na_source_rechecksum: ldr x0,=m_na_source_rechecksum; b fail
fail_na_dest_rechecksum: ldr x0,=m_na_dest_rechecksum; b fail
fail_ns_source_build: ldr x0,=m_ns_source_build; b fail
fail_ns_source_rechecksum: ldr x0,=m_ns_source_rechecksum; b fail
fail_na_solicited_build: ldr x0,=m_na_solicited_build; b fail
fail_na_solicited_parse: ldr x0,=m_na_solicited_parse; b fail
fail_na_solicited_dest: ldr x0,=m_na_solicited_dest; b fail
fail_na_unsolicited_build: ldr x0,=m_na_unsolicited_build; b fail
fail_na_unsolicited_parse: ldr x0,=m_na_unsolicited_parse; b fail
fail_na_unicast_dest: ldr x0,=m_na_unicast_dest; b fail
fail_na_wrong_multicast: ldr x0,=m_na_wrong_multicast; b fail
fail_rs_endpoint_build: ldr x0,=m_rs_endpoint_build; b fail
fail_ns_endpoint_build: ldr x0,=m_ns_endpoint_build; b fail
fail_na_endpoint_build: ldr x0,=m_na_endpoint_build; b fail
fail_ns_multicast_source: ldr x0,=m_ns_multicast_source; b fail
fail_na_multicast_source: ldr x0,=m_na_multicast_source; b fail
fail_build_length: ldr x0,=m_build_length; b fail
fail_parse_rs: ldr x0,=m_parse_rs; b fail
fail_parse_checksum: ldr x0,=m_parse_checksum; b fail
fail_parse_argument: ldr x0,=m_parse_arg; b fail
fail_build_ns: ldr x0,=m_build_ns; b fail
fail_parse_ns: ldr x0,=m_parse_ns; b fail
fail_fields: ldr x0,=m_fields; b fail
fail_hop: ldr x0,=m_hop; b fail
fail: bl semihost_write0; mov x0,#0x20; ldr x1,=exit_failure; hlt #0xf000
2:  wfe
    b 2b
semihost_write0:
    mov x1,x0
    mov x0,#4
    hlt #0xf000
    ret
rechecksum:
    stp x19,x20,[sp,#-48]!
    stp x21,x22,[sp,#16]
    stp x29,x30,[sp,#32]
    mov x19,x0
    mov x20,x1
    mov x21,x2
    strb wzr,[x20,#2]
    strb wzr,[x20,#3]
    mov x0,x19
    mov x1,x20
    mov x2,x21
    mov x3,#58
    bl k18_net_transport_checksum
    cbnz x1,.Lrechecksum_error
    lsr w9,w0,#8
    strb w9,[x20,#2]
    strb w0,[x20,#3]
    mov x0,xzr
    b .Lrechecksum_return
.Lrechecksum_error:
    mov x0,#1
.Lrechecksum_return:
    ldp x29,x30,[sp,#32]
    ldp x21,x22,[sp,#16]
    ldp x19,x20,[sp],#48
    ret
.section .rodata
#include "net_icmp6_ra_vectors.inc"
pass_msg: .asciz "NET_ICMP6_MODEL_PASS\n"
m_build_rs_ok: .asciz "NET_ICMP6_BUILD_RS_OK\n"
m_build_rs: .asciz "NET_ICMP6_FAIL_BUILD_RS\n"
m_build_arg: .asciz "NET_ICMP6_FAIL_BUILD_ARGUMENT\n"
m_build_capacity: .asciz "NET_ICMP6_FAIL_BUILD_CAPACITY\n"
m_build_unsupported: .asciz "NET_ICMP6_FAIL_BUILD_UNSUPPORTED\n"
m_build_format: .asciz "NET_ICMP6_FAIL_BUILD_FORMAT\n"
m_build_checksum: .asciz "NET_ICMP6_FAIL_BUILD_CHECKSUM\n"
m_build_size: .asciz "NET_ICMP6_FAIL_BUILD_SIZE\n"
m_build_bytes: .asciz "NET_ICMP6_FAIL_BUILD_BYTES\n"
m_overlap: .asciz "NET_ICMP6_FAIL_OVERLAP\n"
m_ll_wrap: .asciz "NET_ICMP6_FAIL_LL_WRAP\n"
m_ll_alias: .asciz "NET_ICMP6_FAIL_LL_ALIAS\n"
m_output_align: .asciz "NET_ICMP6_FAIL_OUTPUT_ALIGNMENT\n"
m_rs_semantics: .asciz "NET_ICMP6_FAIL_RS_SEMANTICS\n"
m_rs_unicast_build: .asciz "NET_ICMP6_FAIL_RS_UNICAST_BUILD\n"
m_rs_rechecksum: .asciz "NET_ICMP6_FAIL_RS_RECHECKSUM\n"
m_rs_unicast_parse: .asciz "NET_ICMP6_FAIL_RS_UNICAST_PARSE\n"
m_rs_wrong_mcast_build: .asciz "NET_ICMP6_FAIL_RS_WRONG_MCAST_BUILD\n"
m_rs_wrong_mcast_rechecksum: .asciz "NET_ICMP6_FAIL_RS_WRONG_MCAST_RECHECKSUM\n"
m_rs_wrong_mcast_parse: .asciz "NET_ICMP6_FAIL_RS_WRONG_MCAST_PARSE\n"
m_rs_unspec_build: .asciz "NET_ICMP6_FAIL_RS_UNSPEC_BUILD\n"
m_rs_unspec_parse: .asciz "NET_ICMP6_FAIL_RS_UNSPEC_PARSE\n"
m_ns_semantics: .asciz "NET_ICMP6_FAIL_NS_SEMANTICS\n"
m_ns_linklocal_build: .asciz "NET_ICMP6_FAIL_NS_LINKLOCAL_BUILD\n"
m_ns_solicited_build: .asciz "NET_ICMP6_FAIL_NS_SOLICITED_BUILD\n"
m_ns_unspec_unicast: .asciz "NET_ICMP6_FAIL_NS_UNSPEC_UNICAST\n"
m_ns_solicited: .asciz "NET_ICMP6_FAIL_NS_SOLICITED\n"
m_ns_suffix: .asciz "NET_ICMP6_FAIL_NS_SUFFIX\n"
m_na_source: .asciz "NET_ICMP6_FAIL_NA_UNSPEC_SOURCE\n"
m_na_source_rechecksum: .asciz "NET_ICMP6_FAIL_NA_SOURCE_RECHECKSUM\n"
m_na_dest_rechecksum: .asciz "NET_ICMP6_FAIL_NA_DEST_RECHECKSUM\n"
m_ns_source_build: .asciz "NET_ICMP6_FAIL_NS_SOURCE_BUILD\n"
m_ns_source_rechecksum: .asciz "NET_ICMP6_FAIL_NS_SOURCE_RECHECKSUM\n"
m_na_solicited_build: .asciz "NET_ICMP6_FAIL_NA_SOLICITED_BUILD\n"
m_na_solicited_parse: .asciz "NET_ICMP6_FAIL_NA_SOLICITED_PARSE\n"
m_na_solicited_dest: .asciz "NET_ICMP6_FAIL_NA_SOLICITED_DEST\n"
m_na_unsolicited_build: .asciz "NET_ICMP6_FAIL_NA_UNSOLICITED_BUILD\n"
m_na_unsolicited_parse: .asciz "NET_ICMP6_FAIL_NA_UNSOLICITED_PARSE\n"
m_na_unicast_dest: .asciz "NET_ICMP6_FAIL_NA_UNSOLICITED_UNICAST\n"
m_na_wrong_multicast: .asciz "NET_ICMP6_FAIL_NA_UNSOLICITED_WRONG_MULTICAST\n"
m_rs_endpoint_build: .asciz "NET_ICMP6_FAIL_RS_BUILDER_ENDPOINT\n"
m_ns_endpoint_build: .asciz "NET_ICMP6_FAIL_NS_BUILDER_ENDPOINT\n"
m_na_endpoint_build: .asciz "NET_ICMP6_FAIL_NA_BUILDER_ENDPOINT\n"
m_ns_multicast_source: .asciz "NET_ICMP6_FAIL_NS_MULTICAST_SOURCE\n"
m_na_multicast_source: .asciz "NET_ICMP6_FAIL_NA_MULTICAST_SOURCE\n"
m_build_length: .asciz "NET_ICMP6_FAIL_BUILD_LENGTH\n"
m_parse_rs_ok: .asciz "NET_ICMP6_PARSE_RS_OK\n"
m_parse_rs: .asciz "NET_ICMP6_FAIL_PARSE_RS\n"
m_parse_checksum: .asciz "NET_ICMP6_FAIL_PARSE_CHECKSUM\n"
m_parse_arg: .asciz "NET_ICMP6_FAIL_PARSE_ARGUMENT\n"
m_build_ns: .asciz "NET_ICMP6_FAIL_BUILD_NS\n"
m_parse_ns: .asciz "NET_ICMP6_FAIL_PARSE_NS\n"
m_fields: .asciz "NET_ICMP6_FAIL_FIELDS\n"
m_hop: .asciz "NET_ICMP6_FAIL_HOP\n"
.balign 8
exit_success: .xword 0x20026,0
exit_failure: .xword 0x20026,1
.section .data
.balign 8
ip_view:
    .byte 6,58
    .hword 40
    .word 48
    .quad packet
    .quad 8
    .quad 0x01000000000080fe,0x0000000000000000
    .quad 0x20010db800000000,0x0000000000000001
target: .quad 0x20010db800000000,0x0000000000000001
lladdr: .quad 0x0000006655443322
linklocal_source: .quad 0x01000000000080fe,0
global_source: .quad 0x0100000000000000,0
linklocal_destination: .quad 0x20010db800000000,1
all_routers: .quad 0x00000000000002ff,0x0200000000000000
solicited_destination: .quad 0x00000000000002ff,0x000000ff01000000
solicited_wrong: .quad 0x00000000000002ff,0x010000ff01000000
lladdr_expected: .quad 0x0000006655443322
wrong_multicast: .quad 0x00000000000002ff,0x0100000000000000
multicast_source: .quad 0x00000000000002ff,0x0100000000000000
.balign 8
packet: .space 64
parsed: .space K18_ICMP6_OUT_BYTES
.balign 8
ra_parsed: .space 80
.bss
.balign 16
stack: .space 4096
stack_top:
