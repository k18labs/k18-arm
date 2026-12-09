// SPDX-License-Identifier: Apache-2.0
#include "net_ipv6_control_abi.inc"
#include "net_icmp6_abi.inc"
#include "rng_abi.inc"

.equ CONTROL_HZ,            0
.equ CONTROL_LOCAL_MAC,     8
.equ CONTROL_SLOTS,        32
.equ SLOT_ADDR,             0
.equ SLOT_MAC,             16
.equ SLOT_PHASE,           22
.equ SLOT_TRIES,           23
.equ SLOT_STARTED,         24
.equ SLOT_LAST_PROBE,      32
.equ SLOT_BYTES,           40
.equ CONTROL_SLOT_END,    192
.equ LOCAL_ADDRESS,       192
.equ LOCAL_STARTED,       208
.equ LOCAL_VALID,         216
.equ LOCAL_PREFERRED,     224
.equ LOCAL_DAD_STARTED,   232
.equ LOCAL_PHASE,         240
.equ ROUTER_ADDRESS,      248
.equ ROUTER_STARTED,      264
.equ ROUTER_VALID,        272
.equ ROUTER_MAC,          280
.equ LOCAL_NEW,             1
.equ LOCAL_DAD_OFFERED,     2
.equ LOCAL_DAD_WAIT,        3
.equ LOCAL_ACTIVE,          4
.equ LOCAL_CONFLICT,        5

.equ SLOT_EMPTY,            0
.equ SLOT_RESOLVING,        1
.equ SLOT_REACHABLE,        2
.equ SLOT_STALE,            3
.equ SLOT_PROBING,          4
.equ SLOT_EXPIRED,         -1    // Age helper result, never stored.

.equ REACHABLE_SECONDS,    30
.equ IDLE_SECONDS,        120
.equ PROBE_TRIES,           3

.if CONTROL_SLOTS + K18_IPV6_CONTROL_SLOTS * SLOT_BYTES != LOCAL_ADDRESS
.error "IPv6 control slot size mismatch"
.endif
.if ROUTER_MAC + 8 != K18_IPV6_CONTROL_BYTES
.error "IPv6 router record size mismatch"
.endif

// Validate an external span before dereferencing it. x16 is scratch.
.macro span ptr, size, alignment, error
    cbz \ptr,\error
    .if \alignment > 1
    tst \ptr,#(\alignment-1)
    b.ne \error
    .endif
    adds x16,\ptr,#\size
    b.cs \error
.endm

// x17 is the exclusive state end established by state_arg.
.macro outside_state ptr, size, alignment, error
    span \ptr,\size,\alignment,\error
    cmp \ptr,x17
    ccmp x0,x16,#2,lo
    b.lo \error
.endm

.macro state_arg error
    span x0,K18_IPV6_CONTROL_BYTES,8,\error
    mov x17,x16
.endm

.section .text,"ax"
.global k18_net_ipv6_control_init
.type k18_net_ipv6_control_init,%function
k18_net_ipv6_control_init:
    state_arg .Largument
    outside_state x2,6,1,.Largument
    cbz x1,.Largument
    lsr x9,x1,#32
    cbnz x9,.Largument
    stp x29,x30,[sp,#-16]!
    mov x5,x2
    bl .Lread_mac
    tbnz w10,#0,.Linit_bad_mac
    orr w9,w10,w11
    cbz w9,.Linit_bad_mac
    mov x9,x0
.Linit_clear:
    stp xzr,xzr,[x9],#16
    cmp x9,x17
    b.lo .Linit_clear
    str x1,[x0,#CONTROL_HZ]
    str w10,[x0,#CONTROL_LOCAL_MAC]
    strh w11,[x0,#CONTROL_LOCAL_MAC+4]
    mov x0,#K18_IPV6_CONTROL_OK
    b .Lreturn
.Linit_bad_mac:
    mov x0,#K18_IPV6_CONTROL_ARGUMENT
    b .Lreturn
.size k18_net_ipv6_control_init,.-k18_net_ipv6_control_init

.global k18_net_ipv6_control_lookup
.type k18_net_ipv6_control_lookup,%function
k18_net_ipv6_control_lookup:
    state_arg .Largument
    outside_state x1,16,8,.Largument
    outside_state x3,6,1,.Largument
    ldr x14,[x0,#CONTROL_HZ]
    cbz x14,.Largument
    ldrb w9,[x1]
    cmp w9,#0xff
    b.eq .Largument
    ldp x10,x11,[x1]
    orr x9,x10,x11
    cbz x9,.Largument

    stp x29,x30,[sp,#-16]!
    mov x13,x2
    mov x4,xzr
    add x17,x0,#CONTROL_SLOT_END
    add x5,x0,#CONTROL_SLOTS
.Llookup_slot:
    bl .Lage
    // The age helper clears an expired slot's phase only. Its key can still
    // distinguish an expired hit from an unrelated slot eligible for reuse.
    cbz w6,.Llookup_free
    ldp x7,x8,[x5,#SLOT_ADDR]
    cmp x7,x10
    ccmp x8,x11,#0,eq
    b.eq .Llookup_hit
    cmn w6,#1
    b.ne .Llookup_next
.Llookup_free:
    cmp x4,#0
    csel x4,x5,x4,eq
.Llookup_next:
    add x5,x5,#SLOT_BYTES
    cmp x5,x17
    b.lo .Llookup_slot
    mov x0,#K18_IPV6_CONTROL_CAPACITY
    cbz x4,.Lreturn
    stp x10,x11,[x4,#SLOT_ADDR]
    str wzr,[x4,#SLOT_MAC]
    strh wzr,[x4,#SLOT_MAC+4]
    strb wzr,[x4,#SLOT_TRIES]
    str x13,[x4,#SLOT_STARTED]
    mov w6,#SLOT_RESOLVING
    strb w6,[x4,#SLOT_PHASE]
    mov x0,#K18_IPV6_CONTROL_UNRESOLVED
    b .Lreturn

.Llookup_hit:
    cmn w6,#1
    b.eq .Llookup_expired
    cmp w6,#SLOT_REACHABLE
    b.eq .Llookup_ready
    cmp w6,#SLOT_STALE
    b.ne .Llookup_pending
    strb wzr,[x5,#SLOT_TRIES]
    str x13,[x5,#SLOT_STARTED]
    mov w6,#SLOT_PROBING
    strb w6,[x5,#SLOT_PHASE]
.Llookup_pending:
    mov x0,#K18_IPV6_CONTROL_PENDING
    b .Lreturn
.Llookup_expired:
    mov x0,#K18_IPV6_CONTROL_EXPIRED
    b .Lreturn
.Llookup_ready:
    mov x6,#0
.Lcopy_mac:
    add x7,x5,#SLOT_MAC
    ldrb w8,[x7,x6]
    strb w8,[x3,x6]
    add x6,x6,#1
    cmp x6,#K18_IPV6_CONTROL_MAC_BYTES
    b.lo .Lcopy_mac
    ldr x1,[x5,#SLOT_STARTED] // Confirmed-at tick while reachable.
    mov x7,#REACHABLE_SECONDS
    madd x1,x14,x7,x1
    mov x0,#K18_IPV6_CONTROL_READY
    b .Lreturn
.size k18_net_ipv6_control_lookup,.-k18_net_ipv6_control_lookup

.global k18_net_ipv6_control_step
.type k18_net_ipv6_control_step,%function
k18_net_ipv6_control_step:
    state_arg .Lstep_argument
    ldr x14,[x0,#CONTROL_HZ]
    cbz x14,.Lstep_argument
    stp x29,x30,[sp,#-16]!
    mov x13,x1
    ldrb w6,[x0,#LOCAL_PHASE]
    cbz w6,.Lstep_neighbors
    ldr x7,[x0,#LOCAL_STARTED]
    ldr x8,[x0,#LOCAL_VALID]
    sub x7,x13,x7
    cmp x7,x8
    b.hs .Lstep_neighbors
    sub x8,x8,x14
    cmp x7,x8
    b.hs .Lstep_neighbors
    cmp w6,#LOCAL_NEW
    ccmp w6,#LOCAL_DAD_OFFERED,#4,ne
    b.eq .Lstep_dad
    cmp w6,#LOCAL_DAD_WAIT
    b.ne .Lstep_neighbors
    ldr x7,[x0,#LOCAL_DAD_STARTED]
    sub x7,x13,x7
    cmp x7,x14
    b.lo .Lstep_neighbors
    mov w6,#LOCAL_ACTIVE
    strb w6,[x0,#LOCAL_PHASE]
.Lstep_neighbors:
    mov w4,#K18_IPV6_CONTROL_OK
    add x17,x0,#CONTROL_SLOT_END
    add x5,x0,#CONTROL_SLOTS
.Lstep_slot:
    bl .Lage
    cmn w6,#1
    b.eq .Lstep_expired
    cmp w6,#SLOT_RESOLVING
    ccmp w6,#SLOT_PROBING,#4,ne
    b.ne .Lstep_next
    cmp w4,#K18_IPV6_CONTROL_OK
    mov w9,#K18_IPV6_CONTROL_PENDING
    csel w4,w9,w4,eq
    ldrb w9,[x5,#SLOT_TRIES]
    cbz w9,.Lstep_solicit
    cmp w9,#PROBE_TRIES
    b.hs .Lstep_next
    ldr x7,[x5,#SLOT_LAST_PROBE]
    sub x7,x13,x7
    cmp x7,x14
    b.lo .Lstep_next
.Lstep_solicit:
    add w9,w9,#1
    strb w9,[x5,#SLOT_TRIES]
    str x13,[x5,#SLOT_LAST_PROBE]
    add x1,x5,#SLOT_ADDR
    add x2,x5,#SLOT_MAC
    cmp w6,#SLOT_PROBING
    csel x2,x2,xzr,eq
    mov x0,#K18_IPV6_CONTROL_SOLICIT
    b .Lreturn
.Lstep_expired:
    mov w4,#K18_IPV6_CONTROL_EXPIRED
.Lstep_next:
    add x5,x5,#SLOT_BYTES
    cmp x5,x17
    b.lo .Lstep_slot
    mov w0,w4
    mov x1,xzr
    mov x2,xzr
    b .Lreturn
.Lstep_argument:
    mov x1,xzr
    mov x2,xzr
    b .Largument
.Lstep_dad:
    mov w6,#LOCAL_DAD_OFFERED
    strb w6,[x0,#LOCAL_PHASE]
    add x1,x0,#LOCAL_ADDRESS
    mov x2,xzr
    mov x0,#K18_IPV6_CONTROL_DAD
    b .Lreturn
.size k18_net_ipv6_control_step,.-k18_net_ipv6_control_step

.global k18_net_ipv6_control_dad_sent
.type k18_net_ipv6_control_dad_sent,%function
k18_net_ipv6_control_dad_sent:
    state_arg .Largument
    ldr x14,[x0,#CONTROL_HZ]
    cbz x14,.Largument
    ldrb w6,[x0,#LOCAL_PHASE]
    cmp w6,#LOCAL_DAD_OFFERED
    b.ne .Largument
    ldp x7,x8,[x0,#LOCAL_STARTED]
    cmp x8,x14
    b.ls .Lsnapshot_expired
    sub x7,x1,x7
    sub x8,x8,x14
    cmp x7,x8
    b.hs .Lsnapshot_expired
    str x1,[x0,#LOCAL_DAD_STARTED]
    mov w6,#LOCAL_DAD_WAIT
    strb w6,[x0,#LOCAL_PHASE]
    mov x0,#K18_IPV6_CONTROL_OK
    ret
.size k18_net_ipv6_control_dad_sent,.-k18_net_ipv6_control_dad_sent

.global k18_net_ipv6_control_input
.type k18_net_ipv6_control_input,%function
k18_net_ipv6_control_input:
    state_arg .Largument
    outside_state x1,K18_NET_IP_OUT_BYTES,8,.Largument
    outside_state x2,K18_ICMP6_OUT_BYTES,8,.Largument
    outside_state x3,6,1,.Largument
    ldr x14,[x0,#CONTROL_HZ]
    cbz x14,.Largument
    ldrb w9,[x1,#K18_NET_IP_OUT_FAMILY]
    cmp w9,#6
    b.ne .Lignored
    ldrb w9,[x1,#K18_NET_IP_OUT_PROTOCOL]
    cmp w9,#58
    b.ne .Lignored
    ldrh w9,[x2,#K18_ICMP6_OUT_TYPE]
    cmp w9,#134
    b.eq .Linput_ra
    cmp w9,#135
    b.eq .Linput_dad
    cmp w9,#136               // Type 136, code 0.
    b.ne .Lignored
    // An NA for a tentative local address is a DAD conflict even when
    // unsolicited. Only confirmed nonlocal targets reach the cache path.
    ldrb w9,[x0,#LOCAL_PHASE]
    sub w9,w9,#LOCAL_NEW
    cmp w9,#(LOCAL_DAD_WAIT-LOCAL_NEW)
    b.hi .Linput_na
    ldp x7,x8,[x0,#LOCAL_ADDRESS]
    ldp x11,x12,[x2,#K18_ICMP6_OUT_TARGET]
    cmp x7,x11
    ccmp x8,x12,#0,eq
    b.eq .Linput_dad
.Linput_na:
    ldr w9,[x2,#K18_ICMP6_OUT_FLAGS]
    tbz w9,#30,.Lignored      // Solicited Neighbor Advertisement.
    ldrb w9,[x2,#K18_ICMP6_OUT_OPTION_MASK]
    tbz w9,#1,.Lignored       // Require the TLLA option on Ethernet.
    ldp x7,x8,[x1,#K18_NET_IP_OUT_SOURCE]
    ldp x11,x12,[x2,#K18_ICMP6_OUT_TARGET]
    cmp x7,x11
    ccmp x8,x12,#0,eq
    b.ne .Lignored

    stp x29,x30,[sp,#-16]!
    mov x5,x3
    bl .Lread_mac
    tbnz w10,#0,.Linput_ignored
    orr w9,w10,w11
    cbz w9,.Linput_ignored
    ldr w9,[x0,#CONTROL_LOCAL_MAC]
    ldrh w12,[x0,#CONTROL_LOCAL_MAC+4]
    cmp w9,w10
    ccmp w12,w11,#0,eq
    b.eq .Linput_ignored
    ldr w9,[x2,#K18_ICMP6_OUT_TLLA]
    ldrh w12,[x2,#K18_ICMP6_OUT_TLLA+4]
    cmp w9,w10
    ccmp w12,w11,#0,eq
    b.ne .Linput_ignored

    // The selected router's IP cannot acquire a different Ethernet identity
    // while the accepted advertisement is live.
    ldp x9,x12,[x0,#ROUTER_STARTED]
    sub x9,x4,x9
    cmp x9,x12
    b.hs .Linput_find_slot
    ldp x9,x12,[x0,#ROUTER_ADDRESS]
    cmp x9,x7
    ccmp x12,x8,#0,eq
    b.ne .Linput_find_slot
    orr x9,x10,x11,lsl #32
    ldr x12,[x0,#ROUTER_MAC]
    cmp x9,x12
    b.ne .Linput_ignored

.Linput_find_slot:
    add x17,x0,#CONTROL_SLOT_END
    add x5,x0,#CONTROL_SLOTS
.Linput_slot:
    ldrb w6,[x5,#SLOT_PHASE]
    cmp w6,#SLOT_RESOLVING
    ccmp w6,#SLOT_PROBING,#4,ne
    b.ne .Linput_next
    ldp x12,x13,[x5,#SLOT_ADDR]
    cmp x12,x7
    ccmp x13,x8,#0,eq
    b.eq .Linput_match
.Linput_next:
    add x5,x5,#SLOT_BYTES
    cmp x5,x17
    b.lo .Linput_slot
    b .Linput_ignored
.Linput_match:
    ldrb w9,[x5,#SLOT_TRIES]
    cbz w9,.Linput_ignored
    ldr x12,[x5,#SLOT_STARTED]
    sub x12,x4,x12
    add x13,x14,x14,lsl #1
    cmp x12,x13
    b.hs .Linput_ignored
    cmp w6,#SLOT_PROBING
    b.ne .Linput_confirm
    // This reply may confirm the mapping we actually probed. A new MAC
    // must wait until the failed probe is followed by multicast resolution.
    ldr w9,[x5,#SLOT_MAC]
    ldrh w12,[x5,#SLOT_MAC+4]
    cmp w9,w10
    ccmp w12,w11,#0,eq
    b.ne .Linput_ignored
.Linput_confirm:
    str w10,[x5,#SLOT_MAC]
    strh w11,[x5,#SLOT_MAC+4]
    str x4,[x5,#SLOT_STARTED]
    mov w6,#SLOT_REACHABLE
    strb w6,[x5,#SLOT_PHASE]
    mov x0,#K18_IPV6_CONTROL_OK
    b .Lreturn
.Linput_ignored:
    mov x0,#K18_IPV6_CONTROL_IGNORED
    b .Lreturn
.size k18_net_ipv6_control_input,.-k18_net_ipv6_control_input

// Parsed and locally delivered NS/NA may detect a duplicate address.
// A normal sourced NS can be looking for a previously used address; only
// an unspecified-source NS is a competing DAD probe.
.Linput_dad:
    ldrb w9,[x0,#LOCAL_PHASE]
    sub w9,w9,#LOCAL_NEW
    cmp w9,#(LOCAL_DAD_WAIT-LOCAL_NEW)
    b.hi .Lignored
    ldr x9,[x0,#LOCAL_STARTED]
    ldr x10,[x0,#LOCAL_VALID]
    sub x9,x4,x9
    cmp x9,x10
    b.hs .Lignored
    ldp x7,x8,[x0,#LOCAL_ADDRESS]
    ldp x11,x12,[x2,#K18_ICMP6_OUT_TARGET]
    cmp x7,x11
    ccmp x8,x12,#0,eq
    b.ne .Lignored
    ldrb w9,[x2,#K18_ICMP6_OUT_TYPE]
    cmp w9,#135
    b.ne .Ldad_mac
    ldp x7,x8,[x1,#K18_NET_IP_OUT_SOURCE]
    orr x7,x7,x8
    cbnz x7,.Lignored
.Ldad_mac:
    stp x29,x30,[sp,#-16]!
    mov x5,x3
    bl .Lforeign_mac
    cbz w9,.Linput_ignored
    ldrb w9,[x2,#K18_ICMP6_OUT_OPTION_MASK]
    tbz w9,#1,.Ldad_conflict
    ldr w9,[x2,#K18_ICMP6_OUT_TLLA]
    ldrh w12,[x2,#K18_ICMP6_OUT_TLLA+4]
    cmp w9,w10
    ccmp w12,w11,#0,eq
    b.ne .Linput_ignored
.Ldad_conflict:
    mov w9,#LOCAL_CONFLICT
    strb w9,[x0,#LOCAL_PHASE]
    mov x0,#K18_IPV6_CONTROL_CONFLICT
    b .Lreturn

// A single RA applies one router and at most one autonomous on-link /64.
// Keep the updates staged until all checks and optional RNG have succeeded.
.Linput_ra:
    ldrb w9,[x1,#K18_NET_IP_OUT_SOURCE]
    cmp w9,#0xfe
    b.ne .Lignored
    ldrb w9,[x1,#K18_NET_IP_OUT_SOURCE+1]
    and w9,w9,#0xc0
    cmp w9,#0x80
    b.ne .Lignored
    stp x19,x20,[sp,#-112]!
    stp x21,x22,[sp,#16]
    stp x23,x24,[sp,#32]
    stp x25,x26,[sp,#48]
    stp x27,x28,[sp,#64]
    stp x29,x30,[sp,#80]
    mov x19,x0               // state
    mov x20,x2               // parsed RA
    mov x21,x4               // clock
    mov x25,x14              // tick frequency
    ldp x22,x23,[x1,#K18_NET_IP_OUT_SOURCE]
    mov x5,x3
    bl .Lforeign_mac
    cbz w9,.Lra_ignored
    orr x24,x10,x11,lsl #32  // validated 48-bit Ethernet source
    ldrb w9,[x20,#K18_ICMP6_OUT_OPTION_MASK]
    tbz w9,#0,.Lra_router_match
    ldr w9,[x20,#K18_ICMP6_OUT_SLLA]
    ldrh w12,[x20,#K18_ICMP6_OUT_SLLA+4]
    cmp w9,w10
    ccmp w12,w11,#0,eq
    b.ne .Lra_ignored
.Lra_router_match:
    ldp x9,x10,[x19,#ROUTER_STARTED]
    sub x9,x21,x9
    cmp x9,x10
    b.hs .Lra_new_router
    ldp x9,x10,[x19,#ROUTER_ADDRESS]
    ldr x11,[x19,#ROUTER_MAC]
    cmp x22,x9
    ccmp x23,x10,#0,eq
    ccmp x24,x11,#0,eq
    b.ne .Lra_ignored
.Lra_new_router:
    ldrb w9,[x20,#K18_ICMP6_OUT_OPTION_MASK]
    tbz w9,#2,.Lra_publish_router
    ldrb w9,[x20,#K18_ICMP6_OUT_PREFIX_LEN]
    cmp w9,#64
    b.ne .Lra_ignored
    ldrb w9,[x20,#K18_ICMP6_OUT_PREFIX_FLAGS]
    and w9,w9,#0xc0
    cmp w9,#0xc0
    b.ne .Lra_ignored
    ldr w26,[x20,#K18_ICMP6_OUT_PREFIX]
    ldr w9,[x20,#K18_ICMP6_OUT_PREFIX+4]
    orr x26,x26,x9,lsl #32
    and w9,w26,#0xe0
    cmp w9,#0x20            // Global unicast (2000::/3).
    b.eq .Lra_prefix_lifetime
    and w9,w26,#0xfe
    cmp w9,#0xfc            // Unique local (fc00::/7).
    b.ne .Lra_ignored
.Lra_prefix_lifetime:
    ldp w27,w28,[x20,#K18_ICMP6_OUT_PREFIX_VALID]
    cmp w28,w27
    b.hi .Lra_ignored
    mul x27,x27,x25
    mul x28,x28,x25
    ldp x9,x10,[x19,#LOCAL_STARTED]
    sub x9,x21,x9
    cmp x9,x10
    b.hs .Lra_new_prefix
    ldr x9,[x19,#LOCAL_ADDRESS]
    cmp x9,x26
    b.ne .Lra_ignored
    // A conflict quarantines this prefix for its remaining lifetime.
    // Repeated nonzero advertisements cannot extend the quarantine.
    ldrb w9,[x19,#LOCAL_PHASE]
    cmp w9,#LOCAL_CONFLICT
    b.ne .Lra_publish_prefix
    cbnz x27,.Lra_publish_router
    b .Lra_publish_prefix
.Lra_new_prefix:
    cbz x27,.Lra_publish_router
    add x0,sp,#96
    mov x1,#8
    bl k18_random_bytes
    ldr x9,[sp,#96]
    str xzr,[sp,#96]
    cmp x0,#K18_RNG_OK
    b.ne .Lra_entropy
    bic x9,x9,#3           // Clear group and universal bits for local IID.
    cbz x9,.Lra_entropy    // The all-zero IID is the subnet-router anycast.
    stp x26,x9,[x19,#LOCAL_ADDRESS]
    mov w9,#LOCAL_NEW
    strb w9,[x19,#LOCAL_PHASE]
.Lra_publish_prefix:
    str x21,[x19,#LOCAL_STARTED]
    stp x27,x28,[x19,#LOCAL_VALID]
.Lra_publish_router:
    ldrh w9,[x20,#K18_ICMP6_OUT_ROUTER_LIFETIME]
    mul x9,x9,x25
    stp x22,x23,[x19,#ROUTER_ADDRESS]
    stp x21,x9,[x19,#ROUTER_STARTED]
    str x24,[x19,#ROUTER_MAC]
    mov x0,#K18_IPV6_CONTROL_OK
    b .Lra_return
.Lra_entropy:
    mov x0,#K18_IPV6_CONTROL_ENTROPY
    b .Lra_return
.Lra_ignored:
    mov x0,#K18_IPV6_CONTROL_IGNORED
.Lra_return:
    ldp x29,x30,[sp,#80]
    ldp x27,x28,[sp,#64]
    ldp x25,x26,[sp,#48]
    ldp x23,x24,[sp,#32]
    ldp x21,x22,[sp,#16]
    ldp x19,x20,[sp],#112
    ret

.global k18_net_ipv6_control_snapshot
.type k18_net_ipv6_control_snapshot,%function
k18_net_ipv6_control_snapshot:
    state_arg .Largument
    outside_state x2,K18_IPV6_SNAPSHOT_BYTES,8,.Largument
    ldr x14,[x0,#CONTROL_HZ]
    cbz x14,.Largument
    ldrb w6,[x0,#LOCAL_PHASE]
    cbz w6,.Lsnapshot_unresolved
    ldp x7,x8,[x0,#LOCAL_STARTED]
    sub x7,x1,x7
    cmp x7,x8
    b.hs .Lsnapshot_expired
    cmp w6,#LOCAL_CONFLICT
    b.eq .Lsnapshot_conflict
    sub x8,x8,x14
    cmp x7,x8
    b.hs .Lsnapshot_expired
    cmp w6,#LOCAL_ACTIVE
    b.ne .Lsnapshot_pending
    ldr x8,[x0,#LOCAL_PREFERRED]
    cmp x7,x8
    cset x3,lo
    mov x4,xzr
    mov x5,xzr
    mov x11,xzr
    mov x12,xzr
    ldp x9,x10,[x0,#ROUTER_STARTED]
    cmp x10,x14
    b.ls .Lsnapshot_publish
    sub x10,x10,x14
    sub x13,x1,x9
    cmp x13,x10
    b.hs .Lsnapshot_publish
    add x11,x9,x10
    ldr x12,[x0,#ROUTER_MAC]
    ldp x4,x5,[x0,#ROUTER_ADDRESS]
    orr x3,x3,#K18_IPV6_SNAPSHOT_ROUTE
.Lsnapshot_publish:
    ldp x7,x8,[x0,#LOCAL_ADDRESS]
    stp x7,x8,[x2,#K18_IPV6_SNAPSHOT_ADDRESS]
    stp x4,x5,[x2,#K18_IPV6_SNAPSHOT_ROUTER]
    str x3,[x2,#K18_IPV6_SNAPSHOT_FLAGS]
    ldp x9,x10,[x0,#LOCAL_STARTED]
    add x9,x9,x10
    sub x1,x9,x14             // Active address cutoff.
    mov x2,x11                // Router cutoff when ROUTE is set.
    mov x3,x12                // Pinned router MAC when ROUTE is set.
    mov x0,#K18_IPV6_CONTROL_READY
    ret
.Lsnapshot_conflict:
    mov x0,#K18_IPV6_CONTROL_CONFLICT
    ret
.Lsnapshot_expired:
    mov x0,#K18_IPV6_CONTROL_EXPIRED
    ret
.Lsnapshot_pending:
    mov x0,#K18_IPV6_CONTROL_PENDING
    ret
.Lsnapshot_unresolved:
    mov x0,#K18_IPV6_CONTROL_UNRESOLVED
    ret
.size k18_net_ipv6_control_snapshot,.-k18_net_ipv6_control_snapshot

// Copy the locally owned tentative/active address into registers. Expose its
// output cutoff without exposing state storage.
.global k18_net_ipv6_control_local
.type k18_net_ipv6_control_local,%function
k18_net_ipv6_control_local:
    state_arg .Largument
    ldr x14,[x0,#CONTROL_HZ]
    cbz x14,.Largument
    ldrb w6,[x0,#LOCAL_PHASE]
    cbz w6,.Lsnapshot_unresolved
    cmp w6,#LOCAL_CONFLICT
    b.eq .Lsnapshot_conflict
    ldp x7,x8,[x0,#LOCAL_STARTED]
    cmp x8,x14
    b.ls .Lsnapshot_expired
    sub x8,x8,x14
    sub x9,x1,x7
    cmp x9,x8
    b.hs .Lsnapshot_expired
    add x3,x7,x8
    ldp x1,x2,[x0,#LOCAL_ADDRESS]
    mov w7,#K18_IPV6_CONTROL_PENDING
    mov w8,#K18_IPV6_CONTROL_READY
    cmp w6,#LOCAL_ACTIVE
    csel w0,w8,w7,eq
    ret
.size k18_net_ipv6_control_local,.-k18_net_ipv6_control_local

.Lignored:
    mov x0,#K18_IPV6_CONTROL_IGNORED
    ret
.Largument:
    mov x0,#K18_IPV6_CONTROL_ARGUMENT
    ret
.Lreturn:
    ldp x29,x30,[sp],#16
    ret

// x5 MAC span; x10 first four bytes and x11 last two. Byte loads allow
// unaligned Ethernet source pointers even with alignment checks enabled.
.Lread_mac:
    ldrb w10,[x5]
    ldrb w11,[x5,#1]
    orr w10,w10,w11,lsl #8
    ldrb w11,[x5,#2]
    orr w10,w10,w11,lsl #16
    ldrb w11,[x5,#3]
    orr w10,w10,w11,lsl #24
    ldrb w11,[x5,#4]
    ldrb w12,[x5,#5]
    orr w11,w11,w12,lsl #8
    ret

// Read a valid foreign unicast Ethernet source. Preserve the decoded
// words in x10/x11, report its validity in w9.
.Lforeign_mac:
    mov x15,x30
    bl .Lread_mac
    tbnz w10,#0,.Lforeign_bad
    orr w9,w10,w11
    cbz w9,.Lforeign_bad
    ldr w9,[x0,#CONTROL_LOCAL_MAC]
    ldrh w12,[x0,#CONTROL_LOCAL_MAC+4]
    cmp w9,w10
    ccmp w12,w11,#0,eq
    cset w9,ne
    ret x15
.Lforeign_bad:
    mov w9,wzr
    ret x15

// x5 slot, x13 current clock, x14 ticks/second. Clobbers x6-x9 only.
// Unsigned elapsed time handles an exact deadline and unsigned clock wrap.
.Lage:
    ldrb w6,[x5,#SLOT_PHASE]
    cbz w6,.Lage_done
    ldr x7,[x5,#SLOT_STARTED]
    sub x7,x13,x7
    cmp w6,#SLOT_REACHABLE
    ccmp w6,#SLOT_STALE,#4,ne
    b.eq .Lage_confirmed
    add x8,x14,x14,lsl #1
    cmp x7,x8
    b.hs .Lage_expired
    ret
.Lage_confirmed:
    mov x9,#IDLE_SECONDS
    mul x8,x14,x9
    cmp x7,x8
    b.hs .Lage_expired
    mov x9,#REACHABLE_SECONDS
    mul x8,x14,x9
    cmp x7,x8
    b.lo .Lage_done
    mov w6,#SLOT_STALE
    strb w6,[x5,#SLOT_PHASE]
.Lage_done:
    ret
.Lage_expired:
    strb wzr,[x5,#SLOT_PHASE]
    mov w6,#SLOT_EXPIRED
    ret
