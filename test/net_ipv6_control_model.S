// SPDX-License-Identifier: Apache-2.0
#include "net_ipv6_control_abi.inc"
#include "net_icmp6_abi.inc"

.macro expect status
    cmp x0,#\status
    b.ne fail
.endm

.macro lookup key, time, status
    ldr x0,=cache
    ldr x1,=\key
    ldr x2,=\time
    ldr x3,=out_mac
    bl k18_net_ipv6_control_lookup
    expect \status
.endm

.macro input mac, time, status
    ldr x0,=cache
    ldr x1,=view
    ldr x2,=nd
    ldr x3,=\mac
    ldr x4,=\time
    bl k18_net_ipv6_control_input
    expect \status
.endm

.macro step time, status
    ldr x0,=cache
    ldr x1,=\time
    bl k18_net_ipv6_control_step
    expect \status
.endm

.macro set_case message
    ldr x19,=\message
.endm

.macro set_na flags, mac
    ldr x9,=nd
    ldr w10,=\flags
    str w10,[x9,#K18_ICMP6_OUT_FLAGS]
    ldr x11,=\mac
    ldr w10,[x11]
    ldrh w12,[x11,#4]
    str w10,[x9,#K18_ICMP6_OUT_TLLA]
    strh w12,[x9,#K18_ICMP6_OUT_TLLA+4]
.endm

.section .text.boot,"ax"
.global _start
_start:
    msr daifset,#15
    ldr x9,=stack_top
    mov sp,x9
    set_case bad_argument
    ldr x0,=cache
    mov x1,xzr
    ldr x2,=local_mac
    bl k18_net_ipv6_control_init
    expect K18_IPV6_CONTROL_ARGUMENT
    bl init_cache
    ldr x0,=cache
    ldr x1,=peer
    mov x2,#100
    mov x3,x0
    bl k18_net_ipv6_control_lookup
    expect K18_IPV6_CONTROL_ARGUMENT

    set_case bad_resolution
    lookup peer, 100, K18_IPV6_CONTROL_UNRESOLVED
    input peer_mac, 100, K18_IPV6_CONTROL_IGNORED
    step 100, K18_IPV6_CONTROL_SOLICIT
    cbnz x2,fail
    bl assert_peer_intent
    step 100, K18_IPV6_CONTROL_PENDING
    orr x9,x1,x2
    cbnz x9,fail
    bl snapshot_cache
    input other_mac, 101, K18_IPV6_CONTROL_IGNORED
    ldr x9,=nd
    strb wzr,[x9,#K18_ICMP6_OUT_OPTION_MASK]
    input peer_mac, 101, K18_IPV6_CONTROL_IGNORED
    ldr x9,=nd
    mov w10,#K18_ICMP6_OPT_TLLA
    strb w10,[x9,#K18_ICMP6_OUT_OPTION_MASK]
    ldr x9,=view
    ldr x10,=0x0800000000000000
    str x10,[x9,#K18_NET_IP_OUT_SOURCE+8]
    input peer_mac, 101, K18_IPV6_CONTROL_IGNORED
    ldr x9,=view
    ldr x10,=0x0100000000000000
    str x10,[x9,#K18_NET_IP_OUT_SOURCE+8]
    set_na 0x20000000, peer_mac
    input peer_mac, 101, K18_IPV6_CONTROL_IGNORED
    bl assert_cache_unchanged
    set_na 0x60000000, peer_mac
    input peer_mac, 101, K18_IPV6_CONTROL_OK
    lookup peer, 101, K18_IPV6_CONTROL_READY
    bl assert_peer_mac

    // An unsolicited MAC change and a TCP view carrying the same ND bytes
    // leave the confirmed MAC and its original deadline in place.
    set_case bad_conflict
    bl snapshot_cache
    input peer_mac, 119, K18_IPV6_CONTROL_IGNORED
    set_na 0x60000000, other_mac
    input other_mac, 120, K18_IPV6_CONTROL_IGNORED
    ldr x9,=view
    mov w10,#6
    strb w10,[x9,#K18_NET_IP_OUT_PROTOCOL]
    set_na 0x60000000, peer_mac
    input peer_mac, 401, K18_IPV6_CONTROL_IGNORED
    bl assert_cache_unchanged
    ldr x9,=view
    mov w10,#58
    strb w10,[x9,#K18_NET_IP_OUT_PROTOCOL]
    lookup peer, 3100, K18_IPV6_CONTROL_READY
    bl assert_peer_mac
    bl seed_out
    lookup peer, 3101, K18_IPV6_CONTROL_PENDING
    bl assert_out_unchanged

    set_case bad_probe
    step 3101, K18_IPV6_CONTROL_SOLICIT
    bl assert_unicast_intent
    step 3200, K18_IPV6_CONTROL_PENDING
    set_na 0x60000000, other_mac
    input other_mac, 3200, K18_IPV6_CONTROL_IGNORED
    step 3201, K18_IPV6_CONTROL_SOLICIT
    bl assert_unicast_intent
    step 3301, K18_IPV6_CONTROL_SOLICIT
    bl assert_unicast_intent
    step 3400, K18_IPV6_CONTROL_PENDING
    set_na 0x60000000, peer_mac
    input peer_mac, 3401, K18_IPV6_CONTROL_IGNORED
    lookup peer, 3401, K18_IPV6_CONTROL_EXPIRED
    bl assert_out_unchanged
    lookup peer, 3401, K18_IPV6_CONTROL_UNRESOLVED
    step 3401, K18_IPV6_CONTROL_SOLICIT
    cbnz x2,fail
    input other_mac, 3402, K18_IPV6_CONTROL_IGNORED
    set_na 0x60000000, other_mac
    input other_mac, 3402, K18_IPV6_CONTROL_OK
    lookup peer, 3402, K18_IPV6_CONTROL_READY
    ldr x9,=out_mac
    ldrh w10,[x9,#4]
    cmp w10,#0x604
    b.ne fail
    bl seed_out
    set_na 0x60000000, peer_mac

    // Reachability age is measured from confirmation. A silent entry ages
    // out even if no lookup/step observed its earlier stale transition.
    set_case bad_expiry
    lookup peer, 15401, K18_IPV6_CONTROL_PENDING
    input peer_mac, 15402, K18_IPV6_CONTROL_IGNORED
    lookup peer2, 15402, K18_IPV6_CONTROL_UNRESOLVED
    lookup peer2, 15702, K18_IPV6_CONTROL_EXPIRED
    bl assert_out_unchanged
    bl init_cache
    lookup peer, -101, K18_IPV6_CONTROL_UNRESOLVED
    step -101, K18_IPV6_CONTROL_SOLICIT
    input peer_mac, -100, K18_IPV6_CONTROL_OK
    lookup peer, 2899, K18_IPV6_CONTROL_READY
    lookup peer, 2900, K18_IPV6_CONTROL_PENDING
    step 2900, K18_IPV6_CONTROL_SOLICIT
    bl assert_unicast_intent
    input peer_mac, 2901, K18_IPV6_CONTROL_OK
    lookup peer, 5900, K18_IPV6_CONTROL_READY
    lookup peer, 14901, K18_IPV6_CONTROL_EXPIRED

    set_case bad_capacity
    bl init_cache
    bl seed_out
    lookup peer, 0, K18_IPV6_CONTROL_UNRESOLVED
    lookup peer2, 0, K18_IPV6_CONTROL_UNRESOLVED
    lookup peer3, 0, K18_IPV6_CONTROL_UNRESOLVED
    lookup peer4, 0, K18_IPV6_CONTROL_UNRESOLVED
    lookup peer5, 299, K18_IPV6_CONTROL_CAPACITY
    bl assert_out_unchanged
    lookup peer, 299, K18_IPV6_CONTROL_PENDING
    step 300, K18_IPV6_CONTROL_EXPIRED
    step 300, K18_IPV6_CONTROL_OK
    lookup peer5, 300, K18_IPV6_CONTROL_UNRESOLVED

    bl slaac_cases
    ldr x1,=pass
    bl write0
    mov x9,xzr
    b exit_guest

init_cache:
    stp x29,x30,[sp,#-16]!
    ldr x0,=cache
    mov x1,#100
    ldr x2,=local_mac
    bl k18_net_ipv6_control_init
    expect K18_IPV6_CONTROL_OK
    ldp x29,x30,[sp],#16
    ret

seed_out:
    ldr x9,=out_mac
    ldr x10,=0xaaaaaaaaaaaaaaaa
    str x10,[x9]
    ret

assert_out_unchanged:
    ldr x9,=out_mac
    ldr x9,[x9]
    ldr x10,=0xaaaaaaaaaaaaaaaa
    cmp x9,x10
    b.ne fail
    ret

snapshot_cache:
    ldr x9,=cache
    ldr x10,=saved_cache
    mov x11,#K18_IPV6_CONTROL_BYTES
1:  ldr x12,[x9],#8
    str x12,[x10],#8
    subs x11,x11,#8
    b.ne 1b
    ret

assert_cache_unchanged:
    ldr x9,=cache
    ldr x10,=saved_cache
    mov x11,#K18_IPV6_CONTROL_BYTES
1:  ldr x12,[x9],#8
    ldr x13,[x10],#8
    cmp x12,x13
    b.ne fail
    subs x11,x11,#8
    b.ne 1b
    ret

assert_peer_mac:
    ldr x9,=out_mac
    ldr w10,[x9]
    ldrh w11,[x9,#4]
    ldrh w12,[x9,#6]
    ldr w13,=0x03020102
    cmp w10,w13
    b.ne fail
    cmp w11,#0x504
    b.ne fail
    mov w13,#0xaaaa
    cmp w12,w13
    b.ne fail
    ret

assert_unicast_intent:
    cbz x2,fail
    ldr w9,[x2]
    ldrh w10,[x2,#4]
    ldr w11,=0x03020102
    cmp w9,w11
    b.ne fail
    cmp w10,#0x504
    b.ne fail
assert_peer_intent:
    cbz x1,fail
    ldr x9,=peer
    ldp x10,x11,[x9]
    ldp x12,x13,[x1]
    cmp x10,x12
    ccmp x11,x13,#0,eq
    b.ne fail
    ret

fail:
    mov x1,x19
    bl write0
    mov x9,#1
exit_guest:
    sub sp,sp,#16
    ldr x10,=0x20026
    stp x10,x9,[sp]
    mov x0,#0x20
    mov x1,sp
    hlt #0xf000
1:  wfe
    b 1b
write0:
    mov x0,#4
    hlt #0xf000
    ret

.macro ra mac, time, status
    ldr x0,=cache
    ldr x1,=ra_view
    ldr x2,=ra_record
    ldr x3,=\mac
    ldr x4,=\time
    bl k18_net_ipv6_control_input
    expect \status
.endm

.macro address time, status
    ldr x0,=cache
    ldr x1,=\time
    ldr x2,=address_out
    bl k18_net_ipv6_control_snapshot
    expect \status
.endm

.macro dad_sent time, status
    ldr x0,=cache
    ldr x1,=\time
    bl k18_net_ipv6_control_dad_sent
    expect \status
.endm

slaac_cases:
    stp x29,x30,[sp,#-16]!
    set_case bad_slaac_policy
    bl init_cache
    bl snapshot_cache
    ldr x9,=ra_record
    mov w10,#63
    strb w10,[x9,#K18_ICMP6_OUT_PREFIX_LEN]
    ra peer_mac, 100, K18_IPV6_CONTROL_IGNORED
    ldr x9,=ra_record
    mov w10,#64
    strb w10,[x9,#K18_ICMP6_OUT_PREFIX_LEN]
    mov w10,#0x80
    strb w10,[x9,#K18_ICMP6_OUT_PREFIX_FLAGS]
    ra peer_mac, 100, K18_IPV6_CONTROL_IGNORED
    ldr x9,=ra_record
    mov w10,#0xc0
    strb w10,[x9,#K18_ICMP6_OUT_PREFIX_FLAGS]
    ra other_mac, 100, K18_IPV6_CONTROL_IGNORED
    bl assert_cache_unchanged

    set_case bad_slaac_entropy
    ldr x9,=rng_fail
    mov w10,#1
    str w10,[x9]
    ra peer_mac, 100, K18_IPV6_CONTROL_ENTROPY
    bl assert_cache_unchanged
    ldr x9,=rng_fail
    str wzr,[x9]
    ra peer_mac, 100, K18_IPV6_CONTROL_OK
    bl snapshot_cache
    ldr x0,=cache
    mov x1,#100
    bl k18_net_ipv6_control_local
    expect K18_IPV6_CONTROL_PENDING
    ldr x9,=0x00003412b80d0120
    cmp x1,x9
    b.ne fail
    ldr x9,=0x88776655443322fc
    cmp x2,x9
    b.ne fail
    cmp x3,#800
    b.ne fail
    bl assert_cache_unchanged
    address 100, K18_IPV6_CONTROL_PENDING
    ldr x9,=address_out
    ldr x11,=0xffffffff
    mov x12,#5
1:  ldr x10,[x9],#8
    cmp x10,x11
    b.ne fail
    subs x12,x12,#1
    b.ne 1b

    set_case bad_slaac_dad
    step 101, K18_IPV6_CONTROL_DAD
    cbnz x2,fail
    ldp x9,x10,[x1]
    ldr x11,=0x00003412b80d0120
    cmp x9,x11
    b.ne fail
    ldr x11,=0x88776655443322fc
    cmp x10,x11
    b.ne fail
    step 201, K18_IPV6_CONTROL_DAD
    address 201, K18_IPV6_CONTROL_PENDING
    dad_sent 201, K18_IPV6_CONTROL_OK
    step 300, K18_IPV6_CONTROL_OK
    address 300, K18_IPV6_CONTROL_PENDING
    step 301, K18_IPV6_CONTROL_OK
    address 301, K18_IPV6_CONTROL_READY
    cmp x1,#800
    b.ne fail
    cmp x2,#400
    b.ne fail
    ldr x9,=peer_mac
    ldr w11,[x9]
    ldrh w10,[x9,#4]
    orr x10,x11,x10,lsl #32
    cmp x3,x10
    b.ne fail
    ldr x9,=address_out
    ldr x10,[x9,#8]
    ldr x11,=0x88776655443322fc
    cmp x10,x11
    b.ne fail
    ldr x10,[x9,#16]
    mov x11,#0x80fe
    cmp x10,x11
    b.ne fail
    ldr x10,[x9,#32]
    cmp x10,#(K18_IPV6_SNAPSHOT_PREFERRED|K18_IPV6_SNAPSHOT_ROUTE)
    b.ne fail

    set_case bad_slaac_lifetime
    bl snapshot_cache
    ldr x9,=ra_view
    ldr x10,=0x0200000000000000
    str x10,[x9,#K18_NET_IP_OUT_SOURCE+8]
    ra peer_mac, 350, K18_IPV6_CONTROL_IGNORED
    bl assert_cache_unchanged
    address 399, K18_IPV6_CONTROL_READY
    ldr x9,=address_out
    ldr x10,[x9,#32]
    cmp x10,#(K18_IPV6_SNAPSHOT_PREFERRED|K18_IPV6_SNAPSHOT_ROUTE)
    b.ne fail
    address 400, K18_IPV6_CONTROL_READY
    orr x10,x2,x3
    cbnz x10,fail
    ldr x9,=address_out
    ldr x10,[x9,#32]
    cmp x10,#K18_IPV6_SNAPSHOT_PREFERRED
    b.ne fail
    ldp x10,x11,[x9,#16]
    orr x10,x10,x11
    cbnz x10,fail
    address 600, K18_IPV6_CONTROL_READY
    ldr x9,=address_out
    ldr x10,[x9,#32]
    cbnz x10,fail
    address 799, K18_IPV6_CONTROL_READY
    address 800, K18_IPV6_CONTROL_EXPIRED
    address 900, K18_IPV6_CONTROL_EXPIRED
    ldr x9,=address_out
    ldp x10,x11,[x9]
    ldr x12,=0x00003412b80d0120
    cmp x10,x12
    ldr x12,=0x88776655443322fc
    ccmp x11,x12,#0,eq
    b.ne fail
    ldp x10,x11,[x9,#16]
    ldr x12,[x9,#32]
    orr x10,x10,x11
    orr x10,x10,x12
    cbnz x10,fail

    set_case bad_slaac_conflict
    ra peer_mac, 900, K18_IPV6_CONTROL_OK
    step 901, K18_IPV6_CONTROL_DAD
    ldp x9,x10,[x1]
    ldr x11,=0x88776655443322f8
    cmp x10,x11
    b.ne fail
    dad_sent 901, K18_IPV6_CONTROL_OK
    ldr x11,=nd
    mov w12,#135
    strh w12,[x11,#K18_ICMP6_OUT_TYPE]
    stp x9,x10,[x11,#K18_ICMP6_OUT_TARGET]
    strb wzr,[x11,#K18_ICMP6_OUT_OPTION_MASK]
    input peer_mac, 949, K18_IPV6_CONTROL_IGNORED  // Sourced NS.
    ldr x11,=view
    stp xzr,xzr,[x11,#K18_NET_IP_OUT_SOURCE]
    input local_mac, 950, K18_IPV6_CONTROL_IGNORED
    input peer_mac, 950, K18_IPV6_CONTROL_CONFLICT
    step 1001, K18_IPV6_CONTROL_OK
    address 1001, K18_IPV6_CONTROL_CONFLICT
    ra peer_mac, 1050, K18_IPV6_CONTROL_OK
    address 1050, K18_IPV6_CONTROL_CONFLICT
    address 1700, K18_IPV6_CONTROL_EXPIRED

    set_case bad_slaac_withdrawal
    bl init_cache
    ra peer_mac, -250, K18_IPV6_CONTROL_OK
    dad_sent -250, K18_IPV6_CONTROL_ARGUMENT
    step -249, K18_IPV6_CONTROL_DAD
    dad_sent -249, K18_IPV6_CONTROL_OK
    dad_sent -248, K18_IPV6_CONTROL_ARGUMENT
    step -149, K18_IPV6_CONTROL_OK
    address 49, K18_IPV6_CONTROL_READY
    ldr x9,=address_out
    ldr x10,[x9,#32]
    cmp x10,#(K18_IPV6_SNAPSHOT_PREFERRED|K18_IPV6_SNAPSHOT_ROUTE)
    b.ne fail
    address 50, K18_IPV6_CONTROL_READY
    ldr x9,=address_out
    ldr x10,[x9,#32]
    cmp x10,#K18_IPV6_SNAPSHOT_PREFERRED
    b.ne fail
    // The original router remains pinned through its actual expiry.
    ldr x9,=ra_view
    ldr x10,=0x0100000000000000
    str x10,[x9,#K18_NET_IP_OUT_SOURCE+8]
    ra peer_mac, 149, K18_IPV6_CONTROL_IGNORED
    ra peer_mac, 150, K18_IPV6_CONTROL_OK
    step 150, K18_IPV6_CONTROL_OK
    address 150, K18_IPV6_CONTROL_READY
    ldr x9,=address_out
    ldr x10,[x9,#8]
    ldr x11,=0x88776655443322f4
    cmp x10,x11
    b.ne fail
    ldr x9,=ra_record
    strh wzr,[x9,#K18_ICMP6_OUT_ROUTER_LIFETIME]
    ra peer_mac, 151, K18_IPV6_CONTROL_OK
    address 151, K18_IPV6_CONTROL_READY
    ldr x9,=address_out
    ldr x10,[x9,#32]
    cmp x10,#K18_IPV6_SNAPSHOT_PREFERRED
    b.ne fail
    ldr x9,=ra_record
    stp wzr,wzr,[x9,#K18_ICMP6_OUT_PREFIX_VALID]
    ra peer_mac, 152, K18_IPV6_CONTROL_OK
    address 152, K18_IPV6_CONTROL_EXPIRED
    ldr x9,=ra_record
    mov w10,#8
    mov w11,#5
    stp w10,w11,[x9,#K18_ICMP6_OUT_PREFIX_VALID]
    ra peer_mac, 153, K18_IPV6_CONTROL_OK
    step 154, K18_IPV6_CONTROL_DAD
    ldr x9,=ra_record
    stp wzr,wzr,[x9,#K18_ICMP6_OUT_PREFIX_VALID]
    ra peer_mac, 155, K18_IPV6_CONTROL_OK
    dad_sent 156, K18_IPV6_CONTROL_EXPIRED
    address 256, K18_IPV6_CONTROL_EXPIRED

    set_case bad_slaac_conflict
    ldr x9,=ra_record
    mov w10,#8
    mov w11,#5
    stp w10,w11,[x9,#K18_ICMP6_OUT_PREFIX_VALID]
    ra peer_mac, 260, K18_IPV6_CONTROL_OK
    step 261, K18_IPV6_CONTROL_DAD
    ldp x9,x10,[x1]
    ldr x11,=nd
    mov w12,#136
    strh w12,[x11,#K18_ICMP6_OUT_TYPE]
    str wzr,[x11,#K18_ICMP6_OUT_FLAGS]
    stp x9,x10,[x11,#K18_ICMP6_OUT_TARGET]
    ldr x11,=view
    stp x9,x10,[x11,#K18_NET_IP_OUT_SOURCE]
    input peer_mac, 262, K18_IPV6_CONTROL_CONFLICT
    dad_sent 263, K18_IPV6_CONTROL_ARGUMENT
    address 363, K18_IPV6_CONTROL_CONFLICT
    ldp x29,x30,[sp],#16
    ret

.global k18_random_bytes
k18_random_bytes:
    cmp x1,#8
    b.ne fail
    ldr x9,=rng_fail
    ldr w9,[x9]
    cbnz w9,1f
    ldr x9,=rng_sample
    ldr x10,[x9]
    str x10,[x0]
    sub x10,x10,#4
    str x10,[x9]
    mov x0,xzr
    ret
1:  str xzr,[x0]
    mov x0,#3
    ret

.section .rodata
pass: .asciz "NET_IPV6_CONTROL_MODEL_PASS\n"
bad_argument: .asciz "NET_IPV6_CONTROL_BAD_ARGUMENT\n"
bad_resolution: .asciz "NET_IPV6_CONTROL_BAD_RESOLUTION\n"
bad_conflict: .asciz "NET_IPV6_CONTROL_BAD_CONFLICT\n"
bad_probe: .asciz "NET_IPV6_CONTROL_BAD_PROBE\n"
bad_expiry: .asciz "NET_IPV6_CONTROL_BAD_EXPIRY\n"
bad_capacity: .asciz "NET_IPV6_CONTROL_BAD_CAPACITY\n"
bad_slaac_policy: .asciz "NET_IPV6_CONTROL_BAD_SLAAC_POLICY\n"
bad_slaac_entropy: .asciz "NET_IPV6_CONTROL_BAD_SLAAC_ENTROPY\n"
bad_slaac_dad: .asciz "NET_IPV6_CONTROL_BAD_SLAAC_DAD\n"
bad_slaac_lifetime: .asciz "NET_IPV6_CONTROL_BAD_SLAAC_LIFETIME\n"
bad_slaac_conflict: .asciz "NET_IPV6_CONTROL_BAD_SLAAC_CONFLICT\n"
bad_slaac_withdrawal: .asciz "NET_IPV6_CONTROL_BAD_SLAAC_WITHDRAWAL\n"
.balign 8
peer: .quad 0xb80d0120, 0x0100000000000000
peer2: .quad 0xb80d0120, 0x0200000000000000
peer3: .quad 0xb80d0120, 0x0300000000000000
peer4: .quad 0xb80d0120, 0x0400000000000000
peer5: .quad 0xb80d0120, 0x0500000000000000
local_mac: .byte 2,6,7,8,9,10
.balign 4
peer_mac: .byte 2,1,2,3,4,5
.balign 4
other_mac: .byte 2,1,2,3,4,6

.section .data
.balign 8
view:
    .byte 6,58
    .zero 22
    .quad 0xb80d0120, 0x0100000000000000
    .quad 0xb80d0120, 0x0600000000000000
    .zero 8
nd:
    .byte 136,0,0,0
    .word 0x60000000
    .quad 0xb80d0120, 0x0100000000000000
    .zero 8
    .byte 2,1,2,3,4,5
    .zero 5
    .byte K18_ICMP6_OPT_TLLA
    .zero 36
out_mac: .quad 0xaaaaaaaaaaaaaaaa
.balign 8
ra_view:
    .byte 6,58
    .zero 22
    .quad 0x80fe, 0x0100000000000000
    .quad 0x2ff, 0x0100000000000000
    .zero 8
ra_record:
    .byte 134
    .zero 23
    .byte 2,1,2,3,4,5
    .zero 12
    .byte 64,K18_ICMP6_OPT_SLLA|K18_ICMP6_OPT_PREFIX
    .quad 0x00003412b80d0120,0
    .byte 0xc0,0
    .hword 4
    .word 8,5,0,0
address_out:
    .fill 5,8,0xffffffff
rng_sample: .quad 0x88776655443322ff
rng_fail: .word 0

.section .bss
.balign 16
cache: .space K18_IPV6_CONTROL_BYTES
saved_cache: .space K18_IPV6_CONTROL_BYTES
.balign 16
    .space 1024
stack_top:
