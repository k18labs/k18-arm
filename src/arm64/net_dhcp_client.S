// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
#include "net_dhcp_client_abi.inc"

.equ K18_DHCPC_MAGIC,   0x44484343
.equ K18_DHCPC_VERSION, 2

.section .text.net_dhcp_client,"ax"
.balign 4

.global k18_dhcp_client_init
.type k18_dhcp_client_init,%function
k18_dhcp_client_init:
    cbz x0,.Ldc_arg
    cbz x1,.Ldc_arg
    tst x0,#7
    b.ne .Ldc_arg
    tst x1,#3
    b.ne .Ldc_arg
    adds x9,x0,#K18_DHCPC_STATE_BYTES
    b.cs .Ldc_arg
    adds x10,x1,#K18_DHCPC_CONFIG_BYTES
    b.cs .Ldc_arg
    cmp x0,x10
    b.hs .Ldc_alias_ok
    cmp x1,x9
    b.lo .Ldc_arg
.Ldc_alias_ok:
    ldr w9,[x1,#K18_DHCPC_CFG_TICK_HZ]
    cbz w9,.Ldc_arg
    ldr w10,=K18_DHCPC_MAX_TICK_HZ
    cmp w9,w10
    b.hi .Ldc_arg
    ldrh w9,[x1,#K18_DHCPC_CFG_RESERVED]
    cbnz w9,.Ldc_arg
    // Client hardware address must be a nonzero unicast Ethernet address.
    add x15,x1,#K18_DHCPC_CFG_MAC
    ldrb w9,[x15]
    tbnz w9,#0,.Ldc_arg
    mov x10,#0
    mov x11,#0
.Ldc_init_mac_check:
    ldrb w12,[x15,x10]
    orr w11,w11,w12
    add x10,x10,#1
    cmp x10,#6
    b.lo .Ldc_init_mac_check
    cbz w11,.Ldc_arg
    stp x19,x20,[sp,#-32]!
    mov x19,x0
    mov x20,x1
    mov x9,#0
    mov x10,#K18_DHCPC_STATE_BYTES
.Ldc_init_zero:
    strb wzr,[x19,x9]
    add x9,x9,#1
    cmp x9,x10
    b.lo .Ldc_init_zero
    ldr w9,=K18_DHCPC_MAGIC
    str w9,[x19,#K18_DHCPC_ST_MAGIC]
    mov w9,#K18_DHCPC_VERSION
    str w9,[x19,#K18_DHCPC_ST_VERSION]
    ldr w9,[x20,#K18_DHCPC_CFG_XID]
    str w9,[x19,#K18_DHCPC_ST_XID]
    ldr w9,[x20,#K18_DHCPC_CFG_TICK_HZ]
    str w9,[x19,#K18_DHCPC_ST_TICK_HZ]
    mov x10,#0
.Ldc_init_mac:
    add x11,x20,#K18_DHCPC_CFG_MAC
    ldrb w9,[x11,x10]
    add x11,x19,#K18_DHCPC_ST_MAC
    strb w9,[x11,x10]
    add x10,x10,#1
    cmp x10,#6
    b.lo .Ldc_init_mac
    ldp x19,x20,[sp],#32
    mov x0,#K18_DHCPC_OK
    ret
.Ldc_arg:
    mov x0,#K18_DHCPC_ARGUMENT
    ret

.type .Ldc_validate,%function
.Ldc_validate:
    cbz x0,.Ldc_state_bad
    tst x0,#7
    b.ne .Ldc_state_bad
    adds x9,x0,#K18_DHCPC_STATE_BYTES
    b.cs .Ldc_state_bad
    ldr w9,[x0,#K18_DHCPC_ST_MAGIC]
    ldr w10,=K18_DHCPC_MAGIC
    cmp w9,w10
    b.ne .Ldc_state_bad
    ldr w9,[x0,#K18_DHCPC_ST_VERSION]
    cmp w9,#K18_DHCPC_VERSION
    b.ne .Ldc_state_bad
    ldr w9,[x0,#K18_DHCPC_ST_MODE]
    cmp w9,#K18_DHCPC_REBINDING
    b.hi .Ldc_state_bad
    ldr w10,[x0,#K18_DHCPC_ST_ATTEMPTS]
    cmp w10,#K18_DHCPC_MAX_ATTEMPTS
    b.hi .Ldc_state_bad
    ldr w11,[x0,#K18_DHCPC_ST_PENDING]
    cmp w11,#1
    b.hi .Ldc_state_bad
    ldr w11,[x0,#K18_DHCPC_ST_REQUEST_SENT]
    cmp w11,#1
    b.hi .Ldc_state_bad
    ldr w12,[x0,#K18_DHCPC_ST_TICK_HZ]
    cbz w12,.Ldc_state_bad
    ldr w13,=K18_DHCPC_MAX_TICK_HZ
    cmp w12,w13
    b.hi .Ldc_state_bad
    add x15,x0,#K18_DHCPC_ST_MAC
    ldrb w11,[x15]
    tbnz w11,#0,.Ldc_state_bad
    mov x12,#0
    mov w13,#0
.Ldc_validate_mac:
    ldrb w14,[x15,x12]
    orr w13,w13,w14
    add x12,x12,#1
    cmp x12,#6
    b.lo .Ldc_validate_mac
    cbz w13,.Ldc_state_bad
    cmp w9,#K18_DHCPC_SELECTING
    b.eq .Ldc_validate_active
    cmp w9,#K18_DHCPC_REQUESTING
    b.eq .Ldc_validate_active
    cmp w9,#K18_DHCPC_BOUND
    b.eq .Ldc_validate_lease
    cmp w9,#K18_DHCPC_RENEWING
    b.hs .Ldc_validate_lease
    b .Ldc_valid
.Ldc_validate_active:
    cbz w10,.Ldc_state_bad
    cmp w9,#K18_DHCPC_REQUESTING
    b.ne .Ldc_valid
    // Attempt one is either pending or sent. Retries require a prior send.
    ldr w11,[x0,#K18_DHCPC_ST_PENDING]
    ldr w12,[x0,#K18_DHCPC_ST_REQUEST_SENT]
    cmp w10,#1
    csel w11,w11,wzr,eq
    add w11,w11,w12
    cmp w11,#1
    b.ne .Ldc_state_bad
    ldr w11,[x0,#K18_DHCPC_ST_OFFER_IP]
    cbz w11,.Ldc_state_bad
    ldrb w11,[x0,#K18_DHCPC_ST_OFFER_IP]
    cmp w11,#1
    b.lo .Ldc_state_bad
    cmp w11,#127
    b.eq .Ldc_state_bad
    cmp w11,#224
    b.hs .Ldc_state_bad
    ldr w11,[x0,#K18_DHCPC_ST_SERVER]
    cbz w11,.Ldc_state_bad
    ldrb w11,[x0,#K18_DHCPC_ST_SERVER]
    cmp w11,#1
    b.lo .Ldc_state_bad
    cmp w11,#127
    b.eq .Ldc_state_bad
    cmp w11,#224
    b.hs .Ldc_state_bad
    b .Ldc_valid
.Ldc_validate_lease:
    cbnz w10,.Ldc_state_bad
    ldr w11,[x0,#K18_DHCPC_ST_PENDING]
    cbnz w11,.Ldc_state_bad
    ldrb w11,[x0,#K18_DHCPC_ST_LEASE+K18_DHCP_OUT_MESSAGE]
    cmp w11,#K18_DHCP_MSG_ACK
    b.ne .Ldc_state_bad
    ldrb w11,[x0,#K18_DHCPC_ST_LEASE+K18_DHCP_OUT_DNS_COUNT]
    cmp w11,#2
    b.hi .Ldc_state_bad
    ldr w11,[x0,#K18_DHCPC_ST_LEASE+K18_DHCP_OUT_LEASE]
    cbz w11,.Ldc_state_bad
    ldr w12,=K18_DHCPC_MAX_LEASE_SECONDS
    cmp w11,w12
    b.hi .Ldc_state_bad
    ldrb w11,[x0,#K18_DHCPC_ST_LEASE+K18_DHCP_OUT_YIADDR]
    cmp w11,#1
    b.lo .Ldc_state_bad
    cmp w11,#127
    b.eq .Ldc_state_bad
    cmp w11,#224
    b.hs .Ldc_state_bad
    ldrb w11,[x0,#K18_DHCPC_ST_LEASE+K18_DHCP_OUT_SERVER]
    cmp w11,#1
    b.lo .Ldc_state_bad
    cmp w11,#127
    b.eq .Ldc_state_bad
    cmp w11,#224
    b.hs .Ldc_state_bad
    ldr w11,[x0,#K18_DHCPC_ST_OFFER_IP]
    ldr w12,[x0,#K18_DHCPC_ST_LEASE+K18_DHCP_OUT_YIADDR]
    cmp w11,w12
    b.ne .Ldc_state_bad
    ldr w11,[x0,#K18_DHCPC_ST_SERVER]
    ldr w12,[x0,#K18_DHCPC_ST_LEASE+K18_DHCP_OUT_SERVER]
    cmp w11,w12
    b.ne .Ldc_state_bad
    ldr w11,[x0,#K18_DHCPC_ST_LEASE+K18_DHCP_OUT_LEASE]
    ldr w12,[x0,#K18_DHCPC_ST_TICK_HZ]
    umull x13,w11,w12
    ldr x14,[x0,#K18_DHCPC_ST_LEASE_START]
    add x15,x13,x14
    ldr x16,[x0,#K18_DHCPC_ST_DEADLINE]
    cmp x15,x16
    b.ne .Ldc_state_bad
    ldp x11,x12,[x0,#K18_DHCPC_ST_T1_TICKS]
    cbz x11,.Ldc_state_bad
    cmp x11,x12
    b.hs .Ldc_state_bad
    cmp x12,x13
    b.hs .Ldc_state_bad
    ldr w15,[x0,#K18_DHCPC_ST_REQUEST_SENT]
    ldp x16,x17,[x0,#K18_DHCPC_ST_REQUEST_AT]
    cmp w9,#K18_DHCPC_BOUND
    b.ne .Ldc_validate_lease_phase
    cbnz w15,.Ldc_state_bad
.Ldc_validate_no_request:
    orr x16,x16,x17
    cbnz x16,.Ldc_state_bad
    b .Ldc_valid
.Ldc_validate_lease_phase:
    cbz w15,.Ldc_validate_no_request
    cmp w9,#K18_DHCPC_REBINDING
    csel x11,x12,x11,eq              // lower phase bound
    csel x12,x13,x12,eq              // upper phase bound
    sub x16,x16,x14                  // request and retry times since lease start
    sub x17,x17,x14
    cmp x16,x11
    b.lo .Ldc_state_bad
    cmp x17,x16
    b.ls .Ldc_state_bad
    cmp x17,x12
    b.hi .Ldc_state_bad
.Ldc_valid:
    mov x0,#K18_DHCPC_OK
    ret
.Ldc_state_bad:
    mov x0,#K18_DHCPC_STATE
    ret

// x0 state. Clear the lease, acquisition/retry data, and selected addresses.
.Ldc_clear_lease:
    stp xzr,xzr,[x0,#K18_DHCPC_ST_LEASE]
    stp xzr,xzr,[x0,#K18_DHCPC_ST_LEASE+16]
    stp xzr,xzr,[x0,#K18_DHCPC_ST_OFFER_IP]
    str wzr,[x0,#K18_DHCPC_ST_REQUEST_SENT]
    stp xzr,xzr,[x0,#K18_DHCPC_ST_LEASE_START]
    stp xzr,xzr,[x0,#K18_DHCPC_ST_T2_TICKS]
    str xzr,[x0,#K18_DHCPC_ST_RETRY_AT]
    ret

// x0 state, x1 now. Return status in x0 and elapsed lease ticks in x1.
.Ldc_lease_current:
    ldr x9,[x0,#K18_DHCPC_ST_LEASE_START]
    sub x1,x1,x9
    tbnz x1,#63,.Ldc_lease_clock_error
    ldr x10,[x0,#K18_DHCPC_ST_DEADLINE]
    sub x10,x10,x9
    cmp x1,x10
    b.hs .Ldc_lease_timeout
    ldr w10,[x0,#K18_DHCPC_ST_MODE]
    cmp w10,#K18_DHCPC_BOUND
    b.eq .Ldc_lease_live
    ldp x11,x12,[x0,#K18_DHCPC_ST_T1_TICKS]
    cmp w10,#K18_DHCPC_REBINDING
    csel x11,x12,x11,eq
    cmp x1,x11
    b.lo .Ldc_lease_clock_error
    ldr w10,[x0,#K18_DHCPC_ST_REQUEST_SENT]
    cbz w10,.Ldc_lease_live
    ldr x10,[x0,#K18_DHCPC_ST_REQUEST_AT]
    sub x10,x10,x9
    cmp x1,x10
    b.lo .Ldc_lease_clock_error
.Ldc_lease_live:
    mov x0,#K18_DHCPC_OK
    ret
.Ldc_lease_clock_error:
    mov x1,#K18_DHCPC_STATE
    b .Ldc_lease_invalidate
.Ldc_lease_timeout:
    mov x1,#K18_DHCPC_TIMEOUT
.Ldc_lease_invalidate:
    mov w9,#K18_DHCPC_FAILED
    str w9,[x0,#K18_DHCPC_ST_MODE]
    stp wzr,wzr,[x0,#K18_DHCPC_ST_ATTEMPTS]
    stp x29,x30,[sp,#-16]!
    bl .Ldc_clear_lease
    ldp x29,x30,[sp],#16
    mov x0,x1
    mov x1,xzr
    ret

// start(state, now, output, capacity) queues the first DISCOVER immediately.
.global k18_dhcp_client_start
.type k18_dhcp_client_start,%function
k18_dhcp_client_start:
    stp x19,x20,[sp,#-64]!
    stp x21,x22,[sp,#16]
    stp x23,x30,[sp,#32]
    mov x19,x0
    mov x20,x1
    mov x21,x2
    mov x22,x3
    bl .Ldc_validate
    cbnz x0,.Ldc_start_err
    ldr w9,[x19,#K18_DHCPC_ST_MODE]
    cbz w9,.Ldc_start_begin
    cmp w9,#K18_DHCPC_FAILED
    b.eq .Ldc_start_restart
    mov x0,#K18_DHCPC_STATE
    mov x1,xzr
    b .Ldc_start_ret
.Ldc_start_restart:
    ldr w9,[x19,#K18_DHCPC_ST_XID]
    add w9,w9,#1
    str w9,[x19,#K18_DHCPC_ST_XID]
.Ldc_start_begin:
    mov x0,x19
    bl .Ldc_clear_lease
    mov w9,#K18_DHCPC_SELECTING
    str w9,[x19,#K18_DHCPC_ST_MODE]
    mov w9,#1
    str w9,[x19,#K18_DHCPC_ST_ATTEMPTS]
    mov w9,#1
    str w9,[x19,#K18_DHCPC_ST_PENDING]
    ldr w9,[x19,#K18_DHCPC_ST_TICK_HZ]
    uxtw x9,w9
    add x10,x20,x9
    str x10,[x19,#K18_DHCPC_ST_DEADLINE]
    mov x0,x19
    mov x1,x21
    mov x2,x22
    mov x3,x20
    bl .Ldc_build_pending
    b .Ldc_start_ret
.Ldc_start_ret:
    cbz x0,.Ldc_start_restore
    mov x2,xzr
.Ldc_start_restore:
    ldp x23,x30,[sp,#32]
    ldp x21,x22,[sp,#16]
    ldp x19,x20,[sp],#64
    ret
.Ldc_start_err:
    mov x1,xzr
    b .Ldc_start_ret

// x0 state, x1 buffer, x2 capacity, x3 now. Return status, bytes, destination.
.type .Ldc_build_pending,%function
.Ldc_build_pending:
    stp x19,x20,[sp,#-64]!
    stp x21,x22,[sp,#16]
    stp x23,x30,[sp,#32]
    mov x19,x0
    mov x20,x1
    mov x21,x2
    mov x23,x3
    ldr w22,[x19,#K18_DHCPC_ST_MODE]
    cmp w22,#K18_DHCPC_SELECTING
    b.eq .Ldc_build_discover
    cmp w22,#K18_DHCPC_REQUESTING
    b.eq .Ldc_build_request
    mov x9,#K18_DHCP_BOUND_REQUEST_BYTES
    b .Ldc_build_sizes
.Ldc_build_discover:
    mov x2,#K18_DHCP_MSG_DISCOVER
    mov x9,#K18_DHCP_DISCOVER_BYTES
    b .Ldc_build_sizes
.Ldc_build_request:
    mov x2,#K18_DHCP_MSG_REQUEST
    mov x9,#K18_DHCP_REQUEST_BYTES
.Ldc_build_sizes:
    cmp x21,x9
    b.lo .Ldc_build_capacity
    adds x10,x20,x9
    b.cs .Ldc_build_arg
    adds x11,x19,#K18_DHCPC_STATE_BYTES
    b.cs .Ldc_build_arg
    cmp x20,x11
    b.hs .Ldc_build_disjoint
    cmp x19,x10
    b.lo .Ldc_build_arg
.Ldc_build_disjoint:
    mov x0,x20
    mov x1,x21
    cmp w22,#K18_DHCPC_RENEWING
    b.hs .Ldc_build_bound_request
    ldr w3,[x19,#K18_DHCPC_ST_XID]
    add x4,x19,#K18_DHCPC_ST_MAC
    cmp x2,#K18_DHCP_MSG_DISCOVER
    b.eq .Ldc_build_call
    add x5,x19,#K18_DHCPC_ST_OFFER_IP
    add x6,x19,#K18_DHCPC_ST_SERVER
.Ldc_build_call:
    bl k18_net_dhcp4_build
    cbnz x0,.Ldc_build_codec_err
    str wzr,[x19,#K18_DHCPC_ST_PENDING]
    // Start the retry deadline only after the packet was built successfully.
    ldr w9,[x19,#K18_DHCPC_ST_ATTEMPTS]
    sub w11,w9,#1
    cmp w11,#3
    mov w12,#3
    csel w11,w11,w12,ls
    ldr w12,[x19,#K18_DHCPC_ST_TICK_HZ]
    lsl x12,x12,x11
    add x12,x23,x12
    str x12,[x19,#K18_DHCPC_ST_DEADLINE]
    cmp w22,#K18_DHCPC_REQUESTING
    b.eq .Ldc_build_record_request
    b .Ldc_build_broadcast
.Ldc_build_bound_request:
    ldr w2,[x19,#K18_DHCPC_ST_XID]
    add x3,x19,#K18_DHCPC_ST_MAC
    add x4,x19,#K18_DHCPC_ST_OFFER_IP
    bl k18_net_dhcp4_build_bound_request
    cbnz x0,.Ldc_build_codec_err
    // RFC 2131 4.4.5: wait half the remaining phase, with a 60s minimum.
    // A deadline at the phase boundary suppresses further sends in that phase.
    cmp w22,#K18_DHCPC_REBINDING
    b.eq .Ldc_build_rebind_limit
    ldr x9,[x19,#K18_DHCPC_ST_LEASE_START]
    ldr x10,[x19,#K18_DHCPC_ST_T2_TICKS]
    add x9,x9,x10
    b .Ldc_build_retry_at
.Ldc_build_rebind_limit:
    ldr x9,[x19,#K18_DHCPC_ST_DEADLINE]
.Ldc_build_retry_at:
    sub x9,x9,x23
    lsr x10,x9,#1
    ldr w11,[x19,#K18_DHCPC_ST_TICK_HZ]
    mov w12,#60
    umull x11,w11,w12
    cmp x10,x11
    csel x10,x10,x11,hs
    cmp x10,x9
    csel x10,x10,x9,ls
    add x10,x23,x10
    str x10,[x19,#K18_DHCPC_ST_RETRY_AT]
.Ldc_build_record_request:
    ldr w9,[x19,#K18_DHCPC_ST_REQUEST_SENT]
    cbnz w9,.Ldc_build_destination
    mov w9,#1
    str w9,[x19,#K18_DHCPC_ST_REQUEST_SENT]
    str x23,[x19,#K18_DHCPC_ST_REQUEST_AT]
.Ldc_build_destination:
    cmp w22,#K18_DHCPC_RENEWING
    b.ne .Ldc_build_broadcast
    ldr w2,[x19,#K18_DHCPC_ST_SERVER]
    b .Ldc_build_ret
.Ldc_build_broadcast:
    mov w2,#-1
    b .Ldc_build_ret
.Ldc_build_codec_err:
    mov x0,#K18_DHCPC_PACKET
    mov x1,xzr
    b .Ldc_build_ret
.Ldc_build_capacity:
    mov x0,#K18_DHCPC_CAPACITY
    mov x1,xzr
    b .Ldc_build_ret
.Ldc_build_arg:
    mov x0,#K18_DHCPC_ARGUMENT
    mov x1,xzr
.Ldc_build_ret:
    ldp x23,x30,[sp,#32]
    ldp x21,x22,[sp,#16]
    ldp x19,x20,[sp],#64
    ret

// next_tx(state, now, buffer, cap): emits pending or timed retransmission.
.global k18_dhcp_client_next_tx
.type k18_dhcp_client_next_tx,%function
k18_dhcp_client_next_tx:
    stp x19,x20,[sp,#-64]!
    stp x21,x22,[sp,#16]
    stp x23,x30,[sp,#32]
    mov x19,x0
    mov x20,x1
    mov x21,x2
    mov x22,x3
    bl .Ldc_validate
    cbz x0,.Ldc_next_valid
    mov x1,xzr
    b .Ldc_next_ret
.Ldc_next_valid:
    ldr w9,[x19,#K18_DHCPC_ST_MODE]
    cmp w9,#K18_DHCPC_SELECTING
    b.eq .Ldc_next_active
    cmp w9,#K18_DHCPC_REQUESTING
    b.eq .Ldc_next_active
    cmp w9,#K18_DHCPC_BOUND
    b.eq .Ldc_next_lease
    cmp w9,#K18_DHCPC_RENEWING
    b.lo .Ldc_next_empty
.Ldc_next_lease:
    mov x0,x19
    mov x1,x20
    bl .Ldc_lease_current
    cbnz x0,.Ldc_next_ret
    ldr w9,[x19,#K18_DHCPC_ST_MODE]
    cmp w9,#K18_DHCPC_REBINDING
    b.eq .Ldc_next_lease_retry
    ldp x10,x11,[x19,#K18_DHCPC_ST_T1_TICKS]
    cmp x1,x11
    b.hs .Ldc_next_enter_rebind
    cmp w9,#K18_DHCPC_RENEWING
    b.eq .Ldc_next_lease_retry
    cmp x1,x10
    b.lo .Ldc_next_empty
    mov w9,#K18_DHCPC_RENEWING
    b .Ldc_next_lease_phase
.Ldc_next_enter_rebind:
    mov w9,#K18_DHCPC_REBINDING
.Ldc_next_lease_phase:
    str w9,[x19,#K18_DHCPC_ST_MODE]
    ldr w10,[x19,#K18_DHCPC_ST_XID]
    add w10,w10,#1
    str w10,[x19,#K18_DHCPC_ST_XID]
    str wzr,[x19,#K18_DHCPC_ST_REQUEST_SENT]
    stp xzr,xzr,[x19,#K18_DHCPC_ST_REQUEST_AT]
    b .Ldc_next_emit
.Ldc_next_lease_retry:
    ldr w9,[x19,#K18_DHCPC_ST_REQUEST_SENT]
    cbz w9,.Ldc_next_emit
    ldr x10,[x19,#K18_DHCPC_ST_RETRY_AT]
    sub x11,x20,x10
    tbnz x11,#63,.Ldc_next_empty
    b .Ldc_next_emit
.Ldc_next_active:
    ldr w9,[x19,#K18_DHCPC_ST_PENDING]
    cbnz w9,.Ldc_next_emit
    ldr x10,[x19,#K18_DHCPC_ST_DEADLINE]
    subs x11,x20,x10
    tbnz x11,#63,.Ldc_next_empty
    ldr w9,[x19,#K18_DHCPC_ST_ATTEMPTS]
    cmp w9,#K18_DHCPC_MAX_ATTEMPTS
    b.hs .Ldc_next_timeout
    add w9,w9,#1
    str w9,[x19,#K18_DHCPC_ST_ATTEMPTS]
    mov w10,#1
    str w10,[x19,#K18_DHCPC_ST_PENDING]
.Ldc_next_emit:
    mov x0,x19
    mov x1,x21
    mov x2,x22
    mov x3,x20
    bl .Ldc_build_pending
    b .Ldc_next_ret
.Ldc_next_timeout:
    mov x0,x19
    bl .Ldc_lease_timeout
    b .Ldc_next_ret
.Ldc_next_empty:
    mov x0,#K18_DHCPC_EMPTY
    mov x1,xzr
.Ldc_next_ret:
    cbz x0,.Ldc_next_restore
    mov x2,xzr
.Ldc_next_restore:
    ldp x23,x30,[sp,#32]
    ldp x21,x22,[sp,#16]
    ldp x19,x20,[sp],#64
    ret

// input(state, packet, bytes, now) accepts a matching OFFER, ACK, or NAK.
.global k18_dhcp_client_input
.type k18_dhcp_client_input,%function
k18_dhcp_client_input:
    stp x19,x20,[sp,#-112]!
    stp x21,x22,[sp,#16]
    stp x23,x24,[sp,#32]
    stp x25,x30,[sp,#48]
    mov x19,x0
    mov x20,x1
    mov x21,x2
    mov x22,x3
    bl .Ldc_validate
    cbnz x0,.Ldc_input_ret
    ldr w9,[x19,#K18_DHCPC_ST_MODE]
    cmp w9,#K18_DHCPC_SELECTING
    b.eq .Ldc_input_selecting
    cmp w9,#K18_DHCPC_REQUESTING
    b.eq .Ldc_input_requesting
    cmp w9,#K18_DHCPC_BOUND
    b.eq .Ldc_input_lease
    cmp w9,#K18_DHCPC_RENEWING
    b.hs .Ldc_input_lease
.Ldc_input_state:
    mov x0,#K18_DHCPC_STATE
    b .Ldc_input_ret
.Ldc_input_selecting:
    ldr w9,[x19,#K18_DHCPC_ST_PENDING]
    cbnz w9,.Ldc_input_packet
    b .Ldc_input_acquisition
.Ldc_input_requesting:
    ldr w9,[x19,#K18_DHCPC_ST_REQUEST_SENT]
    cbz w9,.Ldc_input_packet
.Ldc_input_acquisition:
    ldr x9,[x19,#K18_DHCPC_ST_DEADLINE]
    sub x10,x22,x9
    tbz x10,#63,.Ldc_input_packet
    b .Ldc_input_request_time
.Ldc_input_lease:
    mov x0,x19
    mov x1,x22
    bl .Ldc_lease_current
    cbnz x0,.Ldc_input_ret
    ldr w9,[x19,#K18_DHCPC_ST_MODE]
    cmp w9,#K18_DHCPC_BOUND
    b.eq .Ldc_input_state
    cmp w9,#K18_DHCPC_RENEWING
    b.ne .Ldc_input_lease_sent
    ldr x10,[x19,#K18_DHCPC_ST_T2_TICKS]
    cmp x1,x10
    b.hs .Ldc_input_packet
.Ldc_input_lease_sent:
    ldr w9,[x19,#K18_DHCPC_ST_REQUEST_SENT]
    cbz w9,.Ldc_input_packet
.Ldc_input_request_time:
    ldr x25,[x19,#K18_DHCPC_ST_REQUEST_AT]
    ldr w9,[x19,#K18_DHCPC_ST_MODE]
    cmp w9,#K18_DHCPC_SELECTING
    b.eq .Ldc_input_parse
    sub x9,x22,x25
    tbnz x9,#63,.Ldc_input_packet
.Ldc_input_parse:
    add x23,sp,#64
    mov x0,x20
    mov x1,x21
    ldr w2,[x19,#K18_DHCPC_ST_XID]
    add x3,x19,#K18_DHCPC_ST_MAC
    mov x4,x23
    bl k18_net_dhcp4_parse_timed
    cbnz x0,.Ldc_input_packet
    ldrb w9,[x23,#K18_DHCP_OUT_MESSAGE]
    ldr w10,[x19,#K18_DHCPC_ST_MODE]
    ldrb w11,[x23,#K18_DHCP_OUT_SERVER]
    cmp w11,#1
    b.lo .Ldc_input_packet
    cmp w11,#127
    b.eq .Ldc_input_packet
    cmp w11,#224
    b.hs .Ldc_input_packet
    cmp w10,#K18_DHCPC_SELECTING
    b.ne .Ldc_input_ack
    cmp w9,#K18_DHCP_MSG_OFFER
    b.ne .Ldc_input_packet
    // Unusable offers leave selection and the discovery timer intact.
    bl .Ldc_reply_ticks
    cbnz x0,.Ldc_input_ret
    ldrb w11,[x23,#K18_DHCP_OUT_YIADDR]
    cmp w11,#1
    b.lo .Ldc_input_packet
    cmp w11,#127
    b.eq .Ldc_input_packet
    cmp w11,#224
    b.hs .Ldc_input_packet
    ldr w11,[x23,#K18_DHCP_OUT_YIADDR]
    str w11,[x19,#K18_DHCPC_ST_OFFER_IP]
    ldr w11,[x23,#K18_DHCP_OUT_SERVER]
    str w11,[x19,#K18_DHCPC_ST_SERVER]
    mov w11,#K18_DHCPC_REQUESTING
    str w11,[x19,#K18_DHCPC_ST_MODE]
    mov w11,#1
    str w11,[x19,#K18_DHCPC_ST_ATTEMPTS]
    mov w11,#1
    str w11,[x19,#K18_DHCPC_ST_PENDING]
    ldr w11,[x19,#K18_DHCPC_ST_TICK_HZ]
    uxtw x11,w11
    add x11,x22,x11
    str x11,[x19,#K18_DHCPC_ST_DEADLINE]
    mov x0,#K18_DHCPC_OK
    b .Ldc_input_ret
.Ldc_input_ack:
    cmp w10,#K18_DHCPC_REBINDING
    b.eq .Ldc_input_reply_type
    ldr w11,[x23,#K18_DHCP_OUT_SERVER]
    ldr w12,[x19,#K18_DHCPC_ST_SERVER]
    cmp w11,w12
    b.ne .Ldc_input_packet
.Ldc_input_reply_type:
    cmp w9,#K18_DHCP_MSG_NAK
    b.eq .Ldc_input_nak
    cmp w9,#K18_DHCP_MSG_ACK
    b.ne .Ldc_input_packet
    ldr w11,[x23,#K18_DHCP_OUT_YIADDR]
    ldr w12,[x19,#K18_DHCPC_ST_OFFER_IP]
    cmp w11,w12
    b.ne .Ldc_input_packet
    bl .Ldc_reply_ticks
    cbnz x0,.Ldc_input_ret
    sub x16,x22,x25
    cmp x16,x13
    b.hs .Ldc_input_packet
    stp x14,x15,[x19,#K18_DHCPC_ST_T1_TICKS]
    add x13,x25,x13
    str x13,[x19,#K18_DHCPC_ST_DEADLINE]
    str x25,[x19,#K18_DHCPC_ST_LEASE_START]
    ldr w11,[x23,#K18_DHCP_OUT_SERVER]
    str w11,[x19,#K18_DHCPC_ST_SERVER]
    add x25,x19,#K18_DHCPC_ST_LEASE
    mov x24,#0
.Ldc_input_lease_copy:
    ldrb w11,[x23,x24]
    strb w11,[x25,x24]
    add x24,x24,#1
    cmp x24,#K18_DHCP_OUT_BYTES
    b.lo .Ldc_input_lease_copy
    // Transition to BOUND and clear retry state.
    mov w9,#K18_DHCPC_BOUND
    str w9,[x19,#K18_DHCPC_ST_MODE]
    str wzr,[x19,#K18_DHCPC_ST_PENDING]
    str wzr,[x19,#K18_DHCPC_ST_ATTEMPTS]
    str wzr,[x19,#K18_DHCPC_ST_REQUEST_SENT]
    stp xzr,xzr,[x19,#K18_DHCPC_ST_REQUEST_AT]
    mov x0,#K18_DHCPC_OK
    b .Ldc_input_ret
.Ldc_input_nak:
    mov x0,x19
    mov x1,#K18_DHCPC_RESTART
    bl .Ldc_lease_invalidate
    b .Ldc_input_ret
.Ldc_input_packet:
    mov x0,#K18_DHCPC_PACKET
.Ldc_input_ret:
    ldp x25,x30,[sp,#48]
    ldp x23,x24,[sp,#32]
    ldp x21,x22,[sp,#16]
    ldp x19,x20,[sp],#112
    ret

// x19 state, x23 timed reply. Return status and lease/T1/T2 ticks in x13-15.
.Ldc_reply_ticks:
    ldr w11,[x23,#K18_DHCP_OUT_LEASE]
    cbz w11,.Ldc_reply_bad_ticks
    ldr w12,=K18_DHCPC_MAX_LEASE_SECONDS
    cmp w11,w12
    b.hi .Ldc_reply_bad_ticks
    ldr w12,[x19,#K18_DHCPC_ST_TICK_HZ]
    umull x13,w11,w12
    ldp w9,w10,[x23,#K18_DHCP_OUT_T1]
    umull x14,w9,w12
    umull x15,w10,w12
    cbnz w9,.Ldc_reply_t2
    lsr x14,x13,#1                    // Default T1: half of the lease.
.Ldc_reply_t2:
    cbnz w10,.Ldc_reply_check_timers
    lsl x15,x13,#3                    // The maximum lease fits below 2^55 ticks.
    sub x15,x15,x13
    lsr x15,x15,#3                    // Default T2: 7/8 of the lease.
.Ldc_reply_check_timers:
    cbz x14,.Ldc_reply_bad_ticks
    cmp x14,x15
    b.hs .Ldc_reply_bad_ticks
    cmp x15,x13
    b.hs .Ldc_reply_bad_ticks
    mov x0,#K18_DHCPC_OK
    ret
.Ldc_reply_bad_ticks:
    mov x0,#K18_DHCPC_PACKET
    ret

// lease(state, now, aligned output) -> error; output is zeroed on every error.
.global k18_dhcp_client_lease
.type k18_dhcp_client_lease,%function
k18_dhcp_client_lease:
    cbz x2,.Ldc_lease_arg
    tst x2,#3
    b.ne .Ldc_lease_arg
    adds x9,x2,#K18_DHCP_OUT_BYTES
    b.cs .Ldc_lease_arg
    cbz x0,.Ldc_lease_clear_start
    adds x10,x0,#K18_DHCPC_STATE_BYTES
    b.cs .Ldc_lease_arg
    cmp x2,x10
    b.hs .Ldc_lease_clear_start
    cmp x0,x9
    b.lo .Ldc_lease_arg
.Ldc_lease_clear_start:
    stp x19,x20,[sp,#-48]!
    stp x21,x30,[sp,#16]
    mov x19,x0
    mov x20,x1
    mov x21,x2
    mov x9,#0
.Ldc_lease_clear:
    str wzr,[x21,x9]
    add x9,x9,#4
    cmp x9,#K18_DHCP_OUT_BYTES
    b.lo .Ldc_lease_clear
    mov x0,x19
    bl .Ldc_validate
    cbnz x0,.Ldc_lease_ret
    ldr w9,[x19,#K18_DHCPC_ST_MODE]
    cmp w9,#K18_DHCPC_BOUND
    b.eq .Ldc_lease_check_time
    cmp w9,#K18_DHCPC_RENEWING
    b.lo .Ldc_lease_state
.Ldc_lease_check_time:
    mov x0,x19
    mov x1,x20
    bl .Ldc_lease_current
    cbnz x0,.Ldc_lease_ret
    add x19,x19,#K18_DHCPC_ST_LEASE
    mov x9,#0
.Ldc_lease_copy:
    ldrb w10,[x19,x9]
    strb w10,[x21,x9]
    add x9,x9,#1
    cmp x9,#K18_DHCP_OUT_BYTES
    b.lo .Ldc_lease_copy
    mov x0,#K18_DHCPC_OK
    b .Ldc_lease_ret
.Ldc_lease_state:
    mov x0,#K18_DHCPC_STATE
.Ldc_lease_ret:
    ldp x21,x30,[sp,#16]
    ldp x19,x20,[sp],#48
    ret
.Ldc_lease_arg:
    mov x0,#K18_DHCPC_ARGUMENT
    ret

.size k18_dhcp_client_init, .-k18_dhcp_client_init
