// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
#include "net_smp_route_abi.inc"
#include "net_smp_product_abi.inc"
.section .bss,"aw",%nobits
.balign 8
.global k18_net_smp_product_state
k18_net_smp_product_state: .zero K18_NET_SMP_PRODUCT_STATE_BYTES

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    ldr     x9, =route_stack_top
    mov     sp, x9
    bl      k18_net_client_table_init
    cbnz    x0, fail_init
    // Invalid CPU ownership must fail before the non-reentrant route scratch
    // changes. Exercise both an unbound boot entry and a worker binding.
    ldr     x9, =__k18_net_smp_route_scratch_start
    ldr     x10, =0x9a6b5c4d3e2f1807
    str     x10, [x9]
    msr     TPIDR_EL1, xzr
    ldr     x0, =route_good_syn
    bl      .Lcall_route
    cmp     x0, #K18_NET_SMP_ROUTE_CPU
    b.ne    fail_cpu_guard
    ldr     x9, =__k18_net_smp_route_scratch_start
    ldr     x10, =0x9a6b5c4d3e2f1807
    ldr     x11, [x9]
    cmp     x11, x10
    b.ne    fail_cpu_guard
    ldr     x9, =K18_SMP_BINDING_TAG
    mov     x10, #1
    lsl     x10, x10, #K18_SMP_BINDING_SLOT_SHIFT
    orr     x9, x9, x10
    msr     TPIDR_EL1, x9
    ldr     x0, =route_good_syn
    bl      .Lcall_route
    cmp     x0, #K18_NET_SMP_ROUTE_CPU
    b.ne    fail_cpu_guard
    ldr     x9, =__k18_net_smp_route_scratch_start
    ldr     x10, =0x9a6b5c4d3e2f1807
    ldr     x11, [x9]
    cmp     x11, x10
    b.ne    fail_cpu_guard
    ldr     x9, =K18_SMP_BINDING_TAG
    msr     TPIDR_EL1, x9
    ldr     x19, =k18_net_smp_product_state
    mov     w9, #1
    str     w9, [x19, #K18_NET_SMP_PRODUCT_CLOSED_OFF]
    ldr     x0, =route_good_syn
    bl      .Lcall_route
    cmp     x0, #K18_NET_SMP_ROUTE_DROP
    b.ne    fail_valid_syn
    bl      .Lassert_empty
    cbnz    x0, fail_valid_syn
    ldr     x19, =k18_net_smp_product_state
    str     wzr, [x19, #K18_NET_SMP_PRODUCT_CLOSED_OFF]
    // Both IP and TCP checksums must be validated before any row is reserved.
    ldr     x0, =route_bad_ip_checksum
    bl      .Lcall_route
    cmp     x0, #K18_NET_SMP_ROUTE_DROP
    b.ne    fail_bad_ip_checksum
    bl      .Lassert_empty
    cbnz    x0, fail_bad_ip_checksum
    ldr     x0, =route_bad_tcp_checksum
    bl      .Lcall_route
    cmp     x0, #K18_NET_SMP_ROUTE_DROP
    b.ne    fail_bad_tcp_checksum
    bl      .Lassert_empty
    cbnz    x0, fail_bad_tcp_checksum
    ldr     x0, =route_loopback_source
    bl      .Lcall_route
    cmp     x0, #K18_NET_SMP_ROUTE_DROP
    b.ne    fail_loopback
    bl      .Lassert_empty
    cbnz    x0, fail_loopback
    ldr     x0, =route_local_source
    bl      .Lcall_route
    cmp     x0, #K18_NET_SMP_ROUTE_DROP
    b.ne    fail_local_source
    bl      .Lassert_empty
    cbnz    x0, fail_local_source
    // A valid SYN is preflighted, then initializes exactly one tuple and emits
    // a SYN-ACK while returning its independent client/queue identities.
    ldr     x0, =route_good_syn
    bl      .Lcall_route
    cbnz    x0, fail_valid_syn
    cmp     x1, #K18_TCP_FRAME_HEADER_BYTES
    b.lo    fail_valid_syn
    mov     x9, x2
    mov     x10, x3
    mov     x11, x4
    mov     x12, x5
    ldr     x13, =route_output
    ldrb    w14, [x13, #47]
    mov     w15, #0x12
    and     w14, w14, w15
    cmp     w14, #0x12
    b.ne    fail_synack
    cmp     x9, #0
    b.ne    fail_identity
    cmp     x10, #1
    b.ne    fail_identity
    cmp     x11, #1
    b.ne    fail_identity
    cmp     x12, #0x77
    b.ne    fail_identity
    bl      .Lassert_one
    cbnz    x0, fail_valid_syn
    ldr     x9, =k18_net_client_table
    ldr     x9, [x9, #K18_NET_CLIENT_ROWS + K18_NET_CLIENT_R_SERVICE_STATE]
    ldr     x10, =route_service_snapshot
    mov     x11, #(K18_NET_CLIENT_SERVICE_BYTES/8)
.Lsnapshot_service:
    ldr     x12, [x9], #8
    str     x12, [x10], #8
    subs    x11, x11, #1
    b.ne    .Lsnapshot_service
    // Established tuples resolve to the original owner, ignoring a changed
    // preferred worker, and CPU0 does not mutate their TCP state.
    ldr     x0, =route_good_ack
    mov     x1, #0
    bl      .Lcall_route_preferred
    cbnz    x0, fail_established
    cbnz    x1, fail_established
    cmp     x2, #0
    b.ne    fail_identity
    cmp     x3, #1
    b.ne    fail_identity
    cmp     x4, #1
    b.ne    fail_identity
    cmp     x5, #0x77
    b.ne    fail_identity
    ldr     x9, =k18_net_client_table
    ldr     x9, [x9, #K18_NET_CLIENT_ROWS + K18_NET_CLIENT_R_SERVICE_STATE]
    ldr     x10, =route_service_snapshot
    mov     x11, #(K18_NET_CLIENT_SERVICE_BYTES/8)
.Lcompare_service:
    ldr     x12, [x9], #8
    ldr     x13, [x10], #8
    cmp     x12, x13
    b.ne    fail_established
    subs    x11, x11, #1
    b.ne    .Lcompare_service
    // An unknown non-SYN cannot allocate a row.
    ldr     x0, =route_unknown_ack
    bl      .Lcall_route
    cmp     x0, #K18_NET_SMP_ROUTE_NOT_FOUND
    b.ne    fail_unknown
    bl      .Lassert_one
    cbnz    x0, fail_unknown
    // Wrong local IPv4 is rejected before tuple lookup or allocation.
    ldr     x0, =route_wrong_local_ip
    bl      .Lcall_route
    cmp     x0, #K18_NET_SMP_ROUTE_DROP
    b.ne    fail_tuple_mismatch
    bl      .Lassert_one
    cbnz    x0, fail_tuple_mismatch
    ldr     x0, =route_wrong_port
    bl      .Lcall_route
    cmp     x0, #K18_NET_SMP_ROUTE_DROP
    b.ne    fail_tuple_mismatch
    bl      .Lassert_one
    cbnz    x0, fail_tuple_mismatch

    // Stop after preflight, while the product is initializing the second row.
    // The same subsequent SYN must be able to reserve the abandoned slot.
    ldr     x9, =fail_next_init
    mov     w10, #1
    str     w10, [x9]
    ldr     x0, =route_second_syn
    bl      .Lcall_route
    cmp     x0, #K18_NET_SMP_ROUTE_WORKER
    b.ne    fail_reservation
    ldr     x9, =k18_net_client_table + K18_NET_CLIENT_ROWS + K18_NET_CLIENT_ROW_BYTES
    ldar    w10, [x9]
    cbnz    w10, fail_reservation
    ldr     x0, =route_second_syn
    bl      .Lcall_route
    cbnz    x0, fail_reservation
    cbz     x1, fail_reservation
    cmp     x2, #1
    b.ne    fail_reservation
    cmp     x3, #3
    b.ne    fail_reservation

    ldr     x0, =pass_message
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_success
    hlt     #0xf000
    b       .

// Inspect the actual row at the point CPU0 handles its first SYN. Preflight
// uses a separate context. Both real rows must still be private here.
.global __wrap_k18_net_service_worker_step
__wrap_k18_net_service_worker_step:
    ldr     x9, =k18_net_client_table + K18_NET_CLIENT_ROWS
    ldr     x10, [x9, #K18_NET_CLIENT_R_SERVICE_STATE]
    cmp     x0, x10
    b.eq    1f
    add     x9, x9, #K18_NET_CLIENT_ROW_BYTES
    ldr     x10, [x9, #K18_NET_CLIENT_R_SERVICE_STATE]
    cmp     x0, x10
    b.ne    __real_k18_net_service_worker_step
1:  ldar    w10, [x9]
    cmp     w10, #K18_NET_CLIENT_ALLOCATING
    b.ne    fail_reservation
    ldr     x9, =fail_next_init
    ldr     w10, [x9]
    cbz     w10, __real_k18_net_service_worker_step
    str     wzr, [x9]
    mov     x0, #K18_NET_WORKER_STATE
    ret

// x0=frame,x1=preferred worker -> call route_ipv4 with fixed bounded config.
.Lcall_route:
    mov     x1, #1
.Lcall_route_preferred:
    mov     x19, x0
    mov     x20, x1
    mov     x0, x19
    mov     x1, #54
    mov     x2, #100
    mov     x3, x20
    mov     x4, #0x77
    ldr     x5, =route_config
    ldr     x6, =route_output
    mov     x7, #K18_NET_WORKER_MAX_FRAME
    b       k18_net_smp_route_ipv4

.Lassert_empty:
    ldr     x9, =k18_net_client_table
    ldr     x10, [x9, #K18_NET_CLIENT_H_GENERATION]
    cbnz    x10, 1f
    add     x10, x9, #K18_NET_CLIENT_ROWS
    ldr     w11, [x10, #K18_NET_CLIENT_R_STATUS]
    cbnz    w11, 1f
    add     x10, x10, #K18_NET_CLIENT_ROW_BYTES
    ldr     w11, [x10, #K18_NET_CLIENT_R_STATUS]
    cbnz    w11, 1f
    mov     x0, xzr
    ret
1:  mov     x0, #1
    ret
.Lassert_one:
    ldr     x9, =k18_net_client_table
    ldr     x10, [x9, #K18_NET_CLIENT_H_GENERATION]
    cmp     x10, #1
    b.ne    1f
    add     x10, x9, #K18_NET_CLIENT_ROWS
    ldr     w11, [x10, #K18_NET_CLIENT_R_STATUS]
    cmp     w11, #K18_NET_CLIENT_ACTIVE
    b.ne    1f
    add     x10, x10, #K18_NET_CLIENT_ROW_BYTES
    ldr     w11, [x10, #K18_NET_CLIENT_R_STATUS]
    cbnz    w11, 1f
    mov     x0, xzr
    ret
1:  mov     x0, #1
    ret

.macro FAIL label,message
\label:
    ldr     x0, =\message
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_failure
    hlt     #0xf000
    b       .
.endm
FAIL fail_init,msg_init
FAIL fail_cpu_guard,msg_cpu_guard
FAIL fail_bad_ip_checksum,msg_bad_ip_checksum
FAIL fail_bad_tcp_checksum,msg_bad_tcp_checksum
FAIL fail_loopback,msg_loopback
FAIL fail_local_source,msg_local_source
FAIL fail_valid_syn,msg_valid_syn
FAIL fail_synack,msg_synack
FAIL fail_identity,msg_identity
FAIL fail_reservation,msg_reservation
FAIL fail_established,msg_established
FAIL fail_unknown,msg_unknown
FAIL fail_tuple_mismatch,msg_tuple_mismatch

semihost_write0:
    mov     x1, x0
    mov     x0, #4
    hlt     #0xf000
    ret

.section .rodata,"a"
pass_message: .asciz "NET_SMP_ROUTE_MODEL_PASS\n"
msg_init: .asciz "NET_SMP_ROUTE_FAIL_INIT\n"
msg_cpu_guard: .asciz "NET_SMP_ROUTE_FAIL_CPU_GUARD\n"
msg_bad_ip_checksum: .asciz "NET_SMP_ROUTE_FAIL_BAD_IP_CHECKSUM\n"
msg_bad_tcp_checksum: .asciz "NET_SMP_ROUTE_FAIL_BAD_TCP_CHECKSUM\n"
msg_loopback: .asciz "NET_SMP_ROUTE_FAIL_LOOPBACK_SOURCE\n"
msg_local_source: .asciz "NET_SMP_ROUTE_FAIL_LOCAL_SOURCE\n"
msg_valid_syn: .asciz "NET_SMP_ROUTE_FAIL_VALID_SYN\n"
msg_synack: .asciz "NET_SMP_ROUTE_FAIL_SYNACK\n"
msg_identity: .asciz "NET_SMP_ROUTE_FAIL_IDENTITY\n"
msg_reservation: .asciz "NET_SMP_ROUTE_FAIL_RESERVATION\n"
msg_established: .asciz "NET_SMP_ROUTE_FAIL_ESTABLISHED\n"
msg_unknown: .asciz "NET_SMP_ROUTE_FAIL_UNKNOWN_NON_SYN\n"
msg_tuple_mismatch: .asciz "NET_SMP_ROUTE_FAIL_TUPLE_MISMATCH\n"
exit_success: .xword 0x20026, 0
exit_failure: .xword 0x20026, 1

.section .data,"aw"
.balign 4
fail_next_init: .word 0
.balign 16
route_config:
    .xword K18_NET_SMP_ROUTE_CONFIG_MAGIC
    .word K18_NET_SMP_ROUTE_CONFIG_VERSION
    .hword 443
    .hword 1500
    .word 1000
    .word 0x76543210
    .byte 2,0,0,0,0,1,0,0
    .byte 192,0,2,1
    .zero 12
.balign 16
route_output: .zero K18_NET_WORKER_MAX_FRAME
.balign 16
route_service_snapshot: .zero K18_NET_CLIENT_SERVICE_BYTES
.balign 64
.global k18_smp_state
k18_smp_state:
    .xword K18_SMP_MAGIC
    .word K18_SMP_VERSION
    .word 0
    .word 1
    .word 0
    .word 0
    .word 0
    .xword 1
    .word 0
    .word 0
    .xword 0
    .xword 0
    .xword 0

.section .bss,"aw",%nobits
.balign 16
route_stack: .zero 16384
route_stack_top:
.global k18_net_service_state
k18_net_service_state: .zero K18_NET_SERVICE_STATE_BYTES
.balign 16
.global k18_https_product_state
k18_https_product_state: .zero K18_HTTPS_STATE_BYTES
.balign 16
.global k18_net_service_ipv6_state
k18_net_service_ipv6_state: .zero (K18_NET_CLIENT_IPV6_PRIVATE_BYTES + K18_IPV6_CONTROL_BYTES)

.include "route_vectors.inc"
