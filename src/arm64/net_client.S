// SPDX-License-Identifier: Apache-2.0
// Fixed-capacity connection tuple directory and context ownership manager.
#include "net_client_abi.inc"
#include "smp_worker_sched_abi.inc"
#if defined(K18_SMP_PRODUCT_ROUTE_CANDIDATE) && defined(K18_SMP_WORKER_ASSIGNMENT)
#include "net_smp_product_abi.inc"
#include "net_smp_bridge_abi.inc"
#endif

.equ K18_NET_CLIENT_MAX_WORKERS, 2

.section .text.net_client,"ax"
.balign 4

.global k18_net_client_table_init
.type k18_net_client_table_init,%function
// Initialize metadata and bind each tuple slot to its worker-safe context.
k18_net_client_table_init:
    adrp    x0, k18_net_client_table
    add     x0, x0, :lo12:k18_net_client_table
    mov     x9, xzr
    mov     x10, #(K18_NET_CLIENT_TABLE_BYTES / 8)
1:
    cbz     x10, 2f
    str     xzr, [x0, x9, lsl #3]
    add     x9, x9, #1
    sub     x10, x10, #1
    b       1b
2:
    ldr     x9, =K18_NET_CLIENT_MAGIC
    str     x9, [x0, #K18_NET_CLIENT_H_MAGIC]
    mov     w9, #K18_NET_CLIENT_VERSION
    str     w9, [x0, #K18_NET_CLIENT_H_VERSION]
    mov     w9, #K18_NET_CLIENT_MAX
    str     w9, [x0, #K18_NET_CLIENT_H_COUNT]
    add     x10, x0, #K18_NET_CLIENT_ROWS
    adrp    x11, k18_net_client0_service_state
    add     x11, x11, :lo12:k18_net_client0_service_state
    str     x11, [x10, #K18_NET_CLIENT_R_SERVICE_STATE]
    adrp    x11, k18_net_client0_https_state
    add     x11, x11, :lo12:k18_net_client0_https_state
    str     x11, [x10, #K18_NET_CLIENT_R_HTTPS_STATE]
#if K18_IPV6_SERVICE
    adrp    x11, k18_net_client0_ipv6_private
    add     x11, x11, :lo12:k18_net_client0_ipv6_private
    str     x11, [x10, #K18_NET_CLIENT_R_IPV6_PRIVATE]
    adrp    x11, k18_net_service_ipv6_state
    add     x11, x11, :lo12:k18_net_service_ipv6_state
    add     x11, x11, #K18_NET_CLIENT_IPV6_PRIVATE_BYTES
    str     x11, [x10, #K18_NET_CLIENT_R_IPV6_CONTROL]
#endif
    add     x10, x10, #K18_NET_CLIENT_ROW_BYTES
    adrp    x11, k18_net_client1_service_state
    add     x11, x11, :lo12:k18_net_client1_service_state
    str     x11, [x10, #K18_NET_CLIENT_R_SERVICE_STATE]
    adrp    x11, k18_net_client1_https_state
    add     x11, x11, :lo12:k18_net_client1_https_state
    str     x11, [x10, #K18_NET_CLIENT_R_HTTPS_STATE]
#if K18_IPV6_SERVICE
    adrp    x11, k18_net_client1_ipv6_private
    add     x11, x11, :lo12:k18_net_client1_ipv6_private
    str     x11, [x10, #K18_NET_CLIENT_R_IPV6_PRIVATE]
    adrp    x11, k18_net_service_ipv6_state
    add     x11, x11, :lo12:k18_net_service_ipv6_state
    add     x11, x11, #K18_NET_CLIENT_IPV6_PRIVATE_BYTES
    str     x11, [x10, #K18_NET_CLIENT_R_IPV6_CONTROL]
#endif
    mov     x0, #K18_NET_CLIENT_OK
    ret
.size k18_net_client_table_init, .-k18_net_client_table_init

.global k18_net_client_acquire
.type k18_net_client_acquire,%function
// Reserve or find a client from a previously validated bare SYN tuple.
// x0=family,x1=local address,x2=local port,x3=remote address,
// x4=remote port,x5=worker slot -> x0=status,x1=slot,x2=generation.
k18_net_client_acquire:
    mov     w7, wzr
    b       .Lclient_acquire_common
.size k18_net_client_acquire, .-k18_net_client_acquire

// CPU0 route creation gets exclusive access to the new service context (x5).
// Even an ACTIVE duplicate must never hand out an initialization reservation.
.global k18_net_client_reserve
.type k18_net_client_reserve,%function
k18_net_client_reserve:
    mov     w7, #1
.Lclient_acquire_common:
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    stp     x17, x18, [sp, #96]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, x5
    mov     x18, x6
    mov     x17, xzr
    mov     x0, xzr
    mov     x1, xzr
    mov     x2, xzr
    cmp     x19, #K18_NET_CLIENT_IPV4
    b.eq    .Lclient_acquire_v4
    cmp     x19, #K18_NET_CLIENT_IPV6
    b.ne    .Lclient_acquire_argument
    mov     x25, #16
    b       .Lclient_acquire_addr_check
.Lclient_acquire_v4:
    mov     x25, #4
.Lclient_acquire_addr_check:
    cbz     x20, .Lclient_acquire_argument
    cbz     x22, .Lclient_acquire_argument
    cmp     x21, #1
    b.lo    .Lclient_acquire_argument
    mov     x9, #65535
    cmp     x21, x9
    b.hi    .Lclient_acquire_argument
    cmp     x23, #1
    b.lo    .Lclient_acquire_argument
    mov     x9, #65535
    cmp     x23, x9
    b.hi    .Lclient_acquire_argument
    cmp     x24, #K18_NET_CLIENT_MAX_WORKERS
    b.hs    .Lclient_acquire_argument
    cbz     x18, .Lclient_acquire_argument
    adds    x26, x20, x25
    b.cs    .Lclient_acquire_argument
    adds    x27, x22, x25
    b.cs    .Lclient_acquire_argument
    adrp    x28, k18_net_client_table
    add     x28, x28, :lo12:k18_net_client_table
    ldr     x9, [x28, #K18_NET_CLIENT_H_MAGIC]
    ldr     x10, =K18_NET_CLIENT_MAGIC
    cmp     x9, x10
    b.ne    .Lclient_acquire_state
    ldr     w9, [x28, #K18_NET_CLIENT_H_VERSION]
    cmp     w9, #K18_NET_CLIENT_VERSION
    b.ne    .Lclient_acquire_state
    ldr     w9, [x28, #K18_NET_CLIENT_H_COUNT]
    cmp     w9, #K18_NET_CLIENT_MAX
    b.ne    .Lclient_acquire_state
    // Caller-provided tuple bytes must not alias the writable directory.
    add     x10, x28, #K18_NET_CLIENT_TABLE_BYTES
    cmp     x20, x10
    b.hs    1f
    cmp     x28, x26
    b.lo    .Lclient_acquire_argument
1:
    cmp     x22, x10
    b.hs    2f
    cmp     x28, x27
    b.lo    .Lclient_acquire_argument
2:
    mov     w26, w7                 // Keep the reserve-only flag across calls.
    bl      .Lclient_lock
    cbnz    x0, .Lclient_acquire_busy
    mov     x17, #1
    mov     x27, #0
.Lclient_scan:
    cmp     x27, #K18_NET_CLIENT_MAX
    b.hs    .Lclient_find_free
    add     x28, x28, #K18_NET_CLIENT_ROWS
    // x28 starts at the table header; reconstruct the selected row each pass.
    adrp    x28, k18_net_client_table
    add     x28, x28, :lo12:k18_net_client_table
    add     x28, x28, #K18_NET_CLIENT_ROWS
    add     x28, x28, x27, lsl #7
    ldr     w9, [x28, #K18_NET_CLIENT_R_STATUS]
    cbz     w9, .Lclient_scan_next
    ldr     w10, [x28, #K18_NET_CLIENT_R_FAMILY]
    cmp     w10, w19
    b.ne    .Lclient_scan_next
    ldrh    w10, [x28, #K18_NET_CLIENT_R_LOCAL_PORT]
    cmp     w10, w21
    b.ne    .Lclient_scan_next
    ldrh    w10, [x28, #K18_NET_CLIENT_R_REMOTE_PORT]
    cmp     w10, w23
    b.ne    .Lclient_scan_next
    add     x10, x28, #K18_NET_CLIENT_R_LOCAL_ADDRESS
    mov     x11, x20
    mov     x12, x25
    bl      .Lclient_compare_bytes
    cbnz    x0, .Lclient_scan_next
    add     x10, x28, #K18_NET_CLIENT_R_REMOTE_ADDRESS
    mov     x11, x22
    mov     x12, x25
    bl      .Lclient_compare_bytes
    cbnz    x0, .Lclient_scan_next
    ldr     w9, [x28, #K18_NET_CLIENT_R_STATUS]
    cmp     w9, #K18_NET_CLIENT_ACTIVE
    b.eq    .Lclient_existing
    cmp     w9, #K18_NET_CLIENT_DRAINING
    b.eq    .Lclient_scan_busy
    cmp     w9, #K18_NET_CLIENT_ALLOCATING
    b.eq    .Lclient_scan_busy
    cmp     w9, #K18_NET_CLIENT_REAPING
    b.eq    .Lclient_scan_busy
    b       .Lclient_scan_next
.Lclient_scan_busy:
    ldr     x2, [x28, #K18_NET_CLIENT_R_GENERATION]
    ldr     w3, [x28, #K18_NET_CLIENT_R_WORKER]
    ldr     x4, [x28, #K18_NET_CLIENT_R_QUEUE_GENERATION]
    mov     x0, #K18_NET_CLIENT_BUSY
    b       .Lclient_acquire_return
.Lclient_existing:
    cbnz    w26, .Lclient_scan_busy
    ldr     x2, [x28, #K18_NET_CLIENT_R_GENERATION]
    mov     x1, x27
    ldr     w3, [x28, #K18_NET_CLIENT_R_WORKER]
    ldr     x4, [x28, #K18_NET_CLIENT_R_QUEUE_GENERATION]
    mov     x0, #K18_NET_CLIENT_OK
    b       .Lclient_acquire_return
.Lclient_scan_next:
    add     x27, x27, #1
    b       .Lclient_scan

.Lclient_find_free:
    mov     x27, #0
.Lclient_free_scan:
    cmp     x27, #K18_NET_CLIENT_MAX
    b.hs    .Lclient_capacity
    adrp    x28, k18_net_client_table
    add     x28, x28, :lo12:k18_net_client_table
    add     x28, x28, #K18_NET_CLIENT_ROWS
    add     x28, x28, x27, lsl #7
    ldar    w9, [x28]              // Acquire FREE from a cancelled reservation.
    cbz     w9, .Lclient_reserve
    add     x27, x27, #1
    b       .Lclient_free_scan
.Lclient_reserve:
    adrp    x9, k18_net_client_table
    add     x9, x9, :lo12:k18_net_client_table
    ldr     x10, [x9, #K18_NET_CLIENT_H_GENERATION]
    cmn     x10, #1
    b.eq    .Lclient_capacity
    add     x10, x10, #1
    cbz     x10, .Lclient_capacity
    str     x10, [x9, #K18_NET_CLIENT_H_GENERATION]
    str     x10, [x28, #K18_NET_CLIENT_R_GENERATION]
    str     x18, [x28, #K18_NET_CLIENT_R_QUEUE_GENERATION]
    str     w19, [x28, #K18_NET_CLIENT_R_FAMILY]
    str     w24, [x28, #K18_NET_CLIENT_R_WORKER]
    strh    w21, [x28, #K18_NET_CLIENT_R_LOCAL_PORT]
    strh    w23, [x28, #K18_NET_CLIENT_R_REMOTE_PORT]
    stp     xzr, xzr, [x28, #K18_NET_CLIENT_R_LOCAL_ADDRESS]
    stp     xzr, xzr, [x28, #K18_NET_CLIENT_R_REMOTE_ADDRESS]
    add     x11, x28, #K18_NET_CLIENT_R_LOCAL_ADDRESS
    mov     x12, x20
    mov     x13, x25
    bl      .Lclient_copy_bytes
    add     x11, x28, #K18_NET_CLIENT_R_REMOTE_ADDRESS
    mov     x12, x22
    mov     x13, x25
    bl      .Lclient_copy_bytes
    mov     w9, #K18_NET_CLIENT_ALLOCATING
    add     x10, x28, #K18_NET_CLIENT_R_STATUS
    stlr    w9, [x10]
    bl      .Lclient_unlock
    mov     x17, xzr
    mov     x0, x28
    bl      .Lclient_reset_context
.Lclient_publish:
    cbnz    w26, .Lclient_reserved
    mov     w9, #K18_NET_CLIENT_ACTIVE
    add     x10, x28, #K18_NET_CLIENT_R_STATUS
    stlr    w9, [x10]
.Lclient_reserved:
    ldr     x5, [x28, #K18_NET_CLIENT_R_SERVICE_STATE]
    mov     x0, #K18_NET_CLIENT_OK
    mov     x1, x27
    ldr     x2, [x28, #K18_NET_CLIENT_R_GENERATION]
    ldr     w3, [x28, #K18_NET_CLIENT_R_WORKER]
    ldr     x4, [x28, #K18_NET_CLIENT_R_QUEUE_GENERATION]
    b       .Lclient_acquire_return
.Lclient_capacity:
    mov     x0, #K18_NET_CLIENT_CAPACITY
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    mov     x4, xzr
    b       .Lclient_acquire_return
.Lclient_acquire_busy:
    mov     x0, #K18_NET_CLIENT_BUSY
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    mov     x4, xzr
    b       .Lclient_acquire_return
.Lclient_acquire_argument:
    mov     x0, #K18_NET_CLIENT_ARGUMENT
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    mov     x4, xzr
    b       .Lclient_acquire_return
.Lclient_acquire_state:
    mov     x0, #K18_NET_CLIENT_STATE
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    mov     x4, xzr
.Lclient_acquire_return:
    cbz     x17, 1f
    bl      .Lclient_unlock
1:
    ldp     x17, x18, [sp, #96]
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.size k18_net_client_reserve, .-k18_net_client_reserve

// Only the CPU0 reservation owner can finish its unpublished generation.
// Other users can neither pin nor drain ALLOCATING rows. The final store
// releases all preceding initialization or cleanup to the next owner.
.global k18_net_client_publish
.type k18_net_client_publish,%function
k18_net_client_publish:
    mov     w3, #K18_NET_CLIENT_ACTIVE
    b       .Lclient_finish_reservation
.size k18_net_client_publish, .-k18_net_client_publish
.global k18_net_client_cancel
.type k18_net_client_cancel,%function
k18_net_client_cancel:
    mov     w3, #K18_NET_CLIENT_FREE
.Lclient_finish_reservation:
    cmp     x0, #K18_NET_CLIENT_MAX
    b.hs    .Lclient_context_argument
    adrp    x4, k18_net_client_table
    add     x4, x4, :lo12:k18_net_client_table
    add     x4, x4, #K18_NET_CLIENT_ROWS
    add     x4, x4, x0, lsl #7
    ldar    w9, [x4]
    cmp     w9, #K18_NET_CLIENT_ALLOCATING
    b.ne    .Lclient_context_stale
    ldp     x9, x10, [x4, #K18_NET_CLIENT_R_GENERATION]
    cmp     x9, x1
    ccmp    x10, x2, #0, eq
    b.ne    .Lclient_context_stale
    cbnz    w3, .Lclient_finish_store
    // Only the TCP context was exposed. All other mutable state was wiped
    // during reserve. Tuple fields stay stable for concurrent lookup readers
    // until the next reservation replaces them under the directory lock.
    str     x30, [sp, #-16]!
    ldr     x0, [x4, #K18_NET_CLIENT_R_SERVICE_STATE]
    mov     x1, #K18_NET_CLIENT_SERVICE_BYTES
    bl      .Lclient_zero_bytes
    ldr     x30, [sp], #16
.Lclient_finish_store:
    stlr    w3, [x4]
    mov     x0, #K18_NET_CLIENT_OK
    ret
.size k18_net_client_cancel, .-k18_net_client_cancel

.global k18_net_client_lookup
.type k18_net_client_lookup,%function
// Read-only bounded tuple lookup. x5 is zero for any current generation or
// the caller's captured generation to reject a tuple reused since capture.
k18_net_client_lookup:
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    stp     x17, x18, [sp, #96]
    mov     x18, x0
    mov     x19, x5
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x17, xzr
    mov     x0, #K18_NET_CLIENT_IPV4
    cmp     x18, x0
    b.eq    .Lclient_lookup_v4
    mov     x0, #K18_NET_CLIENT_IPV6
    cmp     x18, x0
    b.ne    .Lclient_lookup_argument
    mov     x25, #16
    b       .Lclient_lookup_validate
.Lclient_lookup_v4:
    mov     x25, #4
.Lclient_lookup_validate:
    cbz     x20, .Lclient_lookup_argument
    cbz     x22, .Lclient_lookup_argument
    cmp     x21, #1
    b.lo    .Lclient_lookup_argument
    mov     x0, #65535
    cmp     x21, x0
    b.hi    .Lclient_lookup_argument
    cmp     x23, #1
    b.lo    .Lclient_lookup_argument
    cmp     x23, x0
    b.hi    .Lclient_lookup_argument
    adds    x24, x20, x25
    b.cs    .Lclient_lookup_argument
    adds    x26, x22, x25
    b.cs    .Lclient_lookup_argument
    adrp    x27, k18_net_client_table
    add     x27, x27, :lo12:k18_net_client_table
    ldr     x9, [x27, #K18_NET_CLIENT_H_MAGIC]
    ldr     x10, =K18_NET_CLIENT_MAGIC
    cmp     x9, x10
    b.ne    .Lclient_lookup_state
    ldr     w9, [x27, #K18_NET_CLIENT_H_VERSION]
    cmp     w9, #K18_NET_CLIENT_VERSION
    b.ne    .Lclient_lookup_state
    ldr     w9, [x27, #K18_NET_CLIENT_H_COUNT]
    cmp     w9, #K18_NET_CLIENT_MAX
    b.ne    .Lclient_lookup_state
    // Tuple bytes must not alias the mutable manager metadata.
    add     x9, x27, #K18_NET_CLIENT_TABLE_BYTES
    cmp     x20, x9
    b.hs    1f
    cmp     x27, x24
    b.lo    .Lclient_lookup_argument
1:
    cmp     x22, x9
    b.hs    2f
    cmp     x27, x26
    b.lo    .Lclient_lookup_argument
2:
    bl      .Lclient_lock
    cbnz    x0, .Lclient_lookup_busy
    mov     x17, #1
    mov     x28, #0
.Lclient_lookup_scan:
    cmp     x28, #K18_NET_CLIENT_MAX
    b.hs    .Lclient_lookup_miss
    add     x9, x27, #K18_NET_CLIENT_ROWS
    add     x9, x9, x28, lsl #7
    ldr     w10, [x9, #K18_NET_CLIENT_R_STATUS]
    cbz     w10, .Lclient_lookup_next
    ldr     w11, [x9, #K18_NET_CLIENT_R_FAMILY]
    cmp     w11, w18
    b.ne    .Lclient_lookup_next
    ldrh    w11, [x9, #K18_NET_CLIENT_R_LOCAL_PORT]
    cmp     w11, w21
    b.ne    .Lclient_lookup_next
    ldrh    w11, [x9, #K18_NET_CLIENT_R_REMOTE_PORT]
    cmp     w11, w23
    b.ne    .Lclient_lookup_next
    add     x10, x9, #K18_NET_CLIENT_R_LOCAL_ADDRESS
    mov     x11, x20
    mov     x12, x25
    bl      .Lclient_compare_bytes
    cbnz    x0, .Lclient_lookup_next
    add     x10, x9, #K18_NET_CLIENT_R_REMOTE_ADDRESS
    mov     x11, x22
    mov     x12, x25
    bl      .Lclient_compare_bytes
    cbnz    x0, .Lclient_lookup_next
    ldr     x2, [x9, #K18_NET_CLIENT_R_GENERATION]
    cbz     x19, .Lclient_lookup_status
    cmp     x19, x2
    b.ne    .Lclient_lookup_stale
.Lclient_lookup_status:
    ldr     w10, [x9, #K18_NET_CLIENT_R_STATUS]
    cmp     w10, #K18_NET_CLIENT_ACTIVE
    b.eq    .Lclient_lookup_hit
    mov     x0, #K18_NET_CLIENT_BUSY
    mov     x1, x28
    ldr     w3, [x9, #K18_NET_CLIENT_R_WORKER]
    ldr     x4, [x9, #K18_NET_CLIENT_R_QUEUE_GENERATION]
    b       .Lclient_lookup_done
.Lclient_lookup_stale:
    mov     x0, #K18_NET_CLIENT_STALE
    mov     x1, x28
    ldr     w3, [x9, #K18_NET_CLIENT_R_WORKER]
    ldr     x4, [x9, #K18_NET_CLIENT_R_QUEUE_GENERATION]
    b       .Lclient_lookup_done
.Lclient_lookup_hit:
    mov     x0, #K18_NET_CLIENT_OK
    mov     x1, x28
    ldr     w3, [x9, #K18_NET_CLIENT_R_WORKER]
    ldr     x4, [x9, #K18_NET_CLIENT_R_QUEUE_GENERATION]
    b       .Lclient_lookup_done
.Lclient_lookup_next:
    add     x28, x28, #1
    b       .Lclient_lookup_scan
.Lclient_lookup_miss:
    mov     x0, #K18_NET_CLIENT_NOT_FOUND
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    mov     x4, xzr
    b       .Lclient_lookup_done
.Lclient_lookup_busy:
    mov     x0, #K18_NET_CLIENT_BUSY
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    mov     x4, xzr
    b       .Lclient_lookup_done
.Lclient_lookup_argument:
    mov     x0, #K18_NET_CLIENT_ARGUMENT
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    mov     x4, xzr
    b       .Lclient_lookup_done
.Lclient_lookup_state:
    mov     x0, #K18_NET_CLIENT_STATE
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    mov     x4, xzr
.Lclient_lookup_done:
    cbz     x17, .Lclient_lookup_return
    bl      .Lclient_unlock
.Lclient_lookup_return:
    ldp     x17, x18, [sp, #96]
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.size k18_net_client_lookup, .-k18_net_client_lookup

.global k18_net_client_context
.type k18_net_client_context,%function
// Return the selected worker-service/TLS/IPv6 states.
k18_net_client_context:
    cmp     x0, #K18_NET_CLIENT_MAX
    b.hs    .Lclient_context_argument
    mov     x9, x0
    adrp    x10, k18_net_client_table
    add     x10, x10, :lo12:k18_net_client_table
    ldr     x11, [x10, #K18_NET_CLIENT_H_MAGIC]
    ldr     x12, =K18_NET_CLIENT_MAGIC
    cmp     x11, x12
    b.ne    .Lclient_context_state
    add     x10, x10, #K18_NET_CLIENT_ROWS
    add     x10, x10, x9, lsl #7
    add     x11, x10, #K18_NET_CLIENT_R_STATUS
    ldar    w11, [x11]
    cmp     w11, #K18_NET_CLIENT_ACTIVE
    b.ne    .Lclient_context_stale
    ldr     x11, [x10, #K18_NET_CLIENT_R_GENERATION]
    cmp     x11, x1
    b.ne    .Lclient_context_stale
    ldp     x1, x2, [x10, #K18_NET_CLIENT_R_SERVICE_STATE]
    ldp     x3, x4, [x10, #K18_NET_CLIENT_R_IPV6_PRIVATE]
    ldr     w5, [x10, #K18_NET_CLIENT_R_WORKER]
    ldr     x6, [x10, #K18_NET_CLIENT_R_QUEUE_GENERATION]
    mov     x0, #K18_NET_CLIENT_OK
    ret
.Lclient_context_argument:
    mov     x0, #K18_NET_CLIENT_ARGUMENT
    ret
.Lclient_context_state:
    mov     x0, #K18_NET_CLIENT_STATE
    ret
.Lclient_context_stale:
    mov     x0, #K18_NET_CLIENT_STALE
    ret
.size k18_net_client_context, .-k18_net_client_context

.global k18_net_client_context_acquire
.type k18_net_client_context_acquire,%function
// Atomically pin an ACTIVE row before returning mutable context pointers.
k18_net_client_context_acquire:
    stp     x19, x20, [sp, #-48]!
    stp     x21, x22, [sp, #16]
    stp     x29, x30, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    cmp     x19, #K18_NET_CLIENT_MAX
    b.hs    .Lclient_context_acquire_argument
    bl      .Lclient_lock
    cbnz    x0, .Lclient_context_acquire_busy
    adrp    x21, k18_net_client_table
    add     x21, x21, :lo12:k18_net_client_table
    ldr     x9, [x21, #K18_NET_CLIENT_H_MAGIC]
    ldr     x10, =K18_NET_CLIENT_MAGIC
    cmp     x9, x10
    b.ne    .Lclient_context_acquire_state
    add     x22, x21, #K18_NET_CLIENT_ROWS
    add     x22, x22, x19, lsl #7
    add     x9, x22, #K18_NET_CLIENT_R_STATUS
    ldar    w9, [x9]
    cmp     w9, #K18_NET_CLIENT_ACTIVE
    b.ne    .Lclient_context_acquire_stale
    ldr     x9, [x22, #K18_NET_CLIENT_R_GENERATION]
    cmp     x9, x20
    b.ne    .Lclient_context_acquire_stale
    ldr     w9, [x22, #K18_NET_CLIENT_R_LEASE_COUNT]
    // Refcounts saturate rather than wrapping into an unpinned row.
    mov     w10, #0x7fffffff
    cmp     w9, w10
    b.hs    .Lclient_context_acquire_lease_busy
    add     w9, w9, #1
    str     w9, [x22, #K18_NET_CLIENT_R_LEASE_COUNT]
    ldp     x1, x2, [x22, #K18_NET_CLIENT_R_SERVICE_STATE]
    ldp     x3, x4, [x22, #K18_NET_CLIENT_R_IPV6_PRIVATE]
    ldr     w5, [x22, #K18_NET_CLIENT_R_WORKER]
    ldr     x6, [x22, #K18_NET_CLIENT_R_QUEUE_GENERATION]
    mov     x0, #K18_NET_CLIENT_OK
    bl      .Lclient_unlock
    b       .Lclient_context_acquire_return
.Lclient_context_acquire_argument:
    mov     x0, #K18_NET_CLIENT_ARGUMENT
    b       .Lclient_context_acquire_return
.Lclient_context_acquire_busy:
    mov     x0, #K18_NET_CLIENT_BUSY
    b       .Lclient_context_acquire_return
.Lclient_context_acquire_lease_busy:
    mov     x0, #K18_NET_CLIENT_BUSY
    b       .Lclient_context_acquire_unlock
.Lclient_context_acquire_state:
    mov     x0, #K18_NET_CLIENT_STATE
    b       .Lclient_context_acquire_unlock
.Lclient_context_acquire_stale:
    mov     x0, #K18_NET_CLIENT_STALE
.Lclient_context_acquire_unlock:
    bl      .Lclient_unlock
.Lclient_context_acquire_return:
    ldp     x29, x30, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #48
    ret
.size k18_net_client_context_acquire, .-k18_net_client_context_acquire

.global k18_net_client_context_release
.type k18_net_client_context_release,%function
// Drop a previously acquired row pin; DRAINING is allowed, identity is not.
k18_net_client_context_release:
    stp     x19, x20, [sp, #-48]!
    stp     x21, x22, [sp, #16]
    stp     x29, x30, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    cmp     x19, #K18_NET_CLIENT_MAX
    b.hs    .Lclient_context_release_argument
    bl      .Lclient_lock
    cbnz    x0, .Lclient_context_release_busy
    adrp    x21, k18_net_client_table
    add     x21, x21, :lo12:k18_net_client_table
    ldr     x9, [x21, #K18_NET_CLIENT_H_MAGIC]
    ldr     x10, =K18_NET_CLIENT_MAGIC
    cmp     x9, x10
    b.ne    .Lclient_context_release_state
    add     x22, x21, #K18_NET_CLIENT_ROWS
    add     x22, x22, x19, lsl #7
    ldr     x9, [x22, #K18_NET_CLIENT_R_GENERATION]
    cmp     x9, x20
    b.ne    .Lclient_context_release_stale
    add     x9, x22, #K18_NET_CLIENT_R_STATUS
    ldar    w9, [x9]
    cmp     w9, #K18_NET_CLIENT_ACTIVE
    b.eq    .Lclient_context_release_count
    cmp     w9, #K18_NET_CLIENT_DRAINING
    b.ne    .Lclient_context_release_stale
.Lclient_context_release_count:
    ldr     w9, [x22, #K18_NET_CLIENT_R_LEASE_COUNT]
    cbz     w9, .Lclient_context_release_stale
    sub     w9, w9, #1
    str     w9, [x22, #K18_NET_CLIENT_R_LEASE_COUNT]
    mov     x0, #K18_NET_CLIENT_OK
    b       .Lclient_context_release_unlock
.Lclient_context_release_argument:
    mov     x0, #K18_NET_CLIENT_ARGUMENT
    b       .Lclient_context_release_return
.Lclient_context_release_busy:
    mov     x0, #K18_NET_CLIENT_BUSY
    b       .Lclient_context_release_return
.Lclient_context_release_state:
    mov     x0, #K18_NET_CLIENT_STATE
    b       .Lclient_context_release_unlock
.Lclient_context_release_stale:
    mov     x0, #K18_NET_CLIENT_STALE
.Lclient_context_release_unlock:
    bl      .Lclient_unlock
.Lclient_context_release_return:
    ldp     x29, x30, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #48
    ret
.size k18_net_client_context_release, .-k18_net_client_context_release

.global k18_net_client_mark_draining
.type k18_net_client_mark_draining,%function
k18_net_client_mark_draining:
    stp     x19, x20, [sp, #-32]!
    stp     x29, x30, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    cmp     x19, #K18_NET_CLIENT_MAX
    b.hs    .Lclient_drain_argument
    bl      .Lclient_lock
    cbnz    x0, .Lclient_drain_busy
    adrp    x10, k18_net_client_table
    add     x10, x10, :lo12:k18_net_client_table
    ldr     x11, [x10, #K18_NET_CLIENT_H_MAGIC]
    ldr     x12, =K18_NET_CLIENT_MAGIC
    cmp     x11, x12
    b.ne    .Lclient_drain_state
    add     x10, x10, #K18_NET_CLIENT_ROWS
    add     x10, x10, x19, lsl #7
    add     x11, x10, #K18_NET_CLIENT_R_STATUS
    ldar    w11, [x11]
    cmp     w11, #K18_NET_CLIENT_ACTIVE
    b.ne    .Lclient_drain_stale
    ldr     x11, [x10, #K18_NET_CLIENT_R_GENERATION]
    cmp     x11, x20
    b.ne    .Lclient_drain_stale
    mov     w11, #K18_NET_CLIENT_DRAINING
    add     x10, x10, #K18_NET_CLIENT_R_STATUS
    stlr    w11, [x10]
    mov     x0, #K18_NET_CLIENT_OK
    b       .Lclient_drain_unlock
.Lclient_drain_argument:
    mov     x0, #K18_NET_CLIENT_ARGUMENT
    b       .Lclient_drain_return
.Lclient_drain_busy:
    mov     x0, #K18_NET_CLIENT_BUSY
    b       .Lclient_drain_return
.Lclient_drain_state:
    mov     x0, #K18_NET_CLIENT_STATE
    b       .Lclient_drain_unlock
.Lclient_drain_stale:
    mov     x0, #K18_NET_CLIENT_STALE
    b       .Lclient_drain_unlock
.Lclient_drain_unlock:
    bl      .Lclient_unlock
.Lclient_drain_return:
    ldp     x29, x30, [sp, #16]
    ldp     x19, x20, [sp], #32
    ret
.size k18_net_client_mark_draining, .-k18_net_client_mark_draining

.global k18_net_client_reap
.type k18_net_client_reap,%function
// Reap only after row pins are gone, TCP reached CLOSED, and the assigned
// worker runtime has no pending frame or terminal action for this generation.
// x2/x3 are ignored legacy arguments; caller assertions never authorize reuse.
k18_net_client_reap:
    stp     x19, x20, [sp, #-48]!
    stp     x21, x22, [sp, #16]
    stp     x29, x30, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    cmp     x19, #K18_NET_CLIENT_MAX
    b.hs    .Lclient_reap_argument
    bl      .Lclient_lock
    cbnz    x0, .Lclient_reap_busy
#if defined(K18_SMP_PRODUCT_ROUTE_CANDIDATE) && defined(K18_SMP_WORKER_ASSIGNMENT)
    // The recovery coordinator owns row retirement from closure through
    // rebind. Timer-driven reaping must not retire a staged SYN-ACK row.
    adrp    x9, k18_net_smp_product_state
    add     x9, x9, :lo12:k18_net_smp_product_state
    add     x9, x9, #K18_NET_SMP_PRODUCT_CLOSED_OFF
    ldar    w9, [x9]
    cbnz    w9, .Lclient_reap_busy_unlock
#endif
    adrp    x9, k18_net_client_table
    add     x9, x9, :lo12:k18_net_client_table
    ldr     x10, [x9, #K18_NET_CLIENT_H_MAGIC]
    ldr     x11, =K18_NET_CLIENT_MAGIC
    cmp     x10, x11
    b.ne    .Lclient_reap_state
    add     x22, x9, #K18_NET_CLIENT_ROWS
    add     x22, x22, x19, lsl #7
    ldr     x10, [x22, #K18_NET_CLIENT_R_GENERATION]
    cmp     x10, x20
    b.ne    .Lclient_reap_stale
    add     x11, x22, #K18_NET_CLIENT_R_STATUS
    ldar    w10, [x11]
    cmp     w10, #K18_NET_CLIENT_DRAINING
    b.ne    .Lclient_reap_stale
    ldr     w10, [x22, #K18_NET_CLIENT_R_LEASE_COUNT]
    cbnz    w10, .Lclient_reap_busy_unlock
    // Identity pointers are manager-installed and retained across reuse.
    // Any altered pointer or non-CLOSED TCP state leaves the row quarantined.
    ldr     x10, [x22, #K18_NET_CLIENT_R_SERVICE_STATE]
    adrp    x11, k18_net_client0_service_state
    add     x11, x11, :lo12:k18_net_client0_service_state
    cmp     x19, #0
    csel    x12, x11, xzr, eq
    b.eq    1f
    adrp    x12, k18_net_client1_service_state
    add     x12, x12, :lo12:k18_net_client1_service_state
1:  cmp     x10, x12
    b.ne    .Lclient_reap_state
    add     x10, x10, #K18_NET_WORKER_ST_CONN
    ldr     w10, [x10, #K18_TCP_CONN_ST_MODE]
    cbnz    w10, .Lclient_reap_busy_unlock
    // Runtime state is owned by the assigned worker. With no row lease it
    // cannot be in a mutating service call, but it may retain a pending TX or
    // an after-wire terminal action. Treat malformed enabled runtimes as busy.
    ldr     w9, [x22, #K18_NET_CLIENT_R_WORKER]
    adrp    x10, k18_smp_worker_sched_states
    add     x10, x10, :lo12:k18_smp_worker_sched_states
    mov     x11, #K18_SMP_WORKER_SCHED_COUNT
    mov     x12, xzr
2:  cmp     x12, x11
    b.hs    .Lclient_reap_guard_ok
    ldr     w13, [x10, #K18_SMP_WORKER_SCHED_ENABLED]
    cbz     w13, 5f
    add     x14, x10, #K18_SMP_WORKER_SCHED_RUNTIME
    ldr     x15, [x14, #K18_SMP_WORKER_ST_MAGIC]
    ldr     x16, =K18_SMP_WORKER_MAGIC
    cmp     x15, x16
    b.ne    .Lclient_reap_busy_unlock
    ldr     w15, [x14, #K18_SMP_WORKER_ST_VERSION]
    cmp     w15, #K18_SMP_WORKER_VERSION
    b.ne    .Lclient_reap_busy_unlock
    ldr     w15, [x14, #K18_SMP_WORKER_ST_WORKER]
    cmp     w15, w9
    b.ne    5f
    ldr     w15, [x14, #K18_SMP_WORKER_ST_PHASE]
    cmp     w15, #K18_SMP_WORKER_PHASE_IDLE
    b.eq    3f
    cmp     w15, #K18_SMP_WORKER_PHASE_RX_RELEASE
    b.eq    4f
    cmp     w15, #K18_SMP_WORKER_PHASE_TX_PENDING
    b.ne    .Lclient_reap_busy_unlock
4:  ldr     w15, [x14, #K18_SMP_WORKER_ST_CLIENT]
    cmp     w15, w19
    b.ne    3f
    ldr     x15, [x14, #K18_SMP_WORKER_ST_CLIENT_GEN]
    cmp     x15, x20
    b.eq    .Lclient_reap_busy_unlock
3:  ldr     w15, [x14, #K18_SMP_WORKER_ST_TERMINAL_MAP]
    cmp     w15, #15
    b.hi    .Lclient_reap_busy_unlock
    cbz     x19, 6f
    ldr     x16, [x14, #K18_SMP_WORKER_ST_TERMINAL_GEN1]
    cmp     x16, x20
    b.ne    5f
    lsr     w15, w15, #2
    and     w15, w15, #3
    cbnz    w15, .Lclient_reap_busy_unlock
    b       5f
6:  ldr     x16, [x14, #K18_SMP_WORKER_ST_TERMINAL_GEN0]
    cmp     x16, x20
    b.ne    5f
    and     w15, w15, #3
    cbnz    w15, .Lclient_reap_busy_unlock
5:  add     x10, x10, #K18_SMP_WORKER_SCHED_BYTES
    add     x12, x12, #1
    b       2b
.Lclient_reap_guard_ok:
    mov     w10, #K18_NET_CLIENT_REAPING
    stlr    w10, [x22, #K18_NET_CLIENT_R_STATUS]
    bl      .Lclient_unlock
    // Preserve immutable product timing and site bytes; wipe every mutable
    // HTTPS byte, the TCP/service worker context, and private IPv6 state.
    ldr     x0, [x22, #K18_NET_CLIENT_R_SERVICE_STATE]
    mov     x1, #K18_NET_CLIENT_SERVICE_BYTES
    bl      .Lclient_zero_bytes
    ldr     x0, [x22, #K18_NET_CLIENT_R_HTTPS_STATE]
    ldr     x1, =HTTPS_TICK_HZ_VALUE
    bl      .Lclient_zero_bytes
    ldr     x0, [x22, #K18_NET_CLIENT_R_HTTPS_STATE]
    ldr     x9, =HTTPS_TICK_HZ_VALUE + 8
    add     x0, x0, x9
    str     xzr, [x0]
    ldr     x0, [x22, #K18_NET_CLIENT_R_HTTPS_STATE]
    ldr     x9, =HTTPS_SITE_DESC + K18_HTTP_SITE_DESC_BYTES
    add     x0, x0, x9
    str     xzr, [x0]
    ldr     x0, [x22, #K18_NET_CLIENT_R_HTTPS_STATE]
    ldr     x9, =HTTPS_SITE_DESC + K18_HTTP_SITE_DESC_BYTES + 8
    add     x0, x0, x9
    mov     x1, #(K18_NET_CLIENT_HTTPS_BYTES - HTTPS_SITE_DESC - K18_HTTP_SITE_DESC_BYTES - 8)
    bl      .Lclient_zero_bytes
#if K18_IPV6_SERVICE
    ldr     x0, [x22, #K18_NET_CLIENT_R_IPV6_PRIVATE]
    mov     x1, #K18_NET_CLIENT_IPV6_PRIVATE_BYTES
    bl      .Lclient_zero_bytes
#endif
    // Publish FREE only after the complete scrub. If lock reacquisition fails,
    // leave the row REAPING and unavailable for safe retry after inspection.
    bl      .Lclient_lock
    cbnz    x0, .Lclient_reap_busy
    ldr     x10, [x22, #K18_NET_CLIENT_R_GENERATION]
    cmp     x10, x20
    b.ne    .Lclient_reap_stale_unlock
    ldr     w10, [x22, #K18_NET_CLIENT_R_STATUS]
    cmp     w10, #K18_NET_CLIENT_REAPING
    b.ne    .Lclient_reap_stale_unlock
    ldr     w10, [x22, #K18_NET_CLIENT_R_LEASE_COUNT]
    cbnz    w10, .Lclient_reap_busy_unlock
    str     wzr, [x22, #K18_NET_CLIENT_R_FAMILY]
    str     wzr, [x22, #K18_NET_CLIENT_R_WORKER]
    str     xzr, [x22, #K18_NET_CLIENT_R_QUEUE_GENERATION]
    str     wzr, [x22, #K18_NET_CLIENT_R_FLAGS]
    strh    wzr, [x22, #K18_NET_CLIENT_R_LOCAL_PORT]
    strh    wzr, [x22, #K18_NET_CLIENT_R_REMOTE_PORT]
    stp     xzr, xzr, [x22, #K18_NET_CLIENT_R_LOCAL_ADDRESS]
    stp     xzr, xzr, [x22, #K18_NET_CLIENT_R_REMOTE_ADDRESS]
    str     xzr, [x22, #K18_NET_CLIENT_R_LEASE_COUNT]
    stlr    wzr, [x22, #K18_NET_CLIENT_R_STATUS]
    mov     x0, #K18_NET_CLIENT_OK
    b       .Lclient_reap_unlock
.Lclient_reap_argument:
    mov     x0, #K18_NET_CLIENT_ARGUMENT
    b       .Lclient_reap_return
.Lclient_reap_busy:
    mov     x0, #K18_NET_CLIENT_BUSY
    b       .Lclient_reap_return
.Lclient_reap_busy_unlock:
    mov     x0, #K18_NET_CLIENT_BUSY
    b       .Lclient_reap_unlock
.Lclient_reap_stale_unlock:
    mov     x0, #K18_NET_CLIENT_STALE
    b       .Lclient_reap_unlock
.Lclient_reap_state:
    mov     x0, #K18_NET_CLIENT_STATE
    b       .Lclient_reap_unlock
.Lclient_reap_stale:
    mov     x0, #K18_NET_CLIENT_STALE
    b       .Lclient_reap_unlock
.Lclient_reap_unlock:
    bl      .Lclient_unlock
.Lclient_reap_return:
    ldp     x29, x30, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #48
    ret
.size k18_net_client_reap, .-k18_net_client_reap

#if defined(K18_SMP_PRODUCT_ROUTE_CANDIDATE) && defined(K18_SMP_WORKER_ASSIGNMENT)
#include "smp_abi.inc"
#include "smp_dispatch_abi.inc"
#include "net_tcp_frame_abi.inc"
#endif

#if defined(K18_SMP_PRODUCT_ROUTE_CANDIDATE) && defined(K18_SMP_WORKER_ASSIGNMENT)
.equ K18_CLIENT_RECOVERY_ABORT,      0
.equ K18_CLIENT_RECOVERY_STAGE,      1
.equ K18_CLIENT_RECOVERY_PROVE_FREE, 2

.global k18_net_client_prepare_abort_epoch
.type k18_net_client_prepare_abort_epoch,%function
k18_net_client_prepare_abort_epoch:
    mov     x1, #K18_CLIENT_RECOVERY_STAGE
    b       .Lclient_recovery_epoch
.size k18_net_client_prepare_abort_epoch, .-k18_net_client_prepare_abort_epoch

.global k18_net_client_validate_aborted_epoch
.type k18_net_client_validate_aborted_epoch,%function
k18_net_client_validate_aborted_epoch:
    mov     x1, #K18_CLIENT_RECOVERY_PROVE_FREE
    b       .Lclient_recovery_epoch
.size k18_net_client_validate_aborted_epoch, .-k18_net_client_validate_aborted_epoch

.global k18_net_client_abort_epoch
.type k18_net_client_abort_epoch,%function
// Recovery-only all-client abort. All validation, external quiescence proofs,
// and both row checks complete before the first byte or status is modified.
// x0=exact old dispatcher/product queue generation -> K18_NET_CLIENT status.
k18_net_client_abort_epoch:
    mov     x1, #K18_CLIENT_RECOVERY_ABORT
.Lclient_recovery_epoch:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    str     x25, [sp, #64]
    mov     x19, x0
    mov     x25, x1
    cbz     x19, .Labort_state
    // k18_require_cpu0 validates hardware affinity, boot-slot identity and
    // this PE's TPIDR binding independently of the APIs called below.
    k18_require_cpu0 .Labort_state
    adrp    x20, k18_net_smp_product_state
    add     x20, x20, :lo12:k18_net_smp_product_state
    ldr     x9, [x20, #K18_NET_SMP_PRODUCT_MAGIC_OFF]
    ldr     x10, =K18_NET_SMP_PRODUCT_MAGIC
    cmp     x9, x10
    b.ne    .Labort_state
    ldr     w9, [x20, #K18_NET_SMP_PRODUCT_VERSION_OFF]
    cmp     w9, #K18_NET_SMP_PRODUCT_VERSION
    b.ne    .Labort_state
    ldr     x9, [x20, #K18_NET_SMP_PRODUCT_QGEN_OFF]
    cmp     x9, x19
    b.ne    .Labort_state
    add     x10, x20, #K18_NET_SMP_PRODUCT_CLOSED_OFF
    ldar    w9, [x10]
    cmp     w9, #1
    b.ne    .Labort_busy
    adrp    x9, k18_smp_dispatch_state
    add     x9, x9, :lo12:k18_smp_dispatch_state
    add     x10, x9, #K18_DISPATCH_INGRESS_CLOSED_OFF
    ldar    w9, [x10]
    cmp     w9, #1
    b.ne    .Labort_busy
    ldr     w9, [x20, #K18_NET_SMP_PRODUCT_WORKERS_OFF]
    cmp     w9, #2
    b.ne    .Labort_state

    // Product worker slots must be distinct, nonzero online CPUs with the
    // exact assignment binding expected by pause_poll.
    ldr     w22, [x20, #K18_NET_SMP_PRODUCT_SLOT0_OFF]
    ldr     w23, [x20, #K18_NET_SMP_PRODUCT_SLOT1_OFF]
    cmp     w22, #1
    b.lo    .Labort_state
    cmp     w22, #K18_SMP_MAX_CPUS
    b.hs    .Labort_state
    cmp     w23, #1
    b.lo    .Labort_state
    cmp     w23, #K18_SMP_MAX_CPUS
    b.hs    .Labort_state
    cmp     w22, w23
    b.eq    .Labort_state
    mov     x0, x22
    mov     x1, x19
    bl      k18_smp_worker_sched_pause_poll
    cbnz    x0, .Labort_busy
    mov     x0, x23
    mov     x1, x19
    bl      k18_smp_worker_sched_pause_poll
    cbnz    x0, .Labort_busy
    mov     x0, x19
    bl      k18_smp_dispatch_validate_quiescent
    cbnz    x0, .Labort_busy
    mov     x0, x19
    bl      k18_net_smp_cpu0_retry_pin
    cbnz    x0, .Labort_busy

    // Hold one manager lock across preflight and commit. Every possible
    // error path before the first write releases without changing row bytes.
    bl      .Lclient_lock
    cbnz    x0, .Labort_busy
    adrp    x20, k18_net_client_table
    add     x20, x20, :lo12:k18_net_client_table
    ldr     x9, [x20, #K18_NET_CLIENT_H_MAGIC]
    ldr     x10, =K18_NET_CLIENT_MAGIC
    cmp     x9, x10
    b.ne    .Labort_table_state
    ldr     w9, [x20, #K18_NET_CLIENT_H_VERSION]
    cmp     w9, #K18_NET_CLIENT_VERSION
    b.ne    .Labort_table_state
    ldr     w9, [x20, #K18_NET_CLIENT_H_COUNT]
    cmp     w9, #K18_NET_CLIENT_MAX
    b.ne    .Labort_table_state
    ldr     x24, [x20, #K18_NET_CLIENT_H_GENERATION]
    mov     x10, #0
    mov     x11, #2
    add     x12, x20, #K18_NET_CLIENT_ROWS
.Labort_preflight_row:
    ldr     x13, [x12, #K18_NET_CLIENT_R_SERVICE_STATE]
    adrp    x14, k18_net_client0_service_state
    add     x14, x14, :lo12:k18_net_client0_service_state
    cbz     x10, .Labort_service0
    adrp    x14, k18_net_client1_service_state
    add     x14, x14, :lo12:k18_net_client1_service_state
.Labort_service0:
    cmp     x13, x14
    b.ne    .Labort_table_state
    ldr     x13, [x12, #K18_NET_CLIENT_R_HTTPS_STATE]
    cbz     x10, .Labort_https0
    adrp    x14, k18_net_client1_https_state
    add     x14, x14, :lo12:k18_net_client1_https_state
    b       .Labort_https_ready
.Labort_https0:
    adrp    x14, k18_net_client0_https_state
    add     x14, x14, :lo12:k18_net_client0_https_state
.Labort_https_ready:
    cmp     x13, x14
    b.ne    .Labort_table_state
#if K18_IPV6_SERVICE
    ldr     x13, [x12, #K18_NET_CLIENT_R_IPV6_PRIVATE]
    cbz     x10, .Labort_ipv6_private0
    adrp    x14, k18_net_client1_ipv6_private
    add     x14, x14, :lo12:k18_net_client1_ipv6_private
    b       .Labort_ipv6_private_ready
.Labort_ipv6_private0:
    adrp    x14, k18_net_client0_ipv6_private
    add     x14, x14, :lo12:k18_net_client0_ipv6_private
.Labort_ipv6_private_ready:
    cmp     x13, x14
    b.ne    .Labort_table_state
    ldr     x13, [x12, #K18_NET_CLIENT_R_IPV6_CONTROL]
    adrp    x14, k18_net_service_ipv6_state
    add     x14, x14, :lo12:k18_net_service_ipv6_state
    add     x14, x14, #K18_NET_CLIENT_IPV6_PRIVATE_BYTES
    cmp     x13, x14
    b.ne    .Labort_table_state
#else
    ldr     x13, [x12, #K18_NET_CLIENT_R_IPV6_PRIVATE]
    cbnz    x13, .Labort_table_state
    ldr     x13, [x12, #K18_NET_CLIENT_R_IPV6_CONTROL]
    cbnz    x13, .Labort_table_state
#endif
    ldr     x13, [x12, #K18_NET_CLIENT_R_LEASE_COUNT]
    cbnz    x13, .Labort_busy_unlock
    add     x14, x12, #K18_NET_CLIENT_R_STATUS
    ldar    w13, [x14]
    cbnz    w13, .Labort_check_live_row
    cmp     x25, #K18_CLIENT_RECOVERY_PROVE_FREE
    b.ne    .Labort_row_next
    ldr     x13, [x12, #K18_NET_CLIENT_R_QUEUE_GENERATION]
    cbnz    x13, .Labort_table_state
    b       .Labort_row_next
.Labort_check_live_row:
    cmp     x25, #K18_CLIENT_RECOVERY_PROVE_FREE
    b.eq    .Labort_busy_unlock
    cmp     w13, #K18_NET_CLIENT_ACTIVE
    b.eq    .Labort_live_row
    cmp     w13, #K18_NET_CLIENT_DRAINING
    b.ne    .Labort_table_state
.Labort_live_row:
    ldr     x13, [x12, #K18_NET_CLIENT_R_QUEUE_GENERATION]
    cmp     x13, x19
    b.ne    .Labort_stale_unlock
    ldr     w13, [x12, #K18_NET_CLIENT_R_WORKER]
    cmp     w13, #K18_NET_CLIENT_MAX_WORKERS
    b.hs    .Labort_table_state
    ldr     x13, [x12, #K18_NET_CLIENT_R_GENERATION]
    cbz     x13, .Labort_table_state
    cmp     x13, x24
    b.hi    .Labort_table_state
    b       .Labort_row_next
.Labort_row_next:
    add     x12, x12, #K18_NET_CLIENT_ROW_BYTES
    add     x10, x10, #1
    cmp     x10, #2
    b.lo    .Labort_preflight_row

    // The only staged token form accepted is empty or one well-formed token
    // owned by one of the rows just preflighted. Reject reserved/corrupt data.
    adrp    x21, k18_net_smp_product_pending_synack_len
    add     x21, x21, :lo12:k18_net_smp_product_pending_synack_len
    ldr     x9, [x21, #K18_NET_SMP_SYNACK_LEN]
    cbz     x9, .Labort_synack_empty
    cmp     x25, #K18_CLIENT_RECOVERY_PROVE_FREE
    b.eq    .Labort_busy_unlock
    cmp     x9, #K18_TCP_FRAME_HEADER_BYTES
    b.lo    .Labort_table_state
    cmp     x9, #K18_DISPATCH_MAX_FRAME_BYTES
    b.hi    .Labort_table_state
    ldr     x10, [x21, #K18_NET_SMP_SYNACK_SLOT]
    cmp     x10, #K18_NET_CLIENT_MAX
    b.hs    .Labort_table_state
    ldr     x11, [x21, #K18_NET_SMP_SYNACK_CLIENT_GEN]
    cbz     x11, .Labort_table_state
    ldr     x12, [x21, #K18_NET_SMP_SYNACK_WORKER]
    cmp     x12, #K18_NET_CLIENT_MAX_WORKERS
    b.hs    .Labort_table_state
    ldr     x13, [x21, #K18_NET_SMP_SYNACK_QGEN]
    cmp     x13, x19
    b.ne    .Labort_stale_unlock
    add     x14, x20, #K18_NET_CLIENT_ROWS
    add     x14, x14, x10, lsl #7
    add     x15, x14, #K18_NET_CLIENT_R_STATUS
    ldar    w15, [x15]
    cmp     w15, #K18_NET_CLIENT_ACTIVE
    b.eq    .Labort_synack_match
    cmp     w15, #K18_NET_CLIENT_DRAINING
    b.ne    .Labort_stale_unlock
.Labort_synack_match:
    ldr     x15, [x14, #K18_NET_CLIENT_R_GENERATION]
    cmp     x15, x11
    b.ne    .Labort_stale_unlock
    ldr     w15, [x14, #K18_NET_CLIENT_R_WORKER]
    cmp     w15, w12
    b.ne    .Labort_stale_unlock
    ldr     x15, [x14, #K18_NET_CLIENT_R_QUEUE_GENERATION]
    cmp     x15, x19
    b.ne    .Labort_stale_unlock
.Labort_synack_empty:
    cmp     x25, #K18_CLIENT_RECOVERY_PROVE_FREE
    b.eq    .Labort_commit_done
    // Commit: wipe complete staged storage, then both fixed client contexts
    // while preserving HTTPS tick/site config and shared IPv6 control.
    adrp    x20, k18_net_client_table
    add     x20, x20, :lo12:k18_net_client_table
    adrp    x21, k18_net_smp_product_pending_synack_len
    add     x21, x21, :lo12:k18_net_smp_product_pending_synack_len
    adrp    x0, k18_net_smp_product_route_frame
    add     x0, x0, :lo12:k18_net_smp_product_route_frame
    mov     x1, #K18_NET_SMP_PRODUCT_ROUTE_FRAME_BYTES
    bl      .Lclient_zero_bytes
    mov     x0, x21
    mov     x1, #K18_NET_SMP_SYNACK_BYTES
    bl      .Lclient_zero_bytes
    cmp     x25, #K18_CLIENT_RECOVERY_STAGE
    b.eq    .Labort_commit_done
    add     x22, x20, #K18_NET_CLIENT_ROWS
    mov     x23, #2
.Labort_commit_row:
    ldr     x0, [x22, #K18_NET_CLIENT_R_SERVICE_STATE]
    mov     x1, #K18_NET_CLIENT_SERVICE_BYTES
    bl      .Lclient_zero_bytes
    ldr     x0, [x22, #K18_NET_CLIENT_R_HTTPS_STATE]
    ldr     x1, =HTTPS_TICK_HZ_VALUE
    bl      .Lclient_zero_bytes
    ldr     x0, [x22, #K18_NET_CLIENT_R_HTTPS_STATE]
    ldr     x9, =HTTPS_TICK_HZ_VALUE + 8
    add     x0, x0, x9
    str     xzr, [x0]
    ldr     x0, [x22, #K18_NET_CLIENT_R_HTTPS_STATE]
    ldr     x9, =HTTPS_SITE_DESC + K18_HTTP_SITE_DESC_BYTES
    add     x0, x0, x9
    str     xzr, [x0]
    ldr     x0, [x22, #K18_NET_CLIENT_R_HTTPS_STATE]
    ldr     x9, =HTTPS_SITE_DESC + K18_HTTP_SITE_DESC_BYTES + 8
    add     x0, x0, x9
    mov     x1, #(K18_NET_CLIENT_HTTPS_BYTES - HTTPS_SITE_DESC - K18_HTTP_SITE_DESC_BYTES - 8)
    bl      .Lclient_zero_bytes
#if K18_IPV6_SERVICE
    ldr     x0, [x22, #K18_NET_CLIENT_R_IPV6_PRIVATE]
    mov     x1, #K18_NET_CLIENT_IPV6_PRIVATE_BYTES
    bl      .Lclient_zero_bytes
#endif
    // Clear only mutable tuple metadata. Fixed pointers, row generation,
    // directory high-water, and row-local reserved/padding remain intact.
    str     wzr, [x22, #K18_NET_CLIENT_R_FAMILY]
    str     xzr, [x22, #K18_NET_CLIENT_R_QUEUE_GENERATION]
    str     wzr, [x22, #K18_NET_CLIENT_R_WORKER]
    str     wzr, [x22, #K18_NET_CLIENT_R_FLAGS]
    strh    wzr, [x22, #K18_NET_CLIENT_R_LOCAL_PORT]
    strh    wzr, [x22, #K18_NET_CLIENT_R_REMOTE_PORT]
    stp     xzr, xzr, [x22, #K18_NET_CLIENT_R_LOCAL_ADDRESS]
    stp     xzr, xzr, [x22, #K18_NET_CLIENT_R_REMOTE_ADDRESS]
    str     xzr, [x22, #K18_NET_CLIENT_R_LEASE_COUNT]
    stlr    wzr, [x22, #K18_NET_CLIENT_R_STATUS]
    add     x22, x22, #K18_NET_CLIENT_ROW_BYTES
    subs    x23, x23, #1
    b.ne    .Labort_commit_row
.Labort_commit_done:
    bl      .Lclient_unlock
    mov     x0, #K18_NET_CLIENT_ABORT_OK
    b       .Labort_return
.Labort_table_state:
    mov     x0, #K18_NET_CLIENT_ABORT_STATE
    b       .Labort_unlock_return
.Labort_stale_unlock:
    mov     x0, #K18_NET_CLIENT_STALE
    b       .Labort_unlock_return
.Labort_busy_unlock:
    mov     x0, #K18_NET_CLIENT_ABORT_BUSY
.Labort_unlock_return:
    bl      .Lclient_unlock
    b       .Labort_return
.Labort_busy:
    mov     x0, #K18_NET_CLIENT_ABORT_BUSY
    b       .Labort_return
.Labort_state:
    mov     x0, #K18_NET_CLIENT_ABORT_STATE
.Labort_return:
    ldr     x25, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.size k18_net_client_abort_epoch, .-k18_net_client_abort_epoch
#endif

.global k18_net_client_completion_valid
.type k18_net_client_completion_valid,%function
// Reject any result whose client slot or either generation has moved on.
k18_net_client_completion_valid:
    cmp     x0, #K18_NET_CLIENT_MAX
    b.hs    .Lclient_completion_invalid
    mov     x9, x0
    adrp    x10, k18_net_client_table
    add     x10, x10, :lo12:k18_net_client_table
    ldr     x11, [x10, #K18_NET_CLIENT_H_MAGIC]
    ldr     x12, =K18_NET_CLIENT_MAGIC
    cmp     x11, x12
    b.ne    .Lclient_completion_state
    add     x10, x10, #K18_NET_CLIENT_ROWS
    add     x10, x10, x9, lsl #7
    add     x12, x10, #K18_NET_CLIENT_R_STATUS
    ldar    w11, [x12]
    cmp     w11, #K18_NET_CLIENT_ACTIVE
    b.ne    .Lclient_completion_stale
    ldp     x11, x12, [x10, #K18_NET_CLIENT_R_GENERATION]
    cmp     x11, x1
    ccmp    x12, x2, #0, eq
    b.ne    .Lclient_completion_stale
    mov     x0, #K18_NET_CLIENT_OK
    ret
.Lclient_completion_invalid:
    mov     x0, #K18_NET_CLIENT_ARGUMENT
    ret
.Lclient_completion_state:
    mov     x0, #K18_NET_CLIENT_STATE
    ret
.Lclient_completion_stale:
    mov     x0, #K18_NET_CLIENT_STALE
    ret
.size k18_net_client_completion_valid, .-k18_net_client_completion_valid

// Acquire/release a short metadata critical section. Large context clearing is
// performed after publishing ALLOCATING and releasing this lock.
.Lclient_lock:
    adrp    x9, k18_net_client_table
    add     x9, x9, :lo12:k18_net_client_table
    add     x13, x9, #K18_NET_CLIENT_H_LOCK
    mov     x12, #64
1:
    ldaxr   w10, [x13]
    cbz     w10, 2f
    clrex
    subs    x12, x12, #1
    b.ne    1b
    mov     x0, #1
    ret
2:
    mov     w10, #1
    stxr    w11, w10, [x13]
    cbz     w11, 3f
    subs    x12, x12, #1
    b.ne    1b
    mov     x0, #1
    ret
3:
    mov     x0, xzr
    ret

.Lclient_unlock:
    adrp    x9, k18_net_client_table
    add     x9, x9, :lo12:k18_net_client_table
    add     x9, x9, #K18_NET_CLIENT_H_LOCK
    stlr    wzr, [x9]
    ret

// Reset one reserved client. Worker service state is wholly per-client and
// starts zeroed; only immutable HTTPS site/tick configuration is inherited.
// x0 = metadata row.
.Lclient_reset_context:
    stp     x19, x30, [sp, #-32]!
    mov     x19, x0
    adrp    x9, k18_net_client_table
    add     x9, x9, :lo12:k18_net_client_table
    add     x9, x9, #K18_NET_CLIENT_ROWS
    cmp     x19, x9
    b.eq    .Lclient_reset_clear
    // Slot 1 inherits immutable HTTPS site configuration from slot zero.
    adrp    x9, k18_net_client_table
    add     x9, x9, :lo12:k18_net_client_table
    add     x9, x9, #K18_NET_CLIENT_ROWS
    ldr     x12, [x9, #K18_NET_CLIENT_R_HTTPS_STATE]
    ldr     x11, [x19, #K18_NET_CLIENT_R_HTTPS_STATE]
    ldr     x10, =HTTPS_TICK_HZ_VALUE
    add     x12, x12, x10
    add     x11, x11, x10
    mov     x13, #8
    bl      .Lclient_copy_bytes
    adrp    x9, k18_net_client_table
    add     x9, x9, :lo12:k18_net_client_table
    add     x9, x9, #K18_NET_CLIENT_ROWS
    ldr     x12, [x9, #K18_NET_CLIENT_R_HTTPS_STATE]
    ldr     x11, [x19, #K18_NET_CLIENT_R_HTTPS_STATE]
    ldr     x10, =HTTPS_SITE_DESC
    add     x12, x12, x10
    add     x11, x11, x10
    mov     x13, #K18_HTTP_SITE_DESC_BYTES
    bl      .Lclient_copy_bytes
.Lclient_reset_clear:
    ldr     x0, [x19, #K18_NET_CLIENT_R_SERVICE_STATE]
    mov     x1, #K18_NET_CLIENT_SERVICE_BYTES
    bl      .Lclient_zero_bytes
    ldr     x0, [x19, #K18_NET_CLIENT_R_HTTPS_STATE]
    ldr     x9, =HTTPS_TICK_HZ_VALUE
    mov     x1, x9
    bl      .Lclient_zero_bytes
    ldr     x0, [x19, #K18_NET_CLIENT_R_HTTPS_STATE]
    ldr     x9, =HTTPS_TICK_HZ_VALUE + 8
    add     x0, x0, x9
    str     xzr, [x0]
    ldr     x0, [x19, #K18_NET_CLIENT_R_HTTPS_STATE]
    ldr     x9, =HTTPS_SITE_DESC + K18_HTTP_SITE_DESC_BYTES
    add     x0, x0, x9
    str     xzr, [x0]
    add     x0, x0, #8
    mov     x1, #(K18_NET_CLIENT_HTTPS_BYTES - HTTPS_SITE_DESC - K18_HTTP_SITE_DESC_BYTES - 8)
    bl      .Lclient_zero_bytes
#if K18_IPV6_SERVICE
    ldr     x0, [x19, #K18_NET_CLIENT_R_IPV6_PRIVATE]
    mov     x1, #K18_NET_CLIENT_IPV6_PRIVATE_BYTES
    bl      .Lclient_zero_bytes
#endif
    ldp     x19, x30, [sp], #32
    ret

// x10=stored,x11=input,x12=length -> x0 is zero when equal.
.Lclient_compare_bytes:
    mov     x13, xzr
1:
    cmp     x13, x12
    b.hs    2f
    ldrb    w14, [x10, x13]
    ldrb    w15, [x11, x13]
    cmp     w14, w15
    b.ne    3f
    add     x13, x13, #1
    b       1b
2:  mov     x0, xzr
    ret
3:  mov     x0, #1
    ret

// x11=destination,x12=source,x13=length; IPv4 rows were zeroed first.
.Lclient_copy_bytes:
    mov     x14, xzr
1:
    cmp     x14, x13
    b.hs    2f
    ldrb    w15, [x12, x14]
    strb    w15, [x11, x14]
    add     x14, x14, #1
    b       1b
2:  ret

// x0=destination,x1=exact fixed byte count. Zero by 16-byte stores.
.Lclient_zero_bytes:
    cbz     x0, 2f
    add     x9, x0, x1
    cmp     x9, x0
    b.lo    2f
1:  cmp     x1, #16
    b.lo    2f
    stp     xzr, xzr, [x0], #16
    sub     x1, x1, #16
    b       1b
2:  cbz     x1, 4f
3:  strb    wzr, [x0], #1
    subs    x1, x1, #1
    b.ne    3b
4:  ret

.section .bss.net_client,"aw",%nobits
.balign 64
.global k18_net_client_table
k18_net_client_table:
    .zero K18_NET_CLIENT_TABLE_BYTES
.balign 16
.global k18_net_client0_service_state
k18_net_client0_service_state:
    .zero K18_NET_CLIENT_SERVICE_BYTES
.balign 16
.global k18_net_client1_service_state
k18_net_client1_service_state:
    .zero K18_NET_CLIENT_SERVICE_BYTES
.balign 16
.global k18_net_client0_https_state
k18_net_client0_https_state:
    .zero K18_NET_CLIENT_HTTPS_BYTES
.balign 16
.global k18_net_client1_https_state
k18_net_client1_https_state:
    .zero K18_NET_CLIENT_HTTPS_BYTES
#if K18_IPV6_SERVICE
.global k18_net_client1_ipv6_private
k18_net_client1_ipv6_private:
    .zero K18_NET_CLIENT_IPV6_PRIVATE_BYTES
.balign 16
.global k18_net_client0_ipv6_private
k18_net_client0_ipv6_private:
    .zero K18_NET_CLIENT_IPV6_PRIVATE_BYTES
#endif

.section .note.GNU-stack,"",%progbits
