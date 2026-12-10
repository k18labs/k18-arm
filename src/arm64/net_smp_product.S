// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
// Candidate CPU0 bootstrap for isolated per-client SMP HTTPS ownership.
#include "net_smp_product_abi.inc"
#include "net_https_app_abi.inc"
#include "net_smp_route_abi.inc"
#include "net_smp_bridge_abi.inc"
#include "net_smp_egress_abi.inc"

.section .text.net_smp_product,"ax"
.balign 4

.global k18_net_smp_product_init
.type k18_net_smp_product_init,%function
k18_net_smp_product_init:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                  // checked monotonic tick frequency
    cbz     x19, .Lsmp_product_argument

    // Check one-shot state before any table, context, or dispatcher write.
    adrp    x22, k18_net_smp_product_state
    add     x22, x22, :lo12:k18_net_smp_product_state
    ldr     x9, [x22, #K18_NET_SMP_PRODUCT_MAGIC_OFF]
    cbnz    x9, .Lsmp_product_dispatch_error

    // Bind fixed client metadata before preparing either caller-owned HTTPS
    // state. This call publishes only static local pointers and begins no
    // network activity.
    bl      k18_net_client_table_init
    cbnz    x0, .Lsmp_product_init_error

    adrp    x0, k18_net_client0_https_state
    add     x0, x0, :lo12:k18_net_client0_https_state
    mov     x1, x19
    bl      k18_https_client_prepare_ctx
    cbnz    x0, .Lsmp_product_init_error

    adrp    x0, k18_net_client1_https_state
    add     x0, x0, :lo12:k18_net_client1_https_state
    mov     x1, x19
    bl      k18_https_client_prepare_ctx
    cbnz    x0, .Lsmp_product_init_error

    // The queue generation is independent from client generations and comes
    // from the boot CPU DRBG. Zero is reserved by every queue ABI.
    adrp    x0, k18_net_smp_product_qgen_scratch
    add     x0, x0, :lo12:k18_net_smp_product_qgen_scratch
    mov     x1, #8
    bl      k18_random_bytes
    cbnz    x0, .Lsmp_product_init_error
    adrp    x20, k18_net_smp_product_qgen_scratch
    add     x20, x20, :lo12:k18_net_smp_product_qgen_scratch
    ldr     x21, [x20]
    cbz     x21, .Lsmp_product_init_error

    adrp    x0, k18_smp_dispatch_state
    add     x0, x0, :lo12:k18_smp_dispatch_state
    mov     x1, x21
    bl      k18_smp_dispatch_init
    cbnz    x0, .Lsmp_product_dispatch_error

    // Initialization is one-shot. Never clear a published or previously
    // initialized product state and silently reuse queue generations.
    str     wzr, [x22, #K18_NET_SMP_PRODUCT_WORKERS_OFF]
    str     x21, [x22, #K18_NET_SMP_PRODUCT_QGEN_OFF]
    str     wzr, [x22, #K18_NET_SMP_PRODUCT_CLOSED_OFF]
    str     xzr, [x22, #K18_NET_SMP_PRODUCT_PAUSE_TOKEN_OFF]
    str     wzr, [x22, #K18_NET_SMP_PRODUCT_SLOT0_OFF]
    str     wzr, [x22, #K18_NET_SMP_PRODUCT_SLOT1_OFF]

    adrp    x23, k18_smp_state
    add     x23, x23, :lo12:k18_smp_state
    ldr     x9, [x23, #K18_SMP_MAGIC_OFFSET]
    ldr     x10, =K18_SMP_MAGIC
    cmp     x9, x10
    b.ne    .Lsmp_product_dispatch_error
    ldr     w9, [x23, #K18_SMP_VERSION_OFFSET]
    cmp     w9, #K18_SMP_VERSION
    b.ne    .Lsmp_product_dispatch_error
    ldr     w24, [x23, #K18_SMP_CPU_COUNT_OFFSET]
    cmp     w24, #1
    b.lo    .Lsmp_product_dispatch_error
    cmp     w24, #K18_SMP_MAX_CPUS
    b.hi    .Lsmp_product_dispatch_error

    // Build the immutable CPU0 route identity from the live, DHCP-bound
    // singleton service. The legacy service remains the authority for the
    // address, MAC, listener port, and sole RX/rearm path.
    adrp    x9, k18_net_service_state
    add     x9, x9, :lo12:k18_net_service_state
    adrp    x22, k18_net_smp_product_config
    add     x22, x22, :lo12:k18_net_smp_product_config
    ldr     x10, =K18_NET_SMP_ROUTE_CONFIG_MAGIC
    str     x10, [x22, #K18_NET_SMP_ROUTE_CFG_MAGIC]
    mov     w10, #K18_NET_SMP_ROUTE_CONFIG_VERSION
    str     w10, [x22, #K18_NET_SMP_ROUTE_CFG_VERSION]
    ldrh    w10, [x9, #K18_NET_SERVICE_ST_PORT]
    strh    w10, [x22, #K18_NET_SMP_ROUTE_CFG_PORT]
    mov     w10, #1500
    strh    w10, [x22, #K18_NET_SMP_ROUTE_CFG_MTU]
    str     w19, [x22, #K18_NET_SMP_ROUTE_CFG_TICK_HZ]
    // Nonzero placeholder satisfies route config validation. Every TCP turn
    // refreshes this field from RNDR/CTR_DRBG before tuple creation.
    mov     w10, #1
    str     w10, [x22, #K18_NET_SMP_ROUTE_CFG_ISS]
    add     x10, x9, #K18_NET_SERVICE_ST_LOCAL_MAC
    add     x11, x22, #K18_NET_SMP_ROUTE_CFG_MAC
    mov     x12, #6
1:  ldrb    w13, [x10], #1
    strb    w13, [x11], #1
    subs    x12, x12, #1
    b.ne    1b
    add     x10, x9, #K18_NET_SERVICE_ST_LOCAL_IP
    add     x11, x22, #K18_NET_SMP_ROUTE_CFG_IPV4
    mov     x12, #4
2:  ldrb    w13, [x10], #1
    strb    w13, [x11], #1
    subs    x12, x12, #1
    b.ne    2b

    // Reuse x22 as the candidate product-state base after filling config.
    adrp    x22, k18_net_smp_product_state
    add     x22, x22, :lo12:k18_net_smp_product_state

    // Assign at most two worker streams to distinct online, TLS-capable
    // secondaries. Ineligible or absent cores remain on the normal park path.
    mov     w25, #1                  // candidate CPU slot
    mov     w26, wzr                 // worker ID / count
.Lsmp_product_assign_scan:
    cmp     w25, w24
    b.hs    .Lsmp_product_assign_complete
    cmp     w26, #K18_DISPATCH_MAX_WORKERS
    b.hs    .Lsmp_product_assign_complete
    add     x9, x23, #K18_SMP_CPUS_OFFSET
    add     x9, x9, x25, lsl #7
    add     x11, x9, #K18_SMP_CPU_STATE
    ldar    w10, [x11]
    cmp     w10, #K18_SMP_CPU_ONLINE
    b.ne    .Lsmp_product_assign_next
    ldr     w10, [x9, #K18_SMP_CPU_CAPABILITIES]
    and     w10, w10, #(K18_SMP_CAP_RNDR | K18_SMP_CAP_DRBG_READY | K18_SMP_CAP_TLS)
    cmp     w10, #(K18_SMP_CAP_RNDR | K18_SMP_CAP_DRBG_READY | K18_SMP_CAP_TLS)
    b.ne    .Lsmp_product_assign_next

    mov     x0, x25
    mov     x1, x26
    mov     x2, x21
    adrp    x3, k18_net_client0_service_state
    add     x3, x3, :lo12:k18_net_client0_service_state
    adrp    x4, k18_smp_dispatch_state
    add     x4, x4, :lo12:k18_smp_dispatch_state
    bl      k18_smp_worker_assign
    cbnz    x0, .Lsmp_product_assign_error
    cbz     w26, 1f
    str     w25, [x22, #K18_NET_SMP_PRODUCT_SLOT1_OFF]
    b       2f
1:  str     w25, [x22, #K18_NET_SMP_PRODUCT_SLOT0_OFF]
2:  add     w26, w26, #1
.Lsmp_product_assign_next:
    add     w25, w25, #1
    b       .Lsmp_product_assign_scan

.Lsmp_product_assign_complete:
    str     w26, [x22, #K18_NET_SMP_PRODUCT_WORKERS_OFF]
    ldr     x9, =K18_NET_SMP_PRODUCT_MAGIC
    str     x9, [x22, #K18_NET_SMP_PRODUCT_MAGIC_OFF]
    mov     w9, #K18_NET_SMP_PRODUCT_VERSION
    str     w9, [x22, #K18_NET_SMP_PRODUCT_VERSION_OFF]
    cbz     w26, .Lsmp_product_no_workers

    // Open each assignment only after every selected context and dispatcher
    // endpoint is initialized. Any failure is terminal and leaves the caller
    // responsible for keeping routing disabled.
    mov     w25, wzr
.Lsmp_product_enable_loop:
    cmp     w25, w26
    b.hs    .Lsmp_product_success
    cbz     w25, 3f
    ldr     w0, [x22, #K18_NET_SMP_PRODUCT_SLOT1_OFF]
    b       4f
3:  ldr     w0, [x22, #K18_NET_SMP_PRODUCT_SLOT0_OFF]
4:  bl      k18_smp_worker_enable_assigned
    cbnz    x0, .Lsmp_product_enable_error
    add     w25, w25, #1
    b       .Lsmp_product_enable_loop

.Lsmp_product_success:
    mov     x0, #K18_NET_SMP_PRODUCT_OK
    mov     x1, x26
    b       .Lsmp_product_return
.Lsmp_product_no_workers:
    mov     x0, #K18_NET_SMP_PRODUCT_NO_WORKERS
    mov     x1, xzr
    b       .Lsmp_product_return
.Lsmp_product_argument:
    mov     x0, #K18_NET_SMP_PRODUCT_ARGUMENT
    mov     x1, xzr
    b       .Lsmp_product_return
.Lsmp_product_init_error:
    mov     x0, #K18_NET_SMP_PRODUCT_INIT
    mov     x1, xzr
    b       .Lsmp_product_return
.Lsmp_product_dispatch_error:
    mov     x0, #K18_NET_SMP_PRODUCT_DISPATCH
    mov     x1, xzr
    b       .Lsmp_product_return
.Lsmp_product_assign_error:
    mov     x0, #K18_NET_SMP_PRODUCT_ASSIGN
    mov     x1, xzr
    b       .Lsmp_product_return
.Lsmp_product_enable_error:
    mov     x0, #K18_NET_SMP_PRODUCT_ENABLE
    mov     x1, xzr
.Lsmp_product_return:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.size k18_net_smp_product_init, .-k18_net_smp_product_init

// Intercept one already-validated, borrowed IPv4 TCP frame. x0=frame,
// x1=length,x2=now,x3=preferred worker,x4=parsed TCP flags,
// x5=parsed TCP payload bytes -> status. This function never rearms RX; the
// existing service loop does so once after it returns.
.global k18_net_smp_product_route_borrowed
.type k18_net_smp_product_route_borrowed,%function
k18_net_smp_product_route_borrowed:
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    k18_require_cpu0 .Lsmp_route_fatal
    mov     x19, x0                  // existing CPU0 RX borrow
    mov     x20, x1
    mov     x21, x2
    mov     x26, x3                  // preferred worker from parsed TCP tuple
    mov     x27, x4                  // already-validated TCP flags
    mov     x28, x5                  // already-validated TCP payload length
    adrp    x22, k18_net_smp_product_state
    add     x22, x22, :lo12:k18_net_smp_product_state
    ldr     x9, [x22, #K18_NET_SMP_PRODUCT_MAGIC_OFF]
    ldr     x10, =K18_NET_SMP_PRODUCT_MAGIC
    cmp     x9, x10
    b.ne    .Lsmp_route_fatal
    ldr     w9, [x22, #K18_NET_SMP_PRODUCT_CLOSED_OFF]
    cbnz    w9, .Lsmp_route_drop
    ldr     w9, [x22, #K18_NET_SMP_PRODUCT_WORKERS_OFF]
    cbz     w9, .Lsmp_route_not_used
    // The retained reply owns route_frame until CPU0 retires it.
    adrp    x9, k18_net_smp_product_pending_synack_len
    add     x9, x9, :lo12:k18_net_smp_product_pending_synack_len
    ldar    x10, [x9]
    cbnz    x10, .Lsmp_route_fatal
    // DHCP may renew while the listener is running. This route identity is
    // immutable for the lifetime of any active client, so reject an address
    // or MAC change instead of emitting replies with a stale local identity.
    adrp    x24, k18_net_smp_product_config
    add     x24, x24, :lo12:k18_net_smp_product_config
    adrp    x9, k18_net_service_state
    add     x9, x9, :lo12:k18_net_service_state
    ldrh    w10, [x9, #K18_NET_SERVICE_ST_PORT]
    ldrh    w11, [x24, #K18_NET_SMP_ROUTE_CFG_PORT]
    cmp     w10, w11
    b.ne    .Lsmp_route_fatal
    add     x10, x9, #K18_NET_SERVICE_ST_LOCAL_MAC
    add     x11, x24, #K18_NET_SMP_ROUTE_CFG_MAC
    mov     x12, #6
.Lsmp_route_check_mac:
    ldrb    w13, [x10], #1
    ldrb    w14, [x11], #1
    cmp     w13, w14
    b.ne    .Lsmp_route_fatal
    subs    x12, x12, #1
    b.ne    .Lsmp_route_check_mac
    add     x10, x9, #K18_NET_SERVICE_ST_LOCAL_IP
    add     x11, x24, #K18_NET_SMP_ROUTE_CFG_IPV4
    mov     x12, #4
.Lsmp_route_check_ipv4:
    ldrb    w13, [x10], #1
    ldrb    w14, [x11], #1
    cmp     w13, w14
    b.ne    .Lsmp_route_fatal
    subs    x12, x12, #1
    b.ne    .Lsmp_route_check_ipv4
    // Established traffic needs no entropy. Generate a fresh ISN only for a
    // validated bare SYN; retransmitted SYNs still resolve to the sticky row.
    cmp     w27, #K18_TCP_FLAG_SYN
    b.ne    .Lsmp_route_have_iss
    cbnz    x28, .Lsmp_route_have_iss
    adrp    x0, k18_net_smp_product_iss_scratch
    add     x0, x0, :lo12:k18_net_smp_product_iss_scratch
    mov     x1, #4
    bl      k18_random_bytes
    cbnz    x0, .Lsmp_route_fatal
    adrp    x9, k18_net_smp_product_iss_scratch
    add     x9, x9, :lo12:k18_net_smp_product_iss_scratch
    ldr     w10, [x9]
    cbz     w10, .Lsmp_route_fatal
    adrp    x11, k18_net_smp_product_config
    add     x11, x11, :lo12:k18_net_smp_product_config
    str     w10, [x11, #K18_NET_SMP_ROUTE_CFG_ISS]
.Lsmp_route_have_iss:

    // The parsed TCP tuple supplies a bounded preferred worker. The client
    // manager retains the choice for every later frame.
    mov     x12, x26
    ldr     x23, [x22, #K18_NET_SMP_PRODUCT_QGEN_OFF]
    adrp    x25, k18_net_smp_product_route_frame
    add     x25, x25, :lo12:k18_net_smp_product_route_frame
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x12
    mov     x4, x23
    mov     x5, x24
    mov     x6, x25
    mov     x7, #K18_NET_SMP_PRODUCT_ROUTE_FRAME_BYTES
    bl      k18_net_smp_route_ipv4
    cmp     x0, #K18_NET_SMP_ROUTE_OK
    b.eq    .Lsmp_route_ok
    cmp     x0, #K18_NET_SMP_ROUTE_DROP
    b.eq    .Lsmp_route_drop
    cmp     x0, #K18_NET_SMP_ROUTE_NOT_FOUND
    b.eq    .Lsmp_route_drop
    cmp     x0, #K18_NET_SMP_ROUTE_BUSY
    b.eq    .Lsmp_route_drop
    cmp     x0, #K18_NET_SMP_ROUTE_CAPACITY
    b.eq    .Lsmp_route_drop
    b       .Lsmp_route_fatal
.Lsmp_route_ok:
    cbz     x1, .Lsmp_route_dispatch
    // New bare SYN has already initialized the per-client TCP state and
    // produced its SYN-ACK. Retain it until CPU0 runtime TX copies it.
    adrp    x9, k18_net_smp_product_pending_synack_len
    add     x9, x9, :lo12:k18_net_smp_product_pending_synack_len
    stp     x2, x3, [x9, #K18_NET_SMP_SYNACK_SLOT]
    stp     x4, x5, [x9, #K18_NET_SMP_SYNACK_WORKER]
    stlr    x1, [x9]                // publish the complete identity last
    b       .Lsmp_route_handled
.Lsmp_route_dispatch:
    mov     x0, x2
    mov     x1, x3
    mov     x2, x19
    mov     x3, x20
    bl      k18_net_smp_cpu0_dispatch_borrowed
    cmp     x0, #K18_DISPATCH_OK
    b.eq    .Lsmp_route_handled
    cmp     x0, #K18_DISPATCH_FULL
    b.eq    .Lsmp_route_handled
    cmp     x0, #K18_NET_SMP_BRIDGE_CLIENT
    b.eq    .Lsmp_route_handled
    b       .Lsmp_route_fatal
.Lsmp_route_drop:
    // Unknown tuples, invalid SYNs, and bounded capacity/queue conditions
    // are dropped at this boundary; they never fall through to singleton TCP.
.Lsmp_route_handled:
    mov     x0, #K18_NET_SMP_PRODUCT_OK
    b       .Lsmp_route_return
.Lsmp_route_not_used:
    mov     x0, #K18_NET_SMP_PRODUCT_NOT_USED
    b       .Lsmp_route_return
.Lsmp_route_fatal:
    mov     x0, #K18_NET_SMP_PRODUCT_FATAL
.Lsmp_route_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.size k18_net_smp_product_route_borrowed, .-k18_net_smp_product_route_borrowed

// Flush one CPU0-owned SYN-ACK after the singleton control-plane path has had
// first use of the sole TX descriptor. BUSY retains the same frame and pauses
// RX on the next turn so an identical SYN cannot allocate a stale second row.
.global k18_net_smp_product_flush_synack
.type k18_net_smp_product_flush_synack,%function
k18_net_smp_product_flush_synack:
    // This path calls into the runtime; preserve the caller's return address
    // so a successful SYN-ACK submission returns to the service loop once.
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    k18_require_cpu0 .Lsmp_flush_fatal
    mov     x19, x0                  // preserve tick across identity check
    adrp    x20, k18_net_smp_product_pending_synack_len
    add     x20, x20, :lo12:k18_net_smp_product_pending_synack_len
    ldar    x21, [x20]
    cbz     x21, .Lsmp_flush_ok
    adrp    x9, k18_net_smp_product_state
    add     x9, x9, :lo12:k18_net_smp_product_state
    ldr     w10, [x9, #K18_NET_SMP_PRODUCT_CLOSED_OFF]
    cbnz    w10, .Lsmp_flush_busy
    cmp     x21, #K18_TCP_FRAME_HEADER_BYTES
    b.lo    .Lsmp_flush_fatal
    cmp     x21, #K18_DISPATCH_MAX_FRAME_BYTES
    b.hi    .Lsmp_flush_fatal
    ldr     x11, [x20, #K18_NET_SMP_SYNACK_QGEN]
    cbz     x11, .Lsmp_flush_fatal
    ldr     x10, [x9, #K18_NET_SMP_PRODUCT_QGEN_OFF]
    cmp     x11, x10
    b.ne    .Lsmp_flush_fatal
#if K18_IPV6_SERVICE
    // Retire an outstanding IPv6 descriptor through its recorded owner first.
    adrp    x9, k18_net_service_ipv6_state
    add     x9, x9, :lo12:k18_net_service_ipv6_state
    ldrb    w10, [x9, #K18_NET_SERVICE_IPV6_TX_KIND]
    cbnz    w10, .Lsmp_flush_busy
#endif
    ldp     x0, x1, [x20, #K18_NET_SMP_SYNACK_SLOT]
    bl      k18_net_client_context
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.eq    .Lsmp_flush_busy
    cbnz    x0, .Lsmp_flush_fatal
    ldp     x9, x10, [x20, #K18_NET_SMP_SYNACK_WORKER]
    cmp     x5, x9
    ccmp    x6, x10, #0, eq
    b.ne    .Lsmp_flush_fatal
    adrp    x0, k18_net_runtime_state
    add     x0, x0, :lo12:k18_net_runtime_state
    adrp    x1, k18_net_smp_product_route_frame
    add     x1, x1, :lo12:k18_net_smp_product_route_frame
    mov     x2, x21
    mov     x3, x19
    bl      k18_net_runtime_tx_submit
    cmp     x0, #K18_NETRT_ERR_BUSY
    b.eq    .Lsmp_flush_busy
    cbnz    x0, .Lsmp_flush_fatal
    stp     xzr, xzr, [x20, #K18_NET_SMP_SYNACK_SLOT]
    stp     xzr, xzr, [x20, #K18_NET_SMP_SYNACK_WORKER]
    stlr    xzr, [x20]
.Lsmp_flush_ok:
    mov     x0, #K18_NET_SMP_PRODUCT_OK
    b       .Lsmp_flush_return
.Lsmp_flush_busy:
    mov     x0, #K18_NET_SMP_PRODUCT_BUSY
    b       .Lsmp_flush_return
.Lsmp_flush_fatal:
    mov     x0, #K18_NET_SMP_PRODUCT_FATAL
.Lsmp_flush_return:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.size k18_net_smp_product_flush_synack, .-k18_net_smp_product_flush_synack

// CPU0 egress scheduler: service one frame from each assigned worker. This
// bounded hook is called after the existing service/control-plane turn.
.global k18_net_smp_product_drain_tx
.type k18_net_smp_product_drain_tx,%function
k18_net_smp_product_drain_tx:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
#if K18_IPV6_SERVICE
    // Keep the shared descriptor under the IPv6 path's recorded authority
    // until net_service_ipv6 retires it on the next service turn.
    adrp    x9, k18_net_service_ipv6_state
    add     x9, x9, :lo12:k18_net_service_ipv6_state
    ldrb    w10, [x9, #K18_NET_SERVICE_IPV6_TX_KIND]
    cbnz    w10, .Lsmp_product_drain_done
#endif
    adrp    x20, k18_net_smp_product_state
    add     x20, x20, :lo12:k18_net_smp_product_state
    ldr     w21, [x20, #K18_NET_SMP_PRODUCT_WORKERS_OFF]
    mov     w22, wzr
1:  cmp     w22, w21
    b.hs    3f
    ldr     x1, [x20, #K18_NET_SMP_PRODUCT_QGEN_OFF]
    mov     x0, x22
    mov     x2, x19
    bl      k18_net_smp_cpu0_drain_tx
    cmp     x0, #K18_NET_SMP_EGRESS_OK
    b.eq    2f
    cmp     x0, #K18_NET_SMP_EGRESS_EMPTY
    b.eq    2f
    cmp     x0, #K18_NET_SMP_EGRESS_BUSY
    b.eq    2f
    b       4f
2:  add     w22, w22, #1
    b       1b
3:
.Lsmp_product_drain_done:
    mov     x0, #K18_NET_SMP_PRODUCT_OK
4:  ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.size k18_net_smp_product_drain_tx, .-k18_net_smp_product_drain_tx

#if defined(K18_SMP_PRODUCT_ROUTE_CANDIDATE) && defined(K18_SMP_WORKER_ASSIGNMENT)
// CPU0 owns the barrier and the egress consumer for both workers. Discard
// while waiting as well as after ACK: a full egress stream can otherwise
// prevent its worker from finishing the turn that returns its client lease.
.global k18_net_smp_product_pause
.type k18_net_smp_product_pause,%function
k18_net_smp_product_pause:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    str     x25, [sp, #64]
    mov     x19, x0
    bl      k18_net_smp_product_close_admission
    cbnz    x0, .Lproduct_pause_return
    bl      .Lproduct_recovery_slots
    cbnz    x0, .Lproduct_pause_return
    mov     x20, x1
    mov     x21, x2
    mov     x0, x20
    mov     x1, x19
    bl      k18_smp_worker_sched_pause_request
    cbnz    x0, .Lproduct_pause_fatal
    mov     x0, x21
    mov     x1, x19
    bl      k18_smp_worker_sched_pause_request
    cbnz    x0, .Lproduct_pause_fatal

    // Limit the wait to 100 ms and an independent fixed number of rounds
    // even if the architectural counter fails to advance.
    mrs     x22, cntfrq_el0
    mov     x9, #10
    udiv    x22, x22, x9
    cbz     x22, .Lproduct_pause_fatal
    mrs     x23, cntvct_el0
    mov     x24, #K18_NET_SMP_PRODUCT_PAUSE_MAX_ROUNDS
.Lproduct_pause_turn:
    mov     x0, x19
    bl      k18_net_smp_cpu0_retry_pin
    cbz     x0, 1f
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.ne    .Lproduct_pause_fatal
1:  mov     x25, xzr
.Lproduct_pause_discard:
    mov     x0, x25
    mov     x1, x19
    bl      k18_net_smp_cpu0_discard_tx
    cmp     x0, #K18_NET_SMP_EGRESS_BUSY
    b.hi    .Lproduct_pause_fatal
    add     x25, x25, #1
    cmp     x25, #K18_DISPATCH_MAX_WORKERS
    b.lo    .Lproduct_pause_discard

    mov     x0, x20
    mov     x1, x19
    bl      k18_smp_worker_sched_pause_poll
    cmp     x0, #K18_SMP_WORKER_PAUSE_BUSY
    b.eq    .Lproduct_pause_retry
    cbnz    x0, .Lproduct_pause_fatal
    mov     x0, x21
    mov     x1, x19
    bl      k18_smp_worker_sched_pause_poll
    cmp     x0, #K18_SMP_WORKER_PAUSE_BUSY
    b.eq    .Lproduct_pause_retry
    cbnz    x0, .Lproduct_pause_fatal

    // This independently rechecks dispatcher/slabs, the bridge pin, and
    // both client leases under the manager lock before retiring staged TX.
    mov     x0, x19
    bl      k18_net_client_prepare_abort_epoch
    cbz     x0, .Lproduct_pause_success
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.ne    .Lproduct_pause_fatal
.Lproduct_pause_retry:
    subs    x24, x24, #1
    b.eq    .Lproduct_pause_timeout
    mrs     x9, cntvct_el0
    sub     x9, x9, x23
    cmp     x9, x22
    b.hs    .Lproduct_pause_timeout
    yield
    b       .Lproduct_pause_turn
.Lproduct_pause_success:
    adrp    x9, k18_net_smp_product_state
    add     x9, x9, :lo12:k18_net_smp_product_state
    add     x9, x9, #K18_NET_SMP_PRODUCT_PAUSE_TOKEN_OFF
    stlr    x19, [x9]
    b       .Lproduct_pause_return
.Lproduct_pause_timeout:
    mov     x0, #K18_NET_SMP_PRODUCT_TIMEOUT
    b       .Lproduct_pause_return
.Lproduct_pause_fatal:
    mov     x0, #K18_NET_SMP_PRODUCT_FATAL
.Lproduct_pause_return:
    ldr     x25, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.size k18_net_smp_product_pause, .-k18_net_smp_product_pause

// Validate the strict routed product's two recorded worker slots against
// the tagged assignments. Caller has already authenticated CPU0.
.Lproduct_recovery_slots:
    adrp    x9, k18_net_smp_product_state
    add     x9, x9, :lo12:k18_net_smp_product_state
    ldr     w10, [x9, #K18_NET_SMP_PRODUCT_WORKERS_OFF]
    cmp     w10, #K18_DISPATCH_MAX_WORKERS
    b.ne    .Lproduct_bad_slots
    ldp     w1, w2, [x9, #K18_NET_SMP_PRODUCT_SLOT0_OFF]
    cbz     w1, .Lproduct_bad_slots
    cbz     w2, .Lproduct_bad_slots
    adrp    x9, k18_smp_state
    add     x9, x9, :lo12:k18_smp_state
    ldr     w10, [x9, #K18_SMP_CPU_COUNT_OFFSET]
    cmp     w10, #K18_SMP_MAX_CPUS
    b.hi    .Lproduct_bad_slots
    cmp     w1, w10
    b.hs    .Lproduct_bad_slots
    cmp     w2, w10
    b.hs    .Lproduct_bad_slots
    ldr     w11, =K18_SMP_WORKER_ASSIGN_TAG_VALUE
    add     x9, x9, #K18_SMP_CPUS_OFFSET + K18_SMP_CPU_WORKER_ASSIGN
    add     x10, x9, x1, lsl #7
    ldar    w10, [x10]
    orr     w12, w11, #1
    cmp     w10, w12
    b.ne    .Lproduct_bad_slots
    add     x10, x9, x2, lsl #7
    ldar    w10, [x10]
    orr     w12, w11, #2
    cmp     w10, w12
    b.ne    .Lproduct_bad_slots
    mov     x0, #K18_NET_SMP_PRODUCT_OK
    ret
.Lproduct_bad_slots:
    mov     x0, #K18_NET_SMP_PRODUCT_FATAL
    ret

.global k18_net_smp_product_rekey
.type k18_net_smp_product_rekey,%function
k18_net_smp_product_rekey:
    stp     x19, x30, [sp, #-16]!
    k18_require_cpu0 .Lproduct_rekey_fatal
    mov     x19, x0
    cbz     x19, .Lproduct_rekey_fatal
    cmn     x19, #1                 // fail before clearing clients on wrap
    b.eq    .Lproduct_rekey_fatal
    adrp    x9, k18_net_smp_product_state
    add     x9, x9, :lo12:k18_net_smp_product_state
    add     x9, x9, #K18_NET_SMP_PRODUCT_PAUSE_TOKEN_OFF
    ldar    x9, [x9]
    cmp     x9, x19
    b.ne    .Lproduct_rekey_fatal
    bl      k18_net_client_abort_epoch
    cbnz    x0, .Lproduct_rekey_fatal
    mov     x0, x19
    bl      k18_smp_dispatch_rekey
    cbnz    x0, .Lproduct_rekey_fatal
    ldp     x19, x30, [sp], #16
    ret
.Lproduct_rekey_fatal:
    mov     x0, #K18_NET_SMP_PRODUCT_FATAL
    mov     x1, xzr
    ldp     x19, x30, [sp], #16
    ret
.size k18_net_smp_product_rekey, .-k18_net_smp_product_rekey

.global k18_net_smp_product_resume
.type k18_net_smp_product_resume,%function
k18_net_smp_product_resume:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    k18_require_cpu0 .Lproduct_resume_fatal
    adrp    x23, k18_net_smp_product_state
    add     x23, x23, :lo12:k18_net_smp_product_state
    add     x9, x23, #K18_NET_SMP_PRODUCT_PAUSE_TOKEN_OFF
    ldar    x9, [x9]
    cmp     x9, x19
    b.ne    .Lproduct_resume_fatal
    mov     x0, x20
    bl      k18_smp_dispatch_validate_quiescent
    cbnz    x0, .Lproduct_resume_fatal
    bl      .Lproduct_recovery_slots
    cbnz    x0, .Lproduct_resume_fatal
    mov     x21, x1
    mov     x22, x2
    // Preflight both before unblocking either on a stale token or binding.
    mov     x0, x21
    mov     x1, x19
    mov     x2, x20
    bl      k18_smp_worker_sched_resume_check
    cbnz    x0, .Lproduct_resume_fatal
    mov     x0, x22
    mov     x1, x19
    mov     x2, x20
    bl      k18_smp_worker_sched_resume_check
    cbnz    x0, .Lproduct_resume_fatal
    mov     x0, x21
    mov     x1, x19
    mov     x2, x20
    bl      k18_smp_worker_sched_resume
    cbnz    x0, .Lproduct_resume_fatal
    mov     x0, x22
    mov     x1, x19
    mov     x2, x20
    bl      k18_smp_worker_sched_resume
    cbnz    x0, .Lproduct_resume_fatal
    str     xzr, [x23, #K18_NET_SMP_PRODUCT_PAUSE_TOKEN_OFF]
    adrp    x9, k18_smp_dispatch_state
    add     x9, x9, :lo12:k18_smp_dispatch_state
    add     x9, x9, #K18_DISPATCH_INGRESS_CLOSED_OFF
    stlr    wzr, [x9]
    add     x9, x23, #K18_NET_SMP_PRODUCT_CLOSED_OFF
    stlr    wzr, [x9]
    b       .Lproduct_resume_return
.Lproduct_resume_fatal:
    mov     x0, #K18_NET_SMP_PRODUCT_FATAL
.Lproduct_resume_return:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.size k18_net_smp_product_resume, .-k18_net_smp_product_resume
#endif

.section .bss.net_smp_product,"aw",%nobits
.balign 64
.global k18_net_smp_product_state
k18_net_smp_product_state:
    .zero K18_NET_SMP_PRODUCT_STATE_BYTES
.balign 16
.global k18_net_smp_product_config
k18_net_smp_product_config:
    .zero K18_NET_SMP_PRODUCT_CONFIG_BYTES
.balign 64
.global k18_net_smp_product_route_frame
k18_net_smp_product_route_frame:
    .zero K18_NET_SMP_PRODUCT_ROUTE_FRAME_BYTES
.balign 8
.global k18_net_smp_product_pending_synack_len
k18_net_smp_product_pending_synack_len:
    .zero K18_NET_SMP_SYNACK_BYTES
.balign 8
.balign 16
k18_net_smp_product_qgen_scratch:
    .zero 16
.balign 16
k18_net_smp_product_iss_scratch:
    .zero 16
