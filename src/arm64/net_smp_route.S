// SPDX-License-Identifier: Apache-2.0
// CPU0-only, checksum-validated IPv4 tuple routing for copied TCP frames.
#include "net_smp_route_abi.inc"
#include "net_ip_abi.inc"
#include "net_tcp_abi.inc"

.section .text.net_smp_route,"ax"
.balign 4

.global k18_net_smp_route_ipv4
.type k18_net_smp_route_ipv4,%function
k18_net_smp_route_ipv4:
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                  // frame
    mov     x20, x1                  // frame bytes
    mov     x21, x2                  // monotonic tick
    mov     x22, x3                  // preferred worker
    mov     x23, x4                  // queue generation
    mov     x24, x5                  // immutable product tuple config
    mov     x25, x6                  // caller-owned output frame
    mov     x26, x7                  // output capacity
    str     xzr, [sp, #136]           // set after client slot publication
    // Shared route parser views are CPU0-owned. Require the exception-owner
    // binding, logical boot slot, and live MPIDR to agree with the validated
    // SMP record before parsing or writing any shared scratch.
    mrs     x9, TPIDR_EL1
    ldr     x10, =0xffff000000000000
    and     x11, x9, x10
    ldr     x10, =K18_SMP_BINDING_TAG
    cmp     x11, x10
    b.ne    .Lroute_not_cpu0
    ubfx    x11, x9, #K18_SMP_BINDING_SLOT_SHIFT, #8
    cbnz    x11, .Lroute_not_cpu0
    mrs     x10, MPIDR_EL1
    ldr     x11, =K18_MPIDR_AFFINITY_MASK
    and     x10, x10, x11
    adrp    x9, k18_smp_state
    add     x9, x9, :lo12:k18_smp_state
    ldr     x11, [x9, #K18_SMP_MAGIC_OFFSET]
    ldr     x12, =K18_SMP_MAGIC
    cmp     x11, x12
    b.ne    .Lroute_not_cpu0
    ldr     w11, [x9, #K18_SMP_VERSION_OFFSET]
    cmp     w11, #K18_SMP_VERSION
    b.ne    .Lroute_not_cpu0
    ldr     w11, [x9, #K18_SMP_BOOT_SLOT_OFFSET]
    cbnz    w11, .Lroute_not_cpu0
    ldr     x9, [x9, #K18_SMP_CPUS_OFFSET + K18_SMP_CPU_MPIDR]
    ldr     x11, =K18_MPIDR_AFFINITY_MASK
    and     x9, x9, x11
    cmp     x9, x10
    b.ne    .Lroute_not_cpu0
    cbz     x19, .Lroute_argument
    cbz     x24, .Lroute_argument
    cbz     x25, .Lroute_argument
    tst     x19, #1
    b.ne    .Lroute_argument
    tst     x24, #7
    b.ne    .Lroute_argument
    tst     x25, #7
    b.ne    .Lroute_argument
    cmp     x20, #K18_NET_WORKER_MIN_FRAME
    b.lo    .Lroute_drop
    cmp     x20, #K18_NET_WORKER_MAX_FRAME
    b.hi    .Lroute_drop
    cmp     x26, #K18_NET_WORKER_MAX_FRAME
    b.lo    .Lroute_argument
    cmp     x22, #2
    b.hs    .Lroute_argument
    cbz     x23, .Lroute_argument
    adds    x9, x19, x20
    b.cs    .Lroute_argument
    adds    x10, x24, #K18_NET_SMP_ROUTE_CONFIG_BYTES
    b.cs    .Lroute_argument
    adds    x11, x25, #K18_NET_WORKER_MAX_FRAME
    b.cs    .Lroute_argument
    // Caller spans must be pairwise disjoint. Parsers and worker state keep
    // validated views into the immutable copied frame until this turn ends.
    cmp     x19, x11
    b.hs    1f
    cmp     x25, x9
    b.lo    .Lroute_argument
1:  cmp     x19, x10
    b.hs    2f
    cmp     x24, x9
    b.lo    .Lroute_argument
2:  cmp     x24, x11
    b.hs    3f
    cmp     x25, x10
    b.lo    .Lroute_argument
3:
    // Validate the product-owned immutable listener identity and entropy
    // inputs before parsing or touching the client directory.
    ldr     x9, [x24, #K18_NET_SMP_ROUTE_CFG_MAGIC]
    ldr     x10, =K18_NET_SMP_ROUTE_CONFIG_MAGIC
    cmp     x9, x10
    b.ne    .Lroute_argument
    ldr     w9, [x24, #K18_NET_SMP_ROUTE_CFG_VERSION]
    cmp     w9, #K18_NET_SMP_ROUTE_CONFIG_VERSION
    b.ne    .Lroute_argument
    ldrh    w9, [x24, #K18_NET_SMP_ROUTE_CFG_PORT]
    cbz     w9, .Lroute_argument
    ldrh    w9, [x24, #K18_NET_SMP_ROUTE_CFG_MTU]
    cmp     w9, #68
    b.lo    .Lroute_argument
    cmp     w9, #1500
    b.hi    .Lroute_argument
    ldr     w9, [x24, #K18_NET_SMP_ROUTE_CFG_TICK_HZ]
    cbz     w9, .Lroute_argument
    ldr     x10, =K18_TCP_CONN_MAX_TICK_HZ
    cmp     x9, x10
    b.hi    .Lroute_argument
    ldr     w9, [x24, #K18_NET_SMP_ROUTE_CFG_ISS]
    cbz     w9, .Lroute_argument

    // Do not let the product config or packet/output scratch alias our
    // non-reentrant CPU0 validation workspace.
    adds    x14, x19, x20
    b.cs    .Lroute_argument
    adds    x15, x24, #K18_NET_SMP_ROUTE_CONFIG_BYTES
    b.cs    .Lroute_argument
    adds    x16, x25, #K18_NET_WORKER_MAX_FRAME
    b.cs    .Lroute_argument
    adrp    x12, __k18_net_smp_route_scratch_start
    add     x12, x12, :lo12:__k18_net_smp_route_scratch_start
    adrp    x13, __k18_net_smp_route_scratch_end
    add     x13, x13, :lo12:__k18_net_smp_route_scratch_end
    cmp     x19, x13
    b.hs    4f
    cmp     x12, x14
    b.lo    .Lroute_argument
4:  cmp     x24, x13
    b.hs    5f
    cmp     x12, x15
    b.lo    .Lroute_argument
5:  cmp     x25, x13
    b.hs    6f
    cmp     x12, x16
    b.lo    .Lroute_argument
6:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x24
    mov     x3, x25
    bl      .Lroute_disjoint_client_storage
    cbnz    x0, .Lroute_argument
    // Exact Ethernet-II IPv4 destination must match the current product
    // address. The bounded parsers validate IPv4 and TCP checksums before
    // any tuple lookup or allocation.
    ldrh    w9, [x19, #12]
    cmp     w9, #8
    b.ne    .Lroute_drop
    add     x0, x19, #14
    sub     x1, x20, #14
    adrp    x2, .Lroute_ip_view
    add     x2, x2, :lo12:.Lroute_ip_view
    bl      k18_net_ipv4_parse
    cbnz    x0, .Lroute_drop
    adrp    x27, .Lroute_ip_view
    add     x27, x27, :lo12:.Lroute_ip_view
    ldrb    w9, [x27, #K18_NET_IP_OUT_PROTOCOL]
    cmp     w9, #6
    b.ne    .Lroute_drop
    ldr     w9, [x27, #K18_NET_IP_OUT_TOTAL]
    ldrh    w10, [x24, #K18_NET_SMP_ROUTE_CFG_MTU]
    cmp     w9, w10
    b.hi    .Lroute_drop
    mov     x0, x19
    add     x1, x24, #K18_NET_SMP_ROUTE_CFG_MAC
    mov     x2, #6
    bl      .Lroute_bytes_equal
    cbnz    x0, .Lroute_drop
    add     x0, x27, #K18_NET_IP_OUT_DEST
    add     x1, x24, #K18_NET_SMP_ROUTE_CFG_IPV4
    mov     x2, #4
    bl      .Lroute_bytes_equal
    cbnz    x0, .Lroute_drop
    // Reject unspecified, loopback, multicast, and limited-broadcast peer
    // source IPs before tuple lookup or client allocation.
    add     x9, x27, #K18_NET_IP_OUT_SOURCE
    ldrb    w10, [x9]
    cbz     w10, .Lroute_drop
    cmp     w10, #127
    b.eq    .Lroute_drop
    cmp     w10, #224
    b.hs    .Lroute_drop
    ldr     w10, [x9]
    mvn     w11, wzr
    cmp     w10, w11
    b.eq    .Lroute_drop
    add     x0, x27, #K18_NET_IP_OUT_SOURCE
    add     x1, x24, #K18_NET_SMP_ROUTE_CFG_IPV4
    mov     x2, #4
    bl      .Lroute_bytes_equal
    cbz     x0, .Lroute_drop

    ldr     x10, [x27, #K18_NET_IP_OUT_PAYLOAD]
    adrp    x2, .Lroute_tcp_view
    add     x2, x2, :lo12:.Lroute_tcp_view
    mov     x0, x27
    mov     x1, x10
    bl      k18_net_tcp_parse
    cbnz    x0, .Lroute_drop
    adrp    x28, .Lroute_tcp_view
    add     x28, x28, :lo12:.Lroute_tcp_view
    ldrh    w9, [x28, #K18_TCP_OUT_SOURCE_PORT]
    cbz     w9, .Lroute_drop
    mov     w27, w9                  // peer port
    ldrh    w9, [x28, #K18_TCP_OUT_DEST_PORT]
    ldrh    w10, [x24, #K18_NET_SMP_ROUTE_CFG_PORT]
    cmp     w9, w10
    b.ne    .Lroute_drop

    // Resolve the full tuple against the configured local IPv4 identity.
    mov     x0, #K18_NET_CLIENT_IPV4
    add     x1, x24, #K18_NET_SMP_ROUTE_CFG_IPV4
    ldrh    w2, [x24, #K18_NET_SMP_ROUTE_CFG_PORT]
    add     x3, x19, #26
    mov     x4, x27
    mov     x5, xzr
    bl      k18_net_client_lookup
    cmp     x0, #K18_NET_CLIENT_OK
    b.eq    .Lroute_existing
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.eq    .Lroute_busy
    cmp     x0, #K18_NET_CLIENT_NOT_FOUND
    b.ne    .Lroute_state
    // A new slot is created only for a true bare SYN (ECE/CWR may be set).
    ldrh    w9, [x28, #K18_TCP_OUT_FLAGS]
    and     w10, w9, #K18_TCP_FLAG_SYN
    cbz     w10, .Lroute_not_found
    mov     w10, #(K18_TCP_FLAG_SYN|K18_TCP_FLAG_ECE|K18_TCP_FLAG_CWR)
    bic     w11, w9, w10
    cbnz    w11, .Lroute_not_found

    // Validate TCP state semantics using disposable storage first, so a
    // malformed but checksummed SYN cannot reserve a client generation.
    adrp    x0, .Lroute_preflight_state
    add     x0, x0, :lo12:.Lroute_preflight_state
    mov     x1, x24
    mov     x2, x19
    bl      .Lroute_configure_context
    cbnz    x0, .Lroute_worker_error
    adrp    x0, .Lroute_preflight_state
    add     x0, x0, :lo12:.Lroute_preflight_state
    mov     x1, x19
    mov     x2, x20
    mov     x3, x21
    adrp    x4, .Lroute_preflight_output
    add     x4, x4, :lo12:.Lroute_preflight_output
    mov     x5, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_step
    cbnz    x0, .Lroute_drop
    cmp     x1, #K18_TCP_FRAME_HEADER_BYTES
    b.lo    .Lroute_drop

    // Reserve once, initializing the exact product tuple and sticky owner.
    // The random ISS comes from the caller's per-CPU DRBG and is required nonzero.
    mov     x0, #K18_NET_CLIENT_IPV4
    add     x1, x24, #K18_NET_SMP_ROUTE_CFG_IPV4
    ldrh    w2, [x24, #K18_NET_SMP_ROUTE_CFG_PORT]
    add     x3, x19, #26
    mov     x4, x27
    mov     x5, x22
    mov     x6, x23
    bl      k18_net_client_acquire
    cbnz    x0, .Lroute_acquire_error
    mov     x9, #1
    str     x9, [sp, #136]
    str     x1, [sp, #96]
    str     x2, [sp, #104]
    str     x3, [sp, #112]
    str     x4, [sp, #120]
    mov     x0, x1
    mov     x1, x2
    bl      k18_net_client_context
    cbnz    x0, .Lroute_worker_error
    str     x1, [sp, #128]
    ldr     x0, [sp, #96]
    ldr     x1, [sp, #104]
    ldr     x2, [sp, #120]
    bl      k18_net_client_completion_valid
    cbnz    x0, .Lroute_worker_error
    ldr     x0, [sp, #128]
    mov     x1, x24
    mov     x2, x19
    bl      .Lroute_configure_context
    cbnz    x0, .Lroute_worker_error
    ldr     x0, [sp, #128]
    mov     x1, x19
    mov     x2, x20
    mov     x3, x21
    mov     x4, x25
    mov     x5, x26
    bl      k18_net_service_worker_step
    cbnz    x0, .Lroute_worker_error
    cmp     x1, #K18_TCP_FRAME_HEADER_BYTES
    b.lo    .Lroute_worker_error
    // Verify the returned frame is actually a SYN-ACK before publishing the
    // active route to the caller.
    ldrb    w9, [x25, #47]
    mov     w10, #(K18_TCP_FLAG_SYN|K18_TCP_FLAG_ACK)
    and     w9, w9, w10
    cmp     w9, #(K18_TCP_FLAG_SYN|K18_TCP_FLAG_ACK)
    b.ne    .Lroute_worker_error
    mov     x2, x1
    ldr     x3, [sp, #96]
    ldr     x4, [sp, #104]
    ldr     x5, [sp, #112]
    ldr     x6, [sp, #120]
    mov     x0, #K18_NET_SMP_ROUTE_OK
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    mov     x4, x5
    mov     x5, x6
    b       .Lroute_return

.Lroute_existing:
    // Existing tuple: validate both independent generations and return only
    // its sticky route. CPU0 never enters or mutates the worker TCP context.
    str     x1, [sp, #96]
    str     x2, [sp, #104]
    str     x3, [sp, #112]
    str     x4, [sp, #120]
    cmp     x4, x23
    b.ne    .Lroute_state
    mov     x0, x1
    mov     x1, x2
    mov     x2, x4
    bl      k18_net_client_completion_valid
    cbnz    x0, .Lroute_state
    mov     x0, #K18_NET_SMP_ROUTE_OK
    mov     x1, xzr
    ldr     x2, [sp, #96]
    ldr     x3, [sp, #104]
    ldr     x4, [sp, #112]
    ldr     x5, [sp, #120]
    b       .Lroute_return

.Lroute_acquire_error:
    cmp     x0, #K18_NET_CLIENT_CAPACITY
    b.eq    .Lroute_capacity
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.eq    .Lroute_busy
    b       .Lroute_state
.Lroute_argument:
    mov     x0, #K18_NET_SMP_ROUTE_ARGUMENT
    b       .Lroute_error_return
.Lroute_drop:
    mov     x0, #K18_NET_SMP_ROUTE_DROP
    b       .Lroute_error_return
.Lroute_not_found:
    mov     x0, #K18_NET_SMP_ROUTE_NOT_FOUND
    b       .Lroute_error_return
.Lroute_busy:
    mov     x0, #K18_NET_SMP_ROUTE_BUSY
    b       .Lroute_error_return
.Lroute_capacity:
    mov     x0, #K18_NET_SMP_ROUTE_CAPACITY
    b       .Lroute_error_return
.Lroute_state:
    mov     x0, #K18_NET_SMP_ROUTE_STATE
    b       .Lroute_error_return
.Lroute_worker_error:
    ldr     x9, [sp, #136]
    cbz     x9, 1f
    ldr     x0, [sp, #96]
    ldr     x1, [sp, #104]
    bl      k18_net_client_mark_draining
1:
    mov     x0, #K18_NET_SMP_ROUTE_WORKER
    b       .Lroute_error_return
.Lroute_error_return:
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, xzr
.Lroute_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret

.Lroute_not_cpu0:
    mov     x0, #K18_NET_SMP_ROUTE_CPU
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, xzr
    b       .Lroute_return
.size k18_net_smp_route_ipv4, .-k18_net_smp_route_ipv4

// x0=context,x1=config,x2=frame -> status. Reset and initialize one TCP
// context from the trusted product identity and peer tuple.
.type .Lroute_configure_context,%function
.Lroute_configure_context:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x9, #(K18_NET_WORKER_STATE_BYTES/16)
    mov     x10, x19
1:  stp     xzr, xzr, [x10], #16
    subs    x9, x9, #1
    b.ne    1b
    ldr     x9, =K18_NET_WORKER_MAGIC
    str     x9, [x19, #K18_NET_WORKER_ST_MAGIC]
    mov     w9, #K18_NET_WORKER_VERSION
    str     w9, [x19, #K18_NET_WORKER_ST_VERSION]
    mov     w9, #4
    strb    w9, [x19, #K18_NET_WORKER_ST_FAMILY]
    ldrh    w9, [x20, #K18_NET_SMP_ROUTE_CFG_PORT]
    strh    w9, [x19, #K18_NET_WORKER_ST_LOCAL_PORT]
    ldrh    w9, [x21, #34]
    rev16   w9, w9
    strh    w9, [x19, #K18_NET_WORKER_ST_PEER_PORT]
    ldrh    w9, [x20, #K18_NET_SMP_ROUTE_CFG_MTU]
    strh    w9, [x19, #K18_NET_WORKER_ST_MTU]
    ldr     w9, [x20, #K18_NET_SMP_ROUTE_CFG_TICK_HZ]
    str     w9, [x19, #K18_NET_WORKER_ST_TICK_HZ]
    ldr     w9, [x20, #K18_NET_SMP_ROUTE_CFG_ISS]
    str     w9, [x19, #K18_NET_WORKER_ST_ISS]
    add     x0, x19, #K18_NET_WORKER_ST_LOCAL_MAC
    add     x1, x20, #K18_NET_SMP_ROUTE_CFG_MAC
    mov     x2, #6
    bl      .Lroute_copy_bytes
    add     x0, x19, #K18_NET_WORKER_ST_PEER_MAC
    add     x1, x21, #6
    mov     x2, #6
    bl      .Lroute_copy_bytes
    add     x0, x19, #K18_NET_WORKER_ST_LOCAL_IP
    add     x1, x20, #K18_NET_SMP_ROUTE_CFG_IPV4
    mov     x2, #4
    bl      .Lroute_copy_bytes
    add     x0, x19, #K18_NET_WORKER_ST_PEER_IP
    add     x1, x21, #26
    mov     x2, #4
    bl      .Lroute_copy_bytes
    mov     x0, x19
    bl      k18_net_service_worker_init
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

.type .Lroute_copy_bytes,%function
.Lroute_copy_bytes:
    cbz     x2, 2f
1:  ldrb    w9, [x1], #1
    strb    w9, [x0], #1
    subs    x2, x2, #1
    b.ne    1b
2:  ret

.type .Lroute_bytes_equal,%function
.Lroute_bytes_equal:
    mov     x3, xzr
1:  cmp     x3, x2
    b.hs    2f
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    3f
    add     x3, x3, #1
    b       1b
2:  mov     x0, xzr
    ret
3:  mov     x0, #1
    ret

// Reject all caller spans that overlap client metadata or any mutable
// per-client context. In particular, acquire() wipes/reinitializes those
// contexts, so configuration cannot live in a client-owned HTTPS record.
.type .Lroute_disjoint_client_storage,%function
.Lroute_disjoint_client_storage:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    adrp    x2, k18_net_client_table
    add     x2, x2, :lo12:k18_net_client_table
    mov     x3, #K18_NET_CLIENT_TABLE_BYTES
    mov     x0, x19
    mov     x1, x20
    bl      .Lroute_span_overlap
    cbnz    x0, .Lroute_storage_overlap
    mov     x0, x21
    mov     x1, #K18_NET_SMP_ROUTE_CONFIG_BYTES
    adrp    x2, k18_net_client_table
    add     x2, x2, :lo12:k18_net_client_table
    mov     x3, #K18_NET_CLIENT_TABLE_BYTES
    bl      .Lroute_span_overlap
    cbnz    x0, .Lroute_storage_overlap
    mov     x0, x22
    mov     x1, #K18_NET_WORKER_MAX_FRAME
    adrp    x2, k18_net_client_table
    add     x2, x2, :lo12:k18_net_client_table
    mov     x3, #K18_NET_CLIENT_TABLE_BYTES
    bl      .Lroute_span_overlap
    cbnz    x0, .Lroute_storage_overlap
    mov     x23, #0
.Lroute_storage_row:
    cmp     x23, #K18_NET_CLIENT_MAX
    b.hs    .Lroute_storage_clear
    adrp    x9, k18_net_client_table
    add     x9, x9, :lo12:k18_net_client_table
    add     x9, x9, #K18_NET_CLIENT_ROWS
    add     x9, x9, x23, lsl #7
    ldr     x10, [x9, #K18_NET_CLIENT_R_SERVICE_STATE]
    mov     x11, #K18_NET_CLIENT_SERVICE_BYTES
    mov     x0, x19
    mov     x1, x20
    mov     x2, x10
    mov     x3, x11
    bl      .Lroute_span_overlap
    cbnz    x0, .Lroute_storage_overlap
    mov     x0, x21
    mov     x1, #K18_NET_SMP_ROUTE_CONFIG_BYTES
    mov     x2, x10
    mov     x3, x11
    bl      .Lroute_span_overlap
    cbnz    x0, .Lroute_storage_overlap
    mov     x0, x22
    mov     x1, #K18_NET_WORKER_MAX_FRAME
    mov     x2, x10
    mov     x3, x11
    bl      .Lroute_span_overlap
    cbnz    x0, .Lroute_storage_overlap
    ldr     x10, [x9, #K18_NET_CLIENT_R_HTTPS_STATE]
    ldr     x11, =K18_NET_CLIENT_HTTPS_BYTES
    mov     x0, x19
    mov     x1, x20
    mov     x2, x10
    mov     x3, x11
    bl      .Lroute_span_overlap
    cbnz    x0, .Lroute_storage_overlap
    mov     x0, x21
    mov     x1, #K18_NET_SMP_ROUTE_CONFIG_BYTES
    mov     x2, x10
    mov     x3, x11
    bl      .Lroute_span_overlap
    cbnz    x0, .Lroute_storage_overlap
    mov     x0, x22
    mov     x1, #K18_NET_WORKER_MAX_FRAME
    mov     x2, x10
    mov     x3, x11
    bl      .Lroute_span_overlap
    cbnz    x0, .Lroute_storage_overlap
#if K18_IPV6_SERVICE
    ldr     x10, [x9, #K18_NET_CLIENT_R_IPV6_PRIVATE]
    mov     x11, #K18_NET_CLIENT_IPV6_PRIVATE_BYTES
    mov     x0, x19
    mov     x1, x20
    mov     x2, x10
    mov     x3, x11
    bl      .Lroute_span_overlap
    cbnz    x0, .Lroute_storage_overlap
    mov     x0, x21
    mov     x1, #K18_NET_SMP_ROUTE_CONFIG_BYTES
    mov     x2, x10
    mov     x3, x11
    bl      .Lroute_span_overlap
    cbnz    x0, .Lroute_storage_overlap
    mov     x0, x22
    mov     x1, #K18_NET_WORKER_MAX_FRAME
    mov     x2, x10
    mov     x3, x11
    bl      .Lroute_span_overlap
    cbnz    x0, .Lroute_storage_overlap
    ldr     x10, [x9, #K18_NET_CLIENT_R_IPV6_CONTROL]
    ldr     x11, =K18_IPV6_CONTROL_BYTES
    mov     x0, x19
    mov     x1, x20
    mov     x2, x10
    mov     x3, x11
    bl      .Lroute_span_overlap
    cbnz    x0, .Lroute_storage_overlap
    mov     x0, x21
    mov     x1, #K18_NET_SMP_ROUTE_CONFIG_BYTES
    mov     x2, x10
    mov     x3, x11
    bl      .Lroute_span_overlap
    cbnz    x0, .Lroute_storage_overlap
    mov     x0, x22
    mov     x1, #K18_NET_WORKER_MAX_FRAME
    mov     x2, x10
    mov     x3, x11
    bl      .Lroute_span_overlap
    cbnz    x0, .Lroute_storage_overlap
#endif
    add     x23, x23, #1
    b       .Lroute_storage_row
.Lroute_storage_clear:
    mov     x0, xzr
    b       .Lroute_storage_return
.Lroute_storage_overlap:
    mov     x0, #1
.Lroute_storage_return:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

.type .Lroute_span_overlap,%function
.Lroute_span_overlap:
    adds    x4, x0, x1
    b.cs    1f
    adds    x5, x2, x3
    b.cs    1f
    cmp     x0, x5
    b.hs    2f
    cmp     x2, x4
    b.lo    1f
2:  mov     x0, xzr
    ret
1:  mov     x0, #1
    ret

.section .bss.net_smp_route,"aw",%nobits
.balign 64
.global __k18_net_smp_route_scratch_start
__k18_net_smp_route_scratch_start:
.Lroute_ip_view: .zero K18_NET_IP_OUT_BYTES
.balign 8
.Lroute_tcp_view: .zero K18_TCP_OUT_BYTES
.balign 16
.Lroute_preflight_state: .zero K18_NET_WORKER_STATE_BYTES
.balign 16
.Lroute_preflight_output: .zero K18_NET_WORKER_MAX_FRAME
.balign 64
.global __k18_net_smp_route_scratch_end
__k18_net_smp_route_scratch_end:

.section .note.GNU-stack,"",%progbits
