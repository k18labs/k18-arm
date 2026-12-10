// SPDX-License-Identifier: Apache-2.0
#include "smp_worker_abi.inc"
#include "net_client_abi.inc"
#include "net_https_worker_abi.inc"

.section .text.smp_worker,"ax"
.balign 4

// Initialize only the runtime scratch. Per-client network contexts are owned
// and initialized by the caller before dispatch begins.
.global k18_smp_worker_init
.type k18_smp_worker_init,%function
k18_smp_worker_init:
    cbz     x0, .Lworker_init_argument
    tst     x0, #15
    b.ne    .Lworker_init_argument
    cmp     x1, #K18_DISPATCH_MAX_WORKERS
    b.hs    .Lworker_init_argument
    cbz     x2, .Lworker_init_argument
    cbz     x3, .Lworker_init_argument
    tst     x3, #15
    b.ne    .Lworker_init_argument
    ldr     x9, =(K18_NET_WORKER_STATE_BYTES*K18_DISPATCH_MAX_CLIENTS)
    adds    x10, x3, x9
    b.cs    .Lworker_init_argument
    adds    x11, x0, #K18_SMP_WORKER_STATE_BYTES
    b.cs    .Lworker_init_argument
    cmp     x3, x11
    b.hs    .Lworker_init_clear
    cmp     x0, x10
    b.lo    .Lworker_init_argument
.Lworker_init_clear:
    mov     x9, x0
    mov     x10, #(K18_SMP_WORKER_STATE_BYTES/8)
1:  cbz     x10, 2f
    str     xzr, [x9], #8
    subs    x10, x10, #1
    b.ne    1b
2:  ldr     x9, =K18_SMP_WORKER_MAGIC
    str     x9, [x0, #K18_SMP_WORKER_ST_MAGIC]
    mov     w9, #K18_SMP_WORKER_VERSION
    str     w9, [x0, #K18_SMP_WORKER_ST_VERSION]
    str     w1, [x0, #K18_SMP_WORKER_ST_WORKER]
    str     x2, [x0, #K18_SMP_WORKER_ST_QUEUE_GEN]
    str     x3, [x0, #K18_SMP_WORKER_ST_CONTEXTS]
    mov     x0, #K18_SMP_WORKER_DONE
    ret
.Lworker_init_argument:
    mov     x0, #K18_SMP_WORKER_FATAL
    ret
.size k18_smp_worker_init, .-k18_smp_worker_init

// One nonblocking worker turn. A pending RX lease is always completed only
// after any generated frame has been copied into this persistent runtime.
.global k18_smp_worker_step
.type k18_smp_worker_step,%function
k18_smp_worker_step:
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                  // persistent runtime state
    mov     x20, x1                  // dispatcher state
    mov     x21, x2                  // monotonic tick
    cbz     x19, .Lworker_step_fatal_unbound
    tst     x19, #15
    b.ne    .Lworker_step_fatal_unbound
    cbz     x20, .Lworker_step_fatal
    ldr     x9, [x19, #K18_SMP_WORKER_ST_MAGIC]
    ldr     x10, =K18_SMP_WORKER_MAGIC
    cmp     x9, x10
    b.ne    .Lworker_step_fatal
    ldr     w9, [x19, #K18_SMP_WORKER_ST_VERSION]
    cmp     w9, #K18_SMP_WORKER_VERSION
    b.ne    .Lworker_step_fatal
    ldr     w9, [x19, #K18_SMP_WORKER_ST_WORKER]
    cmp     w9, #K18_DISPATCH_MAX_WORKERS
    b.hs    .Lworker_step_fatal
    ldr     x9, [x19, #K18_SMP_WORKER_ST_QUEUE_GEN]
    cbz     x9, .Lworker_step_fatal
    ldr     x9, [x19, #K18_SMP_WORKER_ST_CONTEXTS]
    cbz     x9, .Lworker_step_fatal
    ldr     w9, [x19, #K18_SMP_WORKER_ST_PHASE]
    cmp     w9, #K18_SMP_WORKER_PHASE_IDLE
    b.eq    .Lworker_step_take
    cmp     w9, #K18_SMP_WORKER_PHASE_RX_RELEASE
    b.eq    .Lworker_step_release_rx
    cmp     w9, #K18_SMP_WORKER_PHASE_TX_PENDING
    b.eq    .Lworker_step_submit_tx
    cmp     w9, #K18_SMP_WORKER_PHASE_TX_PUBLISHED_RELEASE
    b.eq    .Lworker_step_release_published
    cmp     w9, #K18_SMP_WORKER_PHASE_TIMER_RELEASE
    b.eq    .Lworker_step_timer_release
    b       .Lworker_step_fatal

.Lworker_step_take:
    ldr     w1, [x19, #K18_SMP_WORKER_ST_WORKER]
    ldr     x2, [x19, #K18_SMP_WORKER_ST_QUEUE_GEN]
    mov     x0, x20
    bl      k18_smp_dispatch_take_rx
    cmp     x0, #K18_DISPATCH_EMPTY
    b.eq    .Lworker_step_idle
    // Lock contention is transient. Return promptly and let the caller
    // schedule another turn; never spin inside the worker primitive.
    cmp     x0, #K18_DISPATCH_BUSY
    b.eq    .Lworker_step_work
    cmp     x0, #K18_DISPATCH_OK
    b.ne    .Lworker_step_fatal
    // take_rx returns slab,length,slot,client_generation,client_slot.
    mov     x22, x1                  // borrowed ingress slab
    mov     x23, x2                  // input length
    mov     x24, x3                  // ingress slab slot
    mov     x25, x4                  // client generation
    mov     x26, x5                  // client slot
    cbz     x25, .Lworker_step_fatal_lease
    cmp     x26, #K18_DISPATCH_MAX_CLIENTS
    b.hs    .Lworker_step_fatal_lease
    cmp     x23, #K18_DISPATCH_FRAME_MIN
    b.lo    .Lworker_step_fatal_lease
    cmp     x23, #K18_DISPATCH_MAX_FRAME_BYTES
    b.hi    .Lworker_step_fatal_lease
    tst     x22, #1
    b.ne    .Lworker_step_fatal_lease
    ldr     x27, [x19, #K18_SMP_WORKER_ST_CONTEXTS]
    ldr     x9, =K18_NET_WORKER_STATE_BYTES
    madd    x27, x26, x9, x27         // selected per-client TCP context
    add     x28, x19, #K18_SMP_WORKER_ST_TX_FRAME
    // Reject caller configuration that aliases input, connection context,
    // or the persistent output buffer before the TCP worker mutates state.
    adds    x9, x22, x23
    b.cs    .Lworker_step_fatal_lease
    ldr     x11, =(K18_SMP_WORKER_STATE_BYTES)
    adds    x13, x19, x11
    b.cs    .Lworker_step_fatal_lease
    cmp     x22, x13
    b.hs    4f
    cmp     x19, x9
    b.lo    .Lworker_step_fatal_lease
4:
    adds    x10, x27, #K18_NET_WORKER_STATE_BYTES
    b.cs    .Lworker_step_fatal_lease
    cmp     x22, x10
    b.hs    1f
    cmp     x27, x9
    b.lo    .Lworker_step_fatal_lease
1:  ldr     x11, =K18_SMP_WORKER_MAX_FRAME
    adds    x12, x28, x11
    b.cs    .Lworker_step_fatal_lease
    cmp     x22, x12
    b.hs    2f
    cmp     x28, x9
    b.lo    .Lworker_step_fatal_lease
2:  cmp     x27, x12
    b.hs    3f
    cmp     x28, x10
    b.lo    .Lworker_step_fatal_lease
3:
    // Queue ownership does not establish current client ownership. Pin the
    // ACTIVE row before entering its mutable TCP state; draining takes the
    // same lock and cannot race this operation.
    mov     x0, x26
    mov     x1, x25
    bl      k18_net_client_context_acquire
    cmp     x0, #K18_NET_CLIENT_STALE
    b.eq    .Lworker_step_service_drop
    cbnz    x0, .Lworker_step_fatal_lease
    str     x2, [sp]
    ldr     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    orr     w9, w9, #K18_SMP_WORKER_FLAG_CLIENT_LEASE
    str     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    ldr     w9, [x19, #K18_SMP_WORKER_ST_WORKER]
    cmp     w5, w9
    b.ne    .Lworker_step_fatal_lease
    ldr     x9, [x19, #K18_SMP_WORKER_ST_QUEUE_GEN]
    cmp     x6, x9
    b.ne    .Lworker_step_fatal_lease
    cmp     x1, x27
    b.ne    .Lworker_step_fatal_lease
    // One bounded TCP/TLS operation runs under the manager pin. The wrapper
    // consumes this copied frame and returns at most one copied egress frame.
    mov     x0, x27
    ldr     x1, [sp]
    mov     x2, x22
    mov     x3, x23
    mov     x4, x21
    mov     x5, x25
    mov     x6, x28
    mov     x7, #K18_SMP_WORKER_MAX_FRAME
    bl      k18_net_https_worker_step
    mov     w27, w0                   // service result
    mov     w28, w1                   // generated length
    // Capture one terminal after-wire action against this slot's generation.
    // A reused client row cannot inherit the prior connection's close state.
    ldr     w9, [x19, #K18_SMP_WORKER_ST_TERMINAL_MAP]
    cbz     x26, .Lworker_terminal_slot0
    ldr     x10, [x19, #K18_SMP_WORKER_ST_TERMINAL_GEN1]
    cmp     x10, x25
    b.eq    .Lworker_terminal_generation_ready
    bic     w9, w9, #12
    str     w9, [x19, #K18_SMP_WORKER_ST_TERMINAL_MAP]
    str     x25, [x19, #K18_SMP_WORKER_ST_TERMINAL_GEN1]
    b       .Lworker_terminal_generation_ready
.Lworker_terminal_slot0:
    ldr     x10, [x19, #K18_SMP_WORKER_ST_TERMINAL_GEN0]
    cmp     x10, x25
    b.eq    .Lworker_terminal_generation_ready
    bic     w9, w9, #3
    str     w9, [x19, #K18_SMP_WORKER_ST_TERMINAL_MAP]
    str     x25, [x19, #K18_SMP_WORKER_ST_TERMINAL_GEN0]
.Lworker_terminal_generation_ready:
    cmp     x2, #HTTPS_AFTER_TCP_CLOSE
    b.eq    .Lworker_terminal_store
    cmp     x2, #HTTPS_AFTER_FATAL
    b.ne    .Lworker_terminal_stored
.Lworker_terminal_store:
    cbz     x26, .Lworker_terminal_store0
    ldr     w9, [x19, #K18_SMP_WORKER_ST_TERMINAL_MAP]
    bic     w9, w9, #12
    lsl     w10, w2, #2
    orr     w9, w9, w10
    str     w9, [x19, #K18_SMP_WORKER_ST_TERMINAL_MAP]
    b       .Lworker_terminal_stored
.Lworker_terminal_store0:
    ldr     w9, [x19, #K18_SMP_WORKER_ST_TERMINAL_MAP]
    bic     w9, w9, #3
    orr     w9, w9, w2
    str     w9, [x19, #K18_SMP_WORKER_ST_TERMINAL_MAP]
.Lworker_terminal_stored:
#ifdef K18_LIFECYCLE_DIAG
    cmp     x2, #HTTPS_AFTER_TCP_CLOSE
    b.ne    1f
    adr     x1, .Lworker_life_terminal_captured
    mov     x2, #(.Lworker_life_terminal_captured_end-.Lworker_life_terminal_captured)
    bl      write_qemu_line
1:
#endif
    // This entry calls the HTTPS wrapper, whose status values intentionally
    // differ from the lower-level TCP worker ABI. Decode the wrapper ABI here:
    // BUSY means the bounded TCP/TLS operation retained its state for a later
    // worker poll and is not a dispatcher failure.
    cmp     w27, #K18_HTTPS_WORKER_OK
    b.eq    .Lworker_step_service_ok
    cmp     w27, #K18_HTTPS_WORKER_BUSY
    b.ne    .Lworker_step_https_not_busy
    // BUSY may still carry the provisional TCP ACK produced before TLS
    // backpressure was observed. Preserve and submit that frame; only a BUSY
    // result with no frame is a no-output turn.
    cbz     w28, .Lworker_step_service_drop
    b       .Lworker_step_service_ok
.Lworker_step_https_not_busy:
    // A terminal context/configuration error still releases the consumed RX
    // lease, but reports FATAL after the release has been confirmed.
    ldr     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    orr     w9, w9, #K18_SMP_WORKER_FLAG_FATAL
    str     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    mov     w28, wzr
    b       .Lworker_step_save_lease
.Lworker_step_service_drop:
    mov     w28, wzr
.Lworker_step_service_ok:
    cmp     w28, #K18_DISPATCH_MAX_FRAME_BYTES
    b.hi    .Lworker_step_mark_fatal
    cbnz    w28, .Lworker_step_store_tx_len
    // Close only while the selected client lease is still held and only after
    // the lower TCP worker confirms SND_UNA==SND_NXT with no queued TX slot.
    ldr     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    tbz     w9, #1, .Lworker_step_save_lease
    cbz     x26, .Lworker_terminal_load0
    ldr     w9, [x19, #K18_SMP_WORKER_ST_TERMINAL_MAP]
    lsr     w9, w9, #2
    and     w9, w9, #3
    b       .Lworker_terminal_loaded
.Lworker_terminal_load0:
    ldr     w9, [x19, #K18_SMP_WORKER_ST_TERMINAL_MAP]
    and     w9, w9, #3
.Lworker_terminal_loaded:
    cmp     w9, #HTTPS_AFTER_TCP_CLOSE
    b.eq    .Lworker_step_close_pending
    cmp     w9, #HTTPS_AFTER_FATAL
    b.ne    .Lworker_step_save_lease
.Lworker_step_close_pending:
    ldr     x9, [x19, #K18_SMP_WORKER_ST_CONTEXTS]
    ldr     x10, =K18_NET_WORKER_STATE_BYTES
    madd    x9, x26, x10, x9
    mov     x0, x9
    mov     x1, x21
    add     x2, x19, #K18_SMP_WORKER_ST_TX_FRAME
    mov     x3, #K18_SMP_WORKER_MAX_FRAME
    bl      k18_net_service_worker_close
    cmp     x0, #K18_NET_WORKER_BUSY
    b.eq    .Lworker_step_save_lease
    cbnz    x0, .Lworker_step_mark_fatal
    cbz     x1, .Lworker_step_mark_fatal
    mov     w28, w1
    cbz     x26, .Lworker_terminal_clear0
    ldr     w9, [x19, #K18_SMP_WORKER_ST_TERMINAL_MAP]
    bic     w9, w9, #12
    str     w9, [x19, #K18_SMP_WORKER_ST_TERMINAL_MAP]
    b       .Lworker_step_store_tx_len
.Lworker_terminal_clear0:
    ldr     w9, [x19, #K18_SMP_WORKER_ST_TERMINAL_MAP]
    bic     w9, w9, #3
    str     w9, [x19, #K18_SMP_WORKER_ST_TERMINAL_MAP]
.Lworker_step_store_tx_len:
    // The service frame is now owned by runtime scratch, independent of RX.
    str     w28, [x19, #K18_SMP_WORKER_ST_TX_LEN]
.Lworker_step_save_lease:
    str     w24, [x19, #K18_SMP_WORKER_ST_RX_SLOT]
    str     w26, [x19, #K18_SMP_WORKER_ST_CLIENT]
    str     x25, [x19, #K18_SMP_WORKER_ST_CLIENT_GEN]
    mov     w9, #K18_SMP_WORKER_PHASE_RX_RELEASE
    str     w9, [x19, #K18_SMP_WORKER_ST_PHASE]
    b       .Lworker_step_release_rx
.Lworker_step_fatal_lease:
    // A successfully dequeued descriptor still owns a slab even if its
    // metadata or caller-provided context spans are invalid. Release only
    // through the dispatch lease API; report fatal after that release.
    ldr     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    orr     w9, w9, #K18_SMP_WORKER_FLAG_FATAL
    str     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    mov     w28, wzr
    b       .Lworker_step_save_lease
.Lworker_step_mark_fatal:
    ldr     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    orr     w9, w9, #K18_SMP_WORKER_FLAG_FATAL
    str     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    mov     w28, wzr
    b       .Lworker_step_save_lease

.Lworker_step_release_rx:
    // If this RX turn produced output, keep its mutable-context pin until a
    // separate egress pin has been published. That prevents a zero-ref gap.
    ldr     w9, [x19, #K18_SMP_WORKER_ST_TX_LEN]
    cbnz    w9, .Lworker_step_release_dispatch_rx
    // No output remains; release the processing pin before retiring RX.
    ldr     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    tbz     w9, #1, .Lworker_step_release_dispatch_rx
    ldr     w0, [x19, #K18_SMP_WORKER_ST_CLIENT]
    ldr     x1, [x19, #K18_SMP_WORKER_ST_CLIENT_GEN]
    bl      k18_net_client_context_release
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.eq    .Lworker_step_work
    cbnz    x0, .Lworker_step_release_client_error
    ldr     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    bic     w9, w9, #K18_SMP_WORKER_FLAG_CLIENT_LEASE
    str     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
.Lworker_step_release_dispatch_rx:
    mov     x0, x20
    ldr     w1, [x19, #K18_SMP_WORKER_ST_WORKER]
    ldr     x2, [x19, #K18_SMP_WORKER_ST_QUEUE_GEN]
    // RX_SLOT is 32-bit and FLAGS occupies the adjacent upper word.
    ldr     w3, [x19, #K18_SMP_WORKER_ST_RX_SLOT]
    ldr     x4, [x19, #K18_SMP_WORKER_ST_CLIENT_GEN]
    ldr     w7, [x19, #K18_SMP_WORKER_ST_CLIENT]
    bl      k18_smp_dispatch_complete_rx
    cmp     x0, #K18_DISPATCH_BUSY
    b.eq    .Lworker_step_work
    cbnz    x0, .Lworker_step_fatal
    ldr     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    tbnz    w9, #0, .Lworker_step_clear_fatal
    ldr     w9, [x19, #K18_SMP_WORKER_ST_TX_LEN]
    cbz     w9, .Lworker_step_clear_done
    mov     w9, #K18_SMP_WORKER_PHASE_TX_PENDING
    str     w9, [x19, #K18_SMP_WORKER_ST_PHASE]
    b       .Lworker_step_submit_tx
.Lworker_step_clear_fatal:
    bl      .Lworker_step_clear_pending
    b       .Lworker_step_fatal
.Lworker_step_clear_done:
    bl      .Lworker_step_clear_pending
    b       .Lworker_step_done

.Lworker_step_submit_tx:
    // A failed publication may have needed a deferred lease rollback because
    // the manager lock was busy. Finish that rollback before another attempt.
    ldr     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    tbz     w9, #2, .Lworker_step_acquire_tx_lease
    ldr     w0, [x19, #K18_SMP_WORKER_ST_CLIENT]
    ldr     x1, [x19, #K18_SMP_WORKER_ST_CLIENT_GEN]
    bl      k18_net_client_context_release
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.eq    .Lworker_step_work
    cbnz    x0, .Lworker_step_tx_lease_fatal
    ldr     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    bic     w9, w9, #K18_SMP_WORKER_FLAG_TX_LEASE
    str     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
.Lworker_step_acquire_tx_lease:
    // Egress owns an independent row reference from successful publication
    // until CPU0's terminal runtime result and release_tx scrub the slab.
    ldr     w0, [x19, #K18_SMP_WORKER_ST_CLIENT]
    ldr     x1, [x19, #K18_SMP_WORKER_ST_CLIENT_GEN]
    bl      k18_net_client_context_acquire
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.eq    .Lworker_step_work
    cbnz    x0, .Lworker_step_tx_context_stale
    ldr     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    orr     w9, w9, #K18_SMP_WORKER_FLAG_TX_LEASE
    str     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    mov     x0, x20
    ldr     w1, [x19, #K18_SMP_WORKER_ST_WORKER]
    ldr     x2, [x19, #K18_SMP_WORKER_ST_QUEUE_GEN]
    ldr     x3, [x19, #K18_SMP_WORKER_ST_CLIENT_GEN]
    add     x4, x19, #K18_SMP_WORKER_ST_TX_FRAME
    ldr     w5, [x19, #K18_SMP_WORKER_ST_TX_LEN]
    ldr     w6, [x19, #K18_SMP_WORKER_ST_CLIENT]
    bl      k18_smp_dispatch_submit_tx_leased
    cmp     x0, #K18_DISPATCH_FULL
    b.eq    .Lworker_step_tx_publish_rollback
    cbnz    x0, .Lworker_step_tx_publish_rollback
    // A successful descriptor now owns the independent TX row lease.
    ldr     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    bic     w9, w9, #K18_SMP_WORKER_FLAG_TX_LEASE
    str     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    // Scrub local output, then release only the worker's processing pin.
    add     x0, x19, #K18_SMP_WORKER_ST_TX_FRAME
    mov     x1, #K18_SMP_WORKER_MAX_FRAME
    bl      .Lworker_step_wipe
    mov     w9, #K18_SMP_WORKER_PHASE_TX_PUBLISHED_RELEASE
    str     w9, [x19, #K18_SMP_WORKER_ST_PHASE]
    b       .Lworker_step_release_published
.Lworker_step_tx_publish_rollback:
    mov     x26, x0                  // original submit result
    ldr     w0, [x19, #K18_SMP_WORKER_ST_CLIENT]
    ldr     x1, [x19, #K18_SMP_WORKER_ST_CLIENT_GEN]
    bl      k18_net_client_context_release
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.eq    .Lworker_step_work       // TX_LEASE records exact rollback debt
    cbnz    x0, .Lworker_step_tx_lease_fatal
    ldr     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    bic     w9, w9, #K18_SMP_WORKER_FLAG_TX_LEASE
    str     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    cmp     x26, #K18_DISPATCH_FULL
    b.eq    .Lworker_step_work
    b       .Lworker_step_fatal

.Lworker_step_tx_context_stale:
    cmp     x0, #K18_NET_CLIENT_STALE
    b.ne    .Lworker_step_tx_lease_fatal
    // Drain won before the second pin. Drop unsent output, release the RX
    // processing pin, and let the manager wait for actual TCP CLOSED.
    add     x0, x19, #K18_SMP_WORKER_ST_TX_FRAME
    mov     x1, #K18_SMP_WORKER_MAX_FRAME
    bl      .Lworker_step_wipe
    ldr     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    tbz     w9, #1, .Lworker_step_clear_done
    ldr     w0, [x19, #K18_SMP_WORKER_ST_CLIENT]
    ldr     x1, [x19, #K18_SMP_WORKER_ST_CLIENT_GEN]
    bl      k18_net_client_context_release
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.eq    .Lworker_step_work
    cbnz    x0, .Lworker_step_tx_lease_fatal
    b       .Lworker_step_clear_done

.Lworker_step_tx_lease_fatal:
    // Preserve phase and pins on uncertainty so the manager cannot reuse a
    // row while either queue publication or rollback ownership is ambiguous.
    ldr     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    orr     w9, w9, #K18_SMP_WORKER_FLAG_FATAL
    str     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    b       .Lworker_step_fatal

.Lworker_step_release_published:
    ldr     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    tbz     w9, #1, .Lworker_step_clear_done
#ifdef K18_SMP_CLIENT_TIMER_POLL
    tbz     w9, #3, 1f
    ldr     w0, [x19, #K18_SMP_WORKER_ST_CLIENT]
    ldr     x1, [x19, #K18_SMP_WORKER_ST_CLIENT_GEN]
    bl      k18_net_client_mark_draining
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.eq    .Lworker_step_work
    cbnz    x0, .Lworker_step_tx_lease_fatal
    ldr     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    bic     w9, w9, #K18_SMP_WORKER_FLAG_DRAIN_PENDING
    str     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
1:
#endif
    ldr     w0, [x19, #K18_SMP_WORKER_ST_CLIENT]
    ldr     x1, [x19, #K18_SMP_WORKER_ST_CLIENT_GEN]
    bl      k18_net_client_context_release
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.eq    .Lworker_step_work
    cbnz    x0, .Lworker_step_tx_lease_fatal
    ldr     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    bic     w9, w9, #K18_SMP_WORKER_FLAG_CLIENT_LEASE
    str     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    bl      .Lworker_step_clear_pending
    b       .Lworker_step_done

.Lworker_step_timer_release:
#ifdef K18_SMP_CLIENT_TIMER_POLL
    ldr     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    tbz     w9, #3, 1f
    ldr     w0, [x19, #K18_SMP_WORKER_ST_CLIENT]
    ldr     x1, [x19, #K18_SMP_WORKER_ST_CLIENT_GEN]
    bl      k18_net_client_mark_draining
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.eq    .Lworker_step_work
    cbnz    x0, .Lworker_step_tx_lease_fatal
    ldr     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    bic     w9, w9, #K18_SMP_WORKER_FLAG_DRAIN_PENDING
    str     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
1:
#endif
    ldr     w0, [x19, #K18_SMP_WORKER_ST_CLIENT]
    ldr     x1, [x19, #K18_SMP_WORKER_ST_CLIENT_GEN]
    bl      k18_net_client_context_release
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.eq    .Lworker_step_work
    cbnz    x0, .Lworker_step_tx_lease_fatal
#ifdef K18_SMP_CLIENT_TIMER_POLL
    ldr     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    tbnz    w9, #0, .Lworker_step_timer_released_fatal
#endif
    bl      .Lworker_step_clear_pending
    b       .Lworker_step_idle
#ifdef K18_SMP_CLIENT_TIMER_POLL
.Lworker_step_timer_released_fatal:
#ifdef K18_LIFECYCLE_DIAG
    ldr     w9, [x19, #K18_SMP_WORKER_ST_RX_SLOT]
    adrp    x10, k18_smp_worker_lifecycle_fatal_code
    add     x10, x10, :lo12:k18_smp_worker_lifecycle_fatal_code
    stlr    w9, [x10]
#endif
    bl      .Lworker_step_clear_pending
    b       .Lworker_step_fatal
#endif

.Lworker_step_idle:
#ifdef K18_SMP_CLIENT_TIMER_POLL
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      .Lworker_step_timer_poll
    cmp     x0, #K18_SMP_WORKER_WORK
    b.eq    .Lworker_step_result
    cmp     x0, #K18_SMP_WORKER_FATAL
    b.eq    .Lworker_step_result
    mov     x0, #K18_SMP_WORKER_IDLE
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    b       .Lworker_step_return
#else
    mov     x0, #K18_SMP_WORKER_IDLE
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    b       .Lworker_step_return
#endif

#ifdef K18_SMP_CLIENT_TIMER_POLL
// On every idle wake, scan the fixed two-row client table. The status and
// generation snapshot is only a hint; context_acquire rechecks both under the
// manager lock and pins the mutable TCP/TLS state before polling it.
.type .Lworker_step_timer_poll,%function
.Lworker_step_timer_poll:
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                  // runtime
    mov     x20, x1                  // dispatcher
    mov     x21, x2                  // now
    adrp    x23, k18_net_client_table
    add     x23, x23, :lo12:k18_net_client_table
    ldr     x9, [x23, #K18_NET_CLIENT_H_MAGIC]
    ldr     x10, =K18_NET_CLIENT_MAGIC
    cmp     x9, x10
    b.ne    .Lworker_timer_header_fatal
    ldr     w9, [x23, #K18_NET_CLIENT_H_VERSION]
    cmp     w9, #K18_NET_CLIENT_VERSION
    b.ne    .Lworker_timer_header_fatal
    ldr     w9, [x23, #K18_NET_CLIENT_H_COUNT]
    cmp     w9, #K18_NET_CLIENT_MAX
    b.ne    .Lworker_timer_header_fatal
    mov     x22, xzr
.Lworker_timer_scan:
    cmp     x22, #K18_NET_CLIENT_MAX
    b.hs    .Lworker_timer_idle
    add     x24, x23, #K18_NET_CLIENT_ROWS
    add     x24, x24, x22, lsl #7
    add     x9, x24, #K18_NET_CLIENT_R_STATUS
    ldar    w9, [x9]
    cmp     w9, #K18_NET_CLIENT_ACTIVE
    b.ne    .Lworker_timer_next
    ldr     x25, [x24, #K18_NET_CLIENT_R_GENERATION]
    cbz     x25, .Lworker_timer_generation_fatal
    mov     x0, x22
    mov     x1, x25
    bl      k18_net_client_context_acquire
    cmp     x0, #K18_NET_CLIENT_STALE
    b.eq    .Lworker_timer_next
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.eq    .Lworker_timer_next
    cbnz    x0, .Lworker_timer_acquire_fatal
    mov     x26, x1                  // TCP context
    mov     x24, x2                  // HTTPS context
    ldr     w9, [x19, #K18_SMP_WORKER_ST_WORKER]
    cmp     w5, w9
    b.ne    .Lworker_timer_release_skip
#ifdef K18_LIFECYCLE_DIAG
    adrp    x9, .Lworker_life_poll_once
    add     x9, x9, :lo12:.Lworker_life_poll_once
    ldar    w10, [x9]
    cbnz    w10, 1f
    mov     w10, #1
    stlr    w10, [x9]
    adr     x1, .Lworker_life_timer_poll
    mov     x2, #(.Lworker_life_timer_poll_end-.Lworker_life_timer_poll)
    bl      write_qemu_line
1:
#endif
    ldr     x9, [x19, #K18_SMP_WORKER_ST_CONTEXTS]
    ldr     x10, =K18_NET_WORKER_STATE_BYTES
    madd    x9, x22, x10, x9
    cmp     x26, x9
    b.ne    .Lworker_timer_release_fatal
    str     w22, [x19, #K18_SMP_WORKER_ST_CLIENT]
    str     x25, [x19, #K18_SMP_WORKER_ST_CLIENT_GEN]
    mov     w9, #K18_SMP_WORKER_FLAG_CLIENT_LEASE
    str     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    mov     x0, x26
    mov     x1, x24
    mov     x2, xzr                  // null frame requests a timer poll
    mov     x3, xzr
    mov     x4, x21
    mov     x5, x25
    add     x6, x19, #K18_SMP_WORKER_ST_TX_FRAME
    mov     x7, #K18_SMP_WORKER_MAX_FRAME
    bl      k18_net_https_worker_step
    stp     x0, x1, [sp, #96]
    str     x2, [sp, #112]
    // A timer poll may finish copying TLS close_notify into TCP. Retain the
    // after-wire disposition per client generation so a later ACK can queue
    // FIN only after the final TLS bytes are acknowledged.
    cmp     x2, #HTTPS_AFTER_TCP_CLOSE
    b.eq    .Lworker_timer_store_terminal
    cmp     x2, #HTTPS_AFTER_FATAL
    b.ne    .Lworker_timer_terminal_done
.Lworker_timer_store_terminal:
    ldr     w9, [x19, #K18_SMP_WORKER_ST_TERMINAL_MAP]
    cbz     x22, .Lworker_timer_terminal_slot0
    ldr     x10, [x19, #K18_SMP_WORKER_ST_TERMINAL_GEN1]
    cmp     x10, x25
    b.eq    1f
    bic     w9, w9, #12
    str     x25, [x19, #K18_SMP_WORKER_ST_TERMINAL_GEN1]
1:  bic     w9, w9, #12
    ldr     x10, [sp, #112]
    lsl     w10, w10, #2
    orr     w9, w9, w10
    str     w9, [x19, #K18_SMP_WORKER_ST_TERMINAL_MAP]
    b       .Lworker_timer_terminal_done
.Lworker_timer_terminal_slot0:
    ldr     x10, [x19, #K18_SMP_WORKER_ST_TERMINAL_GEN0]
    cmp     x10, x25
    b.eq    2f
    bic     w9, w9, #3
    str     x25, [x19, #K18_SMP_WORKER_ST_TERMINAL_GEN0]
2:  bic     w9, w9, #3
    ldr     x10, [sp, #112]
    orr     w9, w9, w10
    str     w9, [x19, #K18_SMP_WORKER_ST_TERMINAL_MAP]
.Lworker_timer_terminal_done:
    ldp     x0, x1, [sp, #96]
    cmp     x0, #K18_HTTPS_WORKER_OK
    b.eq    .Lworker_timer_maybe_close
    cmp     x0, #K18_HTTPS_WORKER_BUSY
    b.ne    .Lworker_timer_https_fatal
.Lworker_timer_maybe_close:
    // Retry the ACK-gated TCP FIN from timer polls as well as RX turns. A
    // close_notify disposition survives until SND_UNA catches SND_NXT.
    cbnz    x1, .Lworker_timer_result_ok
    cbz     x22, .Lworker_timer_close_slot0
    ldr     x9, [x19, #K18_SMP_WORKER_ST_TERMINAL_GEN1]
    cmp     x9, x25
    b.ne    .Lworker_timer_result_ok
    ldr     w9, [x19, #K18_SMP_WORKER_ST_TERMINAL_MAP]
    lsr     w9, w9, #2
    and     w9, w9, #3
    b       .Lworker_timer_close_action
.Lworker_timer_close_slot0:
    ldr     x9, [x19, #K18_SMP_WORKER_ST_TERMINAL_GEN0]
    cmp     x9, x25
    b.ne    .Lworker_timer_result_ok
    ldr     w9, [x19, #K18_SMP_WORKER_ST_TERMINAL_MAP]
    and     w9, w9, #3
.Lworker_timer_close_action:
    cmp     w9, #HTTPS_AFTER_TCP_CLOSE
    b.eq    .Lworker_timer_close_call
    cmp     w9, #HTTPS_AFTER_FATAL
    b.ne    .Lworker_timer_result_ok
.Lworker_timer_close_call:
#ifdef K18_LIFECYCLE_DIAG
    adr     x1, .Lworker_life_close_attempt
    mov     x2, #(.Lworker_life_close_attempt_end-.Lworker_life_close_attempt)
    bl      write_qemu_line
#endif
    mov     x0, x26
    mov     x1, x21
    add     x2, x19, #K18_SMP_WORKER_ST_TX_FRAME
    mov     x3, #K18_SMP_WORKER_MAX_FRAME
    bl      k18_net_service_worker_close
    cmp     x0, #K18_NET_WORKER_BUSY
    b.eq    .Lworker_timer_close_busy
    cbnz    x0, .Lworker_timer_close_status_fatal
    cbz     x1, .Lworker_timer_close_empty_fatal
#ifdef K18_LIFECYCLE_DIAG
    mov     w27, w1
    adr     x1, .Lworker_life_close_ok
    mov     x2, #(.Lworker_life_close_ok_end-.Lworker_life_close_ok)
    bl      write_qemu_line
    mov     w1, w27
#endif
    cbz     x22, .Lworker_timer_clear_terminal0
    ldr     w9, [x19, #K18_SMP_WORKER_ST_TERMINAL_MAP]
    bic     w9, w9, #12
    str     w9, [x19, #K18_SMP_WORKER_ST_TERMINAL_MAP]
    b       .Lworker_timer_result_ok
.Lworker_timer_clear_terminal0:
    ldr     w9, [x19, #K18_SMP_WORKER_ST_TERMINAL_MAP]
    bic     w9, w9, #3
    str     w9, [x19, #K18_SMP_WORKER_ST_TERMINAL_MAP]
    b       .Lworker_timer_result_ok
.Lworker_timer_close_busy:
#ifdef K18_LIFECYCLE_DIAG
    adr     x1, .Lworker_life_close_busy
    mov     x2, #(.Lworker_life_close_busy_end-.Lworker_life_close_busy)
    bl      write_qemu_line
#endif
    mov     x0, #K18_HTTPS_WORKER_OK
    mov     x1, xzr
.Lworker_timer_result_ok:
    // TCP poll can complete TIME_WAIT (or another terminal state). If no
    // frame remains, transition to DRAINING under this lease before release.
    // With output, defer the transition until the independent egress lease is
    // published so ACTIVE-only acquisition cannot block the final response.
    add     x9, x26, #K18_NET_WORKER_ST_CONN
    ldr     w10, [x9, #K18_TCP_CONN_ST_MODE]
    cmp     w10, #K18_TCP_CONN_CLOSED
    b.ne    1f
    cbnz    x1, 2f
    mov     w9, #K18_SMP_WORKER_PHASE_TIMER_RELEASE
    str     w9, [x19, #K18_SMP_WORKER_ST_PHASE]
    mov     w9, #(K18_SMP_WORKER_FLAG_CLIENT_LEASE | K18_SMP_WORKER_FLAG_DRAIN_PENDING)
    str     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    mov     x0, #K18_SMP_WORKER_WORK
    b       .Lworker_timer_return
2:  ldr     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    orr     w9, w9, #K18_SMP_WORKER_FLAG_DRAIN_PENDING
    str     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
1:
    cmp     x1, #K18_DISPATCH_MAX_FRAME_BYTES
    b.hi    .Lworker_timer_frame_length_fatal
    cbz     x1, .Lworker_timer_release_continue
    str     w1, [x19, #K18_SMP_WORKER_ST_TX_LEN]
    mov     w9, #K18_SMP_WORKER_PHASE_TX_PENDING
    str     w9, [x19, #K18_SMP_WORKER_ST_PHASE]
    mov     x0, #K18_SMP_WORKER_WORK
    b       .Lworker_timer_return
.Lworker_timer_release_fatal:
    mov     w9, #107
    b       .Lworker_timer_release_diag_fatal
.Lworker_timer_release_status_fatal:
    mov     w9, #104
    b       .Lworker_timer_diag_fatal
.Lworker_timer_https_fatal:
#ifdef K18_LIFECYCLE_DIAG
    adrp    x10, k18_smp_worker_lifecycle_https_status
    add     x10, x10, :lo12:k18_smp_worker_lifecycle_https_status
    stlr    w0, [x10]
#endif
    mov     w9, #108
    b       .Lworker_timer_release_diag_fatal
.Lworker_timer_close_status_fatal:
    mov     w9, #109
    b       .Lworker_timer_release_diag_fatal
.Lworker_timer_close_empty_fatal:
    mov     w9, #110
    b       .Lworker_timer_release_diag_fatal
.Lworker_timer_frame_length_fatal:
    mov     w9, #111
.Lworker_timer_release_diag_fatal:
    // Timer releases have no RX slot. Save the diagnostic there so a
    // later worker turn can retire the pin without rerunning TCP or TLS.
    mov     w27, w9
    str     w9, [x19, #K18_SMP_WORKER_ST_RX_SLOT]
    mov     w9, #K18_SMP_WORKER_PHASE_TIMER_RELEASE
    str     w9, [x19, #K18_SMP_WORKER_ST_PHASE]
    mov     w9, #(K18_SMP_WORKER_FLAG_CLIENT_LEASE | K18_SMP_WORKER_FLAG_FATAL)
    str     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    mov     x0, x22
    ldr     x1, [x19, #K18_SMP_WORKER_ST_CLIENT_GEN]
    bl      k18_net_client_context_release
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.eq    .Lworker_timer_work
    cbnz    x0, .Lworker_timer_release_status_fatal
    bl      .Lworker_step_clear_pending
    mov     w9, w27
    b       .Lworker_timer_diag_fatal
.Lworker_timer_release_skip:
    // A worker scans the fixed global rows but may mutate only its sticky
    // owner. Drop the speculative pin and keep scanning other rows.
    mov     x0, x22
    mov     x1, x25
    bl      k18_net_client_context_release
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.ne    1f
    str     w22, [x19, #K18_SMP_WORKER_ST_CLIENT]
    str     x25, [x19, #K18_SMP_WORKER_ST_CLIENT_GEN]
    mov     w9, #K18_SMP_WORKER_FLAG_CLIENT_LEASE
    str     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    mov     w9, #K18_SMP_WORKER_PHASE_TIMER_RELEASE
    str     w9, [x19, #K18_SMP_WORKER_ST_PHASE]
    b       .Lworker_timer_work
1:  cbnz    x0, .Lworker_timer_release_skip_fatal
    add     x22, x22, #1
    b       .Lworker_timer_scan
.Lworker_timer_release_continue:
    mov     w9, #K18_SMP_WORKER_PHASE_TIMER_RELEASE
    str     w9, [x19, #K18_SMP_WORKER_ST_PHASE]
    mov     x0, x22
    mov     x1, x25
    bl      k18_net_client_context_release
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.eq    .Lworker_timer_work
    cbnz    x0, .Lworker_timer_release_continue_fatal
    bl      .Lworker_step_clear_pending
    add     x22, x22, #1
    b       .Lworker_timer_scan
.Lworker_timer_next:
    add     x22, x22, #1
    b       .Lworker_timer_scan
.Lworker_timer_idle:
    mov     x0, #K18_SMP_WORKER_IDLE
    b       .Lworker_timer_return
.Lworker_timer_work:
    mov     x0, #K18_SMP_WORKER_WORK
    b       .Lworker_timer_return
.Lworker_timer_header_fatal:
    mov     w9, #101
    b       .Lworker_timer_diag_fatal
.Lworker_timer_generation_fatal:
    mov     w9, #102
    b       .Lworker_timer_diag_fatal
.Lworker_timer_acquire_fatal:
    mov     w9, #103
    b       .Lworker_timer_diag_fatal
.Lworker_timer_release_skip_fatal:
    mov     w9, #105
    b       .Lworker_timer_diag_fatal
.Lworker_timer_release_continue_fatal:
    mov     w9, #106
    b       .Lworker_timer_diag_fatal
.Lworker_timer_diag_fatal:
#ifdef K18_LIFECYCLE_DIAG
    adrp    x10, k18_smp_worker_lifecycle_fatal_code
    add     x10, x10, :lo12:k18_smp_worker_lifecycle_fatal_code
    stlr    w9, [x10]
#endif
    b       .Lworker_timer_fatal
.Lworker_timer_fatal:
#ifdef K18_LIFECYCLE_DIAG
    adr     x1, .Lworker_life_worker_fatal
    mov     x2, #(.Lworker_life_worker_fatal_end-.Lworker_life_worker_fatal)
    bl      write_qemu_line
#endif
    mov     x0, #K18_SMP_WORKER_FATAL
.Lworker_timer_fatal_common:
.Lworker_timer_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
#endif
.Lworker_step_work:
    mov     x0, #K18_SMP_WORKER_WORK
    b       .Lworker_step_result
.Lworker_step_done:
    mov     x0, #K18_SMP_WORKER_DONE
    b       .Lworker_step_result
.Lworker_step_fatal:
    mov     x0, #K18_SMP_WORKER_FATAL
    b       .Lworker_step_result
.Lworker_step_release_client_error:
    // An unexpected lifecycle failure after the one release attempt is
    // terminal; keep the row unavailable and still retire the RX lease.
    ldr     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    orr     w9, w9, #K18_SMP_WORKER_FLAG_FATAL
    str     w9, [x19, #K18_SMP_WORKER_ST_FLAGS]
    b       .Lworker_step_release_dispatch_rx
.Lworker_step_result:
    cmp     x0, #K18_SMP_WORKER_WORK
    b.eq    .Lworker_step_pending_result
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    b       .Lworker_step_return
.Lworker_step_pending_result:
    // Client slot is a 32-bit field at offset 20, so load it as a word to
    // avoid an unaligned 64-bit access on cores with alignment checks on.
    ldr     w1, [x19, #K18_SMP_WORKER_ST_CLIENT]
    ldr     w2, [x19, #K18_SMP_WORKER_ST_TX_LEN]
    ldr     x3, [x19, #K18_SMP_WORKER_ST_CLIENT_GEN]
    b       .Lworker_step_return
.Lworker_step_fatal_unbound:
    mov     x0, #K18_SMP_WORKER_FATAL
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
.Lworker_step_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.size k18_smp_worker_step, .-k18_smp_worker_step

#ifdef K18_LIFECYCLE_DIAG
.section .rodata.smp_worker,"a"
.Lworker_life_terminal_captured:
    .ascii "K18_LIFE_TERMINAL_CAPTURED\r\n"
.Lworker_life_terminal_captured_end:
.Lworker_life_timer_poll:
    .ascii "K18_LIFE_TIMER_POLL\r\n"
.Lworker_life_timer_poll_end:
.Lworker_life_close_attempt:
    .ascii "K18_LIFE_CLOSE_ATTEMPT\r\n"
.Lworker_life_close_attempt_end:
.Lworker_life_close_busy:
    .ascii "K18_LIFE_CLOSE_BUSY\r\n"
.Lworker_life_close_busy_end:
.Lworker_life_close_ok:
    .ascii "K18_LIFE_CLOSE_OK\r\n"
.Lworker_life_close_ok_end:
.Lworker_life_worker_fatal:
    .ascii "K18_LIFE_WORKER_FATAL\r\n"
.Lworker_life_worker_fatal_end:
.section .bss.smp_worker,"aw",%nobits
.balign 4
.global k18_smp_worker_lifecycle_fatal_code
k18_smp_worker_lifecycle_fatal_code:
    .zero 4
.global k18_smp_worker_lifecycle_https_status
k18_smp_worker_lifecycle_https_status:
    .zero 4
.Lworker_life_poll_once:
    .zero 4
.section .text.smp_worker,"ax"
#endif

.type .Lworker_step_clear_pending,%function
.Lworker_step_clear_pending:
    str     wzr, [x19, #K18_SMP_WORKER_ST_PHASE]
    str     wzr, [x19, #K18_SMP_WORKER_ST_CLIENT]
    str     wzr, [x19, #K18_SMP_WORKER_ST_RX_SLOT]
    str     wzr, [x19, #K18_SMP_WORKER_ST_FLAGS]
    str     xzr, [x19, #K18_SMP_WORKER_ST_CLIENT_GEN]
    str     wzr, [x19, #K18_SMP_WORKER_ST_TX_LEN]
    ret

.type .Lworker_step_wipe,%function
.Lworker_step_wipe:
    cbz     x1, 2f
1:  strb    wzr, [x0], #1
    subs    x1, x1, #1
    b.ne    1b
2:  ret

