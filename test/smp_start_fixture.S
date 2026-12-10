// SPDX-License-Identifier: Apache-2.0
// Test transport and observations. Neither is part of a product manifest.
#include "smp_abi.inc"
#include "rng_abi.inc"
#ifdef K18_SMP_ASSIGN_TEST
#include "smp_worker_sched_abi.inc"
#endif
    .text
    .global k18_smp_test_transport
k18_smp_test_transport:
    ldr     x9, =0xc4000003
    cmp     x0, x9
    b.ne    .Lprobe
    adrp    x9, k18_smp_test_calls
    add     x9, x9, :lo12:k18_smp_test_calls
    ldr     w10, [x9]
    add     w10, w10, #1
    str     w10, [x9]
#if K18_SMP_START_TEST == 1
    mov     x0, #-3                       // DENIED
    ret
#elif K18_SMP_START_TEST == 2
    adr     x2, .Llate_entry
#elif K18_SMP_START_TEST == 3
    orr     x3, x3, #0xff                 // Out-of-range slot.
#elif K18_SMP_START_TEST == 4
    eor     x3, x3, #0x100                // Previous generation.
#elif K18_SMP_START_TEST == 5
    mov     x0, xzr                       // Accepted without a responding CPU.
    ret
#elif K18_SMP_START_TEST == 8
    cmp     x1, #2
    b.ne    .Lforward
    and     x3, x3, #-256
    orr     x3, x3, #1                    // Duplicate another CPU's context.
#elif K18_SMP_START_TEST == 10
    // Make the PE run before reporting a firmware error; success requires
    // both the synchronous firmware result and a valid worker publication.
    stp     x29, x30, [sp, #-16]!
    bl      k18_smp_firmware_call
    cbnz    w0, 2f
    adrp    x9, k18_smp_test_arrived
    add     x9, x9, :lo12:k18_smp_test_arrived
    mrs     x10, CNTPCT_EL0
    mrs     x11, CNTFRQ_EL0
1:  ldar    w12, [x9]
    cbnz    w12, 2f
    mrs     x12, CNTPCT_EL0
    sub     x12, x12, x10
    cmp     x12, x11
    b.lo    1b
2:  mov     w0, #-3
    ldp     x29, x30, [sp], #16
    ret
#endif
    b       .Lforward
.Lprobe:
#if K18_SMP_START_TEST == 6
    ldr     x9, =0x84000000
    cmp     x0, x9
    b.ne    .Lforward
    mov     x0, #2                        // PSCI 0.2 has no FEATURES call.
    ret
#elif K18_SMP_START_TEST == 7
    ldr     x9, =0x8400000a
    cmp     x0, x9
    b.ne    .Lforward
    mov     x0, #-1                       // CPU_ON64 not implemented.
    ret
#endif
.Lforward:
    b       k18_smp_firmware_call

#if K18_SMP_START_TEST == 2
.Llate_entry:
    msr     DAIFSet, #15
    mrs     x9, CNTPCT_EL0
    mrs     x10, CNTFRQ_EL0
1:  mrs     x11, CNTPCT_EL0
    sub     x11, x11, x9
    cmp     x11, x10
    b.lo    1b
    b       k18_smp_secondary_entry
#endif

// Test-only entropy hooks prove a mixed-capability SMP set without changing
// production feature probing or introducing a deterministic product source.
#ifdef K18_RNG_TEST
    .global k18_rng_test_feature
k18_rng_test_feature:
#if K18_SMP_START_TEST == 11
    mrs     x9, MPIDR_EL1
    ldr     x10, =K18_MPIDR_AFFINITY_MASK
    and     x9, x9, x10
    cmp     x9, #2
    cset    x0, ne
#elif K18_SMP_START_TEST == 12
    mov     x0, #0                       // CPU0 lacks FEAT_RNG: product must fail closed.
#elif K18_SMP_START_TEST == 13
    mrs     x9, MPIDR_EL1
    ldr     x10, =K18_MPIDR_AFFINITY_MASK
    and     x9, x9, x10
    cmp     x9, #2
    cset    x0, ne                       // One online secondary is TLS-ineligible.
#else
    mov     x0, #1
#endif
    ret
    .global k18_rng_test_read
k18_rng_test_read:
    mrs     x0, CNTPCT_EL0
    mrs     x9, MPIDR_EL1
    eor     x0, x0, x9
    add     x0, x0, #1
    mov     x1, #1
    ret
#endif

// Snapshot local registers on each PE, using only the test-owned row for
// the independently checked slot. x20 is the slot, x21 its production row.
    .global k18_smp_test_observe
k18_smp_test_observe:
    adrp    x9, k18_smp_test_registers
    add     x9, x9, :lo12:k18_smp_test_registers
    add     x9, x9, x20, lsl #7
    mrs     x10, MPIDR_EL1
    mrs     x11, TPIDR_EL1
    stp     x10, x11, [x9]
    mrs     x10, VBAR_EL1
    mov     x11, sp
    stp     x10, x11, [x9, #16]
    mrs     x10, TTBR0_EL1
    mrs     x11, TCR_EL1
    stp     x10, x11, [x9, #32]
    mrs     x10, MAIR_EL1
    mrs     x11, SCTLR_EL1
    stp     x10, x11, [x9, #48]
    mrs     x10, DAIF
    mrs     x11, CurrentEL
    stp     x10, x11, [x9, #64]
    sub     x11, sp, #16
    at      s1e1w, x11
    isb
    mrs     x10, PAR_EL1
    ldr     x11, [x21, #K18_SMP_CPU_EXCEPTION_ALIAS]
    at      s1e1w, x11
    isb
    mrs     x11, PAR_EL1
    stp     x10, x11, [x9, #80]
#if K18_SMP_START_TEST == 10
    cbz     x20, 1f
    adrp    x9, k18_smp_test_arrived
    add     x9, x9, :lo12:k18_smp_test_arrived
    mov     w10, #1
    stlr    w10, [x9]
1:
#endif
#if K18_SMP_START_TEST == 9
    cbz     x20, 2f
    // A late CPU that already passed physical validation must still lose
    // the final publication race to CPU0's timeout.
    add     x11, x21, #K18_SMP_CPU_STATE
1:  ldar    w10, [x11]
    cmp     w10, #K18_SMP_CPU_FAILED
    b.ne    1b
2:
#endif
    ret

    .global k18_smp_start_test_done
k18_smp_start_test_done:
    adrp    x29, k18_smp_test_result
    add     x29, x29, :lo12:k18_smp_test_result
    str     w0, [x29]
#ifdef K18_SMP_ASSIGN_TEST
    b       k18_smp_assignment_test_main
#else
#if K18_SMP_START_TEST == 12
    cmp     x0, #K18_RNG_UNSUPPORTED
    b.ne    .Lunexpected_rng_status
    str     wzr, [x29, #4]
    adr     x1, .Lrng_failclosed_marker
    mov     x2, #(.Lrng_failclosed_end - .Lrng_failclosed_marker)
    bl      write_qemu_line
    b       k18_smp_test_park
.Lunexpected_rng_status:
    str     w0, [x29, #4]
    adr     x1, .Lrng_unexpected_marker
    mov     x2, #(.Lrng_unexpected_end - .Lrng_unexpected_marker)
    bl      write_qemu_line
    b       k18_smp_test_park
#else
    adrp    x21, k18_smp_state
    add     x21, x21, :lo12:k18_smp_state
    add     x21, x21, #K18_SMP_CPUS_OFFSET
    mov     x20, xzr
    bl      k18_smp_test_observe
    bl      k18_smp_start                 // A second initiation must be rejected.
    str     w0, [x29, #4]
    adr     x1, .Lmarker
    mov     x2, #(.Lend_marker - .Lmarker)
    bl      write_qemu_line
#endif
#endif
#ifdef K18_SMP_ASSIGN_TEST
    .global k18_smp_assignment_test_main
k18_smp_assignment_test_main:
    adrp    x19, k18_smp_state
    add     x19, x19, :lo12:k18_smp_state
    adrp    x20, k18_smp_dispatch_state
    add     x20, x20, :lo12:k18_smp_dispatch_state
    mov     w22, wzr
    ldr     x9, =K18_DISPATCH_MAGIC
    str     x9, [x20, #K18_DISPATCH_MAGIC_OFF]
    mov     w9, #K18_DISPATCH_VERSION
    str     w9, [x20, #K18_DISPATCH_VERSION_OFF]
    mov     w9, #K18_DISPATCH_MAX_WORKERS
    str     w9, [x20, #K18_DISPATCH_WORKER_COUNT_OFF]
    mov     x9, #0x1234
    str     x9, [x20, #K18_DISPATCH_GENERATION_OFF]
    mov     w9, #1
    str     w9, [x20, #K18_DISPATCH_STATUS_OFF]
#if K18_SMP_ASSIGN_TEST == 2
    // Simulate corrupted shared assignment metadata. The online secondary
    // must fail closed, revoke TLS capability, and park without running work.
    add     x9, x19, #K18_SMP_CPUS_OFFSET
    add     x9, x9, #K18_SMP_CPU_BYTES
    add     x9, x9, #K18_SMP_CPU_WORKER_ASSIGN
    mov     w10, #0x1234
    stlr    w10, [x9]
    dsb     ishst
    sev
    add     x9, x19, #K18_SMP_CPUS_OFFSET + K18_SMP_CPU_BYTES + K18_SMP_CPU_STATE
    mov     w10, #0x1000000
1:  ldar    w11, [x9]
    cmp     w11, #K18_SMP_CPU_FAILED
    b.eq    2f
    subs    w10, w10, #1
    b.ne    1b
    b       k18_smp_assignment_test_fail
2:
    adr     x1, .Lassign_failure_marker
    mov     x2, #(.Lassign_failure_end-.Lassign_failure_marker)
    bl      write_qemu_line
    b       k18_smp_test_park
#elif K18_SMP_ASSIGN_TEST == 3
    // The fixture's RNDR hook removes TLS eligibility from affinity 2. The
    // assignment API must reject that still-online CPU and leave it parked.
    mov     x0, #2
    mov     x1, #0
    mov     x2, #0x1234
    adrp    x3, k18_smp_test_client_contexts
    add     x3, x3, :lo12:k18_smp_test_client_contexts
    mov     x4, x20
    bl      k18_smp_worker_assign
    cmp     x0, #K18_SMP_WORKER_ASSIGN_CAPABILITY
    b.ne    k18_smp_assignment_test_fail
    mov     x0, #1
    mov     x1, #0
    mov     x2, #0x1234
    adrp    x3, k18_smp_test_client_contexts
    add     x3, x3, :lo12:k18_smp_test_client_contexts
    mov     x4, x20
    bl      k18_smp_worker_assign
    cbnz    x0, k18_smp_assignment_test_fail
    mov     x0, #1
    bl      .Lassign_waiting_and_enable
    b       .Lassign_test_pass
#elif K18_SMP_ASSIGN_TEST == 4
    // Corrupt only the stored boot affinity with one additional valid bit.
    // The old live-ID-as-mask check accepted this subset relation; exact
    // affinity masking must reject it before scheduler initialization.
    mrs     x9, MPIDR_EL1
    ldr     x10, =K18_MPIDR_AFFINITY_MASK
    and     x9, x9, x10
    adrp    x11, k18_smp_test_original_boot_mpidr
    add     x11, x11, :lo12:k18_smp_test_original_boot_mpidr
    str     x9, [x11]
    mvn     x12, x9
    and     x12, x12, x10
    cbz     x12, k18_smp_assignment_test_fail
    rbit    x13, x12
    clz     x13, x13
    mov     x14, #1
    lsl     x14, x14, x13
    orr     x14, x14, x9
    str     x14, [x19, #K18_SMP_CPUS_OFFSET + K18_SMP_CPU_MPIDR]
    mov     x0, #1
    mov     x1, #0
    mov     x2, #0x1234
    adrp    x3, k18_smp_test_client_contexts
    add     x3, x3, :lo12:k18_smp_test_client_contexts
    mov     x4, x20
    bl      k18_smp_worker_assign
    cmp     x0, #K18_SMP_WORKER_ASSIGN_CPU
    b.ne    k18_smp_assignment_test_fail
    adrp    x9, k18_smp_test_original_boot_mpidr
    add     x9, x9, :lo12:k18_smp_test_original_boot_mpidr
    ldr     x10, [x9]
    str     x10, [x19, #K18_SMP_CPUS_OFFSET + K18_SMP_CPU_MPIDR]
    mov     x0, #1
    mov     x1, #0
    mov     x2, #0x1234
    adrp    x3, k18_smp_test_client_contexts
    add     x3, x3, :lo12:k18_smp_test_client_contexts
    mov     x4, x20
    bl      k18_smp_worker_assign
    cbnz    x0, k18_smp_assignment_test_fail
    mov     x0, #1
    bl      .Lassign_waiting_and_enable
    mov     w22, #8
    adrp    x9, k18_smp_test_secondary_assign_status
    add     x9, x9, :lo12:k18_smp_test_secondary_assign_status
    ldar    w10, [x9]
    cmp     w10, #K18_SMP_WORKER_ASSIGN_CPU
    b.ne    k18_smp_assignment_test_fail
    adrp    x9, k18_smp_test_secondary_enable_status
    add     x9, x9, :lo12:k18_smp_test_secondary_enable_status
    ldar    w10, [x9]
    mov     w22, #9
    cmp     w10, #K18_SMP_WORKER_ASSIGN_CPU
    b.ne    k18_smp_assignment_test_fail
    b       .Lassign_test_pass
#else
    ldr     w9, [x19, #K18_SMP_CPU_COUNT_OFFSET]
    cmp     w9, #1
    b.eq    .Lassign_single_cpu
    mov     w22, #10
    mov     x0, #1
    mov     x1, #0
    mov     x2, #0x1234
    adrp    x3, k18_smp_test_client_contexts
    add     x3, x3, :lo12:k18_smp_test_client_contexts
    mov     x4, x20
    bl      k18_smp_worker_assign
    cbnz    x0, k18_smp_assignment_test_fail
    ldr     w9, [x19, #K18_SMP_CPU_COUNT_OFFSET]
    cmp     w9, #4
    b.lo    .Lassign_wait_one
    // Duplicate SPSC ownership of worker zero must be rejected without
    // publishing a token for CPU2; then assign worker one to CPU2.
    mov     w22, #11
    mov     x0, #2
    mov     x1, #0
    mov     x2, #0x1234
    adrp    x3, k18_smp_test_client_contexts
    add     x3, x3, :lo12:k18_smp_test_client_contexts
    mov     x4, x20
    bl      k18_smp_worker_assign
    cmp     x0, #K18_SMP_WORKER_ASSIGN_BUSY
    b.ne    k18_smp_assignment_test_fail
    mov     w22, #12
    mov     x0, #2
    mov     x1, #1
    mov     x2, #0x1234
    adrp    x3, k18_smp_test_client_contexts
    add     x3, x3, :lo12:k18_smp_test_client_contexts
    mov     x4, x20
    bl      k18_smp_worker_assign
    cbnz    x0, k18_smp_assignment_test_fail
    mov     w22, #13
    mov     x0, #6
    bl      .Lassign_wait_mask
    adrp    x9, k18_smp_worker_sched_states
    add     x9, x9, :lo12:k18_smp_worker_sched_states
    ldr     w10, [x9, #K18_SMP_WORKER_SCHED_ENABLED]
    cbnz    w10, k18_smp_assignment_test_fail
    mov     w22, #14
    mov     x0, #1
    bl      k18_smp_worker_enable_assigned
    cbnz    x0, k18_smp_assignment_test_fail
    mov     w22, #15
    mov     x0, #2
    bl      k18_smp_worker_enable_assigned
    cbnz    x0, k18_smp_assignment_test_fail
    mov     w22, #16
    mov     x0, #6
    bl      .Lassign_wait_steps
    b       .Lassign_unassigned_check
.Lassign_wait_one:
    mov     x0, #1
    bl      .Lassign_waiting_and_enable
    ldr     w9, [x19, #K18_SMP_CPU_COUNT_OFFSET]
    cmp     w9, #2
    b.ls    .Lassign_unassigned_check
.Lassign_unassigned_check:
    // All other online CPUs must still have zero assignment metadata and no
    // worker step, proving they remain on the ordinary online park path.
    mov     w10, #3
    ldr     w11, [x19, #K18_SMP_CPU_COUNT_OFFSET]
    adrp    x12, k18_smp_test_worker_steps
    add     x12, x12, :lo12:k18_smp_test_worker_steps
3:  cmp     w10, w11
    b.hs    .Lassign_test_pass
    add     x13, x19, #K18_SMP_CPUS_OFFSET
    add     x13, x13, x10, lsl #7
    ldr     w14, [x13, #K18_SMP_CPU_WORKER_ASSIGN]
    cbnz    w14, k18_smp_assignment_test_fail
    ldr     w14, [x12, x10, lsl #2]
    cbnz    w14, k18_smp_assignment_test_fail
    add     w10, w10, #1
    b       3b
.Lassign_single_cpu:
    mov     x0, #1
    mov     x1, #0
    mov     x2, #0x1234
    adrp    x3, k18_smp_test_client_contexts
    add     x3, x3, :lo12:k18_smp_test_client_contexts
    mov     x4, x20
    bl      k18_smp_worker_assign
    cmp     x0, #K18_SMP_WORKER_ASSIGN_ARGUMENT
    b.ne    k18_smp_assignment_test_fail
    b       .Lassign_test_pass
#endif
.Lassign_waiting_and_enable:
    // x0=logical slot, worker id is slot-1 for this one-worker case.
    stp     x19, x20, [sp, #-32]!
    str     x30, [sp, #16]
    mov     w22, #3
    mov     x19, x0
    lsl     w20, w19, #0
    mov     w21, #1
    lsl     w21, w21, w20
    mov     x0, x21
    bl      .Lassign_wait_mask
    mov     w22, #4
    adrp    x9, k18_smp_worker_sched_states
    add     x9, x9, :lo12:k18_smp_worker_sched_states
    mov     x10, #K18_SMP_WORKER_SCHED_BYTES
    madd    x9, x19, x10, x9
    ldr     w10, [x9, #K18_SMP_WORKER_SCHED_ENABLED]
    cbnz    w10, k18_smp_assignment_test_fail
    mov     w22, #5
    mov     x0, x19
    bl      k18_smp_worker_enable_assigned
    cbnz    x0, k18_smp_assignment_test_fail
    mov     w22, #6
    mov     x0, x21
    bl      .Lassign_wait_steps
    ldr     x30, [sp, #16]
    ldp     x19, x20, [sp], #32
    ret
.Lassign_wait_mask:
    stp     x19, x20, [sp, #-32]!
    mov     x19, x0
    mov     w20, #0x100000
4:  adrp    x9, k18_smp_test_sched_waiting
    add     x9, x9, :lo12:k18_smp_test_sched_waiting
    ldar    w10, [x9]
    and     w10, w10, w19
    cmp     w10, w19
    b.eq    5f
    subs    w20, w20, #1
    b.ne    4b
    b       k18_smp_assignment_test_fail
5:  ldp     x19, x20, [sp], #32
    ret
.Lassign_wait_steps:
    stp     x19, x20, [sp, #-32]!
    mov     w22, #7
    mov     x19, x0
    mov     w20, #0x100000
6:  adrp    x9, k18_smp_test_worker_steps
    add     x9, x9, :lo12:k18_smp_test_worker_steps
    mov     w10, #1
    tst     w19, #2
    csel    w11, w10, wzr, ne
    tst     w19, #4
    csel    w12, w10, wzr, ne
    ldr     w13, [x9, #4]
    cbz     w11, 7f
    cbz     w13, 8f
7:  ldr     w13, [x9, #8]
    cbz     w12, 9f
    cbnz    w13, 9f
8:  subs    w20, w20, #1
    b.ne    6b
    b       k18_smp_assignment_test_fail
9:  ldp     x19, x20, [sp], #32
    ret
.Lassign_test_pass:
    adr     x1, .Lassign_pass_marker
    mov     x2, #(.Lassign_pass_end-.Lassign_pass_marker)
    bl      write_qemu_line
    b       k18_smp_test_park
k18_smp_assignment_test_fail:
    adrp    x9, k18_smp_test_assignment_failure_stage
    add     x9, x9, :lo12:k18_smp_test_assignment_failure_stage
    stlr    w22, [x9]
    cmp     w22, #3
    b.eq    .Lassign_fail_stage3
    cmp     w22, #4
    b.eq    .Lassign_fail_stage4
    cmp     w22, #5
    b.eq    .Lassign_fail_stage5
    cmp     w22, #6
    b.eq    .Lassign_fail_stage6
    cmp     w22, #7
    b.eq    .Lassign_fail_stage7
    adr     x1, .Lassign_fail_marker
    mov     x2, #(.Lassign_fail_end-.Lassign_fail_marker)
    bl      write_qemu_line
    b       k18_smp_test_park
.Lassign_fail_stage3:
    adr     x1, .Lassign_fail3_marker
    mov     x2, #(.Lassign_fail3_end-.Lassign_fail3_marker)
    bl      write_qemu_line
    b       k18_smp_test_park
.Lassign_fail_stage4:
    adr     x1, .Lassign_fail4_marker
    mov     x2, #(.Lassign_fail4_end-.Lassign_fail4_marker)
    bl      write_qemu_line
    b       k18_smp_test_park
.Lassign_fail_stage5:
    adr     x1, .Lassign_fail5_marker
    mov     x2, #(.Lassign_fail5_end-.Lassign_fail5_marker)
    bl      write_qemu_line
    b       k18_smp_test_park
.Lassign_fail_stage6:
    adr     x1, .Lassign_fail6_marker
    mov     x2, #(.Lassign_fail6_end-.Lassign_fail6_marker)
    bl      write_qemu_line
    b       k18_smp_test_park
.Lassign_fail_stage7:
    adr     x1, .Lassign_fail7_marker
    mov     x2, #(.Lassign_fail7_end-.Lassign_fail7_marker)
    bl      write_qemu_line
    b       k18_smp_test_park

// The real scheduler calls these hooks only in the assignment QEMU fixture.
// One increments a per-slot count; the other release-publishes wait evidence.
.global k18_smp_worker_init
k18_smp_worker_init:
    ldr     x9, =K18_SMP_WORKER_MAGIC
    str     x9, [x0, #K18_SMP_WORKER_ST_MAGIC]
    mov     w9, #K18_SMP_WORKER_VERSION
    str     w9, [x0, #K18_SMP_WORKER_ST_VERSION]
    str     w1, [x0, #K18_SMP_WORKER_ST_WORKER]
    str     x2, [x0, #K18_SMP_WORKER_ST_QUEUE_GEN]
    str     x3, [x0, #K18_SMP_WORKER_ST_CONTEXTS]
    mov     x0, #K18_SMP_WORKER_DONE
    ret
.global k18_smp_worker_step
k18_smp_worker_step:
    stp     x19, x20, [sp, #-32]!
    str     x30, [sp, #16]
    mov     x19, x0
    mov     x20, x1
#if K18_SMP_ASSIGN_TEST == 4
    cmp     x10, #1
    b.ne    2f
    adrp    x9, k18_smp_test_secondary_assign_status
    add     x9, x9, :lo12:k18_smp_test_secondary_assign_status
    ldar    w10, [x9]
    cbnz    w10, 2f
    mov     x0, #1
    mov     x1, #0
    mov     x2, #0x1234
    adrp    x3, k18_smp_test_client_contexts
    add     x3, x3, :lo12:k18_smp_test_client_contexts
    adrp    x4, k18_smp_dispatch_state
    add     x4, x4, :lo12:k18_smp_dispatch_state
    bl      k18_smp_worker_assign
    adrp    x9, k18_smp_test_secondary_assign_status
    add     x9, x9, :lo12:k18_smp_test_secondary_assign_status
    stlr    w0, [x9]
    mov     x0, #1
    bl      k18_smp_worker_enable_assigned
    adrp    x9, k18_smp_test_secondary_enable_status
    add     x9, x9, :lo12:k18_smp_test_secondary_enable_status
    stlr    w0, [x9]
2:
#endif
    // Publish completion only after the worker's case-specific checks have
    // stored their results; CPU0 uses this count as the bounded wait predicate.
    mrs     x9, TPIDR_EL1
    ubfx    x10, x9, #K18_SMP_BINDING_SLOT_SHIFT, #8
    adrp    x11, k18_smp_test_worker_steps
    add     x11, x11, :lo12:k18_smp_test_worker_steps
    add     x12, x11, x10, lsl #2
    ldr     w13, [x12]
    add     w13, w13, #1
    str     w13, [x12]
    mov     x0, #K18_SMP_WORKER_IDLE
    ldr     x30, [sp, #16]
    ldp     x19, x20, [sp], #32
    ret
.global k18_smp_test_sched_wait
k18_smp_test_sched_wait:
    mrs     x9, TPIDR_EL1
    ubfx    x10, x9, #K18_SMP_BINDING_SLOT_SHIFT, #8
    mov     w11, #1
    lsl     w11, w11, w10
    adrp    x12, k18_smp_test_sched_waiting
    add     x12, x12, :lo12:k18_smp_test_sched_waiting
1:  ldaxr   w13, [x12]
    orr     w14, w13, w11
    stlxr   w15, w14, [x12]
    cbnz    w15, 1b
    ret
.global k18_smp_dispatch_submit_rx
k18_smp_dispatch_submit_rx:
.global k18_smp_dispatch_release_tx
k18_smp_dispatch_release_tx:
.global k18_smp_dispatch_submit_tx
k18_smp_dispatch_submit_tx:
    mov     x0, #K18_DISPATCH_OK
    ret
#endif
    .global k18_smp_test_park
k18_smp_test_park:
    wfe
    b       k18_smp_test_park
.Lmarker:
    .ascii "K18 SMP startup fixture done\r\n"
.Lend_marker:
#if K18_SMP_START_TEST == 12
.Lrng_failclosed_marker:
    .ascii "K18 SMP CPU0 RNG fail closed\r\n"
.Lrng_failclosed_end:
.Lrng_unexpected_marker:
    .ascii "K18 SMP CPU0 RNG unexpected status\r\n"
.Lrng_unexpected_end:
#endif
#ifdef K18_SMP_ASSIGN_TEST
.Lassign_pass_marker:
    .ascii "K18 SMP worker assignment pass\r\n"
.Lassign_pass_end:
.Lassign_fail_marker:
    .ascii "K18 SMP worker assignment fail\r\n"
.Lassign_fail_end:
 .Lassign_fail3_marker:
    .ascii "K18 SMP worker assignment fail 3\r\n"
.Lassign_fail3_end:
.Lassign_fail4_marker:
    .ascii "K18 SMP worker assignment fail 4\r\n"
.Lassign_fail4_end:
.Lassign_fail5_marker:
    .ascii "K18 SMP worker assignment fail 5\r\n"
.Lassign_fail5_end:
.Lassign_fail6_marker:
    .ascii "K18 SMP worker assignment fail 6\r\n"
.Lassign_fail6_end:
.Lassign_fail7_marker:
    .ascii "K18 SMP worker assignment fail 7\r\n"
.Lassign_fail7_end:
.Lassign_failure_marker:
    .ascii "K18 SMP worker failure parked\r\n"
.Lassign_failure_end:
#endif
    .section .bss,"aw",%nobits
    .balign 128
    .global k18_smp_test_registers
k18_smp_test_registers:
    .zero 128 * K18_SMP_MAX_CPUS
    .global k18_smp_test_result
k18_smp_test_result:
    .zero 8
    .global k18_smp_test_calls
k18_smp_test_calls:
    .zero 4
#if K18_SMP_START_TEST == 10
k18_smp_test_arrived:
    .zero 4
#endif
#ifdef K18_SMP_ASSIGN_TEST
    .balign 64
    .global k18_smp_dispatch_state
k18_smp_dispatch_state:
    .zero K18_DISPATCH_HEADER_BYTES
    .balign 16
k18_smp_test_client_contexts:
    .zero (K18_NET_WORKER_STATE_BYTES*K18_DISPATCH_MAX_CLIENTS)
    .balign 16
k18_smp_test_sched_waiting:
    .zero 4
    .balign 16
k18_smp_test_worker_steps:
    .zero (4*K18_SMP_MAX_CPUS)
k18_smp_test_assignment_failure_stage:
    .zero 4
#if K18_SMP_ASSIGN_TEST == 4
    .balign 16
k18_smp_test_original_boot_mpidr:
    .zero 8
k18_smp_test_secondary_assign_status:
    .zero 4
k18_smp_test_secondary_enable_status:
    .zero 4
#endif
#endif
    .section .note.GNU-stack,"",%progbits
