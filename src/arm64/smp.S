// SPDX-License-Identifier: Apache-2.0
// Product SMP bootstrap. Product manifests opt in only after platform and
// isolated startup acceptance; test fixtures use an injected PSCI transport.
#ifdef K18_SMP_STARTUP
#include "boot_abi.inc"
#include "phase2_platform_abi.inc"
#include "phase2_mmu_abi.inc"
#include "smp_abi.inc"
#ifdef K18_SMP_WORKER_ASSIGNMENT
#include "smp_worker_sched_abi.inc"
#endif

.equ PSCI_VERSION,     0x84000000
.equ PSCI_FEATURES,    0x8400000a
.equ PSCI_CPU_ON64,    0xc4000003

    .text
    .balign 4
// CPU0 only, after clock validation and activation of the finalized tables.
// Return zero when prepared CPUs have been considered, including unavailable
// workers. Invalid shared configuration rejects the run before networking.
    .global k18_smp_start
    .type k18_smp_start,%function
k18_smp_start:
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    adrp    x19, k18_smp_state
    add     x19, x19, :lo12:k18_smp_state
    ldar    x9, [x19]
    ldr     x10, =K18_SMP_MAGIC
    cmp     x9, x10
    b.ne    .Lreject
    ldp     w9, w10, [x19, #K18_SMP_VERSION_OFFSET]
    cmp     w9, #K18_SMP_VERSION
    ccmp    w10, #0, #0, eq
    b.ne    .Lreject
    ldp     w20, w9, [x19, #K18_SMP_CPU_COUNT_OFFSET]
    cbnz    w9, .Lreject
    sub     w10, w20, #1
    cmp     w10, #(K18_SMP_MAX_CPUS-1)
    b.hi    .Lreject
    add     x21, x19, #K18_SMP_CPUS_OFFSET
    mrs     x9, MPIDR_EL1
    ldr     x10, =K18_MPIDR_AFFINITY_MASK
    and     x9, x9, x10
    ldr     x10, [x21, #K18_SMP_CPU_MPIDR]
    cmp     x9, x10
    b.ne    .Lreject
    ldr     x10, =K18_SMP_BINDING_TAG
    orr     x9, x9, x10
    mrs     x10, TPIDR_EL1
    cmp     x9, x10
    b.ne    .Lreject
    ldr     w9, [x21, #K18_SMP_CPU_FLAGS]
    cmp     w9, #K18_SMP_CPU_FLAG_BOOT
    b.ne    .Lreject
    ldr     w9, [x21, #K18_SMP_CPU_STATE]
    cmp     w9, #K18_SMP_CPU_PREPARED
    b.ne    .Lreject
    ldr     x9, [x19, #K18_SMP_START_GENERATION]
    cbnz    x9, .Lreject                // No second attempt or slot reuse.
    bl      k18_clock_read
    lsl     x23, x0, #8
    orr     x23, x23, #(1 << 63)        // Nonzero, low byte reserved for slot.
    str     x23, [x19, #K18_SMP_START_GENERATION]
    add     x10, x21, #K18_SMP_CPU_STATE
    mov     w9, #K18_SMP_CPU_ONLINE
    stlr    w9, [x10]
#ifdef K18_SMP_RNG_STARTUP
    // CPU0 owns the original network service state and is TLS-capable only
    // after its own RNDR health test and CTR_DRBG initialization succeed.
    bl      k18_rng_init
    cbnz    x0, .Lboot_rng_unavailable
    ldr     w9, [x21, #K18_SMP_CPU_CAPABILITIES]
    orr     w9, w9, #(K18_SMP_CAP_RNDR | K18_SMP_CAP_DRBG_READY | K18_SMP_CAP_TLS)
    str     w9, [x21, #K18_SMP_CPU_CAPABILITIES]
    b       .Lboot_rng_done
.Lboot_rng_unavailable:
    // CPU0 is the network/device owner. Without healthy local entropy the
    // product cannot safely expose TLS, so fail startup before networking.
    mov     x23, x0
    str     wzr, [x21, #K18_SMP_CPU_CAPABILITIES]
    mov     x0, xzr
    bl      k18_rng_clear_slot
    mov     x0, x23
    b       .Lstart_return
.Lboot_rng_done:
#endif
    cmp     w20, #1
    b.eq    .Lsuccess

    adrp    x11, k18_mmu_output
    add     x11, x11, :lo12:k18_mmu_output
    ldp     x9, x10, [x11, #K18_MMU_OUT_TTBR0]
    mrs     x12, TTBR0_EL1
    cmp     x9, x12
    mrs     x12, TCR_EL1
    ccmp    x10, x12, #0, eq
    b.ne    .Lreject
    ldr     x9, [x11, #K18_MMU_OUT_MAIR]
    mrs     x10, MAIR_EL1
    cmp     x9, x10
    b.ne    .Lreject
    mov     x0, x11
    mov     x1, #K18_MMU_OUT_BYTES
    bl      .Lclean_range

    // The platform ABI contains a single enabled, validated PSCI provider.
    adrp    x27, k18_platform_output
    add     x27, x27, :lo12:k18_platform_output
    ldr     x9, [x27, #K18_PLATFORM_OUT_MAGIC]
    ldr     x10, =K18_PLATFORM_MAGIC
    cmp     x9, x10
    b.ne    .Lreject
    ldp     w9, w10, [x27, #K18_PLATFORM_OUT_VERSION]
    cmp     w9, #K18_PLATFORM_ABI_VERSION
    ccmp    w10, #0, #0, eq
    b.ne    .Lreject
    add     x27, x27, #K18_PLATFORM_OUT_SMP_OFFSET
    ldr     w9, [x27, #K18_PLATFORM_SMP_CPU_COUNT]
    cmp     w9, w20
    b.ne    .Lreject
    ldr     w9, [x27, #K18_PLATFORM_SMP_BOOT_INDEX]
    cmp     w9, w20
    b.hs    .Lreject
    ldr     w22, [x27, #K18_PLATFORM_SMP_FLAGS]
    cmp     w22, #11                     // PSCI + SMC + boot affinity.
    ccmp    w22, #13, #4, ne             // PSCI + HVC + boot affinity.
    b.ne    .Lreject
    ldr     x0, =PSCI_VERSION
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    mov     w4, w22
    bl      .Lcall_psci
    str     w0, [x19, #K18_SMP_START_VERSION]
    lsr     w9, w0, #16
    cmp     w9, #1                       // This policy requires PSCI_FEATURES (1.x).
    b.ne    .Lreject
    ldr     x0, =PSCI_FEATURES
    ldr     x1, =PSCI_CPU_ON64
    mov     x2, xzr
    mov     x3, xzr
    mov     w4, w22
    bl      .Lcall_psci
    cbnz    w0, .Lreject                 // No feature flags defined for CPU_ON.
    bl      k18_clock_frequency
    lsr     x24, x0, #1                  // 500 ms per worker; frequency already validated.
    mov     w25, #1
.Lsetup_slot:
    add     x21, x21, #K18_SMP_CPU_BYTES
    add     x26, x21, #K18_SMP_CPU_STATE
    ldar    w9, [x26]
    cmp     w9, #K18_SMP_CPU_PREPARED
    b.ne    .Lreject
    ldr     w9, [x21, #K18_SMP_CPU_FLAGS]
    cbnz    w9, .Lreject
    // Reconcile the private slot with the original, boot-row-reordered FDT.
    sub     w9, w25, #1
    ldr     w10, [x27, #K18_PLATFORM_SMP_BOOT_INDEX]
    cmp     w9, w10
    cinc    w9, w9, hs
    add     x10, x27, #K18_PLATFORM_SMP_HEADER_BYTES
    add     x10, x10, x9, lsl #4
    ldr     x9, [x10, #K18_PLATFORM_SMP_CPU_MPIDR]
    ldr     w10, [x10, #K18_PLATFORM_SMP_CPU_FLAGS]
    cmp     w10, #3                       // Enabled PSCI secondary.
    b.ne    .Lreject
    ldr     x10, [x21, #K18_SMP_CPU_MPIDR]
    cmp     x9, x10
    b.ne    .Lreject
    ldr     x11, =K18_MPIDR_AFFINITY_MASK
    bic     x11, x9, x11
    cbnz    x11, .Lreject
    // Reconcile each claimed backing page with its independently computed
    // guarded VA in CPU0's active tables before making a firmware request.
    ldr     x0, =(K18_MMU_KERNEL_GUARD_VA + K18_MMU_PAGE_BYTES)
    add     x0, x0, x25, lsl #K18_SMP_STACK_SLOT_SHIFT
    ldp     x1, x2, [x21, #K18_SMP_CPU_KERNEL_PA]
    cmp     x2, #KERNEL_STACK_SIZE
    b.ne    .Lreject
    bl      .Lcheck_stack
    cbnz    x0, .Lreject
    ldr     x0, =(K18_MMU_EXCEPTION_GUARD_VA + K18_MMU_PAGE_BYTES)
    add     x0, x0, x25, lsl #K18_SMP_STACK_SLOT_SHIFT
    ldp     x1, x2, [x21, #K18_SMP_CPU_EXCEPTION_PA]
    cmp     x2, #EXCEPTION_STACK_SIZE
    b.ne    .Lreject
    bl      .Lcheck_stack
    cbnz    x0, .Lreject
    adr     x2, k18_smp_secondary_entry
    // The target must be executable identity text inside the retained image.
    adrp    x9, __k18_text_map_start
    add     x9, x9, :lo12:__k18_text_map_start
    cmp     x2, x9
    b.lo    .Lreject
    adrp    x9, __k18_text_map_end
    add     x9, x9, :lo12:__k18_text_map_end
    cmp     x2, x9
    b.hs    .Lreject
    orr     x28, x23, x25
    str     x28, [x21, #K18_SMP_CPU_CONTEXT]
    bl      k18_clock_read
    stp     x0, x24, [x21, #K18_SMP_CPU_START_TICK]
    mov     w9, #1                      // CPU_ON result pending, never PSCI success.
    str     w9, [x21, #K18_SMP_CPU_ON_RESULT]
    mov     w9, #K18_SMP_CPU_STARTING
    stlr    w9, [x26]
    // The arriving CPU reads RAM with translation and data caching disabled.
    // Clean the startup header and this row to PoC before entering firmware.
    mov     x0, x19
    mov     x1, #K18_SMP_HEADER_BYTES
    bl      .Lclean_range
    mov     x0, x21
    mov     x1, #K18_SMP_CPU_BYTES
    bl      .Lclean_range
    dsb     sy
    ldr     x0, =PSCI_CPU_ON64
    ldr     x1, [x21, #K18_SMP_CPU_MPIDR]
    adr     x2, k18_smp_secondary_entry
    mov     x3, x28
    mov     w4, w22
    bl      .Lcall_psci
    add     x9, x21, #K18_SMP_CPU_ON_RESULT
    stlr    w0, [x9]
    cbnz    w0, .Lcancel_slot
    mov     w28, #0x1000000              // Bound even a stopped timer.
.Lwait_online:
    ldar    w9, [x26]
    cmp     w9, #K18_SMP_CPU_ONLINE
    b.eq    .Lnext_slot
    cmp     w9, #K18_SMP_CPU_STARTING
    b.ne    .Lcount_failed
    bl      k18_clock_read
    ldr     x9, [x21, #K18_SMP_CPU_START_TICK]
    sub     x9, x0, x9                   // Modulo arithmetic; regression expires.
    cmp     x9, x24
    b.hs    .Lcancel_slot
    yield
    subs    w28, w28, #1
    b.ne    .Lwait_online
.Lcancel_slot:
    // Compete with the one possible STARTING -> ONLINE transition. An
    // arriving CPU cannot resurrect a failed slot after this release.
    ldaxr   w9, [x26]
    cmp     w9, #K18_SMP_CPU_STARTING
    b.ne    .Lcancel_raced
    mov     w9, #K18_SMP_CPU_FAILED
    stlxr   w10, w9, [x26]
    cbnz    w10, .Lcancel_slot
    dc      cvac, x26                    // A late MMU-off PE must see cancellation.
    dsb     sy
    sev
    b       .Lcount_failed
.Lcancel_raced:
    clrex
    cmp     w9, #K18_SMP_CPU_ONLINE
    b.eq    .Lnext_slot
.Lcount_failed:
    ldr     w9, [x19, #K18_SMP_START_FAILURES]
    add     w9, w9, #1
    str     w9, [x19, #K18_SMP_START_FAILURES]
.Lnext_slot:
    add     w25, w25, #1
    cmp     w25, w20
    b.lo    .Lsetup_slot
.Lsuccess:
    mov     x0, xzr
    b       .Lstart_return
.Lreject:
    mov     x0, #1
.Lstart_return:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret

.Lclean_range:
    mrs     x9, CTR_EL0
    ubfx    x9, x9, #16, #4
    mov     x10, #4
    lsl     x10, x10, x9
    add     x1, x0, x1
    sub     x11, x10, #1
    bic     x0, x0, x11
1:  dc      cvac, x0
    add     x0, x0, x10
    cmp     x0, x1
    b.lo    1b
    ret

// x0=canonical slot VA, x1=claimed aligned physical base, x2=known stack size.
.Lcheck_stack:
    cbz     x1, 2f
    tst     x1, #(K18_MMU_PAGE_BYTES-1)
    b.ne    2f
1:  at      s1e1w, x0
    isb
    mrs     x9, PAR_EL1
    tbnz    x9, #0, 2f
    and     x9, x9, #0x0000fffffffff000
    cmp     x9, x1
    b.ne    2f
    at      s1e1w, x1
    isb
    mrs     x9, PAR_EL1
    tbnz    x9, #0, 2f
    and     x9, x9, #0x0000fffffffff000
    cmp     x9, x1
    b.ne    2f
    add     x0, x0, #K18_MMU_PAGE_BYTES
    add     x1, x1, #K18_MMU_PAGE_BYTES
    subs    x2, x2, #K18_MMU_PAGE_BYTES
    b.ne    1b
    mov     x0, xzr
    ret
2:  mov     x0, #1
    ret

.Lcall_psci:
#ifdef K18_SMP_START_TEST
    b       k18_smp_test_transport
#endif
    .global k18_smp_firmware_call
k18_smp_firmware_call:
    cmp     w4, #13
    b.eq    1f
    cmp     w4, #11
    b.ne    2f
    smc     #0
    ret
1:  hvc     #0
    ret
2:  mov     x0, #-1
    ret

// Physical, position-independent PSCI entry. No stack memory or shared writes
// before the request, local affinity, slot and stack geometry agree.
    .balign 64
    .global k18_smp_secondary_entry
k18_smp_secondary_entry:
    msr     DAIFSet, #15
    mov     x25, xzr                    // No initialized private RNG state yet.
    mrs     x9, CurrentEL
    cmp     x9, #4                       // Supported PSCI return state: AArch64 EL1.
    b.ne    k18_smp_reject_park
    mrs     x9, SCTLR_EL1
    tst     x9, #1
    b.ne    k18_smp_reject_park
    msr     SPSel, #1
    mov     x23, x0
    and     x20, x0, #K18_SMP_CONTEXT_SLOT_MASK
    cbz     x20, k18_smp_reject_park
    adrp    x19, k18_smp_state
    add     x19, x19, :lo12:k18_smp_state
    ldar    x9, [x19]
    ldr     x10, =K18_SMP_MAGIC
    cmp     x9, x10
    b.ne    k18_smp_reject_park
    ldp     w9, w10, [x19, #K18_SMP_VERSION_OFFSET]
    cmp     w9, #K18_SMP_VERSION
    ccmp    w10, #0, #0, eq
    b.ne    k18_smp_reject_park
    ldr     w9, [x19, #K18_SMP_CPU_COUNT_OFFSET]
    cmp     w9, #K18_SMP_MAX_CPUS
    b.hi    k18_smp_reject_park
    cmp     x20, x9
    b.hs    k18_smp_reject_park
    ldr     x9, [x19, #K18_SMP_START_GENERATION]
    cbz     x9, k18_smp_reject_park
    orr     x9, x9, x20
    cmp     x9, x23
    b.ne    k18_smp_reject_park
    add     x21, x19, #K18_SMP_CPUS_OFFSET
    add     x21, x21, x20, lsl #7
    add     x22, x21, #K18_SMP_CPU_STATE
    ldar    w9, [x22]
    cmp     w9, #K18_SMP_CPU_STARTING
    b.ne    k18_smp_reject_park
    ldr     x9, [x21, #K18_SMP_CPU_CONTEXT]
    cmp     x9, x23
    b.ne    k18_smp_reject_park
    ldr     w9, [x21, #K18_SMP_CPU_FLAGS]
    cbnz    w9, k18_smp_reject_park
    mrs     x24, MPIDR_EL1
    ldr     x9, =K18_MPIDR_AFFINITY_MASK
    and     x24, x24, x9
    ldr     x9, [x21, #K18_SMP_CPU_MPIDR]
    cmp     x9, x24
    b.ne    k18_smp_reject_park
    ldp     x9, x10, [x21, #K18_SMP_CPU_KERNEL_PA]
    cbz     x9, k18_smp_reject_park
    tst     x9, #(K18_MMU_PAGE_BYTES-1)
    b.ne    k18_smp_reject_park
    cmp     x10, #KERNEL_STACK_SIZE
    b.ne    k18_smp_reject_park
    adds    x13, x9, x10
    b.cs    k18_smp_reject_park
    lsr     x9, x13, #K18_MMU_VA_BITS
    cbnz    x9, k18_smp_reject_park
    ldr     x3, =(K18_MMU_KERNEL_GUARD_VA + K18_MMU_PAGE_BYTES + KERNEL_STACK_SIZE)
    add     x3, x3, x20, lsl #K18_SMP_STACK_SLOT_SHIFT
    ldr     x9, [x21, #K18_SMP_CPU_KERNEL_TOP]
    cmp     x9, x3
    b.ne    k18_smp_reject_park
    ldr     x9, =(K18_MMU_EXCEPTION_GUARD_VA + K18_MMU_PAGE_BYTES + EXCEPTION_STACK_SIZE)
    add     x9, x9, x20, lsl #K18_SMP_STACK_SLOT_SHIFT
    ldr     x10, [x21, #K18_SMP_CPU_EXCEPTION_TOP]
    cmp     x9, x10
    b.ne    k18_smp_reject_park
    adrp    x11, k18_mmu_output
    add     x11, x11, :lo12:k18_mmu_output
    ldr     x9, [x11, #K18_MMU_OUT_MAGIC]
    ldr     x10, =K18_MMU_MAGIC
    cmp     x9, x10
    b.ne    k18_smp_reject_park
    ldp     w9, w10, [x11, #K18_MMU_OUT_VERSION]
    cmp     w9, #K18_MMU_ABI_VERSION
    ccmp    w10, #0, #0, eq
    b.ne    k18_smp_reject_park
    ldp     x0, x1, [x11, #K18_MMU_OUT_TTBR0]
    ldr     x2, [x11, #K18_MMU_OUT_MAIR]
    cbz     x0, k18_smp_reject_park
    tst     x0, #(K18_MMU_PAGE_BYTES-1)
    b.ne    k18_smp_reject_park
    mrs     x9, ID_AA64MMFR0_EL1
    ubfx    x10, x9, #28, #4             // TGran4: 0 or 1 supports this granule.
    cmp     x10, #1
    b.hi    k18_smp_reject_park
    and     x9, x9, #15
    ubfx    x10, x1, #32, #3
    cmp     x9, x10
    b.lo    k18_smp_reject_park
    ldr     x9, =(K18_SMP_BINDING_TAG)
    orr     x9, x9, x24
    orr     x9, x9, x20, lsl #K18_SMP_BINDING_SLOT_SHIFT
    msr     TPIDR_EL1, x9
    mov     sp, x13
    adrp    x9, k18_vectors
    add     x9, x9, :lo12:k18_vectors
    msr     VBAR_EL1, x9
    isb
    b       k18_smp_mmu_enable

    .global k18_smp_after_mmu
k18_smp_after_mmu:
#ifdef K18_SMP_START_TEST
    bl      k18_smp_test_observe
#endif
#ifdef K18_SMP_RNG_STARTUP
    // Every worker seeds independent state before it can publish ONLINE.
    // Entropy failure leaves this CPU online for non-TLS work but ineligible
    // for TLS assignment; CPU0 fails TLS closed if it is itself ineligible.
    bl      k18_rng_init
    cbnz    x0, .Lsmp_rng_unavailable
    ldr     w9, [x21, #K18_SMP_CPU_CAPABILITIES]
    orr     w9, w9, #(K18_SMP_CAP_RNDR | K18_SMP_CAP_DRBG_READY | K18_SMP_CAP_TLS)
    str     w9, [x21, #K18_SMP_CPU_CAPABILITIES]
    mov     x25, #1
    b       .Lsmp_rng_ready
.Lsmp_rng_unavailable:
    str     wzr, [x21, #K18_SMP_CPU_CAPABILITIES]
    mov     x0, x20
    bl      k18_rng_clear_slot
.Lsmp_rng_ready:
#endif
    // Check the same non-recycled generation and deadline again on the
    // guarded stack. An exclusive transition prevents late publication.
    ldr     x9, [x21, #K18_SMP_CPU_CONTEXT]
    cmp     x9, x23
    b.ne    k18_smp_reject_park
    // A PE may reach here while the synchronous CPU_ON call is returning.
    // A rejected request cannot authorize ONLINE, even if the PE ran.
    add     x12, x21, #K18_SMP_CPU_ON_RESULT
    mov     w13, #0x1000000
.Lawait_firmware:
    ldar    w9, [x12]
    cbz     w9, .Ltry_online
    cmp     w9, #1
    b.ne    k18_smp_reject_park
    isb
    mrs     x9, CNTPCT_EL0
    ldp     x10, x11, [x21, #K18_SMP_CPU_START_TICK]
    sub     x9, x9, x10
    cmp     x9, x11
    b.hs    k18_smp_reject_park
    yield
    subs    w13, w13, #1
    b.ne    .Lawait_firmware
    b       k18_smp_reject_park
.Ltry_online:
    isb
    mrs     x9, CNTPCT_EL0
    ldp     x10, x11, [x21, #K18_SMP_CPU_START_TICK]
    sub     x9, x9, x10
    cmp     x9, x11
    b.hs    k18_smp_reject_park
    ldaxr   w9, [x22]
    cmp     w9, #K18_SMP_CPU_STARTING
    b.ne    k18_smp_reject_park
    mov     w9, #K18_SMP_CPU_ONLINE
    stlxr   w10, w9, [x22]
    cbnz    w10, .Ltry_online
    sev
    .global k18_smp_online_park
k18_smp_online_park:
#ifdef K18_SMP_WORKER_ASSIGNMENT
.Lsmp_online_assignment_wait:
    // Assignment is CPU0-owned reserved per-core state. Zero means remain
    // online but unassigned; a tagged assignment is published only after its
    // scheduler record is initialized.
    add     x9, x21, #K18_SMP_CPU_WORKER_ASSIGN
    ldar    w9, [x9]
    cbnz    w9, .Lsmp_online_assignment_validate
    wfe
    b       .Lsmp_online_assignment_wait
.Lsmp_online_assignment_validate:
    and     w10, w9, #K18_SMP_WORKER_ASSIGN_TAG_MASK
    ldr     w11, =K18_SMP_WORKER_ASSIGN_TAG_VALUE
    cmp     w10, w11
    b.ne    .Lsmp_worker_failed
    and     w10, w9, #3
    cbz     w10, .Lsmp_worker_failed
    sub     w10, w10, #1
    cmp     w10, #K18_DISPATCH_MAX_WORKERS
    b.hs    .Lsmp_worker_failed
    add     x11, x21, #K18_SMP_CPU_STATE
    ldar    w11, [x11]
    cmp     w11, #K18_SMP_CPU_ONLINE
    b.ne    .Lsmp_worker_failed
    ldr     w11, [x21, #K18_SMP_CPU_CAPABILITIES]
    and     w11, w11, #(K18_SMP_CAP_RNDR | K18_SMP_CAP_DRBG_READY | K18_SMP_CAP_TLS)
    cmp     w11, #(K18_SMP_CAP_RNDR | K18_SMP_CAP_DRBG_READY | K18_SMP_CAP_TLS)
    b.ne    .Lsmp_worker_failed
    adrp    x0, k18_smp_worker_sched_states
    add     x0, x0, :lo12:k18_smp_worker_sched_states
    mov     x11, #K18_SMP_WORKER_SCHED_BYTES
    madd    x0, x20, x11, x0
    ldr     x11, [x0, #K18_SMP_WORKER_SCHED_DISPATCH]
    cbz     x11, .Lsmp_worker_failed
    add     x12, x0, #K18_SMP_WORKER_SCHED_RUNTIME
    ldr     x13, [x12, #K18_SMP_WORKER_ST_MAGIC]
    ldr     x14, =K18_SMP_WORKER_MAGIC
    cmp     x13, x14
    b.ne    .Lsmp_worker_failed
    ldr     w13, [x12, #K18_SMP_WORKER_ST_VERSION]
    cmp     w13, #K18_SMP_WORKER_VERSION
    b.ne    .Lsmp_worker_failed
    ldr     w13, [x12, #K18_SMP_WORKER_ST_WORKER]
    cmp     w13, w10
    b.ne    .Lsmp_worker_failed
    ldr     x13, [x12, #K18_SMP_WORKER_ST_QUEUE_GEN]
    cbz     x13, .Lsmp_worker_failed
    ldr     x13, [x12, #K18_SMP_WORKER_ST_CONTEXTS]
    cbz     x13, .Lsmp_worker_failed
    // The tick callback is not read from shared assignment metadata; use the
    // linked architected-counter accessor after startup clock validation.
    adrp    x1, k18_clock_read
    add     x1, x1, :lo12:k18_clock_read
    bl      k18_smp_worker_sched_secondary
    b       .Lsmp_worker_failed
.Lsmp_worker_failed:
    // A malformed or failed assignment is terminal for worker eligibility.
    // Mark the online row failed, revoke TLS eligibility, clear per-core DRBG,
    // and park. Normal unassigned CPUs never enter this path.
    add     x9, x21, #K18_SMP_CPU_CAPABILITIES
    stlr    wzr, [x9]
#ifdef K18_SMP_RNG_STARTUP
    cbz     x25, 1f
    mov     x0, x20
    bl      k18_rng_clear_slot
    mov     x25, xzr
1:
#endif
2:  ldaxr   w9, [x22]
    cmp     w9, #K18_SMP_CPU_ONLINE
    b.ne    3f
    mov     w9, #K18_SMP_CPU_FAILED
    stlxr   w10, w9, [x22]
    cbnz    w10, 2b
3:  sev
    msr     DAIFSet, #15
4:
    .global k18_smp_worker_reject_park
k18_smp_worker_reject_park:
    wfe
    b       4b
#else
    wfe
    b       k18_smp_online_park
#endif
    .global k18_smp_reject_park
k18_smp_reject_park:
#ifdef K18_SMP_RNG_STARTUP
    // A worker that seeded successfully but lost a later startup check must
    // not leave reusable entropy or a TLS eligibility claim in memory.
    cbz     x25, .Lsmp_reject_no_rng
    str     wzr, [x21, #K18_SMP_CPU_CAPABILITIES]
    mov     x0, x20
    bl      k18_rng_clear_slot
    mov     x25, xzr
    sev
.Lsmp_reject_no_rng:
#endif
    clrex
    msr     DAIFSet, #15
1:  wfe
    b       1b
    .ltorg
#endif
    .section .note.GNU-stack,"",%progbits
