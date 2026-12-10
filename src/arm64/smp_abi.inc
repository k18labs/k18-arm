// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
// Private fixed-capacity per-core state. Physical addresses unless named VA.
.ifndef SMP_ABI_INC
.equ SMP_ABI_INC, 1
.equ K18_SMP_MAGIC,                 0x31504d5338314b
.equ K18_SMP_VERSION,               1
.equ K18_SMP_MAX_CPUS,              8
.equ K18_SMP_HEADER_BYTES,          64
.equ K18_SMP_CPU_BYTES,             128
.equ K18_SMP_STATE_BYTES,           (K18_SMP_HEADER_BYTES + K18_SMP_MAX_CPUS*K18_SMP_CPU_BYTES)
.equ K18_SMP_MAGIC_OFFSET,          0
.equ K18_SMP_VERSION_OFFSET,        8
.equ K18_SMP_STATUS_OFFSET,          12
.equ K18_SMP_CPU_COUNT_OFFSET,      16
.equ K18_SMP_BOOT_SLOT_OFFSET,      20
.equ K18_SMP_FLAGS_OFFSET,          24
.equ K18_SMP_START_GENERATION,      32 // Nonzero context prefix; one start attempt per boot.
.equ K18_SMP_START_VERSION,         40 // PSCI_VERSION result.
.equ K18_SMP_START_FAILURES,        44 // CPU0's count of unavailable workers.
.equ K18_SMP_START_RESERVED,        48
.equ K18_SMP_CPUS_OFFSET,           64
.equ K18_SMP_CPU_MPIDR,             0
.equ K18_SMP_CPU_STATE,             8
.equ K18_SMP_CPU_KERNEL_PA,         16
.equ K18_SMP_CPU_KERNEL_BYTES,      24
.equ K18_SMP_CPU_EXCEPTION_PA,      32
.equ K18_SMP_CPU_EXCEPTION_BYTES,   40
.equ K18_SMP_CPU_KERNEL_ALIAS,      48
.equ K18_SMP_CPU_KERNEL_TOP,        56
.equ K18_SMP_CPU_EXCEPTION_ALIAS,   64
.equ K18_SMP_CPU_EXCEPTION_TOP,     72
.equ K18_SMP_CPU_FAULT_RECORD,      80 // Valid after acquiring CPU_FAULTED.
.equ K18_SMP_CPU_CAPABILITIES,      88
.equ K18_SMP_CPU_FLAGS,             92
.equ K18_SMP_CPU_CONTEXT,           96 // Generation prefix | logical slot.
.equ K18_SMP_CPU_START_TICK,       104
.equ K18_SMP_CPU_BUDGET_TICKS,     112
.equ K18_SMP_CPU_ON_RESULT,        120 // Signed PSCI result as an int32.
.equ K18_SMP_CPU_RESERVED,         124
.equ K18_SMP_CPU_WORKER_ASSIGN,    K18_SMP_CPU_RESERVED
.equ K18_SMP_WORKER_ASSIGN_TAG,    0x4b180000
.equ K18_SMP_WORKER_ASSIGN_MASK,   0xfffffffc
.equ K18_SMP_WORKER_ASSIGN_NONE,   0
.equ K18_SMP_WORKER_ASSIGN_ENCODE, 1 // TAG | (worker_index + 1)
.equ K18_SMP_WORKER_ASSIGN_MAX,    2
.equ K18_SMP_CONTEXT_SLOT_MASK,    255
.if K18_SMP_START_RESERVED + 8 > K18_SMP_HEADER_BYTES
.error "SMP startup header exceeds its ABI size"
.endif
.if K18_SMP_CPU_RESERVED + 4 != K18_SMP_CPU_BYTES || K18_SMP_MAX_CPUS > K18_SMP_CONTEXT_SLOT_MASK + 1
.error "SMP startup context exceeds per-CPU record or slot encoding"
.endif
.equ K18_SMP_STATUS_OK,              0
.equ K18_SMP_STATUS_ARGUMENT,        1
.equ K18_SMP_STATUS_BOOT_INFO,       2
.equ K18_SMP_STATUS_PLATFORM,        3
.equ K18_SMP_STATUS_TOPOLOGY,        4
.equ K18_SMP_STATUS_MEMORY,          5
.equ K18_SMP_CPU_OFFLINE,             0
.equ K18_SMP_CPU_PREPARED,            1
.equ K18_SMP_CPU_STARTING,            2
.equ K18_SMP_CPU_ONLINE,              3
.equ K18_SMP_CPU_FAILED,              4 // Terminal loss without a readable snapshot.
.equ K18_SMP_CPU_FAULTED,             5 // Release-published after the terminal record.
.equ K18_SMP_CPU_FLAG_BOOT,          (1 << 0)
.equ K18_SMP_CAP_RNDR,               (1 << 0)
.equ K18_SMP_CAP_DRBG_READY,         (1 << 1)
.equ K18_SMP_CAP_TLS,                (1 << 2)
.equ K18_MPIDR_AFFINITY_MASK,        0x000000ff00ffffff
.equ K18_SMP_STACK_SLOT_SHIFT,       21

// TPIDR_EL1 is reserved for the exception owner binding. Boot and validated
// secondary entry install it before VBAR. The slot occupies non-affinity bits.
.equ K18_SMP_BINDING_TAG,            0x4b18000000000000
.equ K18_SMP_BINDING_SLOT_SHIFT,     24
.if (K18_MPIDR_AFFINITY_MASK & (K18_SMP_BINDING_TAG | ((K18_SMP_MAX_CPUS - 1) << K18_SMP_BINDING_SLOT_SHIFT))) != 0
.error "exception owner binding overlaps affinity bits"
.endif

// Require the boot slot's exact exception binding and hardware affinity.
// Clobbers x9..x12 and NZCV; preserves the caller's arguments.
.macro k18_require_cpu0 failure
    mrs     x10, MPIDR_EL1
    ldr     x11, =K18_MPIDR_AFFINITY_MASK
    and     x10, x10, x11
    ldr     x12, =K18_SMP_BINDING_TAG
    orr     x12, x12, x10
    mrs     x9, TPIDR_EL1
    cmp     x9, x12
    b.ne    \failure
    adrp    x9, k18_smp_state
    add     x9, x9, :lo12:k18_smp_state
    ldr     x11, [x9, #K18_SMP_MAGIC_OFFSET]
    ldr     x12, =K18_SMP_MAGIC
    cmp     x11, x12
    b.ne    \failure
    ldr     w11, [x9, #K18_SMP_VERSION_OFFSET]
    cmp     w11, #K18_SMP_VERSION
    b.ne    \failure
    ldr     w11, [x9, #K18_SMP_BOOT_SLOT_OFFSET]
    cbnz    w11, \failure
    ldr     x9, [x9, #K18_SMP_CPUS_OFFSET + K18_SMP_CPU_MPIDR]
    ldr     x11, =K18_MPIDR_AFFINITY_MASK
    and     x9, x9, x11
    cmp     x9, x10
    b.ne    \failure
.endm

// The public FAULT_RECORD_SIZE prefix and k18_fault_record symbol retain their
// boot ABI. Each slot has additional exception-entry diagnostics and padding.
.equ K18_SMP_FAULT_SHIFT,            7
.equ K18_SMP_FAULT_BYTES,            (1 << K18_SMP_FAULT_SHIFT)
.equ K18_SMP_FAULT_AFFINITY,         104
.equ K18_SMP_FAULT_HANDLER_SP,       112
.if (K18_SMP_FAULT_HANDLER_SP + 8) > K18_SMP_FAULT_BYTES
.error "per-core fault record is too small"
.endif
.endif
