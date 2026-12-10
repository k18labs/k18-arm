// SPDX-License-Identifier: Apache-2.0
// Per-worker enable gate and scheduling state for copied SMP frames.
.ifndef K18_SMP_WORKER_SCHED_ABI_INC
.equ K18_SMP_WORKER_SCHED_ABI_INC, 1
#include "smp_abi.inc"
#include "smp_worker_abi.inc"

.equ K18_SMP_WORKER_SCHED_ALIGN,      64
.equ K18_SMP_WORKER_SCHED_ENABLED,     0 // u32, CPU0 release-publishes once
.equ K18_SMP_WORKER_SCHED_LAST,        4 // u32, sole owner release-publishes worker result
.equ K18_SMP_WORKER_SCHED_DISPATCH,    8 // pointer, immutable after enable
.equ K18_SMP_WORKER_SCHED_PAUSE_REQUEST,16 // u64 exact queue-generation token
.equ K18_SMP_WORKER_SCHED_PAUSE_ACK,   24 // u64 release-published by assigned PE
.equ K18_SMP_WORKER_SCHED_RUNTIME,    64 // embedded k18_smp_worker state
.equ K18_SMP_WORKER_SCHED_BYTES,      (((K18_SMP_WORKER_SCHED_RUNTIME + K18_SMP_WORKER_STATE_BYTES + K18_SMP_WORKER_SCHED_ALIGN - 1) / K18_SMP_WORKER_SCHED_ALIGN) * K18_SMP_WORKER_SCHED_ALIGN)
.equ K18_SMP_WORKER_SCHED_DISABLED,   4 // scheduler-only step result
.equ K18_SMP_WORKER_SCHED_COUNT,      K18_SMP_MAX_CPUS
.equ K18_SMP_WORKER_ASSIGN_OK,        0
.equ K18_SMP_WORKER_ASSIGN_ARGUMENT,  1
.equ K18_SMP_WORKER_ASSIGN_CPU,       2
.equ K18_SMP_WORKER_ASSIGN_CAPABILITY,3
.equ K18_SMP_WORKER_ASSIGN_STATE,     4
.equ K18_SMP_WORKER_ASSIGN_BUSY,      5
.equ K18_SMP_WORKER_ASSIGN_TAG_MASK,  0xfffffffc
.equ K18_SMP_WORKER_ASSIGN_TAG_VALUE, 0x4b180000
.equ K18_SMP_WORKER_PAUSE_OK,         0
.equ K18_SMP_WORKER_PAUSE_ARGUMENT,   1
.equ K18_SMP_WORKER_PAUSE_CPU,        2
.equ K18_SMP_WORKER_PAUSE_STATE,      3
.equ K18_SMP_WORKER_PAUSE_BUSY,       4
.equ K18_SMP_WORKER_PAUSE_STALE,      5

// One initially zeroed, aligned object per logical dispatcher worker. CPU0
// initializes it once. The object, dispatcher and client contexts must all
// be disjoint, CPU-owned and cache coherent for the lifetime of the worker.
// Only one execution context, either CPU0 or its assigned secondary, may
// consume a worker's ingress and produce its egress. CPU0 owns ingress
// production and egress consumption/release for every worker.
//
// init(x0=sched,x1=worker,x2=qgen,x3=client_states,x4=dispatcher) -> DONE/FATAL
//   Initializes runtime scratch. Before enable, CPU0 also initializes the
//   dispatcher and the per-client states according to their separate ABIs.
// enable(x0=sched) -> DONE/FATAL
//   CPU0 release-publishes the initialized worker and wakes the secondary.
// step(x0=sched,x1=monotonic_tick) -> worker-step result or DISABLED
//   One cooperative turn. A disabled gate never accesses the worker runtime.
// secondary(x0=sched,x1=read_monotonic_tick) -> FATAL on worker/configuration error
//   `read_monotonic_tick` takes no arguments and returns ticks in x0 per the
//   worker ABI. May enter while the gate is zero. Blocks in WFE until enabled,
//   then drains completed turns and waits after IDLE or WORK. The secondary
//   needs a valid private stack and coherent mapping before entering.
// submit_rx(...) and release_tx(...) forward the dispatcher arguments and
//   return its status. Dispatch wakes the worker after RX publication and
//   TX slab release, through either API. TX dequeue retains a CPU-owned slab.
// LAST records the most recent completed turn. It is diagnostic and may lag
//   a queue change. An observer may read it with LDAR.
// assign(x0=online CPU slot,x1=dispatcher worker,x2=qgen,x3=client contexts,
//        x4=dispatcher) -> status. CPU0-only. Validates ONLINE and TLS
// capability, initializes that core's fixed scheduler record, then
// release-publishes a tagged assignment in reserved per-core state. It does
// not enable the worker. Each dispatcher worker may be assigned once.
// enable_assigned(x0=CPU slot) -> status. CPU0-only; verifies the assignment
// and initialized scheduler binding before opening the scheduler gate. The
// secondary supplies only statically linked k18_clock_read as its tick source;
// unassigned online CPUs remain parked.
// pause_request(x0=CPU slot,x1=exact qgen) -> PAUSE status. CPU0-only,
//   release-publishes a nonzero queue-generation token and wakes that worker.
//   The secondary acknowledges only after an IDLE turn with zero flags,
//   output length, and terminal disposition; it then remains parked until
//   pause_cancel or recovery resume for that token. The coordinator must call between
//   service turns, after closing ingress. Pause is a request, not proof.
// pause_poll(x0=CPU slot,x1=exact qgen) -> PAUSE status. OK requires the
//   matching acquire-read ACK and a fresh clean-runtime check. BUSY means no
//   ACK yet; stale or mismatched tokens never prove quiescence.
// pause_cancel(x0=CPU slot,x1=exact qgen) -> PAUSE status. CPU0-only release
//   for an aborted pause; it clears only the matching token and wakes worker.
// resume_check(x0=CPU slot,x1=old token,x2=new qgen) and resume with the same
//   inputs -> PAUSE status. Both require the exact parked ACK and the current
//   closed dispatcher/product generation (old+1, no wrap). Resume resets the
//   worker scratch with that binding before release-publishing the wake.
.if (K18_SMP_WORKER_SCHED_BYTES & (K18_SMP_WORKER_SCHED_ALIGN - 1)) != 0
.error "scheduler records must preserve alignment in an array"
.endif
.endif
