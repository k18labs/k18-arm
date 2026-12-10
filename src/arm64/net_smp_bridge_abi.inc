// SPDX-License-Identifier: Apache-2.0
// CPU0-only copied-frame ingress boundary for the SMP dispatcher.
.ifndef K18_NET_SMP_BRIDGE_ABI_INC
.equ K18_NET_SMP_BRIDGE_ABI_INC, 1
#include "smp_dispatch_abi.inc"
#include "smp_abi.inc"
#include "net_runtime_abi.inc"
#include "net_client_abi.inc"

.equ K18_NET_SMP_BRIDGE_OK,          0
.equ K18_NET_SMP_BRIDGE_NOT_CPU0,    1
.equ K18_NET_SMP_BRIDGE_CLIENT,      2

// cpu0_dispatch_rx(x0=client slot,x1=client generation) -> status.
// Resolves sticky worker + stable queue generation from the client table,
// borrows one CPU0 runtime RX frame, copies it into ingress, then rearms RX.
// Queue-full/invalid submissions are dropped only after the CPU0 rearm.
// cpu0_dispatch_borrowed(x0=client slot,x1=client generation,x2=frame,x3=len)
//   -> dispatcher status. Copies a frame from the caller's already-active
//   CPU0 runtime RX borrow and never borrows or rearms runtime RX itself. The
//   caller must rearm exactly once after this function returns, including on
//   FULL or validation errors.
.endif
