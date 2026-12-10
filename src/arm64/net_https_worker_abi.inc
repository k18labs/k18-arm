// SPDX-License-Identifier: Apache-2.0
// Bounded HTTPS over caller-owned TCP worker state.
.ifndef K18_NET_HTTPS_WORKER_ABI_INC
.equ K18_NET_HTTPS_WORKER_ABI_INC, 1
#include "net_service_worker_abi.inc"
#include "net_https_app_abi.inc"

.equ K18_HTTPS_WORKER_OK,       0
.equ K18_HTTPS_WORKER_BUSY,     1
.equ K18_HTTPS_WORKER_ARGUMENT, 2
.equ K18_HTTPS_WORKER_TCP,      3
.equ K18_HTTPS_WORKER_TLS,      4
.equ K18_HTTPS_WORKER_STATE,    5

// Reserved tail between RX storage and the monotonic tick rate.
.equ HTTPS_WORKER_DISPOSITION,  239072
.equ HTTPS_WORKER_FATAL_PENDING,239080


// step(x0=initialized TCP worker context,x1=prepared/active HTTPS context,
//      x2=copied Ethernet frame or null for a poll,x3=frame bytes (0 for poll),
//      x4=monotonic tick,x5=nonzero client generation,
//      x6=caller output frame,x7=output capacity>=K18_NET_WORKER_MAX_FRAME)
// -> x0=status,x1=Ethernet frame bytes,x2=TLS after-wire disposition.
// The caller must hold the client's mutable-context lease across this call.
// The function processes at most one copied Ethernet frame, or one timer poll,
// and emits at most one Ethernet frame. TCP-delivered application bytes remain
// in the worker RX slot until k18_https_client_input_ctx accepts them. TLS wire
// bytes are acknowledged only after worker queue_output copies them into TCP.
// No runtime, DMA, virtio, or dispatcher ownership is accessed here.
// x2 reports HTTPS_AFTER_TCP_CLOSE/HTTPS_AFTER_FATAL after the final TLS bytes
// have been copied into the TCP send queue. The caller must retain this action,
// continue TCP retransmission/ACK processing, and close the TCP connection only
// after SND_UNA reaches SND_NXT. This step does not autonomously queue FINs.
.endif
