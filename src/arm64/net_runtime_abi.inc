// SPDX-License-Identifier: Apache-2.0
// Bounded single-candidate product network runtime state.
.ifndef K18_NET_RUNTIME_ABI_INC
.equ K18_NET_RUNTIME_ABI_INC, 1

.equ K18_NETRT_MAGIC,               0x3154524e38314b // K18NRT1
.equ K18_NETRT_VERSION,             1
.equ K18_NETRT_STATE_BYTES,         1072
.equ K18_NETRT_MAX_TICK_HZ,         1000000000
.equ K18_NETRT_MAX_STEP_BUDGET,     4096
.equ K18_NETRT_RECOVERY_MAX_POLLS,  0x04000000
// A boot retains at most 64 KiB of DMA pages: eight 4 KiB pages at startup
// and eight for one replacement. Each epoch also retains 64 bytes of handles.
.equ K18_NETRT_DMA_RECORDS_PER_EPOCH, 8
.equ K18_NETRT_DMA_BANK_SHIFT,       6
.equ K18_NETRT_DMA_BANK_BYTES,       (1 << K18_NETRT_DMA_BANK_SHIFT)
.equ K18_NETRT_DMA_MAX_EPOCHS,       2

#include "net_dhcp_abi.inc"

.equ K18_NETRT_ST_MAGIC,            0
.equ K18_NETRT_ST_VERSION,          8
.equ K18_NETRT_ST_STATUS,           12
.equ K18_NETRT_ST_ERROR,            16
.equ K18_NETRT_ST_CANDIDATE,        20
.equ K18_NETRT_ST_PLATFORM,         24
.equ K18_NETRT_ST_MMU,              32
.equ K18_NETRT_ST_MEMORY,           40
.equ K18_NETRT_ST_TICK_HZ,          48
.equ K18_NETRT_ST_DEVICE_BASE,      56
.equ K18_NETRT_ST_DEVICE_BYTES,     64
.equ K18_NETRT_ST_DRIVER_OK,        68
.equ K18_NETRT_ST_LEASE,            72
.equ K18_NETRT_ST_RX_QUEUE,         128
.equ K18_NETRT_ST_TX_QUEUE,         152
.equ K18_NETRT_ST_DMA_RECORDS,      176 // active bank: six rings, RX and TX buffers
.equ K18_NETRT_ST_QCFG,             240 // RX then TX, 32 bytes each
.equ K18_NETRT_ST_RX_OWNERS,        304
.equ K18_NETRT_ST_TX_OWNERS,        312
.equ K18_NETRT_ST_RX_CAPACITIES,    320
.equ K18_NETRT_ST_TX_CAPACITIES,    352
.equ K18_NETRT_ST_DHCP_CONFIG,      384
.equ K18_NETRT_ST_DHCP_CLIENT,      400
.equ K18_NETRT_ST_MAC,              528
.equ K18_NETRT_ST_NOW,              536
.equ K18_NETRT_ST_LAST_RX,          544
.equ K18_NETRT_ST_LAST_TX,          552
.equ K18_NETRT_ST_BUDGET_LEFT,      560
.equ K18_NETRT_ST_IO_DEADLINE,      568
.equ K18_NETRT_ST_DHCP_PAYLOAD,     576
.equ K18_NETRT_ST_DHCP_PAYLOAD_BYTES, K18_DHCP_REQUEST_BYTES
.equ K18_NETRT_ST_RX_BORROW_ACTIVE, 848
.equ K18_NETRT_ST_RX_BORROW_PTR,    856
.equ K18_NETRT_ST_RX_BORROW_LEN,    864
.equ K18_NETRT_ST_LEASE_CUTOFF,     872 // DHCP expiry minus one tick_hz second
.equ K18_NETRT_ST_QUIESCE_RESET_RESULT, 880
.equ K18_NETRT_ST_QUIESCE_RESET_ATTEMPTED, 888
.equ K18_NETRT_ST_ARP_TARGET,       896 // DHCP next-hop IPv4, wire order
.equ K18_NETRT_ST_ARP_ATTEMPTS,     900
.equ K18_NETRT_ST_ARP_RETRY_AT,     904
.equ K18_NETRT_ST_ARP_MAC,          912 // six validated octets and two zero bytes
.equ K18_NETRT_ST_DMA_EPOCH,        920 // banks reserved this boot, including partial failures
.equ K18_NETRT_ST_DMA_BANKS,        928 // boot-lifetime handles, indexed by epoch minus one
.equ K18_NETRT_ST_RECOVERY_LOCKED,  1056 // fail-closed latch, cleared after worker resume
.equ K18_NETRT_ARP_MAX_ATTEMPTS,    3

.equ K18_NETRT_RX_OUT_BYTES,        16
.equ K18_NETRT_RX_OUT_PTR,          0
.equ K18_NETRT_RX_OUT_LEN,          8
.equ K18_NETRT_MAX_FRAME_BYTES,     1514

// k18_net_runtime_lease_check(runtime, now) uses the later of now and a fresh
// physical counter sample, refreshes the lease snapshot, and
// quiesces networking one tick_hz second before expiry. Every terminal
// network-service failure attempts one bounded whole-device reset because RX
// remains device-owned even when TX is idle. DMA allocations remain pinned
// for the remainder of the boot, including after a confirmed device reset.
// k18_net_runtime_attach_epoch(runtime) is a CPU0-only internal operation.
// Startup enters in PROOF_READY. Replacement enters in DISABLED after the
// caller confirms quiescence and records a successful whole-device reset.
// The caller owns runtime status and reset bookkeeping across attachment.
// k18_net_runtime_recover(runtime, now) is product-only: it closes and proves
// the two-worker route, confirms one whole-device reset, rekeys the dispatcher,
// allocates the sole replacement DMA bank, and polls DHCP to a matching ACK.
// It returns with product admission still closed; the HTTPS owner must rebuild
// singleton service/TLS state and call product_resume(old_qgen,new_qgen).
// k18_net_runtime_tx_submit(runtime, frame, bytes, now) rejects output at the
// same cutoff; the queue publication guard uses the refreshed absolute cutoff.
// k18_net_runtime_dhcp_input(runtime, payload, bytes, now, source) consumes a
// validated UDP/IPv4 reply payload from the active RX borrow. The low 32 bits
// of source contain the outer IPv4 address in wire byte order. The service
// rearms the page and refreshes the lease after OK (accepted ACK). After
// ERR_DHCP (accepted NAK) or ERR_TIMEOUT (old cutoff reached), the service
// attempts rearm once, then calls k18_net_runtime_quiesce(loss reason)
// even if rearm failed. A previously attempted reset is never repeated.
// ERR_PACKET means an ignored or rejected reply.
// The service also quiesces on other rearm errors, passing the runtime error
// from rearm. Quiesce disables runtime and clears the published lease.
// k18_net_runtime_maintenance(runtime, now, pending_frame_bytes) polls the
// lease and may submit one ARP or DHCP frame with an available, validated TX
// slot. A nonzero pending frame length reserves that slot for service traffic.
// k18_net_runtime_arp_input(runtime, arp_view, eth_view) caches a matching
// reply for a request sent during T1. The service owns both parsed views.

.equ K18_NETRT_EMPTY,               0
.equ K18_NETRT_PROOF_READY,         1
.equ K18_NETRT_DISABLED,            2
.equ K18_NETRT_RUNNING,             3
.equ K18_NETRT_LEASE_BOUND,         4
.equ K18_NETRT_RECOVERING,          5

.equ K18_NETRT_OK,                  0
.equ K18_NETRT_ERR_ARGUMENT,        1
.equ K18_NETRT_ERR_PLATFORM,        2
.equ K18_NETRT_ERR_MMU,             3
.equ K18_NETRT_ERR_MEMORY,          4
.equ K18_NETRT_ERR_NO_CANDIDATE,    5
.equ K18_NETRT_ERR_NO_COHERENT,     6
.equ K18_NETRT_ERR_AUTH,            7
.equ K18_NETRT_ERR_CLOCK,           8
.equ K18_NETRT_ERR_STATE,           9
.equ K18_NETRT_ERR_NOT_ACTIVE,     10
.equ K18_NETRT_ERR_BUDGET,         11
.equ K18_NETRT_ERR_QUEUE,          12
.equ K18_NETRT_ERR_DMA,            13
.equ K18_NETRT_ERR_PACKET,         14
.equ K18_NETRT_ERR_TIMEOUT,        15
.equ K18_NETRT_ERR_DHCP,           16
.equ K18_NETRT_RX_EMPTY,             17
.equ K18_NETRT_ERR_BUSY,            18
.equ K18_NETRT_TX_DEFERRED,         19
.equ K18_NETRT_ERR_RECOVERY,        20

// IPv6 service only: tx_ready(runtime, now) samples lease validity and reaps
// one validated completion. OK reserves the only slot until a submit within
// the same single-owner turn; BUSY leaves the descriptor device-owned.
// tx_submit_before uses the ordinary submit ABI with x4 pointing to an
// additional aligned cutoff tick. At that cutoff it returns TX_DEFERRED
// after rolling back the unpublished descriptor and page ownership.

.if (K18_NETRT_ST_DMA_BANKS + K18_NETRT_DMA_MAX_EPOCHS * K18_NETRT_DMA_BANK_BYTES) > K18_NETRT_STATE_BYTES
.error "K18 runtime state allocation does not cover its highest ABI field"
.endif
.if (K18_NETRT_ST_RECOVERY_LOCKED + 8) > K18_NETRT_STATE_BYTES
.error "K18 runtime state allocation does not cover recovery failure latch"
.endif
.if (K18_NETRT_DMA_RECORDS_PER_EPOCH * 8) != K18_NETRT_DMA_BANK_BYTES
.error "K18 DMA bank must hold exactly one handle per epoch record"
.endif
.if ((K18_NETRT_ST_DMA_EPOCH + 4) > K18_NETRT_ST_DMA_BANKS) || ((K18_NETRT_ST_DMA_RECORDS + K18_NETRT_DMA_BANK_BYTES) > K18_NETRT_ST_QCFG)
.error "K18 DMA epoch state overlaps adjacent runtime fields"
.endif
.if (K18_NETRT_STATE_BYTES & 15) != 0
.error "K18 runtime state size must permit 16-byte clearing"
.endif
.if (K18_NETRT_ST_DHCP_PAYLOAD + K18_NETRT_ST_DHCP_PAYLOAD_BYTES) > K18_NETRT_ST_RX_BORROW_ACTIVE
.error "K18 DHCP staging buffer overlaps RX borrow metadata"
.endif
.if (K18_NETRT_ST_QCFG + 64) > K18_NETRT_ST_RX_OWNERS
.error "K18 runtime queue configs overlap owner metadata"
.endif

.endif
