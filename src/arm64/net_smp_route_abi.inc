// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
// CPU0-only, IPv4 TCP tuple routing for copied Ethernet frames.
.ifndef K18_NET_SMP_ROUTE_ABI_INC
.equ K18_NET_SMP_ROUTE_ABI_INC, 1
#include "net_client_abi.inc"
#include "net_service_worker_abi.inc"
#include "smp_abi.inc"
#if K18_IPV6_SERVICE
#include "net_ipv6_control_abi.inc"
#endif

.equ K18_NET_SMP_ROUTE_CONFIG_MAGIC, 0x315446434d53384b // K8SMCFT1
.equ K18_NET_SMP_ROUTE_CONFIG_VERSION, 1
.equ K18_NET_SMP_ROUTE_CONFIG_BYTES, 48
.equ K18_NET_SMP_ROUTE_CFG_MAGIC, 0
.equ K18_NET_SMP_ROUTE_CFG_VERSION, 8
.equ K18_NET_SMP_ROUTE_CFG_PORT, 12       // host-endian u16
.equ K18_NET_SMP_ROUTE_CFG_MTU, 14        // host-endian u16
.equ K18_NET_SMP_ROUTE_CFG_TICK_HZ, 16    // u32
.equ K18_NET_SMP_ROUTE_CFG_ISS, 20        // unpredictable u32 for new TCP state
.equ K18_NET_SMP_ROUTE_CFG_MAC, 24        // six wire-order bytes
.equ K18_NET_SMP_ROUTE_CFG_IPV4, 32       // four wire-order bytes

.equ K18_NET_SMP_ROUTE_OK,        0
.equ K18_NET_SMP_ROUTE_ARGUMENT,  1
.equ K18_NET_SMP_ROUTE_DROP,      2
.equ K18_NET_SMP_ROUTE_NOT_FOUND, 3
.equ K18_NET_SMP_ROUTE_BUSY,      4
.equ K18_NET_SMP_ROUTE_CAPACITY,  5
.equ K18_NET_SMP_ROUTE_STATE,     6
.equ K18_NET_SMP_ROUTE_WORKER,    7
.equ K18_NET_SMP_ROUTE_CPU,       8

// route_ipv4(x0=aligned copied frame,x1=length,x2=now,x3=preferred worker,
//            x4=queue generation,x5=48-byte immutable local config,
//            x6=caller output frame,x7=output capacity)
// -> x0=status,x1=output bytes,x2=client slot,x3=client generation,
//    x4=sticky worker,x5=queue generation. A valid new bare SYN is validated
// in disposable state, then initializes and advances the reserved client's
// TCP state once to produce its SYN-ACK before ownership transfers. Existing
// tuples are lookup-only and return zero output; their mutable TCP state is
// never touched by CPU0. The caller sends the returned SYN-ACK through its
// CPU0 TX path and must not enqueue that same SYN to the worker. Subsequent
// frames use the returned sticky identity. Config must be immutable, contain
// the current bound service port/MAC/IPv4 and a fresh nonzero DRBG ISS, and
// remain disjoint from caller buffers and client-owned memory. Calls are
// serialized on CPU0 because validation uses fixed private scratch. The entry
// verifies the CPU0 TPIDR binding and boot MPIDR against k18_smp_state before
// touching that scratch; invalid callers receive ROUTE_CPU. This
// module performs no DMA/runtime operations. Closed product admission returns
// ROUTE_DROP before either lookup or reserve, including direct calls.
.endif
