// SPDX-License-Identifier: Apache-2.0
.ifndef K18_NET_IPV6_CONTROL_ABI_INC
.equ K18_NET_IPV6_CONTROL_ABI_INC, 1

.equ K18_IPV6_CONTROL_OK,          0
.equ K18_IPV6_CONTROL_ARGUMENT,    1
.equ K18_IPV6_CONTROL_UNRESOLVED,  2
.equ K18_IPV6_CONTROL_PENDING,     3
.equ K18_IPV6_CONTROL_READY,       4
.equ K18_IPV6_CONTROL_EXPIRED,     5
.equ K18_IPV6_CONTROL_CAPACITY,    6
.equ K18_IPV6_CONTROL_IGNORED,     7
.equ K18_IPV6_CONTROL_SOLICIT,     8
.equ K18_IPV6_CONTROL_DAD,         9
.equ K18_IPV6_CONTROL_ENTROPY,    10
.equ K18_IPV6_CONTROL_CONFLICT,   11

.equ K18_IPV6_CONTROL_SLOTS,      4
.equ K18_IPV6_CONTROL_BYTES,    288
.equ K18_IPV6_CONTROL_MAC_BYTES,  6
.equ K18_IPV6_SNAPSHOT_BYTES,    40
.equ K18_IPV6_SNAPSHOT_ADDRESS,   0
.equ K18_IPV6_SNAPSHOT_ROUTER,   16
.equ K18_IPV6_SNAPSHOT_FLAGS,    32
.equ K18_IPV6_SNAPSHOT_PREFERRED, 1
.equ K18_IPV6_SNAPSHOT_ROUTE,     2

// All calls use fixed-size caller storage. The state is 8-byte aligned and
// disjoint from inputs and outputs. The clock counts monotonic 64-bit ticks.
// Use only 8-byte-aligned on-link unicast lookup keys. The caller owns IPv6
// route selection. tick_hz ranges from 1 through UINT32_MAX.
// init(state, tick_hz, local_mac) initializes a fresh cache.
// input(state, ipv6_view, parsed_icmp6, l2_source_mac, now) confirms a mapping,
// applies a router advertisement, or observes a tentative-address conflict.
// The two parser records are 8-byte aligned. Call only for parsed and
// checksummed traffic whose IPv6 and Ethernet destinations are locally owned.
// input returns OK upon confirmation or application, ENTROPY when fresh
// SLAAC needs randomness but its source fails, and CONFLICT on detected DAD
// conflict. Other traffic cannot refresh a record.
// lookup(state, address, now, out_mac) returns READY and copies exactly six
// bytes to out_mac only while a mapping is reachable. A miss allocates a
// resolution slot and returns UNRESOLVED. A stale hit queues a unicast probe
// and returns PENDING. An expired hit invalidates the record and returns
// EXPIRED. On every non-READY result out_mac is unchanged.
// READY also returns the reachable mapping's cutoff tick in x1.
// A confirmed mapping can carry data for 30 seconds and ages out after 120
// seconds unless used and confirmed again. Resolution and probing each have
// three seconds to complete and schedule at most one attempt per second.
// step(state, now) returns at most one SOLICIT intent in x1 (target pointer)
// and x2 (MAC pointer for unicast, zero for solicited-node multicast). Call it
// only when the TX slot is available. It accounts for this attempt immediately.
// The pointers remain valid only until the next cache call. On other statuses
// both are zero. PENDING means an existing attempt is awaiting a timer or
// response, EXPIRED means at least one attempt expired, OK means idle.
// A DAD intent takes priority and uses x1 as the tentative address, x2 zero.
// Send it with unspecified IPv6 source and no link-layer address option.
// dad_sent(state, now) starts the one-second DAD interval after the offered
// NS completes TX successfully. A failed or unsent intent cannot activate
// the address. Serialize DAD with the existing single TX slot; step can
// offer the same intent again before the caller confirms it.
// Process received ND before advancing a pending DAD interval.
// snapshot(state, now, out) reads a 40-byte aligned record. Only READY
// writes that record. Its route address is zero without the ROUTE flag.
// READY additionally returns address cutoff in x1, router cutoff in x2,
// and six wire-order router MAC bytes in low x3 when the ROUTE flag is set.
// The caller uses matching address/route snapshots for final TX guarding.
// READY requires an active address over one second from valid expiry;
// PREFERRED indicates its preferred lifetime has not ended. ROUTE requires
// the selected router to be over one second from expiration as well.
// DAD before completion returns PENDING, detected conflict returns CONFLICT
// while that prefix remains valid, and cutoff/expiry returns EXPIRED.
// All lifetimes use modulo-64-bit elapsed ticks. Output fields are wire order
// addresses and a host order 64-bit flag word.
// local(state, now) reads tentative/active multicast membership. READY or
// PENDING return the 16-byte address in x1:x2 and its cutoff in x3. Other
// statuses publish no usable membership.

.endif
