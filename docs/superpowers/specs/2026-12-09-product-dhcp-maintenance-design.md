# Product DHCP Lease Maintenance Design

## Goal

Keep the live K18 ARM HTTPS service on a valid DHCPv4 lease. The existing assembly DHCP client already models T1 renewal, T2 rebinding, NAK and expiry, but the product runtime returns after the first bound lease and the TCP service consumes the only RX queue. Integrate the existing state machine with that live service without adding a second RX owner or letting TCP use an expired address.

## Approaches

1. **Rebinding only at T2.** Small change and needs only broadcast Ethernet/IP. It skips the normal T1 renewal interval and needlessly waits until the server may be unavailable. Rejected.
2. **T1 unicast and T2 broadcast through the shared service loop.** Reuse the existing DHCP state machine and one validated RX/TX queue owner. T1 resolves the destination server through a bounded neighbor lookup; T2 uses broadcast. This is the selected approach because it follows the lease timers while retaining the current single-core ownership model.
3. **A separate DHCP worker or RX queue.** The current product has one RX descriptor and one polled service loop. A second consumer would race queue ownership and add scheduling complexity. Rejected.

## Constraints

- Product logic remains hand-written AArch64 assembly. Python is limited to build and test tooling.
- Preserve strict FDT, MMU, DMA coherency, descriptor ownership, and counter deadline checks.
- `net_service` remains the sole RX borrower/rearmer. It must recognize validated DHCP UDP frames before TCP-only filtering.
- DHCP TX must share the service TX serialization. Never call `k18_dhcp_client_next_tx` when there is no safe TX slot because that API records a send when it builds a packet.
- Before T1 unicast, resolve and validate the DHCP server or gateway MAC using bounded ARP. Do not reuse the HTTPS peer's MAC as the DHCP next hop.
- T2 rebinding uses broadcast Ethernet and IPv4 destinations. Renewal uses the leased source address, UDP 68→67, and a valid UDP checksum.
- DHCP RX validates IPv4/UDP bounds and checksums, UDP 67→68, and a nonzero unicast outer IPv4/Ethernet source. The DHCP client remains authoritative for XID, client MAC, message type, and server-ID checks. For a direct reply (`giaddr == 0`), require outer IPv4 source to match option 54; for a relayed reply, require outer IPv4 source to match `giaddr` while allowing the server-ID to identify the upstream server. This permits T2 alternate-server replies without accepting an unrelated source.
- T1 uses the DHCP server IP as the IPv4 destination. If it is on the leased subnet, ARP for the server; otherwise ARP for the validated leased gateway. If no usable gateway exists, do not consume a renewal send attempt; let the DHCP client advance to T2 broadcast rebinding.
- A same-address ACK updates lease timers without resetting TCP/TLS connection generation. NAK or expiry immediately disables ordinary traffic on the stale address, wipes TLS/application state, and terminates the HTTPS service fail-closed. Automatic address reacquisition is a separate follow-up milestone.
- Keep test entropy, fixtures, deterministic peers and model-only hooks out of the product manifest.
- Apache-2.0 applies to project code; third-party EDK II excerpts retain their separately recorded license.

## Runtime behavior

1. Keep DHCP client state active after initial `BOUND` and poll its lease timer from every bounded product service turn, including while TCP TX is pending.
2. Before a DHCP send, check the service pending-TX state, virtio TX ownership, and next-hop resolution. Once `next_tx` succeeds, submit exactly once through the normal queue and keep its descriptor device-owned until validated completion.
3. The service RX path validates Ethernet, IPv4, UDP length/checksum/ports and DHCP server provenance, then passes the payload and monotonic timestamp to the existing DHCP client. Every borrowed RX page is rearmed once only after the payload has been consumed or copied.
4. On ACK, require the current leased address, replace the runtime lease record and timer metadata atomically, and retain TCP/TLS state. For T1, reject unsupported or unresolved next hops without corrupting client timing; continue to T2 rebinding.
5. On NAK or lease expiry, set an explicit lease-lost state before any later TCP send, prevent old-IP TX, wipe TLS and application buffers, and report terminal service loss. Do not reuse queue pages or assume a successful DHCP send without completion.

## Acceptance

- Assembly models cover T1/T2 selection, route lookup, ARP bounds and timeouts, DHCP frame checksums/source/destination, service TX contention, single-owner RX demux/rearm, same-address renewal, alternate-server rebinding, NAK, expiry during pending TCP TX, and the stale-IP TX gate.
- Strict-QEMU test uses a controlled DHCP peer and short test lease values; it establishes HTTPS before T1, completes a same-socket request after a same-address renewal, withholds T1 response to exercise T2, then verifies ACK refresh. Separate NAK/expiry cases prove HTTPS/TCP is stopped and state wiped.
- Stock AAVMF remains fail-closed at `FDT_MISSING`.
- Run host checks, assembly-only/ELF checks, focused models, live product DHCP/HTTPS tests, and `git diff --check`.
- No physical AArch64 hardware support is claimed.
