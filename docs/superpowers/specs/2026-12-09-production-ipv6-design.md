# Production IPv6 Design

## Intent

Connect the existing assembly IPv6, ICMPv6, neighbor-discovery, and TCP frame-building modules to K18 ARM's static HTTPS product. The goal is dual-stack HTTPS on the supported strict-QEMU profile while preserving the single-core, bounded-allocation, single-RX-owner design.

## Current state

IPv6 parsing, UDP/TCP checksum handling, ICMPv6/ND parsing and building, and an IPv6 TCP frame builder exist as isolated assembly modules with model tests. The HTTPS manifest and service are still IPv4-only. `k18_net_ipv6_parse` deliberately accepts direct TCP/UDP/ICMPv6 next headers and rejects extension headers and fragments. DHCPv4 is the current product address source and its lease-maintenance change is in progress.

## Approaches

1. **Keep IPv6 model-only.** Lowest implementation risk, but leaves the product IPv4-only.
2. **Fixed-address IPv6 in a test profile.** Useful as an early integration milestone, but omits production address and router lifetime handling.
3. **Full dual-stack service with staged validation (recommended).** Add the service ABI and packet path, implement bounded Neighbor Discovery and SLAAC/router lifetime handling, then validate it with controlled QEMU peers and live HTTPS. This matches the product goal and uses fixed-address tests only as an intermediate step.

## Goals

- Keep product implementation in AArch64 assembly; host build, fixture, and test tools may remain Python or shell.
- Preserve one RX borrower/rearmer and the existing bounded service loop.
- Integrate IPv6 TCP receive and transmit through the existing guarded virtio DMA/TX ownership path.
- Support IPv6 address configuration and route/neighbor lifetime expiration with fail-closed behavior.
- Reject unsupported extension headers and fragments explicitly and document this initial protocol profile.
- Test malformed IPv6, ICMPv6, and ND inputs, address/route expiry, neighbor-cache bounds, queue contention, and live HTTPS GET/HEAD.
- Keep root project licensing under Apache-2.0 and retain separate notices for any third-party material.

## Non-goals

- IPv6 fragmentation, arbitrary extension-header chains, multicast application service, multiple simultaneous clients, SMP, or physical-board support in this milestone.
- Claiming broad hardware or Internet interoperability from QEMU-only tests.

## Design

1. Define a dual-stack service ABI for local addresses, peer tuples, route selection, and address/router lifetime metadata without changing the shared RX ownership rule.
2. Link `net_icmp6.S` and `net_tcp_frame6.S` into the product only when the service path is ready. Dispatch Ethernet IPv6 frames to the existing bounded parser; validate local destination and peer tuple before TCP state changes.
3. Add a bounded neighbor cache and NS/NA processing. Validate hop limit, ICMPv6 checksum/type/code, target/source constraints, option lengths, and solicited/unsolicited update rules. Resolve next hops with bounded retries and never infer a neighbor from unrelated HTTPS traffic.
4. Add Duplicate Address Detection and bounded Router Advertisement/SLAAC processing with prefix and default-router lifetimes. Expiration invalidates the corresponding route/address and prevents stale-address output.
5. Build IPv6 TCP frames through the existing guarded shared-ring TX path. Keep TX serialized with DHCP/TCP and ensure every packet/DMA page follows the current ownership protocol.
6. Test in layers: isolated state/parser/frame models; fixed-address QEMU packet-path smoke; controlled RA/ND peer with malformed-input cases; then end-to-end IPv6 HTTPS GET/HEAD. Keep IPv6 disabled in the product manifest until the complete configuration, receive, neighbor, transmit, and test path passes.

## Acceptance

- Product remains assembly-only and passes existing assembly/ELF checks.
- New models prove malformed/truncated ND rejection, cache exhaustion and expiry, DAD conflict handling, route expiration, source/destination selection, and no stale-address TX.
- Controlled QEMU tests establish IPv6 and complete HTTPS GET/HEAD, including neighbor resolution and router/prefix lifetime behavior.
- Existing IPv4 DHCP/HTTPS, host, and strict platform tests continue to pass.
- Independent security review finds no unresolved high-impact issue in the new untrusted-packet paths.
- Documentation names the supported QEMU profile and protocol limits accurately.

## Builder decisions

- Start with fixed-address integration only as a test milestone, then add DAD/SLAAC/RA before enabling IPv6 in the product.
- Keep the IPv6 service feature out of the shipped product until all acceptance checks pass.
- Use bounded static storage; no dynamic allocator use is added to packet processing.
- Accept only RAs with valid IPv6/ICMPv6 checksums, hop limit 255, link-local source, valid type/code/options, and on-link provenance. RA is not cryptographically authenticated: accept the first valid router candidate, retain it only for its advertised lifetime, and do not replace a live candidate with a conflicting RA. Document that a hostile first RA can cause route denial and that deployment networks should enforce RA Guard.
- Form SLAAC interface IDs from fresh RNDR-backed DRBG output, set the required IID bits, and run DAD before enabling an address. Do not derive the IID from the MAC address.
- Give learned neighbors a bounded reachable lifetime; transition them to stale, probe with bounded unicast NS retries on use, and discard/re-resolve after failed probes. A failed router neighbor must not leave packets using a stale route indefinitely.
- Use the existing one-second-before-lease-expiry transmit cutoff for address/router expiry too: stop ordinary output at the conservative cutoff, and fail closed at the actual lifetime deadline.
