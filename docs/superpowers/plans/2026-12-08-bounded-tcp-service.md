# Bounded TCP Service Implementation Plan

**Goal:** Build a live bounded IPv4 TCP path after the product DHCP runtime, preserving DMA ownership and the assembly-only product rule.

**Design:** `docs/superpowers/specs/2026-12-08-bounded-tcp-service-design.md`

## Tasks

1. Add public, checked runtime APIs for borrowed RX completion/rearm and copied TX submission. Preserve all current DHCP behavior and queue invariants; add isolated model tests for incomplete/no-data, malformed completion, ownership errors, and rearm failure.
2. Complete Ethernet and IPv4 frame builders, then test exact headers/checksums, capacity/overflow, invalid address fields, and untouched output on failure.
3. Add `net_service.S` and ABI for a single bounded listener backed by `k18_net_tcp_parse`, `k18_tcp_conn_*`, and the packet builders. Validate tuple and checksums, copy borrowed payload before rearm, and never reuse an outstanding TX buffer.
4. Add test-only connection models for handshake, ACK/data/echo, retransmit, tuple mismatch, malformed packet, capacity, FIN/close, timeout, and reuse after close. Keep test-only echo callbacks out of the product manifest.
5. Add strict-QEMU TCP host-forwarding test with finite connection/serial deadlines; require complete host-side SYN/SYN-ACK/ACK/data/echo evidence and successful follow-up connection.
6. Integrate the runtime state transition after DHCP BOUND while keeping the echo behavior test-only. Keep port 80/443 closed until HTTP/TLS is separately implemented and reviewed.

## Review gates

- Review queue access and borrowed pointer lifetimes independently.
- Verify malformed or unsupported traffic cannot advance connection state or release a device-owned page.
- Run full host and Phase 2 checks, strict-QEMU DHCP regression, and new TCP interoperability tests.
- Preserve Apache-2.0 and assembly-only product provenance.
