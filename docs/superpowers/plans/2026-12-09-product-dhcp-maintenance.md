# Product DHCP Lease Maintenance Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox syntax and each task receives an independent review.

**Goal:** Maintain the live IPv4 HTTPS service through DHCP T1 renewal and T2 rebinding, and fail closed on NAK or lease loss.

**Architecture:** Keep the DHCP client active after initial binding and integrate it into the existing bounded service loop. The service remains the sole RX owner and serializes DHCP/TCP on the existing TX queue. A same-address ACK refreshes lease state without resetting TCP/TLS.

**Tech Stack:** AArch64 assembly product, Python host/QEMU harnesses, existing strict QEMU and OpenSSL tooling.

**Spec:** `docs/superpowers/specs/2026-12-09-product-dhcp-maintenance-design.md`

## Global Constraints

- Product logic remains hand-written AArch64 assembly.
- Preserve strict FDT, MMU, DMA coherency, descriptor ownership, and monotonic-counter deadline checks.
- `net_service` remains the sole RX borrower/rearmer and recognizes validated DHCP before TCP filtering.
- Never call `k18_dhcp_client_next_tx` without a safe TX slot because the call records the send attempt.
- DHCP T1 uses leased source IP and UDP 68→67; T2 uses broadcast Ethernet/IP; all UDP checksums are valid.
- Direct DHCP replies require outer IPv4 source == option 54 server ID. Relayed replies require outer IPv4 source == nonzero `giaddr`; DHCP client XID/MAC/server-ID checks remain authoritative. For T2, a valid alternate server may reply.
- T1 targets the server IP and ARPs for the server on-subnet or the validated leased gateway off-subnet. With no usable gateway, defer T1 without consuming a send attempt and allow T2.
- Same-address ACK updates lease/timers atomically and preserves TCP/TLS generation. NAK/expiry disables stale-IP output and wipes connection/app state.
- Keep fixtures, deterministic peers, and test entropy out of product objects. Root code is Apache-2.0; retain separate third-party notices.

## Review Focus

- Malformed, relayed, and alternate-server DHCP responses cannot bypass outer packet checks or DHCP client transaction validation; Task 1 tests this.
- T1 ARP selects the correct on-link server or off-link gateway and bounded failure falls through to T2; Task 2 tests this.
- TX contention cannot consume DHCP retries or duplicate a prepared datagram; Task 2 tests this.
- Same-address ACK cannot reset live TCP/TLS or partially update lease metadata; Task 3 tests this.
- NAK, expiry, outstanding TX, and failed queue reset cannot permit old-address traffic or unsafe DMA reuse; Task 3 and Task 4 test this.

---

### Task 1: Single-owner DHCP receive demultiplexing

**Files:**
- Modify: `src/arm64/net_service.S`
- Modify: `src/arm64/net_service_abi.inc`
- Modify: `src/arm64/net_runtime.S`
- Modify: `src/arm64/net_runtime_abi.inc`
- Modify: `src/arm64/net_dhcp.S`
- Modify: `src/arm64/net_dhcp_abi.inc`
- Modify: `test/net_service_model.S`
- Modify: `test/test_net_service_model.py`
- Modify: `test/net_runtime_model.S`
- Modify: `test/net_dhcp_model.S`
- Modify: `test/test_net_dhcp_model.py`

**Interfaces:** Extend the timed DHCP parse result to include `giaddr` at offset 40 and a total size of 48 bytes. Add a bounded runtime DHCP input path that receives a parsed payload and verified outer provenance, then calls `k18_dhcp_client_input(client, payload, bytes, now)`. RX remains borrowed only until the DHCP client has consumed the payload; rearm exactly once on every path.

- [ ] Add service model cases for UDP 67→68 valid direct ACK, valid relayed ACK (`giaddr` equals outer source), T2 alternate server, bad source/provenance, bad nonzero UDP checksum/length, accepted zero UDP checksum (valid IPv4 behavior), non-DHCP IPv4/TCP, and single rearm after every consumed/dropped frame.
- [ ] Assert invalid DHCP does not update the client lease, service generation, or RX ownership ledger.
- [ ] Implement DHCP-before-TCP RX classification and exact source provenance rules from the spec.
- [ ] Run `python -m pytest test/test_net_service_model.py test/test_net_runtime_model.py -q`.

### Task 2: Serialized T1/T2 transmit and route selection

**Files:**
- Modify: `src/arm64/net_runtime.S`
- Modify: `src/arm64/net_runtime_abi.inc`
- Modify: `src/arm64/net_service.S`
- Modify: `test/net_runtime_model.S`
- Modify: `test/test_net_runtime_model.py`
- Modify: `test/net_service_model.S`

**Interfaces:** Add a bounded maintenance step called once per `k18_net_service_step`. It checks TX pending/descriptor ownership before calling `k18_dhcp_client_next_tx`; successful DHCP packets are submitted exactly once through `k18_net_runtime_tx_submit`. Add bounded ARP resolution for the DHCP next hop with retry/deadline state.

- [ ] Add model cases for T1 unicast frame fields/checksums, T2 broadcast frame fields, on-subnet server ARP, off-subnet gateway ARP, missing gateway deferral, ARP timeout, pending TCP TX, and no retry consumption while TX is busy.
- [ ] Assert no HTTPS peer MAC is reused as the DHCP next-hop MAC without validated route provenance.
- [ ] Implement bounded next-hop selection and DHCP queue serialization while preserving the final lease cutoff guard.
- [ ] Run runtime/service models and `make check-assembly-only kernel-elf-check`.

### Task 3: Lease refresh and terminal loss handling

**Files:**
- Modify: `src/arm64/net_runtime.S`
- Modify: `src/arm64/net_service.S`
- Modify: `src/arm64/net_service_abi.inc`
- Modify: `src/arm64/net_https_app.S`
- Modify: `test/net_runtime_model.S`
- Modify: `test/net_service_model.S`
- Modify: `test/test_net_runtime_model.py`
- Modify: `test/test_net_service_model.py`
- Modify: `test/test_qemu_https_product_smoke.py`

**Interfaces:** Add atomic application of an accepted same-address lease result, with the existing runtime lease snapshot and cutoff recomputed before the service can send again. Add/verify a terminal lease-lost path that invalidates service lifecycle, causes the HTTPS callback to wipe its full TLS/application state, and leaves queue/DMA reclamation to validated completion or successful device reset.

- [ ] Add tests that same-address T1/T2 ACK updates lease deadline/cutoff and preserves active TCP generation and TLS keys.
- [ ] Add tests that NAK and actual expiry block all service operations, wipe sensitive state, handle a pending frame through bounded reset, and never reclaim DMA after reset failure.
- [ ] Add tests that a lease refresh advances the cutoff, while a stale caller timestamp cannot bypass the fresh counter check.
- [ ] Implement atomic refresh and terminal lease-loss behavior; do not auto-reacquire a new address in this plan.
- [ ] Run focused runtime/service/TLS models and strict-QEMU DHCP/HTTPS acquisition gates.

### Task 4: Short-lease strict-QEMU renewal/rebind acceptance

**Files:**
- Create or modify: `tools/qemu_product_dhcp_smoke.py`
- Create or modify: `test/test_qemu_product_dhcp_smoke.py`
- Modify: `Makefile`
- Modify: `docs/roadmap.md`
- Modify: `docs/architecture.md`
- Modify: `SECURITY.md`

**Interfaces:** Extend the controlled QEMU DHCP peer with short test leases and explicit T1/T2 timing, without adding test peer code to the product manifest. The HTTPS client establishes a connection before T1 and verifies same-socket service after renewal.

- [ ] Add harness tests for missing lease/renew/rebind/HTTPS markers, malformed lease values, startup failure, and bounded timeout.
- [ ] Add strict-QEMU scenarios for same-server T1 ACK, T1 silence followed by alternate-server T2 ACK, NAK, expiry, and expiry while TCP TX is pending.
- [ ] Require the peer to observe correctly addressed/checksummed DHCP packets and prove ordinary stale-IP TCP output stops at cutoff.
- [ ] Run focused model tests, `make host-check`, assembly/ELF checks, strict DHCP and HTTPS gates, `make phase2-check`, and `git diff --check` using `TMPDIR=/home/imattas/k18-test-tmp` under WSL.
- [ ] Update roadmap/security docs only to match verified behavior; keep stock AAVMF fail-closed.

## Final review

Run an independent review of DHCP packet provenance, timer transitions, ARP route selection, service RX/TX ownership, lease refresh atomicity, sensitive-state wiping, and reset-failure behavior. Resolve high-impact findings and rerun focused and aggregate gates.
