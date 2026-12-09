<!-- SPDX-License-Identifier: Apache-2.0 -->
# K18 ARM product HTTPS integration

**Status:** implementation design for the first production HTTPS milestone  
**License:** Apache-2.0

## Goal

Turn the existing normal K18 ARM network product from DHCP-only into a bounded, single-connection HTTPS static-site server. Keep the UEFI/kernel, TCP service, HTTP router, TLS state machine, and cryptography in handwritten AArch64 assembly. Host-side Python remains build and test tooling. Only this initial HTTPS path is in scope; DHCP renewal, multiple live clients, out-of-order TCP, IPv6 production, and SMP remain later parity work.

## Product flow

1. Keep the current strict UEFI handoff, platform checks, MMU, clock, virtio initialization, and DHCP lease path unchanged.
2. After `LEASE_BOUND`, branch to a production HTTPS callback (parallel to, but separate from, the existing test callbacks). It initializes RNDR/CTR_DRBG and fails closed if entropy is unavailable.
3. Initialize the bounded TCP service on port 443. The service accepts at most one active IPv4 peer and owns the tuple, buffers, TCP timers, and queue interaction. Add a documented service event/accessor for accepted and closed transitions; product code must not depend on private service-state offsets.
4. On passive open, initialize one TLS connection using the externally provisioned certificate flight and P-256 scalar. The current TLS ABI has only one immutable deadline set at init, so add a checked deadline-update API (or equivalent reviewed state-machine API) before product use. Enforce a finite handshake deadline, then a finite idle deadline refreshed only by authenticated application progress. Do not start a connection deadline before a client is accepted.
5. Receive TCP bytes into service-owned memory, frame complete TLS records, and pass them to the TLS state machine. Do not expose or route plaintext until client Finished has authenticated and each application record has passed AEAD authentication.
6. For authenticated application data, accumulate one complete bounded HTTP request (maximum 16 KiB), call `k18_http_route` against the immutable packed site descriptor, and stream the returned borrowed response span. GET and HEAD use the router's prebuilt response selection; close responses honor the close flag.
7. Seal each outgoing fragment with `k18_tls13_connection_output`, then send it through the TCP service in slices no larger than 1024 bytes. Advance each cursor only after the service accepts the bytes; when TX completion is pending, poll TCP and resume without resealing or resubmitting accepted data.
8. On normal completion, emit TLS `close_notify`, drain its ciphertext through TCP, then perform TCP close and allow the bounded connection state machine to finish. On fatal TLS/protocol/timeout errors, use the reviewed fatal-alert result if safe to send, drain it if produced, and close TCP. Authentication failures must not provoke an oracle response; close without reflecting alert details.
9. After close or terminal failure, erase per-connection TLS and request buffers before allowing the next passive open. Static site and identity inputs are immutable for the life of the server.

## Build and secret boundary

- Add a dedicated HTTPS product build wrapper. It accepts explicit local site directory, certificate chain, private key, and output paths; packages the site and identity into ignored `build/phase2` artifacts; creates an ephemeral ignored manifest and generated include directory; and invokes the existing assembly builder with the product policy enabled.
- Do not add any real certificate, private key, generated identity include, or site artifact to tracked source. The public source release contains the wrapper, site packer, identity validation, and instructions only.
- Product policy should permit P-256 and DER signing sources only for the HTTPS product manifest and continue rejecting test sources/defines. The policy decision must be explicit and tested; a generic bypass flag is not acceptable.
- Identity validation must verify DER structure, key match, certificate validity window, server-auth EKU, acceptable SAN for the configured public name, and signatures across the supplied chain. Root trust remains client-side. A local self-signed test identity is allowed only through a clearly named test flow.
- The build should refuse inputs/outputs that resolve through symlinks into tracked source, and should leave no private input material in output logs or generated metadata.

## Bounds and lifecycle

- One active IPv4 TCP connection; one TLS connection context; no heap allocation.
- HTTP request max 16 KiB; TLS handshake/record/transcript limits remain those in `tls13_connection.inc`; response is borrowed from immutable site data and streamed in bounded chunks.
- A request that is incomplete stays in the fixed request buffer; over-limit, malformed, duplicate Host, or parser errors select bounded error behavior and close.
- Handle coalesced TLS records and TCP chunks without losing suffix bytes. Never overwrite RX bytes until consumed; never reuse an outstanding TX frame.
- Keep per-connection handshake deadline and idle deadline separate. The TLS deadline-update API must reject invalid context/state, past deadlines, and wraparound. Use checked physical-counter arithmetic. Every poll path checks TLS and TCP timers; avoid `WFE` while timers are polled.
- Preserve strict boot-time FDT/MMIO/DMA checks. HTTPS must not expand platform authorization or bypass DMA ownership APIs.

## Acceptance evidence

1. Host checks cover build wrapper input validation, ignored-output placement, identity SAN/EKU/expiry/chain-signature/key mismatch, site artifact bounds, and product manifest provenance.
2. Assembly model checks cover explicit connection accept/close/reuse events, TLS deadline update/rejection, request accumulation, Host/path/method errors, GET/HEAD, compression and ETag selection, TLS output fragmentation, busy TX resumption, timeout refresh rules, fatal TLS cleanup, and zeroing of connection buffers.
3. Strict-QEMU product boot obtains DHCP and listens on port 443. An independent OpenSSL client validates the provided test certificate, completes TLS 1.3, and retrieves representative packed paths with GET and HEAD.
4. Negative interoperability covers missing/invalid entropy, untrusted certificate, malformed HTTP, tampered TLS records, handshake/idle timeout, and a second connection after clean close. Test keys and hooks are absent from the product artifact.
5. Run complete host and Phase 2 gates, existing DHCP/TCP/TLS interop regressions, product linker/source provenance checks, license scan, and `git diff --check`.

## Known release boundary

Strict-QEMU success is virtual-machine evidence, not physical-board certification. Until a physical AArch64 UEFI/virtio-net board is exercised, state that limitation in release notes. The initial service is intentionally single-connection and DHCP lease renewal is not yet in parity with AMD64 K18.
