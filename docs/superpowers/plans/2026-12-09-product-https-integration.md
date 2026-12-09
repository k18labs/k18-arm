<!-- SPDX-License-Identifier: Apache-2.0 -->
# Product HTTPS integration plan

**Design:** [`2026-12-09-product-https-integration.md`](../specs/2026-12-09-product-https-integration.md)

## Task 1: Public TCP lifecycle API

- Add a generation-tagged event API for accepted, closed, and reset connections.
- Keep internal service state private to `net_service.S`.
- Add model coverage for event ordering, generation reuse, and no-connection state.
- Run the bounded TCP service model and QEMU echo regressions.

## Task 2: TLS deadline and fatal-result APIs

- Add checked handshake/idle deadline update behavior to the caller-owned TLS context.
- Ensure fatal handling distinguishes authenticated records from unauthenticated AEAD failures.
- Return a bounded alert result only when safe; erase secrets before returning fatal status.
- Add model tests for every error class, deadline overflow/past values, state cleanup, and alert record format.
- Run all TLS connection models and TLS-over-TCP interoperability regression.

## Task 3: Local HTTPS build inputs

- Add a wrapper accepting site directory, certificate chain, private key, DNS name, and output directory.
- Restrict build outputs to ignored `build/phase2`; generate a temporary manifest and identity include there.
- Add product-policy authorization for P-256/DER only for the explicit HTTPS product manifest.
- Validate certificate times, server-auth EKU, SAN, chain signatures, and key match; never log secret bytes.
- Add failure tests for path escapes, symlinks, invalid certificates, and accidental tracked output.

## Task 4: Assembly HTTPS application

- Add `src/arm64/net_https_app.S` and ABI include; keep all serving logic in AArch64 assembly.
- Start only after DHCP lease acquisition; initialize RNG and TCP listener on 443.
- Use public lifecycle events to create/reuse the TLS context and per-peer deadlines.
- Accumulate bounded TLS records and a complete HTTP request; route via `k18_http_route` only after authenticated Finished/application data.
- Stream the immutable response by sealing bounded TLS fragments and sending 1 KiB TCP segments with explicit cursors and backpressure handling.
- Handle peer close, fatal TLS result, normal `close_notify`, TCP close, timeout, and zeroing before connection reuse.
- Add assembly model coverage for RX suffix preservation, incomplete requests, GET/HEAD, output cursor resume, TX BUSY, timeout, and cleanup.

## Task 5: Product manifest and live acceptance

- Add only required assembly sources to an explicit HTTPS product manifest.
- Keep test entropy, generated credentials, test adapter, and deterministic HTTP fixtures excluded.
- Extend strict-QEMU product smoke to launch an OpenSSL 3 client, validate the test certificate, and fetch GET/HEAD fixtures.
- Add negative live checks for absent RNDR, invalid cert, malformed request, bad record authentication, timeout, and sequential connection reuse.
- Run `make host-check`, product build provenance checks, TLS/TCP regressions, `make phase2-check`, license/header audit, and `git diff --check`.

## Task 6: Release readiness

- Update README, architecture, roadmap, and deployment instructions to describe required local identity/site inputs and supported strict-QEMU profile.
- State explicitly that physical-board validation, DHCP renewal, multi-client service, IPv6 production, and SMP remain open.
- Verify no generated secret/site files are tracked; only then prepare the public source release and Apache-2.0 notices.
