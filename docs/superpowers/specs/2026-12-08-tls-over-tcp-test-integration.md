# Test-only TLS-over-TCP integration design

## Goal

Prove that the assembly TLS 1.3 connection state machine interoperates with an independent OpenSSL 3 TLS client when carried by K18 ARM's existing single-connection TCP service. Keep this test image separate from the product manifest until live interoperability, alerts, HTTP routing, and release reviews pass.

## Existing interfaces

- `k18_net_service_step(now)` advances the single TCP listener and queues at most one Ethernet frame.
- `k18_net_service_receive(buffer, capacity)` copies one ordered TCP payload of at most 1024 bytes out of the service's borrowed RX slot.
- `k18_net_service_send(data, length, now)` accepts at most 1024 bytes and allows only one pending TX frame. `QUEUED` means the bytes were accepted; callers must advance their output offset once and must not resubmit them. The service must be stepped until its pending frame drains before queueing more.
- `k18_tls13_stream_feed(state, input, length, result)` buffers partial record headers/bodies and returns at most one complete record with an exact consumed count. The complete record is borrowed until `k18_tls13_stream_release`.
- `k18_tls13_connection_input(ctx, record, length, output, capacity, now)` consumes one complete record and returns a wire output, authenticated application bytes, or a state event. The connection's largest handshake flight fits its 65536-byte output contract.

## Adapter behavior

The test-only loop owns one 1024-byte TCP input buffer, stream state, 120 KiB TLS connection state, and a 65536-byte TLS output buffer. It preserves a TCP input suffix while processing multiple TLS records from one segment. It releases each borrowed TLS record only after the connection API finishes with it. Authenticated application input is handled only after `CONN_DATA`; the test server returns a fixed short HTTP response through `k18_tls13_connection_output`.

The output loop stores a byte offset into the TLS output buffer. It submits 1024-byte chunks to the TCP service, advances the offset after `OK` or `QUEUED`, waits for each pending Ethernet/TCP frame to drain, then submits the next chunk. It does not modify/reuse the TLS output buffer until every byte is accepted. TCP and TLS deadlines are polled on every loop iteration. Peer `close_notify` triggers a TLS `close_notify` response and TCP close; all error paths park without a success marker.

The integration image uses the real RNDR-backed CTR_DRBG and production P-256 signer. It must never reuse the echo test's deterministic `k18_random_bytes` stub or the deterministic TLS model signer. If the QEMU CPU profile does not expose FEAT_RNG and return healthy RNDR values, the live test fails closed and records that requirement; it must not substitute deterministic entropy.

## Test-only identity and client

The host harness generates an ephemeral P-256 test certificate with a `localhost` SAN and a matching signer scalar in an ignored `build/phase2/` directory. It builds a separate test manifest that includes the identity only in that generated image. OpenSSL connects through QEMU host forwarding with TLS 1.3, AES-128-GCM, X25519, ECDSA P-256/SHA-256, hostname verification, and the generated certificate as its trust anchor. The client sends a bounded GET request, checks the exact authenticated response, observes clean close, and rejects fallback or an unexpected chain.

## Explicit non-goals

- No TLS, identity, RNG, or HTTP code is added to `arm-product.json` by this milestone.
- No claim of multiple concurrent connections, IPv6 service, physical-board support, browser compatibility, or general TLS compliance.
- This test does not resolve the connection module's current behavior of closing silently on local fatal errors; that remains a release/conformance blocker.

## Acceptance

- A separate manifest builds the complete test image with assembly-only product objects and no deterministic test hooks.
- The strict QEMU live path obtains DHCP and accepts a verified OpenSSL TLS 1.3 connection.
- TCP segmentation splits a TLS header/body and coalesces multiple records without loss or duplicate processing.
- The server flight is transmitted through bounded 1024-byte TCP service sends with backpressure and retransmission handling.
- The client verifies `localhost`, receives the expected response as TLS application data, and completes `close_notify`.
- Malformed/truncated records, RNG unavailability, TLS timeout, bad certificate trust, and output-capacity failure cannot produce the success marker.
