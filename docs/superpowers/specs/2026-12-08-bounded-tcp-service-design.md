# Bounded single-connection TCP service design

## Intent

Connect K18-ARM's existing TCP parser, packet builders, and passive-open connection state machine to the live virtio/DMA runtime. This creates a reusable TCP path for TLS and HTTP while keeping receive-buffer ownership explicit.

## Scope

- Single-core, one established IPv4 connection at a time, with fixed RX/TX queue and application-buffer limits.
- Listen on the configured service port after the DHCP lease is bound; first integration uses a test-only bounded echo handler, then the same callback path can serve HTTP.
- Accept only unfragmented IPv4/TCP packets addressed to the leased IPv4 address and configured port. Use the source MAC from the validated Ethernet frame for replies; no outbound route discovery is needed for passive responses.
- Use the existing TCP checksum/parser and connection state machine, plus bounded Ethernet/IPv4/TCP builders. Reject or ignore packets outside the selected tuple and unsupported fragments/options.
- Poll retransmission/close timers on every bounded network step. Honor retry, FIN_WAIT_2, and TIME_WAIT deadlines already encoded by the connection model.

## Ownership model

`k18_net_runtime_rx_poll` returns at most one completed packet as a borrowed view after validating the used entry and returning that packet page to CPU ownership. The view is valid only until `k18_net_runtime_rx_rearm`; the service must finish parsing and copy any payload that outlives the call before rearming. `k18_net_runtime_tx_submit` copies a bounded frame into the runtime's fixed TX page and publishes it only after a prior completion returns that page to CPU ownership. No service code receives raw queue state or DMA handles.

## Packet path

For each borrowed frame, validate Ethernet, IPv4 destination/source/length/checksum, then TCP tuple/checksum and sequence fields. The first accepted SYN initializes the single connection state and emits its SYN-ACK. Subsequent packets are delivered to the connection state machine; any returned SEND action is encoded as TCP, IPv4, and Ethernet into a bounded scratch frame and copied through the runtime TX API. Application payload is copied into connection/service-owned memory before the RX buffer is rearmed. A second SYN while the slot is occupied is ignored or answered with a bounded refusal; it must not overwrite live state.

## Limits and exclusions

This milestone does not add out-of-order reassembly, SYN cookies, SACK/window scaling, multiple simultaneous connections, IPv6 TCP, interrupts, SMP, TLS, or production HTTP. It is a compatibility bridge to K18's existing single-connection model, not full network-stack parity. Any malformed packet, queue error, failed ownership transition, or expired deadline leaves device-owned memory unavailable for reuse and moves the service to a stable error/closed state.

## Acceptance

- RAM-model coverage for IPv4/Ethernet/TCP composition, SYN/SYN-ACK/ACK, payload copy before rearm, duplicate/foreign tuples, bad checksums, malformed lengths, retransmission deadlines, FIN/close, buffer exhaustion, and stable failures.
- Strict QEMU host-forwarded TCP test completes a full connection and bounded echo, then verifies a second connection succeeds after the first closes.
- Product manifest includes only production assembly; the echo handler stays test-only until replaced by HTTP/TLS.
- Stock AAVMF still fails closed at missing FDT. Strict QEMU results are not hardware support claims.
