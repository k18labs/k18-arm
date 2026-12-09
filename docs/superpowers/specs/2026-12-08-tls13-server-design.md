# K18-ARM bounded TLS 1.3 server design

## Intent

Port K18's TLS server behavior to handwritten AArch64 assembly and use K18-ARM's reviewed crypto primitives. Keep TLS connection processing independent from virtio and TCP so protocol state can be tested without a device. After standalone validation, connect the module to the bounded single-connection TCP service.

## Product profile

- TLS 1.3 only, cipher suite `TLS_AES_128_GCM_SHA256` (0x1301).
- X25519 key exchange, with one HelloRetryRequest if the client offers the group but no share.
- Server authentication with an embedded certificate chain and ECDSA P-256 `CertificateVerify`.
- No client certificates, TLS 1.2, tickets, PSK resumption, 0-RTT, key updates, or post-handshake authentication in the initial profile.
- At most four certificates. Build-time tooling parses PEM, validates DER structure and chain bounds, verifies the private key matches the leaf certificate, and emits only the public chain plus the private scalar needed by the signer. Private inputs are supplied by the local release build and are never checked in.
- Require RNDR-backed CTR_DRBG readiness before TLS. On seed, health, or reseed failure, refuse the handshake and wipe transient secrets.
- Cap the accumulated transcript at 64 KiB, the ClientHello at 16 KiB, each TLSInnerPlaintext at 16,385 bytes including its content type and padding, and each connection to a fixed handshake/record budget and physical-counter deadline. Do not reuse an AEAD nonce; close before the record sequence reaches its configured limit.

## Architecture

`k18_tls_server_init` validates an immutable certificate-chain descriptor and a scalar descriptor created by the build tool. `k18_tls_server_start` accepts one complete bounded ClientHello handshake message, parses nested vectors by declared lengths, negotiates only the profile above, performs X25519, constructs the ServerHello/EncryptedExtensions/Certificate/CertificateVerify/Finished flight, and returns output bytes and a per-connection state. If a key share is absent but X25519 is offered, it emits a single HRR and records the required transcript transformation. Any second HRR requirement, malformed extension, unsupported profile, low-order X25519 result, entropy error, signature error, or capacity failure fails closed.

`k18_tls_server_input` accepts one complete TLS record. During handshake it authenticates/decrypts with handshake traffic keys and checks the client's Finished using constant-time comparison before marking the connection established. During application data it authenticates before exposing plaintext, advances the read sequence only on a valid record, and returns a borrowed plaintext view valid until the next call. Alerts and close-notify are parsed explicitly. Invalid tags or sequence mismatches do not expose plaintext or advance state. `k18_tls_server_output` seals caller data using the application traffic key, correct record nonce derivation and outer application-data record framing; it advances the write sequence only after a complete output is produced. All secret temporaries and connection secrets are wiped on fatal error or close.

The API uses caller-owned, fixed-size state and buffers. It performs no allocation, MMIO, TCP calls, or unbounded loops. The TLS state machine is single-core and one-connection for this milestone. Certificate parsing is a build-time task; the running server sends the prepared DER chain but does not act as a client or validate arbitrary peer certificates.

## Test strategy

- Assembly RAM models test profile negotiation, strict nested-vector bounds, HRR transcript handling, deterministic test-only entropy, low-order X25519 refusal, traffic-secret derivation, Finished verification, AEAD tamper rejection, record sequence boundaries, fatal-error wiping, and output capacity failure.
- Test-only deterministic key/nonce hooks are excluded by the product manifest.
- Host tests validate the certificate generator against malformed PEM/DER, chain count/size bounds, key mismatch, unsupported curves, and deterministic output.
- Interoperability tests use an external TLS 1.3 client against a local QEMU product TCP service with a generated test certificate. The production image must not contain test keys or hooks.
- Product ELF checks prove assembly-only linkage, no undefined imports/relocations/W+X, no test symbols, and no private-key material from the test fixtures.

## Security constraints

The profile follows the original K18 TLS service, not a general-purpose TLS library. It must reject unsupported extensions and malformed lengths before any out-of-range read/write. Cryptographic comparison of Finished and AEAD tags is constant-time. All per-connection secrets, scalar copies, shared secrets, Finished keys, and scratch buffers are wiped on completion or error. The implementation must not send application data until the peer Finished is authenticated. There is no fallback cipher or plaintext response on TLS port 443.

## Dependencies and limits

The existing ARM sources provide SHA-256, HMAC/HKDF, X25519, AES-128-GCM, a P-256 signer, DER encoding, and RNDR/CTR_DRBG models. They are not all linked into the product, and P-256 signing currently emits raw `r||s`; the TLS encoder must wrap the signature as the handshake's DER ECDSA form. A bounded TCP service must supply complete ordered byte streams and must copy TLS plaintext before reusing RX DMA. This design does not claim multiple concurrent TLS sessions, TCP out-of-order reassembly, physical-board support, or site serving.

## Apache license

New K18-ARM source and build tooling remain under the repository's Apache License 2.0. Certificate/key files used for local builds are deployment inputs and are not included in source releases.
