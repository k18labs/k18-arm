# Security policy

## Status and scope

K18 ARM is under active development. Its HTTP and TLS service has passed host tests
and QEMU integration tests, but it is not yet a production release. The full packed
system payload exceeds the documented 18,000-byte limit, and deployment artifacts are
not authenticated by the boot chain.

The loader checks K18Z bounds and CRC, validates the AArch64 ELF layout and supported
relocations, and enforces W^X mappings. The CRC detects accidental corruption; it does
not prove who produced `KERNEL.KZ`. UEFI Secure Boot authenticates the EFI loader only
when configured with an enrolled trust chain; this project does not yet verify a
signature over the separately loaded kernel, site, or identity. Do not treat volume
integrity as guaranteed.

## Security invariants

- Do not use firmware networking after `ExitBootServices`.
- Reject malformed device-tree, ELF, packed-kernel, site, identity, and network inputs
  before dereferencing or allocating from attacker-controlled lengths.
- Keep writable and executable mappings separate. Site and identity memory stays
  read-only after handoff.
- Seed the DRBG from UEFI entropy, require AES/PMULL/RNDR support, fail closed on RNG
  failure, and serialize shared DRBG state across CPUs.
- Keep virtio and TCP state on CPU0. Worker input is bounded, generation-tagged, and
  returned through release/acquire completion queues before CPU0 resumes slot work.
- Bound HTTP request-header time and TLS handshake time independently of TCP activity;
  incomplete requests are reset so periodic packets cannot keep scarce slots open.
- Bound response stalls by newly acknowledged TCP progress; duplicate ACKs and zero-window
  updates do not extend the response deadline.
- Wipe per-connection TLS and temporary secret state when slots close or are reused.
- Keep deployment private keys out of source control. `IDENTITY.BIN` contains the
  server private scalar and must be handled as a secret.

## Reporting

Do not publish an unpatched vulnerability or include private keys in an issue. When
this repository is hosted with private vulnerability reporting enabled, use that
channel. Until then, contact the repository maintainer privately and include the
affected revision, impact, and a minimal reproduction. Avoid sending live credentials
or customer data.
