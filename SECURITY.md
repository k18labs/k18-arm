# Security policy

## Status and scope

K18 ARM is an open-source source release under active development. Its HTTP and TLS
service has passed host tests and QEMU integration tests, but the project has not been
validated for production hardware deployment. Public source releases do not include
signed EFI or disk-image binaries.

The production sealed loader checks compile-time SHA-256 pins for the exact
`KERNEL.KZ`, `SITE.BIN`, and `IDENTITY.BIN` bytes before unpacking or copying the kernel.
The image builder also checks that inputs still match the generated pins. These hashes
bind artifacts to the loader build; they are not signatures by themselves. They provide
an authenticity chain only when the sealed EFI application is signed by a trusted key
and firmware Secure Boot is enforced with that key enrolled. This repository does not
provide or enroll a signing key. Development and test EFI applications are intentionally
unsealed and must not be used for deployment.

The K18Z CRC remains an accidental-corruption check, while SHA-256 pin checks enforce
the build-time artifact match. There is no rollback protection: an older, correctly
signed loader and its matching artifacts may still boot. The QEMU pin test verifies
matching and tampered artifact behavior with test firmware; it does not validate Secure
Boot key enrollment or signature enforcement. The loader also validates the AArch64 ELF
layout and supported relocations, and enforces W^X mappings.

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
