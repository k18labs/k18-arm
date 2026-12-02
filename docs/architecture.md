# K18 ARM64 Design

## Goal

Build a separate AArch64 edition of K18 that boots as a bare-metal UEFI system and
serves the same static sites as the x86-64 edition. Keep the project in its own Git
repository at `k18-arm/`.

## Target

- 64-bit AArch64 systems booting through UEFI from `EFI/BOOT/BOOTAA64.EFI`.
- QEMU `virt` with the `virtio-net` MMIO transport as the reproducible reference machine.
- Firmware loads a small AArch64 EFI loader. The loader gathers the UEFI memory map and
  device tree, exits boot services, and transfers control to a freestanding kernel.
- The kernel owns memory protection, timers, entropy, virtio queues, and network protocol
  handling after the handoff. No firmware networking stack is used.
- The TCP listener uses stateless SYN cookies authenticated with HMAC-SHA256 and a per-boot
  32-byte key. A production `net_init` caller must obtain that key from the runtime DRBG;
  never derive it from the DHCP transaction ID or initial sequence number. The current
  QEMU protocol image uses an explicit deterministic test key and is not a production image.
- The initial supported CPU feature set requires AArch64 AES and polynomial-multiply
  crypto instructions plus the RNDR instruction. The boot path must detect missing
  features and stop before serving TLS.
- The TLS 1.3 server uses TLS_AES_128_GCM_SHA256, X25519, and ECDSA P-256 signatures.
  TLS stream state is fixed-size and bounded per TCP slot; the caller retries queued
  writes through the TCP streaming API and wipes stream state when a slot closes.

## Behavior to preserve

- Build a bootable image from a certificate, static site, and optional fixed IP settings.
  `IDENTITY.BIN` stores an 8-byte `K18ID1\0\0` magic, a 32-byte big-endian P-256
  private scalar, a 4-byte big-endian TLS Certificate-body length, and the leaf-first
  Certificate body. `tools/mkidentity.py` checks that the key matches the leaf
  certificate and writes the private output atomically with private-file permissions.
- DHCP/ARP and IPv4/TCP support, bounded connection memory, retransmission, and streaming
  responses; retain IPv6 when the image is built with an IPv6 address.
- TLS 1.3 server behavior and algorithms matching K18: X25519, ECDSA P-256,
  SHA-256/HMAC/HKDF, AES-128-GCM, and a seeded/reseeded DRBG.
- Static HTTP GET and HEAD, port 80 redirect or configured page, content negotiation,
  precompressed gzip and Brotli variants, and representation-specific ETags. The site
  packer uses the pinned `Brotli==1.1.0` build dependency; the kernel stores and streams
  compressed bytes and has no runtime compression decoder.
- Preserve the current security properties: constant-time secret operations, fail-closed
  randomness, no writable executable memory, and bounded parsing of untrusted packets.
- Report the system payload against the original 18,000-byte reference, excluding the
  site and EFI loader. The approved ARM profile keeps K18 behavior when it exceeds that
  reference; do not remove features to force a smaller image.

## Implementation shape

- Use AArch64 assembly for the entry and hot crypto/network routines, and freestanding C
  for UEFI handoff, MMIO discovery, and code where it is smaller and easier to audit.
- Keep reusable protocol requirements and vector inputs from K18, but do not include or
  translate x86-only boot, PCI port-I/O, APIC, PIT, RDTSC, AES-NI, PCLMUL, or RDRAND code.
- Start with one CPU and the QEMU virtio-net MMIO device. Add SMP only after the single-
  CPU memory, queue, and timer ownership rules are verified; the finished edition must
  support the same multicore workload as K18.
- Build the EFI loader and kernel with Clang/LLD targeting AArch64. Keep all tools and
  generated outputs reproducible from a clean checkout.

## Verification

- Host-side tests cover checksums, crypto vectors, and protocol parsing at malformed and
  boundary lengths.
- A clean build emits the AArch64 EFI path and a bootable disk image with a reproducible
  system payload; report its measured size against the original reference.
- QEMU UEFI boot tests verify memory handoff and W^X before checking virtio-net, DHCP,
  HTTP, and a verified TLS 1.3 client request. Test the final image with hostile protocol
  inputs and the same crypto/TLS vector suites used for K18.
- Documentation states required CPU features, image layout, QEMU invocation, deployment
  steps, and known hardware limits.
