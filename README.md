# K18 ARM

K18 ARM is a separate AArch64 implementation of K18. It boots from UEFI and runs a
freestanding kernel on QEMU `virt` or compatible AArch64 hardware. The kernel owns
virtio-net, DHCP, TCP, TLS 1.3, and static-site response handling after boot services
end.

## Current status

The boot path, W^X mappings, virtio-net, DHCP, IPv4/IPv6 TCP, TLS 1.3, K18S site format,
and HTTP/TLS service are implemented. CPU0 owns network and device work; TLS requests
use bounded worker queues on secondary CPUs. Four-vCPU QEMU checks pass for HTTP GET and
HEAD, TLS fetch and 404 responses, a 24,598-byte streamed response, and gzip delivery.
HTTP request prefixes time out after five seconds; TLS handshakes have a 15-second
deadline, incomplete TLS HTTP requests time out after five seconds, and stalled
responses reset after 15 seconds without newly acknowledged TCP bytes.

The requested 18,000-byte system payload limit is not met by the complete service
kernel. The current product ELF measures 70,840 bytes raw and 44,053 bytes with the
fixed-DEFLATE packer; with a 458-byte test identity, the system payload is 44,511 bytes.
`make product` therefore fails the release size gate by 26,511 bytes. The test site
(52,319 bytes) and EFI loader (7,680 bytes) are excluded. The full
protocol set remains enabled; this limit needs an architecture or budget decision
before a release image can be produced.

## Build and verify

Use a Linux environment such as WSL with Clang/LLVM, GNU Make, Python 3, OpenSSL,
`mtools`, QEMU AArch64, and AAVMF/EDK2 firmware installed.

```sh
make clean all
make test
make qemu-check
```

`make qemu-check` includes boot, network, crypto, four-CPU bring-up, plain HTTP site,
and certificate-verified TLS service checks. The QEMU service tests generate a short-
lived local certificate and never use it as a deployment credential.

To build a deployment identity, create a P-256 server key and certificate chain, then
pack them with the provided tool. Keep the private key and `IDENTITY.BIN` out of source
control:

```sh
python3 tools/mkidentity.py --key server.key --chain chain.pem --output build/IDENTITY.BIN
python3 tools/site_pack.py public/ build/SITE.BIN --name example.test
make product SITE=build/SITE.BIN IDENTITY=build/IDENTITY.BIN
```

The final command currently stops if the packed kernel plus identity reaches 18,000
bytes. `make build/KERNEL-PRODUCT.ELF` builds the complete uncompressed product ELF for
inspection and development. `make product-http-test` and `make product-test` run the
service under QEMU with a raw test loader; pass `SITE`, `IDENTITY`, and for TLS `TLS_CERT`,
`TLS_HOST`, and `TLS_MARKER` when using your own test inputs.

## Security limits

The production service seeds the DRBG from UEFI RNG data, uses RNDR reseeding, and fails
closed when required CPU features or entropy are unavailable. The EFI loader enforces
ELF bounds and W^X mappings. K18Z's CRC detects accidental corruption but does not
authenticate a kernel; a signed kernel verification chain is still required before
deployment on systems where the EFI volume may be modified by an attacker. The supported
TCP feature subset and CPU requirements are listed in [docs/architecture.md](docs/architecture.md).
