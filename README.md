# K18 ARM

This directory is the independent `k18-arm` Git repository for K18 on AArch64; it has
its own repository history and is not a branch of the x86-64 repository. It boots from
UEFI and runs a freestanding kernel on QEMU `virt` or compatible AArch64 hardware. The
kernel owns virtio-net, DHCP, TCP, TLS 1.3, and static-site responses after boot services
end.

## Current status

The boot path, W^X mappings, virtio-net, DHCP, IPv4/IPv6 TCP, TLS 1.3, K18S site format,
and HTTP/TLS service are implemented. CPU0 owns network and device work; TLS requests
use bounded worker queues on secondary CPUs. Four-vCPU QEMU checks pass for HTTP GET and
HEAD, TLS fetch and 404 responses, a 24,598-byte streamed response, and gzip/Brotli
delivery. The image builder precompresses both variants; the kernel only streams bytes.
HTTP request prefixes time out after five seconds; TLS handshakes have a 15-second
deadline, incomplete TLS HTTP requests time out after five seconds, and stalled
responses reset after 15 seconds without newly acknowledged TCP bytes.

The original 18,000-byte system payload target is retained as a size-reporting
reference. The full ARM feature set is allowed to exceed it, and neither the image
builder nor loader rejects a product for being over that target. `make size-check`
reports the current packed kernel, identity, site, and sealed EFI loader sizes; rerun it
after changing the product inputs. Host tests cover TCP out-of-order reassembly, SACK
recovery, window scaling, congestion control, and fast retransmit. QEMU runs pass the
pinned TLS sanity, unsupported-version, and invalid-cipher probes, plus four-client
service stress over five rounds (24 TLS requests including reset/reuse). The sealed
packed product image also serves Brotli content, and its loader rejects tampered site
artifacts. Deployment-owner signing, Secure Boot enrollment, anti-rollback setup, and
physical AArch64 hardware validation remain outstanding. The complete `make qemu-check`
suite also passes eight stalled TLS clients
followed by a valid request, boots the sealed packed product image for a Brotli fetch,
and rejects a tampered pinned site artifact.

## Build and verify

Use a Linux environment such as WSL with Clang/LLVM, GNU Make, Python 3, Python
development headers and venv support, OpenSSL, `mtools`, QEMU AArch64, and AAVMF/EDK2
firmware installed. Install the pinned site-packer dependency in a virtual environment:

```sh
python3 -m venv --system-site-packages .venv
.venv/bin/python -m pip install -r requirements-build.txt
```

```sh
make clean all PYTHON=.venv/bin/python
make test PYTHON=.venv/bin/python
make qemu-check PYTHON=.venv/bin/python
```

`make qemu-check` includes boot, network, crypto, four-CPU bring-up, plain HTTP site,
and certificate-verified TLS service checks. The QEMU service tests generate a short-
lived local certificate and never use it as a deployment credential.

## GitHub source releases

This repository is intended to be published on GitHub as `k18-arm`; releases publish
the tagged source only. The EFI application, kernel, disk image, site bundle, and
identity are generated locally and are not release attachments. CI checks the source
build and QEMU behavior; it does not make the resulting QEMU artifacts ready for
hardware deployment. Review [CONTRIBUTING.md](CONTRIBUTING.md) before opening a change.
This project is licensed under Apache-2.0; see [LICENSE](LICENSE).

To check sealed-image reproducibility across different input modification times, run:

```sh
.venv/bin/python tools/check-reproducible.py --kernel-packed \
  --pins-header build/artifact_pins.h \
  build/BOOTAA64-SEALED.EFI build/KERNEL-PRODUCT.K18Z \
  build/SITE.BIN build/IDENTITY.BIN
```

This verifies deterministic FAT image creation with the current toolchain and build
environment; it does not establish identical output across different toolchain versions.
Deployment setup and signing responsibilities are described in
[docs/operations.md](docs/operations.md) and [docs/boot-authentication.md](docs/boot-authentication.md).

To build a deployment identity, create a P-256 server key and certificate chain, then
pack them with the provided tool. Keep the private key and `IDENTITY.BIN` out of source
control:

```sh
python3 tools/mkidentity.py --key server.key --chain chain.pem --output build/IDENTITY.BIN
python3 tools/site_pack.py public/ build/SITE.BIN --name example.test
make product SITE=build/SITE.BIN IDENTITY=build/IDENTITY.BIN
```

`make product` builds a sealed-loader image and reports its payload size. The generated
`BOOTAA64-SEALED.EFI` is unsigned; read [docs/boot-authentication.md](docs/boot-authentication.md)
for the Secure Boot trust requirements. `make build/KERNEL-PRODUCT.ELF` builds the
uncompressed product ELF for inspection and development. `make product-http-test` and
`make product-test` run the service under QEMU with a raw test loader; pass `SITE`,
`IDENTITY`, and for TLS `TLS_CERT`, `TLS_HOST`, and `TLS_MARKER` when using test inputs.

## Security limits

The production service seeds the DRBG from UEFI RNG data, uses RNDR reseeding, and fails
closed when required CPU features or entropy are unavailable. The EFI loader enforces
ELF bounds and W^X mappings. The sealed loader pins the kernel, site, and identity with
SHA-256; authenticity requires signing that EFI image and enforcing Secure Boot. The
image is unsigned until deployment. Rollback protection is not implemented. See
[docs/boot-authentication.md](docs/boot-authentication.md) and the supported TCP features
in [docs/architecture.md](docs/architecture.md).

SHA-256 uses an AArch64 SHA2-instruction assembly block transform on CPUs that expose
FEAT_SHA2, with the C transform retained as a per-CPU fallback. Feature detection runs
on the CPU doing the hash so heterogeneous SMP systems do not reuse another core's
capability result. QEMU validates known digests on the accelerated path; no physical
hardware performance claim is made yet.
