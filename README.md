<!-- Modified by K18 ARM contributors in 2026. -->
# K18 ARM

K18 ARM is an assembly-first AArch64 port of K18. The shipped EFI application and kernel are handwritten AArch64 assembly. Python and shell are used for build orchestration and tests; no C runtime is linked into the product.

The source-only product boots through a UEFI-to-ELF handoff, validates a pinned relocation-free `KERNEL.ELF`, exits UEFI services with bounded stale-key handling, installs exception vectors, and records terminal faults. On the optional source-built strict QEMU firmware profile, the product validates FDT/MMU/DMA proofs, acquires a DHCPv4 lease, then serves a static site over TLS 1.3 and HTTP/1.1. Live OpenSSL checks cover GET, HEAD, sequential connections, two overlapping IPv4 clients, and safe reuse of the two client rows across more than two completed TLS lifetimes. This source preview has not been validated on physical AArch64 hardware and is not a hardened public-facing service release. Credentials and site content are generated locally under ignored `build/`; they are never part of the public source. Stock AAVMF lacks the required FDT table and full EFI MMIO coverage, so K18 rejects it before device activation. The source release does not include firmware or disk-image binaries.

## Supported test environment

Use Ubuntu 26.04 on x86_64 Linux or x86_64 WSL2 for the full acceptance matrix. The strict firmware builder requires an x86_64 Linux environment and network access. Install `build-essential` for GCC and GNU Make, `ca-certificates`, `curl` and `git` for firmware downloads, Python 3 for host tooling, and OpenSSL for HTTPS acceptance.

CI pins LLVM/LLD 21.1.8, QEMU 10.2.1, and AAVMF 2025.11-3ubuntu7.4 and installs the dependencies from the signed Ubuntu snapshot `20261203T164701Z`. Run the following commands on Ubuntu to use the same package set.

```sh
snapshot_dir=$(mktemp -d)
chmod 755 "$snapshot_dir"
mkdir -p "$snapshot_dir/lists"
cat > "$snapshot_dir/ubuntu.sources" <<'EOF'
Types: deb
URIs: https://snapshot.ubuntu.com/ubuntu/20261203T164701Z/
Suites: resolute resolute-updates
Components: main universe
Targets: Packages
By-Hash: no
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
Check-Valid-Until: no
EOF
snapshot_apt() {
  sudo apt-get -o Acquire::Retries=2 -o Dir::Etc::sourcelist="$snapshot_dir/ubuntu.sources" \
    -o Dir::Etc::sourceparts=- -o Dir::State::lists="$snapshot_dir/lists" "$@"
}
snapshot_apt update --error-on=any
snapshot_apt install -y --no-install-recommends build-essential python3 \
  ca-certificates curl git openssl \
  clang-21=1:21.1.8-6ubuntu1 lld-21=1:21.1.8-6ubuntu1 llvm-21=1:21.1.8-6ubuntu1 \
  qemu-system-arm=1:10.2.1+ds-1ubuntu3.3 qemu-efi-aarch64=2025.11-3ubuntu7.4
```

The packaging environment may need the LLVM tool directory on `PATH`:

```sh
export PATH=/usr/lib/llvm-21/bin:$PATH
```

## Build and verify

```sh
make clean
make
make check-assembly-only kernel-elf-check
make test-artifacts
make host-check
```

The build writes the normal EFI application and kernel to `build/phase1/product/`. `make test-artifacts` creates separate test images and inputs under `build/phase1/`; these are excluded from the normal product.

For QEMU checks, ensure these firmware files exist:

```text
/usr/share/AAVMF/AAVMF_CODE.fd
/usr/share/AAVMF/AAVMF_VARS.fd
```

For the isolated TCP service interoperability check, build the separate test image and run:

```sh
make phase2-tcp-echo-check
```

Build the optional strict QEMU firmware profile for the live product gates:

```sh
bash tools/qemu-profile/build-strict-firmware.sh
```

Then run the full local acceptance matrix:

```sh
make check
make phase2-check
make reproduce-check
```

`make check` runs SHA-256 and ELF-validator known-answer images, normal handoff, kernel tamper and malformed ELF rejection, all FDT fixtures, stale-map recovery and exhaustion, terminal fault capture, and the host unit tests. `make phase2-check` adds the platform/MMU/counter matrix and live HTTPS product checks. A run takes longer than a simple build because it starts QEMU repeatedly.

## Current limits

Run `make phase2-https-product-check` to check IPv4 HTTPS in the default dual-stack build, `make phase2-dhcp-maintenance-check` for short leases, and `make phase2-check` for the broader firmware matrix. Live networking evidence applies to strict QEMU firmware with the `neoverse-n2` CPU profile.

`make phase2-ipv6-https-check` checks the default HTTPS build over IPv6, including SLAAC, neighbor discovery, HTTPS GET and HEAD, and router and prefix expiry. The DHCP maintenance and IPv6 tests require a private Linux TAP network. The configured HTTPS builder accepts `--ipv4-only` for an IPv4-only image, and `make phase2-ipv4-only-https-check` tests that build. `make phase2-check` includes the single-client, IPv4-only, DHCP maintenance, IPv6, and two-client SMP live gates. See the [architecture](docs/architecture.md) for the IPv6 profile and Router Advertisement trust assumptions.

The strict QEMU HTTPS product uses two worker CPUs for two overlapping IPv4 TLS clients and has isolated two-client TCP/TLS contexts. Worker timer polling advances idle TCP connections; generation-bound leases and dispatcher quiescence checks protect client-row wiping and reuse. The strict-QEMU live lifecycle gate completes three distinct verified TLS connections and orderly TCP close handshakes in one boot. IPv6 remains CPU0-owned and is validated separately; concurrent IPv6 and 1/2/4-core live matrices remain unverified. Physical-board boot/network validation, signing, Secure Boot, and anti-rollback are also unfinished.

See [architecture](docs/architecture.md), [roadmap](docs/roadmap.md), [strict QEMU firmware instructions](docs/testing/strict-qemu-firmware.md), and [contributing](CONTRIBUTING.md). The source is licensed under [Apache-2.0](LICENSE).
