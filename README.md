# K18 ARM

K18 ARM is an assembly-first AArch64 port of K18. The shipped EFI application and kernel are handwritten AArch64 assembly. Python and shell are used for build orchestration and tests; no C runtime is linked into the product.

The current milestone is the UEFI-to-ELF handoff and terminal exception base. It loads a pinned `KERNEL.ELF`, validates the restricted relocation-free ELF format, exits UEFI services with bounded stale-key handling, checks boot ABI v1 at kernel entry, installs exception vectors, and records terminal faults. It is a source project; releases do not need to include firmware or disk-image binaries.

## Supported test environment

Use Ubuntu 26.04 (native or WSL) with LLVM/LLD 21.1.8, GNU Make, Python 3, QEMU 10.2.1, and AAVMF 2025.11-3ubuntu7.4. CI installs these exact package versions from the signed Ubuntu snapshot `20261203T164701Z`. This keeps package versions reproducible while preserving normal TLS and archive-signature checks. On Ubuntu, install them with:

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
snapshot_apt install -y --no-install-recommends make python3 \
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

Then run the full local acceptance matrix:

```sh
make check
make reproduce-check
```

`make check` runs SHA-256 and ELF-validator known-answer images, normal handoff, kernel tamper and malformed ELF rejection, all FDT fixtures, stale-map recovery and exhaustion, terminal fault capture, and the host unit tests. A run takes longer than a simple build because firmware boots are repeated for each negative case.

## Current limits

Phase 1 has been exercised with QEMU `virt` and AAVMF. The early diagnostic UART is the PL011 at `0x09000000`; this is a temporary QEMU-only platform profile. FDT parsing and board discovery, allocator and MMU/page tables, W^X mappings, MMIO attributes, timer, virtio networking, DHCP/IP/TCP, cryptography, TLS/HTTP, SMP, Secure Boot, release signing, anti-rollback, and physical-board validation remain future milestones. Assembly alone is not evidence of a speed, size, or security improvement.

See [architecture](docs/architecture.md), [roadmap](docs/roadmap.md), and [contributing](CONTRIBUTING.md). The source is licensed under [Apache-2.0](LICENSE).
