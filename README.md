# K18 ARM

K18 ARM is an assembly-first restart for AArch64. The current executable is a UEFI application that prints an entry marker, calls a separately assembled kernel smoke stub, and returns to firmware. It runs under QEMU with AAVMF. A freestanding kernel and the network service are future milestones. [Subsystem roadmap](docs/roadmap.md)

## Build and boot

Use Linux or WSL Ubuntu 26.04 on x86-64. CI uses GNU Make, Python 3, LLVM 21.1.8 (Clang, LLD and llvm-readobj), QEMU 10.2.1 and the AAVMF firmware from Ubuntu's edk2 package. Install the CI package versions as root using the signed Ubuntu archive at snapshot `20261203T164701Z`. The commands below use temporary package indexes for this build. [Ubuntu Snapshot Service](https://snapshot.ubuntu.com/)

```sh
snapshot_dir=$(mktemp -d)
chmod 755 "$snapshot_dir"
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
  apt-get -o Acquire::Retries=2 -o Dir::Etc::sourcelist="$snapshot_dir/ubuntu.sources" \
    -o Dir::Etc::sourceparts=- -o Dir::State::lists="$snapshot_dir/lists" "$@"
}
mkdir "$snapshot_dir/lists"
snapshot_apt update --error-on=any
snapshot_apt install -y --no-install-recommends make python3 \
  clang-21=1:21.1.8-6ubuntu1 lld-21=1:21.1.8-6ubuntu1 llvm-21=1:21.1.8-6ubuntu1 \
  qemu-system-arm=1:10.2.1+ds-1ubuntu3.3 qemu-efi-aarch64=2025.11-3ubuntu7.4
```

From a checkout, run the following as your regular user.

```sh
export PATH=/usr/lib/llvm-21/bin:$PATH
make clean
make
make check-assembly-only
llvm-readobj --file-headers --coff-imports build/BOOTAA64.EFI
python3 -m unittest discover -s test -p 'test_*.py' -v
python3 tools/qemu_asm_smoke.py --efi build/BOOTAA64.EFI \
  --firmware-code /usr/share/AAVMF/AAVMF_CODE.fd \
  --firmware-vars /usr/share/AAVMF/AAVMF_VARS.fd
```

The default build writes `build/BOOTAA64.EFI` and its link map. The smoke harness boots a temporary FAT directory and uses a private copy of the firmware variables. Success requires all three console lines.

```text
K18 ARM assembly UEFI entry
K18 ARM assembly kernel stub
K18 ARM EFI_SUCCESS
```

For a reproducibility check, save the hash, rebuild and compare.

```sh
first=$(sha256sum build/BOOTAA64.EFI)
make clean && make
test "$first" = "$(sha256sum build/BOOTAA64.EFI)"
```

See the [architecture](docs/architecture.md) for the firmware contract and [contribution guide](CONTRIBUTING.md) for changes. The source is licensed under [Apache-2.0](LICENSE).
