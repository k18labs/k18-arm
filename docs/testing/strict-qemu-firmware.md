# Strict QEMU firmware profile

This optional EDK II build gives K18's strict platform checks a QEMU test profile with the standard EFI device-tree table and complete EFI MMIO descriptors for the selected PL011 and virtio-mmio pages. K18 still applies its normal DTB provenance, type-9 memory, FDT, final EFI map, MMIO overlap, and page-table checks. The profile is for test and development only; it does not change the firmware-agnostic product build or claim support for physical hardware.

The profile applies a small patch to EDK II's FDT client. It copies and bounds the QEMU-provided tree, packs it and normalizes property padding, allocates the DTB under `EfiACPIReclaimMemory`, and publishes the standard `EFI_DTB_TABLE_GUID` configuration table. For the pinned QEMU `virt-10.2` machine it also publishes the narrowly scoped UART range `[0x09000000, 0x09001000)` and virtio-mmio range `[0x0a000000, 0x0a004000)` as EFI `MemoryMappedIO`. The QEMU tree supplies `dma-coherent` on the root and virtio nodes. K18 remains responsible for validating those properties and the descriptors before authorizing a device.

## Host requirements

The strict firmware builder requires x86_64 Linux or x86_64 WSL2 with network access. Follow the [Ubuntu 26.04 package setup](../../README.md#supported-test-environment) for the versions used by CI. The firmware build uses GCC and GNU Make from `build-essential`, `ca-certificates`, `curl`, `git`, Python 3, and LLVM/LLD 21.1.8. The live checks also use QEMU 10.2.1 and the AAVMF 2025.11-3ubuntu7.4 variables volume. HTTPS acceptance uses OpenSSL.

The build script downloads two additional Ubuntu packages into ignored `build/` storage and verifies their SHA-256 digests before extraction:

| Package | Version | SHA-256 |
| --- | --- | --- |
| `acpica-tools` | `20251212-1` | `03b7d262d807298648cfe51430cec16e330e3730f37557a26e99a63f0e181848` |
| `uuid-dev` | `2.41.3-3ubuntu2.4` | `b696376eb8d2534c13fddcb706da775ea5ac14a4dac607ceac645467fa04fc53` |

The builder adds `/usr/lib/llvm-21/bin` to `PATH` so the versioned Ubuntu LLVM installation supplies `clang`, `ld.lld`, `llvm-ar`, and `llvm-objcopy`. It verifies Clang and LLD 21.1.8, clones EDK II tag `edk2-stable202511`, checks commit `46548b1adac82211d8d11da12dd914f41e7aa775`, checks out the submodules pinned directly by that tree, and verifies the checked-in patch hash before applying it. The patch file has Git text conversion disabled; the builder pins SHA-256 hashes of both patched EDK II source files and rejects any other tracked change in the cached checkout. Ambient EDK II workspace variables are cleared before setup so generated output stays under ignored `build/`. Nested submodules inside vendored dependency repositories are not needed by this firmware build and are left uninitialized. The host build-tools step adds `-Wno-error=discarded-qualifiers` for a GCC 15 warning in EDK II's legacy `EfiRom` helper; the warning remains visible, and this does not change firmware source compilation. The firmware is built from source and is never downloaded as a prebuilt artifact.

## Build

From the repository root:

```sh
bash tools/qemu-profile/build-strict-firmware.sh
```

The generated source checkout, dependencies, logs, and firmware remain under ignored `build/qemu-strict-firmware/`. The EDK II build emits a 2 MiB code image. The script checks its size, preserves those bytes, and zero-pads it to the 64 MiB size required by QEMU pflash. The output is asserted to be exactly 64 MiB and is:

```text
build/qemu-strict-firmware/STRICT_ARMVIRT_CODE.fd
```

To use this profile with QEMU harnesses, pass the checked-in wrapper as the emulator and the generated code volume as firmware. For example:

```sh
python3 tools/qemu_platform_smoke.py \
  --efi build/phase2/platform-test/BOOTAA64.EFI \
  --kernel build/phase2/platform-test/KERNEL.ELF \
  --qemu tools/qemu-profile/qemu-virt-no-acpi \
  --firmware-code build/qemu-strict-firmware/STRICT_ARMVIRT_CODE.fd \
  --firmware-vars /usr/share/AAVMF/AAVMF_VARS.fd \
  --expect-live-status 0
```

The wrapper selects `virt-10.2,acpi=off`; it rejects other machine types and conflicting ACPI settings. Set `K18_QEMU_SYSTEM_AARCH64` if QEMU is installed outside `PATH`.

Smoke-check the QEMU version passthrough and machine rewrite before running the platform gate:

```sh
tools/qemu-profile/qemu-virt-no-acpi --version
K18_QEMU_SYSTEM_AARCH64=/bin/echo tools/qemu-profile/qemu-virt-no-acpi \
  -machine virt,highmem=off -m 256M
```

The second command should print `-machine virt-10.2,acpi=off,highmem=off -m 256M`.

The default tests with stock AAVMF must continue to reject profiles without the required EFI DTB table or complete descriptor proof.

## Isolated virtio DHCP smoke test

After building the strict firmware, run `make phase2-virtio-hw-probe-check` on Linux or WSL2. The test kernel negotiates `VERSION_1` and `MRG_RXBUF`, posts one device-writable RX buffer, and activates both eight-entry queues. QEMU connects to a host TCP listener bound to an ephemeral port on `127.0.0.1`. The host compares the full Discover and Request to fixtures, responds with Offer and ACK, and rejects extra data. The guest validates the first TX and RX completions before reusing those descriptors. It validates the next two completions and checks that the bound lease is `10.0.2.15/24`, with server and router `10.0.2.2` and a 3,600-second lease.

QEMU 10.2.1 leaves the two-byte RX buffer count unwritten when `MRG_RXBUF` is disabled. With the feature enabled, the probe requires exactly one used entry and `num_buffers=1`. Each posted buffer has room for a full frame.

The serial output reports the first TX and RX completions and `K18 ARM virtio DHCP offer pass`. It then reports `K18 ARM virtio TX reuse completion pass`, `K18 ARM virtio RX reuse completion pass`, `K18 ARM virtio DHCP lease pass`, and `K18 ARM virtio DRIVER_OK pass`. The host prints `K18 ARM DHCP peer verified Discover and Request, sent Offer and ACK` after the peer checks pass.
