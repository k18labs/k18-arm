#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

# Build a test-only EDK II ArmVirt firmware profile. Nothing is installed on
# the host and every generated file remains under the repository's ignored
# build/ directory.

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
profile_root="$repo_root/build/qemu-strict-firmware"
edk2_dir="$profile_root/edk2"
dependency_dir="$profile_root/dependencies"
dependency_root="$dependency_dir/root"
patch_file="$repo_root/tools/qemu-profile/strict-edk2.patch"

readonly EDK2_URL="https://github.com/tianocore/edk2.git"
readonly EDK2_TAG="edk2-stable202511"
readonly EDK2_COMMIT="46548b1adac82211d8d11da12dd914f41e7aa775"
readonly PROFILE_PATCH_SHA256="e635f709b9384a32edda747523571ddce34d6b8a251f5125af8571ca3d3862e0"
readonly FDT_SOURCE_SHA256="48004af0f74d269870db87ed712ef0336b89bda9bfc1c6d2fd1ce53be269745f"
readonly FDT_INF_SHA256="fcc2f02045777ba01133e77ae000df4b8ef7bb0521e57154dd92920cd5af5a1a"
readonly FIRMWARE_BYTES=67108864
readonly ACPICA_DEB="acpica-tools_20251212-1_amd64.deb"
readonly ACPICA_URL="https://archive.ubuntu.com/ubuntu/pool/universe/a/acpica-unix/$ACPICA_DEB"
readonly ACPICA_SHA256="03b7d262d807298648cfe51430cec16e330e3730f37557a26e99a63f0e181848"
readonly UUID_DEB="uuid-dev_2.41.3-3ubuntu2.4_amd64.deb"
readonly UUID_URL="https://archive.ubuntu.com/ubuntu/pool/main/u/util-linux/$UUID_DEB"
readonly UUID_SHA256="b696376eb8d2534c13fddcb706da775ea5ac14a4dac607ceac645467fa04fc53"

die() {
    printf 'strict firmware build: %s\n' "$*" >&2
    exit 1
}

# The pinned Ubuntu LLVM packages install versioned binaries here. Prefer them
# over an arbitrary system Clang when the directory is present.
if [[ -d /usr/lib/llvm-21/bin ]]; then
    export PATH="/usr/lib/llvm-21/bin:$PATH"
fi

for command_name in git curl sha256sum dpkg-deb make gcc python3 clang ld.lld llvm-ar llvm-objcopy; do
    command -v "$command_name" >/dev/null 2>&1 || die "required command is missing: $command_name"
done

[[ "$(uname -m)" == "x86_64" ]] || die "the pinned host dependencies target x86_64 Linux"
clang_version="$(clang --version | head -n 1)"
[[ "$clang_version" == *"version 21.1.8"* ]] || die "expected Clang 21.1.8, found: $clang_version"
lld_version="$(ld.lld --version | head -n 1)"
[[ "$lld_version" == *"21.1.8"* ]] || die "expected LLD 21.1.8, found: $lld_version"
jobs="${JOBS:-$(nproc)}"
[[ "$jobs" =~ ^[1-9][0-9]*$ ]] || die "JOBS must be a positive integer"

printf '%s  %s\n' "$PROFILE_PATCH_SHA256" "$patch_file" | sha256sum --check --status || \
    die "the checked-in EDK II patch hash does not match the pinned value"

mkdir -p "$profile_root" "$dependency_dir"
if [[ ! -d "$edk2_dir/.git" ]]; then
    if [[ -e "$edk2_dir" ]]; then
        die "refusing to use a non-Git EDK II directory: $edk2_dir"
    fi
    git clone --depth 1 --branch "$EDK2_TAG" --single-branch "$EDK2_URL" "$edk2_dir"
fi

actual_commit="$(git -C "$edk2_dir" rev-parse HEAD)"
[[ "$actual_commit" == "$EDK2_COMMIT" ]] || \
    die "EDK II checkout is $actual_commit; expected $EDK2_COMMIT ($EDK2_TAG)"
git -C "$edk2_dir" submodule sync --recursive
git -C "$edk2_dir" submodule update --init --jobs "$jobs"

fdt_source="$edk2_dir/EmbeddedPkg/Drivers/FdtClientDxe/FdtClientDxe.c"
fdt_inf="$edk2_dir/EmbeddedPkg/Drivers/FdtClientDxe/FdtClientDxe.inf"

# Refuse staged changes and tracked modifications beyond the two files that
# this profile intentionally patches. This protects cached checkouts from
# silently carrying unrelated edits into the firmware.
if ! git -C "$edk2_dir" diff --cached --quiet HEAD --; then
    die "EDK II checkout has staged changes; use a clean checkout"
fi
mapfile -t changed_paths < <(git -C "$edk2_dir" diff --name-only HEAD -- | LC_ALL=C sort)
for changed_path in "${changed_paths[@]}"; do
    case "$changed_path" in
        EmbeddedPkg/Drivers/FdtClientDxe/FdtClientDxe.c|EmbeddedPkg/Drivers/FdtClientDxe/FdtClientDxe.inf) ;;
        *) die "EDK II checkout has unexpected tracked edit: $changed_path" ;;
    esac
done

if [[ ! -f "$fdt_source" || ! -f "$fdt_inf" ]]; then
    die "EDK II FDT client source files are missing"
fi
source_hash="$(sha256sum "$fdt_source" | awk '{print $1}')"
inf_hash="$(sha256sum "$fdt_inf" | awk '{print $1}')"
if [[ "$source_hash" != "$FDT_SOURCE_SHA256" || "$inf_hash" != "$FDT_INF_SHA256" ]]; then
    if [[ ${#changed_paths[@]} -ne 0 ]]; then
        die "EDK II FDT client edits do not match the pinned profile patch"
    fi
    git -C "$edk2_dir" apply --check "$patch_file"
    git -C "$edk2_dir" apply "$patch_file"
    source_hash="$(sha256sum "$fdt_source" | awk '{print $1}')"
    inf_hash="$(sha256sum "$fdt_inf" | awk '{print $1}')"
fi
[[ "$source_hash" == "$FDT_SOURCE_SHA256" ]] || die "patched FdtClientDxe.c hash mismatch"
[[ "$inf_hash" == "$FDT_INF_SHA256" ]] || die "patched FdtClientDxe.inf hash mismatch"
mapfile -t changed_paths < <(git -C "$edk2_dir" diff --name-only HEAD -- | LC_ALL=C sort)
[[ ${#changed_paths[@]} -eq 2 ]] || die "expected exactly the two pinned FDT client edits in EDK II"


download_and_verify() {
    local url="$1" destination="$2" expected_sha="$3"
    if [[ ! -f "$destination" ]]; then
        curl --fail --location --silent --show-error "$url" --output "$destination"
    fi
    printf '%s  %s\n' "$expected_sha" "$destination" | sha256sum --check --status || \
        die "dependency hash mismatch: $destination"
}

download_and_verify "$ACPICA_URL" "$dependency_dir/$ACPICA_DEB" "$ACPICA_SHA256"
download_and_verify "$UUID_URL" "$dependency_dir/$UUID_DEB" "$UUID_SHA256"
mkdir -p "$dependency_root"
dpkg-deb --extract "$dependency_dir/$ACPICA_DEB" "$dependency_root"
dpkg-deb --extract "$dependency_dir/$UUID_DEB" "$dependency_root"

export PATH="/usr/lib/llvm-21/bin:$dependency_root/usr/bin:$PATH"
export C_INCLUDE_PATH="$dependency_root/usr/include${C_INCLUDE_PATH:+:$C_INCLUDE_PATH}"
export LIBRARY_PATH="$dependency_root/usr/lib/x86_64-linux-gnu${LIBRARY_PATH:+:$LIBRARY_PATH}"
export PYTHON_COMMAND="${PYTHON_COMMAND:-python3}"

# edksetup derives the workspace from the current directory. Clear ambient
# overrides so generated configuration and build files stay under ignored
# build/qemu-strict-firmware/edk2.
unset WORKSPACE EDK_TOOLS_PATH CONF_PATH PACKAGES_PATH
cd "$edk2_dir"
set +u
source edksetup.sh
set -u
make -C BaseTools -j "$jobs" EXTRA_OPTFLAGS=-Wno-error=discarded-qualifiers
build -a AARCH64 -t CLANGDWARF -p ArmVirtPkg/ArmVirtQemu.dsc -b RELEASE -n "$jobs"

firmware_input="$edk2_dir/Build/ArmVirtQemu-AArch64/RELEASE_CLANGDWARF/FV/QEMU_EFI.fd"
if [[ ! -s "$firmware_input" ]]; then
    firmware_input="$edk2_dir/Build/ArmVirtQemu-AARCH64/RELEASE_CLANGDWARF/FV/QEMU_EFI.fd"
fi
[[ -s "$firmware_input" ]] || die "EDK II build did not produce $firmware_input"
firmware_output="$profile_root/STRICT_ARMVIRT_CODE.fd"
firmware_input_bytes="$(stat -c '%s' "$firmware_input")"
(( firmware_input_bytes > 0 && firmware_input_bytes <= FIRMWARE_BYTES )) || \
    die "firmware source size $firmware_input_bytes exceeds the 64 MiB pflash image limit"
cp -- "$firmware_input" "$firmware_output"
truncate -s "$FIRMWARE_BYTES" "$firmware_output"
[[ "$(stat -c '%s' "$firmware_output")" -eq "$FIRMWARE_BYTES" ]] || \
    die "padded firmware output is not exactly 64 MiB"
python3 - "$firmware_input" "$firmware_output" <<'PY'
from pathlib import Path
import sys
source, output = map(Path, sys.argv[1:])
source_bytes = source.read_bytes()
with output.open("rb") as stream:
    if stream.read(len(source_bytes)) != source_bytes:
        raise SystemExit("padded firmware does not preserve the EDK II image")
    while block := stream.read(1024 * 1024):
        if any(block):
            raise SystemExit("padded firmware tail contains nonzero bytes")
PY
printf 'strict test firmware: %s\n' "$firmware_output"
sha256sum "$firmware_output"
