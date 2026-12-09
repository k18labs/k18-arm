#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

CLANG=${CLANG:-clang}
LLD_LINK=${LLD_LINK:-lld-link}
LD_LLD=${LD_LLD:-ld.lld}
LLVM_READELF=${LLVM_READELF:-llvm-readelf}
LLVM_READOBJ=${LLVM_READOBJ:-llvm-readobj}
PYTHON=${PYTHON:-python3}
BUILD=${BUILD:-build}
OUT="$BUILD/phase1"

check_coff_objects() {
    local object headers
    for object in "$@"; do
        headers=$("$LLVM_READOBJ" --file-headers "$object")
        if ! grep -q 'Machine: IMAGE_FILE_MACHINE_ARM64 (0xAA64)' <<< "$headers"; then
            echo "$object is not AArch64 COFF" >&2
            return 1
        fi
    done
}

compile_efi() {
    local directory=$1 kernel=$2
    shift 2
    mkdir -p "$directory"
    "$PYTHON" tools/mk_kernel_pin.py --kernel "$kernel" --output "$directory/kernel_pin.inc"
    local sources=(sha256 elf_validate uefi_handoff)
    local objects=()
    for source in "${sources[@]}"; do
        "$CLANG" --target=aarch64-unknown-windows -fintegrated-as -I"$directory" "$@" \
            -c "src/arm64/$source.S" -o "$directory/$source.obj"
        objects+=("$directory/$source.obj")
    done
    check_coff_objects "${objects[@]}"
    printf '"%s"\n' "${objects[@]}" > "$directory/BOOTAA64.rsp"
    "$LLD_LINK" /machine:arm64 /subsystem:efi_application /entry:efi_main /nodefaultlib \
        /timestamp:0 "/map:$directory/BOOTAA64.map" "/out:$directory/BOOTAA64.EFI" \
        "@$directory/BOOTAA64.rsp"
    "$PYTHON" tools/check_assembly_only.py --response-file "$directory/BOOTAA64.rsp" \
        --map "$directory/BOOTAA64.map" --source src/arm64/sha256.S \
        --source src/arm64/elf_validate.S --source src/arm64/uefi_handoff.S
}

build_kernel() {
    local directory=$1 variant=${2:-normal}
    mkdir -p "$directory"
    local flags=()
    if [[ $variant == fault ]]; then flags+=(-DK18_FAULT_TEST=1); fi
    local sources=(kernel_entry exception_vectors pl011_diag)
    local objects=()
    for source in "${sources[@]}"; do
        "$CLANG" --target=aarch64-unknown-none-elf -fintegrated-as "${flags[@]}" \
            -c "src/arm64/$source.S" -o "$directory/$source.o"
        objects+=("$directory/$source.o")
    done
    if [[ $variant == fault ]]; then
        "$CLANG" --target=aarch64-unknown-none-elf -fintegrated-as \
            -c src/arm64/kernel_fault_test.S -o "$directory/kernel_fault_test.o"
        objects+=("$directory/kernel_fault_test.o")
    fi
    printf '"%s"\n' "${objects[@]}" > "$directory/KERNEL.rsp"
    "$LD_LLD" -pie --no-dynamic-linker -z max-page-size=4096 -T src/arm64/kernel.ld \
        "-Map=$directory/kernel.map" -o "$directory/KERNEL.ELF" "@$directory/KERNEL.rsp"
    local checker=("$PYTHON" tools/check_assembly_only.py --elf-response "$directory/KERNEL.rsp" \
        --elf-map "$directory/kernel.map")
    for object in "${objects[@]}"; do checker+=(--object "$object"); done
    "${checker[@]}"
    "$PYTHON" tools/check_kernel_elf.py "$directory/KERNEL.ELF"
    "$LLVM_READELF" -h -l -r "$directory/KERNEL.ELF" > "$directory/kernel.readelf.txt"
    if "$LLVM_READELF" --symbols "$directory/KERNEL.ELF" | grep -Eq 'UND[[:space:]]+[^[:space:]]'; then
        echo "kernel ELF has undefined symbols" >&2
        return 1
    fi
}

build_test_efi() {
    local name=$1
    shift
    local directory="$OUT/$name"
    mkdir -p "$directory"
    local objects=()
    local sources=("$@")
    for source in "${sources[@]}"; do
        local stem=${source##*/}; stem=${stem%.S}
        "$CLANG" --target=aarch64-unknown-windows -fintegrated-as -I"$directory" \
            -c "$source" -o "$directory/$stem.obj"
        objects+=("$directory/$stem.obj")
    done
    check_coff_objects "${objects[@]}"
    printf '"%s"\n' "${objects[@]}" > "$directory/BOOTAA64.rsp"
    "$LLD_LINK" /machine:arm64 /subsystem:efi_application /entry:efi_main /nodefaultlib \
        /timestamp:0 "/map:$directory/BOOTAA64.map" "/out:$directory/BOOTAA64.EFI" \
        "@$directory/BOOTAA64.rsp"
    local args=()
    for source in "${sources[@]}"; do args+=(--source "$source"); done
    "$PYTHON" tools/check_assembly_only.py --response-file "$directory/BOOTAA64.rsp" \
        --map "$directory/BOOTAA64.map" "${args[@]}"
}

build_product() {
    local kernel_dir="$OUT/product"
    build_kernel "$kernel_dir"
    compile_efi "$kernel_dir" "$kernel_dir/KERNEL.ELF"
    "$LLVM_READOBJ" --file-headers --coff-imports "$kernel_dir/BOOTAA64.EFI" \
        > "$kernel_dir/efi.readobj.txt"
    if ! grep -q 'ImportTableRVA: 0x0' "$kernel_dir/efi.readobj.txt" \
        || ! grep -q 'ImportTableSize: 0x0' "$kernel_dir/efi.readobj.txt"; then
        echo "EFI image has an import table" >&2
        return 1
    fi
}

build_tests() {
    local product="$OUT/product"
    [[ -f $product/BOOTAA64.EFI ]] || build_product

    build_test_efi sha256 src/arm64/sha256_test_efi.S src/arm64/sha256_test.S src/arm64/sha256.S

    "$PYTHON" tools/mk_elf_validate_fixtures.py --output "$OUT/elf_validate/elf_validate_fixtures.inc"
    build_test_efi elf_validate src/arm64/elf_validate_test_efi.S \
        src/arm64/elf_validate_test.S src/arm64/elf_validate.S

    local fault="$OUT/fault"
    build_kernel "$fault" fault
    "$LLVM_READELF" --symbols "$product/KERNEL.ELF" > "$product/kernel.symbols.txt"
    "$LLVM_READELF" --symbols "$fault/KERNEL.ELF" > "$fault/kernel.symbols.txt"
    if grep -q 'k18_test_fault' "$product/kernel.symbols.txt"; then
        echo "test-only BRK trigger leaked into production kernel" >&2
        return 1
    fi
    if ! grep -q 'k18_test_fault' "$fault/kernel.symbols.txt"; then
        echo "fault-test ELF is missing its test trigger" >&2
        return 1
    fi
    if grep -Eiq 'K18_TEST|test_trace|test_announce|k18_test_fault' "$product/BOOTAA64.map"; then
        echo "test-only loader symbol leaked into production EFI" >&2
        return 1
    fi
    compile_efi "$fault" "$fault/KERNEL.ELF"

    local malformed="$OUT/invalid-elf"
    mkdir -p "$malformed"
    "$PYTHON" - "$malformed/KERNEL.ELF" <<'PY'
from pathlib import Path
import sys
sys.path.insert(0, "test")
from test_kernel_elf import elf_fixture, RX_LOAD
Path(sys.argv[1]).write_bytes(elf_fixture(RX_LOAD)[:24])
PY
    compile_efi "$malformed" "$malformed/KERNEL.ELF"

    local tamper="$OUT/tamper"
    mkdir -p "$tamper"
    cp "$product/KERNEL.ELF" "$tamper/KERNEL.ELF"
    "$PYTHON" - "$tamper/KERNEL.ELF" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
b = bytearray(p.read_bytes())
b[-1] ^= 1
p.write_bytes(b)
PY
    # The product EFI embeds the original digest and therefore rejects this copy.
    cp "$product/BOOTAA64.EFI" "$tamper/BOOTAA64.EFI"

    local stale
    for stale in recover-once exhaustion; do
        local mode=1
        [[ $stale == exhaustion ]] && mode=2
        local directory="$OUT/stale-$stale"
        mkdir -p "$directory"
        "$PYTHON" tools/mk_kernel_pin.py --kernel "$product/KERNEL.ELF" \
            --output "$directory/kernel_pin.inc"
        "$CLANG" --target=aarch64-unknown-windows -fintegrated-as -I"$directory" \
            -DK18_TEST_STALE="$mode" -c src/arm64/uefi_handoff.S -o "$directory/uefi_handoff.obj"
        cp "$product/sha256.obj" "$product/elf_validate.obj" "$directory/"
        check_coff_objects "$directory/sha256.obj" "$directory/elf_validate.obj" \
            "$directory/uefi_handoff.obj"
        printf '"%s"\n' "$directory/sha256.obj" "$directory/elf_validate.obj" \
            "$directory/uefi_handoff.obj" > "$directory/BOOTAA64.rsp"
        "$LLD_LINK" /machine:arm64 /subsystem:efi_application /entry:efi_main /nodefaultlib \
            /timestamp:0 "/map:$directory/BOOTAA64.map" "/out:$directory/BOOTAA64.EFI" \
            "@$directory/BOOTAA64.rsp"
        "$PYTHON" tools/check_assembly_only.py --response-file "$directory/BOOTAA64.rsp" \
            --map "$directory/BOOTAA64.map" --source src/arm64/sha256.S \
            --source src/arm64/elf_validate.S --source src/arm64/uefi_handoff.S
    done

    local fixture
    for fixture in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21; do
        local directory="$OUT/fdt-$fixture"
        mkdir -p "$directory"
        "$PYTHON" tools/mk_kernel_pin.py --kernel "$product/KERNEL.ELF" \
            --output "$directory/kernel_pin.inc"
        "$CLANG" --target=aarch64-unknown-windows -fintegrated-as -I"$directory" \
            -DK18_TEST_FDT="$fixture" -c src/arm64/uefi_handoff.S -o "$directory/uefi_handoff.obj"
        cp "$product/sha256.obj" "$product/elf_validate.obj" "$directory/"
        check_coff_objects "$directory/sha256.obj" "$directory/elf_validate.obj" \
            "$directory/uefi_handoff.obj"
        printf '"%s"\n' "$directory/sha256.obj" "$directory/elf_validate.obj" \
            "$directory/uefi_handoff.obj" > "$directory/BOOTAA64.rsp"
        "$LLD_LINK" /machine:arm64 /subsystem:efi_application /entry:efi_main /nodefaultlib \
            /timestamp:0 "/map:$directory/BOOTAA64.map" "/out:$directory/BOOTAA64.EFI" \
            "@$directory/BOOTAA64.rsp"
        "$PYTHON" tools/check_assembly_only.py --response-file "$directory/BOOTAA64.rsp" \
            --map "$directory/BOOTAA64.map" --source src/arm64/sha256.S \
            --source src/arm64/elf_validate.S --source src/arm64/uefi_handoff.S
    done

    local el2="$OUT/el2"
    mkdir -p "$el2"
    "$PYTHON" tools/mk_kernel_pin.py --kernel "$product/KERNEL.ELF" --output "$el2/kernel_pin.inc"
    "$CLANG" --target=aarch64-unknown-windows -fintegrated-as -I"$el2" \
        -DK18_TEST_EL2=1 -c src/arm64/uefi_handoff.S -o "$el2/uefi_handoff.obj"
    cp "$product/sha256.obj" "$product/elf_validate.obj" "$el2/"
    check_coff_objects "$el2/sha256.obj" "$el2/elf_validate.obj" "$el2/uefi_handoff.obj"
    printf '"%s"\n' "$el2/sha256.obj" "$el2/elf_validate.obj" \
        "$el2/uefi_handoff.obj" > "$el2/BOOTAA64.rsp"
    "$LLD_LINK" /machine:arm64 /subsystem:efi_application /entry:efi_main /nodefaultlib \
        /timestamp:0 "/map:$el2/BOOTAA64.map" "/out:$el2/BOOTAA64.EFI" \
        "@$el2/BOOTAA64.rsp"
    "$PYTHON" tools/check_assembly_only.py --response-file "$el2/BOOTAA64.rsp" \
        --map "$el2/BOOTAA64.map" --source src/arm64/sha256.S \
        --source src/arm64/elf_validate.S --source src/arm64/uefi_handoff.S

    for profile in el2 vhe; do
        local cpu=cortex-a72
        [[ $profile == vhe ]] && cpu=max
        cat > "$OUT/qemu-$profile" <<PY
#!/usr/bin/env python3
import os
import shutil
import sys
args = sys.argv[1:]
args[args.index("-machine") + 1] = "virt,virtualization=on"
args[args.index("-cpu") + 1] = "$cpu"
candidate = os.environ.get("K18_QEMU", "qemu-system-aarch64")
executable = os.path.realpath(shutil.which(candidate) or candidate)
os.execv(executable, [executable, *args])
PY
        chmod 755 "$OUT/qemu-$profile"
    done
}

case ${1:-all} in
    product) build_product ;;
    tests) build_tests ;;
    all) build_product; build_tests ;;
    *) echo "usage: $0 [product|tests|all]" >&2; exit 2 ;;
esac
