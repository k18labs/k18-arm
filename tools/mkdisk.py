#!/usr/bin/env python3
"""Build a FAT EFI removable disk with the K18 ARM boot files."""

import argparse
import os
from pathlib import Path
import subprocess
import tempfile

try:
    from .kernel_pack import MAX_KERNEL_SIZE, pack
except ImportError:  # invoked as `python tools/mkdisk.py`
    from kernel_pack import MAX_KERNEL_SIZE, pack

PAYLOAD_LIMIT = 18000
IDENTITY_FILE_LIMIT = PAYLOAD_LIMIT - 1


def check_size(loader_bytes, kernel_bytes, site_bytes, identity_bytes):
    payload = kernel_bytes + identity_bytes
    print(f"System payload {payload} bytes (kernel {kernel_bytes}, identity {identity_bytes})")
    print(f"Site {site_bytes} bytes")
    print(f"EFI loader {loader_bytes} bytes")
    if payload >= PAYLOAD_LIMIT:
        raise SystemExit("System payload must be strictly below 18,000 bytes")
    return payload + site_bytes + loader_bytes


def read_limited(path, limit, label):
    # Keep the checked bytes for mcopy even if the original file changes mid-build.
    with path.open("rb") as stream:
        size = os.fstat(stream.fileno()).st_size
        if not size or size > limit:
            raise SystemExit(f"{label} exceeds its {limit}-byte input limit")
        data = stream.read(size)
        if len(data) != size or stream.read(1):
            raise SystemExit(f"{label} changed while it was being read")
    return data


def packed_kernel(path):
    raw = read_limited(path, MAX_KERNEL_SIZE, "Kernel ELF")
    return raw, pack(raw)


def build_disk(output, efi, kernel, site, identity):
    _, kernel_data = packed_kernel(kernel)
    identity_data = read_limited(identity, IDENTITY_FILE_LIMIT, "Identity")
    total = check_size(efi.stat().st_size, len(kernel_data), site.stat().st_size,
                       len(identity_data))
    inputs = (
        (efi, "::/EFI/BOOT/BOOTAA64.EFI", None),
        ("-", "::/KERNEL.KZ", kernel_data),
        (site, "::/SITE.BIN", None),
        ("-", "::/IDENTITY.BIN", identity_data),
    )
    environment = dict(os.environ, TZ="UTC")
    environment.setdefault("SOURCE_DATE_EPOCH", "946684800")  # 2000-01-01, within FAT range.
    mib = 1024 * 1024
    # Start above the FAT32 minimum. Leave room for file rounding and FAT metadata.
    image_size = max(64, 16 + (total * 2 + mib - 1) // mib) * mib
    with tempfile.NamedTemporaryFile(dir=output.parent, delete=False) as disk:
        temporary = Path(disk.name)
        try:
            disk.truncate(image_size)
            disk.close()
            subprocess.run(
                ["mkfs.fat", "--invariant", "-F", "32", "-n", "K18ARM", temporary],
                check=True,
                stdout=subprocess.DEVNULL,
            )
            subprocess.run(
                ["mmd", "-i", temporary, "::/EFI", "::/EFI/BOOT"], check=True, env=environment,
            )
            for source, destination, data in inputs:
                subprocess.run(
                    ["mcopy", "-i", temporary, "--", source, destination],
                    check=True,
                    env=environment,
                    input=data,
                )
            os.replace(temporary, output)
        finally:
            temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--size-check", action="store_true", help="report sizes without creating an image")
    parser.add_argument("output", nargs="?", type=Path)
    for name in ("efi", "kernel", "site", "identity"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    inputs = (args.efi, args.kernel, args.site, args.identity)
    if args.size_check:
        if args.output is not None:
            parser.error("output is only required when building an image")
        _, kernel_data = packed_kernel(args.kernel)
        check_size(args.efi.stat().st_size, len(kernel_data), args.site.stat().st_size,
                   args.identity.stat().st_size)
    else:
        if args.output is None:
            parser.error("output is required when building an image")
        build_disk(args.output, *inputs)


if __name__ == "__main__":
    main()
