#!/usr/bin/env python3
"""Build a FAT EFI removable disk with the K18 ARM boot files."""

import argparse
import os
from pathlib import Path
import subprocess
import tempfile


def build_disk(output, efi, kernel, site, identity):
    inputs = (
        (efi, "::/EFI/BOOT/BOOTAA64.EFI"),
        (kernel, "::/KERNEL.ELF"),
        (site, "::/SITE.BIN"),
        (identity, "::/IDENTITY.BIN"),
    )
    environment = dict(os.environ, TZ="UTC")
    environment.setdefault("SOURCE_DATE_EPOCH", "946684800")  # 2000-01-01, within FAT range.
    total = sum(path.stat().st_size for path, _ in inputs)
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
            for source, destination in inputs:
                subprocess.run(
                    ["mcopy", "-i", temporary, "--", source, destination], check=True, env=environment,
                )
            os.replace(temporary, output)
        finally:
            temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("output", "efi", "kernel", "site", "identity"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    build_disk(args.output, args.efi, args.kernel, args.site, args.identity)


if __name__ == "__main__":
    main()
