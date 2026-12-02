#!/usr/bin/env python3
"""Verify that image creation is independent of input-file modification times."""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import tempfile

try:
    from .mkdisk import build_disk
except ImportError:  # invoked as `python tools/check-reproducible.py`
    from mkdisk import build_disk


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("efi", type=Path)
    parser.add_argument("kernel", type=Path)
    parser.add_argument("site", type=Path)
    parser.add_argument("identity", type=Path)
    parser.add_argument("--kernel-packed", action="store_true")
    parser.add_argument("--pins-header", type=Path)
    args = parser.parse_args()
    inputs = (args.efi, args.kernel, args.site, args.identity)
    if any(not path.is_file() for path in inputs):
        parser.error("all four image inputs must be files")

    with tempfile.TemporaryDirectory(prefix="k18-repro-") as directory:
        root = Path(directory)
        images = []
        for label, epoch in (("first", 946684800), ("second", 1764550000)):
            variant = root / label
            variant.mkdir()
            copies = []
            for index, source in enumerate(inputs):
                copy = variant / source.name
                shutil.copyfile(source, copy)
                os.utime(copy, (epoch + index, epoch + index))
                copies.append(copy)
            image = variant / "image.img"
            build_disk(image, *copies, kernel_is_packed=args.kernel_packed,
                       pins_header=args.pins_header)
            images.append(image)

        first_hash, second_hash = map(digest, images)
        if first_hash != second_hash:
            raise SystemExit("image differs when only input modification times change")
        print(f"reproducible image SHA-256: {first_hash}")


if __name__ == "__main__":
    main()
