#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Generate the assembler SHA-256 pin for a finalized KERNEL.ELF."""

import argparse
import hashlib
from pathlib import Path
import sys
import tempfile

if __package__:
    from .check_kernel_elf import MAX_FILE_BYTES
else:
    from check_kernel_elf import MAX_FILE_BYTES


def write_kernel_pin(kernel, output):
    with kernel.open("rb") as source:
        data = source.read(MAX_FILE_BYTES + 1)
    if not data or len(data) > MAX_FILE_BYTES:
        raise ValueError(f"file must be 1 to {MAX_FILE_BYTES} bytes")

    digest = hashlib.sha256(data).digest()
    include = "    .byte " + ", ".join(f"0x{byte:02x}" for byte in digest) + "\n"
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=output.parent, mode="wb", delete=False) as target:
            temporary = Path(target.name)
            target.write(include.encode("ascii"))
        temporary.replace(output)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        write_kernel_pin(args.kernel, args.output)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{args.kernel}: {error}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
