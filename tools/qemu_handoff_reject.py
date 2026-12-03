#!/usr/bin/env python3
"""Boot one negative loader fixture and check its final firmware diagnostic."""

import argparse
from contextlib import contextmanager
from pathlib import Path
import shutil
import sys
import tempfile

if __package__:
    from . import qemu_asm_smoke as harness
else:
    import qemu_asm_smoke as harness

REJECTIONS = {
    "tamper": (*harness.MARKERS[:1], b"K18 ARM kernel SHA-256 pin mismatch"),
    "invalid-elf": (*harness.MARKERS[:2], b"K18 ARM kernel ELF rejected"),
    "invalid-fdt": (*harness.MARKERS[:3], b"K18 ARM FDT rejected"),
}


def check_output(case, output):
    expected = REJECTIONS[case]
    position = 0
    returned = False
    for raw in harness.TERMINAL_ESCAPE.sub(b"", output).splitlines(keepends=True):
        line = raw.rstrip(b"\r\n")
        if line.startswith(b"BdsDxe: failed to start ") and line.endswith(b": Load Error"):
            returned = position == len(expected)
        if not line.startswith(b"K18 ARM "):
            continue
        # AAVMF retries the removable-media path after a failed Boot#### option.
        if returned and line == expected[0]:
            position = 0
            returned = False
        if position == len(expected) or line != expected[position] or not raw.endswith(b"\n"):
            raise RuntimeError(f"unexpected {case} diagnostic: {line!r}")
        position += 1
    if position != len(expected):
        raise RuntimeError(f"missing {case} rejection: {expected[position:]!r}")


@contextmanager
def case_kernel(case, kernel):
    if case != "tamper":
        yield kernel
        return
    with tempfile.TemporaryDirectory(prefix="k18-tamper-") as directory:
        staged = Path(directory) / "KERNEL.ELF"
        shutil.copyfile(kernel, staged)
        with staged.open("r+b") as stream:
            stream.seek(-1, 2)
            changed = stream.read(1)[0] ^ 1
            stream.seek(-1, 2)
            stream.write(bytes([changed]))
        yield staged


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", choices=REJECTIONS, required=True)
    parser.add_argument("--efi", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--firmware-code", type=Path, required=True)
    parser.add_argument("--firmware-vars", type=Path, required=True)
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--startup-timeout", type=harness.positive_seconds, default=30)
    parser.add_argument("--output-timeout", type=harness.positive_seconds, default=30)
    args = parser.parse_args()
    try:
        with case_kernel(args.case, args.kernel) as kernel:
            output = harness.boot(
                args.efi, kernel, args.qemu, args.firmware_code, args.firmware_vars,
                args.startup_timeout, args.output_timeout, expected_markers=(),
                forbidden_markers=harness.MARKERS[3:], require_halt=True)
            check_output(args.case, output)
    except (OSError, RuntimeError) as error:
        parser.exit(1, f"{error}\n")
    sys.stdout.buffer.write(output)


if __name__ == "__main__":
    main()
