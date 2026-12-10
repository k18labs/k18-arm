#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Boot one negative loader fixture and check its final firmware diagnostic."""

import argparse
from contextlib import contextmanager
import os
from pathlib import Path
import re
import selectors
import shutil
import sys
import tempfile
import time

if __package__:
    from . import qemu_asm_smoke as harness
    from .qemu_stale_map_smoke import qemu_session
else:
    import qemu_asm_smoke as harness
    from qemu_stale_map_smoke import qemu_session

REJECTIONS = {
    "tamper": (*harness.MARKERS[:1], b"K18 ARM kernel SHA-256 pin mismatch"),
    "invalid-elf": (*harness.MARKERS[:2], b"K18 ARM kernel ELF rejected"),
    "invalid-fdt": (*harness.MARKERS[:3], b"K18 ARM FDT rejected"),
    "fdt-service-error": (*harness.MARKERS[:3], b"K18 ARM loader error"),
}
BOOT_RETURN = re.compile(rb'BdsDxe: failed to start Boot[0-9a-fA-F]{4} "[^"]+".*: Load Error')
FALLBACK_RETURN = b"BdsDxe: No bootable option or device was found."


def check_output(case, output):
    output = harness.TERMINAL_ESCAPE.sub(b"", output)
    expected = REJECTIONS[case]
    position = 0
    returned = False
    fallback = False
    for raw in output.splitlines(keepends=True):
        line = raw.rstrip(b"\r\n")
        if raw.endswith(b"\n") and position == len(expected):
            if (not fallback and BOOT_RETURN.fullmatch(line)) or (fallback and line == FALLBACK_RETURN):
                returned = True
        if not line.startswith(b"K18 ARM "):
            continue
        # AAVMF retries the removable-media path after a failed Boot#### option.
        if returned and not fallback and line == expected[0]:
            position = 0
            returned = False
            fallback = True
        if position == len(expected) or line != expected[position] or not raw.endswith(b"\n"):
            raise RuntimeError(f"unexpected {case} diagnostic: {line!r}")
        position += 1
    if position != len(expected):
        tail = harness.TERMINAL_ESCAPE.sub(b"", output)[-2048:]
        raise RuntimeError(
            f"missing {case} rejection: {expected[position:]!r}; "
            f"captured_bytes={len(output)} serial_tail={tail!r}"
        )
    if not returned:
        raise RuntimeError(f"missing firmware return evidence after {case} rejection")
    if not fallback:
        raise RuntimeError(f"missing AAVMF fallback invocation after {case} rejection")
    return output


def read_rejection(process, case, startup_timeout, output_timeout):
    """Observe through the deadline and drain bytes queued at the cutoff."""
    captured = bytearray()
    deadline = time.monotonic() + startup_timeout
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        while True:
            remaining = max(0, deadline - time.monotonic())
            if not selector.select(remaining):
                if remaining == 0:
                    break
                continue
            capacity = harness.OUTPUT_LIMIT - len(captured)
            chunk = os.read(process.stdout.fileno(), min(4096, capacity + 1))
            if not chunk:
                raise RuntimeError("QEMU exited or closed serial output")
            if len(chunk) > capacity:
                raise RuntimeError("QEMU exceeded the serial output limit")
            if not captured:
                deadline = time.monotonic() + output_timeout
            captured.extend(chunk)
    if process.poll() is not None:
        raise RuntimeError("QEMU exited before the rejection observation completed")
    if not captured:
        raise RuntimeError("QEMU startup timed out before producing serial output")
    return check_output(case, captured)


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
            with qemu_session(args, kernel) as (process, _):
                output = read_rejection(process, args.case, args.startup_timeout, args.output_timeout)
    except (OSError, RuntimeError) as error:
        parser.exit(1, f"{error}\n")
    sys.stdout.buffer.write(output)


if __name__ == "__main__":
    main()
