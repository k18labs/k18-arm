#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Boot the standalone SHA-256 test EFI image with AArch64 QEMU/AAVMF."""

import argparse
import math
import os
from pathlib import Path
import re
import selectors
import shutil
import subprocess
import sys
import tempfile
import time


MARKERS = (
    b"K18 ARM SHA-256 empty",
    b"K18 ARM SHA-256 abc",
    b"K18 ARM SHA-256 55 bytes",
    b"K18 ARM SHA-256 56 bytes",
    b"K18 ARM SHA-256 64 bytes",
    b"K18 ARM SHA-256 65 bytes",
    b"K18 ARM SHA-256 128 bytes",
    b"K18 ARM SHA-256 KAT PASS",
)
FAILURE = b"K18 ARM SHA-256 KAT FAIL"
TERMINAL_ESCAPE = re.compile(rb"\x1b\[[0-?]*[ -/]*[@-~]")
OUTPUT_LIMIT = 64 * 1024


def read_test_output(process, timeout):
    deadline = time.monotonic() + timeout
    output = bytearray()
    pending_line = b""
    seen = 0

    def fail(reason):
        next_marker = f"; expected {MARKERS[seen].decode()}" if seen < len(MARKERS) else ""
        captured = output.decode("utf-8", errors="replace") or "(no firmware output)"
        raise RuntimeError(f"{reason}{next_marker}\n{captured}")

    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                fail("QEMU timed out before the SHA-256 tests completed")
            chunk = os.read(process.stdout.fileno(), 4096)
            if not chunk:
                fail("QEMU exited before the SHA-256 tests completed")
            if len(output) + len(chunk) > OUTPUT_LIMIT:
                fail(f"QEMU output exceeded the {OUTPUT_LIMIT}-byte limit")
            output.extend(chunk)
            *lines, pending_line = (pending_line + chunk).split(b"\n")
            if len(pending_line) > OUTPUT_LIMIT:
                # A truncated line cannot become an exact marker.
                pending_line = b"\0"
            for line in lines:
                line = TERMINAL_ESCAPE.sub(b"", line.rstrip(b"\r"))
                if line == FAILURE:
                    fail("SHA-256 known-answer test failed")
                if line in MARKERS:
                    if seen == len(MARKERS) or line != MARKERS[seen]:
                        fail(f"SHA-256 marker out of order: {line.decode()}")
                    seen += 1
            if seen == len(MARKERS):
                return bytes(output)


def boot(image, qemu, code, variables, timeout):
    with tempfile.TemporaryDirectory(prefix="k18-sha256-") as directory:
        root = Path(directory)
        disk = root / "disk"
        boot_path = disk / "EFI" / "BOOT"
        boot_path.mkdir(parents=True)
        shutil.copyfile(image, boot_path / "BOOTAA64.EFI")
        writable_vars = root / "vars.fd"
        shutil.copyfile(variables, writable_vars)
        code_arg, vars_arg, disk_arg = (str(path.resolve()).replace(",", ",,")
                                        for path in (code, writable_vars, disk))
        command = [
            qemu, "-machine", "virt", "-cpu", "cortex-a72", "-m", "256M",
            "-nodefaults", "-display", "none", "-serial", "stdio", "-monitor", "none",
            "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={code_arg}",
            "-drive", f"if=pflash,format=raw,unit=1,file={vars_arg}",
            "-drive", f"if=none,format=raw,id=boot,readonly=on,file=fat:{disk_arg}",
            "-device", "virtio-blk-device,drive=boot",
        ]
        with subprocess.Popen(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        ) as process:
            try:
                return read_test_output(process, timeout)
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--efi", type=Path, required=True)
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--firmware-code", type=Path, required=True)
    parser.add_argument("--firmware-vars", type=Path, required=True)
    parser.add_argument("--timeout", type=float, default=30, help="maximum QEMU run time in seconds")
    args = parser.parse_args()
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout requires finite positive seconds")
    try:
        output = boot(args.efi, args.qemu, args.firmware_code, args.firmware_vars, args.timeout)
    except (OSError, RuntimeError) as error:
        parser.exit(1, f"{error}\n")
    sys.stdout.buffer.write(output)


if __name__ == "__main__":
    main()
