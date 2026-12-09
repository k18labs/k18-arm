#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Boot the assembly EFI loader and its external kernel ELF in AArch64 QEMU."""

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
    b"K18 ARM UEFI entry",
    b"K18 ARM kernel SHA-256 pin verified",
    b"K18 ARM kernel ELF loaded",
    b"K18 ARM kernel entry v1",
    b"K18 ARM diagnostic UART ready",
)
TERMINAL_ESCAPE = re.compile(
    rb"\x1b(?:"
    rb"\[[0-?]*[ -/]*[@-~]"                   # Control sequence introducer
    rb"|\][^\r\n\x07\x1b]*(?:\x07|\x1b\\)"  # Operating system command
    rb"|[PX^_][^\r\n\x1b]*\x1b\\"             # Other control strings
    rb"|(?![\[\]PX^_])[ -/]*[0-~]"             # Single escape functions
    rb")"
)
OUTPUT_LIMIT = 64 * 1024


def read_boot_output(process, startup_timeout, output_timeout, *,
                     expected_markers=MARKERS, forbidden_markers=(), require_halt=False):
    """Capture serial output through the expected markers or a full halt observation."""
    output = bytearray()
    pending_line = b""
    seen = 0
    deadline = time.monotonic() + startup_timeout
    failure = "QEMU startup timed out before producing output"

    def fail(reason):
        if seen < len(expected_markers):
            missing = ", ".join(marker.decode() for marker in expected_markers[seen:])
            reason += f"; missing boot markers: {missing}"
        captured = TERMINAL_ESCAPE.sub(b"", output).decode("utf-8", errors="replace")
        raise RuntimeError(f"{reason}\n{captured or '(no firmware output)'}")

    def check_forbidden(line):
        line = TERMINAL_ESCAPE.sub(b"", line).removesuffix(b"\r")
        if line in forbidden_markers:
            fail(f"QEMU emitted a forbidden boot marker: {line.decode()}")
        return line

    def finish():
        # A forbidden marker is meaningful even without a final newline.
        check_forbidden(pending_line)
        status = process.poll()
        if status is not None:
            fail(f"QEMU exited ({status}) before the boot check completed")
        return TERMINAL_ESCAPE.sub(b"", output)

    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    if require_halt and seen == len(expected_markers):
                        return finish()
                    fail(failure)
                capacity = OUTPUT_LIMIT - len(output)
                chunk = os.read(process.stdout.fileno(), min(4096, capacity + 1))
                if not chunk:
                    status = process.poll()
                    reason = ("QEMU exited or closed its output" if status is None
                              else f"QEMU exited ({status})")
                    fail(f"{reason} before the boot check completed")
                if not output:
                    deadline = time.monotonic() + output_timeout
                    failure = "QEMU output timed out before the smoke sequence completed"
                output.extend(chunk[:capacity])
                if len(chunk) > capacity:
                    fail(f"QEMU exceeded the {OUTPUT_LIMIT}-byte output limit")
                *lines, pending_line = (pending_line + chunk).split(b"\n")
                for line in lines:
                    line = check_forbidden(line)
                    if line in expected_markers:
                        if seen == len(expected_markers) or line != expected_markers[seen]:
                            fail(f"QEMU boot marker out of order: {line.decode()}")
                        seen += 1
                # Fault checks observe the full output window to detect a later success marker.
                if seen == len(expected_markers) and not require_halt:
                    return finish()
    except OSError as error:
        fail(f"could not read QEMU output: {error}")


def boot(image, kernel, qemu, firmware_code, firmware_vars, startup_timeout, output_timeout,
         *, expected_markers=MARKERS, forbidden_markers=(), require_halt=False,
         extra_qemu_args=()):
    with tempfile.TemporaryDirectory(prefix="k18-asm-smoke-") as directory:
        directory = Path(directory)
        disk = directory / "disk"
        boot_directory = disk / "EFI" / "BOOT"
        boot_directory.mkdir(parents=True)
        shutil.copyfile(image, boot_directory / "BOOTAA64.EFI")
        shutil.copyfile(kernel, disk / "KERNEL.ELF")
        writable_vars = directory / "vars.fd"
        shutil.copyfile(firmware_vars, writable_vars)
        code_arg = str(firmware_code.resolve()).replace(",", ",,")
        vars_arg = str(writable_vars).replace(",", ",,")
        disk_arg = str(disk).replace(",", ",,")
        command = [
            qemu, "-machine", "virt", "-cpu", "cortex-a72", "-m", "256M",
            "-nodefaults", "-display", "none", "-serial", "stdio", "-monitor", "none",
            "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={code_arg}",
            "-drive", f"if=pflash,format=raw,unit=1,file={vars_arg}",
            "-drive", f"if=none,format=raw,id=boot,readonly=on,file=fat:{disk_arg}",
            "-device", "virtio-blk-device,drive=boot",
        ] + list(extra_qemu_args)
        with subprocess.Popen(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        ) as process:
            try:
                return read_boot_output(
                    process, startup_timeout, output_timeout, expected_markers=expected_markers,
                    forbidden_markers=forbidden_markers, require_halt=require_halt,
                )
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()


def positive_seconds(value):
    seconds = float(value)
    if not math.isfinite(seconds) or seconds <= 0:
        raise argparse.ArgumentTypeError("expected finite positive seconds")
    return seconds


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--efi", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True, help="path to the external kernel ELF")
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--firmware-code", type=Path, required=True)
    parser.add_argument("--firmware-vars", type=Path, required=True)
    parser.add_argument("--startup-timeout", type=positive_seconds, default=30,
                        help="seconds to wait for initial QEMU output")
    parser.add_argument("--output-timeout", type=positive_seconds, default=30,
                        help="seconds from initial output to all boot markers")
    args = parser.parse_args()
    try:
        output = boot(args.efi, args.kernel, args.qemu, args.firmware_code, args.firmware_vars,
                      args.startup_timeout, args.output_timeout)
    except OSError as error:
        parser.exit(1, f"{error}\n(no firmware output)\n")
    except RuntimeError as error:
        parser.exit(1, f"{error}\n")
    sys.stdout.buffer.write(output)


if __name__ == "__main__":
    main()
