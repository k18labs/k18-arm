#!/usr/bin/env python3
"""Boot the assembly EFI application in AArch64 QEMU with AAVMF."""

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
    b"K18 ARM assembly UEFI entry",
    b"K18 ARM assembly kernel stub",
    b"K18 ARM EFI_SUCCESS",
)
TERMINAL_ESCAPE = re.compile(rb"\x1b\[[0-?]*[ -/]*[@-~]")
OUTPUT_LIMIT = 64 * 1024


def read_boot_output(process, startup_timeout, output_timeout):
    output = bytearray()
    pending_line = b""
    missing = set(MARKERS)
    deadline = time.monotonic() + startup_timeout
    failure = "QEMU startup timed out before producing output"
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        while missing:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                break
            chunk = os.read(process.stdout.fileno(), 4096)
            if not chunk:
                failure = "QEMU output ended before the smoke sequence completed"
                break
            if not output:
                deadline = time.monotonic() + output_timeout
                failure = "QEMU output timed out before the smoke sequence completed"
            output.extend(chunk)
            del output[:-OUTPUT_LIMIT]
            *lines, pending_line = (pending_line + chunk).split(b"\n")
            if len(pending_line) > OUTPUT_LIMIT:
                # A truncated line cannot be an exact marker.
                pending_line = b"\0"
            for line in lines:
                missing.discard(TERMINAL_ESCAPE.sub(b"", line.rstrip(b"\r")))

    if missing:
        pending_markers = ", ".join(marker.decode() for marker in MARKERS if marker in missing)
        captured = output.decode("utf-8", errors="replace") or "(no firmware output)"
        raise RuntimeError(f"{failure}; missing boot markers: {pending_markers}\n{captured}")
    return bytes(output)


def boot(image, qemu, firmware_code, firmware_vars, startup_timeout, output_timeout):
    with tempfile.TemporaryDirectory(prefix="k18-asm-smoke-") as directory:
        directory = Path(directory)
        disk = directory / "disk"
        boot_directory = disk / "EFI" / "BOOT"
        boot_directory.mkdir(parents=True)
        shutil.copyfile(image, boot_directory / "BOOTAA64.EFI")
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
        ]
        with subprocess.Popen(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        ) as process:
            try:
                return read_boot_output(process, startup_timeout, output_timeout)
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
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--firmware-code", type=Path, required=True)
    parser.add_argument("--firmware-vars", type=Path, required=True)
    parser.add_argument("--startup-timeout", type=positive_seconds, default=30,
                        help="seconds to wait for initial QEMU output")
    parser.add_argument("--output-timeout", type=positive_seconds, default=30,
                        help="seconds from initial output to all boot markers")
    args = parser.parse_args()
    try:
        output = boot(args.efi, args.qemu, args.firmware_code, args.firmware_vars,
                      args.startup_timeout, args.output_timeout)
    except (OSError, RuntimeError) as error:
        parser.exit(1, f"{error}\n")
    sys.stdout.buffer.write(output)


if __name__ == "__main__":
    main()
