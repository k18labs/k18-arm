#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Boot the standalone bounded FDT validator and fixture corpus in QEMU/AAVMF."""

import argparse
import os
from pathlib import Path
import selectors
import shutil
import subprocess
import sys
import tempfile
import time

from qemu_asm_smoke import OUTPUT_LIMIT, TERMINAL_ESCAPE, positive_seconds

PASS = b"K18 ARM FDT validator PASS"
FAIL = b"K18 ARM FDT validator FAIL"


def observe(process: subprocess.Popen, timeout: float) -> bytes:
    """Require one complete success line and keep observing for the full timeout."""
    deadline = time.monotonic() + timeout
    captured = bytearray()
    pending = b""
    saw_pass = False

    def fail(reason):
        output = TERMINAL_ESCAPE.sub(b"", captured).decode(errors="replace")
        raise RuntimeError(f"{reason}; expected {PASS.decode()}\n{output or '(no firmware output)'}")

    def line(raw, complete):
        nonlocal saw_pass
        clean = TERMINAL_ESCAPE.sub(b"", raw).removesuffix(b"\r")
        if clean == FAIL:
            fail("assembly FDT fixture failed")
        if clean == PASS:
            if saw_pass:
                fail("duplicate FDT PASS")
            saw_pass = complete

    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        while True:
            remaining = max(0.0, deadline - time.monotonic())
            if not selector.select(remaining):
                if remaining == 0:
                    break
                continue
            capacity = OUTPUT_LIMIT - len(captured)
            chunk = os.read(process.stdout.fileno(), min(4096, capacity + 1))
            if not chunk:
                fail("QEMU exited before FDT validator completion")
            captured.extend(chunk[:capacity])
            if len(chunk) > capacity:
                fail("QEMU exceeded the serial output limit")
            *lines, pending = (pending + chunk).split(b"\n")
            for item in lines:
                line(item, True)

    line(pending, False)
    if process.poll() is not None:
        fail("QEMU exited before FDT validator completion")
    if not saw_pass:
        fail("QEMU timed out")
    return TERMINAL_ESCAPE.sub(b"", captured)


def boot(image: Path, qemu: str, code: Path, variables: Path, timeout: float) -> bytes:
    with tempfile.TemporaryDirectory(prefix="k18-fdt-") as directory:
        root = Path(directory)
        disk = root / "disk"
        boot_dir = disk / "EFI" / "BOOT"
        boot_dir.mkdir(parents=True)
        shutil.copyfile(image, boot_dir / "BOOTAA64.EFI")
        writable_vars = root / "vars.fd"
        shutil.copyfile(variables, writable_vars)
        code_arg, vars_arg, disk_arg = (str(path.resolve()).replace(",", ",,")
                                        for path in (code, writable_vars, disk))
        command = [qemu, "-machine", "virt", "-cpu", "cortex-a72", "-m", "256M",
                   "-nodefaults", "-display", "none", "-serial", "stdio", "-monitor", "none",
                   "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={code_arg}",
                   "-drive", f"if=pflash,format=raw,unit=1,file={vars_arg}",
                   "-drive", f"if=none,format=raw,id=boot,readonly=on,file=fat:{disk_arg}",
                   "-device", "virtio-blk-device,drive=boot"]
        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT) as process:
            try:
                return observe(process, timeout)
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--efi", type=Path, required=True)
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--firmware-code", type=Path, required=True)
    parser.add_argument("--firmware-vars", type=Path, required=True)
    parser.add_argument("--timeout", type=positive_seconds, default=30)
    args = parser.parse_args()
    try:
        output = boot(args.efi, args.qemu, args.firmware_code, args.firmware_vars, args.timeout)
    except (OSError, RuntimeError) as error:
        parser.exit(1, f"{error}\n")
    sys.stdout.buffer.write(output)


if __name__ == "__main__":
    main()
