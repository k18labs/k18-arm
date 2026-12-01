#!/usr/bin/env python3
"""Boot the EFI image in AArch64 QEMU and require the kernel's PL011 marker."""

import argparse
import os
from pathlib import Path
import re
import selectors
import shutil
import subprocess
import sys
import tempfile
import time

MARKER = re.compile(
    rb"K18 ARM timer verified\r?\n.*K18 ARM W\^X map verified\r?\n.*K18 ARM exception handled\r?\n.*K18 ARM boot\r?\n",
    re.DOTALL,
)


def boot(image, qemu, cpu, firmware, variables, timeout):
    with tempfile.TemporaryDirectory(prefix="k18-qemu-") as directory:
        writable_vars = Path(directory) / "vars.fd"
        shutil.copyfile(variables, writable_vars)
        command = [
            qemu, "-machine", "virt,acpi=off", "-cpu", cpu, "-m", "256M",
            "-nodefaults", "-display", "none", "-serial", "stdio", "-monitor", "none",
            "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={firmware}",
            "-drive", f"if=pflash,format=raw,unit=1,file={writable_vars}",
            "-drive", f"if=none,format=raw,id=disk,file={image},snapshot=on",
            "-device", "virtio-blk-device,drive=disk",
        ]
        with subprocess.Popen(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        ) as process, selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            deadline = time.monotonic() + timeout
            tail = b""
            try:
                while (remaining := deadline - time.monotonic()) > 0:
                    if not selector.select(remaining):
                        break
                    chunk = os.read(process.stdout.fileno(), 4096)
                    if not chunk:
                        break
                    sys.stdout.buffer.write(chunk)
                    sys.stdout.buffer.flush()
                    tail += chunk
                    if MARKER.search(tail):
                        return
                    tail = tail[-512:]
                raise RuntimeError("QEMU ended or timed out without the K18 ARM boot marker")
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--qemu", default=os.environ.get("QEMU", "qemu-system-aarch64"))
    parser.add_argument("--cpu", default="cortex-a72")
    parser.add_argument("--firmware", type=Path, default=os.environ.get(
        "AAVMF_CODE", "/usr/share/AAVMF/AAVMF_CODE.no-secboot.fd",
    ))
    parser.add_argument("--variables", type=Path, default=os.environ.get(
        "AAVMF_VARS", "/usr/share/AAVMF/AAVMF_VARS.fd",
    ))
    parser.add_argument("--timeout", type=float, default=30)
    args = parser.parse_args()
    try:
        boot(args.image, args.qemu, args.cpu, args.firmware, args.variables, args.timeout)
    except (OSError, RuntimeError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
