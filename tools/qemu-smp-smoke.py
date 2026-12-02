#!/usr/bin/env python3
"""Boot a PSCI SMP test image and require all bounded worker jobs to complete."""

import argparse
import os
from pathlib import Path
import selectors
import shutil
import subprocess
import sys
import tempfile
import time


EXPECTED = b"K18 ARM SMP verified CPUs=4 workers=3 jobs=36 per_worker=12 queue_wraps=3 wx=3\r\n"


def run(image, qemu, firmware, variables, timeout, cpus):
    if cpus != 4:
        raise ValueError("the SMP smoke kernel currently expects exactly four CPUs")
    with tempfile.TemporaryDirectory(prefix="k18-smp-qemu-") as directory:
        writable_vars = Path(directory) / "vars.fd"
        shutil.copyfile(variables, writable_vars)
        command = [
            qemu, "-machine", "virt,acpi=off", "-cpu", "cortex-a72", "-smp", str(cpus),
            "-m", "256M", "-nodefaults", "-display", "none", "-serial", "stdio",
            "-monitor", "none",
            "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={firmware}",
            "-drive", f"if=pflash,format=raw,unit=1,file={writable_vars}",
            "-drive", f"if=none,format=raw,id=disk,file={image},snapshot=on",
            "-device", "virtio-blk-device,drive=disk", "-device", "virtio-rng-device",
        ]
        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT) as process, selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            deadline = time.monotonic() + timeout
            output = bytearray()
            try:
                while time.monotonic() < deadline:
                    remaining = deadline - time.monotonic()
                    if not selector.select(remaining):
                        break
                    chunk = os.read(process.stdout.fileno(), 4096)
                    if not chunk:
                        break
                    sys.stdout.buffer.write(chunk)
                    sys.stdout.buffer.flush()
                    output.extend(chunk)
                    if EXPECTED in output:
                        return
                raise RuntimeError(
                    "QEMU did not prove per-worker queue wrap, post-SMP W^X, and distinct completions"
                )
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
    parser.add_argument("--firmware", type=Path, default=os.environ.get(
        "AAVMF_CODE", "/usr/share/AAVMF/AAVMF_CODE.no-secboot.fd"))
    parser.add_argument("--variables", type=Path, default=os.environ.get(
        "AAVMF_VARS", "/usr/share/AAVMF/AAVMF_VARS.fd"))
    parser.add_argument("--cpus", type=int, default=4)
    parser.add_argument("--timeout", type=float, default=30)
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    try:
        run(args.image, args.qemu, args.firmware, args.variables, args.timeout, args.cpus)
    except (OSError, RuntimeError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
