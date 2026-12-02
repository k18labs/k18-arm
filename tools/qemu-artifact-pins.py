#!/usr/bin/env python3
"""Verify that the sealed UEFI loader boots pinned inputs and rejects a tampered site."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import selectors
import shutil
import subprocess
import tempfile
import time


BOOT_MARKER = b"K18 ARM timer verified\r\n"


def _run_qemu(image: Path, *, qemu: str, firmware: Path, variables: Path,
              timeout: float, required: bytes | None) -> bytes:
    with tempfile.TemporaryDirectory(prefix="k18-artifact-pins-") as directory:
        writable_vars = Path(directory) / "vars.fd"
        shutil.copyfile(variables, writable_vars)
        command = [
            qemu, "-machine", "virt,acpi=off", "-cpu", "cortex-a72",
            "-m", "256M", "-nodefaults", "-display", "none", "-serial", "stdio",
            "-monitor", "none",
            "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={firmware}",
            "-drive", f"if=pflash,format=raw,unit=1,file={writable_vars}",
            "-drive", f"if=none,format=raw,id=disk,file={image},snapshot=on",
            "-device", "virtio-blk-device,drive=disk", "-device", "virtio-rng-device",
        ]
        output = bytearray()
        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT) as process, \
                selectors.DefaultSelector() as selector:
            assert process.stdout
            selector.register(process.stdout, selectors.EVENT_READ)
            deadline = time.monotonic() + timeout
            try:
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        break
                    ready = selector.select(min(0.1, max(0, deadline - time.monotonic())))
                    if not ready:
                        continue
                    chunk = os.read(process.stdout.fileno(), 4096)
                    if not chunk:
                        break
                    output.extend(chunk)
                    if required is not None and required in output:
                        break
                return bytes(output)
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()


def check(image: Path, *, qemu: str, firmware: Path, variables: Path,
          timeout: float, mcopy: str) -> None:
    if not image.is_file() or not firmware.is_file() or not variables.is_file():
        raise RuntimeError("QEMU image, firmware, or variable-store file is missing")
    valid_output = _run_qemu(image, qemu=qemu, firmware=firmware, variables=variables,
                             timeout=timeout, required=BOOT_MARKER)
    if BOOT_MARKER not in valid_output:
        raise RuntimeError("sealed loader did not enter the kernel with valid pinned artifacts; "
                           f"serial tail: {valid_output[-300:]!r}")

    with tempfile.TemporaryDirectory(prefix="k18-artifact-tamper-") as directory:
        tampered_image = Path(directory) / "tampered.img"
        site_path = Path(directory) / "SITE.BIN"
        shutil.copyfile(image, tampered_image)
        subprocess.run([mcopy, "-o", "-i", str(tampered_image), "::/SITE.BIN",
                        str(site_path)], check=True, stdout=subprocess.DEVNULL)
        site = bytearray(site_path.read_bytes())
        if not site:
            raise RuntimeError("SITE.BIN is empty; cannot run the tamper check")
        site[len(site) // 2] ^= 1
        site_path.write_bytes(site)
        subprocess.run([mcopy, "-o", "-i", str(tampered_image), str(site_path),
                        "::/SITE.BIN"], check=True, stdout=subprocess.DEVNULL)
        rejected_output = _run_qemu(tampered_image, qemu=qemu, firmware=firmware,
                                    variables=variables, timeout=timeout, required=None)
        if BOOT_MARKER in rejected_output:
            raise RuntimeError("sealed loader started the kernel after SITE.BIN was changed")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--qemu", default=os.environ.get("QEMU", "qemu-system-aarch64"))
    parser.add_argument("--mcopy", default=os.environ.get("MCOPY", "mcopy"))
    parser.add_argument("--firmware", type=Path, default=os.environ.get(
        "AAVMF_CODE", "/usr/share/AAVMF/AAVMF_CODE.no-secboot.fd"))
    parser.add_argument("--variables", type=Path, default=os.environ.get(
        "AAVMF_VARS", "/usr/share/AAVMF/AAVMF_VARS.fd"))
    parser.add_argument("--timeout", type=float, default=8)
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("timeout must be positive")
    try:
        check(args.image, qemu=args.qemu, firmware=args.firmware,
              variables=args.variables, timeout=args.timeout, mcopy=args.mcopy)
    except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"artifact pin QEMU check failed: {error}\n")
    print("QEMU entered the kernel with valid pins and rejected a changed site before kernel entry")


if __name__ == "__main__":
    main()
