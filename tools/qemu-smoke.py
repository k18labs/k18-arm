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

BOOT_MARKER = re.compile(
    rb"K18 ARM timer verified\r?\n.*K18 ARM W\^X map verified\r?\n.*K18 ARM exception handled\r?\n.*K18 ARM boot\r?\n",
    re.DOTALL,
)
CRYPTO_MARKER = re.compile(
    rb"K18 ARM timer verified\r?\n.*K18 ARM W\^X map verified\r?\n.*K18 ARM crypto verified\r?\n",
    re.DOTALL,
)
RNDR_MARKER = b"K18 ARM crypto RNDR verified\r\n"
FAULT_PREAMBLE = re.compile(
    rb"K18 ARM timer verified\r?\n.*K18 ARM W\^X map verified\r?\n", re.DOTALL,
)
FAULT_CONTINUATION = b"K18 ARM terminal fault continued\r\n"
FAULT_REPORT = re.compile(
    rb"^K18 ARM terminal fault ESR=[0-9a-fA-F]{16} ELR=[0-9a-fA-F]{16} FAR=[0-9a-fA-F]{16}\r?\n",
    re.MULTILINE,
)


def terminal_fault_output_error(chunk):
    if FAULT_CONTINUATION in chunk:
        return "terminal-fault handler returned to its continuation"
    if FAULT_REPORT.search(chunk):
        return "repeated terminal-fault report during halt observation"
    if chunk:
        return "unexpected serial output during terminal-fault halt observation"
    return None


def boot(image, qemu, cpu, firmware, variables, timeout, terminal_fault, fault_observe_seconds,
         crypto_test, require_rndr):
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
            "-device", "virtio-rng-device",
        ]
        with subprocess.Popen(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        ) as process, selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            deadline = time.monotonic() + timeout
            fault_observe_deadline = None
            tail = b""
            try:
                while True:
                    if fault_observe_deadline is not None:
                        if process.poll() is not None:
                            raise RuntimeError("QEMU exited after the terminal-fault report")
                        remaining = max(0, fault_observe_deadline - time.monotonic())
                    else:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            break
                    if not selector.select(remaining):
                        if fault_observe_deadline is not None and process.poll() is None:
                            return
                        if fault_observe_deadline is not None:
                            raise RuntimeError("QEMU exited during terminal-fault observation")
                        break
                    chunk = os.read(process.stdout.fileno(), 4096)
                    if not chunk:
                        if fault_observe_deadline is not None:
                            raise RuntimeError("QEMU output ended during terminal-fault observation")
                        break
                    sys.stdout.buffer.write(chunk)
                    sys.stdout.buffer.flush()
                    tail += chunk
                    if terminal_fault:
                        if fault_observe_deadline is not None:
                            error = terminal_fault_output_error(chunk)
                            if error:
                                raise RuntimeError(error)
                        elif report := FAULT_REPORT.search(tail):
                            if not FAULT_PREAMBLE.search(tail, 0, report.start()):
                                raise RuntimeError("terminal fault occurred before timer and W^X verification")
                            error = terminal_fault_output_error(tail[report.end():])
                            if error:
                                raise RuntimeError(error)
                            fault_observe_deadline = time.monotonic() + fault_observe_seconds
                    elif crypto_test:
                        if CRYPTO_MARKER.search(tail) and (not require_rndr or RNDR_MARKER in tail):
                            return
                    elif BOOT_MARKER.search(tail):
                        return
                    tail = tail[-512:]
                expected_name = ("terminal fault report" if terminal_fault else
                                 "RNDR verification and crypto verification" if require_rndr else
                                 "crypto verification" if crypto_test else "normal boot markers")
                raise RuntimeError(f"QEMU ended or timed out without the K18 ARM {expected_name}")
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
    parser.add_argument("--terminal-fault", action="store_true",
                        help="require the fault report, then check for a continuation marker")
    parser.add_argument("--crypto-test", action="store_true",
                        help="require the AArch64 AES/PMULL/RNDR crypto test marker")
    parser.add_argument("--require-rndr", action="store_true",
                        help="require the crypto smoke to execute RNDR and pass its reseed check")
    parser.add_argument("--fault-observe-seconds", type=float, default=1.5,
                        help="how long QEMU must stay halted after the terminal-fault report")
    args = parser.parse_args()
    if args.fault_observe_seconds <= 0:
        parser.error("--fault-observe-seconds must be positive")
    if args.terminal_fault and args.crypto_test:
        parser.error("--terminal-fault and --crypto-test cannot be combined")
    if args.require_rndr and not args.crypto_test:
        parser.error("--require-rndr requires --crypto-test")
    try:
        boot(args.image, args.qemu, args.cpu, args.firmware, args.variables, args.timeout,
             args.terminal_fault, args.fault_observe_seconds, args.crypto_test, args.require_rndr)
    except (OSError, RuntimeError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
