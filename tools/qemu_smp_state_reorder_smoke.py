#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""QEMU integration test for SMP state initialization with boot CPU row last."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import select
import socket
import struct
import sys
import time

import qemu_asm_smoke as harness
import qemu_platform_smoke as platform

MAGIC = 0x3152455338314B  # K18SER1
RESULT = struct.Struct("<Q4I10Q2I")
BOOT_MARKERS = (
    b"K18 ARM UEFI entry",
    b"K18 ARM kernel SHA-256 pin verified",
    b"K18 ARM kernel ELF loaded",
)


def run(args: argparse.Namespace) -> None:
    platform.elf_symbol(args.kernel, "k18_smp_state_test_result")
    deadline = time.monotonic() + args.timeout
    output = bytearray()
    seen = 0
    connection = None
    with platform.qemu_session(args) as (process, directory):
        with harness.selectors.DefaultSelector() as selector:
            selector.register(process.stdout, harness.selectors.EVENT_READ)
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError(f"QEMU exited ({process.returncode}) before test result")
                for _key, _mask in selector.select(min(0.05, deadline - time.monotonic())):
                    chunk = os.read(process.stdout.fileno(), 4096)
                    if not chunk:
                        raise RuntimeError("QEMU closed serial output before test result")
                    output.extend(chunk)
                    if len(output) > harness.OUTPUT_LIMIT:
                        raise RuntimeError("QEMU serial output limit exceeded")
                    lines = harness.TERMINAL_ESCAPE.sub(b"", output).splitlines()
                    while seen < len(BOOT_MARKERS) and BOOT_MARKERS[seen] in lines:
                        seen += 1
                    if any(marker in lines for marker in BOOT_MARKERS[seen:]):
                        raise RuntimeError("QEMU boot markers arrived out of order")
                if seen < len(BOOT_MARKERS):
                    continue
                if connection is None:
                    connection = socket.socket(socket.AF_UNIX)
                    connection.settimeout(max(0.01, deadline - time.monotonic()))
                    try:
                        connection.connect(str(directory / "qmp.sock"))
                    except OSError:
                        connection.close()
                        connection = None
                        continue
                    qmp = platform.QMP(connection, deadline)
                registers = qmp.hmp("info registers")
                match = re.search(r"\bX29=([0-9a-fA-F]{16})\b", registers)
                if not match:
                    time.sleep(0.02)
                    continue
                address = int(match.group(1), 16)
                data = qmp.read_physical(directory, address, RESULT.size, "smp-state-result.bin")
                values = RESULT.unpack(data)
                if values[0] != MAGIC or values[1] != 1:
                    time.sleep(0.02)
                    continue
                (magic, version, status, count, boot_slot, mpidr0, mpidr1,
                 kernel0, kernel0_bytes, exception0, exception0_bytes,
                 kernel1, kernel1_bytes, exception1, exception1_bytes,
                 alloc_calls, alloc_bad) = values
                expected = (
                    status == 0 and count == 2 and boot_slot == 0
                    and (mpidr0, mpidr1) == (0, 0x101)
                    and (kernel0, kernel0_bytes, exception0, exception0_bytes)
                    == (0x43000000, 65536, 0x43010000, 4096)
                    and (kernel1, kernel1_bytes, exception1, exception1_bytes)
                    == (0x41000000, 65536, 0x42000000, 4096)
                    and alloc_calls == 2 and alloc_bad == 0
                )
                if not expected:
                    raise RuntimeError(
                        "SMP state result mismatch: "
                        f"status={status} count={count} boot_slot={boot_slot} "
                        f"mpidrs=({mpidr0:#x},{mpidr1:#x}) "
                        f"stack0=({kernel0:#x},{kernel0_bytes},{exception0:#x},{exception0_bytes}) "
                        f"stack1=({kernel1:#x},{kernel1_bytes},{exception1:#x},{exception1_bytes}) "
                        f"alloc_calls={alloc_calls} alloc_bad={alloc_bad}"
                    )
                print("QEMU SMP state reorder: PASS; boot row 1 mapped to private slot 0; "
                      "secondary row 0 mapped to slot 1; allocator requests verified")
                return
    raise RuntimeError("timed out waiting for the QEMU SMP state result")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--efi", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--firmware-code", type=Path, required=True)
    parser.add_argument("--firmware-vars", type=Path, required=True)
    parser.add_argument("--timeout", type=platform.positive_seconds, default=30.0)
    args = parser.parse_args()
    try:
        run(args)
    except (OSError, RuntimeError, ValueError, struct.error) as error:
        print(f"QEMU SMP state reorder: FAIL: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
