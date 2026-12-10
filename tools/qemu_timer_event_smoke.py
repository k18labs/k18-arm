#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""QEMU acceptance for the test-only AArch64 Generic Timer event stream."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
FREQUENCIES = (62_500_000, 1_000_000_000)
sys.path.insert(0, str(ROOT / "tools"))


def positive_seconds(value: str) -> float:
    try:
        parsed = float(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("timeout must be numeric") from error
    if parsed <= 0:
        raise argparse.ArgumentTypeError("timeout must be positive")
    return parsed


def build_variant() -> tuple[Path, Path]:
    output = ROOT / "build/phase2/timer-event-stream-test"
    command = [sys.executable, str(ROOT / "tools/build_phase2_variant.py"),
               "--manifest", "tools/phase2-build/timer-event-stream-test.json",
               "--out", output.relative_to(ROOT).as_posix()]
    environment = os.environ.copy()
    environment["LIVE_PROFILE_STATUS"] = "3"
    completed = subprocess.run(command, cwd=ROOT, env=environment,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               text=True, errors="replace")
    if completed.returncode:
        raise RuntimeError(f"event-stream test build failed: {completed.stdout[-2400:]}")
    return output / "BOOTAA64.EFI", output / "KERNEL.ELF"


def qemu_frequency_wrapper(qemu: str, frequency: int, directory: Path) -> Path:
    executable = shutil.which(qemu)
    if executable is None:
        raise FileNotFoundError(f"QEMU executable not found: {qemu}")
    wrapper = directory / f"qemu-cntfrq-{frequency}"
    wrapper.write_text(
        "#!/bin/sh\nexec " + shlex.quote(str(Path(executable).resolve()))
        + ' "$@" -global arm-cpu.cntfrq=' + str(frequency) + "\n",
        encoding="ascii",
    )
    wrapper.chmod(0o755)
    return wrapper


def run(args: argparse.Namespace) -> None:
    import qemu_clock_smoke as clock

    efi, kernel = build_variant()
    failures = []
    with tempfile.TemporaryDirectory(prefix="k18-timer-event-qemu-") as name:
        directory = Path(name)
        for frequency in FREQUENCIES:
            qemu = qemu_frequency_wrapper(args.qemu, frequency, directory)
            try:
                evidence = clock.run_qemu_case(
                    efi, kernel, qemu=str(qemu), profile=args.profile,
                    firmware_code=args.firmware_code,
                    firmware_vars=args.firmware_vars, timeout=args.timeout,
                    case="normal", expected_live_status=args.expect_live_status,
                )
            except RuntimeError as error:
                message = str(error)
                if "K18 TIMER EVENT WFE RETURNED EARLY" in message:
                    reason = "QEMU WFE returned before the selected CNTVCT edge"
                else:
                    reason = message[-500:]
                failures.append((frequency, reason))
                print(f"timer event-stream WFE: FAIL; CNTFRQ={frequency} Hz; {reason}")
                continue
            result = evidence["clock"]
            if result["frequency"] != frequency:
                raise RuntimeError(
                    f"QEMU reported CNTFRQ {result['frequency']}, expected {frequency}")
            elapsed = result["event_stream_elapsed"]
            limit = result["event_stream_limit"]
            if not 0 < elapsed <= limit == 131072:
                raise RuntimeError("WFE event-stream wake record is missing or out of bounds")
            print(f"timer event-stream WFE: PASS; CNTFRQ={frequency} Hz; "
                  f"wake={elapsed} ticks (limit {limit}); "
                  f"HCR_EL2=0x{result['hcr_el2']:016x}; "
                  f"VH={result['vhe_supported']}")
    if failures:
        raise RuntimeError("timer event-stream probe failed: " + "; ".join(
            f"{frequency} Hz: {reason}" for frequency, reason in failures))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--profile", choices=("el1", "el2", "vhe"), default="el2")
    parser.add_argument("--firmware-code", type=Path, required=True)
    parser.add_argument("--firmware-vars", type=Path, required=True)
    parser.add_argument("--expect-live-status", type=int, choices=(0, 3), default=3)
    parser.add_argument("--timeout", type=positive_seconds, default=30.0)
    args = parser.parse_args()
    try:
        run(args)
    except (OSError, RuntimeError, ValueError) as error:
        parser.exit(1, f"qemu_timer_event_smoke: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
