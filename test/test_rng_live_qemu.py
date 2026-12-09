#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise production RNDRRS seeding on the proposed live QEMU CPU."""

import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CLANG = os.environ.get("CLANG", "clang")
QEMU = os.environ.get("QEMU", "qemu-system-aarch64")
USE_WSL = os.name == "nt"


def run_guest_tool(args):
    if USE_WSL:
        args = ["wsl", "--cd", str(ROOT), "-e", *args]
    return subprocess.run(
        args, cwd=ROOT, text=True, capture_output=True, timeout=30
    )


class RngLiveQemuTests(unittest.TestCase):
    def test_live_cpu_profiles(self):
        probe = "test/rng_live_probe.S"
        self.assertTrue((ROOT / probe).is_file(), f"missing QEMU guest probe: {probe}")
        version = run_guest_tool([QEMU, "--version"])
        self.assertEqual(version.returncode, 0, version.stdout + version.stderr)

        with tempfile.TemporaryDirectory() as temporary:
            if USE_WSL:
                temporary = subprocess.check_output(
                    ["wsl", "-e", "wslpath", "-a", temporary], text=True
                ).strip()
            image = f"{temporary}/rng-live-probe.elf"
            compiled = run_guest_tool([
                CLANG, "--target=aarch64-none-elf", "-fuse-ld=lld", "-nostdlib",
                "-Wl,--build-id=none", "-Isrc/arm64", "-Wl,-T,test/rng_drbg_model.ld",
                "src/arm64/rng.S", "src/arm64/aes_gcm.S", probe, "-o", image,
            ])
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)

            for cpu, status, marker in (
                ("cortex-a57", 2, "RNG_LIVE_FEAT_RNG_UNAVAILABLE"),
                ("neoverse-n2", 0, "RNG_LIVE_SEED_OK"),
                # RNDR capability succeeds under QEMU max, but the strict
                # firmware image separately stalls during UEFI startup there.
                ("max", 0, "RNG_LIVE_SEED_OK"),
            ):
                with self.subTest(cpu=cpu):
                    command = [
                        QEMU, "-machine", "virt-10.2,acpi=off", "-accel", "tcg",
                        "-cpu", cpu, "-m", "128M",
                        "-nographic", "-semihosting-config", "enable=on,target=native",
                        "-device", f"loader,file={image},cpu-num=0",
                    ]
                    profile = f"{version.stdout.splitlines()[0]}\n{shlex.join(command)}"
                    try:
                        result = run_guest_tool(command)
                    except subprocess.TimeoutExpired as error:
                        self.fail(f"{profile}\nQEMU timed out: {error.stderr!r}")
                    output = result.stdout + result.stderr
                    outcomes = [
                        line for line in output.splitlines() if line.startswith("RNG_LIVE_RESULT ")
                    ]
                    diagnostic = f"{profile}\nexit status: {result.returncode}\n{output}"
                    self.assertEqual(
                        (result.returncode, outcomes),
                        (status, [f"RNG_LIVE_RESULT {marker}"]),
                        diagnostic,
                    )


if __name__ == "__main__":
    unittest.main()
