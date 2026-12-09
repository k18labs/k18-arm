#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise the assembly TLS 1.3 handshake key schedule under AArch64 QEMU."""

import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class Tls13ScheduleTests(unittest.TestCase):
    def test_rfc8448_bounds_and_wiping(self):
        with tempfile.TemporaryDirectory() as temporary:
            runner = []
            image = str(Path(temporary) / "schedule.elf")
            if os.name == "nt":
                runner = ["wsl", "-e"]
                image = subprocess.check_output(
                    [*runner, "wslpath", "-a", image], text=True
                ).strip()
            build = [
                *shlex.split(os.environ.get("CLANG", "clang")),
                "--target=aarch64-none-elf", "-fuse-ld=lld", "-nostdlib",
                "-Wl,--build-id=none", "-Wl,-T,test/tls13_hkdf_model.ld",
                "-Wl,--wrap=k18_hkdf_sha256_extract",
                "-Wl,--wrap=k18_tls13_hkdf_expand_label", "-Isrc/arm64",
                "src/arm64/sha256.S", "src/arm64/hmac_hkdf.S",
                "src/arm64/tls13_hkdf_label.S", "src/arm64/tls13_schedule.S",
                "test/tls13_schedule_model.S", "-o", image,
            ]
            run = [
                os.environ.get("QEMU", "qemu-system-aarch64"),
                "-machine", "virt", "-cpu", "cortex-a57", "-m", "128M",
                "-nographic", "-semihosting-config", "enable=on,target=native",
                "-device", f"loader,file={image},cpu-num=0",
            ]
            for command in (build, run):
                result = subprocess.run(
                    [*runner, *command], cwd=ROOT, capture_output=True,
                    text=True, timeout=30,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("TLS13_SCHEDULE_MODEL_PASS", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
