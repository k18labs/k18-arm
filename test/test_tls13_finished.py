#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise server generation and client verification with the real AArch64 HMAC."""

import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class Tls13FinishedTests(unittest.TestCase):
    def test_rfc8448_authentication_bounds_and_wiping(self):
        with tempfile.TemporaryDirectory() as temporary:
            runner = ["wsl", "-e"] if os.name == "nt" else []
            image = str(Path(temporary) / "finished.elf")
            if runner:
                image = subprocess.check_output(
                    [*runner, "wslpath", "-a", image], text=True
                ).strip()
            build = [
                *shlex.split(os.environ.get("CLANG", "clang")),
                "--target=aarch64-none-elf", "-fuse-ld=lld", "-nostdlib",
                "-Wl,--build-id=none", "-Wl,-T,test/tls13_hkdf_model.ld",
                "-Wl,--wrap=k18_hmac_sha256", "-Isrc/arm64",
                "src/arm64/sha256.S", "src/arm64/hmac_hkdf.S",
                "src/arm64/tls13_finished.S", "test/tls13_finished_model.S",
                "-o", image,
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
            self.assertIn("TLS13_FINISHED_MODEL_PASS", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
