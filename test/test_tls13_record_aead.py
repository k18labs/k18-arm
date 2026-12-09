#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run the isolated TLS record protection model on AArch64 QEMU."""

import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class Tls13RecordAeadTests(unittest.TestCase):
    def test_record_protection(self):
        with tempfile.TemporaryDirectory() as temporary:
            image = str(Path(temporary) / "tls13-record-aead.elf")
            prefix = []
            if os.name == "nt":
                image = subprocess.check_output(
                    ["wsl", "-e", "wslpath", "-a", image], text=True
                ).strip()
                prefix = ["wsl", "--cd", str(ROOT), "-e"]

            build = [
                *shlex.split(os.environ.get("CLANG", "clang")),
                "--target=aarch64-none-elf", "-fuse-ld=lld", "-nostdlib",
                "-Wl,--build-id=none", "-Wl,-T,test/tls13_record_model.ld",
                "-Isrc/arm64", "src/arm64/tls13_record_aead.S",
                "src/arm64/tls13_record.S", "src/arm64/aes_gcm.S",
                "test/tls13_record_aead_model.S", "-o", image,
            ]
            run = [
                os.environ.get("QEMU", "qemu-system-aarch64"), "-machine", "virt",
                "-cpu", "cortex-a57", "-m", "128M", "-nographic",
                "-semihosting-config", "enable=on,target=native",
                "-device", f"loader,file={image},cpu-num=0",
            ]
            for command in (build, run):
                result = subprocess.run(prefix + command, cwd=ROOT, capture_output=True,
                                        text=True, timeout=60)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("TLS13_RECORD_AEAD_MODEL_PASS", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
