#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build and run the freestanding HMAC/HKDF assembly model under QEMU."""
from pathlib import Path
import os
import shlex
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
CLANG = os.environ.get("CLANG", "clang")
QEMU = os.environ.get("QEMU", "qemu-system-aarch64")


class HmacHkdfModelTests(unittest.TestCase):
    def test_rfc_vectors_bounds_and_qemu_model(self):
        sources = (
            "src/arm64/sha256.S",
            "src/arm64/hmac_hkdf.S",
            "src/arm64/hmac_hkdf_abi.inc",
            "test/hmac_hkdf_model.S",
            "test/hmac_hkdf_model.ld",
        )
        for relative in sources:
            self.assertTrue((ROOT / relative).is_file(), f"missing {relative}")
        with tempfile.TemporaryDirectory() as temporary:
            if os.name == "nt":
                root = subprocess.check_output(
                    ["wsl", "-e", "wslpath", "-a", str(ROOT)], text=True
                ).strip()
                out = subprocess.check_output(
                    ["wsl", "-e", "wslpath", "-a", temporary], text=True
                ).strip()
                command = " ".join(
                    [
                        shlex.quote(CLANG),
                        "--target=aarch64-none-elf -fuse-ld=lld -nostdlib -Wl,--build-id=none",
                        "-I" + shlex.quote(root + "/src/arm64"),
                        "-Wl,-T," + shlex.quote(root + "/test/hmac_hkdf_model.ld"),
                        shlex.quote(root + "/src/arm64/sha256.S"),
                        shlex.quote(root + "/src/arm64/hmac_hkdf.S"),
                        shlex.quote(root + "/test/hmac_hkdf_model.S"),
                        "-o", shlex.quote(out + "/hmac-hkdf-model.elf"), "&&",
                        shlex.quote(QEMU),
                        "-machine virt -cpu cortex-a57 -m 128M -nographic",
                        "-semihosting-config enable=on,target=native",
                        "-device loader,file=" + shlex.quote(out + "/hmac-hkdf-model.elf") + ",cpu-num=0",
                    ]
                )
                result = subprocess.run(
                    ["wsl", "-e", "sh", "-lc", command],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
            else:
                image = Path(temporary) / "hmac-hkdf-model.elf"
                compiled = subprocess.run(
                    [
                        CLANG,
                        "--target=aarch64-none-elf",
                        "-fuse-ld=lld",
                        "-nostdlib",
                        "-Wl,--build-id=none",
                        "-Isrc/arm64",
                        "-Wl,-T,test/hmac_hkdf_model.ld",
                        "src/arm64/sha256.S",
                        "src/arm64/hmac_hkdf.S",
                        "test/hmac_hkdf_model.S",
                        "-o",
                        str(image),
                    ],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                result = subprocess.run(
                    [
                        QEMU,
                        "-machine",
                        "virt",
                        "-cpu",
                        "cortex-a57",
                        "-m",
                        "128M",
                        "-nographic",
                        "-semihosting-config",
                        "enable=on,target=native",
                        "-device",
                        f"loader,file={image},cpu-num=0",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn("HMAC_HKDF_MODEL_PASS", output)


if __name__ == "__main__":
    unittest.main()
