#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build and run the isolated TLS 1.3 ServerHello builder model."""

from pathlib import Path
import os
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CLANG = os.environ.get("CLANG", "clang")
QEMU = os.environ.get("QEMU", "qemu-system-aarch64")


class Tls13ServerTests(unittest.TestCase):
    def test_server_hello_build_bounds_and_retry(self):
        for relative in (
            "src/arm64/tls13_parse.S", "src/arm64/tls13_abi.inc",
            "src/arm64/tls13_server.S", "src/arm64/tls13_server_abi.inc",
            "test/tls13_server_model.S", "test/tls13_server_model.ld",
        ):
            self.assertTrue((ROOT / relative).is_file(), f"missing {relative}")

        with tempfile.TemporaryDirectory() as temporary:
            if os.name == "nt":
                root = subprocess.check_output(
                    ["wsl", "-e", "wslpath", "-a", str(ROOT)], text=True).strip()
                out = subprocess.check_output(
                    ["wsl", "-e", "wslpath", "-a", temporary], text=True).strip()
                command = " ".join([
                    *[shlex.quote(arg) for arg in shlex.split(CLANG)],
                    "--target=aarch64-none-elf -fuse-ld=lld -nostdlib -Wl,--build-id=none",
                    "-I" + shlex.quote(root + "/src/arm64"),
                    "-Wl,-T," + shlex.quote(root + "/test/tls13_server_model.ld"),
                    *[shlex.quote(root + "/" + path) for path in (
                        "src/arm64/tls13_parse.S", "src/arm64/tls13_server.S",
                        "test/tls13_server_model.S",
                    )],
                    "-o", shlex.quote(out + "/tls13-server-model.elf"), "&&", shlex.quote(QEMU),
                    "-machine virt -cpu cortex-a57 -m 128M -nographic",
                    "-semihosting-config enable=on,target=native",
                    "-device loader,file=" + shlex.quote(out + "/tls13-server-model.elf") + ",cpu-num=0",
                ])
                result = subprocess.run(
                    ["wsl", "-e", "sh", "-lc", command], capture_output=True, text=True, timeout=30)
            else:
                image = Path(temporary) / "tls13-server-model.elf"
                built = subprocess.run([
                    *shlex.split(CLANG), "--target=aarch64-none-elf", "-fuse-ld=lld", "-nostdlib",
                    "-Wl,--build-id=none", "-Isrc/arm64", "-Wl,-T,test/tls13_server_model.ld",
                    "src/arm64/tls13_parse.S", "src/arm64/tls13_server.S",
                    "test/tls13_server_model.S", "-o", str(image),
                ], cwd=ROOT, capture_output=True, text=True, timeout=30)
                self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
                result = subprocess.run([
                    QEMU, "-machine", "virt", "-cpu", "cortex-a57", "-m", "128M", "-nographic",
                    "-semihosting-config", "enable=on,target=native",
                    "-device", f"loader,file={image},cpu-num=0",
                ], capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("TLS13_SERVER_MODEL_PASS", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
