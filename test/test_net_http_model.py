# SPDX-License-Identifier: Apache-2.0
"""Build and run the bounded HTTP response selector RAM model under QEMU."""

from pathlib import Path
import os
import shlex
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
CLANG = os.environ.get("CLANG", "clang")
QEMU = os.environ.get("QEMU", "qemu-system-aarch64")


class HttpRouterModelTests(unittest.TestCase):
    def test_bounded_http_router_vectors(self):
        sources = (
            "src/arm64/net_http.S",
            "src/arm64/net_http_abi.inc",
            "test/net_http_model.S",
            "test/net_http_model.ld",
        )
        for relative in sources:
            self.assertTrue((ROOT / relative).is_file(), f"missing {relative}")

        with tempfile.TemporaryDirectory() as temporary:
            if os.name == "nt":
                root = subprocess.check_output(
                    ["wsl.exe", "-e", "wslpath", "-a", str(ROOT)], text=True
                ).strip()
                out = subprocess.check_output(
                    ["wsl.exe", "-e", "wslpath", "-a", temporary], text=True
                ).strip()
                image = out + "/net-http-model.elf"
                command = " ".join([
                    *[shlex.quote(arg) for arg in shlex.split(CLANG)],
                    "--target=aarch64-none-elf -fuse-ld=lld -nostdlib -Wl,--build-id=none",
                    "-I" + shlex.quote(root + "/src/arm64"),
                    "-Wl,-T," + shlex.quote(root + "/test/net_http_model.ld"),
                    shlex.quote(root + "/src/arm64/net_http.S"),
                    shlex.quote(root + "/test/net_http_model.S"),
                    "-o", shlex.quote(image), "&&",
                    *[shlex.quote(arg) for arg in shlex.split(QEMU)],
                    "-machine virt -cpu cortex-a57 -m 128M -nographic",
                    "-semihosting-config enable=on,target=native",
                    "-device loader,file=" + shlex.quote(image) + ",cpu-num=0",
                ])
                result = subprocess.run(
                    ["wsl.exe", "-e", "sh", "-lc", command],
                    capture_output=True, text=True, timeout=45,
                )
            else:
                image = Path(temporary) / "net-http-model.elf"
                compiled = subprocess.run([
                    *shlex.split(CLANG), "--target=aarch64-none-elf", "-fuse-ld=lld",
                    "-nostdlib", "-Wl,--build-id=none", "-Isrc/arm64",
                    "-Wl,-T,test/net_http_model.ld", "src/arm64/net_http.S",
                    "test/net_http_model.S", "-o", str(image),
                ], cwd=ROOT, capture_output=True, text=True, timeout=30)
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                result = subprocess.run([
                    *shlex.split(QEMU), "-machine", "virt", "-cpu", "cortex-a57",
                    "-m", "128M", "-nographic", "-semihosting-config",
                    "enable=on,target=native", "-device", f"loader,file={image},cpu-num=0",
                ], cwd=ROOT, capture_output=True, text=True, timeout=30)
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn("NET_HTTP_MODEL_PASS", output)


if __name__ == "__main__":
    unittest.main()
