#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise the recovery-only client batch abort under AArch64 QEMU."""

from pathlib import Path
import os
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CLANG = os.environ.get("CLANG", "clang")
QEMU = os.environ.get("QEMU", "qemu-system-aarch64")


class NetClientAbortModelTests(unittest.TestCase):
    def test_preflight_and_batch_scrub(self):
        with tempfile.TemporaryDirectory() as temporary:
            if os.name == "nt":
                root = subprocess.check_output(
                    ["wsl", "-e", "wslpath", "-a", str(ROOT)], text=True
                ).strip()
                out = subprocess.check_output(
                    ["wsl", "-e", "wslpath", "-a", temporary], text=True
                ).strip()
                image = out + "/net_client_abort_model.elf"
                command = " ".join((
                    "TMPDIR=/dev/shm", shlex.quote(CLANG),
                    "--target=aarch64-none-elf -DK18_IPV6_SERVICE=1 "
                    "-DK18_SMP_PRODUCT_ROUTE_CANDIDATE=1 "
                    "-DK18_SMP_WORKER_ASSIGNMENT=1 -fuse-ld=lld -nostdlib "
                    "-Wl,--build-id=none",
                    "-I" + shlex.quote(root + "/src/arm64"),
                    "-Wl,-T," + shlex.quote(root + "/test/smp_queue_model.ld"),
                    shlex.quote(root + "/src/arm64/net_client.S"),
                    shlex.quote(root + "/test/net_client_abort_model.S"),
                    "-o", shlex.quote(image), "&&", shlex.quote(QEMU),
                    "-machine virt -cpu cortex-a57 -smp 1 -m 128M -nographic",
                    "-semihosting-config enable=on,target=native -device",
                    "loader,file=" + shlex.quote(image + ",cpu-num=0"),
                ))
                result = subprocess.run(
                    ["wsl", "-e", "sh", "-lc", command],
                    capture_output=True, text=True, timeout=120,
                )
            else:
                image = Path(temporary) / "net_client_abort_model.elf"
                compiled = subprocess.run([
                    CLANG, "--target=aarch64-none-elf", "-DK18_IPV6_SERVICE=1",
                    "-DK18_SMP_PRODUCT_ROUTE_CANDIDATE=1",
                    "-DK18_SMP_WORKER_ASSIGNMENT=1", "-fuse-ld=lld", "-nostdlib",
                    "-Wl,--build-id=none", "-Isrc/arm64",
                    "-Wl,-T,test/smp_queue_model.ld", "src/arm64/net_client.S",
                    "test/net_client_abort_model.S", "-o", str(image),
                ], cwd=ROOT, capture_output=True, text=True, timeout=60)
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                result = subprocess.run([
                    QEMU, "-machine", "virt", "-cpu", "cortex-a57", "-smp", "1",
                    "-m", "128M", "-nographic", "-semihosting-config",
                    "enable=on,target=native", "-device", f"loader,file={image},cpu-num=0",
                ], capture_output=True, text=True, timeout=90)
            output = result.stdout + result.stderr
            self.assertIn(result.returncode, (0, 1), output)
            self.assertIn("NET_CLIENT_ABORT_MODEL_PASS", output)


if __name__ == "__main__":
    unittest.main()
