#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise two-slot client ownership and wiping under AArch64 QEMU."""

from pathlib import Path
import os
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CLANG = os.environ.get("CLANG", "clang")
QEMU = os.environ.get("QEMU", "qemu-system-aarch64")


class NetClientModelTests(unittest.TestCase):
    def test_two_slot_lifecycle_and_fail_closed_reap(self):
        sources = (
            "src/arm64/net_client.S",
            "src/arm64/net_client_abi.inc",
            "src/arm64/net_service.S",
            "src/arm64/net_service_ipv6.inc",
            "src/arm64/net_https_app_abi.inc",
            "test/net_client_model.S",
            "test/smp_queue_model.ld",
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
                image = out + "/net_client_model.elf"
                commands = [
                    "TMPDIR=" + shlex.quote(out) + " " + " ".join((
                        shlex.quote(CLANG),
                        "--target=aarch64-none-elf -DK18_IPV6_SERVICE=1 -fuse-ld=lld -nostdlib",
                        "-Wl,--build-id=none",
                        "-I" + shlex.quote(root + "/src/arm64"),
                        "-Wl,-T," + shlex.quote(root + "/test/smp_queue_model.ld"),
                        shlex.quote(root + "/src/arm64/net_client.S"),
                        shlex.quote(root + "/test/smp_worker_sched_state.S"),
                        shlex.quote(root + "/test/net_client_model.S"),
                        "-o", shlex.quote(image),
                    )),
                    "TMPDIR=" + shlex.quote(out) + " " + " ".join((
                        shlex.quote(QEMU), "-machine virt -cpu cortex-a57 -smp 1",
                        "-m 128M -nographic -semihosting-config enable=on,target=native",
                        "-device loader,file=" + shlex.quote(image + ",cpu-num=0"),
                    )),
                ]
                result = subprocess.run(
                    ["wsl", "-e", "sh", "-lc", " && ".join(commands)],
                    capture_output=True, text=True, timeout=120,
                )
            else:
                image = Path(temporary) / "net_client_model.elf"
                compiled = subprocess.run([
                    CLANG, "--target=aarch64-none-elf", "-DK18_IPV6_SERVICE=1",
                    "-fuse-ld=lld", "-nostdlib", "-Wl,--build-id=none",
                    "-Isrc/arm64", "-Wl,-T,test/smp_queue_model.ld",
                    "src/arm64/net_client.S", "test/smp_worker_sched_state.S",
                    "test/net_client_model.S",
                    "-o", str(image),
                ], cwd=ROOT, capture_output=True, text=True, timeout=60)
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                result = subprocess.run([
                    QEMU, "-machine", "virt", "-cpu", "cortex-a57", "-smp", "1",
                    "-m", "128M", "-nographic", "-semihosting-config",
                    "enable=on,target=native", "-device", f"loader,file={image},cpu-num=0",
                ], capture_output=True, text=True, timeout=90)
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn("NET_CLIENT_MODEL_PASS", output)


if __name__ == "__main__":
    unittest.main()
