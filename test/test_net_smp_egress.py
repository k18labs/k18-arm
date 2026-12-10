#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""QEMU model for CPU0 egress ownership and BUSY retry semantics."""

from pathlib import Path
import os
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CLANG = os.environ.get("CLANG", "clang")
QEMU = os.environ.get("QEMU", "qemu-system-aarch64")


class NetSmpEgressTests(unittest.TestCase):
    def test_cpu0_runtime_copy_busy_retry_and_terminal_drop(self):
        sources = (
            "src/arm64/smp_queue.S",
            "src/arm64/smp_dispatch.S",
            "src/arm64/net_smp_egress.S",
            "test/net_smp_egress_model.S",
        )
        for relative in (*sources, "src/arm64/net_smp_egress_abi.inc",
                         "test/smp_queue_model.ld"):
            self.assertTrue((ROOT / relative).is_file(), f"missing {relative}")

        with tempfile.TemporaryDirectory() as temporary:
            if os.name == "nt":
                root = subprocess.check_output(
                    ["wsl", "-e", "wslpath", "-a", str(ROOT)], text=True
                ).strip()
                out = subprocess.check_output(
                    ["wsl", "-e", "wslpath", "-a", temporary], text=True
                ).strip()
                image = out + "/net_smp_egress_model.elf"
                command = " ".join((
                    "TMPDIR=/dev/shm", shlex.quote(CLANG),
                    "--target=aarch64-none-elf -DK18_DISPATCH_CLIENT_LEASES=1 -DK18_SMP_PRODUCT_ROUTE_CANDIDATE=1 -fuse-ld=lld -nostdlib -Wl,--build-id=none",
                    "-I" + shlex.quote(root + "/src/arm64"),
                    "-Wl,-T," + shlex.quote(root + "/test/smp_queue_model.ld"),
                    *[shlex.quote(root + "/" + source) for source in sources],
                    "-o", shlex.quote(image), "&&", shlex.quote(QEMU),
                    "-machine virt -cpu cortex-a57 -smp 1 -m 128M -nographic",
                    "-semihosting-config enable=on,target=native -device",
                    "loader,file=" + shlex.quote(image + ",cpu-num=0"),
                ))
                result = subprocess.run(
                    ["wsl", "-e", "sh", "-lc", command],
                    capture_output=True, text=True, timeout=30,
                )
            else:
                image = Path(temporary) / "net_smp_egress_model.elf"
                compiled = subprocess.run([
                    *shlex.split(CLANG), "--target=aarch64-none-elf", "-DK18_DISPATCH_CLIENT_LEASES=1", "-DK18_SMP_PRODUCT_ROUTE_CANDIDATE=1", "-fuse-ld=lld",
                    "-nostdlib", "-Wl,--build-id=none", "-Isrc/arm64",
                    "-Wl,-T,test/smp_queue_model.ld", *sources, "-o", str(image),
                ], cwd=ROOT, capture_output=True, text=True, timeout=60)
                self.assertEqual(compiled.returncode, 0,
                                 compiled.stdout + compiled.stderr)
                result = subprocess.run([
                    *shlex.split(QEMU), "-machine", "virt", "-cpu", "cortex-a57",
                    "-smp", "1", "-m", "128M", "-nographic",
                    "-semihosting-config", "enable=on,target=native", "-device",
                    f"loader,file={image},cpu-num=0",
                ], cwd=ROOT, capture_output=True, text=True, timeout=30)

            output = result.stdout + result.stderr
            self.assertIn("NET_SMP_EGRESS_MODEL_PASS", output)
            self.assertIn(result.returncode, (0, 1),
                          f"QEMU rc={result.returncode}: {output}")


if __name__ == "__main__":
    unittest.main()
