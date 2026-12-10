#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""QEMU test for the product recovery barrier and replacement queue epoch."""

import os
import shlex
import subprocess
import tempfile
import unittest

from test_smp_worker_pause import run


class NetSmpRecoveryTests(unittest.TestCase):
    def test_timeout_drain_rekey_and_resume(self):
        sources = (
            "smp_queue", "smp_dispatch", "smp_worker", "smp_worker_sched",
            "net_client", "net_smp_bridge", "net_smp_egress", "net_smp_product",
        )
        with tempfile.TemporaryDirectory() as temporary:
            if os.name == "nt":
                temporary = subprocess.check_output(
                    ["wsl.exe", "-e", "wslpath", "-a", temporary], text=True
                ).strip()
            image = f"{temporary}/net-smp-recovery.elf"
            compiled = run([
                *shlex.split(os.environ.get("CLANG", "clang")),
                "--target=aarch64-none-elf", "-fuse-ld=lld", "-nostdlib",
                "-DK18_DISPATCH_CLIENT_LEASES=1", "-DK18_SMP_WORKER_ASSIGNMENT=1",
                "-DK18_SMP_PRODUCT_ROUTE_CANDIDATE=1", "-Wl,--build-id=none",
                "-Isrc/arm64", "-Wl,-T,test/smp_queue_model.ld",
                *(f"src/arm64/{source}.S" for source in sources),
                "test/net_smp_recovery_model.S", "-o", image,
            ], timeout=30)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            result = run([
                *shlex.split(os.environ.get("QEMU", "qemu-system-aarch64")),
                "-machine", "virt", "-cpu", "cortex-a57", "-smp", "3", "-m", "128M",
                "-nographic", "-semihosting-config", "enable=on,target=native",
                "-device", f"loader,file={image},cpu-num=0",
            ], timeout=15)
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn("NET_SMP_RECOVERY_MODEL_PASS", output)


if __name__ == "__main__":
    unittest.main()
