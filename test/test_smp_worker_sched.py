#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build and run the isolated two-core scheduler model under AArch64 QEMU."""

import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SOURCES = (
    "src/arm64/smp_queue.S",
    "src/arm64/smp_dispatch.S",
    "src/arm64/smp_worker.S",
    "src/arm64/smp_worker_sched.S",
    "test/smp_worker_sched_model.S",
)


def run(argv, timeout):
    if os.name == "nt":
        root = subprocess.check_output(
            ["wsl.exe", "-e", "wslpath", "-a", str(ROOT)], text=True
        ).strip()
        argv = ["wsl.exe", "-e", "sh", "-c", f"cd {shlex.quote(root)} && {shlex.join(argv)}"]
    return subprocess.run(argv, cwd=ROOT, capture_output=True, text=True, timeout=timeout)


class SmpWorkerSchedulerTests(unittest.TestCase):
    def test_secondary_enable_idle_rx_and_backpressure(self):
        with tempfile.TemporaryDirectory() as temporary:
            if os.name == "nt":
                output_dir = subprocess.check_output(
                    ["wsl.exe", "-e", "wslpath", "-a", temporary], text=True
                ).strip()
            else:
                output_dir = temporary
            for variant, flags in (
                ("architectural", []),
                ("sticky-event", ["-include", "test/smp_worker_sched_model_events.inc"]),
            ):
                with self.subTest(variant=variant):
                    image = f"{output_dir}/smp-worker-sched-{variant}.elf"
                    compiled = run([
                        *shlex.split(os.environ.get("CLANG", "clang")),
                        "--target=aarch64-none-elf", "-fuse-ld=lld", "-nostdlib",
                        "-DK18_DISPATCH_CLIENT_LEASES=1",
                        "-Wl,--build-id=none", "-Isrc/arm64", "-Wl,-T,test/smp_queue_model.ld",
                        *flags, *SOURCES, "-o", image,
                    ], timeout=30)
                    self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                    result = run([
                        *shlex.split(os.environ.get("QEMU", "qemu-system-aarch64")),
                        "-machine", "virt", "-cpu", "cortex-a57", "-smp", "2", "-m", "128M",
                        "-nographic", "-semihosting-config", "enable=on,target=native",
                        "-device", f"loader,file={image},cpu-num=0",
                    ], timeout=15)
                    output = result.stdout + result.stderr
                    self.assertEqual(result.returncode, 0, output)
                    self.assertIn("SMP_WORKER_SCHED_MODEL_PASS", output)


if __name__ == "__main__":
    unittest.main()
