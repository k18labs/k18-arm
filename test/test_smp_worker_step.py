#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run isolated worker-step ownership models under bounded QEMU runs."""

from pathlib import Path
import os
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CLANG = os.environ.get("CLANG", "clang")
QEMU = os.environ.get("QEMU", "qemu-system-aarch64")
COMMON = (
    "src/arm64/smp_queue.S",
    "src/arm64/smp_dispatch.S",
    "src/arm64/smp_worker.S",
)


class SmpWorkerStepTests(unittest.TestCase):
    def run_model(self, model, cpus, expected):
        sources = (*COMMON, "test/" + model)
        timer_poll_flag = ["-DK18_SMP_CLIENT_TIMER_POLL=1"] if model == "smp_worker_step_model.S" else []
        with tempfile.TemporaryDirectory() as temporary:
            if os.name == "nt":
                root = subprocess.check_output(
                    ["wsl.exe", "-e", "wslpath", "-a", str(ROOT)], text=True
                ).strip()
                out = subprocess.check_output(
                    ["wsl.exe", "-e", "wslpath", "-a", temporary], text=True
                ).strip()
                image = out + "/smp-worker-step-model.elf"
                command = " ".join((
                    *[shlex.quote(arg) for arg in shlex.split(CLANG)],
                    "--target=aarch64-none-elf -DK18_DISPATCH_CLIENT_LEASES=1 "
                    + " ".join(timer_poll_flag) + " -fuse-ld=lld -nostdlib -Wl,--build-id=none",
                    "-I" + shlex.quote(root + "/src/arm64"),
                    "-Wl,-T," + shlex.quote(root + "/test/smp_queue_model.ld"),
                    *[shlex.quote(root + "/" + item) for item in sources],
                    "-o", shlex.quote(image), "&&",
                    *[shlex.quote(arg) for arg in shlex.split(QEMU)],
                    "-machine virt -cpu cortex-a57 -smp", str(cpus),
                    "-m 128M -nographic -semihosting-config enable=on,target=native",
                    "-device loader,file=" + shlex.quote(image + ",cpu-num=0"),
                ))
                result = subprocess.run(
                    ["wsl.exe", "-e", "sh", "-lc", command],
                    capture_output=True, text=True, timeout=30,
                )
            else:
                image = Path(temporary) / "smp-worker-step-model.elf"
                compiled = subprocess.run([
                    *shlex.split(CLANG), "--target=aarch64-none-elf", "-DK18_DISPATCH_CLIENT_LEASES=1", *timer_poll_flag, "-fuse-ld=lld",
                    "-nostdlib", "-Wl,--build-id=none", "-Isrc/arm64",
                    "-Wl,-T,test/smp_queue_model.ld", *sources, "-o", str(image),
                ], cwd=ROOT, capture_output=True, text=True, timeout=30)
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                result = subprocess.run([
                    *shlex.split(QEMU), "-machine", "virt", "-cpu", "cortex-a57",
                    "-smp", str(cpus), "-m", "128M", "-nographic", "-semihosting-config",
                    "enable=on,target=native", "-device", f"loader,file={image},cpu-num=0",
                ], cwd=ROOT, capture_output=True, text=True, timeout=30)
            output = result.stdout + result.stderr
            self.assertIn(expected, output)
            # QEMU can return 1 for semihost SYS_EXIT_EXTENDED with captured pipes.
            self.assertIn(result.returncode, (0, 1), output)

    def test_rx_worker_tx_cpu0_release_on_second_cpu(self):
        self.run_model("smp_worker_step_model.S", 2, "SMP_WORKER_STEP_MODEL_PASS")

    def test_full_egress_returns_work_then_retries_saved_copy(self):
        self.run_model(
            "smp_worker_backpressure_model.S", 1,
            "SMP_WORKER_BACKPRESSURE_MODEL_PASS",
        )

    def test_current_client_ownership_before_tcp_mutation(self):
        self.run_model(
            "smp_worker_client_boundary_model.S", 1,
            "SMP_WORKER_CLIENT_BOUNDARY_MODEL_PASS",
        )


if __name__ == "__main__":
    unittest.main()
