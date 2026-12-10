#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build and run the copied-frame dispatcher ownership model under QEMU SMP."""

from pathlib import Path
import os
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CLANG = os.environ.get("CLANG", "clang")
QEMU = os.environ.get("QEMU", "qemu-system-aarch64")
# Some long-running WSL sessions exhaust /tmp; use its larger tmpfs when present.
if not os.environ.get("TMPDIR") and Path("/dev/shm").is_dir():
    os.environ["TMPDIR"] = "/dev/shm"


class SmpDispatchTests(unittest.TestCase):
    def test_bounded_copy_ownership_and_cpu0_worker_handoff(self):
        for relative in (
            "src/arm64/smp_dispatch.S",
            "src/arm64/smp_dispatch_abi.inc",
            "src/arm64/smp_queue.S",
            "test/smp_dispatch_smp_model.S",
            "test/smp_queue_model.ld",
        ):
            self.assertTrue((ROOT / relative).is_file(), f"missing {relative}")

        with tempfile.TemporaryDirectory() as temporary:
            if os.name == "nt":
                root = subprocess.check_output(
                    ["wsl", "-e", "wslpath", "-a", str(ROOT)], text=True
                ).strip()
                out = subprocess.check_output(
                    ["wsl", "-e", "wslpath", "-a", temporary], text=True
                ).strip()
                image = out + "/smp_dispatch_smp_model.elf"
                command = " ".join((
                    "TMPDIR=/dev/shm", shlex.quote(CLANG),
                    "--target=aarch64-none-elf -fuse-ld=lld -nostdlib -Wl,--build-id=none",
                    "-I" + shlex.quote(root + "/src/arm64"),
                    "-Wl,-T," + shlex.quote(root + "/test/smp_queue_model.ld"),
                    shlex.quote(root + "/src/arm64/smp_queue.S"),
                    shlex.quote(root + "/src/arm64/smp_dispatch.S"),
                    shlex.quote(root + "/test/smp_dispatch_smp_model.S"),
                    "-o", shlex.quote(image), "&&",
                    shlex.quote(QEMU),
                    "-machine virt -cpu cortex-a57 -smp 2 -m 128M -nographic",
                    "-semihosting-config enable=on,target=native -device",
                    "loader,file=" + shlex.quote(image + ",cpu-num=0"),
                ))
                result = subprocess.run(
                    ["wsl", "-e", "sh", "-lc", command],
                    capture_output=True, text=True, timeout=120,
                )
            else:
                image = Path(temporary) / "smp_dispatch_smp_model.elf"
                compiled = subprocess.run([
                    CLANG, "--target=aarch64-none-elf", "-fuse-ld=lld", "-nostdlib",
                    "-Wl,--build-id=none", "-Isrc/arm64", "-Wl,-T,test/smp_queue_model.ld",
                    "src/arm64/smp_queue.S", "src/arm64/smp_dispatch.S",
                    "test/smp_dispatch_smp_model.S", "-o", str(image),
                ], cwd=ROOT, capture_output=True, text=True, timeout=60)
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                result = subprocess.run([
                    QEMU, "-machine", "virt", "-cpu", "cortex-a57", "-smp", "2",
                    "-m", "128M", "-nographic", "-semihosting-config",
                    "enable=on,target=native", "-device",
                    f"loader,file={image},cpu-num=0",
                ], capture_output=True, text=True, timeout=120)

            output = result.stdout + result.stderr
            self.assertIn("SMP_DISPATCH_SMP_MODEL_PASS", output)
            # QEMU 9 may return 1 for SYS_EXIT_EXTENDED when semihost output is
            # captured by a pipe; the guest emits PASS only after all checks.
            self.assertIn(result.returncode, (0, 1), f"QEMU rc={result.returncode}: {output}")


if __name__ == "__main__":
    unittest.main()
