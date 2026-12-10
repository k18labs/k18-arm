# SPDX-License-Identifier: Apache-2.0
"""Run the real runtime recovery reset-failure edge against RAM stubs."""

from pathlib import Path
import os
import shlex
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
CLANG = os.environ.get("CLANG", "clang")
QEMU = os.environ.get("QEMU", "qemu-system-aarch64")
PASS = "NETRT_RECOVERY_FAILURE_MODEL_PASS"


class NetRuntimeRecoveryFailureTests(unittest.TestCase):
    def test_reset_failure_locks_runtime_before_rekey_or_dma_reallocation(self):
        for relative in ("src/arm64/net_runtime.S", "test/net_runtime_recovery_failure_model.S",
                         "test/net_runtime_recovery_failure.ld"):
            self.assertTrue((ROOT / relative).is_file(), f"missing {relative}")
        with tempfile.TemporaryDirectory() as temporary:
            if os.name == "nt":
                root = subprocess.check_output(
                    ["wsl.exe", "-e", "wslpath", "-a", str(ROOT)], text=True).strip()
                out = subprocess.check_output(
                    ["wsl.exe", "-e", "wslpath", "-a", temporary], text=True).strip()
                image = out + "/net-runtime-recovery-failure.elf"
                command = " ".join([
                    *map(shlex.quote, shlex.split(CLANG)),
                    "--target=aarch64-none-elf -fuse-ld=lld -nostdlib",
                    "-Wl,--build-id=none -Wl,--unresolved-symbols=ignore-all",
                    "-DK18_SMP_PRODUCT_ROUTE_CANDIDATE=1 -DK18_SMP_WORKER_ASSIGNMENT=1",
                    "-I" + shlex.quote(root + "/src/arm64"),
                    "-Wl,-T," + shlex.quote(root + "/test/net_runtime_recovery_failure.ld"),
                    shlex.quote(root + "/src/arm64/net_runtime.S"),
                    shlex.quote(root + "/test/net_runtime_recovery_failure_model.S"),
                    "-o", shlex.quote(image), "&&", *map(shlex.quote, shlex.split(QEMU)),
                    "-machine virt -cpu cortex-a57 -m 128M -nographic",
                    "-semihosting-config enable=on,target=native",
                    "-device loader,file=" + shlex.quote(image) + ",cpu-num=0",
                ])
                result = subprocess.run(
                    ["wsl.exe", "-e", "sh", "-lc", command],
                    capture_output=True, text=True, timeout=60)
            else:
                image = Path(temporary) / "net-runtime-recovery-failure.elf"
                compiled = subprocess.run([
                    *shlex.split(CLANG), "--target=aarch64-none-elf", "-fuse-ld=lld",
                    "-nostdlib", "-Wl,--build-id=none",
                    "-Wl,--unresolved-symbols=ignore-all",
                    "-DK18_SMP_PRODUCT_ROUTE_CANDIDATE=1",
                    "-DK18_SMP_WORKER_ASSIGNMENT=1", "-Isrc/arm64",
                    "-Wl,-T,test/net_runtime_recovery_failure.ld",
                    "src/arm64/net_runtime.S", "test/net_runtime_recovery_failure_model.S",
                    "-o", str(image),
                ], cwd=ROOT, capture_output=True, text=True, timeout=30)
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                result = subprocess.run([
                    *shlex.split(QEMU), "-machine", "virt", "-cpu", "cortex-a57",
                    "-m", "128M", "-nographic", "-semihosting-config",
                    "enable=on,target=native", "-device", f"loader,file={image},cpu-num=0",
                ], cwd=ROOT, capture_output=True, text=True, timeout=30)
            output = result.stdout + result.stderr
            self.assertIn(result.returncode, (0, 1), output)
            self.assertIn(PASS, output)


if __name__ == "__main__":
    unittest.main()
