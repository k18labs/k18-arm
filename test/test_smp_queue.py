#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build and run the bounded SMP queue model under AArch64 QEMU."""

from pathlib import Path
import os
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CLANG = os.environ.get("CLANG", "clang")
QEMU = os.environ.get("QEMU", "qemu-system-aarch64")


class SmpQueueTests(unittest.TestCase):
    def test_fifo_bounds_wrap_stale_and_copy_isolation(self):
        for relative in ("src/arm64/smp_queue.S", "src/arm64/smp_queue_abi.inc",
                         "test/smp_queue_model.S", "test/smp_queue_smp_model.S",
                         "test/smp_queue_model.ld"):
            self.assertTrue((ROOT / relative).is_file(), f"missing {relative}")
        variants = (("smp_queue_model.S", "SMP_QUEUE_MODEL_PASS", False),
                    ("smp_queue_smp_model.S", "SMP_QUEUE_SMP_MODEL_PASS", True))
        with tempfile.TemporaryDirectory() as temporary:
            if os.name == "nt":
                root = subprocess.check_output(
                    ["wsl", "-e", "wslpath", "-a", str(ROOT)], text=True
                ).strip()
                out = subprocess.check_output(
                    ["wsl", "-e", "wslpath", "-a", temporary], text=True
                ).strip()
                commands = []
                for source, _marker, smp in variants:
                    image = out + "/" + source.removesuffix(".S") + ".elf"
                    commands.extend([
                        " ".join([
                            shlex.quote(CLANG),
                            "--target=aarch64-none-elf -fuse-ld=lld -nostdlib -Wl,--build-id=none",
                            "-I" + shlex.quote(root + "/src/arm64"),
                            "-Wl,-T," + shlex.quote(root + "/test/smp_queue_model.ld"),
                            shlex.quote(root + "/src/arm64/smp_queue.S"),
                            shlex.quote(root + "/test/" + source), "-o", shlex.quote(image),
                        ]),
                        " ".join([
                            shlex.quote(QEMU), "-machine virt -cpu cortex-a57",
                            "-smp 2" if smp else "-smp 1", "-m 128M -nographic",
                            "-semihosting-config enable=on,target=native",
                            "-device loader,file=" + shlex.quote(image + ",cpu-num=0"),
                        ]),
                    ])
                result = subprocess.run(["wsl", "-e", "sh", "-lc", " && ".join(commands)],
                                        capture_output=True, text=True, timeout=120)
                output = result.stdout + result.stderr
                self.assertEqual(result.returncode, 0, output)
                for _source, marker, _smp in variants:
                    self.assertIn(marker, output)
            else:
                for source, marker, smp in variants:
                    image = Path(temporary) / (source.removesuffix(".S") + ".elf")
                    compiled = subprocess.run([
                        CLANG, "--target=aarch64-none-elf", "-fuse-ld=lld", "-nostdlib",
                        "-Wl,--build-id=none", "-Isrc/arm64", "-Wl,-T,test/smp_queue_model.ld",
                        "src/arm64/smp_queue.S", "test/" + source, "-o", str(image),
                    ], cwd=ROOT, capture_output=True, text=True, timeout=60)
                    self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                    argv = [QEMU, "-machine", "virt", "-cpu", "cortex-a57", "-smp",
                            "2" if smp else "1", "-m", "128M", "-nographic",
                            "-semihosting-config", "enable=on,target=native", "-device",
                            f"loader,file={image},cpu-num=0"]
                    result = subprocess.run(argv, capture_output=True, text=True, timeout=90)
                    output = result.stdout + result.stderr
                    self.assertEqual(result.returncode, 0, output)
                    self.assertIn(marker, output)


if __name__ == "__main__":
    unittest.main()
