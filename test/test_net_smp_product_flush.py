#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Behavioral regression for the production SMP SYN-ACK flush routine."""

import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CLANG = os.environ.get("CLANG", "clang")
QEMU = os.environ.get("QEMU", "qemu-system-aarch64")
FUNCTION_START = ".global k18_net_smp_product_flush_synack\n"
FUNCTION_END = ".size k18_net_smp_product_flush_synack, .-k18_net_smp_product_flush_synack"


def run(argv, timeout):
    if os.name == "nt":
        root = subprocess.check_output(
            ["wsl.exe", "-e", "wslpath", "-a", str(ROOT)], text=True
        ).strip()
        argv = ["wsl.exe", "-e", "sh", "-c",
                f"cd {shlex.quote(root)} && {shlex.join(argv)}"]
    return subprocess.run(argv, cwd=ROOT, capture_output=True, text=True,
                          timeout=timeout)


class NetSmpProductFlushTests(unittest.TestCase):
    def test_nested_runtime_call_preserves_return_and_flush_statuses(self):
        source = (ROOT / "src/arm64/net_smp_product.S").read_text(encoding="utf-8")
        start = source.index(FUNCTION_START)
        end = source.index(FUNCTION_END, start) + len(FUNCTION_END)
        with tempfile.TemporaryDirectory() as temporary:
            function_source = Path(temporary) / "net_smp_product_flush.S"
            if os.name == "nt":
                output_dir = subprocess.check_output(
                    ["wsl.exe", "-e", "wslpath", "-a", temporary], text=True
                ).strip()
                source_path = subprocess.check_output(
                    ["wsl.exe", "-e", "wslpath", "-a", str(function_source)],
                    text=True,
                ).strip()
            else:
                output_dir = temporary
                source_path = str(function_source)
            function_source.write_text(
                '#include "net_smp_product_abi.inc"\n'
                '#include "net_runtime_abi.inc"\n\n'
                + source[start:end] + "\n",
                encoding="ascii",
            )
            image = f"{output_dir}/net_smp_product_flush_model.elf"
            compiled = run([
                *shlex.split(CLANG), "--target=aarch64-none-elf", "-fuse-ld=lld",
                "-nostdlib", "-Wl,--build-id=none", "-Isrc/arm64",
                "-Wl,-T,test/smp_queue_model.ld",
                source_path, "test/net_smp_product_flush_model.S",
                "-o", image,
            ], timeout=30)
            self.assertEqual(compiled.returncode, 0,
                             compiled.stdout + compiled.stderr)
            result = run([
                *shlex.split(QEMU), "-machine", "virt", "-cpu", "cortex-a57",
                "-smp", "1", "-m", "128M", "-nographic",
                "-semihosting-config", "enable=on,target=native", "-device",
                f"loader,file={image},cpu-num=0",
            ], timeout=15)
            output = result.stdout + result.stderr
            self.assertIn(result.returncode, (0, 1), output)
            self.assertIn("NET_SMP_PRODUCT_FLUSH_MODEL_PASS", output)


if __name__ == "__main__":
    unittest.main()
