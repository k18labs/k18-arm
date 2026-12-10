#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Modified by K18 ARM contributors in 2026.
"""Regressions for the product's CPU0 network ownership hooks."""

import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CLANG = os.environ.get("CLANG", "clang")
QEMU = os.environ.get("QEMU", "qemu-system-aarch64")


def extract_function(source, name):
    start = source.index(f".global {name}\n")
    end_marker = f".size {name}, .-{name}"
    end = source.index(end_marker, start) + len(end_marker)
    return source[start:end]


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
        self.check_tx_hooks(ipv6=False)

    def test_ipv6_authority_defers_both_tx_hooks_until_retired(self):
        self.check_tx_hooks(ipv6=True)

    def test_fatal_route_defers_quiesce_until_recovery_coordinator(self):
        source = (ROOT / "src/arm64/net_service.S").read_text(encoding="utf-8")
        fatal = source.split(".Lsvc_step_product_route_fatal:\n", 1)[1].split(
            ".Lsvc_step_window_ack_rearm:", 1
        )[0]
        rearm = fatal.index("bl      k18_net_runtime_rx_rearm")
        fallback = fatal.index("bl      k18_net_runtime_quiesce")
        returned = fatal.index("b       .Lsvc_step_runtime_error")
        self.assertLess(rearm, fallback)
        self.assertLess(fallback, returned)
        self.assertIn("#if !defined(K18_SMP_WORKER_ASSIGNMENT)", fatal)

    def check_tx_hooks(self, *, ipv6):
        source = (ROOT / "src/arm64/net_smp_product.S").read_text(encoding="utf-8")
        functions = ("k18_net_smp_product_route_borrowed", "k18_net_smp_product_flush_synack", "k18_net_smp_product_drain_tx")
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
                '#include "net_service_abi.inc"\n'
                '#include "net_smp_route_abi.inc"\n'
                '#include "net_smp_bridge_abi.inc"\n'
                '#include "net_smp_egress_abi.inc"\n\n'
                + "\n".join(extract_function(source, name) for name in functions) + "\n",
                encoding="ascii",
            )
            image = f"{output_dir}/net_smp_product_flush_model.elf"
            compiled = run([
                *shlex.split(CLANG), "--target=aarch64-none-elf", "-fuse-ld=lld",
                "-nostdlib", "-Wl,--build-id=none", "-Isrc/arm64",
                f"-DK18_IPV6_SERVICE={int(ipv6)}",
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
