#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Modified by K18 ARM contributors in 2026.
"""QEMU model for the isolated CPU0 copied-frame ingress bridge."""

from pathlib import Path
import os
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CLANG = os.environ.get("CLANG", "clang")
QEMU = os.environ.get("QEMU", "qemu-system-aarch64")
if not os.environ.get("TMPDIR") and Path("/dev/shm").is_dir():
    os.environ["TMPDIR"] = "/dev/shm"


class SmpBridgeTests(unittest.TestCase):
    def test_close_release_publishes_product_before_dispatcher(self):
        source = (ROOT / "src/arm64/net_smp_bridge.S").read_text(encoding="utf-8")
        close = source.split("k18_net_smp_product_close_admission:\n", 1)[1]
        close = close.split(".Lclose_invalid:", 1)[0]
        # Both flags are release stores. Capture the computed address register
        # for each so merely moving the address calculation cannot pass.
        self.assertRegex(close, (
            r"(?s)add\s+(?P<product>x\d+),\s*x\d+,\s*#K18_NET_SMP_PRODUCT_CLOSED_OFF"
            r"\s+stlr\s+w\d+,\s*\[(?P=product)\].*?"
            r"add\s+(?P<dispatch>x\d+),\s*x\d+,\s*#K18_DISPATCH_INGRESS_CLOSED_OFF"
            r"\s+stlr\s+w\d+,\s*\[(?P=dispatch)\]"
        ))

    def test_cpu0_copy_before_rearm_and_generation_gate(self):
        sources = (
            "src/arm64/smp_queue.S",
            "src/arm64/smp_dispatch.S",
            "src/arm64/net_smp_bridge.S",
            "test/net_smp_bridge_model.S",
        )
        for relative in (*sources, "test/smp_queue_model.ld"):
            self.assertTrue((ROOT / relative).is_file(), f"missing {relative}")

        with tempfile.TemporaryDirectory() as temporary:
            if os.name == "nt":
                root = subprocess.check_output(
                    ["wsl", "-e", "wslpath", "-a", str(ROOT)], text=True
                ).strip()
                out = subprocess.check_output(
                    ["wsl", "-e", "wslpath", "-a", temporary], text=True
                ).strip()
                image = out + "/net-smp-bridge.elf"
                command = " ".join((
                    "export TMPDIR=/dev/shm &&", shlex.quote(CLANG),
                    "--target=aarch64-none-elf -DK18_DISPATCH_CLIENT_LEASES=1 -DK18_SMP_PRODUCT_ROUTE_CANDIDATE=1 -fuse-ld=lld -nostdlib -Wl,--build-id=none",
                    "-I" + shlex.quote(root + "/src/arm64"),
                    "-Wl,-T," + shlex.quote(root + "/test/smp_queue_model.ld"),
                    *(shlex.quote(root + "/" + item) for item in sources),
                    "-o", shlex.quote(image), "&&", shlex.quote(QEMU),
                    "-machine virt -cpu cortex-a57 -m 128M -nographic",
                    "-semihosting-config enable=on,target=native -device",
                    "loader,file=" + shlex.quote(image + ",cpu-num=0"),
                ))
                result = subprocess.run(
                    ["wsl", "-e", "sh", "-lc", command],
                    capture_output=True, text=True, timeout=60,
                )
            else:
                image = Path(temporary) / "net-smp-bridge.elf"
                compiled = subprocess.run([
                    CLANG, "--target=aarch64-none-elf", "-DK18_DISPATCH_CLIENT_LEASES=1", "-DK18_SMP_PRODUCT_ROUTE_CANDIDATE=1", "-fuse-ld=lld", "-nostdlib",
                    "-Wl,--build-id=none", "-Isrc/arm64", "-Wl,-T,test/smp_queue_model.ld",
                    *sources, "-o", str(image),
                ], cwd=ROOT, capture_output=True, text=True, timeout=60)
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                result = subprocess.run([
                    QEMU, "-machine", "virt", "-cpu", "cortex-a57", "-m", "128M",
                    "-nographic", "-semihosting-config", "enable=on,target=native",
                    "-device", f"loader,file={image},cpu-num=0",
                ], capture_output=True, text=True, timeout=60)

            output = result.stdout + result.stderr
            self.assertIn("NET_SMP_BRIDGE_MODEL_PASS", output)
            self.assertIn(result.returncode, (0, 1), f"QEMU rc={result.returncode}: {output}")


if __name__ == "__main__":
    unittest.main()
