#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build and run the isolated Ethernet/IPv6/TCP frame builder model."""

from pathlib import Path
import os
import shlex
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
CLANG = os.environ.get("CLANG", "clang")
QEMU = os.environ.get("QEMU", "qemu-system-aarch64")


class TcpFrame6ModelTests(unittest.TestCase):
    def test_ipv6_tcp_frame_and_fail_closed_bounds(self):
        sources = (
            "src/arm64/net_tcp_frame6.S", "src/arm64/net_tcp_frame_abi.inc",
            "src/arm64/net_tcp.S", "src/arm64/net_tcp_abi.inc",
            "src/arm64/net_udp.S", "src/arm64/net_udp_abi.inc",
            "src/arm64/net_ip.S", "src/arm64/net_ip_abi.inc",
            "test/net_tcp_frame6_model.S", "test/net_tcp_frame6_model.ld",
        )
        for relative in sources:
            self.assertTrue((ROOT / relative).is_file(), f"missing {relative}")

        with tempfile.TemporaryDirectory() as temporary:
            if os.name == "nt":
                root = subprocess.check_output(
                    ["wsl", "-e", "wslpath", "-a", str(ROOT)], text=True).strip()
                out = subprocess.check_output(
                    ["wsl", "-e", "wslpath", "-a", temporary], text=True).strip()
                command = " ".join([
                    shlex.quote(CLANG),
                    "--target=aarch64-none-elf -fuse-ld=lld -nostdlib -Wl,--build-id=none",
                    "-I" + shlex.quote(root + "/src/arm64"),
                    "-Wl,-T," + shlex.quote(root + "/test/net_tcp_frame6_model.ld"),
                    *[shlex.quote(root + "/" + source) for source in (
                        "src/arm64/net_ip.S", "src/arm64/net_udp.S",
                        "src/arm64/net_tcp.S", "src/arm64/net_tcp_frame6.S",
                        "test/net_tcp_frame6_model.S",
                    )],
                    "-o", shlex.quote(out + "/net-tcp-frame6-model.elf"), "&&",
                    shlex.quote(QEMU),
                    "-machine virt -cpu cortex-a57 -m 128M -nographic",
                    "-semihosting-config enable=on,target=native",
                    "-device loader,file=" + shlex.quote(out + "/net-tcp-frame6-model.elf") + ",cpu-num=0",
                ])
                result = subprocess.run(["wsl", "-e", "sh", "-lc", command],
                                        capture_output=True, text=True, timeout=30)
            else:
                image = Path(temporary) / "net-tcp-frame6-model.elf"
                compiled = subprocess.run([
                    CLANG, "--target=aarch64-none-elf", "-fuse-ld=lld", "-nostdlib",
                    "-Wl,--build-id=none", "-Isrc/arm64", "-Wl,-T,test/net_tcp_frame6_model.ld",
                    "src/arm64/net_ip.S", "src/arm64/net_udp.S", "src/arm64/net_tcp.S",
                    "src/arm64/net_tcp_frame6.S", "test/net_tcp_frame6_model.S", "-o", str(image),
                ], cwd=ROOT, capture_output=True, text=True, timeout=30)
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                result = subprocess.run([
                    QEMU, "-machine", "virt", "-cpu", "cortex-a57", "-m", "128M",
                    "-nographic", "-semihosting-config", "enable=on,target=native",
                    "-device", f"loader,file={image},cpu-num=0",
                ], capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("NET_TCP_FRAME6_MODEL_PASS", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
