#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build and run the isolated UDP assembly model under QEMU."""
from pathlib import Path
import os
import shlex
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
CLANG = os.environ.get("CLANG", "clang")
QEMU = os.environ.get("QEMU", "qemu-system-aarch64")


def checksum(data):
    if len(data) & 1:
        data += b"\0"
    total = sum(int.from_bytes(data[i:i + 2], "big")
                for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


class UdpModelTests(unittest.TestCase):
    def test_udp_model_vectors(self):
        for relative in ("src/arm64/net_udp.S", "src/arm64/net_udp_abi.inc",
                         "test/net_udp_model.S", "test/net_udp_model.ld"):
            self.assertTrue((ROOT / relative).is_file(), f"missing {relative}")
        # Independent references for the odd IPv4 and even IPv6 pseudoheader sums.
        ipv4 = bytes([192, 168, 0, 1, 192, 168, 0, 199, 0, 17, 0, 11])
        ipv4 += bytes.fromhex("30390035000b0000") + b"abc"
        self.assertEqual(checksum(ipv4), 0x88ee)
        ipv4_zero_sum = bytes([192, 168, 0, 1, 192, 168, 0, 199, 0, 17, 0, 8])
        ipv4_zero_sum += bytes.fromhex("7dc5000000080000")
        self.assertEqual(checksum(ipv4_zero_sum), 0)
        # UDP encodes a computed checksum of zero as ffff (zero means omitted).
        ipv4_zero_encoded = ipv4_zero_sum[:-2] + bytes.fromhex("ffff")
        self.assertEqual(checksum(ipv4_zero_encoded), 0)
        ipv6 = bytes.fromhex(
            "20010db8000000000000000000000001"
            "20010db8000000000000000000000002"
            "0000000a00000011")
        ipv6 += bytes.fromhex("04d2162e000a0000") + b"xy"
        self.assertEqual(checksum(ipv6), 0x10ec)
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
                    "-Wl,-T," + shlex.quote(root + "/test/net_udp_model.ld"),
                    shlex.quote(root + "/src/arm64/net_udp.S"),
                    shlex.quote(root + "/test/net_udp_model.S"),
                    "-o", shlex.quote(out + "/net-udp-model.elf"), "&&", shlex.quote(QEMU),
                    "-machine virt -cpu cortex-a57 -m 128M -nographic",
                    "-semihosting-config enable=on,target=native",
                    "-device loader,file=" + shlex.quote(out + "/net-udp-model.elf") + ",cpu-num=0",
                ])
                result = subprocess.run(["wsl", "-e", "sh", "-lc", command],
                                        capture_output=True, text=True, timeout=30)
            else:
                image = Path(temporary) / "net-udp-model.elf"
                compiled = subprocess.run([
                    CLANG, "--target=aarch64-none-elf", "-fuse-ld=lld", "-nostdlib",
                    "-Wl,--build-id=none", "-Isrc/arm64", "-Wl,-T,test/net_udp_model.ld",
                    "src/arm64/net_udp.S", "test/net_udp_model.S", "-o", str(image),
                ], cwd=ROOT, capture_output=True, text=True, timeout=30)
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                result = subprocess.run([
                    QEMU, "-machine", "virt", "-cpu", "cortex-a57", "-m", "128M",
                    "-nographic", "-semihosting-config", "enable=on,target=native",
                    "-device", f"loader,file={image},cpu-num=0",
                ], capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("NET_UDP_MODEL_PASS", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
