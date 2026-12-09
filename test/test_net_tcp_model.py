#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build and run the isolated TCP assembly model under QEMU."""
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


class TcpModelTests(unittest.TestCase):
    def test_tcp_segment_vectors(self):
        for relative in ("src/arm64/net_tcp.S", "src/arm64/net_tcp_abi.inc",
                         "src/arm64/net_udp.S", "test/net_tcp_model.S",
                         "test/net_tcp_model.ld"):
            self.assertTrue((ROOT / relative).is_file(), f"missing {relative}")
        v4 = bytes.fromhex("c0000201c633640200060017")
        v4 += bytes.fromhex("3039005001020304000000005018100000000000") + b"abc"
        self.assertEqual(checksum(v4), 0xbaa0)
        v6 = bytes.fromhex(
            "20010db8000000000000000000000001"
            "20010db8000000000000000000000002"
            "0000001600000006")
        v6 += bytes.fromhex("04d2162e00000001000000005018080000000000") + b"xy"
        self.assertEqual(checksum(v6), 0xb8db)
        v4_mss = bytes.fromhex("c0000201c633640200060018")
        v4_mss += bytes.fromhex("3039005001020304000000006002100000000000020405b4")
        self.assertEqual(checksum(v4_mss), 0x6760)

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
                    "-Wl,-T," + shlex.quote(root + "/test/net_tcp_model.ld"),
                    shlex.quote(root + "/src/arm64/net_udp.S"),
                    shlex.quote(root + "/src/arm64/net_tcp.S"),
                    shlex.quote(root + "/test/net_tcp_model.S"),
                    "-o", shlex.quote(out + "/net-tcp-model.elf"), "&&", shlex.quote(QEMU),
                    "-machine virt -cpu cortex-a57 -m 128M -nographic",
                    "-semihosting-config enable=on,target=native",
                    "-device loader,file=" + shlex.quote(out + "/net-tcp-model.elf") + ",cpu-num=0",
                ])
                result = subprocess.run(["wsl", "-e", "sh", "-lc", command],
                                        capture_output=True, text=True, timeout=30)
            else:
                image = Path(temporary) / "net-tcp-model.elf"
                compiled = subprocess.run([
                    CLANG, "--target=aarch64-none-elf", "-fuse-ld=lld", "-nostdlib",
                    "-Wl,--build-id=none", "-Isrc/arm64", "-Wl,-T,test/net_tcp_model.ld",
                    "src/arm64/net_udp.S", "src/arm64/net_tcp.S", "test/net_tcp_model.S",
                    "-o", str(image),
                ], cwd=ROOT, capture_output=True, text=True, timeout=30)
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                result = subprocess.run([
                    QEMU, "-machine", "virt", "-cpu", "cortex-a57", "-m", "128M",
                    "-nographic", "-semihosting-config", "enable=on,target=native",
                    "-device", f"loader,file={image},cpu-num=0",
                ], capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("NET_TCP_MODEL_PASS", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
