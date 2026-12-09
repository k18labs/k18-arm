#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build and run the standalone IP parser/checksum guest under QEMU."""
from pathlib import Path
import os
import shlex
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
CLANG = os.environ.get("CLANG", "clang")
QEMU = os.environ.get("QEMU", "qemu-system-aarch64")


class IpModelTests(unittest.TestCase):
    def test_ip_model_vectors(self):
        for relative in ("src/arm64/net_ip.S", "src/arm64/net_ip_abi.inc",
                         "test/net_ip_model.S", "test/net_ip_model.ld"):
            self.assertTrue((ROOT / relative).is_file(), f"missing {relative}")
        # Independent host reference vectors for the guest's checksum cases.
        def checksum(packet):
            if len(packet) & 1:
                packet += b"\0"
            total = sum(int.from_bytes(packet[i:i + 2], "big")
                        for i in range(0, len(packet), 2))
            while total >> 16:
                total = (total & 0xffff) + (total >> 16)
            return (~total) & 0xffff

        self.assertEqual(checksum(bytes.fromhex("0001f2")), 0x0dfe)
        self.assertEqual(checksum(bytes.fromhex(
            "450000281c46400040069c71c0a80001c0a800c7")), 0)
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
                    "-Wl,-T," + shlex.quote(root + "/test/net_ip_model.ld"),
                    shlex.quote(root + "/src/arm64/net_ip.S"),
                    shlex.quote(root + "/test/net_ip_model.S"),
                    "-o", shlex.quote(out + "/net-ip-model.elf"),
                    "&&", shlex.quote(QEMU),
                    "-machine virt -cpu cortex-a57 -m 128M -nographic",
                    "-semihosting-config enable=on,target=native",
                    "-device loader,file=" + shlex.quote(out + "/net-ip-model.elf") + ",cpu-num=0",
                ])
                result = subprocess.run(["wsl", "-e", "sh", "-lc", command],
                                        capture_output=True, text=True, timeout=30)
            else:
                image = Path(temporary) / "net-ip-model.elf"
                compiled = subprocess.run([
                    CLANG, "--target=aarch64-none-elf", "-fuse-ld=lld", "-nostdlib",
                    "-Wl,--build-id=none", "-Isrc/arm64", "-Wl,-T,test/net_ip_model.ld",
                    "src/arm64/net_ip.S", "test/net_ip_model.S", "-o", str(image),
                ], cwd=ROOT, capture_output=True, text=True, timeout=30)
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                result = subprocess.run([
                    QEMU, "-machine", "virt", "-cpu", "cortex-a57", "-m", "128M",
                    "-nographic", "-semihosting-config", "enable=on,target=native",
                    "-device", f"loader,file={image},cpu-num=0",
                ], capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("NET_IP_MODEL_PASS", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
