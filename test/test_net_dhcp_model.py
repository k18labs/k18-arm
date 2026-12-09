#!/usr/bin/env python3
"""Run DHCPv4 assembly codec vectors, including timed relay output, under QEMU."""
from pathlib import Path
import os
import shlex
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
CLANG = os.environ.get("CLANG", "clang")
QEMU = os.environ.get("QEMU", "qemu-system-aarch64")


class DhcpModelTests(unittest.TestCase):
    def test_dhcp4_assembly_vectors(self):
        for relative in (
            "src/arm64/net_dhcp.S",
            "src/arm64/net_dhcp_abi.inc",
            "test/net_dhcp_model.S",
            "test/net_dhcp_model.ld",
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
                command = " ".join(
                    [
                        shlex.quote(CLANG),
                        "--target=aarch64-none-elf -fuse-ld=lld -nostdlib -Wl,--build-id=none",
                        "-I" + shlex.quote(root + "/src/arm64"),
                        "-Wl,-T," + shlex.quote(root + "/test/net_dhcp_model.ld"),
                        shlex.quote(root + "/src/arm64/net_dhcp.S"),
                        shlex.quote(root + "/test/net_dhcp_model.S"),
                        "-o",
                        shlex.quote(out + "/net-dhcp-model.elf"),
                        "&&",
                        shlex.quote(QEMU),
                        "-machine virt -cpu cortex-a57 -m 128M -nographic",
                        "-semihosting-config enable=on,target=native",
                        "-device loader,file="
                        + shlex.quote(out + "/net-dhcp-model.elf,cpu-num=0"),
                    ]
                )
                result = subprocess.run(
                    ["wsl", "-e", "sh", "-lc", command],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
            else:
                image = Path(temporary) / "net-dhcp-model.elf"
                compiled = subprocess.run(
                    [
                        CLANG,
                        "--target=aarch64-none-elf",
                        "-fuse-ld=lld",
                        "-nostdlib",
                        "-Wl,--build-id=none",
                        "-Isrc/arm64",
                        "-Wl,-T,test/net_dhcp_model.ld",
                        "src/arm64/net_dhcp.S",
                        "test/net_dhcp_model.S",
                        "-o",
                        str(image),
                    ],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                result = subprocess.run(
                    [
                        QEMU,
                        "-machine",
                        "virt",
                        "-cpu",
                        "cortex-a57",
                        "-m",
                        "128M",
                        "-nographic",
                        "-semihosting-config",
                        "enable=on,target=native",
                        "-device",
                        f"loader,file={image},cpu-num=0",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("NET_DHCP_MODEL_PASS", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
