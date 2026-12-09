# SPDX-License-Identifier: Apache-2.0
"""Run the isolated IPv6 neighbor cache in an AArch64 guest."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class IPv6ControlModelTests(unittest.TestCase):
    def test_fixed_capacity_and_bounded_neighbor_resolution(self):
        with tempfile.TemporaryDirectory() as temporary:
            if os.name == "nt":
                root, output = (
                    subprocess.check_output(
                        ["wsl", "-e", "wslpath", "-a", path], text=True
                    ).strip()
                    for path in (str(ROOT), temporary)
                )
            else:
                root, output = str(ROOT), temporary
            image = output + "/net-ipv6-control.elf"
            compile_command = [
                os.environ.get("CLANG", "clang"), "--target=aarch64-none-elf",
                "-fuse-ld=lld", "-nostdlib", "-Wl,--build-id=none",
                "-Isrc/arm64", "-Wl,-T,test/net_ipv6_control_model.ld",
                "src/arm64/net_ipv6_control.S", "test/net_ipv6_control_model.S",
                "-o", image,
            ]
            guest_command = [
                os.environ.get("QEMU", "qemu-system-aarch64"),
                "-machine", "virt", "-cpu", "cortex-a57", "-m", "128M",
                "-nographic", "-semihosting-config", "enable=on,target=native",
                "-device", f"loader,file={image},cpu-num=0",
            ]

            def run(command):
                if os.name == "nt":
                    command = ["wsl", "-e", "sh", "-c",
                               f"cd {shlex.quote(root)} && exec {shlex.join(command)}"]
                return subprocess.run(command, cwd=ROOT, capture_output=True,
                                      text=True, timeout=30)

            compiled = run(compile_command)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            guest = run(guest_command)
            self.assertEqual(guest.returncode, 0, guest.stdout + guest.stderr)
            self.assertIn("NET_IPV6_CONTROL_MODEL_PASS", guest.stdout + guest.stderr)


if __name__ == "__main__":
    unittest.main()
