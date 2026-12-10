#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build and run the standalone RAM-model virtio transport tests under QEMU."""
from pathlib import Path
import shlex
import subprocess
import os
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
CLANG = os.environ.get("CLANG", "clang")
QEMU = os.environ.get("QEMU", "qemu-system-aarch64")


class VirtioMmioModelTests(unittest.TestCase):
    def test_transport_ram_model(self):
        for relative in ("src/arm64/virtio_mmio.S", "src/arm64/virtio_mmio_abi.inc",
                         "src/arm64/virtio_mmio_hw.S",
                         "test/virtio_mmio_model.S", "test/virtio_mmio_model.ld"):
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
                    "-DK18_VMIO_HW_TEST_MODEL",
                    "-I" + shlex.quote(root + "/src/arm64"),
                    "-Wl,-T," + shlex.quote(root + "/test/virtio_mmio_model.ld"),
                    shlex.quote(root + "/src/arm64/virtio_mmio.S"),
                    shlex.quote(root + "/src/arm64/virtio_mmio_hw.S"),
                    shlex.quote(root + "/test/virtio_mmio_model.S"),
                    "-o", shlex.quote(out + "/virtio-model.elf"),
                    "&&", shlex.quote(QEMU),
                    "-machine virt -cpu cortex-a57 -m 128M -nographic",
                    "-semihosting-config enable=on,target=native",
                    "-device loader,file=" + shlex.quote(out + "/virtio-model.elf") + ",cpu-num=0",
                ])
                result = subprocess.run(["wsl", "-e", "sh", "-lc", command],
                                        capture_output=True, text=True, timeout=30)
            else:
                image = Path(temporary) / "virtio-model.elf"
                compiled = subprocess.run([
                    CLANG, "--target=aarch64-none-elf", "-fuse-ld=lld", "-nostdlib",
                    "-Wl,--build-id=none", "-DK18_VMIO_HW_TEST_MODEL", "-Isrc/arm64",
                    "-Wl,-T,test/virtio_mmio_model.ld", "src/arm64/virtio_mmio.S",
                    "src/arm64/virtio_mmio_hw.S", "test/virtio_mmio_model.S", "-o", str(image),
                ], cwd=ROOT, capture_output=True, text=True, timeout=30)
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                result = subprocess.run([
                    QEMU, "-machine", "virt", "-cpu", "cortex-a57",
                    "-m", "128M", "-nographic", "-semihosting-config", "enable=on,target=native",
                    "-device", f"loader,file={image},cpu-num=0",
                ], capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("VNET_MODEL_PASS", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
