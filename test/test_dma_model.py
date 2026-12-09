# SPDX-License-Identifier: Apache-2.0
"""Build and execute the freestanding assembly DMA model under QEMU."""

from pathlib import Path
import os
import re
import shlex
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class DmaModelTests(unittest.TestCase):
    def test_shared_ownership_barrier_order(self):
        source = (ROOT / "src/arm64/dma.S").read_text()
        publish = re.search(
            r"(?ms)^\.Ldma_sync_publish_shared:\n(.*?)(?=^\S+?:)", source)
        acquire = re.search(
            r"(?ms)^\.Ldma_sync_acquire_shared:\n(.*?)(?=^\S+?:)", source)
        publish_writer = re.search(
            r"(?ms)^\.Ldma_sync_publish_writer:\n(.*?)(?=^\S+?:)", source)
        release_writer = re.search(
            r"(?ms)^\.Ldma_sync_release_writer:\n(.*?)(?=^\S+?:)", source)
        self.assertIsNotNone(publish, "missing shared ownership publish path")
        self.assertIsNotNone(acquire, "missing shared read acquire path")
        self.assertIsNotNone(publish_writer, "missing shared writer publish path")
        self.assertIsNotNone(release_writer, "missing shared writer release path")
        self.assertRegex(
            publish[1],
            r"mov\s+(w\d+), #K18_DMA_OWNER_DEVICE_WRITE_SHARED_READ\s+"
            r"dmb\s+oshst\s+str\s+\1, \[x\d+, #K18_DMA_REC_OWNER\]")
        self.assertRegex(acquire[1], r"dmb\s+oshld\s+b\s+\.Ldma_sync_ok\b")
        self.assertNotRegex(acquire[1], r"(?m)^\s+st\w*\s")
        self.assertRegex(
            publish_writer[1],
            r"mov\s+(w\d+), #K18_DMA_OWNER_DEVICE_READ_SHARED_WRITE\s+"
            r"dmb\s+oshst\s+str\s+\1, \[x\d+, #K18_DMA_REC_OWNER\]")
        self.assertRegex(release_writer[1], r"dmb\s+oshst\s+b\s+\.Ldma_sync_ok\b")

    def test_allocator_provenance_and_cache_ownership_model(self):
        clang = shlex.split(os.environ.get("CLANG", "clang"))
        qemu = shlex.split(os.environ.get("QEMU", "qemu-system-aarch64"))
        self.assertTrue(clang, "CLANG override must name an executable")
        self.assertTrue(qemu, "QEMU override must name an executable")
        with tempfile.TemporaryDirectory() as temporary:
            for mode, name in ((1, "coherent"), (2, "noncoherent")):
                with self.subTest(coherency=name):
                    if os.name == "nt":
                        root = subprocess.check_output(
                            ["wsl.exe", "-e", "wslpath", "-a", str(ROOT)],
                            text=True).strip()
                        out = subprocess.check_output(
                            ["wsl.exe", "-e", "wslpath", "-a", temporary],
                            text=True).strip()
                        image = out + f"/dma-model-{name}.elf"
                        command = " ".join([
                            *[shlex.quote(arg) for arg in clang],
                            "--target=aarch64-none-elf -fuse-ld=lld -nostdlib -Wl,--build-id=none",
                            f"-DK18_DMA_TEST_MODE={mode}",
                            "-I" + shlex.quote(root + "/src/arm64"),
                            "-Wl,-T," + shlex.quote(root + "/test/dma_model.ld"),
                            shlex.quote(root + "/src/arm64/dma.S"),
                            shlex.quote(root + "/src/arm64/page_alloc.S"),
                            shlex.quote(root + "/test/dma_model.S"),
                            "-o", shlex.quote(image),
                            "&&", *[shlex.quote(arg) for arg in qemu],
                            "-machine virt -cpu cortex-a57 -m 128M -nographic",
                            "-semihosting-config enable=on,target=native",
                            "-device loader,file=" + shlex.quote(image) + ",cpu-num=0",
                        ])
                        result = subprocess.run(
                            ["wsl.exe", "-e", "sh", "-lc", command],
                            capture_output=True, text=True, timeout=40)
                    else:
                        image = Path(temporary) / f"dma-model-{name}.elf"
                        compiled = subprocess.run([
                            *clang, "--target=aarch64-none-elf", "-fuse-ld=lld", "-nostdlib",
                            "-Wl,--build-id=none", f"-DK18_DMA_TEST_MODE={mode}",
                            "-Isrc/arm64", "-Wl,-T,test/dma_model.ld",
                            "src/arm64/dma.S", "src/arm64/page_alloc.S", "test/dma_model.S",
                            "-o", str(image),
                        ], cwd=ROOT, capture_output=True, text=True, timeout=30)
                        self.assertEqual(compiled.returncode, 0,
                                         compiled.stdout + compiled.stderr)
                        result = subprocess.run([
                            *qemu, "-machine", "virt", "-cpu", "cortex-a57",
                            "-m", "128M", "-nographic", "-semihosting-config",
                            "enable=on,target=native", "-device",
                            f"loader,file={image},cpu-num=0",
                        ], capture_output=True, text=True, timeout=40)
                    output = result.stdout + result.stderr
                    self.assertEqual(result.returncode, 0, output)
                    self.assertIn("DMA_MODEL_PASS", output)


if __name__ == "__main__":
    unittest.main()
