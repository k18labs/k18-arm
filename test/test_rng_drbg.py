#!/usr/bin/env python3
"""Build and run AES-128 CTR_DRBG model under QEMU."""
from pathlib import Path
import os
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CLANG = os.environ.get("CLANG", "clang")
QEMU = os.environ.get("QEMU", "qemu-system-aarch64")


class RngDrbgTests(unittest.TestCase):
    def test_vectors_transitions_bounds_and_wipes(self):
        for relative in ("src/arm64/rng.S", "src/arm64/rng_abi.inc",
                         "test/rng_drbg_model.S", "test/rng_drbg_model.ld"):
            self.assertTrue((ROOT / relative).is_file(), f"missing {relative}")
        with tempfile.TemporaryDirectory() as temporary:
            if os.name == "nt":
                root = subprocess.check_output(["wsl", "-e", "wslpath", "-a", str(ROOT)], text=True).strip()
                out = subprocess.check_output(["wsl", "-e", "wslpath", "-a", temporary], text=True).strip()
                command = " ".join([shlex.quote(CLANG), "--target=aarch64-none-elf -fuse-ld=lld -nostdlib -Wl,--build-id=none",
                    "-DK18_RNG_TEST", "-I" + shlex.quote(root + "/src/arm64"),
                    "-I" + shlex.quote(root + "/src/arm64"), "-Wl,-T," + shlex.quote(root + "/test/rng_drbg_model.ld"),
                    shlex.quote(root + "/src/arm64/rng.S"), shlex.quote(root + "/src/arm64/aes_gcm.S"),
                    shlex.quote(root + "/test/rng_drbg_model.S"), "-o", shlex.quote(out + "/rng-drbg-model.elf"),
                    "&&", shlex.quote(QEMU), "-machine virt -cpu cortex-a57 -m 128M -nographic",
                    "-semihosting-config enable=on,target=native", "-device loader,file=" + shlex.quote(out + "/rng-drbg-model.elf") + ",cpu-num=0"])
                result = subprocess.run(["wsl", "-e", "sh", "-lc", command], capture_output=True, text=True, timeout=90)
            else:
                image = Path(temporary) / "rng-drbg-model.elf"
                compiled = subprocess.run([CLANG, "--target=aarch64-none-elf", "-fuse-ld=lld", "-nostdlib", "-Wl,--build-id=none",
                    "-DK18_RNG_TEST", "-Isrc/arm64", "-Wl,-T,test/rng_drbg_model.ld", "src/arm64/rng.S",
                    "src/arm64/aes_gcm.S", "test/rng_drbg_model.S", "-o", str(image)], cwd=ROOT,
                    capture_output=True, text=True, timeout=60)
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                result = subprocess.run([QEMU, "-machine", "virt", "-cpu", "cortex-a57", "-m", "128M", "-nographic",
                    "-semihosting-config", "enable=on,target=native", "-device", f"loader,file={image},cpu-num=0"],
                    capture_output=True, text=True, timeout=90)
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn("RNG_DRBG_MODEL_PASS", output)


if __name__ == "__main__":
    unittest.main()
