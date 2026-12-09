#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Host-reference and QEMU checks for the freestanding AArch64 X25519 module."""
from pathlib import Path
import os
import shlex
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
CLANG = os.environ.get("CLANG", "clang")
QEMU = os.environ.get("QEMU", "qemu-system-aarch64")
P = (1 << 255) - 19


def x25519_reference(scalar: bytes, u_coordinate: bytes) -> bytes:
    """Straightforward RFC 7748 big-int model, independent of assembly limbs."""
    if len(scalar) != 32 or len(u_coordinate) != 32:
        raise ValueError("X25519 inputs must be 32 bytes")
    k = bytearray(scalar)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    n = int.from_bytes(k, "little")
    x1 = int.from_bytes(bytes([u_coordinate[i] for i in range(31)]) +
                        bytes([u_coordinate[31] & 0x7f]), "little") % P
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in range(254, -1, -1):
        bit = (n >> t) & 1
        swap ^= bit
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = bit
        a = (x2 + z2) % P
        aa = a * a % P
        b = (x2 - z2) % P
        bb = b * b % P
        e = (aa - bb) % P
        c = (x3 + z3) % P
        d = (x3 - z3) % P
        da = d * a % P
        cb = c * b % P
        x3 = (da + cb) ** 2 % P
        z3 = x1 * (da - cb) ** 2 % P
        x2 = aa * bb % P
        z2 = e * (aa + 121665 * e) % P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    result = x2 * pow(z2, P - 2, P) % P
    return result.to_bytes(32, "little")


ALICE = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
BOB = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
BASE = bytes([9]) + bytes(31)
ALICE_PUBLIC = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
BOB_PUBLIC = bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
SHARED = bytes.fromhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
ONE_STEP_SCALAR = bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
ONE_STEP_U = bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
ONE_STEP_RESULT = bytes.fromhex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")


class X25519ModelTests(unittest.TestCase):
    def test_independent_host_reference_vectors(self):
        self.assertEqual(x25519_reference(ALICE, BASE), ALICE_PUBLIC)
        self.assertEqual(x25519_reference(BOB, BASE), BOB_PUBLIC)
        self.assertEqual(x25519_reference(ALICE, BOB_PUBLIC), SHARED)
        self.assertEqual(x25519_reference(BOB, ALICE_PUBLIC), SHARED)
        self.assertEqual(x25519_reference(ONE_STEP_SCALAR, ONE_STEP_U), ONE_STEP_RESULT)
        high_bit_u = ONE_STEP_U[:-1] + bytes([ONE_STEP_U[-1] | 0x80])
        self.assertEqual(x25519_reference(ONE_STEP_SCALAR, high_bit_u), ONE_STEP_RESULT)
        self.assertEqual(((P - 1) * (P - 2)) % P, 2)

    def test_qemu_ram_model(self):
        required = (
            "src/arm64/x25519.S",
            "src/arm64/x25519_abi.inc",
            "test/x25519_model.S",
            "test/x25519_model.ld",
        )
        for relative in required:
            self.assertTrue((ROOT / relative).is_file(), f"missing {relative}")
        with tempfile.TemporaryDirectory() as temporary:
            if os.name == "nt":
                root = subprocess.check_output(["wsl", "-e", "wslpath", "-a", str(ROOT)], text=True).strip()
                out = subprocess.check_output(["wsl", "-e", "wslpath", "-a", temporary], text=True).strip()
                command = " ".join([
                    shlex.quote(CLANG),
                    "--target=aarch64-none-elf -fuse-ld=lld -nostdlib -Wl,--build-id=none",
                    "-I" + shlex.quote(root + "/src/arm64"),
                    "-Wl,-T," + shlex.quote(root + "/test/x25519_model.ld"),
                    shlex.quote(root + "/src/arm64/x25519.S"),
                    shlex.quote(root + "/test/x25519_model.S"),
                    "-o", shlex.quote(out + "/x25519-model.elf"), "&&",
                    shlex.quote(QEMU),
                    "-machine virt -cpu cortex-a57 -m 128M -nographic",
                    "-semihosting-config enable=on,target=native",
                    "-device loader,file=" + shlex.quote(out + "/x25519-model.elf") + ",cpu-num=0",
                ])
                result = subprocess.run(["wsl", "-e", "sh", "-lc", command], capture_output=True, text=True, timeout=180)
            else:
                image = Path(temporary) / "x25519-model.elf"
                compiled = subprocess.run([
                    CLANG, "--target=aarch64-none-elf", "-fuse-ld=lld", "-nostdlib",
                    "-Wl,--build-id=none", "-Isrc/arm64", "-Wl,-T,test/x25519_model.ld",
                    "src/arm64/x25519.S", "test/x25519_model.S", "-o", str(image),
                ], cwd=ROOT, capture_output=True, text=True, timeout=30)
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                result = subprocess.run([
                    QEMU, "-machine", "virt", "-cpu", "cortex-a57", "-m", "128M", "-nographic",
                    "-semihosting-config", "enable=on,target=native", "-device", f"loader,file={image},cpu-num=0",
                ], capture_output=True, text=True, timeout=180)
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn("X25519_MODEL_PASS", output)


if __name__ == "__main__":
    unittest.main()
