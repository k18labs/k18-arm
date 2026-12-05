#!/usr/bin/env python3
"""Independent reference vectors and QEMU checks for the P-256 point module."""
from pathlib import Path
import os
import shlex
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CLANG = os.environ.get("CLANG", "clang")
QEMU = os.environ.get("QEMU", "qemu-system-aarch64")
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)
R = 1 << 256


def affine_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    x1, y1 = a
    x2, y2 = b
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if a == b:
        slope = (3 * x1 * x1 - 3) * pow(2 * y1, -1, P) % P
    else:
        slope = (y2 - y1) * pow((x2 - x1) % P, -1, P) % P
    x3 = (slope * slope - x1 - x2) % P
    return x3, (slope * (x1 - x3) - y1) % P


def affine_mul(k):
    result = None
    addend = G
    while k:
        if k & 1:
            result = affine_add(result, addend)
        addend = affine_add(addend, addend)
        k >>= 1
    return result


def to_mont_limbs(value):
    encoded = value * R % P
    return to_limbs(encoded)


def to_limbs(value):
    return [f"0x{(value >> (64 * i)) & ((1 << 64) - 1):016x}" for i in range(4)]


def qwords(values):
    return ", ".join(values)


def base_vectors_include():
    scalars = [1, 2, N - 1, 0x123456789ABCDEF123456789ABCDEF123456789ABCDEF123456789ABCDEF]
    invalids = [0, N]
    rows = [".section .rodata.p256_test, \"a\"", ".balign 8", ".global p256_base_vectors", "p256_base_vectors:", f".xword {len(scalars) + len(invalids)}"]
    for scalar in scalars:
        point = affine_mul(scalar)
        assert point is not None
        rows += [".byte " + qwords([f"0x{x:02x}" for x in scalar.to_bytes(32, "big")])]
        rows += [".xword 0"]
        rows += [".byte " + qwords([f"0x{x:02x}" for v in point for x in v.to_bytes(32, "big")])]
        rows += [".balign 8"]
    for scalar in invalids:
        rows += [".byte " + qwords([f"0x{x:02x}" for x in scalar.to_bytes(32, "big")])]
        rows += [".xword 2"]
        rows += [".byte " + qwords(["0x5a"] * 64)]
        rows += [".balign 8"]
    rows += [".balign 8", ".byte 0xa5", ".global p256_unaligned_scalar", "p256_unaligned_scalar:"]
    rows.append(".byte " + qwords([f"0x{x:02x}" for x in (1).to_bytes(32, "big")]))
    rows += [".balign 8", ".global p256_direct_export_vector", "p256_direct_export_vector:"]
    for value in (G[0] * R % P, G[1] * R % P, R % P):
        rows.append(".xword " + qwords(to_limbs(value)))
    rows.append(".byte " + qwords(["0x00"] + [f"0x{x:02x}" for v in G for x in v.to_bytes(32, "big")]))
    doubled = affine_mul(2)
    rows += [".balign 8", ".global p256_direct_double_expected", "p256_direct_double_expected:"]
    rows.append(".byte " + qwords(["0x00"] + [f"0x{x:02x}" for v in doubled for x in v.to_bytes(32, "big")]))
    rows += [".balign 8", ".global p256_direct_double_y_mont", "p256_direct_double_y_mont:"]
    rows.append(".xword " + qwords(to_limbs(2 * G[1] * R % P)))
    return "\n".join(rows) + "\n"


def mixed_vectors_include():
    cases = [
        (None, G),                # infinity + G
        (G, None),                # G + infinity
        (None, None),             # infinity + infinity
        (G, G),                   # equal points -> double
        (G, (G[0], (-G[1]) % P)), # inverse points -> infinity
        (affine_mul(2), G),       # ordinary addition
    ]
    rows = [".section .rodata.p256_test, \"a\"", ".balign 8", ".global p256_mixed_vectors", "p256_mixed_vectors:", f".xword {len(cases)}"]
    one = R % P
    for lhs, rhs in cases:
        # Jacobian P record: X,Y,Z, with canonical infinity (0,1,0).
        if lhs is None:
            lhs_values = [0, one, 0]
        else:
            lhs_values = [lhs[0] * R % P, lhs[1] * R % P, one]
        q_is_inf = int(rhs is None)
        if rhs is None:
            q_values = [0, 0]
        else:
            q_values = [rhs[0] * R % P, rhs[1] * R % P]
        result = affine_add(lhs, rhs)
        encoded_expected = bytes([int(result is None)])
        if result is None:
            encoded_expected += bytes(64)
        else:
            encoded_expected += result[0].to_bytes(32, "big") + result[1].to_bytes(32, "big")
        words = []
        for val in lhs_values + q_values:
            words.extend(to_limbs(val))
        words.append(f"0x{q_is_inf:x}")
        rows += [".xword " + qwords(words)]
        rows += [".byte " + qwords([f"0x{x:02x}" for x in encoded_expected])]
        rows += [".balign 8"]
    return "\n".join(rows) + "\n"


class P256PointTests(unittest.TestCase):
    def test_independent_affine_vectors(self):
        self.assertEqual(affine_mul(1), G)
        self.assertEqual(affine_mul(2), affine_add(G, G))
        self.assertEqual(affine_mul(N - 1), (G[0], (-G[1]) % P))
        self.assertIsNone(affine_mul(0))

    def test_table_is_deterministic(self):
        generator = ROOT / "tools" / "gen_p256_table.py"
        self.assertTrue(generator.is_file(), "missing deterministic table generator")
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "p256_table.inc"
            subprocess.run([sys.executable, str(generator), "--output", str(output)], check=True, cwd=ROOT)
            self.assertEqual(output.read_bytes(), (ROOT / "src/arm64/p256_table.inc").read_bytes())

    def test_qemu_ram_model(self):
        required = (
            "src/arm64/p256.S", "src/arm64/p256_abi.inc", "src/arm64/p256_table.inc",
            "test/p256_point_model.S", "test/p256_point_model.ld",
        )
        for relative in required:
            self.assertTrue((ROOT / relative).is_file(), f"missing {relative}")
        with tempfile.TemporaryDirectory() as temporary:
            vectors = Path(temporary) / "p256_point_vectors.inc"
            vectors.write_text(base_vectors_include() + mixed_vectors_include(), encoding="ascii")
            if os.name == "nt":
                root = subprocess.check_output(["wsl", "-e", "wslpath", "-a", str(ROOT)], text=True).strip()
                out = subprocess.check_output(["wsl", "-e", "wslpath", "-a", temporary], text=True).strip()
                command = " ".join([
                    shlex.quote(CLANG), "--target=aarch64-none-elf -fuse-ld=lld -nostdlib -Wl,--build-id=none",
                    "-DK18_P256_TEST -I" + shlex.quote(root + "/src/arm64"),
                    "-I" + shlex.quote(root + "/test"), "-I" + shlex.quote(out),
                    "-Wl,-T," + shlex.quote(root + "/test/p256_point_model.ld"),
                    shlex.quote(root + "/src/arm64/p256.S"), shlex.quote(root + "/test/p256_point_model.S"),
                    "-o", shlex.quote(out + "/p256-point-model.elf"), "&&", shlex.quote(QEMU),
                    "-machine virt -cpu cortex-a57 -m 128M -nographic",
                    "-semihosting-config enable=on,target=native",
                    "-device loader,file=" + shlex.quote(out + "/p256-point-model.elf") + ",cpu-num=0",
                ])
                result = subprocess.run(["wsl", "-e", "sh", "-lc", command], capture_output=True, text=True, timeout=180)
            else:
                image = Path(temporary) / "p256-point-model.elf"
                compiled = subprocess.run([
                    CLANG, "--target=aarch64-none-elf", "-fuse-ld=lld", "-nostdlib", "-Wl,--build-id=none",
                    "-DK18_P256_TEST", "-Isrc/arm64", "-Itest", "-I" + str(temporary),
                    "-Wl,-T,test/p256_point_model.ld", "src/arm64/p256.S", "test/p256_point_model.S",
                    "-o", str(image),
                ], cwd=ROOT, capture_output=True, text=True, timeout=60)
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                result = subprocess.run([
                    QEMU, "-machine", "virt", "-cpu", "cortex-a57", "-m", "128M", "-nographic",
                    "-semihosting-config", "enable=on,target=native", "-device", f"loader,file={image},cpu-num=0",
                ], capture_output=True, text=True, timeout=180)
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn("P256_POINT_MODEL_PASS", output)


if __name__ == "__main__":
    unittest.main()
