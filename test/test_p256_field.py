"""Freestanding QEMU checks for the AArch64 P-256 Montgomery helpers."""
from pathlib import Path
import os
import random
import shlex
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
CLANG = os.environ.get("CLANG", "clang")
QEMU = os.environ.get("QEMU", "qemu-system-aarch64")
R = 1 << 256
MASK64 = (1 << 64) - 1
MODULI = {
    "fp": int("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", 16),
    "fn": int("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16),
}


def limbs(value: int) -> str:
    return ",".join(f"0x{(value >> (64 * i)) & MASK64:016x}" for i in range(4))


def mont_mul(a: int, b: int, modulus: int) -> int:
    """Match K18's four-step REDC, including its weak result below 2^256."""
    nprime = (-pow(modulus, -1, 1 << 64)) & MASK64
    t = a * b
    for _ in range(4):
        q = (t * nprime) & MASK64
        t = (t + q * modulus) >> 64
    if t >= R:
        t -= modulus
    assert 0 <= t < R
    return t


def weak_add(a: int, b: int, modulus: int) -> int:
    value = a + b
    for _ in range(2):
        if value >= R:
            value -= modulus
    return value


def weak_sub(a: int, b: int, modulus: int) -> int:
    value = a - b
    for _ in range(2):
        if value < 0:
            value += modulus
    return value


def inv_mont(a: int, modulus: int) -> int:
    exponent = modulus - 2
    power = acc = a
    for bit in range(1, 256):
        power = mont_mul(power, power, modulus)
        if (exponent >> bit) & 1:
            acc = mont_mul(acc, power, modulus)
    return acc


def make_vectors() -> list[tuple[str, int, int, int]]:
    """Build exact-operation vectors; expected bytes are independent Python big-int math."""
    rng = random.Random(0x4B313850323536)
    vectors = []
    for field, modulus in MODULI.items():
        rmod = R % modulus
        residues = [0, 1, modulus - 1, 2, modulus - 2]
        for _ in range(8):
            residues.append(rng.randrange(modulus))
        encoded = [v * R % modulus for v in residues]
        raw = [0, 1, modulus - 1, R - 1, R - 2, R // 2, rng.getrandbits(256), rng.getrandbits(256)]
        cases = list(zip(encoded, encoded[1:] + encoded[:1]))
        cases += [(raw[3], raw[4]), (raw[4], raw[3]), (raw[6], raw[7]), (raw[7], raw[6])]
        for a, b in cases:
            vectors.append((f"k18_p256_{field}_add", a, b, weak_add(a, b, modulus)))
            vectors.append((f"k18_p256_{field}_sub", a, b, weak_sub(a, b, modulus)))
            vectors.append((f"k18_p256_{field}_mul", a, b, mont_mul(a, b, modulus)))
        # Include zero, Montgomery one, p/n-1, boundary, and deterministic random inverses.
        inv_inputs = [rmod, ((modulus - 1) * R) % modulus]
        inv_inputs += [residues[-1] * R % modulus]
        for a in inv_inputs:
            vectors.append((f"k18_p256_{field}_inv", a, 0, inv_mont(a, modulus)))
    return vectors


def make_include(vectors: list[tuple[str, int, int, int]]) -> str:
    lines = [".section .rodata", ".balign 8", "p256_vector_count:", f"    .xword {len(vectors)}", "p256_vectors:"]
    for index, (function, a, b, expected) in enumerate(vectors):
        lines.extend((
            f"    .xword {function}",
            f"    .xword p256_vector_{index}_a",
            f"    .xword p256_vector_{index}_b",
            f"    .xword p256_vector_{index}_expected",
        ))
    for index, (_function, a, b, expected) in enumerate(vectors):
        lines.extend((
            f"p256_vector_{index}_a:", f"    .xword {limbs(a)}",
            f"p256_vector_{index}_b:", f"    .xword {limbs(b)}",
            f"p256_vector_{index}_expected:", f"    .xword {limbs(expected)}",
        ))
    return "\n".join(lines) + "\n"


class P256FieldModelTests(unittest.TestCase):
    def test_reference_vectors_cover_boundaries(self):
        for modulus in MODULI.values():
            mont_one = R % modulus
            self.assertEqual(mont_mul(mont_one, mont_one, modulus), mont_one)
            self.assertEqual(inv_mont(mont_one, modulus), mont_one)
            mont_minus_one = (modulus - 1) * R % modulus
            self.assertEqual(inv_mont(mont_minus_one, modulus), mont_minus_one)
            self.assertLess(weak_add(R - 1, R - 1, modulus), R)
            self.assertLess(weak_sub(0, R - 1, modulus), R)
        self.assertGreater(len(make_vectors()), 100)

    def test_qemu_montgomery_model(self):
        required = (
            "src/arm64/p256.S", "src/arm64/p256_abi.inc",
            "test/p256_field_model.S", "test/p256_field_model.ld",
        )
        for relative in required:
            self.assertTrue((ROOT / relative).is_file(), f"missing {relative}")
        vectors = make_vectors()
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            (temp / "p256_vectors.inc").write_text(make_include(vectors), encoding="ascii")
            if os.name == "nt":
                root = subprocess.check_output(["wsl", "-e", "wslpath", "-a", str(ROOT)], text=True).strip()
                out = subprocess.check_output(["wsl", "-e", "wslpath", "-a", temporary], text=True).strip()
                command = " ".join((
                    shlex.quote(CLANG), "--target=aarch64-none-elf -fuse-ld=lld -nostdlib -Wl,--build-id=none",
                    "-I" + shlex.quote(root + "/src/arm64"), "-I" + shlex.quote(out),
                    "-Wl,-T," + shlex.quote(root + "/test/p256_field_model.ld"),
                    shlex.quote(root + "/src/arm64/p256.S"), shlex.quote(root + "/test/p256_field_model.S"),
                    "-o", shlex.quote(out + "/p256-field-model.elf"), "&&", shlex.quote(QEMU),
                    "-machine virt -cpu cortex-a57 -m 128M -nographic",
                    "-semihosting-config enable=on,target=native",
                    "-device loader,file=" + shlex.quote(out + "/p256-field-model.elf") + ",cpu-num=0",
                ))
                result = subprocess.run(["wsl", "-e", "sh", "-lc", command], capture_output=True, text=True, timeout=180)
            else:
                image = temp / "p256-field-model.elf"
                compiled = subprocess.run([
                    CLANG, "--target=aarch64-none-elf", "-fuse-ld=lld", "-nostdlib", "-Wl,--build-id=none",
                    "-Isrc/arm64", f"-I{temp}", "-Wl,-T,test/p256_field_model.ld",
                    "src/arm64/p256.S", "test/p256_field_model.S", "-o", str(image),
                ], cwd=ROOT, capture_output=True, text=True, timeout=60)
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                result = subprocess.run([
                    QEMU, "-machine", "virt", "-cpu", "cortex-a57", "-m", "128M", "-nographic",
                    "-semihosting-config", "enable=on,target=native", "-device", f"loader,file={image},cpu-num=0",
                ], capture_output=True, text=True, timeout=180)
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn("P256_FIELD_PASS", output)


if __name__ == "__main__":
    unittest.main()
