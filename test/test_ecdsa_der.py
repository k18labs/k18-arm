"""QEMU checks for bounded, canonical ECDSA P-256 DER encoding."""
from pathlib import Path
import os
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CLANG = os.environ.get("CLANG", "clang")
QEMU = os.environ.get("QEMU", "qemu-system-aarch64")
SENTINEL = 0xA5


def der_integer(value: int) -> bytes:
    raw = value.to_bytes(32, "big")
    raw = raw.lstrip(b"\0") or b"\0"
    if raw[0] & 0x80:
        raw = b"\0" + raw
    return b"\x02" + bytes([len(raw)]) + raw


def expected_der(r: int, s: int) -> bytes:
    body = der_integer(r) + der_integer(s)
    assert len(body) < 128
    return b"\x30" + bytes([len(body)]) + body


def parse_canonical_der(blob: bytes) -> tuple[int, int]:
    """Independent strict parser used to check the Python reference vectors."""
    if len(blob) < 8 or blob[0] != 0x30 or blob[1] != len(blob) - 2:
        raise ValueError("invalid sequence")
    pos = 2
    values = []
    for _ in range(2):
        if blob[pos] != 2:
            raise ValueError("expected INTEGER")
        size = blob[pos + 1]
        encoded = blob[pos + 2:pos + 2 + size]
        if not encoded or encoded[0] & 0x80:
            raise ValueError("negative or empty INTEGER")
        if len(encoded) > 1 and encoded[0] == 0 and encoded[1] < 0x80:
            raise ValueError("redundant sign byte")
        values.append(int.from_bytes(encoded, "big"))
        pos += 2 + size
    if pos != len(blob):
        raise ValueError("trailing bytes")
    return tuple(values)


def cases():
    high = 1 << 255
    full = (1 << 256) - 1
    return [
        (1, 2, 72, 0),
        (0x000000000000000000000000000000000000000000000000000000000000007F, 3, 72, 0),
        (high, high + 1, 72, 0),
        (full, full, 72, 0),  # maximum 72-byte DER output
        (0, 0, 72, 0),
        (high, high + 1, 71, 2),  # insufficient capacity, atomic failure
        (1, 2, 0, 2),  # empty output span is non-overlapping, but too small
    ]


def byte_list(data: bytes) -> str:
    return ",".join(f"0x{b:02x}" for b in data)


def vectors_include() -> str:
    rows = cases()
    lines = ['.section .rodata.der_vectors,"a"', ".balign 8", ".global der_case_table", "der_case_table:"]
    for index, (r, s, capacity, status) in enumerate(rows):
        encoded = expected_der(r, s)
        parse_canonical_der(encoded)
        lines += [
            f".quad der_raw_{index}, {capacity}, {status}, {len(encoded) if status == 0 else 0}, der_expected_{index}",
        ]
    lines += [".global der_case_table_end", "der_case_table_end:"]
    for index, (r, s, _, _) in enumerate(rows):
        raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        encoded = expected_der(r, s)
        lines += [f".balign 8", f".global der_raw_{index}", f"der_raw_{index}:", ".byte " + byte_list(raw)]
        if index == 0:
            lines += [".global der_case_raw", ".set der_case_raw, der_raw_0"]
        lines += [f".balign 8", f"der_expected_{index}:", ".byte " + byte_list(encoded.ljust(72, bytes([SENTINEL])))]
    return "\n".join(lines) + "\n"


class EcdsaDerTests(unittest.TestCase):
    def test_reference_vectors_are_canonical(self):
        for r, s, _, status in cases():
            encoded = expected_der(r, s)
            self.assertEqual(parse_canonical_der(encoded), (r, s))
            if status == 0:
                self.assertLessEqual(len(encoded), 72)

    def test_encoder_under_qemu(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            (temp / "ecdsa_der_vectors.inc").write_text(vectors_include(), encoding="ascii")
            if os.name == "nt":
                root = subprocess.check_output(["wsl", "-e", "wslpath", "-a", str(ROOT)], text=True).strip()
                out = subprocess.check_output(["wsl", "-e", "wslpath", "-a", temporary], text=True).strip()
                command = " ".join((
                    shlex.quote(CLANG), "--target=aarch64-none-elf -fuse-ld=lld -nostdlib -Wl,--build-id=none",
                    "-Isrc/arm64 -Itest -I" + shlex.quote(out), "-Wl,-T," + shlex.quote(root + "/test/ecdsa_der_model.ld"),
                    shlex.quote(root + "/src/arm64/ecdsa_der.S"), shlex.quote(root + "/test/ecdsa_der_model.S"),
                    "-o", shlex.quote(out + "/ecdsa-der-model.elf"), "&&", shlex.quote(QEMU),
                    "-machine virt -cpu cortex-a57 -m 128M -nographic",
                    "-semihosting-config enable=on,target=native",
                    "-device loader,file=" + shlex.quote(out + "/ecdsa-der-model.elf") + ",cpu-num=0",
                ))
                result = subprocess.run(["wsl", "-e", "sh", "-lc", command], capture_output=True, text=True, timeout=120)
            else:
                image = temp / "ecdsa-der-model.elf"
                built = subprocess.run([
                    CLANG, "--target=aarch64-none-elf", "-fuse-ld=lld", "-nostdlib", "-Wl,--build-id=none",
                    "-Isrc/arm64", "-Itest", "-I" + str(temp), "-Wl,-T,test/ecdsa_der_model.ld",
                    "src/arm64/ecdsa_der.S", "test/ecdsa_der_model.S", "-o", str(image),
                ], cwd=ROOT, capture_output=True, text=True, timeout=60)
                self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
                result = subprocess.run([
                    QEMU, "-machine", "virt", "-cpu", "cortex-a57", "-m", "128M", "-nographic",
                    "-semihosting-config", "enable=on,target=native", "-device", f"loader,file={image},cpu-num=0",
                ], capture_output=True, text=True, timeout=120)
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn("DER_MODEL_PASS", output)


if __name__ == "__main__":
    unittest.main()
