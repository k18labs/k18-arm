#!/usr/bin/env python3
"""RFC 6979 P-256 ECDSA vectors and QEMU checks for the assembly signer."""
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

N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
PRIVATE_D = int("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721", 16)
HASH = int("AF2BDBE1AA9B6EC1E2ADE1D694F41FC71A831D0268E9891562113D8A62ADD1BF", 16)
NONCE = int("A6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60", 16)
EXPECTED_R = int("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716", 16)
EXPECTED_S = int("F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8", 16)
MASK64 = (1 << 64) - 1


def byte_list(data: bytes) -> str:
    return ", ".join(f"0x{byte:02x}" for byte in data)


def vectors_include() -> str:
    invalid_stream = bytes(256)
    candidates = [0, N, NONCE, 1, 2, 3, N - 1, 4]
    stream = b"".join(value.to_bytes(32, "big") for value in candidates)
    return "\n".join((
        '.section .rodata.p256_sign_vectors, "a"',
        ".balign 8",
        ".global p256_sign_hash_vector", "p256_sign_hash_vector:",
        ".byte " + byte_list(HASH.to_bytes(32, "big")),
        ".global p256_sign_d_vector", "p256_sign_d_vector:",
        ".byte " + byte_list(PRIVATE_D.to_bytes(32, "big")),
        ".global p256_sign_zero", "p256_sign_zero:",
        ".byte " + byte_list(bytes(32)),
        ".global p256_sign_order", "p256_sign_order:",
        ".byte " + byte_list(N.to_bytes(32, "big")),
        ".global p256_sign_k_vector", "p256_sign_k_vector:",
        ".byte " + byte_list(NONCE.to_bytes(32, "big")),
        ".global p256_sign_expected", "p256_sign_expected:",
        ".byte " + byte_list(EXPECTED_R.to_bytes(32, "big") + EXPECTED_S.to_bytes(32, "big")),
        ".global p256_sign_rng_stream", "p256_sign_rng_stream:",
        ".byte " + byte_list(stream),
        ".global p256_sign_invalid_stream", "p256_sign_invalid_stream:",
        ".byte " + byte_list(invalid_stream),
        "",
    ))


class P256SignTests(unittest.TestCase):
    def test_rfc6979_vector_and_independent_verification(self):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, utils
        from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

        self.assertEqual(len(EXPECTED_R.to_bytes(32, "big")), 32)
        public = ec.derive_private_key(PRIVATE_D, ec.SECP256R1()).public_key()
        der = utils.encode_dss_signature(EXPECTED_R, EXPECTED_S)
        public.verify(der, HASH.to_bytes(32, "big"), ec.ECDSA(Prehashed(hashes.SHA256())))

    def test_qemu_signing_model(self):
        required = (
            "src/arm64/p256.S", "src/arm64/p256_abi.inc", "src/arm64/p256_table.inc",
            "src/arm64/rng_abi.inc", "test/p256_sign_model.S", "test/p256_sign_model.ld",
        )
        for relative in required:
            self.assertTrue((ROOT / relative).is_file(), f"missing {relative}")
        with tempfile.TemporaryDirectory() as temporary:
            vectors = Path(temporary) / "p256_sign_vectors.inc"
            vectors.write_text(vectors_include(), encoding="ascii")
            if os.name == "nt":
                root = subprocess.check_output(["wsl", "-e", "wslpath", "-a", str(ROOT)], text=True).strip()
                out = subprocess.check_output(["wsl", "-e", "wslpath", "-a", temporary], text=True).strip()
                command = " ".join((
                    shlex.quote(CLANG), "--target=aarch64-none-elf -fuse-ld=lld -nostdlib -Wl,--build-id=none",
                    "-DK18_P256_TEST -I" + shlex.quote(root + "/src/arm64"),
                    "-I" + shlex.quote(root + "/test"), "-I" + shlex.quote(out),
                    "-Wl,-T," + shlex.quote(root + "/test/p256_sign_model.ld"),
                    shlex.quote(root + "/src/arm64/p256.S"), shlex.quote(root + "/test/p256_sign_model.S"),
                    "-o", shlex.quote(out + "/p256-sign-model.elf"), "&&", shlex.quote(QEMU),
                    "-machine virt -cpu cortex-a57 -m 128M -nographic",
                    "-semihosting-config enable=on,target=native",
                    "-device loader,file=" + shlex.quote(out + "/p256-sign-model.elf") + ",cpu-num=0",
                ))
                result = subprocess.run(["wsl", "-e", "sh", "-lc", command], capture_output=True, text=True, timeout=300)
            else:
                image = Path(temporary) / "p256-sign-model.elf"
                compiled = subprocess.run([
                    CLANG, "--target=aarch64-none-elf", "-fuse-ld=lld", "-nostdlib", "-Wl,--build-id=none",
                    "-DK18_P256_TEST", "-Isrc/arm64", "-Itest", "-I" + str(temporary),
                    "-Wl,-T,test/p256_sign_model.ld", "src/arm64/p256.S", "test/p256_sign_model.S", "-o", str(image),
                ], cwd=ROOT, capture_output=True, text=True, timeout=60)
                self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                result = subprocess.run([
                    QEMU, "-machine", "virt", "-cpu", "cortex-a57", "-m", "128M", "-nographic",
                    "-semihosting-config", "enable=on,target=native", "-device", f"loader,file={image},cpu-num=0",
                ], capture_output=True, text=True, timeout=300)
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn("P256_SIGN_MODEL_PASS", output)


if __name__ == "__main__":
    unittest.main()
