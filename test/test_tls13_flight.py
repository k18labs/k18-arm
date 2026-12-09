# SPDX-License-Identifier: Apache-2.0
"""Compare the assembled TLS server flight with a host-built reference."""

import hashlib
import hmac
import os
from datetime import datetime, timezone
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from tools import embed_tls_identity

ROOT = Path(__file__).resolve().parents[1]


def handshake(kind, body):
    return bytes([kind]) + len(body).to_bytes(3, "big") + body


def make_fixture(directory):
    # The model supplies this nonce only for the public test fixture key.
    nonce, scalar = 37, 7
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "flight.test")])
    issuer = ec.derive_private_key(11, ec.SECP256R1())
    certs = []
    for d in (scalar, 11):
        builder = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                   .serial_number(d).public_key(ec.derive_private_key(d, ec.SECP256R1()).public_key())
                   .not_valid_before(datetime(2020, 1, 1, tzinfo=timezone.utc))
                   .not_valid_after(datetime(2030, 1, 1, tzinfo=timezone.utc)))
        certs.append(builder.sign(issuer, hashes.SHA256()).public_bytes(serialization.Encoding.DER))
    identity = embed_tls_identity.encode_include(certs, scalar)
    (directory / "flight_identity.inc").write_bytes(identity)

    prefix = handshake(1, b"model client hello") + handshake(2, b"model server hello")
    entries = b"".join(len(c).to_bytes(3, "big") + c + b"\0\0" for c in certs)
    ee_cert = handshake(8, b"\0\0") + handshake(11, b"\0" + len(entries).to_bytes(3, "big") + entries)
    def sha(message):
        return hashlib.sha256(message).digest()

    signed = b" " * 64 + b"TLS 1.3, server CertificateVerify\0" + sha(prefix + ee_cert)
    curve = ec.SECP256R1()
    order = embed_tls_identity.P256_N
    r = ec.derive_private_key(nonce, curve).public_key().public_numbers().x % order
    s = (int.from_bytes(sha(signed), "big") + r * scalar) * pow(nonce, -1, order) % order
    der = utils.encode_dss_signature(r, s)
    ec.derive_private_key(scalar, curve).public_key().verify(der, signed, ec.ECDSA(hashes.SHA256()))
    cv = handshake(15, b"\x04\x03" + len(der).to_bytes(2, "big") + der)
    key = bytes(range(32))
    finished = handshake(20, hmac.digest(key, sha(prefix + ee_cert + cv), "sha256"))
    assembly = [f".equ MODEL_NONCE, {nonce}", f".equ MODEL_CV_LEN, {len(cv)}"]
    for label, data in (("prefix", prefix), ("expected", ee_cert + cv + finished), ("finished_key", key)):
        assembly.extend([f".equ {label.upper()}_LEN, {len(data)}", f"{label}:"])
        for offset in range(0, len(data), 16):
            assembly.append(".byte " + ",".join(map(str, data[offset:offset + 16])))
    (directory / "flight_expected.inc").write_text("\n".join(assembly) + "\n", encoding="ascii")


class Tls13FlightTests(unittest.TestCase):
    def test_authenticated_flight_and_failure_contract(self):
        with tempfile.TemporaryDirectory() as temp:
            make_fixture(Path(temp))
            runner = ["wsl", "-e"] if os.name == "nt" else []
            directory = temp
            if runner:
                directory = subprocess.check_output([*runner, "wslpath", "-a", temp], text=True).strip()
            image = f"{directory}/flight.elf"
            build = [
                *shlex.split(os.environ.get("CLANG", "clang")), "--target=aarch64-none-elf",
                "-fuse-ld=lld", "-nostdlib", "-Wl,--build-id=none", "-Wl,-T,test/tls13_hkdf_model.ld",
                "-Wl,--wrap=k18_p256_sign_hash", "-Wl,--wrap=k18_hmac_sha256",
                "-Isrc/arm64", "-I", directory, "src/arm64/tls13_flight.S", "src/arm64/p256.S",
                "src/arm64/ecdsa_der.S", "src/arm64/tls13_finished.S", "src/arm64/hmac_hkdf.S",
                "src/arm64/sha256.S", "test/tls13_flight_model.S", "-o", image,
            ]
            run = [
                os.environ.get("QEMU", "qemu-system-aarch64"), "-machine", "virt", "-cpu", "cortex-a57",
                "-m", "128M", "-nographic", "-semihosting-config", "enable=on,target=native",
                "-device", f"loader,file={image},cpu-num=0",
            ]
            for command in (build, run):
                result = subprocess.run([*runner, *command], cwd=ROOT, capture_output=True, text=True, timeout=60)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("TLS13_FLIGHT_MODEL_PASS", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
