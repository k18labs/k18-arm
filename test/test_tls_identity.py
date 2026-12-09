# SPDX-License-Identifier: Apache-2.0
"""Host tests for the bounded local TLS identity embedder."""

import base64
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import unittest
from unittest import mock

from tools import embed_tls_identity as embed

CLANG = os.environ.get("CLANG", "clang")


def tlv(tag, body):
    n = len(body)
    if n < 128:
        head = bytes((tag, n))
    else:
        length = n.to_bytes((n.bit_length() + 7) // 8, "big")
        head = bytes((tag, 0x80 | len(length))) + length
    return head + body


def pem(label, der):
    encoded = base64.b64encode(der)
    lines = b"\n".join(encoded[i:i + 64] for i in range(0, len(encoded), 64))
    return b"-----BEGIN " + label + b"-----\n" + lines + b"\n-----END " + label + b"-----\n"


def pub_point(scalar):
    return embed._public_point(scalar)


def certificate(point, curve_oid=embed.OID_PRIME256V1, spki_override=None):
    ec_alg = tlv(0x30, tlv(0x06, embed.OID_EC_PUBLIC_KEY) + tlv(0x06, curve_oid))
    spki = spki_override or tlv(0x30, ec_alg + tlv(0x03, b"\x00" + point))
    sig_alg = tlv(0x30, tlv(0x06, bytes.fromhex("2a8648ce3d040302")))
    name = tlv(0x30, b"")
    validity = tlv(0x30, tlv(0x17, b"260101000000Z") + tlv(0x17, b"491231000000Z"))
    tbs = tlv(0x30, tlv(0xA0, tlv(0x02, b"\x02")) + tlv(0x02, b"\x01") + sig_alg
              + name + validity + name + spki)
    signature = tlv(0x03, b"\x00" + tlv(0x30, tlv(0x02, b"\x01") + tlv(0x02, b"\x01")))
    return tlv(0x30, tbs + sig_alg + signature)


def sec1_key(scalar, *, curve_oid=embed.OID_PRIME256V1, include_public=True):
    point = pub_point(scalar)
    body = tlv(0x02, b"\x01") + tlv(0x04, scalar.to_bytes(32, "big"))
    body += tlv(0xA0, tlv(0x06, curve_oid))
    if include_public:
        body += tlv(0xA1, tlv(0x03, b"\x00" + point))
    return tlv(0x30, body)


def pkcs8_key(scalar):
    alg = tlv(0x30, tlv(0x06, embed.OID_EC_PUBLIC_KEY) + tlv(0x06, embed.OID_PRIME256V1))
    return tlv(0x30, tlv(0x02, b"\x00") + alg + tlv(0x04, sec1_key(scalar)))


class TlsIdentityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.chain = self.root / "chain.pem"
        self.key = self.root / "key.pem"
        self.out = self.root / "identity.inc"
        self.scalar = secrets.randbelow(embed.P256_N - 1) + 1
        self.cert_der = certificate(pub_point(self.scalar))

    def tearDown(self):
        self.tmp.cleanup()

    def inputs(self, *, chain=None, key=None, key_label=b"EC PRIVATE KEY"):
        self.chain.write_bytes(pem(b"CERTIFICATE", self.cert_der) if chain is None else chain)
        self.key.write_bytes(pem(key_label, sec1_key(self.scalar) if key is None else key))

    def test_emits_deterministic_certificate_flight_and_matching_big_endian_scalar(self):
        self.inputs()
        first = embed.build_include(self.chain, self.key)
        second = embed.build_include(self.chain, self.key)
        self.assertEqual(first, second)
        self.assertIn(b".equ K18_TLS_CERT_COUNT, 1", first)
        self.assertIn(b"k18_tls_ee_cert_flight:", first)
        self.assertIn(b"k18_tls_p256_private_scalar_be:", first)
        expected_scalar = self.scalar.to_bytes(32, "big")
        encoded_scalar = ",".join(f"0x{value:02x}" for value in expected_scalar[:16]).encode()
        self.assertIn(encoded_scalar, first)

    def test_accepts_pkcs8_private_key(self):
        self.inputs(key=pkcs8_key(self.scalar), key_label=b"PRIVATE KEY")
        self.assertIn(b"K18_TLS_CERT_COUNT, 1", embed.build_include(self.chain, self.key))

    def test_chain_count_is_capped_at_four(self):
        blob = b"".join(pem(b"CERTIFICATE", self.cert_der) for _ in range(5))
        self.inputs(chain=blob)
        with self.assertRaisesRegex(embed.IdentityError, "four certificates"):
            embed.build_include(self.chain, self.key)

        blob = b"".join(pem(b"CERTIFICATE", self.cert_der) for _ in range(4))
        self.inputs(chain=blob)
        output = embed.build_include(self.chain, self.key)
        self.assertIn(b"K18_TLS_CERT_COUNT, 4", output)

    def test_intermediate_may_use_a_different_public_key_algorithm(self):
        rsa_spki = tlv(0x30,
                       tlv(0x30, tlv(0x06, bytes.fromhex("2a864886f70d010101"))
                           + tlv(0x05, b""))
                       + tlv(0x03, b"\x00\x01\x02\x03"))
        intermediate = certificate(b"", spki_override=rsa_spki)
        chain = pem(b"CERTIFICATE", self.cert_der) + pem(b"CERTIFICATE", intermediate)
        self.inputs(chain=chain)
        self.assertIn(b"K18_TLS_CERT_COUNT, 2", embed.build_include(self.chain, self.key))

    def test_rejects_mismatched_private_key_before_writing_output(self):
        other = secrets.randbelow(embed.P256_N - 1) + 1
        self.inputs(key=sec1_key(other))
        self.out.write_bytes(b"old output")
        with self.assertRaisesRegex(embed.IdentityError, "does not match"):
            embed.build_include(self.chain, self.key)
        self.assertEqual(self.out.read_bytes(), b"old output")

    def test_rejects_non_p256_curve(self):
        self.inputs(key=sec1_key(self.scalar, curve_oid=bytes.fromhex("2b81040022")))
        with self.assertRaisesRegex(embed.IdentityError, "P-256"):
            embed.build_include(self.chain, self.key)

    def test_rejects_invalid_pem_and_trailing_certificate_data(self):
        self.inputs(chain=pem(b"CERTIFICATE", self.cert_der) + b"garbage")
        with self.assertRaisesRegex(embed.IdentityError, "unexpected PEM"):
            embed.build_include(self.chain, self.key)
        self.inputs(key=pem(b"ENCRYPTED PRIVATE KEY", sec1_key(self.scalar)), key_label=b"ENCRYPTED PRIVATE KEY")
        with self.assertRaisesRegex(embed.IdentityError, "unencrypted"):
            embed.build_include(self.chain, self.key)

    def test_rejects_truncated_and_nonminimal_der(self):
        self.inputs(chain=pem(b"CERTIFICATE", self.cert_der[:-1]))
        with self.assertRaises(embed.IdentityError):
            embed.build_include(self.chain, self.key)
        self.inputs(chain=pem(b"CERTIFICATE", b"\x30\x81\x01\x00"))
        with self.assertRaisesRegex(embed.IdentityError, "non-minimal"):
            embed.build_include(self.chain, self.key)

    def test_rejects_empty_certificate_signature_and_malformed_validity(self):
        ec_alg = tlv(0x30, tlv(0x06, embed.OID_EC_PUBLIC_KEY) + tlv(0x06, embed.OID_PRIME256V1))
        name = tlv(0x30, b"")
        validity = tlv(0x30, tlv(0x17, b"260101000000Z") + tlv(0x17, b"491231000000Z"))
        spki = tlv(0x30, ec_alg + tlv(0x03, b"\x00" + pub_point(self.scalar)))
        sig_alg = tlv(0x30, tlv(0x06, bytes.fromhex("2a8648ce3d040302")))
        tbs = tlv(0x30, tlv(0x02, b"\x01") + sig_alg + name + validity + name + spki)
        empty_signature = tlv(0x30, tbs + sig_alg + tlv(0x03, b"\x00"))
        malformed_tbs = tlv(0x30, tlv(0x02, b"\x01") + sig_alg + name
                            + tlv(0x30, tlv(0x02, b"\x01")) + name + name + spki)
        for der in (empty_signature, tlv(0x30, malformed_tbs + sig_alg + tlv(0x03, b"\x00\x01"))):
            self.inputs(chain=pem(b"CERTIFICATE", der))
            with self.assertRaises(embed.IdentityError):
                embed.build_include(self.chain, self.key)

    def test_rejects_private_key_output_symlink(self):
        self.inputs()
        target = self.root / "target.inc"
        target.write_text("keep", encoding="ascii")
        try:
            self.out.symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation is unavailable")
        with self.assertRaisesRegex(embed.IdentityError, "symlink"):
            embed.write_secret_atomic(self.out, b"secret")
        self.assertEqual(target.read_text(encoding="ascii"), "keep")

    def test_rejects_output_that_is_an_input(self):
        self.inputs()
        with self.assertRaisesRegex(embed.IdentityError, "differ from"):
            embed.validate_output_not_input(self.key, (self.chain, self.key))

    def test_rejects_oversized_input_before_unbounded_read(self):
        self.chain.write_bytes(b" " * (embed.MAX_PEM_BYTES + 1))
        self.key.write_bytes(pem(b"EC PRIVATE KEY", sec1_key(self.scalar)))
        with self.assertRaisesRegex(embed.IdentityError, "input size limit"):
            embed.build_include(self.chain, self.key)

    def test_secret_output_is_atomically_written_with_private_permissions(self):
        self.inputs()
        generated = embed.build_include(self.chain, self.key)
        embed.write_secret_atomic(self.out, generated)
        self.assertTrue(self.out.is_file())
        if __import__("os").name != "nt":
            self.assertEqual(self.out.stat().st_mode & 0o777, 0o600)

    def test_generated_secret_is_confined_to_ignored_build_or_external_directory(self):
        repo_root = embed.REPO_ROOT
        self.assertEqual(
            embed.validate_output_path(repo_root / "build" / "identity.inc"),
            (repo_root / "build" / "identity.inc").resolve(),
        )
        with self.assertRaisesRegex(embed.IdentityError, "ignored build"):
            embed.validate_output_path(repo_root / "src" / "arm64" / "identity.inc")
        external = self.root / "identity.inc"
        self.assertEqual(embed.validate_output_path(external), external.resolve())

    def test_rejects_symlinked_build_allowlist_root(self):
        source = self.root / "src"
        source.mkdir()
        linked_build = self.root / "build-link"
        try:
            linked_build.symlink_to(source, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation is unavailable")
        with mock.patch.object(embed, "REPO_ROOT", self.root), \
             mock.patch.object(embed, "IGNORED_BUILD_ROOT", linked_build):
            with self.assertRaisesRegex(embed.IdentityError, "must not be a symlink"):
                embed.validate_output_path(linked_build / "identity.inc")

    def test_generated_include_assembles_for_aarch64(self):
        self.inputs()
        self.out.write_bytes(embed.build_include(self.chain, self.key))
        source = self.root / "include.S"
        output = self.root / "include.o"
        source.write_text('#include "identity.inc"\n', encoding="ascii")
        result = subprocess.run(
            [CLANG, "--target=aarch64-none-elf", "-c", "-x", "assembler-with-cpp",
             "-I", str(self.root), str(source), "-o", str(output)],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(output.is_file())


if __name__ == "__main__":
    unittest.main()
