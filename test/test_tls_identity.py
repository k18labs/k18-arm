import datetime
import os
import tempfile
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from tools.mkidentity import MAGIC, build_identity, write_private


class IdentityPackTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)
        self.key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        now = datetime.datetime(2025, 1, 1)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(self.key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]),
                           critical=False)
            .sign(self.key, hashes.SHA256())
        )
        self.key_path = self.root / "server.key"
        self.chain_path = self.root / "server.pem"
        self.key_path.write_bytes(self.key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        self.chain_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    def tearDown(self):
        self.directory.cleanup()

    def test_identity_layout_and_private_permissions(self):
        identity = build_identity(self.key_path, self.chain_path)
        self.assertEqual(identity[:8], MAGIC)
        self.assertEqual(int.from_bytes(identity[40:44], "big"), len(identity) - 44)
        self.assertNotEqual(identity[8:40], bytes(32))
        output = self.root / "IDENTITY.BIN"
        write_private(output, identity)
        self.assertEqual(output.read_bytes(), identity)
        if os.name != "nt":
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)

    def test_rejects_key_certificate_mismatch(self):
        other = ec.generate_private_key(ec.SECP256R1())
        bad_key = self.root / "wrong.key"
        bad_key.write_bytes(other.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        with self.assertRaisesRegex(ValueError, "does not match"):
            build_identity(bad_key, self.chain_path)

    def test_rejects_non_p256_key(self):
        other = ec.generate_private_key(ec.SECP384R1())
        bad_key = self.root / "wrong-curve.key"
        bad_key.write_bytes(other.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        with self.assertRaisesRegex(ValueError, "P-256"):
            build_identity(bad_key, self.chain_path)


if __name__ == "__main__":
    unittest.main()
