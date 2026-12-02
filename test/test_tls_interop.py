"""Certificate-verified TLS 1.3 interop with Python's OpenSSL-backed client."""

import ctypes
import datetime
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import ssl

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from tools.mkidentity import build_identity


ROOT = Path(__file__).resolve().parents[1]


def byte_array(data):
    return (ctypes.c_uint8 * len(data)).from_buffer_copy(data)


class TLSInteropTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        out = Path(cls.temp.name)
        cc = os.environ.get("HOST_CC", "clang")
        sources = [
            "test/tls_host_bridge.c", "src/tls/client_hello.c", "src/tls/key_schedule.c",
            "src/tls/record.c", "src/tls/server.c", "src/tls/stream.c",
            "src/crypto/hash.c", "src/crypto/aesgcm.c", "src/crypto/curves.c",
            "src/crypto/drbg.c",
        ]
        cls.library = out / "libk18_tls_test.so"
        subprocess.run([
            cc, "-shared", "-fPIC", "-DK18_AES_HOST_TEST", "-DK18_DRBG_HOST_TEST",
            "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-Iinclude",
            *sources, "-o", str(cls.library),
        ], cwd=ROOT, check=True)
        cls.lib = ctypes.CDLL(str(cls.library))
        cls.lib.k18_tls_init.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
                                         ctypes.POINTER(ctypes.c_uint8)]
        cls.lib.k18_tls_init.restype = ctypes.c_int
        cls.lib.k18_tls_feed.argtypes = [
            ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
            ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
        ]
        cls.lib.k18_tls_feed.restype = ctypes.c_int
        cls.lib.k18_tls_seal.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
                                         ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
                                         ctypes.POINTER(ctypes.c_size_t)]
        cls.lib.k18_tls_seal.restype = ctypes.c_int
        cls.lib.k18_tls_reset.argtypes = []
        cls.lib.k18_tls_reset.restype = None

    @classmethod
    def tearDownClass(cls):
        cls.lib.k18_tls_reset()
        cls.temp.cleanup()

    def setUp(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        now = datetime.datetime(2025, 1, 1)
        self.cert = (
            x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(self.key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]),
                           critical=False)
            .sign(self.key, hashes.SHA256())
        )
        self.cert_pem = self.cert.public_bytes(serialization.Encoding.PEM)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            key_path, cert_path = root / "key.pem", root / "cert.pem"
            key_path.write_bytes(self.key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()))
            cert_path.write_bytes(self.cert_pem)
            identity = build_identity(key_path, cert_path)
        seed = bytes([0x71]) + bytes(31)
        self.assertTrue(self.lib.k18_tls_init(byte_array(identity), len(identity),
                                              byte_array(seed)))

    def call_feed(self, data):
        flight = (ctypes.c_uint8 * 18000)()
        app = (ctypes.c_uint8 * 16385)()
        flight_len, app_len = ctypes.c_size_t(), ctypes.c_size_t()
        event = self.lib.k18_tls_feed(byte_array(data) if data else None, len(data),
                                      flight, len(flight), ctypes.byref(flight_len),
                                      app, len(app), ctypes.byref(app_len))
        return event, bytes(flight[:flight_len.value]), bytes(app[:app_len.value])

    def test_fragmented_client_hello_and_certificate_verified_fetch(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(cadata=self.cert_pem.decode())
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        client = context.wrap_bio(incoming, outgoing, server_side=False,
                                  server_hostname="localhost")
        with self.assertRaises(ssl.SSLWantReadError):
            client.do_handshake()
        hello = outgoing.read()
        event = 0
        flight = b""
        for offset in range(0, len(hello), 71):
            event, maybe_flight, _ = self.call_feed(hello[offset:offset + 71])
            if maybe_flight:
                flight = maybe_flight
        self.assertEqual(event, 1, "TLS server flight was not produced")
        self.assertTrue(flight)

        incoming.write(flight)
        client.do_handshake()
        client_finished = outgoing.read()
        events = []
        for offset in range(0, len(client_finished), 97):
            event, _, _ = self.call_feed(client_finished[offset:offset + 97])
            events.append(event)
        if event != 2:
            event, _, _ = self.call_feed(b"")
        self.assertEqual(event, 2, f"client Finished rejected (events {events})")

        request = b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n"
        client.write(request)
        app_wire = outgoing.read()
        event, _, application = 0, b"", b""
        for offset in range(0, len(app_wire), 59):
            event, _, part = self.call_feed(app_wire[offset:offset + 59])
            application += part
        self.assertEqual(event, 3, "application record was not delivered")
        self.assertEqual(application, request)

        response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
        record = (ctypes.c_uint8 * (len(response) + 22))()
        record_len = ctypes.c_size_t()
        self.assertTrue(self.lib.k18_tls_seal(byte_array(response), len(response),
                                              record, len(record), ctypes.byref(record_len)))
        incoming.write(bytes(record[:record_len.value]))
        self.assertEqual(client.read(4096), response)


if __name__ == "__main__":
    unittest.main()
