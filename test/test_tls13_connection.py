# SPDX-License-Identifier: Apache-2.0
# Modified by K18 ARM contributors in 2026.
"""Wire-level known answers for the transport-free AArch64 TLS server."""
from datetime import datetime, timezone
import hashlib
import hmac
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from tools import embed_tls_identity

ROOT = Path(__file__).resolve().parents[1]
SERVER_RANDOM = bytes(range(32))
SERVER_PRIVATE = bytes(range(32, 64))
CLIENT = x25519.X25519PrivateKey.from_private_bytes(bytes(range(64, 96)))
SESSION = b"session"
CCS = bytes.fromhex("140303000101")
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
ZERO = bytes(32)
FULL_RECORD = bytes(range(256)) * 64


def vector(data, width=2):
    return len(data).to_bytes(width, "big") + data


def handshake(kind, data):
    return bytes([kind]) + vector(data, 3)


def record(data, version=b"\x03\x03"):
    return b"\x16" + version + vector(data)


def ext(kind, data):
    return kind.to_bytes(2, "big") + vector(data)


def client_hello(share, padding=b"", random=bytes(range(96, 128)), modes=b"\x01\x01", move_share=False):
    versions_groups = ext(43, b"\x02\x03\x04") + ext(10, vector(b"\x00\x1d"))
    signatures = ext(13, vector(b"\x04\x03"))
    shares = b"" if share is None else ext(51, vector(share))
    ordered = shares + signatures if move_share else signatures + shares
    extensions = versions_groups + ordered + ext(21, padding) + ext(45, modes)
    fields = b"\x03\x03" + random + vector(SESSION, 1) + vector(b"\x13\x01") + b"\x01\0"
    return handshake(1, fields + vector(extensions))


def server_hello(random, share):
    extensions = ext(43, b"\x03\x04") + ext(51, b"\0\x1d" + share)
    return handshake(2, b"\x03\x03" + random + vector(SESSION, 1) + b"\x13\x01\0" + vector(extensions))


def sha(data):
    return hashlib.sha256(data).digest()


def mac(key, data):
    return hmac.digest(key, data, "sha256")


def expand(secret, label, context=b"", length=32):
    info = length.to_bytes(2, "big") + vector(b"tls13 " + label, 1) + vector(context, 1)
    return mac(secret, info + b"\x01")[:length]


def seal(secret, seq, data, kind=22):
    key = expand(secret, b"key", length=16)
    iv = int.from_bytes(expand(secret, b"iv", length=12), "big")
    header = b"\x17\x03\x03" + (len(data)+17).to_bytes(2, "big")
    return header + AESGCM(key).encrypt((iv ^ seq).to_bytes(12, "big"), data + bytes([kind]), header)


def make_cert():
    key = ec.derive_private_key(7, ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "connection.test")])
    # Force the Certificate handshake message across the 16384-byte fragment boundary.
    padding = x509.UnrecognizedExtension(x509.ObjectIdentifier("1.2.3.4"), bytes(16500))
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(datetime(2025, 1, 1, tzinfo=timezone.utc))
            .not_valid_after(datetime(2035, 1, 1, tzinfo=timezone.utc))
            .add_extension(padding, critical=False).sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.DER)


def reference(prefix, server, certificate, *, edge_cases=False, api_http_request=None,
              api_http_response=None):
    """Compute each transcript boundary and both traffic epochs independently."""
    trace = prefix + server
    server_key = x25519.X25519PrivateKey.from_private_bytes(SERVER_PRIVATE)
    handshake_secret = mac(expand(mac(ZERO, ZERO), b"derived", sha(b"")),
                           CLIENT.exchange(server_key.public_key()))
    rx = expand(handshake_secret, b"c hs traffic", sha(trace))
    tx = expand(handshake_secret, b"s hs traffic", sha(trace))
    identity = handshake(8, bytes(2)) + handshake(11, b"\0" + vector(vector(certificate, 3) + bytes(2), 3))
    signed = b" " * 64 + b"TLS 1.3, server CertificateVerify\0" + sha(trace + identity)
    # The model's RNG supplies nonce 37 only to this fixture's P-256 signer.
    order = embed_tls_identity.P256_N
    r = ec.derive_private_key(37, ec.SECP256R1()).public_key().public_numbers().x % order
    s = ((int.from_bytes(sha(signed), "big") + 7*r) * pow(37, -1, order)) % order
    der = utils.encode_dss_signature(r, s)
    ec.derive_private_key(7, ec.SECP256R1()).public_key().verify(der, signed, ec.ECDSA(hashes.SHA256()))
    flight = identity + handshake(15, b"\x04\x03" + vector(der))
    flight += handshake(20, mac(expand(tx, b"finished"), sha(trace + flight)))
    final_hash = sha(trace + flight)
    finished = handshake(20, mac(expand(rx, b"finished"), final_hash))
    master = mac(expand(handshake_secret, b"derived", sha(b"")), ZERO)
    app_rx = expand(master, b"c ap traffic", final_hash)
    app_tx = expand(master, b"s ap traffic", final_hash)
    records = {
        "flight": b"".join(seal(tx, seq, flight[i:i+16384]) for seq, i in enumerate(range(0, len(flight), 16384))),
        "finished": seal(rx, 0, finished),
        "fin_a": seal(rx, 0, finished[:11]), "fin_b": seal(rx, 1, finished[11:]),
        "bad_finished": seal(rx, 0, finished[:-1] + bytes([finished[-1] ^ 1])),
        "duplicate": seal(rx, 0, finished * 2), "early_app": seal(rx, 0, b"", 23),
        "app_in": seal(app_rx, 0, b"request", 23), "app_out": seal(app_tx, 0, b"response", 23),
        "close": seal(app_rx, 0, b"\x01\x00", 21), "shutdown": seal(app_tx, 0, b"\x01\x00", 21), "repeated": seal(app_rx, 0, finished),
        "hash": final_hash,
        # Test-only deterministic signer output for faster end-to-end models.
        "sign_raw": r.to_bytes(32, "big") + s.to_bytes(32, "big"),
    }

    if api_http_request is not None:
        # Two independently sealed records split the HTTP request across an
        # application-data boundary. Sequence numbers continue after Finished.
        split = max(1, len(api_http_request) // 2)
        records["api_http_a"] = seal(app_rx, 0, api_http_request[:split], 23)
        records["api_http_b"] = seal(app_rx, 1, api_http_request[split:], 23)
        records["api_http_close"] = seal(app_rx, 2, b"\x01\x00", 21)
        records["api_http_unexpected"] = seal(app_rx, 2, handshake(1, b"x"), 22)
    if api_http_response is not None:
        records["api_http_response"] = seal(app_tx, 0, api_http_response, 23)

    if edge_cases:
        last = (1 << 20) - 1
        records.update({
            "hs_cancel": seal(rx, 0, b"\x01\x5a", 21), "hs_close1": seal(rx, 1, b"\x01\0", 21),
            "cancel": seal(app_rx, 0, b"\x01\x5a", 21), "close1": seal(app_rx, 1, b"\x01\0", 21),
            "shutdown1": seal(app_tx, 1, b"\x01\0", 21),
            "fatal": seal(app_rx, 0, b"\x01\x28", 21), "unknown": seal(app_rx, 0, b"\x01\xff", 21),
            "short_alert": seal(app_rx, 0, b"\x01", 21),
            "in_last": seal(app_rx, last, b"request", 23), "out_last": seal(app_tx, last, b"response", 23),
            "full_in": seal(app_rx, 0, FULL_RECORD, 23), "full_out": seal(app_tx, 0, FULL_RECORD, 23),
        })
    return records


def fixture(directory, *, api_http_request=None, api_http_response=None):
    cert = make_cert()
    (directory / "conn_identity.inc").write_bytes(embed_tls_identity.encode_include([cert], 7))
    share = b"\0\x1d" + vector(CLIENT.public_key().public_bytes_raw())
    direct = client_hello(share, bytes(3))
    initial = client_hello(b"", bytes(7))
    hrr = server_hello(HRR_RANDOM, b"")
    public = x25519.X25519PrivateKey.from_private_bytes(SERVER_PRIVATE).public_key().public_bytes_raw()
    hello = server_hello(SERVER_RANDOM, vector(public))
    values = {
        "full_record": FULL_RECORD, "ccs": CCS, "response": b"response", "request": b"request",
        "plain_cancel": bytes.fromhex("1503030002015a"), "plain_close": bytes.fromhex("15030300020100"),
        "plain_fatal": bytes.fromhex("15030300020228"), "plain_short": bytes.fromhex("150303000101"),
        "plain_bad_len": bytes.fromhex("15030300030100"),
        "ch": record(direct), "ch_a": record(direct[:3], b"\x03\x01"), "ch_b": record(direct[3:]),
        "moved_share": record(client_hello(share, move_share=True)),
        "empty_share": record(client_hello(b"")), "omitted_share": record(client_hello(None)),
        "initial": record(initial), "retry": record(hrr) + CCS,
        "changed": record(client_hello(share, random=ZERO)), "low_order": record(client_hello(b"\0\x1d" + vector(ZERO))),
        "extra_shares": record(client_hello(share + b"\0\x17" + vector(b"extra"))),
        "bad_modes": record(client_hello(share, modes=b"\x02\x01")),
        "bad_padding": record(client_hello(share, b"\x01")), "bad_frame": record(direct)[:-1],
    }
    if api_http_request is not None:
        values["api_http_plain_request"] = api_http_request
    if api_http_response is not None:
        values["api_http_plain_response"] = api_http_response
    for tag, prefix, compat in (("direct", direct, CCS), ("retried", handshake(254, sha(initial)) + hrr + direct, b"")):
        parts = reference(prefix, hello, cert, edge_cases=(tag == "direct"),
                          api_http_request=api_http_request if tag == "direct" else None,
                          api_http_response=api_http_response if tag == "direct" else None)
        parts["flight"] = record(hello) + compat + parts["flight"]
        parts["bad_tag"] = parts["finished"][:-1] + bytes([parts["finished"][-1] ^ 1])
        for name, data in parts.items():
            values[tag + "_" + name] = data
    empty = reference(handshake(254, sha(client_hello(b""))) + hrr + direct, hello, cert)
    values["empty_flight"] = record(hello) + empty["flight"]
    values["empty_finished"] = empty["finished"]
    output = []
    for label, data in values.items():
        output.extend([f".equ {label}_len,{len(data)}", f"{label}:"])
        for i in range(0, len(data), 32):
            output.append(".byte " + ",".join(map(str, data[i:i+32])))
    (directory / "conn_vectors.inc").write_text("\n".join(output) + "\n", encoding="ascii")


class TLSConnectionTests(unittest.TestCase):
    def test_record_state_machine(self):
        with tempfile.TemporaryDirectory() as temp:
            fixture(Path(temp))
            prefix = ["wsl", "--cd", str(ROOT), "-e"] if os.name == "nt" else []
            directory = subprocess.check_output([*prefix, "wslpath", "-a", temp], text=True).strip() if prefix else temp
            image = f"{directory}/connection.elf"
            modules = ("tls13_connection tls13_parse tls13_transcript tls13_server tls13_schedule "
                       "tls13_hkdf_label tls13_application_keys tls13_flight tls13_finished "
                       "tls13_record tls13_record_aead hmac_hkdf sha256 aes_gcm x25519 p256 ecdsa_der").split()
            build = [*shlex.split(os.environ.get("CLANG", "clang")), "--target=aarch64-none-elf",
                     "-fuse-ld=lld", "-nostdlib", "-Wl,--build-id=none", "-Wl,-T,test/tls13_hkdf_model.ld",
                     "-Isrc/arm64", "-I", directory, *(f"src/arm64/{module}.S" for module in modules),
                     "test/tls13_connection_model.S", "-o", image]
            run = [os.environ.get("QEMU", "qemu-system-aarch64"), "-machine", "virt", "-cpu", "cortex-a57",
                   "-m", "128M", "-nographic", "-semihosting-config", "enable=on,target=native",
                   "-device", f"loader,file={image},cpu-num=0"]
            for command in (build, run):
                result = subprocess.run(prefix + command, cwd=ROOT, capture_output=True, text=True, timeout=90)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("TLS13_CONNECTION_MODEL_PASS", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
