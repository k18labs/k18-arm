#!/usr/bin/env python3
"""Pack a P-256 private key and TLS Certificate body into bounded IDENTITY.BIN."""

import argparse
import os
from pathlib import Path
import re
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

MAGIC = b"K18ID1\0\0"
MAX_CERTIFICATES = 8
MAX_CERT_BODY = 8192


def load_certificates(path: Path):
    pem = path.read_bytes()
    blocks = re.findall(
        b"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pem, re.S
    )
    if not blocks:
        raise ValueError("certificate chain file has no PEM certificates")
    if len(blocks) > MAX_CERTIFICATES:
        raise ValueError(f"certificate chain exceeds {MAX_CERTIFICATES} certificates")
    return [x509.load_pem_x509_certificate(block) for block in blocks]


def build_identity(key_path: Path, chain_path: Path) -> bytes:
    key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        raise ValueError("server key must be an unencrypted P-256 private key")
    certificates = load_certificates(chain_path)
    leaf_key = certificates[0].public_key()
    if not isinstance(leaf_key, ec.EllipticCurvePublicKey) or leaf_key.curve.name != "secp256r1":
        raise ValueError("leaf certificate must contain a P-256 public key")
    if key.public_key().public_numbers() != leaf_key.public_numbers():
        raise ValueError("server key does not match the leaf certificate")

    entries = bytearray()
    for cert in certificates:
        der = cert.public_bytes(serialization.Encoding.DER)
        if not der or len(der) > 0xFFFFFF:
            raise ValueError("certificate DER length is invalid")
        entries += len(der).to_bytes(3, "big") + der + b"\0\0"
    body = b"\0" + len(entries).to_bytes(3, "big") + entries
    if len(body) > MAX_CERT_BODY:
        raise ValueError(f"TLS certificate body is {len(body)} bytes; maximum is {MAX_CERT_BODY}")
    scalar = key.private_numbers().private_value.to_bytes(32, "big")
    return MAGIC + scalar + len(body).to_bytes(4, "big") + body


def write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        else:
            os.chmod(temporary, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--key", required=True, type=Path)
    parser.add_argument("--chain", required=True, type=Path,
                        help="PEM chain ordered leaf first, then intermediates")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        identity = build_identity(args.key, args.chain)
        write_private(args.output, identity)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(f"IDENTITY.BIN: {len(identity)} bytes (private file, mode 0600)")


if __name__ == "__main__":
    main()
