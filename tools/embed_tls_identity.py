#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Validate local TLS PEM inputs and emit a deterministic AArch64 include.

The include contains the bounded TLS 1.3 EncryptedExtensions+Certificate flight
and the matching P-256 private scalar. Treat it as secret build output; do not
commit or publish it. This tool does not validate trust chains or certificate
dates: clients perform normal certificate-chain validation.
On POSIX the generated include is mode 0600. On Windows it inherits the
destination directory ACL, so use a private directory outside the source tree.
"""

import argparse
import base64
import binascii
from datetime import datetime
import os
from pathlib import Path
import re
import secrets
import sys
import tempfile


MAX_PEM_BYTES = 256 * 1024
MAX_CERT_BYTES = 32 * 1024
MAX_CERT_COUNT = 4
MAX_CHAIN_BYTES = 48 * 1024
MAX_OUTPUT_BYTES = 512 * 1024
REPO_ROOT = Path(__file__).resolve().parents[1]
IGNORED_BUILD_ROOT = REPO_ROOT / "build"

P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_A = P256_P - 3
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

OID_EC_PUBLIC_KEY = bytes.fromhex("2a8648ce3d0201")
OID_PRIME256V1 = bytes.fromhex("2a8648ce3d030107")


class IdentityError(ValueError):
    """Invalid or unsupported certificate/key input."""


def validate_output_path(path: Path):
    """Keep an accidental local secret out of tracked source directories."""
    # Refuse a symlink at the output itself before resolving it. The final
    # component is replaced atomically, so following one could otherwise hide
    # an accidental overwrite of an unrelated file.
    if path.is_symlink():
        raise IdentityError("output path must not be a symlink")
    resolved = path.resolve(strict=False)
    try:
        resolved.relative_to(REPO_ROOT)
    except ValueError:
        return resolved
    # Do not let a symlinked build/ directory turn this allowlist into a
    # path back into tracked source.
    if IGNORED_BUILD_ROOT.is_symlink():
        raise IdentityError("repository build/ directory must not be a symlink")
    build_root = IGNORED_BUILD_ROOT.resolve(strict=False)
    try:
        resolved.relative_to(build_root)
    except ValueError as error:
        raise IdentityError(
            "output inside the repository must be under ignored build/; use a private directory"
        ) from error
    return resolved


def validate_output_not_input(output: Path, inputs: tuple[Path, ...]) -> None:
    output_resolved = output.resolve(strict=False)
    if any(output_resolved == item.resolve(strict=True) for item in inputs):
        raise IdentityError("output path must differ from certificate and key inputs")


def _tlv(data: bytes, offset: int):
    """Read one strict, definite-length DER TLV and return (tag, body, end)."""
    if offset < 0 or offset + 2 > len(data):
        raise IdentityError("truncated DER tag or length")
    tag = data[offset]
    if tag & 0x1F == 0x1F:
        raise IdentityError("high-tag-number DER is unsupported")
    first = data[offset + 1]
    cursor = offset + 2
    if first < 0x80:
        length = first
    else:
        octets = first & 0x7F
        if octets == 0 or octets > 4 or cursor + octets > len(data):
            raise IdentityError("invalid DER length")
        if data[cursor] == 0:
            raise IdentityError("non-minimal DER length")
        length = int.from_bytes(data[cursor:cursor + octets], "big")
        if length < 0x80 or (octets > 1 and length < 1 << (8 * (octets - 1))):
            raise IdentityError("non-minimal DER length")
        cursor += octets
    end = cursor + length
    if end < cursor or end > len(data):
        raise IdentityError("DER value exceeds its enclosing span")
    return tag, data[cursor:end], end


def _one(data: bytes, expected_tag: int):
    tag, body, end = _tlv(data, 0)
    if tag != expected_tag or end != len(data):
        raise IdentityError("unexpected DER structure")
    return body


def _children(sequence: bytes):
    body = _one(sequence, 0x30)
    items = []
    offset = 0
    while offset < len(body):
        tag, value, end = _tlv(body, offset)
        if end <= offset:
            raise IdentityError("invalid DER child length")
        items.append((tag, value))
        offset = end
    if offset != len(body):
        raise IdentityError("invalid DER sequence")
    return items


def _integer(value: bytes, *, expected=None):
    if not value or value[0] & 0x80:
        raise IdentityError("invalid DER integer")
    if len(value) > 1 and value[0] == 0 and not (value[1] & 0x80):
        raise IdentityError("non-minimal DER integer")
    number = int.from_bytes(value, "big")
    if expected is not None and number != expected:
        raise IdentityError("unsupported key version")
    return number


def _algorithm(der: bytes):
    items = _children(der)
    if len(items) != 2 or items[0] != (0x06, OID_EC_PUBLIC_KEY) or items[1] != (0x06, OID_PRIME256V1):
        raise IdentityError("only ECDSA P-256 keys are supported")


def _point_valid(point: bytes):
    if len(point) != 65 or point[0] != 4:
        raise IdentityError("P-256 public key must use an uncompressed point")
    x = int.from_bytes(point[1:33], "big")
    y = int.from_bytes(point[33:65], "big")
    if x >= P256_P or y >= P256_P or (y * y - (x * x * x + P256_A * x + P256_B)) % P256_P:
        raise IdentityError("P-256 public point is invalid")
    return x, y


def _spki_point(der: bytes):
    items = _children(der)
    if len(items) != 2 or items[0][0] != 0x30 or items[1][0] != 0x03:
        raise IdentityError("invalid SubjectPublicKeyInfo")
    _algorithm(_encode_tlv(0x30, items[0][1]))
    bits = items[1][1]
    if not bits or bits[0] != 0:
        raise IdentityError("invalid public-key bit string")
    point = bits[1:]
    _point_valid(point)
    return point


def _validate_spki(der: bytes):
    items = _children(der)
    if len(items) != 2 or items[0][0] != 0x30 or items[1][0] != 0x03:
        raise IdentityError("invalid SubjectPublicKeyInfo")
    algorithm = _children(_encode_tlv(0x30, items[0][1]))
    if not algorithm or algorithm[0][0] != 0x06 or not algorithm[0][1]:
        raise IdentityError("invalid SubjectPublicKeyInfo algorithm")
    bits = items[1][1]
    if not bits or bits[0] > 7:
        raise IdentityError("invalid public-key bit string")
    if bits[0] and (len(bits) < 2 or (bits[-1] & ((1 << bits[0]) - 1))):
        raise IdentityError("invalid unused bits in public-key bit string")


def _encode_tlv(tag: int, body: bytes):
    size = len(body)
    if size < 0x80:
        head = bytes((tag, size))
    else:
        encoded = size.to_bytes((size.bit_length() + 7) // 8, "big")
        head = bytes((tag, 0x80 | len(encoded))) + encoded
    return head + body


def _certificate_spki(der: bytes):
    if not der or len(der) > MAX_CERT_BYTES:
        raise IdentityError("certificate is empty or exceeds the size limit")
    cert = _children(der)
    if len(cert) != 3 or cert[0][0] != 0x30 or cert[1][0] != 0x30 or cert[2][0] != 0x03:
        raise IdentityError("invalid X.509 certificate envelope")
    if len(cert[2][1]) < 2 or cert[2][1][0] != 0:
        raise IdentityError("invalid X.509 signature bit string")
    tbs = _children(_encode_tlv(0x30, cert[0][1]))
    # TBSCertificate: optional [0] version, serial, signature, issuer,
    # validity, subject, SubjectPublicKeyInfo.
    pos = 1 if tbs and tbs[0][0] == 0xA0 else 0
    if pos:
        version = _children(_encode_tlv(0x30, tbs[0][1]))
        if len(version) != 1 or version[0][0] != 0x02 or _integer(version[0][1]) not in (0, 1, 2):
            raise IdentityError("invalid TBSCertificate version")
    spki_index = pos + 5
    if len(tbs) <= spki_index or any(tbs[i][0] != 0x30 for i in range(pos + 1, spki_index + 1)):
        raise IdentityError("invalid TBSCertificate fields")
    if tbs[pos][0] != 0x02 or tbs[pos + 1][0] != 0x30:
        raise IdentityError("invalid TBSCertificate serial/signature")
    serial = _integer(tbs[pos][1])
    if serial == 0 or len(tbs[pos][1]) > 20:
        raise IdentityError("invalid TBSCertificate serial number")
    _validate_algorithm(_encode_tlv(0x30, tbs[pos + 1][1]))
    if cert[1][1] != tbs[pos + 1][1]:
        raise IdentityError("certificate signature algorithms do not match")
    if tbs[pos + 2][0] != 0x30 or tbs[pos + 3][0] != 0x30:
        raise IdentityError("invalid TBSCertificate issuer or validity")
    validity = _children(_encode_tlv(0x30, tbs[pos + 3][1]))
    if len(validity) != 2 or any(tag not in (0x17, 0x18) or not value for tag, value in validity):
        raise IdentityError("invalid TBSCertificate validity")
    for tag, value in validity:
        try:
            text = value.decode("ascii")
            if tag == 0x17 and len(text) == 13 and text.endswith("Z"):
                datetime.strptime(text, "%y%m%d%H%M%SZ")
            elif tag == 0x18 and len(text) == 15 and text.endswith("Z"):
                datetime.strptime(text, "%Y%m%d%H%M%SZ")
            else:
                raise ValueError
        except (UnicodeDecodeError, ValueError) as error:
            raise IdentityError("invalid TBSCertificate time value") from error
    if tbs[pos + 4][0] != 0x30:
        raise IdentityError("invalid TBSCertificate subject")
    spki = _encode_tlv(0x30, tbs[spki_index][1])
    _validate_spki(spki)
    return spki


def _validate_algorithm(der: bytes):
    items = _children(der)
    if not items or items[0][0] != 0x06 or not items[0][1]:
        raise IdentityError("invalid certificate signature algorithm")
    if len(items) > 2:
        raise IdentityError("invalid certificate signature algorithm fields")


def _point_add(left, right):
    if left is None:
        return right
    if right is None:
        return left
    x1, y1 = left
    x2, y2 = right
    if x1 == x2 and (y1 + y2) % P256_P == 0:
        return None
    if left == right:
        if y1 == 0:
            return None
        slope = (3 * x1 * x1 + P256_A) * pow(2 * y1, -1, P256_P) % P256_P
    else:
        slope = (y2 - y1) * pow((x2 - x1) % P256_P, -1, P256_P) % P256_P
    x3 = (slope * slope - x1 - x2) % P256_P
    return x3, (slope * (x1 - x3) - y1) % P256_P


def _public_point(scalar: int):
    result = None
    point = (P256_GX, P256_GY)
    while scalar:
        if scalar & 1:
            result = _point_add(result, point)
        point = _point_add(point, point)
        scalar >>= 1
    if result is None:
        raise IdentityError("private scalar produces the point at infinity")
    return b"\x04" + result[0].to_bytes(32, "big") + result[1].to_bytes(32, "big")


def _parse_private_key(der: bytes):
    top = _children(der)
    if len(top) == 3 and top[0][0] == 0x02 and top[1][0] == 0x30 and top[2][0] == 0x04:
        _integer(top[0][1], expected=0)
        _algorithm(_encode_tlv(0x30, top[1][1]))
        inner = top[2][1]
        sec1_has_outer_curve = True
    elif len(top) >= 2 and top[0][0] == 0x02 and top[1][0] == 0x04:
        _integer(top[0][1], expected=1)
        inner = der
        sec1_has_outer_curve = False
    else:
        raise IdentityError("private key must be unencrypted PKCS#8 or SEC1 EC PRIVATE KEY")
    ec = _children(inner)
    if len(ec) < 2 or ec[0][0] != 0x02 or ec[1][0] != 0x04:
        raise IdentityError("invalid SEC1 EC private key")
    _integer(ec[0][1], expected=1)
    scalar_bytes = ec[1][1]
    if len(scalar_bytes) != 32:
        raise IdentityError("P-256 private scalar must be exactly 32 bytes")
    scalar = int.from_bytes(scalar_bytes, "big")
    if not 1 <= scalar < P256_N:
        raise IdentityError("P-256 private scalar is out of range")
    curve_seen = sec1_has_outer_curve
    for tag, value in ec[2:]:
        if tag == 0xA0:
            oid_tag, oid, end = _tlv(value, 0)
            if oid_tag != 0x06 or end != len(value) or oid != OID_PRIME256V1:
                raise IdentityError("only P-256 EC parameters are supported")
            curve_seen = True
        elif tag == 0xA1:
            bit_tag, bits, end = _tlv(value, 0)
            if bit_tag != 0x03 or end != len(value) or not bits or bits[0] != 0:
                raise IdentityError("invalid SEC1 public key")
            if bits[1:] != _public_point(scalar):
                raise IdentityError("SEC1 public key does not match private scalar")
        else:
            raise IdentityError("unsupported SEC1 private-key field")
    if not curve_seen:
        raise IdentityError("SEC1 private key is missing P-256 parameters")
    return scalar


def _pem_certificates(data: bytes):
    if not data or len(data) > MAX_PEM_BYTES:
        raise IdentityError("certificate PEM is empty or exceeds the size limit")
    begin = b"-----BEGIN CERTIFICATE-----"
    endmark = b"-----END CERTIFICATE-----"
    certificates = []
    cursor = 0
    while cursor < len(data):
        while cursor < len(data) and data[cursor] in b" \t\r\n":
            cursor += 1
        if cursor == len(data):
            break
        if not data.startswith(begin, cursor):
            raise IdentityError("certificate bundle contains unexpected PEM data")
        cursor += len(begin)
        stop = data.find(endmark, cursor)
        if stop < 0:
            raise IdentityError("unterminated certificate PEM block")
        body = data[cursor:stop]
        if any(byte not in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/= \t\r\n" for byte in body):
            raise IdentityError("invalid base64 in certificate PEM")
        encoded = b"".join(body.split())
        try:
            der = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError) as error:
            raise IdentityError("invalid certificate PEM base64") from error
        if not der or len(der) > MAX_CERT_BYTES:
            raise IdentityError("certificate is empty or exceeds the size limit")
        _certificate_spki(der)
        certificates.append(der)
        if len(certificates) > MAX_CERT_COUNT:
            raise IdentityError("certificate chain exceeds four certificates")
        cursor = stop + len(endmark)
    if not certificates:
        raise IdentityError("certificate bundle has no certificates")
    if sum(map(len, certificates)) > MAX_CHAIN_BYTES:
        raise IdentityError("certificate chain exceeds the total size limit")
    return certificates


def _pem_private_key(data: bytes):
    if not data or len(data) > MAX_PEM_BYTES:
        raise IdentityError("private-key PEM is empty or exceeds the size limit")
    # Parse delimiters with bounded searches. Avoid overlapping regex
    # whitespace quantifiers, which can backtrack quadratically on bad input.
    prefix = data.lstrip(b" \t\r\n")
    labels = ((b"PRIVATE KEY", b"-----BEGIN PRIVATE KEY-----", b"-----END PRIVATE KEY-----"),
              (b"EC PRIVATE KEY", b"-----BEGIN EC PRIVATE KEY-----", b"-----END EC PRIVATE KEY-----"))
    selected = next((item for item in labels if prefix.startswith(item[1])), None)
    if selected is None:
        raise IdentityError("private key must be an unencrypted PRIVATE KEY or EC PRIVATE KEY PEM")
    _, begin, endmark = selected
    body_start = len(data) - len(prefix) + len(begin)
    stop = data.find(endmark, body_start)
    if stop < 0 or data[stop + len(endmark):].strip(b" \t\r\n"):
        raise IdentityError("private key must be an unencrypted PRIVATE KEY or EC PRIVATE KEY PEM")
    body = data[body_start:stop]
    if any(byte not in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/= \t\r\n" for byte in body):
        raise IdentityError("invalid private-key PEM base64")
    try:
        der = base64.b64decode(b"".join(body.split()), validate=True)
    except (binascii.Error, ValueError) as error:
        raise IdentityError("invalid private-key PEM base64") from error
    scalar = _parse_private_key(der)
    return scalar


def _byte_directive(name: str, data: bytes):
    lines = [f"{name}:"]
    for offset in range(0, len(data), 16):
        chunk = data[offset:offset + 16]
        lines.append("    .byte " + ",".join(f"0x{value:02x}" for value in chunk))
    return "\n".join(lines)


def encode_include(certificates, scalar):
    """Encode the fixed handshake certificate flight and signer scalar."""
    entries = bytearray()
    for cert in certificates:
        entries.extend(len(cert).to_bytes(3, "big"))
        entries.extend(cert)
        entries.extend(b"\x00\x00")  # per-certificate extensions
    cert_body = b"\x00" + len(entries).to_bytes(3, "big") + entries
    cert_message = b"\x0b" + len(cert_body).to_bytes(3, "big") + cert_body
    # EncryptedExtensions with an empty extension vector followed by Certificate.
    flight = b"\x08\x00\x00\x02\x00\x00" + cert_message
    scalar_bytes = scalar.to_bytes(32, "big")
    out = [
        "// SPDX-License-Identifier: Apache-2.0",
        "// Generated by tools/embed_tls_identity.py; contains private key material.",
        "// Keep this local include out of source control and source releases.",
        f".equ K18_TLS_CERT_COUNT, {len(certificates)}",
        f".equ K18_TLS_CERT_CHAIN_BYTES, {sum(map(len, certificates))}",
        f".equ K18_TLS_EE_CERT_FLIGHT_BYTES, {len(flight)}",
        ".equ K18_TLS_PRIVATE_SCALAR_BYTES, 32",
        "// P-256 scalar bytes are big-endian for k18_p256_sign_hash.",
        ".section .rodata.tls_identity,\"a\"",
        ".balign 16",
        ".global k18_tls_ee_cert_flight",
        ".global k18_tls_ee_cert_flight_end",
        "k18_tls_ee_cert_flight:",
        _byte_directive("", flight).replace(":\n", "\n", 1),
        "k18_tls_ee_cert_flight_end:",
        ".balign 16",
        ".global k18_tls_p256_private_scalar_be",
        "k18_tls_p256_private_scalar_be:",
        _byte_directive("", scalar_bytes).replace(":\n", "\n", 1),
        ".global k18_tls_p256_private_scalar_be_end",
        "k18_tls_p256_private_scalar_be_end:",
        "",
    ]
    text = "\n".join(out).encode("ascii")
    if len(text) > MAX_OUTPUT_BYTES:
        raise IdentityError("generated assembly include exceeds the output size limit")
    return text


def build_include(chain_path: Path, key_path: Path):
    def read_limited(path):
        with path.open("rb") as stream:
            data = stream.read(MAX_PEM_BYTES + 1)
        if len(data) > MAX_PEM_BYTES:
            raise IdentityError(f"{path.name} exceeds the input size limit")
        return data

    chain_bytes = read_limited(chain_path)
    key_bytes = read_limited(key_path)
    certificates = _pem_certificates(chain_bytes)
    scalar = _pem_private_key(key_bytes)
    leaf_point = _spki_point(_certificate_spki(certificates[0]))
    if not secrets.compare_digest(_public_point(scalar), leaf_point):
        raise IdentityError("private key does not match the first certificate")
    return encode_include(certificates, scalar)


def write_secret_atomic(path: Path, content: bytes):
    if path.is_symlink():
        raise IdentityError("output path must not be a symlink")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        if os.name != "nt":
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chain", required=True, type=Path, help="PEM leaf certificate followed by intermediates")
    parser.add_argument("--key", required=True, type=Path, help="unencrypted ECDSA P-256 private-key PEM")
    parser.add_argument(
        "--out", required=True, type=Path,
        help="local assembly include containing a private key (use ignored build/ or a private external directory)",
    )
    args = parser.parse_args(argv)
    try:
        output = validate_output_path(args.out)
        validate_output_not_input(output, (args.chain, args.key))
        content = build_include(args.chain, args.key)
        write_secret_atomic(output, content)
    except (OSError, IdentityError) as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    sys.exit(main())
