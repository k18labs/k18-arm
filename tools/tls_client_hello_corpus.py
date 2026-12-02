#!/usr/bin/env python3
"""Create deterministic TLS ClientHello seeds for the host fuzz harness."""

from __future__ import annotations

import argparse
from pathlib import Path
import struct


def extension(kind: int, value: bytes) -> bytes:
    return struct.pack("!HH", kind, len(value)) + value


def client_hello(extensions: list[bytes], *, cipher_suites: bytes = b"\x13\x01",
                 legacy_version: bytes = b"\x03\x03", session_id: bytes = b"") -> bytes:
    body = (legacy_version + bytes(range(32)) + bytes([len(session_id)]) + session_id +
            struct.pack("!H", len(cipher_suites)) + cipher_suites + b"\x01\x00")
    ext_bytes = b"".join(extensions)
    body += struct.pack("!H", len(ext_bytes)) + ext_bytes
    return b"\x01" + len(body).to_bytes(3, "big") + body


def valid_hello() -> bytes:
    return client_hello([
        extension(43, b"\x02\x03\x04"),
        extension(10, b"\x00\x02\x00\x1d"),
        extension(13, b"\x00\x02\x04\x03"),
        extension(51, b"\x00\x24\x00\x1d\x00\x20" + bytes(range(32))),
    ])


def corpus() -> dict[str, bytes]:
    good = valid_hello()
    result = {"valid-minimal": good, "empty": b""}
    for cut in (1, 3, 4, 5, 35, len(good) - 1):
        result[f"truncated-{cut}"] = good[:cut]

    def altered(name: str, offset: int, value: int) -> None:
        data = bytearray(good)
        data[offset] = value
        result[name] = bytes(data)

    altered("wrong-handshake-type", 0, 2)
    altered("declared-length-short", 3, good[3] - 1)
    altered("declared-length-long", 3, good[3] + 1)
    altered("legacy-version", 4, 0x03)
    altered("session-id-length-overrun", 38, 0xff)
    altered("compression-length-zero", 43, 0)

    # Duplicate extension, a truncated extension header, and a declared
    # extension length larger than the remaining ClientHello bytes.
    ext_list = [extension(43, b"\x02\x03\x04"),
                extension(43, b"\x02\x03\x04")]
    result["duplicate-extension"] = client_hello(ext_list)
    result["truncated-extension-header"] = client_hello([b"\x00\x2b\x00"])
    result["extension-length-overrun"] = client_hello([b"\x00\x2b\xff\xff"])

    # Nested vector length and key-share consistency errors.
    result["supported-versions-length-overrun"] = client_hello([
        extension(43, b"\x04\x03\x04"), extension(10, b"\x00\x02\x00\x1d"),
        extension(13, b"\x00\x02\x04\x03"),
    ])
    result["key-share-length-overrun"] = client_hello([
        extension(43, b"\x02\x03\x04"), extension(10, b"\x00\x02\x00\x1d"),
        extension(13, b"\x00\x02\x04\x03"), extension(51, b"\x00\x24\x00\x1d\x00\x20x"),
    ])
    result["duplicate-x25519-share"] = client_hello([
        extension(43, b"\x02\x03\x04"), extension(10, b"\x00\x02\x00\x1d"),
        extension(13, b"\x00\x02\x04\x03"),
        extension(51, b"\x00\x48" +
                  b"\x00\x1d\x00\x20" + bytes(32) +
                  b"\x00\x1d\x00\x20" + bytes(32)),
    ])
    result["too-many-extensions"] = client_hello(
        [extension(0x100 + i, b"") for i in range(129)] + [
            extension(43, b"\x02\x03\x04"), extension(10, b"\x00\x02\x00\x1d"),
            extension(13, b"\x00\x02\x04\x03"),
        ])
    result["oversized-session-id"] = client_hello(
        [extension(43, b"\x02\x03\x04"), extension(10, b"\x00\x02\x00\x1d"),
         extension(13, b"\x00\x02\x04\x03")], session_id=bytes(33))
    result["odd-cipher-vector"] = client_hello(
        [extension(43, b"\x02\x03\x04"), extension(10, b"\x00\x02\x00\x1d"),
         extension(13, b"\x00\x02\x04\x03")], cipher_suites=b"\x13\x01\x00")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    args.directory.mkdir(parents=True, exist_ok=True)
    for name, data in corpus().items():
        (args.directory / f"{name}.bin").write_bytes(data)
    print(f"wrote {len(corpus())} deterministic ClientHello seeds to {args.directory}")


if __name__ == "__main__":
    main()
