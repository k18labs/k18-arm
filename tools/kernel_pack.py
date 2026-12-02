#!/usr/bin/env python3
"""Pack/unpack K18 ARM kernels using a bounded raw-DEFLATE envelope.

The envelope is intentionally small and versioned so a matching freestanding
decoder can be added to the EFI loader without changing ELF validation.
"""

from __future__ import annotations

import argparse
import struct
import zlib
from pathlib import Path


MAGIC = b"K18Z"
VERSION = 1
HEADER = struct.Struct("<4sB3xII")  # magic, version, uncompressed length, CRC-32
MAX_KERNEL_SIZE = 64 * 1024 * 1024
MAX_PACKED_SIZE = 64 * 1024 * 1024


class PackError(ValueError):
    """Invalid or over-limit packed kernel."""


def pack(data: bytes) -> bytes:
    if not isinstance(data, bytes):
        raise TypeError("kernel must be bytes")
    if not data or len(data) > MAX_KERNEL_SIZE:
        raise PackError("kernel size is outside the supported range")

    compressor = zlib.compressobj(level=9, method=zlib.DEFLATED,
                                  wbits=-zlib.MAX_WBITS, memLevel=9,
                                  strategy=zlib.Z_DEFAULT_STRATEGY)
    compressed = compressor.compress(data) + compressor.flush(zlib.Z_FINISH)
    result = HEADER.pack(MAGIC, VERSION, len(data), zlib.crc32(data)) + compressed
    if len(result) > MAX_PACKED_SIZE:
        raise PackError("packed kernel exceeds the supported input limit")
    return result


def unpack(blob: bytes, *, max_output: int = MAX_KERNEL_SIZE) -> bytes:
    if not isinstance(blob, bytes):
        raise TypeError("packed kernel must be bytes")
    if len(blob) < HEADER.size + 1 or len(blob) > MAX_PACKED_SIZE:
        raise PackError("packed kernel size is outside the supported range")
    if not 0 <= max_output <= MAX_KERNEL_SIZE:
        raise ValueError("invalid output limit")

    magic, version, expected_size, expected_crc = HEADER.unpack_from(blob)
    if magic != MAGIC or version != VERSION:
        raise PackError("unknown kernel envelope")
    if expected_size == 0 or expected_size > max_output:
        raise PackError("declared kernel size exceeds the output limit")

    decoder = zlib.decompressobj(wbits=-zlib.MAX_WBITS)
    try:
        # One byte beyond the declaration detects expansion beyond the bound.
        data = decoder.decompress(blob[HEADER.size:], expected_size + 1)
        if len(data) > expected_size or decoder.unconsumed_tail:
            raise PackError("kernel expansion exceeds its declared size")
        data += decoder.flush(expected_size + 1 - len(data))
    except zlib.error as error:
        raise PackError("invalid DEFLATE stream") from error

    if len(data) != expected_size or not decoder.eof:
        raise PackError("truncated or incorrectly sized kernel stream")
    if decoder.unused_data or decoder.unconsumed_tail:
        raise PackError("trailing data in kernel stream")
    if zlib.crc32(data) != expected_crc:
        raise PackError("kernel checksum mismatch")
    return data


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("pack", "unpack"))
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    source = args.source.read_bytes()
    result = pack(source) if args.mode == "pack" else unpack(source)
    args.destination.write_bytes(result)
    print(f"{len(source)} -> {len(result)} bytes")


if __name__ == "__main__":
    main()
