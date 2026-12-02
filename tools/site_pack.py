#!/usr/bin/env python3
"""Create a deterministic, bounded K18S static-site image."""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import stat
import struct
import sys
import zlib
from urllib.parse import quote

import brotli

MAGIC = b"K18S"
VERSION = 2
HEADER_SIZE = 60
SITE_LIMIT = 768 << 20
FILE_LIMIT = 128 << 20
RECORD_BYTES = 1418
NO_RESPONSE = 0xFFFF

MIME_TYPES = {
    ".html": "text/html; charset=utf-8", ".htm": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8", ".json": "application/json",
    ".txt": "text/plain; charset=utf-8", ".md": "text/plain; charset=utf-8",
    ".xml": "application/xml", ".svg": "image/svg+xml", ".png": "image/png",
    ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif",
    ".webp": "image/webp", ".avif": "image/avif", ".ico": "image/x-icon",
    ".woff2": "font/woff2", ".woff": "font/woff", ".ttf": "font/ttf",
    ".pdf": "application/pdf", ".wasm": "application/wasm",
    ".webmanifest": "application/manifest+json", ".mp4": "video/mp4",
    ".webm": "video/webm", ".mp3": "audio/mpeg", ".zip": "application/zip",
    ".gz": "application/gzip", ".br": "application/octet-stream",
}
ALREADY_COMPRESSED = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".woff", ".woff2",
    ".mp4", ".webm", ".mp3", ".zip", ".gz", ".br", ".zst", ".xz", ".bz2", ".7z",
}


class SiteError(ValueError):
    """The site input or output violates the format limits."""


def fnv1a(data: bytes) -> int:
    value = 0x811C9DC5
    for byte in data:
        value = ((value ^ byte) * 0x01000193) & 0xFFFFFFFF
    return value


def read_site(root: Path) -> list[tuple[str, bytes]]:
    """Read regular files while rejecting symlinks and files changed mid-read."""
    root = Path(os.path.abspath(root))
    try:
        root_stat = os.lstat(root)
    except OSError as error:
        raise SiteError(f"cannot inspect site root: {error.strerror}") from error
    if stat.S_ISLNK(root_stat.st_mode) or not stat.S_ISDIR(root_stat.st_mode):
        raise SiteError("site root must be a real directory, not a symlink")
    result: list[tuple[str, bytes]] = []
    total = 0

    def walk(directory: Path, parent: str = "") -> None:
        nonlocal total
        try:
            entries = sorted(directory.iterdir(), key=lambda item: item.name)
        except OSError as error:
            raise SiteError(f"cannot inspect {parent or '.'}: {error.strerror}") from error
        for path in entries:
            name = path.name
            if name in (".", ".."):
                continue
            if name.startswith(".") and name != ".well-known":
                continue
            rel = f"{parent}/{name}" if parent else name
            try:
                info = path.lstat()
            except OSError as error:
                raise SiteError(f"cannot inspect {rel}: {error.strerror}") from error
            if stat.S_ISLNK(info.st_mode):
                raise SiteError(f"{rel} must not be a symlink")
            if stat.S_ISDIR(info.st_mode):
                try:
                    opened = path.stat()
                except OSError as error:
                    raise SiteError(f"cannot open directory {rel}: {error.strerror}") from error
                if ((opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino) or
                        not stat.S_ISDIR(opened.st_mode)):
                    raise SiteError(f"{rel} changed while opening it")
                walk(path, rel)
            elif stat.S_ISREG(info.st_mode):
                try:
                    with path.open("rb") as handle:
                        opened = os.fstat(handle.fileno())
                        if ((opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino) or
                                not stat.S_ISREG(opened.st_mode) or opened.st_size > FILE_LIMIT):
                            raise SiteError(f"{rel} changed while opening it")
                        body = handle.read(FILE_LIMIT + 1)
                        after = os.fstat(handle.fileno())
                except OSError as error:
                    raise SiteError(f"cannot safely read {rel}: {error.strerror}") from error
                if (len(body) != opened.st_size or len(body) > FILE_LIMIT or
                        (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns) !=
                        (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)):
                    raise SiteError(f"{rel} changed while it was being read")
                total += len(body)
                if total > SITE_LIMIT:
                    raise SiteError(f"site contents exceed the {SITE_LIMIT}-byte limit")
                result.append((rel, body))
            else:
                raise SiteError(f"{rel} is not a regular file or directory")

    walk(root)
    return result


def _validate_header(header: str) -> bytes:
    if ":" not in header:
        raise SiteError("extra headers must use `Name: value` format")
    name, value = header.split(":", 1)
    if not name or any(not (c.isascii() and (c.isalnum() or c in "!#$%&'*+-.^_`|~")) for c in name):
        raise SiteError("invalid extra header name")
    value = value.strip()
    if any(not (c == "\t" or 0x20 <= ord(c) <= 0x7E) for c in value):
        raise SiteError("invalid extra header value")
    if name.lower() in {"content-length", "transfer-encoding", "connection", "content-encoding", "etag"}:
        raise SiteError(f"extra header may not override {name}")
    return f"{name}: {value}".encode("ascii")


def _gzip(data: bytes) -> bytes:
    # Fixed metadata avoids timestamps and host-specific OS bytes in gzip output.
    compressor = zlib.compressobj(9, zlib.DEFLATED, -zlib.MAX_WBITS, 9, zlib.Z_FIXED)
    deflate = compressor.compress(data) + compressor.flush(zlib.Z_FINISH)
    return (b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff" + deflate +
            struct.pack("<II", zlib.crc32(data), len(data) & 0xFFFFFFFF))


def _response(status: str, body: bytes, headers: list[bytes], *, close: bool = False,
              include_content_length: bool = True) -> tuple[bytes, int, bool]:
    if close:
        headers = headers + [b"Connection: close"]
    if include_content_length:
        headers = headers + [f"Content-Length: {len(body)}".encode("ascii")]
    head = b"\r\n".join([f"HTTP/1.1 {status}".encode("ascii"), *headers, b"", b""])
    return head + body, len(head), close


def _etag(head_without_tag: bytes, body: bytes) -> bytes:
    digest = hashlib.sha256(head_without_tag + body).hexdigest()[:16].encode("ascii")
    return b'"' + digest + b'"'


def _brotli(data: bytes) -> bytes:
    """Return deterministic Brotli output using the pinned build dependency."""
    return brotli.compress(data, mode=brotli.MODE_GENERIC, quality=11, lgwin=22)


def _path_record(path: bytes, indices: tuple[int, int, int, int, int, int]) -> bytes:
    if not path or len(path) > 0xFFFF or not path.startswith(b"/"):
        raise SiteError("invalid or oversized URL path")
    if any(byte < 0x21 or byte > 0x7e or byte in b"?#\\" for byte in path):
        raise SiteError("URL paths must be printable ASCII without query, fragment, or backslash")
    if len(indices) != 6 or any(index < 0 or index >= 0xFFFF
                                for index in indices if index != NO_RESPONSE):
        raise SiteError("site has too many response records")
    return struct.pack("<HHHHHHH", len(path), *indices) + path


def build_site(site_dir: Path, *, p80: str = "page", name: str = "",
               cache: int | None = 600, hsts: int | None = None,
               extra_headers: tuple[str, ...] = (), compress: bool = True) -> bytes:
    files = read_site(site_dir)
    extras = [_validate_header(header) for header in extra_headers]
    if cache is not None and not 0 <= cache <= 0x7FFFFFFF:
        raise SiteError("cache lifetime is outside the supported range")
    if hsts is not None and not 0 <= hsts <= 0x7FFFFFFF:
        raise SiteError("HSTS lifetime is outside the supported range")
    if p80 not in ("page", "redirect"):
        raise SiteError("port-80 mode must be `page` or `redirect`")
    if p80 == "redirect" and not _valid_host(name):
        raise SiteError("redirect mode requires a valid --name host")

    common = [b"Server: k18", b"X-Content-Type-Options: nosniff"]
    if cache is not None:
        common.append(f"Cache-Control: max-age={cache}".encode("ascii"))
    if hsts is not None:
        common.append(f"Strict-Transport-Security: max-age={hsts}".encode("ascii"))
    common.extend(extras)
    strict = [header for header in common if header.lower().startswith(b"strict-transport-security:")]
    kept = [header for header in common if not header.lower().startswith(b"cache-control:")]
    responses: list[tuple[bytes, int, bool]] = []
    response_dedupe: dict[tuple[bytes, int, bool], int] = {}

    def add(response: tuple[bytes, int, bool]) -> int:
        if response not in response_dedupe:
            if len(responses) >= 32767:
                raise SiteError("site contains more than 32,767 response records")
            response_dedupe[response] = len(responses)
            responses.append(response)
        return response_dedupe[response]

    paths: dict[bytes, tuple[int, int, int, int, int, int]] = {}
    root_front: tuple[str, bytes] | None = None
    not_found_file: tuple[str, bytes] | None = None
    packed_size = 0

    def page_response(status: str, body: bytes, content_type: str,
                      more: tuple[bytes, ...] = (), *, headers: list[bytes] | None = None,
                      close: bool = False) -> tuple[bytes, int, bool]:
        base_headers = headers if headers is not None else [
            b"Server: k18", b"Content-Type: " + content_type.encode("ascii"), *common, *more,
        ]
        return _response(status, body, base_headers, close=close)

    def add_file(url: bytes, rel: str, content_type: str, body: bytes) -> tuple[int, int, int, int]:
        ext = Path(rel).suffix.lower()
        variants: list[tuple[str | None, bytes]] = [(None, body)]
        if compress and ext not in ALREADY_COMPRESSED and len(body) >= 512:
            gz = _gzip(body)
            def wire_records(coding: str | None, packed: bytes) -> int:
                extra = ((b"Content-Encoding: " + coding.encode("ascii"),
                          b"Vary: Accept-Encoding") if coding else ())
                response, _, _ = page_response("200 OK", packed, content_type, extra)
                return (len(response) + RECORD_BYTES - 1) // RECORD_BYTES

            plain_records = wire_records(None, body)
            if 10 * len(gz) <= 9 * len(body) and wire_records("gzip", gz) < plain_records:
                variants.append(("gzip", gz))
            br = _brotli(body)
            if 10 * len(br) <= 9 * len(body) and len(br) < len(variants[-1][1]):
                variants.append(("br", br))

        made: dict[str | None, tuple[int, int]] = {}
        modified_indices: dict[str | None, int] = {}
        for coding, variant_body in variants:
            extra: tuple[bytes, ...] = ((b"Content-Encoding: " + coding.encode("ascii"),)
                                        if coding else ())
            if len(variants) > 1:
                extra += (b"Vary: Accept-Encoding",)
            plain_bytes, header_len, _ = page_response("200 OK", variant_body,
                                                       content_type, extra)
            tag = _etag(plain_bytes[:header_len], variant_body)
            ok_index = add(page_response("200 OK", variant_body, content_type,
                                         extra + (b"ETag: " + tag,)))
            not_modified_response = _response("304 Not Modified", b"",
                                               [b"ETag: " + tag, *common,
                                                *([b"Vary: Accept-Encoding"] if len(variants) > 1 else [])],
                                               include_content_length=False)
            made[coding] = (ok_index, header_len)
            modified_indices[coding] = add(not_modified_response)
        return (made[None][0], made.get("gzip", (NO_RESPONSE, 0))[0],
                made.get("br", (NO_RESPONSE, 0))[0], modified_indices[None],
                modified_indices.get("gzip", NO_RESPONSE), modified_indices.get("br", NO_RESPONSE))

    for rel, body in files:
        content_type = MIME_TYPES.get(Path(rel).suffix.lower(), "application/octet-stream")
        url = ("/" + quote(rel, safe="/~!$&'()*+,;=:@-._")).encode("ascii")
        indices = add_file(url, rel, content_type, body)
        paths[url] = indices
        packed_size += len(body)
        if rel == "index.html":
            root_front = (content_type, body)
        if rel == "404.html":
            not_found_file = (content_type, body)
        if Path(rel).name == "index.html":
            folder = url[:-len(b"index.html")]
            paths[folder] = indices
            if folder != b"/":
                redirect = _response("301 Moved Permanently", b"",
                                     [b"Server: k18", b"Location: " + folder, *strict])
                paths.setdefault(folder[:-1], (add(redirect), NO_RESPONSE, NO_RESPONSE,
                                                NO_RESPONSE, NO_RESPONSE, NO_RESPONSE))

    # Error responses are immutable records too, so runtime parsing only needs pointers.
    if not_found_file:
        content_type, body = not_found_file
        not_found_idx = add(page_response("404 Not Found", body, content_type,
                                          headers=[b"Server: k18",
                                                    b"Content-Type: " + content_type.encode("ascii"),
                                                    *kept]))
    else:
        body = b"404 Not Found\n"
        not_found_idx = add(page_response("404 Not Found", body, "text/plain; charset=utf-8"))
    method_idx = add(_response("405 Method Not Allowed", b"", [
        b"Server: k18", b"Allow: GET, HEAD", *strict,
    ], close=True))
    bad_request_idx = add(_response("400 Bad Request", b"", [b"Server: k18", *strict], close=True))
    not_acceptable_idx = add(_response("406 Not Acceptable", b"", [
        b"Server: k18", *strict,
    ], close=True))

    if p80 == "redirect":
        host = f"[{name}]" if ":" in name else name
        p80_idx = add(_response("301 Moved Permanently", b"", [
            b"Server: k18", b"Location: https://" + host.encode("ascii") + b"/",
        ]))
    elif root_front:
        ctype, body = root_front
        p80_idx = add(page_response("200 OK", body, ctype, headers=[
            b"Server: k18", b"Content-Type: " + ctype.encode("ascii"), *common,
        ]))
    else:
        p80_idx = not_found_idx

    route_count = len(paths)
    slots = 2
    while slots < route_count * 2:
        slots *= 2
    hash_offset = HEADER_SIZE
    response_offset = hash_offset + slots * 8
    path_offset = response_offset + len(responses) * 16
    path_records = bytearray()
    path_entries: list[tuple[int, int]] = []
    for path, variants in sorted(paths.items()):
        off = path_offset + len(path_records)
        path_records += _path_record(path, variants)
        path_entries.append((fnv1a(path), off))
    blob_offset = path_offset + len(path_records)
    blobs = bytearray()
    response_table = bytearray()
    for response_bytes, head_length, close in responses:
        offset = blob_offset + len(blobs)
        if offset > 0xFFFFFFFF or len(response_bytes) > 0xFFFFFFFF:
            raise SiteError("site response offsets exceed the 32-bit format")
        response_table += struct.pack("<IIII", offset, len(response_bytes),
                                      head_length, int(close))
        blobs += response_bytes
    total = blob_offset + len(blobs)
    if total > SITE_LIMIT or total > 0xFFFFFFFF:
        raise SiteError(f"packed site exceeds the {SITE_LIMIT}-byte limit")
    table = [(0, 0)] * slots
    for hashed, offset in path_entries:
        index = hashed & (slots - 1)
        while table[index][1]:
            index = (index + 1) & (slots - 1)
        table[index] = (hashed, offset)
    hash_table = b"".join(struct.pack("<II", *item) for item in table)
    header = struct.pack("<4sHH13I", MAGIC, VERSION, HEADER_SIZE, total, slots,
                         route_count, len(responses), hash_offset, response_offset,
                         path_offset, blob_offset, p80_idx, not_found_idx,
                         method_idx, bad_request_idx, not_acceptable_idx)
    if len(header) != HEADER_SIZE:
        raise AssertionError("site header size mismatch")
    result = header + hash_table + response_table + path_records + blobs
    if len(result) != total:
        raise AssertionError("site size mismatch")
    return result


def _valid_host(name: str) -> bool:
    if not name or len(name) > 253:
        return False
    if name.startswith("["):
        if not name.endswith("]") or name.count("[") != 1 or name.count("]") != 1:
            return False
        inside = name[1:-1]
        return bool(inside) and all(c.isascii() and (c in "0123456789abcdefABCDEF:." ) for c in inside) and ":" in inside
    if any(c in name for c in "[]") or name.startswith(".") or name.endswith("."):
        return False
    labels = name.split(":", 1)[0].split(".")
    if len(name.split(":")) > 2:
        return False
    host = name.split(":", 1)[0]
    if ":" in name:
        port = name.split(":", 1)[1]
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            return False
    return all(label and len(label) <= 63 and label[0] != "-" and label[-1] != "-" and
               all(c.isascii() and (c.isalnum() or c == "-") for c in label)
               for label in labels) and bool(host)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("site", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--p80", choices=("page", "redirect"), default="page")
    parser.add_argument("--name", default="")
    parser.add_argument("--cache", type=int, default=600)
    parser.add_argument("--no-cache", action="store_true")
    parser.add_argument("--hsts", type=int)
    parser.add_argument("--header", action="append", default=[])
    parser.add_argument("--no-compress", action="store_true")
    args = parser.parse_args()
    try:
        data = build_site(args.site, p80=args.p80, name=args.name,
                          cache=None if args.no_cache else args.cache, hsts=args.hsts,
                          extra_headers=tuple(args.header), compress=not args.no_compress)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        temporary = args.output.with_name(args.output.name + ".tmp")
        temporary.write_bytes(data)
        os.replace(temporary, args.output)
    except (OSError, SiteError) as error:
        parser.exit(1, f"site_pack: {error}\n")
    print(f"site: {len(data)} bytes")


if __name__ == "__main__":
    main()
